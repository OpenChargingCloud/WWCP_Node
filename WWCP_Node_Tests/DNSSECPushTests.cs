/*
 * Copyright (c) 2014-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of WWCP Node <https://github.com/OpenChargingCloud/WWCP_Node>
 *
 * Licensed under the Affero GPL license, Version 3.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.gnu.org/licenses/agpl.html
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#region Usings

using System.Collections.Concurrent;
using System.Diagnostics;

using Newtonsoft.Json.Linq;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Server;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

using cloud.charging.open.protocols.WWCP.Node.Connections;
using cloud.charging.open.protocols.WWCP.Node.Configuration;

using ConnectionType = cloud.charging.open.protocols.WWCP.Node.Connections.ConnectionType;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// DNSSEC for pushed changes (white paper "DNS Push in Operation", chapter 4; decided by
    /// Achim Friedland on 2026-12-12: validated in the node, before a move): a push for a
    /// name of a validated zone is a reason to ask, never a reason to move.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A name server of the signed zone "example.org" behind an SSH server, with DNS Push;
    /// a node subscribed to csms.example.org, whose one connection is up at 127.0.0.1, one of
    /// the two addresses of the name, with a spread of 0. The node's own trust anchor is the
    /// DS of the zone's key. Where the connection dials to move, the test writes down where
    /// and lets the dial fail, as DNSMoveSpreadTests does: the move itself is criterion T3.
    /// </para>
    /// <para>
    /// A change signed by the zone's key arrives as one push, records and signatures
    /// together; a change without new signatures - what a push server or a hop on the way
    /// could make up - leaves the old signatures over records that are no longer there.
    /// </para>
    /// </remarks>
    [TestFixture]
    [NonParallelizable]
    public class DNSSECPushTests
    {

        #region Data

        private static readonly ISshHostKey     hostKey   = SshHostKey.GenerateEd25519();
        private static readonly ISshHostKey     nodeKey   = SshHostKey.GenerateEd25519();
        private static readonly String          print     = SshFingerprint.Sha256(hostKey.PublicKeyBlob);
        private static readonly DomainName      Origin    = DomainName.Parse("example.org.");
        private static readonly DNSServiceName  CSMS      = DNSServiceName.Parse("csms.example.org.");
        private static readonly DNSServiceName  Probe     = DNSServiceName.Parse("7f3a.push-test.example.org.");
        private static readonly TimeSpan        Patience  = TimeSpan.FromSeconds(30);

        private String                          directory = "";
        private readonly List<IAsyncDisposable> disposing = [];
        private readonly List<WebSocketClient>  clients   = [];
        private DNSSECSigningKey?               key;

        #endregion

        #region (class) ANode

        /// <summary>
        /// A node with a store of connections to a CSMS, whose connection the test makes
        /// itself, which writes down where it dials to move instead of dialling, and whose
        /// clock counts as set by its time servers where the test says so.
        /// </summary>
        private sealed class ANode : WWCPNode
        {

            public ANode(String Directory)
                : base(AccountsPath:      Path.Combine(Directory, "accounts"),
                       ConfigFile:        new WWCPConfigFile(Path.Combine(Directory, WWCPConfigFile.DefaultFileName)),
                       CertificatesPath:  Path.Combine(Directory, "certificates"),
                       LogToConsole:      false,
                       BridgeDebugLog:    false)
            {
                UseConnections(new ConnectionRules { Types = [ ConnectionType.CSMS ] }, "station@test");
            }

            /// <summary>
            /// Whether the clock counts as set: a test has no time servers to ask.
            /// </summary>
            public Boolean ClockIsSet { get; set; } = true;

            protected override Boolean ClockIsSetForDNSSEC
                => ClockIsSet;

            /// <summary>
            /// The dials to move, by connection.
            /// </summary>
            public ConcurrentQueue<String> Dials { get; } = new ();

            /// <summary>
            /// The connection is up over the given client, as if the node had dialled it.
            /// </summary>
            public void IsConnected(ConnectionEntry  Connection,
                                    WebSocketClient  Client)
            {

                var peer = Connections.PeerOf(Connection.Id)!;

                lock (livePeers)
                    livePeers[peer.Id] = new LiveEndpoint {
                                             PeerId      = peer.Id,
                                             Connection  = Connection.Copy(),
                                             Revision    = Connections.ConnectionRevisionOf(Connection.Id),
                                             Primary     = false,
                                             Index       = 0,
                                             RoundStart  = 0,
                                             Attempts    = 1,
                                             Client      = Client
                                         };

            }

            protected override Task<DNSMoveDial> DialToMoveAsync(ConnectionEntry    Connection,
                                                                 WebSocketClient    Old,
                                                                 CancellationToken  CancellationToken)
            {
                Dials.Enqueue(Connection.Id);
                return Task.FromResult(new DNSMoveDial(null, null, null, "was written down by the test, and not dialled"));
            }

        }

        #endregion

        #region (class) HeldZone

        /// <summary>
        /// A zone that holds back its answer to the first DNSKEY question asked once it is
        /// armed, until it is let go - pushed as the zone it wraps.
        /// </summary>
        private sealed class HeldZone(InMemoryDNSZone Zone) : IDNSZoneStore,
                                                              IDNSZoneChangeNotifier
        {

            private Int32 armed;

            public TaskCompletionSource  Held      { get; } = new (TaskCreationOptions.RunContinuationsAsynchronously);
            public TaskCompletionSource  LetGo     { get; } = new (TaskCreationOptions.RunContinuationsAsynchronously);
            public TaskCompletionSource  Answered  { get; } = new (TaskCreationOptions.RunContinuationsAsynchronously);

            public void Arm()
                => Interlocked.Exchange(ref armed, 1);

            public Int64 Revision
                => Zone.Revision;

            public DNSZoneSubscription Subscribe(Action<DNSZoneChangeSet>             OnChange,
                                                 Func<IDNSResourceRecord, Boolean>?  Filter   = null)

                => Zone.Subscribe(OnChange, Filter);

            public async Task<DNSZoneLookupResult> Lookup(DNSQuestion        Question,
                                                          Boolean            DNSSECOK            = false,
                                                          CancellationToken  CancellationToken   = default)
            {

                if (Question.QueryType != DNSResourceRecordTypes.DNSKEY || Interlocked.Exchange(ref armed, 0) == 0)
                    return await Zone.Lookup(Question, DNSSECOK, CancellationToken);

                Held.TrySetResult();

                await LetGo.Task.WaitAsync(CancellationToken);

                var result = await Zone.Lookup(Question, DNSSECOK, CancellationToken);

                Answered.TrySetResult();

                return result;

            }

        }

        #endregion

        #region Setup / TearDown

        [SetUp]
        public void Setup()
        {
            directory = Path.Combine(Path.GetTempPath(), "node-dnssec-push-" + Guid.NewGuid().ToString("N")[..12]);
            Directory.CreateDirectory(directory);
            key = DNSSECSigningKey.Generate(Origin, 13, KeySigningKey: true);
        }

        [TearDown]
        public async Task TearDown()
        {

            foreach (var disposable in Enumerable.Reverse(disposing))
            {
                try { await disposable.DisposeAsync(); } catch (Exception) { }
            }

            disposing.Clear();

            foreach (var client in clients)
            {
                try { await client.DisposeAsync(); } catch (Exception) { }
            }

            clients.Clear();

            key?.Dispose();
            key = null;

            try
            {
                if (Directory.Exists(directory))
                    Directory.Delete(directory, recursive: true);
            }
            catch (Exception)
            { }

        }

        #endregion


        #region AValidatedRemoval_Moves_ToTheAddressThatValidated

        /// <summary>
        /// 127.0.0.1 removed by a change the zone's key signed: Secure, and the connection
        /// moves to 127.0.0.2, the address of the answer that validated.
        /// </summary>
        [Test]
        public async Task AValidatedRemoval_Moves_ToTheAddressThatValidated()
        {

            var (zone, node, connection, failed, bogus) = await AConnectedNode();

            SignedChange(zone, Addresses("127.0.0.2"));

            await Eventually(() => !failed.IsEmpty, "the move to 127.0.0.2");

            // A move that failed is tried again at the next change, not at once.
            await Task.Delay(TimeSpan.FromSeconds(1));

            Assert.Multiple(() => {
                Assert.That(node.Dials,             Is.EquivalentTo(new[] { connection }));
                Assert.That(failed.First(),         Does.StartWith("csms.example.org: 127.0.0.2 was written down by the test"));
                Assert.That(bogus,                  Is.Empty);
                Assert.That(node.DNSSECStatus,      Is.EqualTo(DNSSECStatuses.Validating));
            });

        }

        #endregion

        #region AnUnsignedChange_IsBogus_AndNothingMoves_UntilAChangeValidates

        /// <summary>
        /// 127.0.0.1 removed without new signatures - what a push server could make up:
        /// Bogus, DNSChangeBogus once, and nothing moves. A change the zone's key signed
        /// afterwards moves it.
        /// </summary>
        [Test]
        public async Task AnUnsignedChange_IsBogus_AndNothingMoves_UntilAChangeValidates()
        {

            var (zone, node, connection, failed, bogus) = await AConnectedNode();

            zone.Set(Addresses("127.0.0.2"));

            await Eventually(() => !bogus.IsEmpty, "DNSChangeBogus");

            // A second change that does not validate either: said once.
            zone.Set(Addresses("127.0.0.3"));

            await Task.Delay(TimeSpan.FromSeconds(2));

            Assert.Multiple(() => {
                Assert.That(bogus,                  Has.Count.EqualTo(1), "said once per name");
                Assert.That(bogus.First(),          Does.StartWith("csms.example.org: Bogus"));
                Assert.That(node.Dials,             Is.Empty, "a removal that does not validate moves nothing");
                Assert.That(failed,                 Is.Empty);
            });

            SignedChange(zone, Addresses("127.0.0.2"));

            await Eventually(() => !failed.IsEmpty, "the move once a change validates");

            Assert.That(failed.First(), Does.StartWith("csms.example.org: 127.0.0.2 was written down by the test"));

        }

        #endregion

        #region AValidatedAnswer_ThatStillHasTheAddress_MovesNothing

        /// <summary>
        /// A removal is a reason to ask, never a reason to move: where the zone's own
        /// answer still has 127.0.0.1, nothing moves, whatever the push said.
        /// </summary>
        [Test]
        public async Task AValidatedAnswer_ThatStillHasTheAddress_MovesNothing()
        {

            var (zone, node, connection, failed, bogus) = await AConnectedNode();

            // A change of another record of the name: the push names csms.example.org, and
            // its addresses are what they were, signed.
            SignedChange(zone, [ .. Addresses("127.0.0.1", "127.0.0.2"),
                                 new TXT(CSMS, DNSQueryClasses.IN, TimeSpan.FromSeconds(300), "changed") ]);

            await node.ReconsiderConnectionsToAsync("csms.example.org");
            await Task.Delay(TimeSpan.FromSeconds(1));

            Assert.Multiple(() => {
                Assert.That(node.Dials,  Is.Empty);
                Assert.That(failed,      Is.Empty);
                Assert.That(bogus,       Is.Empty);
                Assert.That(node.DNSChangeStatusOf(connection)!.Current, Is.True);
            });

        }

        #endregion

        #region WithoutASetClock_NothingMoves

        /// <summary>
        /// Section 4.4: until the clock is set by its time servers, no signature can be
        /// judged - Indeterminate, DNSChangeBogus, and a signed removal moves nothing.
        /// </summary>
        [Test]
        public async Task WithoutASetClock_NothingMoves()
        {

            var (zone, node, connection, failed, bogus) = await AConnectedNode(ClockIsSet: false);

            Assert.That(node.DNSSECStatus, Is.EqualTo(DNSSECStatuses.NoTime));

            SignedChange(zone, Addresses("127.0.0.2"));

            await Eventually(() => !bogus.IsEmpty, "DNSChangeBogus");
            await Task.Delay(TimeSpan.FromSeconds(1));

            Assert.Multiple(() => {
                Assert.That(bogus.First(),  Does.StartWith("csms.example.org: Indeterminate").And.Contain("clock"));
                Assert.That(node.Dials,     Is.Empty);
            });

        }

        #endregion

        #region ANameOutsideTheValidatedZones_MovesAsBefore

        /// <summary>
        /// A name outside every validated zone moves as before chapter 4: an unsigned
        /// change of it is taken as it is.
        /// </summary>
        [Test]
        public async Task ANameOutsideTheValidatedZones_MovesAsBefore()
        {

            var (zone, node, connection, failed, bogus) = await AConnectedNode(ValidateZones: [ "other.example" ]);

            zone.Set(Addresses("127.0.0.2"));

            await Eventually(() => !failed.IsEmpty, "the move to 127.0.0.2");

            Assert.Multiple(() => {
                Assert.That(failed.First(),  Does.StartWith("csms.example.org: 127.0.0.2 was written down by the test"));
                Assert.That(bogus,           Is.Empty);
            });

        }

        #endregion

        #region AMoveThatFailed_IsTriedAgainAtTheNextChange_NotAtOnce

        /// <summary>
        /// A move that failed leaves the connection where it is, and is tried again at the
        /// next change of its name (section 3.3) - not at once, over and over, as fast as the
        /// name resolves. Validated or not: this name is outside the validated zones.
        /// </summary>
        [Test]
        public async Task AMoveThatFailed_IsTriedAgainAtTheNextChange_NotAtOnce()
        {

            var (zone, node, connection, failed, bogus) = await AConnectedNode(ValidateZones: [ "other.example" ]);

            zone.Set(Addresses("127.0.0.2"));

            await Eventually(() => !failed.IsEmpty, "the move to 127.0.0.2");
            await Task.Delay(TimeSpan.FromSeconds(1));

            Assert.That(node.Dials, Is.EquivalentTo(new[] { connection }), "one dial for one change");

            zone.Set(Addresses("127.0.0.2", "127.0.0.3"));

            await Eventually(() => node.Dials.Count >= 2, "the move tried again at the next change");
            await Task.Delay(TimeSpan.FromSeconds(1));

            Assert.Multiple(() => {
                Assert.That(node.Dials,     Is.EquivalentTo(new[] { connection, connection }), "one dial more for the next change");
                Assert.That(failed,         Has.Count.EqualTo(2), "DNSChangeMoveFailed once per target");
                Assert.That(failed.Last(),  Does.StartWith("csms.example.org: ").And.Contain("127.0.0.3").And.Contain("was written down by the test"));
                Assert.That(bogus,          Is.Empty);
            });

        }

        #endregion

        #region TheInventory_SaysWhatANameValidatesAs

        /// <summary>
        /// Section 5.2: "dnssec" of a subscription of a validated zone - Secure while it
        /// validates, Bogus after a change that does not.
        /// </summary>
        [Test]
        public async Task TheInventory_SaysWhatANameValidatesAs()
        {

            var (zone, node, connection, failed, bogus) = await AConnectedNode();

            String? Seen()
                => DNSSECInTheInventory(node);

            SignedChange(zone, Addresses("127.0.0.1", "127.0.0.2", "127.0.0.4"));

            await Eventually(() => Seen() == "Secure", "Secure in the inventory", Seen);

            zone.Set(Addresses("127.0.0.1"));

            await Eventually(() => Seen() == "Bogus", "Bogus in the inventory", Seen);

        }

        #endregion

        #region AnOlderValidation_ThatEndsLater_IsNotWrittenOverANewerOne

        /// <summary>
        /// Section 5.2: validations run side by side, one per change, and the one started
        /// last need not end last. The answer to the DNSKEY question of the first change's
        /// validation is held back until the second change validated Bogus; what the first
        /// then finds, Secure, is older, and the inventory stays at Bogus. Seen on a CI
        /// runner as an inventory that kept saying Secure after an unsigned change. The
        /// connection is dialled by another name, so that no move asks a DNSKEY first.
        /// </summary>
        [Test]
        public async Task AnOlderValidation_ThatEndsLater_IsNotWrittenOverANewerOne()
        {

            HeldZone? held = null;

            var (zone, node, connection, failed, bogus) = await AConnectedNode(Store:           signed => held = new HeldZone(signed),
                                                                               ConnectionHost:  "elsewhere.example.org");

            String? Seen()
                => DNSSECInTheInventory(node);

            held!.Arm();

            SignedChange(zone, Addresses("127.0.0.1", "127.0.0.2", "127.0.0.4"));

            await held.Held.Task.WaitAsync(Patience);

            zone.Set(Addresses("127.0.0.1"));

            await Eventually(() => Seen() == "Bogus", "Bogus in the inventory", Seen);

            held.LetGo.TrySetResult();

            await held.Answered.Task.WaitAsync(Patience);

            // The older validation ends with the answer it was held back from.
            await Task.Delay(TimeSpan.FromSeconds(1));

            Assert.That(Seen(), Is.EqualTo("Bogus"), "the newer validation's answer, after the older one ended");

        }

        #endregion

        #region AProbe_ThatValidates_IsReceived_AndOneThatDoesNot_IsBogus

        /// <summary>
        /// Section 5.3: a probe of a validated zone - Received with "dnssec" Secure where
        /// its change is signed, Completed with Bogus where it is not.
        /// </summary>
        [Test]
        public async Task AProbe_ThatValidates_IsReceived_AndOneThatDoesNot_IsBogus()
        {

            var (zone, node, connection, failed, bogus) = await AConnectedNode();

            async Task<JObject> Tested(Int64 RequestId, String Expect, Action Change)
            {

                var told = new ConcurrentQueue<JObject>();

                var started = await node.StartDNSPushTestAsync(RequestId,
                                                               Probe.FullName,
                                                               $"\"{Expect}\"",
                                                               Timeout:  TimeSpan.FromSeconds(20),
                                                               AskedBy:  "the test",
                                                               Notify:   notification => {
                                                                             told.Enqueue(notification);
                                                                             return Task.CompletedTask;
                                                                         });

                Assert.That(started.Value<Boolean>("accepted"), Is.True, started.ToString());

                await Eventually(() => told.Any(notification => notification.Value<String>("stage") == "Subscribed"), "Subscribed");

                Change();

                await Eventually(() => told.Any(notification => notification.Value<String>("stage") == "Completed"), "Completed");

                return told.Single(notification => notification.Value<String>("stage") == "Completed");

            }

            var received = await Tested(1, "t2", () => SignedChange(zone, [ new TXT(Probe, DNSQueryClasses.IN, TimeSpan.FromSeconds(300), "t2") ]));

            await Eventually(() => node.DNSPushTestState is null || node.DNSPushTestState.Value<Boolean?>("running") != true, "the first test done");

            var forged   = await Tested(2, "t3", () => zone.Set(new TXT(Probe, DNSQueryClasses.IN, TimeSpan.FromSeconds(300), "t3")));

            Assert.Multiple(() => {
                Assert.That(received.Value<String>("outcome"),  Is.EqualTo("Received"));
                Assert.That(received.Value<String>("dnssec"),   Is.EqualTo("Secure"));
                Assert.That(forged.  Value<String>("outcome"),  Is.EqualTo("Bogus"));
                Assert.That(forged.  Value<String>("dnssec"),   Is.EqualTo("Bogus"));
                Assert.That(forged.  Value<String>("error"),    Does.Contain("did not validate"));
            });

        }

        #endregion


        #region (helpers)

        private static IDNSResourceRecord[] Addresses(params String[] Addresses)

            => [ .. Addresses.Select(address => new A(CSMS, DNSQueryClasses.IN, TimeSpan.FromSeconds(300), IPv4Address.Parse(address))) ];

        /// <summary>
        /// The zone at the start: csms.example.org at 127.0.0.1 and 127.0.0.2, and the probe
        /// with "t1".
        /// </summary>
        private static List<IDNSResourceRecord> Unsigned(IEnumerable<IDNSResourceRecord>? Instead = null)
        {

            List<IDNSResourceRecord> records = [
                              new SOA(Origin,
                                      DNSQueryClasses.IN,
                                      TimeSpan.          FromSeconds(300),
                                      DomainName.        Parse("ns.example.org."),
                                      SimpleEMailAddress.Parse("hostmaster@example.org"),
                                      1,
                                      TimeSpan.          FromSeconds(3600),
                                      TimeSpan.          FromSeconds(600),
                                      TimeSpan.          FromSeconds(86400),
                                      TimeSpan.          FromSeconds(300)),
                              new TXT(Probe, DNSQueryClasses.IN, TimeSpan.FromSeconds(300), "t1"),
                              .. Addresses("127.0.0.1", "127.0.0.2")
                          ];

            if (Instead is not null)
                foreach (var group in Instead.GroupBy(record => (record.DomainName, record.Type)))
                {
                    records.RemoveAll(record => record.DomainName.Equals(group.Key.DomainName) && record.Type == group.Key.Type);
                    records.AddRange(group);
                }

            return records;

        }

        /// <summary>
        /// The zone's state so far, with the given records instead of those of their name and
        /// type.
        /// </summary>
        private List<IDNSResourceRecord> state = [];

        /// <summary>
        /// A change the zone's key signed: the records of each changed name with their
        /// signatures and their NSEC record, set in one change - one push.
        /// </summary>
        private void SignedChange(InMemoryDNSZone Zone, IEnumerable<IDNSResourceRecord> Records)
        {

            var changed = Records.ToArray();

            state       = Unsigned(state.Where(record => record.Type is not DNSResourceRecordTypes.SOA).
                                         Where(record => !changed.Any(change => change.DomainName.Equals(record.DomainName) && change.Type == record.Type)).
                                         Concat(changed));

            var names   = changed.Select(record => record.DomainName).ToHashSet();
            var signed  = DNSSECZoneSigner.Sign(state, Origin, [ key! ]);

            Zone.Set(signed.Where(record => names.Contains(record.DomainName)));

        }

        /// <summary>
        /// A signed zone behind an SSH name server with DNS Push, a node subscribed to
        /// csms.example.org, validating the given zones from the zone key's DS, and its one
        /// connection up at 127.0.0.1.
        /// </summary>
        private async Task<(InMemoryDNSZone Zone, ANode Node, String Connection, ConcurrentQueue<String> Failed, ConcurrentQueue<String> Bogus)>
            AConnectedNode(Boolean                                  ClockIsSet      = true,
                           String[]?                                ValidateZones   = null,
                           Func<InMemoryDNSZone, IDNSZoneStore>?    Store           = null,
                           String                                   ConnectionHost  = "csms.example.org")
        {

            state = Unsigned();

            var zone = new InMemoryDNSZone().Add(state.ToArray()).Sign([ key! ]);

            var dns  = new DNSServer(new AuthoritativeDNSRequestHandler(Store?.Invoke(zone) ?? zone),
                                     new DNSServerOptions {
                                         EnableUDPUnicast    = false,
                                         EnableUDPMulticast  = false,
                                         EnableTCPUnicast    = false,
                                         EnableDNSPush       = true
                                     });

            var ssh  = new SshServer(new SshServerOptions {
                           HostKeys       = [ hostKey ],
                           Authenticator  = SshUserAuthenticator.ForAuthorizedKeys(nodeKey.PublicKeyBlob),
                           Subsystems     = (session, name, ct) => ValueTask.FromResult<SshSubsystemHandler?>(
                                                name == DNSServer.SSHSubsystemName
                                                    ? dns.ServeSSHSubsystemAsync
                                                    : null
                                            )
                       });

            await ssh.StartAsync(new IPSocket(IPv4Address.Localhost, IPPort.Auto));
            disposing.Add(ssh);

            var config = new JObject(
                             new JProperty("nts", JObject.Parse("""{ "groups": { "legal": { "enabled": false } } }""")),
                             new JProperty("dns", JObject.Parse($$"""
                                 { "servers": [ { "address": "127.0.0.1", "port": {{ssh.LocalEndPoint.Port}}, "transport": "SSH", "push": true, "ssh": { "hostKeyPins": [ "{{print}}" ] } } ],
                                   "queryTimeoutSeconds": 5, "maxRetries": 0, "pushNames": [ "csms.example.org/A" ], "pushMoveSpread": 0 }
                                 """))
                         );

            config["dns"]!["dnssec"] = new JObject(
                                           new JProperty("validateZones", new JArray(ValidateZones ?? [ "example.org" ])),
                                           new JProperty("trustAnchors",  new JArray(DNSSECConfiguration.TextOf(key!.DelegationSigner())))
                                       );

            File.WriteAllText(Path.Combine(directory, WWCPConfigFile.DefaultFileName), config.ToString());

            Directory.CreateDirectory(Path.Combine(directory, WWCPNode.DefaultSSHDirectory));
            await SshKeyGenerator.WriteKeyPairAsync(nodeKey, Path.Combine(directory, WWCPNode.DefaultSSHDirectory, WWCPNode.DNSSSHClientKeyFileName));

            var node = new ANode(directory) { ClockIsSet = ClockIsSet };
            disposing.Add(node);

            var server = node.DNSServers[0];

            await Eventually(() => node.DNSPushStatusOf(server) == DNSPushStatus.Subscribed, "the subscription to csms.example.org");

            var failed = new ConcurrentQueue<String>();
            var bogus  = new ConcurrentQueue<String>();

            node.OnDNSChangeEvent += (connection, type, techInfo) => {
                if (type == "DNSChangeMoveFailed")
                    failed.Enqueue(techInfo);
                if (type == "DNSChangeBogus")
                    bogus.Enqueue(techInfo);
            };

            var csms = new WebSocketServer(HTTPPort:               IPPort.Zero,
                                           RequireAuthentication:  false,
                                           AutoStart:              true);

            disposing.Insert(0, csms);

            Assert.That(node.Connections.TryAddConnection(I18NString.Create("The CSMS"),
                                                          URL.Parse($"ws://{ConnectionHost}:{csms.IPPort}/cs0001"),
                                                          "CSMS",
                                                          false,
                                                          null,
                                                          null,
                                                          out var id,
                                                          out var error),
                        Is.True, error);

            var client = new WebSocketClient(URL.Parse($"ws://127.0.0.1:{csms.IPPort}/cs0001"));
            clients.Add(client);

            var (_, response) = await client.Connect(HTTPRequestBuilder: Handshakes.Patiently);

            Assert.That(response.HTTPStatusCode, Is.EqualTo(HTTPStatusCode.SwitchingProtocols));

            node.IsConnected(node.Connections.Connections.Single(connection => connection.Id == id), client);

            return (zone, node, id!, failed, bogus);

        }

        /// <summary>
        /// What the inventory says csms.example.org validated as.
        /// </summary>
        private static String? DNSSECInTheInventory(ANode Node)

            => Node.DNSSubscriptions()["subscriptions"]!.
                    FirstOrDefault(subscription => subscription.Value<String>("name") == "csms.example.org")?.
                    Value<String>("dnssec");

        private static async Task Eventually(Func<Boolean>    Holds,
                                             String           What,
                                             Func<String?>?   Seen   = null)
        {

            var since = Stopwatch.GetTimestamp();

            while (!Holds())
            {

                if (Stopwatch.GetElapsedTime(since) > Patience)
                    Assert.Fail($"{What} did not happen within {Patience.TotalSeconds:F0} s{(Seen is not null ? $"; it says {Seen() ?? "nothing"}" : "")}.");

                await Task.Delay(10);

            }

        }

        #endregion

    }

}
