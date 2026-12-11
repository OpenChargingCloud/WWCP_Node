/*
 * Copyright (c) 2014-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of WWCP_Node <https://github.com/OpenChargingCloud/WWCP_Node>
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

using System.Diagnostics;
using System.Security.Cryptography;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Server;

using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.Connections;
using cloud.charging.open.protocols.WWCP.Node.Modbus;
using cloud.charging.open.protocols.WWCP.Node.SecureShell;

using URL = org.GraphDefined.Vanaheimr.Hermod.HTTP.URL;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// The host key of an ssh:// connection's server named by SSHFP records
    /// (white paper "SSH Host Key Fingerprints in the DNS"): where nothing is
    /// configured for it, the key its records name is believed, adopted and
    /// written down once the login worked - before anything is learned on
    /// first use -, a key they do not name is refused, and an adopted key is
    /// replaced by another one its records name where updates are followed.
    /// The connections here go to an energy meter: every kind of ssh://
    /// connection is believed by the same trust.
    /// </summary>
    [TestFixture]
    public class SSHFPConnectionTests
    {

        #region (class) AReader

        /// <summary>
        /// A node with connections to meters, dialled by hand, keeping the
        /// security events it would tell.
        /// </summary>
        private sealed class AReader : WWCPNode
        {

            public readonly List<(String Type, String TechInfo)> Told = [];

            public AReader(String Directory, DNSServerConfig NameServer)

                : base(DNSClient:         new DNSClient(ManualDNSServers: [ NameServer ]),
                       AccountsPath:      Path.Combine(Directory, "accounts"),
                       ConfigFile:        new WWCPConfigFile(Path.Combine(Directory, WWCPConfigFile.DefaultFileName)),
                       CertificatesPath:  Path.Combine(Directory, "certificates"),
                       LogToConsole:      false,
                       BridgeDebugLog:    false)

            {
                UseConnections(new ConnectionRules { Types = [ ConnectionType.EnergyMeter ] }, "meters@tests", "meters");
            }

            public Task Dial(ConnectionEntry Connection)
                => ConnectTo(Connection, CancellationToken.None);

            public async Task<String?> WhyNoLogin(ConnectionEntry Connection)
            {
                var key = await SshKey.MakeIfNeeded();
                return SshLoginOf(Connection, key, out _, out _, out _, out var error) ? null : error;
            }

            protected internal override void ReportSecurityEvent(ConnectionEntry?  Connection,
                                                                 String            Type,
                                                                 String            TechInfo)
            {
                lock (Told)
                    Told.Add((Type, TechInfo));
            }

        }

        #endregion

        #region Data

        private const           String       Zone      = "example.test";
        private const           String       Host      = "meter.example.test";

        private static readonly ISshHostKey  hostKey1  = SshHostKey.GenerateEd25519();
        private static readonly ISshHostKey  hostKey2  = SshHostKey.GenerateEd25519();
        private static readonly String       print1    = SshFingerprint.Sha256(hostKey1.PublicKeyBlob);
        private static readonly String       print2    = SshFingerprint.Sha256(hostKey2.PublicKeyBlob);

        private          String           directory  = "";
        private readonly List<DNSServer>  dns        = [];
        private readonly List<SshServer>  ssh        = [];
        private readonly List<WWCPNode>   nodes      = [];
        private          InMemoryDNSZone? lastZone;

        #endregion

        #region Setup / TearDown

        [SetUp]
        public void Setup()
        {
            directory = Path.Combine(Path.GetTempPath(), "node-sshfp-conn-" + Guid.NewGuid().ToString("N")[..12]);
            Directory.CreateDirectory(directory);
        }

        [TearDown]
        public async Task TearDown()
        {

            foreach (var node in nodes)
                try { await node.DisposeAsync(); } catch { }

            foreach (var server in ssh)
                try { await server.DisposeAsync(); } catch { }

            foreach (var server in dns)
                try { await server.Stop(); } catch { }

            nodes.Clear();
            ssh.  Clear();
            dns.  Clear();

            try
            {
                if (Directory.Exists(directory))
                    Directory.Delete(directory, recursive: true);
            }
            catch (Exception)
            { }

        }

        #endregion

        #region (private) helpers

        /// <summary>
        /// A name server for the zone that answers over TCP with the address
        /// of the meter and the SSHFP records of the given keys.
        /// </summary>
        private async Task<DNSServerConfig> NameServer(params ISshHostKey[] Named)
        {

            var zone = new InMemoryDNSZone().
                           Add(new SOA(DomainName.        Parse(Zone + "."),
                                       DNSQueryClasses.IN,
                                       TimeSpan.          FromHours(1),
                                       DomainName.        Parse("ns." + Zone + "."),
                                       SimpleEMailAddress.Parse("hostmaster@" + Zone),
                                       1,
                                       TimeSpan.          FromHours(1),
                                       TimeSpan.          FromMinutes(15),
                                       TimeSpan.          FromDays(7),
                                       TimeSpan.          FromMinutes(3))).
                           Add(new A(DomainName. Parse(Host + "."),
                                     DNSQueryClasses.IN,
                                     TimeSpan.   FromMinutes(5),
                                     IPv4Address.Localhost));

            foreach (var key in Named)
                zone.Add([ new SSHFP(DomainName.Parse(Host + "."), DNSQueryClasses.IN, TimeSpan.FromMinutes(5), SSHFP_Algorithm.Ed25519, SSHFP_FingerprintType.SHA256, SHA256.HashData(key.PublicKeyBlob)) ]);

            var server = new DNSServer(
                             new AuthoritativeDNSRequestHandler(zone),
                             new DNSServerOptions {
                                 EnableUDPUnicast    = false,
                                 EnableUDPMulticast  = false,
                                 EnableTCPUnicast    = true,
                                 TCPUnicastSocket    = new IPSocket(IPv4Address.Localhost, IPPort.Parse(0))
                             }
                         );

            await server.Start();
            dns.Add(server);

            lastZone = zone;

            return new DNSServerConfig(IPv4Address.Localhost, server.ActiveTCPUnicastSocket!.Value.Port, DNSTransport.TCP);

        }

        /// <summary>
        /// A reader asking the given name server.
        /// </summary>
        private AReader Reader(DNSServerConfig NameServer)
        {
            var reader = new AReader(Path.Combine(directory, "reader-" + nodes.Count), NameServer);
            nodes.Add(reader);
            return reader;
        }

        /// <summary>
        /// An SSH server showing the given host key, letting the reader's key
        /// in, and taking the Modbus subsystem - which says nothing.
        /// </summary>
        private async Task<IPPort> Meter(AReader Reader, ISshHostKey HostKey)
        {

            var readersKey = await Reader.SshKey.MakeIfNeeded();

            var server = new SshServer(new SshServerOptions {
                             HostKeys       = [ HostKey ],
                             Authenticator  = SshUserAuthenticator.ForAuthorizedKeys([ readersKey.PublicKeyBlob ]),
                             Subsystems     = (session, name, ct) => ValueTask.FromResult<SshSubsystemHandler?>(
                                                  name == ModbusWireNames.SshSubsystem
                                                      ? async (context, token) => await Task.Delay(Timeout.Infinite, token)
                                                      : null)
                         });

            await server.StartAsync(new IPSocket(IPv4Address.Localhost, IPPort.Auto));
            ssh.Add(server);

            return server.LocalEndPoint.Port;

        }

        private static ConnectionEntry TheMeter(AReader            Reader,
                                                String             Address,
                                                SshFPSettings?     SshFP,
                                                SshTrustSettings?  Trust        = null,
                                                Boolean            AutoConnect  = false)
        {

            Assert.That(Reader.Connections.TryAddConnection(I18NString.Create("The meter"),
                                                            URL.Parse($"ssh://station@{Address}"),
                                                            nameof(ConnectionType.EnergyMeter),
                                                            AutoConnect,
                                                            null,
                                                            null,
                                                            out var id,
                                                            out var error,
                                                            SshTrust:  Trust,
                                                            SshFP:     SshFP),
                        Is.True, error);

            return Reader.Connections.CopyOf(id!)!;

        }

        private static List<SSHFPPinsChange> ChangesOf(WWCPNode Node)
        {

            var changes = new List<SSHFPPinsChange>();

            Node.OnSSHFPPinsChanged += change => {
                lock (changes)
                    changes.Add(change);
            };

            return changes;

        }

        private static async Task Eventually(Func<Boolean> Holds, String What)
        {

            var since = Stopwatch.GetTimestamp();

            while (!Holds())
            {

                if (Stopwatch.GetElapsedTime(since) > TimeSpan.FromSeconds(10))
                    Assert.Fail($"{What} did not happen within 10 s.");

                await Task.Delay(20);

            }

        }

        #endregion


        #region AConnectionIsHeldToTheKeyItsRecordsName()

        /// <summary>
        /// A connection that pins nothing and does not trust on first use is
        /// held to the key its SSHFP records name: adopted, written down, in
        /// the metrological log and told - and nothing is learned.
        /// </summary>
        [Test]
        public async Task AConnectionIsHeldToTheKeyItsRecordsName()
        {

            var reader      = Reader(await NameServer(hostKey1));
            var port        = await Meter(reader, hostKey1);
            var changes     = ChangesOf(reader);
            var connection  = TheMeter(reader, $"{Host}:{port}", new SshFPSettings("any", null, false, null));
            var revision    = reader.Connections.ConnectionRevisionOf(connection.Id);

            await reader.Dial(connection);

            await Eventually(() => reader.Connections.CopyOf(connection.Id)!.SshFPHostKeyPins.Count > 0, "The adoption");

            var now = reader.Connections.CopyOf(connection.Id)!;

            Assert.Multiple(() => {
                Assert.That(now.SshFPHostKeyPins,             Is.EqualTo(new[] { print1 }));
                Assert.That(now.SshLearnedHostKey,            Is.Null, "nothing is learned where SSHFP records name the key");
                Assert.That(reader.Connections.ConnectionRevisionOf(connection.Id), Is.EqualTo(revision), "an adoption is no change of how it is connected");
                Assert.That(changes,                          Has.Count.EqualTo(1));
                Assert.That(changes[0].Client,                Is.EqualTo(SSHFPClient.Connection));
                Assert.That(changes[0].Name,                  Is.EqualTo(connection.Id));
                Assert.That(changes[0].Judgement.Outcome,     Is.EqualTo(SSHFPOutcome.Adopted));
                Assert.That(changes[0].TechInfo,              Is.EqualTo($"SSHFP any - -> {print1}"));
                Assert.That(reader.Log.Recent(200, Tag: "sshfp").Where(entry => entry.Metrological).Select(entry => entry.Message),
                            Has.Some.Contains(print1).And.Some.Contains("(by sshfp)"));
            });

        }

        #endregion

        #region RecordsOfAnotherKey_AreRefused_AndNothingIsLearned()

        /// <summary>
        /// Records that name another key are a mismatch: the server is refused,
        /// and trust on first use is not tried.
        /// </summary>
        [Test]
        public async Task RecordsOfAnotherKey_AreRefused_AndNothingIsLearned()
        {

            var reader      = Reader(await NameServer(hostKey2));
            var port        = await Meter(reader, hostKey1);
            var connection  = TheMeter(reader, $"{Host}:{port}", new SshFPSettings("any", null, false, null),
                                       new SshTrustSettings("HostKey", null, null));

            await reader.Dial(connection);

            var now = reader.Connections.CopyOf(connection.Id)!;

            Assert.Multiple(() => {
                Assert.That(now.SshFPHostKeyPins,   Is.Empty);
                Assert.That(now.SshLearnedHostKey,  Is.Null, "trust on first use is not tried where SSHFP records name another key");
                Assert.That(reader.Told.Where(told => told.Type == "InvalidCsmsHostKey").Select(told => told.TechInfo),
                            Has.One.Contain(print1).And.Contain("SSHFP records"),
                            String.Join(", ", reader.Told.Select(told => told.Type)));
                Assert.That(reader.Log.Recent(500).Select(entry => entry.Message),
                            Has.Some.Contain("SSHFP records").And.Contain(print2));
            });

        }

        #endregion

        #region AnAnswerBelowTheLevel_LeavesItToTrustOnFirstUse()

        /// <summary>
        /// Records over plain DNS do not count at DNSSEC: the connection goes
        /// on as if it looked up nothing, and learns the first key on first use.
        /// </summary>
        [Test]
        public async Task AnAnswerBelowTheLevel_LeavesItToTrustOnFirstUse()
        {

            var reader      = Reader(await NameServer(hostKey1));
            var port        = await Meter(reader, hostKey1);
            var connection  = TheMeter(reader, $"{Host}:{port}", null, new SshTrustSettings("HostKey", null, null));

            await reader.Dial(connection);

            await Eventually(() => reader.Connections.CopyOf(connection.Id)!.SshLearnedHostKey is not null, "Learning the key");

            var now = reader.Connections.CopyOf(connection.Id)!;

            Assert.Multiple(() => {
                Assert.That(now.SshFPLevel,         Is.EqualTo(SSHFPLevel.DNSSEC), "the default");
                Assert.That(now.SshFPHostKeyPins,   Is.Empty);
                Assert.That(now.SshLearnedHostKey,  Is.EqualTo(print1));
            });

        }

        #endregion

        #region AnUpdateIsFollowed_OrKept(Updates)

        /// <summary>
        /// A key adopted before that the server no longer shows is replaced by
        /// the one its records name now where updates are followed - told, as
        /// it counted below DNSSEC -, and refused where they are kept.
        /// </summary>
        [TestCase("follow")]
        [TestCase("keep")]
        public async Task AnUpdateIsFollowed_OrKept(String Updates)
        {

            var reader      = Reader(await NameServer(hostKey1));
            var port        = await Meter(reader, hostKey1);
            var changes     = ChangesOf(reader);
            var connection  = TheMeter(reader, $"{Host}:{port}", new SshFPSettings("any", Updates, true, [ print2 ]));

            Assert.That(connection.SshFPHostKeyPins, Is.EqualTo(new[] { print2 }));

            await reader.Dial(connection);

            if (Updates == "follow")
            {

                await Eventually(() => reader.Connections.CopyOf(connection.Id)!.SshFPHostKeyPins.SequenceEqual([ print1 ]), "Following the update");

                Assert.Multiple(() => {
                    Assert.That(changes,                       Has.Count.EqualTo(1));
                    Assert.That(changes[0].Judgement.Outcome,  Is.EqualTo(SSHFPOutcome.Followed));
                    Assert.That(changes[0].Judgement.Report,   Is.True, "a change that counted below DNSSEC is always told");
                    Assert.That(changes[0].TechInfo,           Is.EqualTo($"SSHFP any {print2} -> {print1}"));
                });

            }

            else
                Assert.Multiple(() => {
                    Assert.That(reader.Connections.CopyOf(connection.Id)!.SshFPHostKeyPins, Is.EqualTo(new[] { print2 }));
                    Assert.That(changes, Is.Empty);
                    Assert.That(reader.Told.Where(told => told.Type == "InvalidCsmsHostKey").Select(told => told.TechInfo),
                                Has.One.Contain(print1).And.Contain("adopted from SSHFP"));
                    Assert.That(reader.Log.Recent(500).Select(entry => entry.Message),
                                Has.Some.Contain("kept as they are"));
                });

        }

        #endregion

        #region AConnectionHeldToNothingButSSHFP_IsDialledOnlyByAName()

        /// <summary>
        /// A connection that pins nothing and does not trust on first use is
        /// dialled where SSHFP records can name its server's key: by a name,
        /// and not by an address, "localhost" or a name under "invalid", nor
        /// where SSHFP is off.
        /// </summary>
        [Test]
        public async Task AConnectionHeldToNothingButSSHFP_IsDialledOnlyByAName()
        {

            var reader = Reader(await NameServer());

            var byName     = await reader.WhyNoLogin(TheMeter(reader, $"{Host}:2222",      null));
            var byAddress  = await reader.WhyNoLogin(TheMeter(reader, "192.0.2.10:2222",   null));
            var local      = await reader.WhyNoLogin(TheMeter(reader, "localhost:2225",    null));
            var invalid    = await reader.WhyNoLogin(TheMeter(reader, "meter.invalid:2226", null));
            var off        = await reader.WhyNoLogin(TheMeter(reader, $"{Host}:2223",      new SshFPSettings("off", null, false, null)));
            var adopted    = await reader.WhyNoLogin(TheMeter(reader, "192.0.2.10:2224",   new SshFPSettings(null, null, true, [ print1 ])));

            Assert.Multiple(() => {
                Assert.That(byName,     Is.Null);
                Assert.That(byAddress,  Does.Contain("no SSHFP records can name one"));
                Assert.That(local,      Does.Contain("no SSHFP records can name one"), "no name server answers for localhost");
                Assert.That(invalid,    Does.Contain("no SSHFP records can name one"), "no name server answers for invalid");
                Assert.That(off,        Does.Contain("no SSHFP records can name one"));
                Assert.That(adopted,    Is.Null, "a key adopted before is pinned");
            });

        }

        #endregion

        #region APasswordIsNeverSentWhereOnlyAnyVouches()

        /// <summary>
        /// A server whose key nothing but records counting at Any names is not
        /// believed where a password may be sent - whoever answered for the
        /// name would get it -, and is where the records count higher or no
        /// password is sent.
        /// </summary>
        [Test]
        public void APasswordIsNeverSentWhereOnlyAnyVouches()
        {

            SshHostKeyTrust Trust(Boolean Password, SSHFPLevel CountsAt)

                => new (Pins:               [],
                        Learned:            null,
                        TrustOnFirstUse:    SshTrustOnFirstUse.HostKey,
                        OnPinMismatch:      SshOnPinMismatch.Accept,
                        PasswordMayBeSent:  Password,
                        Host:               Host,
                        Port:               IPPort.Parse(22),
                        SSHFP:              SSHFPLevel.Any) {
                       SSHFPAnswer = new SSHFPAnswer(Host, [ print1 ], CountsAt, "the name server 192.0.2.53:53 (UDP)", false, "named")
                   };

            var withPassword  = Trust(true,  SSHFPLevel.Any);
            var withKey       = Trust(false, SSHFPLevel.Any);
            var resolver      = Trust(true,  SSHFPLevel.Resolver);

            Assert.Multiple(() => {

                Assert.That(withPassword.Verify(hostKey1.PublicKeyBlob),  Is.False, "a password may be sent");
                Assert.That(withPassword.Refused,                         Is.True);
                Assert.That(withPassword.Learned,                         Is.Null, "nor is it learned on first use");
                Assert.That(withPassword.WhyRefused(),                    Does.Contain("password"));
                Assert.That(withPassword.TakeSSHFPAdoption(),             Is.Null);

                Assert.That(withKey.Verify(hostKey1.PublicKeyBlob),       Is.True,  "no password is sent");
                Assert.That(withKey.HeldBySSHFP,                          Is.True);
                Assert.That(withKey.OnProbation,                          Is.False);
                Assert.That(withKey.TakeSSHFPAdoption()?.AdoptedPins,     Is.EqualTo(new[] { print1 }));
                Assert.That(withKey.AdoptedPins,                          Is.EqualTo(new[] { print1 }));

                Assert.That(resolver.Verify(hostKey1.PublicKeyBlob),      Is.True,  "the records count at Resolver");

            });

        }

        #endregion

        #region ARefusalByRecordsItFollows_IsNotFinal_AndToldOncePerRun()

        /// <summary>
        /// A key the SSHFP rules refuse is no final answer where the records are
        /// followed - they may name it only later, as after a rotated key -,
        /// and is told once per run of refusals of that key rather than at
        /// every attempt; a key believed in between, or another one shown,
        /// starts a new run. Kept records, and a password that would go to a
        /// server only Any vouches for, refuse for good (Achim, 2026-12-11).
        /// </summary>
        [Test]
        public void ARefusalByRecordsItFollows_IsNotFinal_AndToldOncePerRun()
        {

            SshHostKeyTrust Trust(SSHFPUpdates Updates, IReadOnlyList<String> Adopted, IReadOnlyList<String> Named, Boolean Password = false)

                => new (Pins:               [],
                        Learned:            null,
                        TrustOnFirstUse:    SshTrustOnFirstUse.None,
                        OnPinMismatch:      SshOnPinMismatch.Refuse,
                        PasswordMayBeSent:  Password,
                        Host:               Host,
                        Port:               IPPort.Parse(22),
                        SSHFP:              SSHFPLevel.Any,
                        SSHFPUpdates:       Updates,
                        AdoptedPins:        Adopted) {
                       SSHFPAnswer = new SSHFPAnswer(Host, Named, SSHFPLevel.Any, "the name server 192.0.2.53:53 (UDP)", false, "named")
                   };

            var follow      = Trust(SSHFPUpdates.Follow,          [ print2 ], [ print2 ]);
            var report      = Trust(SSHFPUpdates.FollowAndReport, [ print2 ], [ print2 ]);
            var keep        = Trust(SSHFPUpdates.Keep,            [ print2 ], [ print2 ]);
            var first       = Trust(SSHFPUpdates.Follow,          [],         [ print2 ]);
            var firstKept   = Trust(SSHFPUpdates.Keep,            [],         [ print2 ]);
            var password    = Trust(SSHFPUpdates.Follow,          [ print2 ], [ print1 ], Password: true);

            Assert.Multiple(() => {

                Assert.That(follow.Verify(hostKey1.PublicKeyBlob),  Is.False);
                Assert.That(follow.Refused,                         Is.True);
                Assert.That(follow.WaitsForSSHFPRecords,            Is.True);
                Assert.That(follow.RefusalIsFinal,                  Is.False);
                Assert.That(follow.TellsRefusal(),                  Is.True,  "the first refusal of a run is told");
                Assert.That(follow.Verify(hostKey1.PublicKeyBlob),  Is.False);
                Assert.That(follow.TellsRefusal(),                  Is.False, "the same key at the next attempt is not told again");
                Assert.That(follow.Verify(hostKey2.PublicKeyBlob),  Is.True,  "the adopted key");
                Assert.That(follow.WaitsForSSHFPRecords,            Is.False);
                Assert.That(follow.TellsRefusal(),                  Is.False, "nothing refused");
                Assert.That(follow.Verify(hostKey1.PublicKeyBlob),  Is.False);
                Assert.That(follow.TellsRefusal(),                  Is.True,  "a key believed in between starts a new run");

                Assert.That(report.Verify(hostKey1.PublicKeyBlob),  Is.False);
                Assert.That(report.RefusalIsFinal,                  Is.False);

                Assert.That(keep.Verify(hostKey1.PublicKeyBlob),    Is.False);
                Assert.That(keep.WaitsForSSHFPRecords,              Is.False, "kept records refuse for good");
                Assert.That(keep.RefusalIsFinal,                    Is.True);
                Assert.That(keep.TellsRefusal(),                    Is.True);
                Assert.That(keep.TellsRefusal(),                    Is.True,  "a final refusal is told whenever it is asked");

                Assert.That(first.Verify(hostKey1.PublicKeyBlob),   Is.False, "records that name another key, nothing adopted yet");
                Assert.That(first.RefusalIsFinal,                   Is.False);

                Assert.That(firstKept.Verify(hostKey1.PublicKeyBlob), Is.False);
                Assert.That(firstKept.RefusalIsFinal,               Is.True);

                Assert.That(password.Verify(hostKey1.PublicKeyBlob), Is.False, "named, but only at Any, and a password may be sent");
                Assert.That(password.RefusalIsFinal,                Is.True,  "no later record changes that");

            });

        }

        #endregion

        #region AKeyItsRecordsDoNotNameYet_IsTriedAgain_AndFollowedOnceTheyDo(Updates)

        /// <summary>
        /// A server that shows a new key before its records name it - a rotated
        /// key whose records have not reached the name servers yet - is refused,
        /// but not for good where the records are followed: the connection is
        /// tried again, its records looked up again before every attempt, and
        /// the key is followed once they name it; the refusal is told once.
        /// Where they are kept, the refusal is final.
        /// </summary>
        [TestCase("follow")]
        [TestCase("keep")]
        public async Task AKeyItsRecordsDoNotNameYet_IsTriedAgain_AndFollowedOnceTheyDo(String Updates)
        {

            var reader      = Reader(await NameServer(hostKey2));
            var zone        = lastZone!;
            var port        = await Meter(reader, hostKey1);
            var changes     = ChangesOf(reader);
            var connection  = TheMeter(reader, $"{Host}:{port}", new SshFPSettings("any", Updates, true, [ print2 ]), AutoConnect: true);

            await reader.Dial(connection);

            var refused = reader.ConnectionStates.GetValueOrDefault(connection.Id);

            Assert.Multiple(() => {
                Assert.That(refused?.Status,  Is.EqualTo(Updates == "follow" ? ConnectionStatus.Trying : ConnectionStatus.Refused));
                Assert.That(refused?.Said,    Updates == "follow"
                                                  ? Does.Contain("looked up again before it is tried again")
                                                  : Does.Contain("that answer is final"));
                Assert.That(changes,          Is.Empty);
            });

            // The records of the new key reach the name server.
            zone.Remove(DNSServiceName.Parse(Host + "."), DNSResourceRecordTypes.SSHFP);
            zone.Add([ new SSHFP(DomainName.Parse(Host + "."), DNSQueryClasses.IN, TimeSpan.FromMinutes(5), SSHFP_Algorithm.Ed25519, SSHFP_FingerprintType.SHA256, SHA256.HashData(hostKey1.PublicKeyBlob)) ]);

            if (Updates == "follow")
            {

                await Eventually(() => reader.Connections.CopyOf(connection.Id)!.SshFPHostKeyPins.SequenceEqual([ print1 ]), "Following the records once they name the key");

                Assert.Multiple(() => {
                    Assert.That(changes,                       Has.Count.EqualTo(1));
                    Assert.That(changes[0].Judgement.Outcome,  Is.EqualTo(SSHFPOutcome.Followed));
                    Assert.That(changes[0].TechInfo,           Is.EqualTo($"SSHFP any {print2} -> {print1}"));
                    Assert.That(reader.Told.Count(told => told.Type == "InvalidCsmsHostKey"),
                                Is.EqualTo(1), "the refusal is told once, not at every attempt");
                });

            }

            else
            {

                // Longer than the meter's next attempt would be.
                await Task.Delay(WWCPNode.MeterConnectAgainAfter + TimeSpan.FromSeconds(1));

                Assert.Multiple(() => {
                    Assert.That(reader.Connections.CopyOf(connection.Id)!.SshFPHostKeyPins, Is.EqualTo(new[] { print2 }));
                    Assert.That(changes, Is.Empty, "a final refusal is not tried again");
                    Assert.That(reader.ConnectionStates.GetValueOrDefault(connection.Id)?.Status, Is.EqualTo(ConnectionStatus.Refused));
                });

            }

        }

        #endregion

        #region SavesKeepOrForgetTheAdoptedKeys()

        /// <summary>
        /// A save that says nothing of the keys adopted from SSHFP keeps them;
        /// one that says them sets them; and another host or port, or a
        /// connection that is no longer ssh://, forgets them. Changing the
        /// level is a change of how it is connected.
        /// </summary>
        [Test]
        public async Task SavesKeepOrForgetTheAdoptedKeys()
        {

            var reader      = Reader(await NameServer());
            var connection  = TheMeter(reader, $"{Host}:2222", new SshFPSettings(null, null, true, [ print1 ]));

            Boolean Update(String Address, SshFPSettings? SshFP, out String? Error)

                => reader.Connections.TryUpdateConnection(connection.Id,
                                                          I18NString.Create("The meter"),
                                                          URL.Parse($"ssh://station@{Address}"),
                                                          nameof(ConnectionType.EnergyMeter),
                                                          false,
                                                          null,
                                                          null,
                                                          out Error,
                                                          SshFP: SshFP);

            IReadOnlyList<String> Adopted()
                => reader.Connections.CopyOf(connection.Id)!.SshFPHostKeyPins;

            Assert.That(Update($"{Host}:2222", null, out var error), Is.True, error);
            Assert.That(Adopted(), Is.EqualTo(new[] { print1 }), "a save that says nothing of them");

            var revision = reader.Connections.ConnectionRevisionOf(connection.Id);

            Assert.That(Update($"{Host}:2222", new SshFPSettings("resolver", "followAndReport", false, null), out error), Is.True, error);

            Assert.Multiple(() => {
                Assert.That(Adopted(),                                                Is.EqualTo(new[] { print1 }), "a save that says only the level");
                Assert.That(reader.Connections.CopyOf(connection.Id)!.SshFPLevel,    Is.EqualTo(SSHFPLevel.Resolver));
                Assert.That(reader.Connections.CopyOf(connection.Id)!.SshFPUpdates,  Is.EqualTo(SSHFPUpdates.FollowAndReport));
                Assert.That(reader.Connections.ConnectionRevisionOf(connection.Id),  Is.GreaterThan(revision), "another level is another way to connect");
            });

            Assert.That(Update($"{Host}:2222", new SshFPSettings(null, null, true, [ print2 ]), out error), Is.True, error);
            Assert.That(Adopted(), Is.EqualTo(new[] { print2 }), "a save that says them");

            Assert.That(Update($"{Host}:2200", null, out error), Is.True, error);
            Assert.That(Adopted(), Is.Empty, "another port is another server");

            Assert.That(Update($"{Host}:2200", new SshFPSettings(null, null, true, [ print1 ]), out error), Is.True, error);
            Assert.That(Update($"other.example.test:2200", null, out error), Is.True, error);
            Assert.That(Adopted(), Is.Empty, "another host is another server");

            Assert.That(Update($"{Host}:2200", new SshFPSettings(null, null, true, [ "SHA256:nonsense" ]), out error), Is.False);
            Assert.That(error, Does.Contain("sshfpHostKeyPins"));

            Assert.That(Update($"{Host}:2200", new SshFPSettings("sometimes", null, false, null), out error), Is.False);
            Assert.That(error, Does.Contain("sometimes"));

        }

        #endregion

    }

}
