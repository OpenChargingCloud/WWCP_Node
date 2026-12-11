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

using System.Collections.Concurrent;
using System.Threading.Channels;

using Newtonsoft.Json.Linq;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Client;
using org.GraphDefined.Vanaheimr.Hermod.Mail;

using cloud.charging.open.protocols.WWCP.Node.SecureShell;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.TestKit;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// "dns.push": DNS Push Notifications for the logins a node serves names to over SSH
    /// (white paper "DNS Push for OCPP", sections 5 and 7.5) - subscribed in the channel
    /// "dns@open.charging.cloud", watched upwards once for all of them by the node's push
    /// proxy, at most "maxSubscriptions" per login, and every subscription, its end and
    /// every change passed on in the log.
    /// </summary>
    [TestFixture]
    public class DNSPushTests
    {

        #region Data

        private static readonly DNSServiceName  CSMS     = DNSServiceName.Parse("csms.example.test.");
        private static readonly DNSServiceName  NTP      = DNSServiceName.Parse("ntp.example.test.");

        private String                      directory  = "";
        private readonly List<WWCPNode>     nodes      = [];
        private readonly List<String>       said       = [];
        private readonly ISshHostKey        cs001Key   = SshHostKey.GenerateEd25519();
        private readonly ISshHostKey        cs002Key   = SshHostKey.GenerateEd25519();

        private InMemoryDNSZone?            zone;
        private DNSServer?                  nameServer;
        private DNSClient?                  nameServerClient;

        #endregion

        #region (class) Stations

        /// <summary>
        /// The logins of a kind: stations, each with one key and the subsystems its group gives it.
        /// </summary>
        private sealed class Stations(WWCPNode Node) : ISSHSignIns
        {

            public sealed record Login(Byte[] Key, String[] Subsystems);

            public ConcurrentDictionary<String, Login> Logins { get; } = new (StringComparer.Ordinal);

            public String PrincipalKind
                => "station";

            public Boolean Knows(User_Id Username)
                => Logins.ContainsKey(Username.ToString());

            public ValueTask<Boolean> AuthorizePublicKeyAsync(SshPublicKeyAuthRequest Request, CancellationToken CancellationToken = default)
                => ValueTask.FromResult(Logins.TryGetValue(Request.Username.ToString(), out var login) && login.Key.AsSpan().SequenceEqual(Request.PublicKeyBlob));

            public IReadOnlySet<String> SubsystemsFor(User_Id Username)
                => Logins.TryGetValue(Username.ToString(), out var login)
                       ? new HashSet<String>(login.Subsystems.Intersect(Node.SSHSubsystems.Select(subsystem => subsystem.Name)), StringComparer.Ordinal)
                       : new HashSet<String>(StringComparer.Ordinal);

            public IReadOnlyList<String> GroupsOf(User_Id Username)
                => [ "stations" ];

            public String? WhyNoLongerIn(SshSessionInfo Session)
                => Logins.ContainsKey(Session.Username.ToString()) ? null : $"there is no station '{Session.Username}' any more";

        }

        #endregion

        #region (class) Station

        /// <summary>
        /// A station signed in over SSH: its DNS client in the channel, and its push client
        /// on that DNS client.
        /// </summary>
        private sealed class Station(SSHClient SSH, DNSSSHClient DNS, DNSPushClient Push) : IAsyncDisposable
        {

            public SSHClient      SSH   { get; } = SSH;
            public DNSSSHClient   DNS   { get; } = DNS;
            public DNSPushClient  Push  { get; } = Push;

            public async ValueTask DisposeAsync()
            {
                await Push.DisposeAsync();
                await DNS. DisposeAsync();
                await SSH. DisposeAsync();
            }

        }

        /// <summary>
        /// What a subscription was told, one change after the other.
        /// </summary>
        private sealed class Told
        {

            private readonly Channel<DNSPushChanges> changes = Channel.CreateUnbounded<DNSPushChanges>();

            public Task Handler(DNSPushSubscription Subscription, DNSPushChanges Changes)
            {
                changes.Writer.TryWrite(Changes);
                return Task.CompletedTask;
            }

            public async Task<(String[] Added, String[] Removed)> Next(TimeSpan? Within = null)
            {
                var next = await changes.Reader.ReadAsync().AsTask().WaitAsync(Within ?? TimeSpan.FromSeconds(20));
                return (Addresses(next.Added), Addresses(next.Removed));
            }

            private static String[] Addresses(IEnumerable<IDNSResourceRecord> Records)
                => [ .. Records.OfType<A>().Select(record => record.IPv4Address.ToString()).Order(StringComparer.Ordinal) ];

        }

        #endregion

        #region Setup / TearDown

        /// <summary>
        /// A name server of the node's own for every test: it knows "csms.example.test" and
        /// "ntp.example.test", for a second each, so that the push proxy asks again soon.
        /// </summary>
        [SetUp]
        public async Task Setup()
        {

            directory = Path.Combine(Path.GetTempPath(), "node-dns-push-" + Guid.NewGuid().ToString("N")[..12]);
            Directory.CreateDirectory(directory);
            lock (said) said.Clear();

            zone = new InMemoryDNSZone().
                       Add(new SOA(
                               DomainName.        Parse("example.test."),
                               DNSQueryClasses.IN,
                               TimeSpan.          FromHours(1),
                               DomainName.        Parse("ns.example.test."),
                               SimpleEMailAddress.Parse("hostmaster@example.test"),
                               1,
                               TimeSpan.          FromHours(1),
                               TimeSpan.          FromMinutes(15),
                               TimeSpan.          FromDays(7),
                               TimeSpan.          FromSeconds(1)
                           )).
                       Add(AnA(CSMS, "127.0.0.42")).
                       Add(AnA(NTP,  "127.0.0.43"));

            nameServer = new DNSServer(
                             new AuthoritativeDNSRequestHandler(zone),
                             new DNSServerOptions {
                                 UDPUnicastSocket    = new IPSocket(IPv4Address.Localhost, IPPort.Zero),
                                 EnableUDPMulticast  = false,
                                 EnableTCPUnicast    = false
                             }
                         );

            await nameServer.Start();

            nameServerClient = new DNSClient(
                                   IPv4Address.Localhost,
                                   Port:           nameServer.ActiveUDPUnicastSocket!.Value.Port,
                                   QueryTimeout:   TimeSpan.FromSeconds(3),
                                   UseQueryCache:  false
                               );

        }

        [TearDown]
        public async Task TearDown()
        {

            foreach (var node in nodes)
            {
                try { await node.DisposeAsync(); } catch (Exception) { }
            }

            nodes.Clear();

            if (nameServerClient is not null)
                await nameServerClient.DisposeAsync();

            if (nameServer is not null)
                await nameServer.Stop();

            try
            {
                if (Directory.Exists(directory))
                    Directory.Delete(directory, recursive: true);
            }
            catch (Exception)
            { }

        }

        private static A AnA(DNSServiceName Name, String Address)

            => new (Name,
                    DNSQueryClasses.IN,
                    TimeSpan.FromSeconds(1),
                    IPv4Address.Parse(Address));

        #endregion


        #region TheSection_IsReadAndWrittenAsItSays

        [Test]
        public void TheSection_IsReadAndWrittenAsItSays()
        {

            var read = DNSConfiguration.TryParse(JObject.Parse("""
                                                               { "push": { "enabled": true, "maxSubscriptions": 8, "upstream": "poll", "discover": [ "ssh", "tls" ],
                                                                           "zones": { "Example.ORG.": { "user": "lc-0815", "hostKeyPins": [ "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" ] } } } }
                                                               """),
                                                 out var configuration, out var error);

            Assert.That(read, Is.True, error);

            var push = configuration!.Push!;

            Assert.Multiple(() => {

                Assert.That(push.IsEnabled,                                  Is.True);
                Assert.That(push.MaxSubscriptionsInEffect,                   Is.EqualTo(8));
                Assert.That(push.UpstreamInEffect,                           Is.EqualTo(DNSPushUpstream.Poll));
                Assert.That(push.DiscoverInEffect,                           Is.EqualTo(new[] { DNSPushServices.SSH, DNSPushServices.TLS }));
                Assert.That(push.ZoneOf("example.org")?.User?.ToString(),    Is.EqualTo("lc-0815"), "a zone is found whatever its case and its dot");
                Assert.That(push.ZoneOf("EXAMPLE.org.")?.Pins,               Has.Count.EqualTo(1));
                Assert.That(push.ZoneOf("example.net"),                      Is.Null);
                Assert.That(configuration.ToJSON()["push"]!.ToString(Newtonsoft.Json.Formatting.None),
                            Is.EqualTo("""{"enabled":true,"maxSubscriptions":8,"upstream":"poll","discover":["ssh","tls"],"zones":{"example.org":{"user":"lc-0815","hostKeyPins":["SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"]}}}"""));

                // Where the file says nothing.
                var nothing = new DNSPushConfiguration();
                Assert.That(nothing.IsEnabled,                               Is.False);
                Assert.That(nothing.MaxSubscriptionsInEffect,                Is.EqualTo(32));
                Assert.That(nothing.UpstreamInEffect,                        Is.EqualTo(DNSPushUpstream.Subscribe));
                Assert.That(nothing.DiscoverInEffect,                        Is.Empty);

            });

            String? Refused(String Push)
                => DNSConfiguration.TryParse(JObject.Parse($$"""{ "push": {{Push}} }"""), out _, out var why) ? null : why;

            Assert.Multiple(() => {
                Assert.That(Refused("""true"""),                                                          Does.Contain("'dns.push' must be an object"));
                Assert.That(Refused("""{ "maxSubscriptions": 0 }"""),                                     Does.Contain("dns.push.maxSubscriptions"));
                Assert.That(Refused("""{ "upstream": "sometimes" }"""),                                   Does.Contain("'dns.push.upstream': 'sometimes'"));
                Assert.That(Refused("""{ "discover": [ "https" ] }"""),                                   Does.Contain("'https' is neither"));
                Assert.That(Refused("""{ "discover": [ "tls", "TLS" ] }"""),                              Does.Contain("names \"tls\" twice"));
                Assert.That(Refused("""{ "zones": { "example.org": { "hostKeyPins": [ "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" ] } } }"""), Does.Contain(".user' is missing"));
                Assert.That(Refused("""{ "zones": { "example.org": { "user": "lc", "port": 2222 } } }"""), Does.Contain("is its SRV record's"));
                Assert.That(Refused("""{ "zones": { "example.org": { "connection": "shared" } } }"""),    Does.Contain("no SSH peer"));
                Assert.That(Refused("""{ "zones": { "example.org": { "user": "lc", "onMismatch": "accept" } } }"""), Does.Contain("must be \"refuse\""));
                Assert.That(Refused("""{ "zones": { "example.org": { "user": "lc", "sshfp": "any" } } }"""),         Does.Contain("must be \"dnssec\" or \"off\""));
                Assert.That(Refused("""{ "zones": { "example.org": { "user": "lc" }, "EXAMPLE.org": { "user": "lc" } } }"""), Does.Contain("twice"));
                Assert.That(Refused("""{ "zones": { "no zone/at all": { "user": "lc" } } }"""),          Does.Contain("is no zone name"));
            });

        }

        #endregion

        #region WithoutTheSection_ASubscriptionIsNotSupported

        [Test]
        [CancelAfter(60000)]
        public async Task WithoutTheSection_ASubscriptionIsNotSupported(CancellationToken CancellationToken)
        {

            var node = await Started(DNSSection: "");

            await using var cs001 = await SignIn(node, "cs001", cs001Key);

            var subscription = await cs001.Push.SubscribeAsync(CSMS, DNSResourceRecordTypes.A, CancellationToken: CancellationToken);

            Assert.Multiple(() => {
                Assert.That(node.ServesNamesToSSHLogins,                                 Is.True);
                Assert.That(node.ServesDNSPushToSSHLogins,                               Is.False);
                Assert.That(node.DNSPushProxy,                                           Is.Null);
                Assert.That(subscription.State,                                          Is.EqualTo(DNSPushSubscriptionStates.Waiting));
                Assert.That(subscription.ResponseCode,                                   Is.EqualTo(DNSResponseCodes.DSOTypeNotImplemented));
                Assert.That(node.SSHConfigurationJSON()["dns"]!["push"]!["served"]!.Value<Boolean>(), Is.False);
            });

        }

        #endregion

        #region AStation_IsPushedAChange_TheNodeFoundUpstream

        [Test]
        [CancelAfter(90000)]
        public async Task AStation_IsPushedAChange_TheNodeFoundUpstream(CancellationToken CancellationToken)
        {

            var node = await Started(DNSSection: """ "push": { "enabled": true } """);

            await using var cs001 = await SignIn(node, "cs001", cs001Key);
            await using var cs002 = await SignIn(node, "cs002", cs002Key);

            var told001  = new Told();
            var told002  = new Told();

            var one      = await cs001.Push.SubscribeAsync(CSMS, DNSResourceRecordTypes.A, OnChanges: told001.Handler, CancellationToken: CancellationToken);
            var two      = await cs002.Push.SubscribeAsync(CSMS, DNSResourceRecordTypes.A, OnChanges: told002.Handler, CancellationToken: CancellationToken);

            Assert.That(one.State,                       Is.EqualTo(DNSPushSubscriptionStates.Subscribed), $"{one.ResponseCode}");
            Assert.That(two.State,                       Is.EqualTo(DNSPushSubscriptionStates.Subscribed), $"{two.ResponseCode}");
            Assert.That((await told001.Next()).Added,    Is.EqualTo(new[] { "127.0.0.42" }));
            Assert.That((await told002.Next()).Added,    Is.EqualTo(new[] { "127.0.0.42" }));

            // Changed upstream: the proxy asks again at the end of the TTL, and pushes it on.
            zone!.Add(AnA(CSMS, "127.0.0.45"));

            Assert.That((await told001.Next()).Added,    Is.EqualTo(new[] { "127.0.0.45" }), "pushed on to the first station");
            Assert.That((await told002.Next()).Added,    Is.EqualTo(new[] { "127.0.0.45" }), "pushed on to the second station");

            var json = node.SSHConfigurationJSON()["dns"]!["push"]!;

            Assert.Multiple(() => {
                Assert.That(node.ServesDNSPushToSSHLogins,                         Is.True);
                Assert.That(node.DNSPushProxy!.Names,                              Is.EqualTo(1), "one watch upstream for both stations");
                Assert.That(node.DNSPushSubscriptionsOf("cs001"),                  Is.EqualTo(1));
                Assert.That(json["served"]!.Value<Boolean>(),                      Is.True);
                Assert.That(json["maxSubscriptions"]!.Value<Int32>(),              Is.EqualTo(32));
                Assert.That(json["upstream"]!.Value<String>(),                     Is.EqualTo("subscribe"));
                Assert.That(json["watchedUpstream"]!.Value<Int32>(),               Is.EqualTo(1));
                Assert.That(Said("They may subscribe to names there (DNS Push), at most 32 per login"), Is.True, "the log does not say push is served");
                Assert.That(Said("DNS Push: 'cs001' subscribed to csms.example.test A."),               Is.True, "the subscription is not logged");
                Assert.That(Said("DNS Push: 'cs002' subscribed to csms.example.test A."),               Is.True, "the subscription is not logged");
            });

            await Eventually(() => Said("DNS Push: csms.example.test A changed upstream (1 added, 0 removed), pushed to 2 subscriber(s)."),
                             "the change passed on is not logged with the two stations it reached");

            // Its connection ends without an UNSUBSCRIBE, and its subscription with it.
            await cs002.SSH.DisposeAsync();

            await Eventually(() => Said("DNS Push: the subscription of 'cs002' to csms.example.test A ended: its session ended."),
                             "the end of the subscription is not logged");

            await one.DisposeAsync();

            await Eventually(() => Said("DNS Push: the subscription of 'cs001' to csms.example.test A ended: unsubscribed."),
                             "the UNSUBSCRIBE is not logged");

            Assert.That(node.DNSPushSubscriptionsOf("cs001"), Is.EqualTo(0));

        }

        #endregion

        #region ALogin_IsRefusedBeyondItsMaxSubscriptions

        [Test]
        [CancelAfter(60000)]
        public async Task ALogin_IsRefusedBeyondItsMaxSubscriptions_OverAllItsConnections(CancellationToken CancellationToken)
        {

            var node = await Started(DNSSection: """ "push": { "enabled": true, "maxSubscriptions": 1 } """);

            await using var first   = await SignIn(node, "cs001", cs001Key);
            await using var second  = await SignIn(node, "cs001", cs001Key);
            await using var other   = await SignIn(node, "cs002", cs002Key);

            var taken    = await first. Push.SubscribeAsync(CSMS, DNSResourceRecordTypes.A, CancellationToken: CancellationToken);
            var refused  = await second.Push.SubscribeAsync(NTP,  DNSResourceRecordTypes.A, CancellationToken: CancellationToken);
            var theirs   = await other. Push.SubscribeAsync(NTP,  DNSResourceRecordTypes.A, CancellationToken: CancellationToken);

            Assert.Multiple(() => {
                Assert.That(taken.  State,                         Is.EqualTo(DNSPushSubscriptionStates.Subscribed));
                Assert.That(refused.State,                         Is.EqualTo(DNSPushSubscriptionStates.Waiting), "a second subscription of the same login, over another connection");
                Assert.That(refused.ResponseCode,                  Is.EqualTo(DNSResponseCodes.Refused));
                Assert.That(theirs. State,                         Is.EqualTo(DNSPushSubscriptionStates.Subscribed), "another login has a limit of its own");
                Assert.That(node.DNSPushSubscriptionsOf("cs001"),  Is.EqualTo(1));
            });

            await Eventually(() => Said("DNS Push: 'cs001' subscribed to ntp.example.test A, refused (Refused): it holds 1 subscription(s), as many as it may."),
                             "the refusal is not logged");

        }

        #endregion

        #region UpstreamNone_PushesNothingOutsideAZoneOfTheNodesOwn

        [Test]
        [CancelAfter(60000)]
        public async Task UpstreamNone_PushesNothingOutsideAZoneOfTheNodesOwn(CancellationToken CancellationToken)
        {

            var node = await Started(DNSSection: """ "push": { "enabled": true, "upstream": "none" } """);

            await using var cs001 = await SignIn(node, "cs001", cs001Key);

            var subscription = await cs001.Push.SubscribeAsync(CSMS, DNSResourceRecordTypes.A, CancellationToken: CancellationToken);

            Assert.Multiple(() => {
                Assert.That(node.ServesDNSPushToSSHLogins,  Is.True);
                Assert.That(node.DNSPushProxy,              Is.Null, "nothing is watched upwards");
                Assert.That(subscription.State,             Is.EqualTo(DNSPushSubscriptionStates.Waiting));
                Assert.That(subscription.ResponseCode,      Is.EqualTo(DNSResponseCodes.Refused));
                Assert.That(Said("but nothing outside a zone of this node's own is pushed (dns.push.upstream: none)"), Is.True);
            });

        }

        #endregion

        #region SwitchedOnAndOffWhileRunning_SavedAndInEffect

        [Test]
        [CancelAfter(90000)]
        public async Task SwitchedOnAndOffWhileRunning_SavedAndInEffect(CancellationToken CancellationToken)
        {

            var node = await Started(DNSSection: "");

            Assert.That(node.ServesDNSPushToSSHLogins, Is.False);

            Assert.That(node.TryUpdateDNSConfiguration(JObject.Parse("""{ "push": { "enabled": true, "maxSubscriptions": 4 } }"""), out var error), Is.True, error);

            await Eventually(() => node.ServesDNSPushToSSHLogins, "push is not served after it was switched on");

            var saved = JObject.Parse(File.ReadAllText(ConfigPath))["dns"]!["push"]!;

            await using var cs001 = await SignIn(node, "cs001", cs001Key);

            var subscription = await cs001.Push.SubscribeAsync(CSMS, DNSResourceRecordTypes.A, CancellationToken: CancellationToken);
            Assert.That(subscription.State, Is.EqualTo(DNSPushSubscriptionStates.Subscribed), $"{subscription.ResponseCode}");

            Assert.That(node.TryUpdateDNSConfiguration(JObject.Parse("""{ "push": { "enabled": false } }"""), out error), Is.True, error);

            await Eventually(() => !node.ServesDNSPushToSSHLogins && node.ServesNamesToSSHLogins, "push is still served after it was switched off");

            // The subscription is not left with a server that no longer serves it: its session is
            // ended with a Retry Delay, and the new channel does not take it again.
            await Eventually(() => subscription.State == DNSPushSubscriptionStates.Waiting, "the station still believes it is subscribed");
            await Eventually(() => subscription.ResponseCode == DNSResponseCodes.DSOTypeNotImplemented, "the station did not ask the new server", Within: TimeSpan.FromSeconds(30));
            await Eventually(() => Said("DNS Push: the subscription of 'cs001' to csms.example.test A ended: its session ended."), "the end is not logged");

            // And the channel itself answers on as before.
            var answer = await cs001.DNS.Query<A>(DomainName.Parse("csms.example.test."), ForceUpdate: true, CancellationToken: CancellationToken);
            Assert.That(answer.FilteredAnswers.Single().IPv4Address, Is.EqualTo(IPv4Address.Parse("127.0.0.42")));

            Assert.Multiple(() => {
                Assert.That(saved["enabled"]!.Value<Boolean>(),           Is.True);
                Assert.That(saved["maxSubscriptions"]!.Value<Int32>(),    Is.EqualTo(4));
                // Only "enabled" was sent: the rest stays, in the file and in effect.
                Assert.That(JObject.Parse(File.ReadAllText(ConfigPath))["dns"]!["push"]!["maxSubscriptions"]!.Value<Int32>(), Is.EqualTo(4));
                Assert.That(node.DNSPush.MaxSubscriptionsInEffect,        Is.EqualTo(4));
                Assert.That(node.DNSConfigurationJSON()["push"]!["enabled"]!.Value<Boolean>(), Is.False);
                Assert.That(node.DNSPushProxy,                            Is.Null, "the proxy outlived push");
                Assert.That(node.DNSPushWatcher,                          Is.Null, "the watcher outlived push");
                Assert.That(Said("serving DNS Push to the SSH logins"),   Is.True);
                Assert.That(Said("serving no DNS Push"),                  Is.True);
            });

        }

        #endregion


        #region (private) Started(DNSSection, ...) / SignIn(...) / helpers

        private String ConfigPath
            => Path.Combine(directory, WWCPConfigFile.DefaultFileName);

        /// <summary>
        /// A node with SSH and "ssh.dns" on, the given text as its "dns" section, and the
        /// stations cs001 and cs002, both with the channel "dns@open.charging.cloud".
        /// </summary>
        private async Task<WWCPNode> Started(String DNSSection)
        {

            var node = await TestPorts.StartedOnFreshPorts(() => {

                File.WriteAllText(ConfigPath,
                                  $$"""
                                  {
                                    "nts":   { "groups": { "legal": { "enabled": false } } },
                                    "dns":   { {{DNSSection}} },
                                    "ssh":   { "enabled": true, "port": {{TestPorts.Free()}}, "dns": { "enabled": true } }
                                  }
                                  """);

                var made = new WWCPNode(HTTPPort:          TestPorts.Free(),
                                        AccountsPath:      Path.Combine(directory, "accounts"),
                                        ConfigFile:        new WWCPConfigFile(ConfigPath),
                                        CertificatesPath:  Path.Combine(directory, "certificates"),
                                        DNSClient:         nameServerClient,
                                        LogToConsole:      false,
                                        BridgeDebugLog:    false);

                made.Log.OnLogged += entry => { lock (said) said.Add(entry.Message); };

                var stations = new Stations(made);
                stations.Logins["cs001"] = new Stations.Login(cs001Key.PublicKeyBlob, [ DNSServer.SSHSubsystemName ]);
                stations.Logins["cs002"] = new Stations.Login(cs002Key.PublicKeyBlob, [ DNSServer.SSHSubsystemName ]);
                made.AddSSHSignIns(stations);

                nodes.Add(made);

                return made;

            });

            return node;

        }

        /// <summary>
        /// A station signed in as the given login, with a DNS client and a push client in the
        /// channel "dns@open.charging.cloud".
        /// </summary>
        private static async Task<Station> SignIn(WWCPNode     Node,
                                                  String       Username,
                                                  ISshHostKey  Key)
        {

            var ssh  = await SSHClient.Connect("127.0.0.1",
                                               Node.SSHPort!.Value,
                                               new SSHClientOptions {
                                                   Username       = User_Id.Parse(Username),
                                                   VerifyHostKey  = blob => Node.SSHHostKey == $"ssh-ed25519 {SshFingerprint.Sha256(blob)}",
                                                   Credentials    = [ Key ]
                                               });

            var dns  = new DNSSSHClient(_ => ValueTask.FromResult(ssh), QueryTimeout: TimeSpan.FromSeconds(10));

            return new Station(ssh, dns, new DNSPushClient(dns));

        }

        private Boolean Said(String What)
        {
            lock (said)
                return said.Any(line => line.Contains(What, StringComparison.Ordinal));
        }

        private async Task Eventually(Func<Boolean> Condition, String Because, TimeSpan? Within = null)
        {

            var until = DateTime.UtcNow + (Within ?? TimeSpan.FromSeconds(20));

            while (!Condition())
            {

                if (DateTime.UtcNow > until)
                {
                    lock (said)
                        Assert.Fail($"{Because}. The log said:\n{String.Join("\n", said.Where(line => line.Contains("DNS", StringComparison.Ordinal)))}");
                }

                await Task.Delay(50);

            }

        }

        #endregion

    }

}
