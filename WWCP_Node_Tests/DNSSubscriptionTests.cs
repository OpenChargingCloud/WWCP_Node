/*
 * Copyright (c) 2014-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

using Newtonsoft.Json.Linq;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Server;

using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.TestKit;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// DNS Push for the names a node dials (white paper "DNS Push for OCPP", sections 6.1
    /// and 7.1 to 7.3): "push" and "pushPort" of an entry of "dns.servers", "dns.pushNames"
    /// and "dns.pushMoveSpread" - subscribed at those name servers alone, what each answered
    /// as its PushStatus, how many subscriptions the node holds there, and a refusal told
    /// once per name server and name.
    /// </summary>
    [TestFixture]
    public class DNSSubscriptionTests
    {

        #region Data

        private static readonly ISshHostKey     hostKey  = SshHostKey.GenerateEd25519();
        private static readonly ISshHostKey     nodeKey  = SshHostKey.GenerateEd25519();
        private static readonly String          print    = SshFingerprint.Sha256(hostKey.PublicKeyBlob);
        private static readonly DNSServiceName  Host00   = DNSServiceName.Parse("host00.example.org.");

        private String                          directory  = "";
        private readonly List<IAsyncDisposable> disposing  = [];

        #endregion

        #region Setup / TearDown

        [SetUp]
        public void Setup()
        {
            directory = Path.Combine(Path.GetTempPath(), "node-dns-sub-" + Guid.NewGuid().ToString("N")[..12]);
            Directory.CreateDirectory(directory);
        }

        [TearDown]
        public async Task TearDown()
        {

            // The nodes first, then the servers they asked.
            foreach (var disposable in Enumerable.Reverse(disposing))
            {
                try { await disposable.DisposeAsync(); } catch (Exception) { }
            }

            disposing.Clear();

            try
            {
                if (Directory.Exists(directory))
                    Directory.Delete(directory, recursive: true);
            }
            catch (Exception)
            { }

        }

        #endregion


        #region TheSettings_AreReadAndWrittenAsTheySay

        [Test]
        public void TheSettings_AreReadAndWrittenAsTheySay()
        {

            var read = DNSConfiguration.TryParse(JObject.Parse($$"""
                                                                 { "servers": [ { "address": "192.0.2.53", "transport": "TLS", "push": true, "pushPort": 853 },
                                                                                { "address": "192.0.2.54", "transport": "SSH", "push": true, "ssh": { "hostKeyPins": [ "{{print}}" ] } },
                                                                                { "address": "192.0.2.55", "transport": "TLS" },
                                                                                { "address": "192.0.2.56", "push": false } ],
                                                                   "pushNames": [ "_ntske._tcp.Time.Example.ORG./srv", "csms.example.org/HTTPS" ],
                                                                   "pushMoveSpread": 120 }
                                                                 """),
                                                 out var configuration, out var error);

            Assert.That(read, Is.True, error);

            var servers = configuration!.Servers!;

            Assert.Multiple(() => {

                Assert.That(configuration.PushAt![servers[0]],                     Is.EqualTo(new DNSServerPush(true, IPPort.Parse(853))));
                Assert.That(configuration.PushAt [servers[1]].IsOn,                Is.True);
                Assert.That(configuration.PushAt [servers[1]].PushPortInEffect,    Is.EqualTo(IPPort.Parse(5352)), "5352 where an entry does not say");
                Assert.That(configuration.PushAt. ContainsKey(servers[2]),         Is.False, "an entry that says nothing");
                Assert.That(configuration.PushAt [servers[3]].IsOn,                Is.False, "\"push\": false is allowed over any transport");
                Assert.That(configuration.PushNames!.Select(name => name.ToString()),
                            Is.EqualTo(new[] { "_ntske._tcp.Time.Example.ORG/SRV", "csms.example.org/HTTPS" }));
                Assert.That(configuration.PushMoveSpread,                          Is.EqualTo(TimeSpan.FromSeconds(120)));

                var written = configuration.ToJSON();

                Assert.That(written["servers"]![0]!["push"]!.Value<Boolean>(),     Is.True);
                Assert.That(written["servers"]![0]!["pushPort"]!.Value<Int32>(),   Is.EqualTo(853));
                Assert.That(written["servers"]![2]!["push"],                       Is.Null);
                Assert.That(written["pushNames"]!.ToString(Newtonsoft.Json.Formatting.None),
                            Is.EqualTo("""["_ntske._tcp.Time.Example.ORG/SRV","csms.example.org/HTTPS"]"""));
                Assert.That(written["pushMoveSpread"]!.Value<Int32>(),             Is.EqualTo(120));

                Assert.That(DNSConfiguration.TryParse(written, out var again, out var whyNot), Is.True, whyNot);
                Assert.That(again!.PushAt![again.Servers![0]],                     Is.EqualTo(configuration.PushAt[servers[0]]), "read back as written");

                // The same name, whatever its case and its root's dot.
                Assert.That(new DNSPushName(DNSServiceName.Parse("CSMS.example.org."), DNSResourceRecordTypes.HTTPS),
                            Is.EqualTo(configuration.PushNames![1]));

            });

            String? Refused(String Section)
                => DNSConfiguration.TryParse(JObject.Parse($$"""{ {{Section}} }"""), out _, out var why) ? null : why;

            var seventeen = String.Join(", ", Enumerable.Range(0, 17).Select(i => $"\"host{i}.example.org/A\""));

            Assert.Multiple(() => {
                Assert.That(Refused("""   "servers": [ { "address": "192.0.2.53", "push": true } ]   """),                         Does.Contain("'dns.servers[0].push'").And.Contain("over UDP"));
                Assert.That(Refused("""   "servers": [ { "address": "192.0.2.53", "transport": "HTTPS", "push": true } ]   """),    Does.Contain("over HTTPS"));
                Assert.That(Refused($$"""   "servers": [ { "address": "192.0.2.53", "transport": "SSH", "pushPort": 5352, "ssh": { "hostKeyPins": [ "{{print}}" ] } } ]   """),
                                                                                                                                       Does.Contain("'dns.servers[0].pushPort'").And.Contain("over TLS"));
                Assert.That(Refused("""   "servers": [ { "address": "192.0.2.53", "transport": "TLS", "pushPort": 0 } ]   """),      Does.Contain("pushPort"));
                Assert.That(Refused("""   "servers": [ { "address": "192.0.2.53", "transport": "TLS", "push": "yes" } ]   """),     Does.Contain("must be true or false"));
                Assert.That(Refused("""   "pushNames": [ "csms.example.org" ]   """),                                               Does.Contain("is not a name and a record type"));
                Assert.That(Refused("""   "pushNames": [ "csms.example.org/ANY" ]   """),                                           Does.Contain("a type of a query"));
                Assert.That(Refused("""   "pushNames": [ "csms.example.org/AXFR" ]   """),                                          Does.Contain("a type of a query"));
                Assert.That(Refused("""   "pushNames": [ "csms.example.org/NOPE" ]   """),                                          Does.Contain("is no record type"));
                Assert.That(Refused("""   "pushNames": [ "csms.example.org/255" ]   """),                                           Does.Contain("is no record type"));
                Assert.That(Refused("""   "pushNames": [ "csms.example.org/A", "CSMS.example.org./a" ]   """),                      Does.Contain("twice"));
                Assert.That(Refused($$"""   "pushNames": [ {{seventeen}} ]   """),                                                   Does.Contain("dns.pushNames"));
                Assert.That(Refused("""   "pushMoveSpread": 86401   """),                                                           Does.Contain("dns.pushMoveSpread"));
            });

        }

        #endregion

        #region ANameServerWithPush_IsSubscribedAt_AndAChangeAnswersAtOnce

        /// <summary>
        /// A name server over SSH whose entry says "push": true is subscribed at for the
        /// names of "dns.pushNames": PushStatus Subscribed, one subscription there, and a
        /// change of the zone answers the node's DNS client at once, long before the TTL
        /// of what it had would run out.
        /// </summary>
        [Test]
        [CancelAfter(60000)]
        public async Task ANameServerWithPush_IsSubscribedAt_AndAChangeAnswersAtOnce(CancellationToken CancellationToken)
        {

            var (zone, port) = await NameServer();

            var node   = await Node($$""" { "address": "127.0.0.1", "port": {{port}}, "transport": "SSH", "push": true, "ssh": { "hostKeyPins": [ "{{print}}" ] } } """,
                                    """ , "pushNames": [ "host00.example.org/A" ] """, CancellationToken: CancellationToken);

            var server = node.DNSServers[0];

            await Eventually(() => node.DNSPushStatusOf(server) == DNSPushStatus.Subscribed, "the subscription at the name server over SSH", CancellationToken);

            Assert.That(await Addresses(node, CancellationToken), Is.EqualTo(new[] { "192.0.2.100" }));

            Assert.Multiple(() => {
                Assert.That(node.DNSPushSubscriptionsAt(server),                         Is.EqualTo(1));
                Assert.That(node.DNSSubscribedNames.Select(name => name.ToString()),     Is.EqualTo(new[] { "host00.example.org/A" }));
                Assert.That(TheServer(node)["push"]!.Value<Boolean>(),                   Is.True);
                Assert.That(TheServer(node)["pushStatus"]!.Value<String>(),              Is.EqualTo("Subscribed"));
                Assert.That(TheServer(node)["pushSubscriptions"]!.Value<Int32>(),        Is.EqualTo(1));
                Assert.That(node.DNSConfigurationJSON()["pushSubscribed"]![0]!.Value<String>(), Is.EqualTo("host00.example.org/A"));
                Assert.That(node.DNSConfigurationJSON()["settings"]!["pushMoveSpread"]!.Value<Int32>(),      Is.EqualTo(600), "the default");
            });

            zone.Set(new A(Host00, DNSQueryClasses.IN, TimeSpan.FromSeconds(300), IPv4Address.Parse("192.0.2.200")));

            // Its TTL is 300 s: only a push makes the client answer otherwise within these seconds.
            await Eventually(() => Addresses(node, CancellationToken).Result.SequenceEqual([ "192.0.2.200" ]), "the pushed change answering the node's DNS client", CancellationToken);

        }

        #endregion

        #region WithoutPush_NothingIsSubscribed

        /// <summary>
        /// An entry that does not say "push": true is not subscribed at, whatever
        /// "dns.pushNames" says: PushStatus Off, and the names left to their TTL.
        /// </summary>
        [Test]
        [CancelAfter(60000)]
        public async Task WithoutPush_NothingIsSubscribed(CancellationToken CancellationToken)
        {

            var (_, port) = await NameServer();

            var node   = await Node($$""" { "address": "127.0.0.1", "port": {{port}}, "transport": "SSH", "ssh": { "hostKeyPins": [ "{{print}}" ] } } """,
                                    """ , "pushNames": [ "host00.example.org/A" ] """, CancellationToken: CancellationToken);

            var server = node.DNSServers[0];

            Assert.That(await Addresses(node, CancellationToken), Is.EqualTo(new[] { "192.0.2.100" }), "asked as before");

            await Task.Delay(500, CancellationToken);

            Assert.Multiple(() => {
                Assert.That(node.DNSPushStatusOf(server),                          Is.EqualTo(DNSPushStatus.Off));
                Assert.That(node.DNSPushSubscriptionsAt(server),                   Is.Zero);
                Assert.That(node.DNSSubscribedNames,                               Is.Empty);
                Assert.That(TheServer(node)["push"],                               Is.Null);
                Assert.That(TheServer(node)["pushStatus"]!.Value<String>(),        Is.EqualTo("Off"));
            });

        }

        #endregion

        #region ANameOutsideTheZone_IsRefused_AndToldOnce

        /// <summary>
        /// A name server that refuses a subscription - here NOTAUTH for a name outside
        /// its zone - is PushStatus Refused, and the refusal is told once per name
        /// server and name (DNSPushRefused), however often the node tries again.
        /// </summary>
        [Test]
        [CancelAfter(60000)]
        public async Task ANameOutsideTheZone_IsRefused_AndToldOnce(CancellationToken CancellationToken)
        {

            var (_, port) = await NameServer();

            var node    = await Node($$""" { "address": "127.0.0.1", "port": {{port}}, "transport": "SSH", "push": true, "ssh": { "hostKeyPins": [ "{{print}}" ] } } """, CancellationToken: CancellationToken);

            var server  = node.DNSServers[0];
            var refused = new List<(DNSServerConfig Server, DNSPushName Name, DNSResponseCodes? Code)>();

            node.OnDNSPushRefused += (nameServer, name, code) => {
                lock (refused)
                    refused.Add((nameServer, name, code));
            };

            Assert.That(node.TryUpdateDNSConfiguration(JObject.Parse("""{ "pushNames": [ "host00.example.net/A" ] }"""), out var error, out _), Is.True, error);

            await Eventually(() => node.DNSPushStatusOf(server) == DNSPushStatus.Refused, "the refusal of the name server", CancellationToken);

            // Asked again, after a change of the section: no second refusal told.
            Assert.That(node.TryUpdateDNSConfiguration(JObject.Parse("""{ "queryTimeoutSeconds": 4 }"""), out error, out _), Is.True, error);
            await Task.Delay(1500, CancellationToken);

            lock (refused)
                Assert.Multiple(() => {
                    Assert.That(refused,                          Has.Count.EqualTo(1));
                    Assert.That(refused[0].Server,                Is.EqualTo(server));
                    Assert.That(refused[0].Name.ToString(),       Is.EqualTo("host00.example.net/A"));
                    Assert.That(refused[0].Code,                  Is.EqualTo(DNSResponseCodes.NotAuthorized));
                });

        }

        #endregion

        #region ASaveWithoutPush_KeepsIt_AndPushFalse_EndsTheSubscriptions

        /// <summary>
        /// A page or a tool that sends a name server without "push" and "pushPort" keeps
        /// what it said, in the file and in effect; "push": false ends the subscriptions
        /// there.
        /// </summary>
        [Test]
        [CancelAfter(60000)]
        public async Task ASaveWithoutPush_KeepsIt_AndPushFalse_EndsTheSubscriptions(CancellationToken CancellationToken)
        {

            var (_, port) = await NameServer();

            var entry  = $$""" "address": "127.0.0.1", "port": {{port}}, "transport": "SSH", "ssh": { "hostKeyPins": [ "{{print}}" ] } """;
            var node   = await Node($$""" { {{entry}}, "push": true } """,
                                    """ , "pushNames": [ "host00.example.org/A" ] """, CancellationToken: CancellationToken);

            var server = node.DNSServers[0];

            await Eventually(() => node.DNSPushSubscriptionsAt(server) == 1, "the subscription", CancellationToken);

            Assert.That(node.TryUpdateDNSConfiguration(JObject.Parse($$""" { "servers": [ { {{entry}} } ] } """), out var error, out _), Is.True, error);

            Assert.Multiple(() => {
                Assert.That(node.DNSPushOf(server)?.IsOn,                         Is.True, "kept in effect");
                Assert.That(FileSection()["servers"]![0]!["push"]!.Value<Boolean>(), Is.True, "kept in the file");
            });

            Assert.That(node.TryUpdateDNSConfiguration(JObject.Parse($$""" { "servers": [ { {{entry}}, "push": false } ] } """), out error, out _), Is.True, error);

            await Eventually(() => node.DNSPushSubscriptionsAt(server) == 0, "the end of the subscription", CancellationToken);

            Assert.Multiple(() => {
                Assert.That(node.DNSPushStatusOf(server),                         Is.EqualTo(DNSPushStatus.Off));
                Assert.That(node.DNSSubscribedNames,                              Is.Empty, "no name server left that takes subscriptions");
                Assert.That(FileSection()["servers"]![0]!["push"]!.Value<Boolean>(), Is.False);
            });

        }

        #endregion


        #region WithThePushProxy_TheNodesOwnNames_AreWatchedThroughIt

        /// <summary>
        /// A node that serves DNS Push to its SSH logins has the DNS client's watcher in its
        /// push proxy: its own names - subscribed at once, before it started - go through
        /// the proxy from its start, and on a watcher of its own again once the logins are
        /// served no names any more.
        /// </summary>
        [Test]
        [CancelAfter(60000)]
        public async Task WithThePushProxy_TheNodesOwnNames_AreWatchedThroughIt(CancellationToken CancellationToken)
        {

            var (zone, port) = await NameServer();

            var node = await TestPorts.StartedOnFreshPorts(() => {

                File.WriteAllText(ConfigPath,
                                  $$"""
                                  {
                                    "nts":  { "groups": { "legal": { "enabled": false } } },
                                    "dns":  { "servers": [ { "address": "127.0.0.1", "port": {{port}}, "transport": "SSH", "push": true, "ssh": { "hostKeyPins": [ "{{print}}" ] } } ],
                                              "queryTimeoutSeconds": 5, "maxRetries": 0, "pushNames": [ "host00.example.org/A" ], "push": { "enabled": true } },
                                    "ssh":  { "enabled": true, "port": {{TestPorts.Free()}}, "dns": { "enabled": true } }
                                  }
                                  """);

                Directory.CreateDirectory(Path.Combine(directory, WWCPNode.DefaultSSHDirectory));

                SshKeyGenerator.WriteKeyPairAsync(nodeKey, Path.Combine(directory, WWCPNode.DefaultSSHDirectory, WWCPNode.DNSSSHClientKeyFileName)).GetAwaiter().GetResult();

                var made = new WWCPNode(HTTPPort:          TestPorts.Free(),
                                        AccountsPath:      Path.Combine(directory, "accounts"),
                                        ConfigFile:        new WWCPConfigFile(ConfigPath),
                                        CertificatesPath:  Path.Combine(directory, "certificates"),
                                        LogToConsole:      false,
                                        BridgeDebugLog:    false);

                disposing.Add(made);

                return made;

            }, CancellationToken);

            var server = node.DNSServers[0];

            Assert.That(node.DNSPushProxy, Is.Not.Null, "the push proxy of the SSH logins");

            // Its status may still be the answer to its own watcher before the start: the
            // subscription of the proxy's is what tells.
            await Eventually(() => node.DNSPushProxy!.Names == 1 && node.DNSPushSubscriptionsAt(server) == 1,
                             "the node's own name watched through the push proxy", CancellationToken);

            Assert.That(node.DNSPushStatusOf(server), Is.EqualTo(DNSPushStatus.Subscribed));

            zone.Set(new A(Host00, DNSQueryClasses.IN, TimeSpan.FromSeconds(300), IPv4Address.Parse("192.0.2.201")));

            await Eventually(() => Addresses(node, CancellationToken).Result.SequenceEqual([ "192.0.2.201" ]), "the pushed change answering the node's DNS client", CancellationToken);

            // No names served to the logins any more: the proxy goes, the node's own watcher comes back.
            Assert.That(node.TryUpdateDNSConfiguration(JObject.Parse("""{ "push": { "enabled": false } }"""), out var error, out _), Is.True, error);

            await Eventually(() => node.DNSPushProxy is null && node.DNSPushSubscriptionsAt(server) == 1 && node.DNSSubscribedNames.Count == 1,
                             "the node's own name watched on a watcher of its own again", CancellationToken);

        }

        #endregion


        #region (helpers)

        /// <summary>
        /// A name server of "example.org" behind an SSH server, with DNS Push, which lets
        /// the node's key in.
        /// </summary>
        private async Task<(InMemoryDNSZone Zone, IPPort Port)> NameServer()
        {

            var zone = new InMemoryDNSZone().
                           Add(new SOA(
                                   DomainName.        Parse("example.org."),
                                   DNSQueryClasses.IN,
                                   TimeSpan.          FromSeconds(300),
                                   DomainName.        Parse("ns.example.org."),
                                   SimpleEMailAddress.Parse("hostmaster@example.org"),
                                   1,
                                   TimeSpan.          FromSeconds(3600),
                                   TimeSpan.          FromSeconds(600),
                                   TimeSpan.          FromSeconds(86400),
                                   TimeSpan.          FromSeconds(300)
                               )).
                           Add(new A(Host00, DNSQueryClasses.IN, TimeSpan.FromSeconds(300), IPv4Address.Parse("192.0.2.100")));

            var dns  = new DNSServer(new AuthoritativeDNSRequestHandler(zone),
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

            return (zone, ssh.LocalEndPoint.Port);

        }

        /// <summary>
        /// A node with the given name server and nothing else to ask, with the key the name
        /// server lets in as its key for name servers.
        /// </summary>
        private async Task<WWCPNode> Node(String             Server,
                                          String             More                = "",
                                          CancellationToken  CancellationToken   = default)
        {

            File.WriteAllText(ConfigPath,
                              $$"""{ "nts": { "groups": { "legal": { "enabled": false } } }, "dns": { "servers": [ {{Server}} ], "queryTimeoutSeconds": 5, "maxRetries": 0 {{More}} } }""");

            Directory.CreateDirectory(Path.Combine(directory, WWCPNode.DefaultSSHDirectory));

            await SshKeyGenerator.WriteKeyPairAsync(nodeKey, Path.Combine(directory, WWCPNode.DefaultSSHDirectory, WWCPNode.DNSSSHClientKeyFileName), CancellationToken: CancellationToken);

            var node = new WWCPNode(
                           AccountsPath:      Path.Combine(directory, "accounts"),
                           ConfigFile:        new WWCPConfigFile(ConfigPath),
                           CertificatesPath:  Path.Combine(directory, "certificates"),
                           LogToConsole:      false,
                           BridgeDebugLog:    false
                       );

            disposing.Add(node);

            return node;

        }

        private String ConfigPath
            => Path.Combine(directory, WWCPConfigFile.DefaultFileName);

        private JObject FileSection()
            => (JObject) JObject.Parse(File.ReadAllText(ConfigPath))["dns"]!;

        private static JObject TheServer(WWCPNode Node)
            => (JObject) ((JArray) Node.DNSConfigurationJSON()["servers"]!)[0]!;

        /// <summary>
        /// What the node's DNS client answers for host00.example.org.
        /// </summary>
        private static async Task<String[]> Addresses(WWCPNode Node, CancellationToken CancellationToken)

            => [ .. (await Node.DNSClient.Query(Host00, [ DNSResourceRecordTypes.A ], CancellationToken: CancellationToken)).Answers.
                        OfType<A>().
                        Select(record => record.IPv4Address.ToString()).
                        Order(StringComparer.Ordinal) ];

        private static async Task Eventually(Func<Boolean> Holds, String What, CancellationToken CancellationToken)
        {

            var since = Stopwatch.GetTimestamp();

            while (!Holds())
            {

                if (Stopwatch.GetElapsedTime(since) > TimeSpan.FromSeconds(20))
                    Assert.Fail($"{What} did not happen within 20 s.");

                await Task.Delay(50, CancellationToken);

            }

        }

        #endregion

    }

}
