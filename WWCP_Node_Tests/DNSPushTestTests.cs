/*
 * Copyright (c) 2014-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Server;

using cloud.charging.open.protocols.WWCP.Node.CommandLine;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.TestKit;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// The inventory of a node's DNS Push subscriptions and the test of one, end to end
    /// (white paper "DNS Push in Operation", sections 5.2 and 5.3; test criteria O17, O19
    /// to O21): what the node holds at its name server over SSH, since when and how often
    /// it was pushed, what its push proxy holds for others, and a probe name subscribed
    /// to, changed in the zone and told as Subscribed, then Completed - or refused before
    /// anything was asked.
    /// </summary>
    [TestFixture]
    public class DNSPushTestTests
    {

        #region Data

        private static readonly ISshHostKey     hostKey  = SshHostKey.GenerateEd25519();
        private static readonly ISshHostKey     nodeKey  = SshHostKey.GenerateEd25519();
        private static readonly String          print    = SshFingerprint.Sha256(hostKey.PublicKeyBlob);
        private static readonly DNSServiceName  Host00   = DNSServiceName.Parse("host00.example.org.");
        private static readonly DNSServiceName  Probe    = DNSServiceName.Parse("7f3a.push-test.example.org.");

        private String                          directory  = "";
        private readonly List<IAsyncDisposable> disposing  = [];

        #endregion

        #region Setup / TearDown

        [SetUp]
        public void Setup()
        {
            directory = Path.Combine(Path.GetTempPath(), "node-dns-test-" + Guid.NewGuid().ToString("N")[..12]);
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


        #region O17_TheInventory_SaysWhereSinceWhenAndHowOften

        /// <summary>
        /// O17: what a node holds at its name server - its name, type, the name server by
        /// its place and id, the transport, Subscribed since when -, how often it was pushed
        /// once the zone changed, the records with "records", and nothing for another name.
        /// </summary>
        [Test]
        [CancelAfter(60000)]
        public async Task O17_TheInventory_SaysWhereSinceWhenAndHowOften(CancellationToken CancellationToken)
        {

            var (zone, port) = await NameServer();
            var node         = await Node(PushServer(port), """ , "pushNames": [ "host00.example.org/A" ] """, CancellationToken: CancellationToken);

            await Eventually(() => Subscription(node.DNSSubscriptions())?.Value<String>("state") == "Subscribed", "the subscription at the name server over SSH", CancellationToken);

            var held = Subscription(node.DNSSubscriptions())!;

            Assert.Multiple(() => {
                Assert.That(held.Value<String>("name"),       Is.EqualTo("host00.example.org"));
                Assert.That(held.Value<String>("type"),       Is.EqualTo("A"));
                Assert.That(held.Value<Int32>("server"),      Is.EqualTo(0));
                Assert.That(held.Value<String>("serverId"),   Is.EqualTo(node.DNSServerIds[0]));
                Assert.That(held.Value<String>("transport"),  Is.EqualTo("SSH"));
                Assert.That(held["since"],                    Is.Not.Null);
                Assert.That(held["records"],                  Is.Null, "not without asking");
                Assert.That(node.DNSSubscriptions()["proxied"], Is.Null, "no push proxy, nothing held for others");
            });

            // The first push of its records, once subscribed, counts as one already.
            await Eventually(() => Subscription(node.DNSSubscriptions(IncludeRecords: true))?["records"] is JArray { Count: 1 }, "the records of the first push", CancellationToken);

            var before = Subscription(node.DNSSubscriptions())!.Value<Int64>("pushes");

            zone.Set(new A(Host00, DNSQueryClasses.IN, TimeSpan.FromSeconds(300), IPv4Address.Parse("192.0.2.200")));

            await Eventually(() => Subscription(node.DNSSubscriptions())?.Value<Int64>("pushes") > before, "the push counted", CancellationToken);

            var withRecords = Subscription(node.DNSSubscriptions(IncludeRecords: true))!;

            Assert.Multiple(() => {
                Assert.That(withRecords["lastPush"],                                    Is.Not.Null);
                Assert.That(withRecords["records"]!.Select(record => record.Value<String>("value")), Is.EqualTo(new[] { "192.0.2.200" }));
                Assert.That(node.DNSSubscriptions(Name: "other.example.org")["subscriptions"], Is.Empty);
                Assert.That(((JArray) node.DNSSubscriptions(Server: 0)["subscriptions"]!).Count, Is.EqualTo(1));
                Assert.That(node.DNSSubscriptions(Server: 1).Value<String>("refused"),  Is.EqualTo(DNSQueryRefusals.UnknownServer));
            });

            // The command line says the same.
            var lines = DNSSubscriptionsCommand.Listed(node.DNSSubscriptions());

            Assert.That(lines, Has.Some.StartsWith($"  host00.example.org A: Subscribed, at {node.DNSServerIds[0]} over SSH, since "));

        }

        #endregion

        #region WithoutPush_TheInventoryIsDisabled

        /// <summary>
        /// A node none of whose name servers takes subscriptions holds none: Disabled, for
        /// the inventory, and NoPushServer for a test.
        /// </summary>
        [Test]
        [CancelAfter(60000)]
        public async Task WithoutPush_TheInventoryIsDisabled_AndATestHasNoPushServer(CancellationToken CancellationToken)
        {

            var (_, port) = await NameServer();
            var node      = await Node($$""" { "address": "127.0.0.1", "port": {{port}}, "transport": "SSH", "ssh": { "hostKeyPins": [ "{{print}}" ] } } """, CancellationToken: CancellationToken);

            Assert.That(node.DNSSubscriptions().              Value<String>("refused"), Is.EqualTo(DNSQueryRefusals.Disabled));
            Assert.That((await Start(node, 1, Probe, CancellationToken: CancellationToken)).        Value<String>("refused"), Is.EqualTo(DNSPushTestRefusals.NoPushServer));

        }

        #endregion

        #region O18_ThePushProxy_SaysWhatItHoldsForOthers

        /// <summary>
        /// O18 as far as a node goes: one that serves DNS Push to its SSH logins says what
        /// its proxy holds upstream - its own name among them -, by how many subscribers.
        /// </summary>
        [Test]
        [CancelAfter(60000)]
        public async Task O18_ThePushProxy_SaysWhatItHoldsForOthers(CancellationToken CancellationToken)
        {

            var (_, port) = await NameServer();

            var node = await TestPorts.StartedOnFreshPorts(() => {

                File.WriteAllText(ConfigPath,
                                  $$"""
                                  {
                                    "nts":  { "groups": { "legal": { "enabled": false } } },
                                    "dns":  { "servers": [ {{PushServer(port)}} ],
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

            await Eventually(() => node.DNSSubscriptions()["proxied"] is JArray { Count: 1 } proxied &&
                                   proxied[0]!.Value<String>("upstream") == "Subscribed",
                             "the node's own name held upstream through its push proxy", CancellationToken);

            var upstream = (JObject) node.DNSSubscriptions()["proxied"]![0]!;

            Assert.Multiple(() => {
                Assert.That(upstream.Value<String>("name"),         Is.EqualTo("host00.example.org"));
                Assert.That(upstream.Value<String>("type"),         Is.EqualTo("A"));
                Assert.That(upstream.Value<Int32>("subscribers"),   Is.EqualTo(1), "the node itself");
                Assert.That(upstream.Value<String>("serverId"),     Is.EqualTo(node.DNSServerIds[0]));
                Assert.That(Subscription(node.DNSSubscriptions())?.Value<String>("state"), Is.EqualTo("Subscribed"), "its own name, through the proxy");
            });

        }

        #endregion


        #region O19_AChangedProbe_IsReceived

        /// <summary>
        /// O19 on a node of its own (P1): subscribed to the probe name at its name server,
        /// Subscribed told with the records of the first push, the probe changed, and
        /// Completed told with Received - and the subscription let go of again, with the
        /// watcher the test made for it.
        /// </summary>
        [Test]
        [CancelAfter(60000)]
        public async Task O19_AChangedProbe_IsReceived(CancellationToken CancellationToken)
        {

            var (zone, port) = await NameServer();
            var node         = await Node(PushServer(port), CancellationToken: CancellationToken);
            var told         = new ConcurrentQueue<JObject>();

            var started = await Start(node, 7, Probe, Told: told, CancellationToken: CancellationToken);

            Assert.That(started.Value<Boolean>("accepted"), Is.True, started.ToString());

            await Eventually(() => told.Count >= 1, "Subscribed", CancellationToken);

            var subscribed = told.First();

            Assert.Multiple(() => {
                Assert.That(subscribed.Value<Int64>("requestId"),     Is.EqualTo(7));
                Assert.That(subscribed.Value<String>("stage"),        Is.EqualTo("Subscribed"));
                Assert.That(subscribed.Value<String>("serverId"),     Is.EqualTo(node.DNSServerIds[0]));
                Assert.That(subscribed.Value<String>("transport"),    Is.EqualTo("SSH"));
                Assert.That(subscribed["subscribedAt"],               Is.Not.Null);
                Assert.That(subscribed["records"]!.Select(record => record.Value<String>("value")), Is.EqualTo(new[] { "\"t1\"" }));
                Assert.That(Subscription(node.DNSSubscriptions(), Probe)?.Value<String>("state"), Is.EqualTo("Subscribed"), "the probe in the inventory while it is tested");
            });

            zone.Set(new TXT(Probe, DNSQueryClasses.IN, TimeSpan.FromSeconds(300), "t2"));

            await Eventually(() => told.Count >= 2, "Completed", CancellationToken);

            var completed = told.Last();

            Assert.Multiple(() => {
                Assert.That(completed.Value<String>("stage"),         Is.EqualTo("Completed"));
                Assert.That(completed.Value<String>("outcome"),       Is.EqualTo("Received"));
                Assert.That(completed["receivedAt"],                  Is.Not.Null);
                Assert.That(completed["records"]!.Select(record => record.Value<String>("value")), Is.EqualTo(new[] { "\"t2\"" }));
                Assert.That(completed["error"],                       Is.Null);
            });

            await Eventually(() => node.DNSPushTestState?.Value<Boolean>("running") == false &&
                                   node.DNSPushSubscriptionsAt(node.DNSServers[0]) == 0,
                             "the probe let go of", CancellationToken);

            Assert.That(((JArray) node.DNSPushTestState!["notifications"]!).Count, Is.EqualTo(2));

        }

        #endregion

        #region O21_AnUnchangedProbe_IsNoPush

        /// <summary>
        /// O21: the probe is not changed - Subscribed, then, at the timeout, Completed with
        /// NoPush and the records it had.
        /// </summary>
        [Test]
        [CancelAfter(60000)]
        public async Task O21_AnUnchangedProbe_IsNoPush(CancellationToken CancellationToken)
        {

            var (_, port) = await NameServer();
            var node      = await Node(PushServer(port), CancellationToken: CancellationToken);
            var told      = new ConcurrentQueue<JObject>();

            Assert.That((await Start(node, 8, Probe, Timeout: TimeSpan.FromSeconds(1), Told: told, CancellationToken: CancellationToken)).Value<Boolean>("accepted"), Is.True);

            await Eventually(() => told.Count >= 2, "Completed", CancellationToken);

            Assert.Multiple(() => {
                Assert.That(told.Select(notification => notification.Value<String>("stage")), Is.EqualTo(new[] { "Subscribed", "Completed" }));
                Assert.That(told.Last().Value<String>("outcome"),                             Is.EqualTo("NoPush"));
                Assert.That(told.Last()["receivedAt"],                                         Is.Null);
                Assert.That(told.Last()["records"]!.Select(record => record.Value<String>("value")), Is.EqualTo(new[] { "\"t1\"" }));
            });

        }

        #endregion

        #region ANameOutsideTheZone_IsRefused

        /// <summary>
        /// A probe the name server will not take: Completed with Refused, and no Subscribed
        /// before it - the push server decides, not the node.
        /// </summary>
        [Test]
        [CancelAfter(60000)]
        public async Task ANameOutsideTheZone_IsRefused(CancellationToken CancellationToken)
        {

            var (_, port) = await NameServer();
            var node      = await Node(PushServer(port), CancellationToken: CancellationToken);
            var told      = new ConcurrentQueue<JObject>();

            Assert.That((await Start(node, 9, DNSServiceName.Parse("probe.elsewhere.test."), Told: told, CancellationToken: CancellationToken)).Value<Boolean>("accepted"), Is.True);

            await Eventually(() => told.Count >= 1, "Completed", CancellationToken);

            Assert.Multiple(() => {
                Assert.That(told.Select(notification => notification.Value<String>("stage")), Is.EqualTo(new[] { "Completed" }));
                Assert.That(told.Single().Value<String>("outcome"),                            Is.EqualTo("Refused"));
                Assert.That(told.Single().Value<String>("error"),                              Does.Contain("refused"));
            });

        }

        #endregion

        #region O20_NamesNoNodeSubscribesTo_AreNotPermitted

        /// <summary>
        /// O20 as far as the node decides: an address, localhost and a name of Multicast DNS
        /// are no names to subscribe to - NotPermitted, before anything is asked. A type
        /// that is none, InvalidRecordType; a name server that is not there, UnknownServer.
        /// </summary>
        [Test]
        [CancelAfter(60000)]
        public async Task O20_NamesNoNodeSubscribesTo_AreNotPermitted(CancellationToken CancellationToken)
        {

            var (_, port) = await NameServer();
            var node      = await Node(PushServer(port), CancellationToken: CancellationToken);

            foreach (var name in new[] { "127.0.0.1", "localhost", "printer.local", "" })
                Assert.That((await node.StartDNSPushTestAsync(1, name, "t2").WaitAsync(CancellationToken)).Value<String>("refused"),
                            Is.EqualTo(DNSPushTestRefusals.NotPermitted), name);

            Assert.That((await node.StartDNSPushTestAsync(1, Probe.FullName, "t2", Type:   "NOPE").WaitAsync(CancellationToken)).Value<String>("refused"), Is.EqualTo(DNSQueryRefusals.InvalidRecordType));
            Assert.That((await node.StartDNSPushTestAsync(1, Probe.FullName, "t2", Type:   "ANY").WaitAsync(CancellationToken)). Value<String>("refused"), Is.EqualTo(DNSQueryRefusals.InvalidRecordType));
            Assert.That((await node.StartDNSPushTestAsync(1, Probe.FullName, "t2", Server: 3).WaitAsync(CancellationToken)).     Value<String>("refused"), Is.EqualTo(DNSQueryRefusals.UnknownServer));

            Assert.That(node.DNSPushTestState, Is.Null, "nothing was tested");

        }

        #endregion

        #region OneTestAtATime_AndNoNameTheNodeHolds

        /// <summary>
        /// One test at a time: a second one while the first runs is Busy, and so is a test
        /// of a name the node holds itself - it would end the node's own subscription.
        /// </summary>
        [Test]
        [CancelAfter(60000)]
        public async Task OneTestAtATime_AndNoNameTheNodeHolds(CancellationToken CancellationToken)
        {

            var (_, port) = await NameServer();
            var node      = await Node(PushServer(port), """ , "pushNames": [ "host00.example.org/A" ] """, CancellationToken: CancellationToken);

            await Eventually(() => Subscription(node.DNSSubscriptions())?.Value<String>("state") == "Subscribed", "the node's own subscription", CancellationToken);

            Assert.That((await node.StartDNSPushTestAsync(1, Host00.FullName, "192.0.2.200", Type: "A").WaitAsync(CancellationToken)).Value<String>("refused"), Is.EqualTo(DNSPushTestRefusals.Busy));

            Assert.That((await Start(node, 2, Probe, Timeout: TimeSpan.FromSeconds(30), CancellationToken: CancellationToken)).Value<Boolean>("accepted"), Is.True);

            var second = await Start(node, 3, Probe, CancellationToken: CancellationToken);

            Assert.Multiple(() => {
                Assert.That(second.Value<String>("refused"),  Is.EqualTo(DNSPushTestRefusals.Busy));
                Assert.That(second.Value<String>("error"),    Does.Contain("request 2"));
            });

        }

        #endregion


        #region (helpers)

        private static String PushServer(IPPort Port)
            => $$""" { "address": "127.0.0.1", "port": {{Port}}, "transport": "SSH", "push": true, "ssh": { "hostKeyPins": [ "{{print}}" ] } } """;

        private static Task<JObject> Start(WWCPNode                   Node,
                                           Int64                      RequestId,
                                           DNSServiceName             Name,
                                           TimeSpan?                  Timeout             = null,
                                           ConcurrentQueue<JObject>?  Told                = null,
                                           CancellationToken          CancellationToken   = default)

            => Node.StartDNSPushTestAsync(RequestId,
                                          Name.FullName,
                                          "\"t2\"",
                                          Timeout:  Timeout ?? TimeSpan.FromSeconds(20),
                                          AskedBy:  "the test",
                                          Notify:   notification => {
                                                        Told?.Enqueue(notification);
                                                        return Task.CompletedTask;
                                                    }).WaitAsync(CancellationToken);

        /// <summary>
        /// The subscription of the given name - host00.example.org by default - in an
        /// inventory.
        /// </summary>
        private static JObject? Subscription(JObject          Inventory,
                                             DNSServiceName?  Name   = null)

            => (Inventory["subscriptions"] as JArray ?? []).
                   OfType<JObject>().
                   FirstOrDefault(subscription => subscription.Value<String>("name") == (Name ?? Host00).FullName.TrimEnd('.'));

        /// <summary>
        /// A name server of "example.org" behind an SSH server, with DNS Push, which lets
        /// the node's key in: host00 and the probe, TXT "t1".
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
                           Add(new A  (Host00, DNSQueryClasses.IN, TimeSpan.FromSeconds(300), IPv4Address.Parse("192.0.2.100"))).
                           Add(new TXT(Probe,  DNSQueryClasses.IN, TimeSpan.FromSeconds(300), "t1"));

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
