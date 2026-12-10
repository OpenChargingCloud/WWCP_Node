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

using Newtonsoft.Json.Linq;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Server;

using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.SecureShell;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// SSHFP in the SSH clients of a node (white paper "SSH Host Key
    /// Fingerprints in the DNS", step 2): an SSH peer dialled by a name whose
    /// SSHFP records a name server of the node answers, the pins adopted from
    /// them written into the configuration, followed or kept, and never taken
    /// away by a save that knows nothing of them.
    /// </summary>
    [TestFixture]
    public class SSHFPClientTests
    {

        #region Data

        private const           String       Zone      = "example.test";
        private const           String       Host      = "ssh.example.test";
        private const           String       Echo      = "echo@test.open.charging.cloud";

        private static readonly ISshHostKey  nodeKey   = SshHostKey.GenerateEd25519();
        private static readonly ISshHostKey  hostKey1  = SshHostKey.GenerateEd25519();
        private static readonly ISshHostKey  hostKey2  = SshHostKey.GenerateEd25519();
        private static readonly String       print1    = SshFingerprint.Sha256(hostKey1.PublicKeyBlob);
        private static readonly String       print2    = SshFingerprint.Sha256(hostKey2.PublicKeyBlob);

        private          String           directory  = "";
        private readonly List<DNSServer>  dns        = [];
        private readonly List<SshServer>  ssh        = [];
        private readonly List<WWCPNode>   nodes      = [];

        #endregion

        #region Setup / TearDown

        [SetUp]
        public void Setup()
        {
            directory = Path.Combine(Path.GetTempPath(), "node-sshfp-" + Guid.NewGuid().ToString("N")[..12]);
            Directory.CreateDirectory(directory);
        }

        [TearDown]
        public async Task TearDown()
        {

            foreach (var node in nodes)
                await node.DisposeAsync();

            foreach (var server in ssh)
                await server.DisposeAsync();

            foreach (var server in dns)
                await server.Stop();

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
        /// A name server over TCP for the zone: the host at 127.0.0.1, with
        /// SSHFP records of the given keys - SHA-256 and SHA-1 each.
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
                zone.Add([ new SSHFP(DomainName.Parse(Host + "."), DNSQueryClasses.IN, TimeSpan.FromMinutes(5), SSHFP_Algorithm.Ed25519, SSHFP_FingerprintType.SHA256, SHA256.HashData(key.PublicKeyBlob)),
                           new SSHFP(DomainName.Parse(Host + "."), DNSQueryClasses.IN, TimeSpan.FromMinutes(5), SSHFP_Algorithm.Ed25519, SSHFP_FingerprintType.SHA1,   SHA1.  HashData(key.PublicKeyBlob)) ]);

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

            return new DNSServerConfig(IPv4Address.Localhost, server.ActiveTCPUnicastSocket!.Value.Port, DNSTransport.TCP);

        }

        /// <summary>
        /// An SSH server that shows the given host key, lets the node's key in,
        /// and echoes on a subsystem of its own.
        /// </summary>
        private async Task<IPPort> SSHServer(ISshHostKey HostKey)
        {

            var server = new SshServer(new SshServerOptions {
                             HostKeys       = [ HostKey ],
                             Authenticator  = SshUserAuthenticator.ForAuthorizedKeys([ nodeKey.PublicKeyBlob ]),
                             Subsystems     = (session, name, ct) => ValueTask.FromResult<SshSubsystemHandler?>(
                                                  name == Echo
                                                      ? async (context, token) => await context.Channel.SendDataAsync("echo\n"u8.ToArray(), token)
                                                      : null)
                         });

            await server.StartAsync(new IPSocket(IPv4Address.Localhost, IPPort.Auto));
            ssh.Add(server);

            return server.LocalEndPoint.Port;

        }

        /// <summary>
        /// A node that asks the given name server, with one SSH peer at the
        /// host of the zone: its entry the given JSON besides id, address and
        /// port.
        /// </summary>
        private async Task<WWCPNode> NodeWithPeer(DNSServerConfig  NameServer,
                                                  IPPort           Port,
                                                  String           Entry)
        {

            var configuration = Path.Combine(directory, WWCPConfigFile.DefaultFileName);

            File.WriteAllText(configuration,
                              $$"""{ "nts": { "groups": { "legal": { "enabled": false } } }, "ssh": { "peers": [ { "id": "p1", "address": "{{Host}}", "port": {{Port}} {{Entry}} } ] } }""");

            Directory.CreateDirectory(Path.Combine(directory, WWCPNode.DefaultSSHDirectory));
            await SshKeyGenerator.WriteKeyPairAsync(nodeKey, Path.Combine(directory, WWCPNode.DefaultSSHDirectory, WWCPNode.SSHPeerClientKeyFileName));

            var node = new WWCPNode(DNSClient:         new DNSClient(ManualDNSServers: [ NameServer ]),
                                    AccountsPath:      Path.Combine(directory, "accounts"),
                                    ConfigFile:        new WWCPConfigFile(configuration),
                                    CertificatesPath:  Path.Combine(directory, "certificates"),
                                    LogToConsole:      false,
                                    BridgeDebugLog:    false);

            nodes.Add(node);

            return node;

        }

        /// <summary>
        /// Whether a connection to the peer is had: an echo over it.
        /// </summary>
        private static async Task<Boolean> Connects(WWCPNode Node)
        {

            try
            {

                var channel = await (await Node.SharedSSHConnectionTo(DomainName.Parse(Host), Echo)).OpenSubsystem(Echo);

                using var within = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                var said         = new MemoryStream();

                await channel.Input.CopyToAsync(said, within.Token);

                return System.Text.Encoding.UTF8.GetString(said.ToArray()) == "echo\n";

            }
            catch (Exception)
            {
                return false;
            }

        }

        private static IReadOnlyList<String> AdoptedOf(WWCPNode Node)

            => Node.ConfiguredSSHPeers.Single().Trust.AdoptedPins;

        /// <summary>
        /// The adopted pins of the peer as the configuration file has them.
        /// </summary>
        private String[] AdoptedInTheFile()
        {

            var file = JObject.Parse(File.ReadAllText(Path.Combine(directory, WWCPConfigFile.DefaultFileName)));

            return [.. (file["ssh"]?["peers"]?[0]?["sshfpHostKeyPins"] as JArray ?? []).Select(pin => pin.Value<String>()!)];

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


        #region APeerIsHeldToTheKeyItsRecordsName()

        /// <summary>
        /// A peer held to nothing configured, whose SSHFP records name the key
        /// it shows: the connection is had, the key adopted - written into the
        /// file, into the metrological log, and told - and the next connection
        /// believed by it.
        /// </summary>
        [Test]
        public async Task APeerIsHeldToTheKeyItsRecordsName()
        {

            var node     = await NodeWithPeer(await NameServer(hostKey1), await SSHServer(hostKey1), """, "sshfp": "any" """);
            var changes  = ChangesOf(node);

            var connected = await Connects(node);

            await Eventually(() => AdoptedOf(node).Count > 0, "The adoption");

            Assert.Multiple(() => {

                Assert.That(connected,                    Is.True);
                Assert.That(AdoptedOf(node),              Is.EqualTo(new[] { print1 }));
                Assert.That(AdoptedInTheFile(),           Is.EqualTo(new[] { print1 }));

                Assert.That(changes,                      Has.Count.EqualTo(1));
                Assert.That(changes[0].Client,            Is.EqualTo(SSHFPClient.SSHPeer));
                Assert.That(changes[0].Name,              Is.EqualTo("p1"));
                Assert.That(changes[0].Judgement.Outcome, Is.EqualTo(SSHFPOutcome.Adopted));
                Assert.That(changes[0].Judgement.Report,  Is.False, "a first adoption is written down, not reported");
                Assert.That(changes[0].TechInfo,          Is.EqualTo($"SSHFP any - -> {print1}"));

                Assert.That(node.Log.Recent(100, Tag: "sshfp").Where(entry => entry.Metrological).Select(entry => entry.Message),
                            Has.Some.Contains(print1).And.Some.Contains("(by sshfp)"));

            });

        }

        #endregion

        #region RecordsOfAnotherKeyAreAMismatch()

        /// <summary>
        /// Records that count and name another key than the one shown: no
        /// connection, nothing adopted - never trust on first use.
        /// </summary>
        [Test]
        public async Task RecordsOfAnotherKeyAreAMismatch()
        {

            var node     = await NodeWithPeer(await NameServer(hostKey2), await SSHServer(hostKey1), """, "sshfp": "any" """);
            var changes  = ChangesOf(node);

            var connected = await Connects(node);

            Assert.Multiple(() => {
                Assert.That(connected,           Is.False);
                Assert.That(AdoptedOf(node),     Is.Empty);
                Assert.That(AdoptedInTheFile(),  Is.Empty);
                Assert.That(changes,             Is.Empty);
            });

        }

        #endregion

        #region AnAnswerBelowTheLevelIsNoBelief()

        /// <summary>
        /// Unsigned records, where the entry asks for DNSSEC - what it says
        /// when it says nothing: no connection, nothing adopted.
        /// </summary>
        [Test]
        public async Task AnAnswerBelowTheLevelIsNoBelief()
        {

            var node = await NodeWithPeer(await NameServer(hostKey1), await SSHServer(hostKey1), "");

            var connected = await Connects(node);

            Assert.Multiple(() => {
                Assert.That(node.ConfiguredSSHPeers.Single().Trust.SSHFP, Is.EqualTo(SSHFPLevel.DNSSEC));
                Assert.That(connected,           Is.False);
                Assert.That(AdoptedOf(node),     Is.Empty);
            });

        }

        #endregion

        #region AConfiguredPinWins()

        /// <summary>
        /// A pin somebody configured, which the records contradict: the pin
        /// wins - no connection, nothing adopted, and nothing looked up.
        /// </summary>
        [Test]
        public async Task AConfiguredPinWins()
        {

            var node = await NodeWithPeer(await NameServer(hostKey1), await SSHServer(hostKey1), $$""", "hostKeyPins": [ "{{print2}}" ], "sshfp": "any" """);

            var connected = await Connects(node);

            Assert.Multiple(() => {
                Assert.That(connected,           Is.False);
                Assert.That(AdoptedOf(node),     Is.Empty);
                Assert.That(AdoptedInTheFile(),  Is.Empty);
            });

        }

        #endregion

        #region AnUpdateIsFollowedAndReported_OrKept()

        /// <summary>
        /// A key adopted before, and a server that shows another one its
        /// records name now. Follow: the new key replaces it - reported, as the
        /// answer counted only at Any (Q1). Keep: refused, and kept.
        /// </summary>
        [TestCase("follow", true)]
        [TestCase("keep",   false)]
        public async Task AnUpdateIsFollowedAndReported_OrKept(String Updates, Boolean Followed)
        {

            var node     = await NodeWithPeer(await NameServer(hostKey1), await SSHServer(hostKey1),
                                              $$""", "sshfp": "any", "sshfpUpdates": "{{Updates}}", "sshfpHostKeyPins": [ "{{print2}}" ] """);
            var changes  = ChangesOf(node);

            var connected = await Connects(node);

            if (Followed)
                await Eventually(() => AdoptedOf(node).Contains(print1), "The replacement");

            Assert.Multiple(() => {

                Assert.That(connected,           Is.EqualTo(Followed));
                Assert.That(AdoptedOf(node),     Is.EqualTo(new[] { Followed ? print1 : print2 }));
                Assert.That(AdoptedInTheFile(),  Is.EqualTo(new[] { Followed ? print1 : print2 }));

                if (Followed)
                {
                    Assert.That(changes,                      Has.Count.EqualTo(1));
                    Assert.That(changes[0].Judgement.Outcome, Is.EqualTo(SSHFPOutcome.Followed));
                    Assert.That(changes[0].Judgement.Report,  Is.True, "a replacement from an answer below DNSSEC is always reported");
                    Assert.That(changes[0].TechInfo,          Is.EqualTo($"SSHFP any {print2} -> {print1}"));
                }
                else
                    Assert.That(changes,                      Is.Empty);

            });

        }

        #endregion

        #region AnAdoptedPinIsBelievedWithoutALookUpUnderKeep()

        /// <summary>
        /// Keep, with a key adopted that the server shows: believed, without the
        /// records - a name server that says nothing changes nothing.
        /// </summary>
        [Test]
        public async Task AnAdoptedPinIsBelievedWithoutALookUpUnderKeep()
        {

            var node = await NodeWithPeer(await NameServer(), await SSHServer(hostKey1),
                                          $$""", "sshfp": "dnssec", "sshfpUpdates": "keep", "sshfpHostKeyPins": [ "{{print1}}" ] """);

            Assert.That(await Connects(node), Is.True);

        }

        #endregion

        #region ASaveThatSaysNothingOfThemKeepsTheAdoptedPins()

        /// <summary>
        /// A save of the peers that does not say "sshfpHostKeyPins" keeps those
        /// adopted; an empty list takes them away.
        /// </summary>
        [Test]
        public async Task ASaveThatSaysNothingOfThemKeepsTheAdoptedPins()
        {

            var port  = await SSHServer(hostKey1);
            var node  = await NodeWithPeer(await NameServer(hostKey1), port,
                                           $$""", "sshfp": "any", "sshfpHostKeyPins": [ "{{print1}}" ] """);

            var kept     = await node.TryUpdateSSHConfiguration(JObject.Parse($$"""{ "peers": [ { "id": "p1", "address": "{{Host}}", "port": {{port}}, "sshfp": "any" } ] }"""));
            var afterKept = AdoptedOf(node);

            var cleared  = await node.TryUpdateSSHConfiguration(JObject.Parse($$"""{ "peers": [ { "id": "p1", "address": "{{Host}}", "port": {{port}}, "sshfp": "any", "sshfpHostKeyPins": [] } ] }"""));

            Assert.Multiple(() => {
                Assert.That(kept.Error,        Is.Null);
                Assert.That(afterKept,         Is.EqualTo(new[] { print1 }));
                Assert.That(cleared.Error,     Is.Null);
                Assert.That(AdoptedOf(node),   Is.Empty);
                Assert.That(AdoptedInTheFile(), Is.Empty);
            });

        }

        #endregion

        #region EntriesHeldToNothingButSSHFPAreStored()

        /// <summary>
        /// A time server, a name server and a peer over SSH held to no host key
        /// and no CA are stored where they look up SSHFP records - as they do
        /// when they say nothing - and refused where they do not, or are dialled
        /// by an address, which has none.
        /// </summary>
        [Test]
        public void EntriesHeldToNothingButSSHFPAreStored()
        {

            var timeServer = JObject.Parse("""{ "servers": [ { "hostname": "ntp.example.test", "ssh": { } } ] }""");
            var timeOff    = JObject.Parse("""{ "servers": [ { "hostname": "ntp.example.test", "ssh": { "sshfp": "off" } } ] }""");
            var nameServer = JObject.Parse("""{ "servers": [ { "address": "ns.example.test", "transport": "SSH", "ssh": { } } ] }""");
            var nameOff    = JObject.Parse("""{ "servers": [ { "address": "ns.example.test", "transport": "SSH", "ssh": { "sshfp": "off" } } ] }""");
            var peers      = JObject.Parse("""{ "peers": [ { "id": "p1", "address": "ssh.example.test" } ] }""");
            var peersOff   = JObject.Parse("""{ "peers": [ { "id": "p1", "address": "ssh.example.test", "sshfp": "off" } ] }""");

            Assert.Multiple(() => {

                Assert.That(NTSConfiguration.TryParse(timeServer, out _, out var e1, "nts.groups.legal"), Is.True, e1);
                Assert.That(NTSConfiguration.TryParse(timeOff,    out _, out var e2, "nts.groups.legal"), Is.False);
                Assert.That(e2,                                                                        Does.Contain("no SSHFP records"));

                Assert.That(DNSConfiguration.TryParse(nameServer, out _, out var e3), Is.True, e3);
                Assert.That(DNSConfiguration.TryParse(nameOff,    out _, out var e4), Is.False);
                Assert.That(e4,                                                      Does.Contain("no SSHFP records"));

                // An address has no SSHFP records: held to nothing configured, it is believed by nothing.
                Assert.That(DNSConfiguration.TryParse(JObject.Parse("""{ "servers": [ { "address": "192.0.2.53", "transport": "SSH", "ssh": { } } ] }"""), out _, out var e7), Is.False);
                Assert.That(e7,                                                      Does.Contain("no SSHFP records"));

                Assert.That(SSHConfiguration.TryParse(peers,      out _, out var e5), Is.True, e5);
                Assert.That(SSHConfiguration.TryParse(peersOff,   out _, out var e6), Is.False);
                Assert.That(e6,                                                      Does.Contain("no SSHFP records"));

            });

        }

        #endregion

    }

}
