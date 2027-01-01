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

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Net.Security;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Client;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Server;

using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.Connections;
using cloud.charging.open.protocols.WWCP.Node.SecureShell;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// Whose AD bit counts at the level Resolver (white paper "SSH Host Key
    /// Fingerprints in the DNS", section 3 and test criterion 3): that of a
    /// name server reached over TLS or SSH and believed by a pin, a root CA or
    /// an SSH CA configured on the node - and of no other one, however well
    /// encrypted the connection to it is.
    /// </summary>
    /// <remarks>
    /// Every name server here answers the same unsigned records with the AD
    /// bit, so that nothing but who it is believed by decides. Each lookup that
    /// does not count is checked to have brought the records all the same: a
    /// server that was not reached would not count either.
    /// </remarks>
    [TestFixture]
    public class SSHFPResolverTests
    {

        #region Data

        private const           String       Zone      = "example.test";
        private const           String       Host      = "ssh.example.test";

        private static readonly ISshHostKey  nodeKey   = SshHostKey.GenerateEd25519();
        private static readonly ISshHostKey  hostKey   = SshHostKey.GenerateEd25519();
        private static readonly ISshHostKey  target    = SshHostKey.GenerateEd25519();
        private static readonly String       print     = SshFingerprint.Sha256(hostKey.PublicKeyBlob);
        private static readonly String       notShown  = "SHA256:" + new String('A', 43);

        private String            directory    = "";
        private X509Certificate2  certificate  = default!;
        private X509Certificate2  another      = default!;

        private readonly List<DNSServer>  dnsServers  = [];
        private readonly List<SshServer>  sshServers  = [];

        #endregion

        #region Setup / TearDown

        [SetUp]
        public void Setup()
        {

            directory    = Path.Combine(Path.GetTempPath(), "node-sshfp-resolver-" + Guid.NewGuid().ToString("N")[..12]);
            Directory.CreateDirectory(directory);

            certificate  = SelfSigned();
            another      = SelfSigned();

        }

        [TearDown]
        public async Task TearDown()
        {

            foreach (var server in sshServers)
                await server.DisposeAsync();

            foreach (var server in dnsServers)
                await server.Stop();

            sshServers.Clear();
            dnsServers.Clear();

            certificate.Dispose();
            another.    Dispose();

            try
            {
                if (Directory.Exists(directory))
                    Directory.Delete(directory, recursive: true);
            }
            catch (Exception)
            { }

        }

        #endregion


        #region (helpers) The name servers

        /// <summary>
        /// Answers of a zone with the AD bit set or not, as a validating
        /// resolver says it: the handler of an authoritative server never does.
        /// </summary>
        private sealed class Resolver(IDNSRequestHandler  Zone,
                                      Boolean             SaysAD) : IDNSRequestHandler
        {

            public async Task<DNSResponse?> ProcessDNSRequest(DNSPacket          Request,
                                                              CancellationToken  CancellationToken = default)
            {

                var response = await Zone.ProcessDNSRequest(Request, CancellationToken);

                return response is null
                           ? null
                           : new DNSResponse(
                                 response.Request ?? Request,
                                 response.TransactionId,
                                 response.QueryOrResponse,
                                 response.Opcode,
                                 response.AuthoritativeAnswer,
                                 response.Truncation,
                                 response.RecursionDesired,
                                 response.RecursionAvailable,
                                 response.ResponseCode,
                                 response.Questions,
                                 response.AnswerRRs,
                                 response.AuthorityRRs,
                                 response.AdditionalRRs,
                                 SaysAD,
                                 response.CheckingDisabled
                             );

            }

        }

        private static InMemoryDNSZone TheZone(params IDNSResourceRecord[] Records)

            => new InMemoryDNSZone().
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
                   Add(Records);

        private static IDNSRequestHandler Answers(Boolean SaysAD = true)

            => new Resolver(
                   new AuthoritativeDNSRequestHandler(
                       TheZone(new SSHFP(DomainName.Parse(Host + "."),
                                         DNSQueryClasses.IN,
                                         TimeSpan.FromMinutes(5),
                                         SSHFP_Algorithm.Ed25519,
                                         SSHFP_FingerprintType.SHA256,
                                         SHA256.HashData(target.PublicKeyBlob)))
                   ),
                   SaysAD
               );

        private async Task<IPPort> OverTLS(Boolean SaysAD = true)
        {

            var server = new DNSServer(
                             Answers(SaysAD),
                             new DNSServerOptions {
                                 EnableUDPUnicast      = false,
                                 EnableUDPMulticast    = false,
                                 EnableTCPUnicast      = false,
                                 EnableTLSUnicast      = true,
                                 TLSUnicastSocket      = new IPSocket(IPv4Address.Localhost, IPPort.Parse(0)),
                                 TLSServerCertificate  = certificate
                             }
                         );

            await server.Start();
            dnsServers.Add(server);

            return server.ActiveTLSUnicastSocket!.Value.Port;

        }

        private async Task<IPPort> OverSSH()
        {

            var dns  = new DNSServer(
                           Answers(),
                           new DNSServerOptions {
                               EnableUDPUnicast    = false,
                               EnableUDPMulticast  = false,
                               EnableTCPUnicast    = false
                           }
                       );

            var ssh  = new SshServer(new SshServerOptions {
                           HostKeys       = [ hostKey ],
                           Authenticator  = SshUserAuthenticator.ForAuthorizedKeys([ nodeKey.PublicKeyBlob ]),
                           Subsystems     = (session, name, ct) => ValueTask.FromResult<SshSubsystemHandler?>(
                                                name == DNSServer.SSHSubsystemName
                                                    ? async (context, token) => {
                                                          try
                                                          {
                                                              await dns.ServeSSHSubsystemAsync(context, token);
                                                          }
                                                          catch (OperationCanceledException)
                                                          { }
                                                      }
                                                    : null)
                       });

            await ssh.StartAsync(new IPSocket(IPv4Address.Localhost, IPPort.Auto));

            dnsServers.Add(dns);
            sshServers.Add(ssh);

            return ssh.LocalEndPoint.Port;

        }

        /// <summary>
        /// A name server in clear text that knows the address of "ns.example.test",
        /// and nothing of any host key.
        /// </summary>
        private async Task<IPPort> TheAddressOfTheNameServer()
        {

            var server = new DNSServer(
                             new AuthoritativeDNSRequestHandler(
                                 TheZone(new A(DomainName.Parse("ns." + Zone + "."), DNSQueryClasses.IN, TimeSpan.FromMinutes(5), IPv4Address.Localhost))
                             ),
                             new DNSServerOptions {
                                 EnableUDPUnicast    = false,
                                 EnableUDPMulticast  = false,
                                 EnableTCPUnicast    = true,
                                 TCPUnicastSocket    = new IPSocket(IPv4Address.Localhost, IPPort.Parse(0))
                             }
                         );

            await server.Start();
            dnsServers.Add(server);

            return server.ActiveTCPUnicastSocket!.Value.Port;

        }

        #endregion

        #region (helpers) SelfSigned() / Fingerprint(Certificate) / Trusts(Node)

        private static X509Certificate2 SelfSigned()
        {

            using var rsa  = RSA.Create(2048);

            var request    = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            var names      = new SubjectAlternativeNameBuilder();

            names.AddDnsName  ("localhost");
            names.AddIpAddress(System.Net.IPAddress.Loopback);

            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, false));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([ new Oid("1.3.6.1.5.5.7.3.1") ], false));
            request.CertificateExtensions.Add(names.Build());

            using var created = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));

            return X509CertificateLoader.LoadPkcs12(created.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable);

        }

        private static String Fingerprint(X509Certificate2 Certificate)
            => CertificateEntry.ThumbprintOf(Certificate);

        /// <summary>
        /// The certificate of the name server as a TLS root of the node's own,
        /// for the name servers.
        /// </summary>
        private void Trusts(WWCPNode Node)
        {
            Assert.That(Node.Certificates.Import(System.Text.Encoding.ASCII.GetBytes(certificate.ExportCertificatePem()),
                                                 CertificateKind.TLSRoot, null, "our resolver", [ CertificateUsages.DNS ], out _, out var error),
                        Is.True, error);
        }

        #endregion

        #region (helpers) Node(Servers, Peers = null) / LookedUp(Node)

        private async Task<WWCPNode> Node(String   Servers,
                                          String?  Peers   = null)
        {

            var configuration = Path.Combine(directory, WWCPConfigFile.DefaultFileName);

            File.WriteAllText(configuration,
                              $$"""{ "nts": { "groups": { "legal": { "enabled": false } } }, "dns": { "servers": [ {{Servers}} ], "queryTimeoutSeconds": 5, "maxRetries": 0 }{{(Peers is null ? "" : $", \"ssh\": {{ \"peers\": {Peers} }}")}} }""");

            var keys = Path.Combine(directory, WWCPNode.DefaultSSHDirectory);

            Directory.CreateDirectory(keys);

            await SshKeyGenerator.WriteKeyPairAsync(nodeKey, Path.Combine(keys, WWCPNode.DNSSSHClientKeyFileName));

            if (Peers is not null)
                await SshKeyGenerator.WriteKeyPairAsync(nodeKey, Path.Combine(keys, WWCPNode.SSHPeerClientKeyFileName));

            return new WWCPNode(
                       AccountsPath:      Path.Combine(directory, "accounts"),
                       ConfigFile:        new WWCPConfigFile(configuration),
                       CertificatesPath:  Path.Combine(directory, "certificates"),
                       LogToConsole:      false,
                       BridgeDebugLog:    false
                   );

        }

        /// <summary>
        /// The records as looked up at Resolver, checked to have been found.
        /// </summary>
        private static async Task<SSHFPAnswer> LookedUp(WWCPNode    Node,
                                                        SSHFPLevel  Level   = SSHFPLevel.Resolver)
        {

            var answer = await Node.LookUpSSHFPAsync(Host, Level);

            Assert.That(answer.Fingerprints, Is.EqualTo(new[] { SshFingerprint.Sha256(target.PublicKeyBlob) }), "the records were not had: " + answer.Why);

            return answer;

        }

        private static void DoesNotCount(SSHFPAnswer  Answer,
                                         String       Because)
        {
            Assert.Multiple(() => {
                Assert.That(Answer.CountsFor(SSHFPLevel.Resolver),  Is.False, Answer.Why);
                Assert.That(Answer.CountsFor(SSHFPLevel.Any),       Is.True,  Answer.Why);
                Assert.That(Answer.Why,                             Does.Contain("AD bit does not count").And.Contain(Because));
            });
        }

        private static String TLSServer(IPPort Port, String More = "")
            => $$"""{ "address": "127.0.0.1", "port": {{Port.ToUInt16()}}, "transport": "TLS" {{More}} }""";

        private static String SSHServer(IPPort Port, String SSH, String Address = "127.0.0.1")
            => $$"""{ "address": "{{Address}}", "port": {{Port.ToUInt16()}}, "transport": "SSH", "ssh": { {{SSH}} } }""";

        #endregion


        #region OverTLS_HeldToItsCertificate_ItsADBitCountsAtResolver_AndNotAtDNSSEC()

        /// <summary>
        /// Criterion 3: the same unsigned records from a pinned name server
        /// over TLS with the AD bit count at Resolver, and not at DNSSEC.
        /// </summary>
        [Test]
        public async Task OverTLS_HeldToItsCertificate_ItsADBitCountsAtResolver_AndNotAtDNSSEC()
        {

            await using var node = await Node(TLSServer(await OverTLS(), $$""", "certificateFingerprint": "{{Fingerprint(certificate)}}" """));
            Trusts(node);

            var resolver = await LookedUp(node);
            var dnssec   = await LookedUp(node, SSHFPLevel.DNSSEC);

            Assert.Multiple(() => {
                Assert.That(resolver.CountsAt,                      Is.EqualTo(SSHFPLevel.Resolver), resolver.Why);
                Assert.That(resolver.Why,                           Does.Contain("with the AD bit"));
                Assert.That(dnssec.  CountsFor(SSHFPLevel.DNSSEC),  Is.False, dnssec.Why);
            });

        }

        #endregion

        #region OverTLS_WithoutTheADBit_ItDoesNotCount()

        [Test]
        public async Task OverTLS_WithoutTheADBit_ItDoesNotCount()
        {

            await using var node = await Node(TLSServer(await OverTLS(SaysAD: false), $$""", "certificateFingerprint": "{{Fingerprint(certificate)}}" """));
            Trusts(node);

            var answer = await LookedUp(node);

            Assert.Multiple(() => {
                Assert.That(answer.CountsFor(SSHFPLevel.Resolver),  Is.False);
                Assert.That(answer.Why,                             Does.Contain("carry no AD bit"));
            });

        }

        #endregion

        #region OverTLS_BelievedThroughARootOfTheNodesOwn_ItCounts()

        [Test]
        public async Task OverTLS_BelievedThroughARootOfTheNodesOwn_ItCounts()
        {

            await using var node = await Node(TLSServer(await OverTLS()));
            Trusts(node);

            var answer = await LookedUp(node);

            Assert.That(answer.CountsAt, Is.EqualTo(SSHFPLevel.Resolver), answer.Why);

        }

        #endregion

        #region OverTLS_AMismatchThatIsOnlyUsed_DoesNotCount(OnMismatch, Outcome)

        /// <summary>
        /// Held to another certificate, and used all the same as its entry
        /// says: whoever answered, the AD bit is not the word of the resolver
        /// the node was told to ask.
        /// </summary>
        [TestCase("record", "recorded")]
        [TestCase("accept", "tolerated")]
        public async Task OverTLS_AMismatchThatIsOnlyUsed_DoesNotCount(String OnMismatch, String Outcome)
        {

            await using var node = await Node(TLSServer(await OverTLS(), $$""", "certificateFingerprint": "{{Fingerprint(another)}}", "onMismatch": "{{OnMismatch}}" """));
            Trusts(node);

            DoesNotCount(await LookedUp(node), $"used without being believed ({Outcome})");

        }

        #endregion

        #region OverTLS_BelievedByARootOfTheMachineAlone_DoesNotCount()

        /// <summary>
        /// A chain the machine itself built vouches for the name server, and
        /// nothing on the node does: it is used, and its AD bit does not count -
        /// until the root is one of the node's own, or the server is held to
        /// what it shows.
        /// </summary>
        /// <remarks>
        /// Judged from a chain made here, as the handshake would hand it over: a
        /// root is not put into the store of the machine the tests run on.
        /// </remarks>
        [Test]
        public async Task OverTLS_BelievedByARootOfTheMachineAlone_DoesNotCount()
        {

            var port     = await OverTLS();
            var server   = new DNSServerConfig(IPv4Address.Localhost, port, DNSTransport.TLS);

            using var chain = new X509Chain();

            chain.ChainPolicy.TrustMode       = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.RevocationMode  = X509RevocationMode.NoCheck;
            chain.ChainPolicy.CustomTrustStore.Add(certificate);

            Assert.That(chain.Build(certificate), Is.True);

            await using var node = await Node(TLSServer(port));

            var byTheMachine     = node.JudgeNameServer(server, certificate, chain, SslPolicyErrors.None);
            var alone            = node.WhyItsADBitDoesNotCount(server, [ byTheMachine ]);

            Trusts(node);
            var ofTheNodeToo     = node.WhyItsADBitDoesNotCount(server, [ node.JudgeNameServer(server, certificate, chain, SslPolicyErrors.None) ]);

            Assert.Multiple(() => {
                Assert.That(byTheMachine.Outcome,                         Is.EqualTo("accepted"));
                Assert.That(byTheMachine.AnchoredBy,                      Is.Null);
                Assert.That(alone,                                        Does.Contain("by a root of this machine alone"));
                Assert.That(ofTheNodeToo,                                 Is.Null, "the root is one of the node's own as well");
                Assert.That(node.WhyItsADBitDoesNotCount(server, []),     Does.Contain("did not judge"));
            });

        }

        #endregion


        #region OverSSH_HeldToItsHostKey_ItCounts()

        [Test]
        public async Task OverSSH_HeldToItsHostKey_ItCounts()
        {

            await using var node = await Node(SSHServer(await OverSSH(), $$""" "hostKeyPins": [ "{{print}}" ] """));

            var answer = await LookedUp(node);

            Assert.That(answer.CountsAt, Is.EqualTo(SSHFPLevel.Resolver), answer.Why);

        }

        #endregion

        #region OverSSH_AMismatchThatIsOnlyUsed_DoesNotCount(OnMismatch)

        /// <summary>
        /// Over SSH nothing but the host key says who the server is: one that is
        /// tolerated is anybody.
        /// </summary>
        [TestCase("record")]
        [TestCase("accept")]
        public async Task OverSSH_AMismatchThatIsOnlyUsed_DoesNotCount(String OnMismatch)
        {

            await using var node = await Node(SSHServer(await OverSSH(), $$""" "hostKeyPins": [ "{{notShown}}" ], "onMismatch": "{{OnMismatch}}" """));

            DoesNotCount(await LookedUp(node), "not believed by a host key or an SSH CA configured for it");

        }

        #endregion

        #region OverSSH_AHostKeyAdoptedFromSSHFP_DoesNotCount()

        /// <summary>
        /// A name server believed by a host key adopted from SSHFP records is
        /// asked, and its AD bit does not count: what the DNS vouched for does
        /// not vouch for more of the DNS.
        /// </summary>
        [Test]
        public async Task OverSSH_AHostKeyAdoptedFromSSHFP_DoesNotCount()
        {

            await using var node = await Node(
                                             SSHServer(await OverSSH(), $$""" "sshfpUpdates": "keep", "sshfpHostKeyPins": [ "{{print}}" ] """, "ns." + Zone) +
                                             $$""", { "address": "127.0.0.1", "port": {{(await TheAddressOfTheNameServer()).ToUInt16()}}, "transport": "TCP" }"""
                                         );

            DoesNotCount(await LookedUp(node), "not believed by a host key or an SSH CA configured for it");

        }

        #endregion

        #region OnASharedConnection_ItCountsAsItsPeerIsHeld(Pin, OnMismatch, Counts)

        /// <summary>
        /// On a shared connection it is the SSH peer that is held to a host
        /// key: pinned, it counts; tolerated, it does not.
        /// </summary>
        [TestCase(true,  "refuse", true)]
        [TestCase(false, "accept", false)]
        public async Task OnASharedConnection_ItCountsAsItsPeerIsHeld(Boolean Pinned, String OnMismatch, Boolean Counts)
        {

            var port = await OverSSH();

            await using var node = await Node("""{ "address": "127.0.0.1", "transport": "SSH", "ssh": { "connection": "shared" } }""",
                                              $$"""[ { "id": "lc", "address": "127.0.0.1", "port": {{port}}, "user": "cs001", "hostKeyPins": [ "{{(Pinned ? print : notShown)}}" ], "onMismatch": "{{OnMismatch}}" } ]""");

            var answer = await LookedUp(node);

            if (Counts)
                Assert.That(answer.CountsAt, Is.EqualTo(SSHFPLevel.Resolver), answer.Why);
            else
                DoesNotCount(answer, "not believed by a host key or an SSH CA configured for it");

        }

        #endregion

        #region OnASharedConnectionNobodySaysTheHostKeyOf_ItDoesNotCount()

        /// <summary>
        /// A peer whoever added it does not say the host key of: taken for not
        /// held to anything.
        /// </summary>
        [Test]
        public async Task OnASharedConnectionNobodySaysTheHostKeyOf_ItDoesNotCount()
        {

            var port = await OverSSH();

            await using var connection = new SshSharedConnection("127.0.0.1",
                                                                 port,
                                                                 new SSHClientOptions {
                                                                     Username       = User_Id.Parse("cs001"),
                                                                     Credentials    = [ nodeKey ],
                                                                     VerifyHostKey  = _ => true
                                                                 });

            await using var node = await Node("""{ "address": "127.0.0.1", "transport": "SSH", "ssh": { "connection": "shared" } }""");

            node.AddSSHPeer(new SSHPeer(DomainName.Parse("127.0.0.1"), port, connection));

            DoesNotCount(await LookedUp(node), "not believed by a host key or an SSH CA configured for it");

        }

        #endregion

        #region AConnectionIsHeldToWhatIsConfiguredForIt()

        /// <summary>
        /// What an ssh:// connection says of the host key of the peer it shares:
        /// one of its pins, or a host certificate of one of its CAs - not one it
        /// tolerates, learned on first use, or adopted from SSHFP records.
        /// </summary>
        [Test]
        public void AConnectionIsHeldToWhatIsConfiguredForIt()
        {

            SshHostKeyTrust Trust(String[] Pins, String? Learned = null, SSHFPAnswer? Answer = null)

                => new (Pins:               Pins,
                        Learned:            Learned,
                        TrustOnFirstUse:    SshTrustOnFirstUse.HostKey,
                        OnPinMismatch:      SshOnPinMismatch.Accept,
                        PasswordMayBeSent:  false,
                        Host:               Host,
                        Port:               IPPort.Parse(22),
                        SSHFP:              Answer is null ? SSHFPLevel.Off : SSHFPLevel.DNSSEC) {
                       SSHFPAnswer = Answer
                   };

            var blob       = hostKey.PublicKeyBlob;
            var pinned     = Trust([ print ]);
            var tolerated  = Trust([ notShown ]);
            var learned    = Trust([], print);
            var adopted    = Trust([], null, new SSHFPAnswer(Host, [ print ], SSHFPLevel.DNSSEC, "the name server 192.0.2.53:853 (TLS)", false, "named"));

            Assert.Multiple(() => {

                foreach (var (trust, held, what) in new[] { (pinned,    true,  "pinned"),
                                                            (tolerated, false, "tolerated"),
                                                            (learned,   false, "learned on first use"),
                                                            (adopted,   false, "adopted from SSHFP records") })
                {
                    Assert.That(trust.Verify(blob),    Is.True,            what + ": not used at all");
                    Assert.That(trust.IsHeldTo(blob),  Is.EqualTo(held),   what);
                }

            });

        }

        #endregion

    }

}
