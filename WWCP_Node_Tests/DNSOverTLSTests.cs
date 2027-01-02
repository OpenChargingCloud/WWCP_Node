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
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using Newtonsoft.Json.Linq;

using NUnit.Framework;
using NUnit.Framework.Interfaces;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using cloud.charging.open.protocols.WWCP.SSH;
using cloud.charging.open.protocols.WWCP.WebSockets;
using cloud.charging.open.protocols.WWCP.NetworkingNode;
using cloud.charging.open.protocols.WWCP.Node.Logins;
using cloud.charging.open.protocols.WWCP.Node.Serving;
using cloud.charging.open.protocols.WWCP.Node.TestKit;
using cloud.charging.open.protocols.WWCP.Node.Connections;
using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.Configuration;

using ConnectionType = cloud.charging.open.protocols.WWCP.Node.Connections.ConnectionType;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// "dns.tls" as the file says it, reads it and writes it back (white paper
    /// "DNS Push for OCPP", section 7.5).
    /// </summary>
    [TestFixture]
    public class DNSOverTLSConfigurationTests
    {

        #region WhatIsWrittenIsReadBack()

        /// <summary>
        /// Off, on 853 and a certificate required where it says nothing; what it was
        /// told is written back, and only that.
        /// </summary>
        [Test]
        public void WhatIsWrittenIsReadBack()
        {

            Assert.That(DNSConfiguration.TryParse(JObject.Parse("""{ "tls": { "enabled": true, "port": 8853, "clientCertificate": "optional" } }"""), out var full, out var error), Is.True, error);
            Assert.That(DNSConfiguration.TryParse(JObject.Parse("""{ "tls": { } }"""), out var bare, out error), Is.True, error);
            Assert.That(DNSConfiguration.TryParse(JObject.Parse("""{ }"""), out var none, out error), Is.True, error);

            Assert.Multiple(() => {

                Assert.That(full!.TLS!.IsEnabled,                  Is.True);
                Assert.That(full .TLS .PortInEffect.ToUInt16(),    Is.EqualTo(8853));
                Assert.That(full .TLS .ClientCertificateInEffect,  Is.EqualTo(DNSOverTLSClientCertificate.Optional));
                Assert.That(full .ToJSON()["tls"]!.ToString(Newtonsoft.Json.Formatting.None),
                            Is.EqualTo("""{"enabled":true,"port":8853,"clientCertificate":"optional"}"""));

                Assert.That(bare!.TLS!.IsEnabled,                  Is.False, "off where it says nothing");
                Assert.That(bare .TLS .PortInEffect.ToUInt16(),    Is.EqualTo(853));
                Assert.That(bare .TLS .ClientCertificateInEffect,  Is.EqualTo(DNSOverTLSClientCertificate.Required));
                Assert.That(bare .ToJSON()["tls"]!.ToString(Newtonsoft.Json.Formatting.None), Is.EqualTo("{}"));

                Assert.That(none!.TLS,                             Is.Null);
                Assert.That(none .ToJSON().ContainsKey("tls"),     Is.False);

            });

        }

        #endregion

        #region WhatIsNoneOfItIsRefused()

        [Test]
        public void WhatIsNoneOfItIsRefused()
        {

            static String Refused(String JSON)
            {
                Assert.That(DNSConfiguration.TryParse(JObject.Parse(JSON), out _, out var error), Is.False, "it was taken: " + JSON);
                return error!;
            }

            Assert.Multiple(() => {
                Assert.That(Refused("""{ "tls": true }"""),                                    Does.Contain("'dns.tls' must be an object"));
                Assert.That(Refused("""{ "tls": { "enabled": "yes" } }"""),                    Does.Contain("dns.tls.enabled"));
                Assert.That(Refused("""{ "tls": { "port": 70000 } }"""),                       Does.Contain("dns.tls.port"));
                Assert.That(Refused("""{ "tls": { "clientCertificate": "never" } }"""),        Does.Contain("'dns.tls.clientCertificate' is \"required\" or \"optional\", not \"never\""));
            });

        }

        #endregion

    }


    /// <summary>
    /// A node that serves DNS over TLS to the nodes below it (white paper "DNS Push
    /// for OCPP", section 7.5, decisions Q10 to Q12): names passed on to its own name
    /// servers, to clients whose certificate names a login whose group gives it
    /// "dns@open.charging.cloud" - and, where the file says "optional", to clients
    /// without one.
    /// </summary>
    [TestFixture]
    [NonParallelizable]
    public partial class DNSOverTLSTests
    {

        #region (class) TestNetworkingNode / TestNode

        private sealed class TestNetworkingNode() : AWWCPNetworkingNode(NetworkingNode_Id.Parse("lc"))
        {

            public WWCPWebSocketServer AttachWebSocketServer(MessageWebSocketServerSettings Settings)
            {

                var server = new WWCPWebSocketServer(
                                 this,
                                 Settings.Address,
                                 Settings.TCPPort,
                                 Settings.HTTPServiceName,
                                 Settings.Description,
                                 RequireAuthentication:       false,
                                 SecWebSocketProtocols:       Settings.SecWebSocketProtocols,
                                 ClientCertificateValidator:  Settings.ClientCertificateValidator,
                                 ClientCertificateRequired:   Settings.ClientCertificateRequired,
                                 CheckCertificateRevocation:  Settings.CheckCertificateRevocation,
                                 AutoStart:                   false
                             );

                WireWebSocketServer(server);

                return server;

            }

            public WWCPSshServer AttachSshServer(String Version)
                => AttachSshServer(new WWCPSshServer(this, Subsystem, [ $"ocpp{Version}" ]));

        }

        /// <summary>
        /// A node with one message server, switched off: its door - its logins, its
        /// groups, its accepted chains - is what DNS over TLS asks.
        /// </summary>
        private sealed class TestNode : WWCPNode
        {

            public TestNetworkingNode  Networking  { get; } = new ();

            public MessageServer       Stations    { get; }

            public TestNode(String      Directory,
                            DNSClient?  NameServers)

                : base(HTTPPort:          TestPorts.Free(),
                       AccountsPath:      Path.Combine(Directory, "accounts"),
                       ConfigFile:        new WWCPConfigFile(Path.Combine(Directory, WWCPConfigFile.DefaultFileName)),
                       CertificatesPath:  Path.Combine(Directory, "certificates"),
                       DNSClient:         NameServers,
                       LogToConsole:      false,
                       BridgeDebugLog:    false)

            {

                UseConnections(new ConnectionRules {
                                   Types                  = [ ConnectionType.CSMS ],
                                   NamesTheNodeItLeadsTo  = false
                               },
                               "lc@tests",
                               "ocpp");

                Stations = AddMessageServer(
                               new MessageServerProtocol(
                                   "OCPP",
                                   ConnectionUse.OCPP,
                                   [ "2.1" ],
                                   version    => [ $"ocpp{version}" ],
                                   connection => [ "ocpp2.1" ],
                                   Subsystem,
                                   () => Networking,
                                   (version, settings) => Networking.AttachWebSocketServer(settings),
                                   Networking.AttachSshServer
                               ),
                               new MessageServerSetup(
                                   new MessageServerConfiguration(Enabled: false, TCPPort: TestPorts.Free()),
                                   IPPort.Parse(2358),
                                   "ocpp",
                                   "charging station",
                                   new WebSocketSignInWords {
                                       Port         = "the WebSocket port of OCPP",
                                       Who          = "A charging station",
                                       PinnedLogin  = "the charging station",
                                       Realm        = "OCPP",
                                       Tags         = [ "ocpp", "station" ],
                                       InboundTags  = [ "ocpp", "station" ]
                                   },
                                   [ "ocpp", "station" ]
                               )
                           );

            }

        }

        #endregion

        #region (class) DoTConnection

        /// <summary>
        /// A connection of DNS over TLS as a station opens one: with its certificate,
        /// or without; questions one after another, each answer or the end.
        /// </summary>
        private sealed class DoTConnection : IAsyncDisposable
        {

            private readonly TcpClient  tcp;
            private readonly SslStream  tls;

            private DoTConnection(TcpClient TCP, SslStream TLS)
            {
                tcp = TCP;
                tls = TLS;
            }

            /// <summary>
            /// A connection whose handshake went through, or null where it was refused -
            /// or where nobody listened: why is in the output of the test, as null says
            /// neither.
            /// </summary>
            public static async Task<DoTConnection?> Open(IPPort Port, X509Certificate2? ClientCertificate, CancellationToken CancellationToken)
            {

                var tcp      = new TcpClient();
                var started  = Stopwatch.StartNew();

                try
                {

                    await tcp.ConnectAsync(System.Net.IPAddress.Loopback, Port.ToUInt16(), CancellationToken);

                    var tls = new SslStream(tcp.GetStream(), false, (_, _, _, _) => true);

                    using var timeout = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
                    timeout.CancelAfter(Patience);

                    await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions {
                                                            TargetHost                         = "localhost",
                                                            EnabledSslProtocols                = SslProtocols.Tls13 | SslProtocols.Tls12,
                                                            ClientCertificates                 = ClientCertificate is null ? null : [ ClientCertificate ],
                                                            LocalCertificateSelectionCallback  = ClientCertificate is null ? null : (_, _, _, _, _) => ClientCertificate
                                                        },
                                                        timeout.Token);

                    return new DoTConnection(tcp, tls);

                }
                catch (Exception e) when ((e is AuthenticationException or IOException or SocketException or OperationCanceledException) && !CancellationToken.IsCancellationRequested)
                {
                    TestContext.Out.WriteLine($"No connection of DNS over TLS to port {Port} after {started.ElapsedMilliseconds} ms: {e.GetType().Name}: {e.Message}");
                    tcp.Dispose();
                    return null;
                }

            }

            /// <summary>
            /// The answer to the question for the A record of the name, or null where
            /// the connection ended instead.
            /// </summary>
            public async Task<DNSPacket?> Ask(String Name, CancellationToken CancellationToken)
            {

                try
                {

                    using var timeout = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
                    timeout.CancelAfter(Patience);

                    var query   = DNSPacket.Query(DNSServiceName.Parse(Name), 1232, DNSResourceRecordTypes.A).ToByteArray();
                    var framed  = new Byte[query.Length + 2];

                    framed[0] = (Byte) (query.Length >> 8);
                    framed[1] = (Byte)  query.Length;
                    query.CopyTo(framed, 2);

                    await tls.WriteAsync(framed, timeout.Token);
                    await tls.FlushAsync(timeout.Token);

                    var length = new Byte[2];
                    await tls.ReadExactlyAsync(length, timeout.Token);

                    var answer = new Byte[(length[0] << 8) | length[1]];
                    await tls.ReadExactlyAsync(answer, timeout.Token);

                    return DNSPacket.Parse(IPSocket.Zero, IPSocket.Zero, new MemoryStream(answer));

                }
                catch (Exception e) when ((e is AuthenticationException or IOException or EndOfStreamException or SocketException or OperationCanceledException or ObjectDisposedException) && !CancellationToken.IsCancellationRequested)
                {
                    return null;
                }

            }

            private readonly Queue<Byte[]> early = new ();

            private async Task Write(Byte[] Message, CancellationToken CancellationToken)
            {

                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
                timeout.CancelAfter(Patience);

                var framed = new Byte[Message.Length + 2];

                framed[0] = (Byte) (Message.Length >> 8);
                framed[1] = (Byte)  Message.Length;
                Message.CopyTo(framed, 2);

                await tls.WriteAsync(framed, timeout.Token);
                await tls.FlushAsync(timeout.Token);

            }

            /// <summary>
            /// The next message of the stream, or null where it ended or nothing came in time.
            /// </summary>
            private async Task<Byte[]?> Next(TimeSpan Within, CancellationToken CancellationToken)
            {

                if (early.Count > 0)
                    return early.Dequeue();

                try
                {

                    using var timeout = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
                    timeout.CancelAfter(Within > TimeSpan.Zero ? Within : TimeSpan.FromMilliseconds(1));

                    var length = new Byte[2];
                    await tls.ReadExactlyAsync(length, timeout.Token);

                    var message = new Byte[(length[0] << 8) | length[1]];
                    await tls.ReadExactlyAsync(message, timeout.Token);

                    return message;

                }
                catch (Exception e) when ((e is AuthenticationException or IOException or EndOfStreamException or SocketException or OperationCanceledException or ObjectDisposedException) && !CancellationToken.IsCancellationRequested)
                {
                    return null;
                }

            }

            /// <summary>
            /// The response to a SUBSCRIBE of the A records of the name (RFC 8765), or null
            /// where the connection ended instead. What came before it is kept for later.
            /// </summary>
            public async Task<DSOMessage?> Subscribe(UInt16 MessageId, String Name, CancellationToken CancellationToken)
            {

                await Write(DSOMessage.Request(MessageId, new DSOSubscribeTLV(DNSServiceName.Parse(Name), DNSResourceRecordTypes.A)).ToByteArray(), CancellationToken);

                var deadline  = DateTimeOffset.UtcNow + Patience;
                var later     = new List<Byte[]>();

                try
                {
                    while (await Next(deadline - DateTimeOffset.UtcNow, CancellationToken) is Byte[] message)
                    {

                        if (DSOMessage.TryParse(message, out var dso, out _) &&
                            dso.Kind      == DSOMessageKind.Response &&
                            dso.MessageId == MessageId)
                        {
                            return dso;
                        }

                        later.Add(message);

                    }
                }
                finally
                {
                    foreach (var message in later)
                        early.Enqueue(message);
                }

                return null;

            }

            /// <summary>
            /// Whether a PUSH with the given address comes within the given time.
            /// </summary>
            public async Task<Boolean> Pushed(String Address, TimeSpan Within, CancellationToken CancellationToken)
            {

                var address   = System.Net.IPAddress.Parse(Address).GetAddressBytes();
                var deadline  = DateTimeOffset.UtcNow + Within;

                while (await Next(deadline - DateTimeOffset.UtcNow, CancellationToken) is Byte[] message)
                {
                    if (DSOMessage.TryParse(message, out var dso, out _) &&
                        dso.Kind                     == DSOMessageKind.Unidirectional &&
                        dso.PrimaryTLV?.Type         == DSOType.Push &&
                        dso.PrimaryTLV.Data.Span.IndexOf(address) >= 0)
                    {
                        return true;
                    }
                }

                return false;

            }

            public async ValueTask DisposeAsync()
            {
                await tls.DisposeAsync();
                tcp.Dispose();
            }

        }

        #endregion

        #region Data

        private const String           Subsystem   = "ocpp@tests.open.charging.cloud";
        private const String           Name        = "csms.example.test";
        private const String           PushedName  = "push.example.test";

        /// <summary>
        /// How long what is to happen may take: long, as several test runs may share the
        /// machine. Nothing here waits it out - what is refused is refused at once.
        /// </summary>
        private static readonly TimeSpan Patience  = TimeSpan.FromSeconds(30);

        /// <summary>
        /// How long what a node does by itself may take. Its DNS client gives a connection and its
        /// TLS handshake five seconds each, and a name server that took longer is subscribed at
        /// again after a minute: one handshake too slow on a busy machine, and a wait of less
        /// than that was in vain.
        /// </summary>
        private static readonly TimeSpan OverARetry = TimeSpan.FromSeconds(120);

        /// <summary>
        /// How long a whole test may take, in milliseconds: several waits of that length.
        /// </summary>
        private const Int32            AtMost      = 480000;

        private String                 directory   = "";
        private readonly List<WWCPNode> nodes      = [];
        private readonly List<String>  said        = [];

        private DNSServer?             nameServer;
        private InMemoryDNSZone?       zone;
        private DNSClient?             nameServerClient;

        #endregion

        #region OneTimeSetUp / OneTimeTearDown / SetUp / TearDown

        [OneTimeSetUp]
        public async Task StartTheNameServer()
        {

            // The name pushed has a TTL of a second: the push proxy asks again soon.
            zone = new InMemoryDNSZone().Add(new A(DomainName.Parse(Name + "."),
                                                   DNSQueryClasses.IN,
                                                   TimeSpan.FromMinutes(5),
                                                   IPv4Address.Parse("127.0.0.42"))).
                                         Add(PushedA("127.0.0.50"));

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
                                   QueryTimeout:   Patience,
                                   UseQueryCache:  false
                               );

        }

        [OneTimeTearDown]
        public async Task StopTheNameServer()
        {

            if (nameServerClient is not null)
                await nameServerClient.DisposeAsync();

            if (nameServer is not null)
                await nameServer.Stop();

        }

        [SetUp]
        public void SetUp()
        {
            directory = TestNodes.TemporaryDirectory("dns-over-tls");
            Directory.CreateDirectory(directory);
            lock (said) said.Clear();
        }

        [TearDown]
        public async Task TearDown()
        {

            // What the nodes said of the service, where a test failed: a handshake that
            // failed there, or a port it did not get, is in their log alone.
            if (TestContext.CurrentContext.Result.Outcome.Status == TestStatus.Failed)
                lock (said)
                    foreach (var line in said.Where(line => line.Contains(WWCPNode.DNSOverTLSLabel, StringComparison.Ordinal)))
                        TestContext.Out.WriteLine(line);

            foreach (var node in nodes)
            {
                try { await node.DisposeAsync(); } catch (Exception) { }
            }

            nodes.Clear();

            TestNodes.Remove(directory);

        }

        #endregion


        #region (helpers) Certificate(Name, Server) / Started(TLSSection, WithIdentity) / Said(Text) / Until(Condition)

        /// <summary>
        /// A self-signed certificate with its key, through a PKCS#12 so that Windows'
        /// TLS signs with it: for 127.0.0.1 as a server's, or as a client's.
        /// </summary>
        private static X509Certificate2 Certificate(String Name, Boolean Server)
        {

            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

            var request = new CertificateRequest($"CN={Name}", key, HashAlgorithmName.SHA256);

            if (Server)
            {
                var names = new SubjectAlternativeNameBuilder();
                names.AddIpAddress(System.Net.IPAddress.Loopback);
                names.AddDnsName("localhost");
                request.CertificateExtensions.Add(names.Build());
            }

            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([ new Oid(Server ? "1.3.6.1.5.5.7.3.1" : "1.3.6.1.5.5.7.3.2") ], false));

            using var ephemeral = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));

            return X509CertificateLoader.LoadPkcs12(ephemeral.Export(X509ContentType.Pkcs12), null, X509KeyStorageFlags.Exportable);

        }

        /// <summary>
        /// A node with "dns.tls" on, on a port of its own, as the given rule for client
        /// certificates says, and - where asked - a TLS server identity in its store.
        /// </summary>
        private async Task<(TestNode Node, IPPort Port)> Started(String             ClientCertificate  = "required",
                                                                 Boolean            WithIdentity       = true,
                                                                 IPPort?            Port               = null,
                                                                 String?            Push               = null,
                                                                 CancellationToken  CancellationToken  = default)
        {

            // A port somebody else took before the node could bind it does not keep the node from
            // starting: it only serves no DNS over TLS. Every connection was refused then, which
            // looked like a handshake that was - so the port is asked for again as well.
            for (var attempt = 1; ; attempt++)
            {

                var port = IPPort.Zero;

                var node = await TestPorts.StartedOnFreshPorts(() => {

                    port = Port ?? TestPorts.Free();

                    File.WriteAllText(Path.Combine(directory, WWCPConfigFile.DefaultFileName),
                                      $$"""
                                      {
                                        "nts":   { "groups": { "legal": { "enabled": false } } },
                                        "dns":   { "tls": { "enabled": true, "port": {{port}}, "clientCertificate": "{{ClientCertificate}}" }{{(Push is null ? "" : $", \"push\": {Push}")}} }
                                      }
                                      """);

                    var made = new TestNode(directory, nameServerClient) { DNSOverTLSHandshakeWithin = Patience };

                    made.Log.OnLogged += entry => { lock (said) said.Add(entry.Message); };

                    // Once only: a second start is of the same store.
                    if (WithIdentity && !made.Certificates.ByKind(CertificateKind.TLSServerIdentity).Any())
                    {
                        using var identity = Certificate("lc.example.test", Server: true);
                        Assert.That(made.Certificates.Import(identity.Export(X509ContentType.Pkcs12), CertificateKind.TLSServerIdentity, null, "dns-tls", out _, out var refused),
                                    Is.True, refused);
                    }

                    nodes.Add(made);

                    return made;

                }, CancellationToken);

                // Without an identity, or on a port the test chose, not being served is what is tested.
                if (!WithIdentity || Port is not null || node.DNSOverTLSServedOn is not null)
                    return (node, port);

                if (attempt == TestPorts.StartAttempts)
                    Assert.Fail($"DNS over TLS is not served: {node.DNSOverTLSProblem}");

                TestContext.Progress.WriteLine($"{node.DNSOverTLSProblem} - started again on a fresh port, attempt {attempt + 1} of {TestPorts.StartAttempts}.");

                nodes.Remove(node);
                await node.DisposeAsync();

            }

        }

        private static A PushedA(String Address)

            => new (DomainName.Parse(PushedName + "."),
                    DNSQueryClasses.IN,
                    TimeSpan.FromSeconds(1),
                    IPv4Address.Parse(Address));

        /// <summary>
        /// The name pushed as it was before a test changed it.
        /// </summary>
        private void PushedNameAsItWas()
        {
            zone!.Remove(DNSServiceName.Parse(PushedName), DNSResourceRecordTypes.A);
            zone. Add   (PushedA("127.0.0.50"));
        }

        private Boolean Said(String Text)
        {
            lock (said)
                return said.Any(line => line.Contains(Text, StringComparison.Ordinal));
        }

        private static async Task<Boolean> Until(Func<Boolean> Condition, TimeSpan? Within = null, CancellationToken CancellationToken = default)
        {

            var deadline = DateTimeOffset.UtcNow + (Within ?? OverARetry);

            while (!Condition())
            {
                if (DateTimeOffset.UtcNow > deadline)
                    return false;
                await Task.Delay(25, CancellationToken);
            }

            return true;

        }

        /// <summary>
        /// The login listed with the key of the given certificate, in the given group.
        /// </summary>
        private static void Pinned(TestNode Node, String Login, X509Certificate2 Certificate, String? Group = null)
        {
            Assert.That(Node.Stations.Logins.TryAddKeyPin(User_Id.Parse(Login), KeyPin.FromCertificate(Certificate).ToCurl(), null, Group, I18NString.Create("tests"), null, out _, out var error),
                        Is.True, error);
        }

        private static IEnumerable<String> AddressesIn(DNSPacket? Answer)
            => Answer?.AnswerRRs.OfType<A>().Select(a => a.IPv4Address.ToString()) ?? [];

        #endregion


        #region AStationWhoseKeyIsPinnedResolvesNames

        /// <summary>
        /// A station whose key is pinned for its login, in the default group - which
        /// gives "dns@open.charging.cloud" -, is let in, has the names of the node's
        /// name servers, and is listed among the connections by its login.
        /// </summary>
        [Test]
        [CancelAfter(AtMost)]
        public async Task AStationWhoseKeyIsPinnedResolvesNames(CancellationToken CancellationToken)
        {

            var (node, port)     = await Started(CancellationToken: CancellationToken);
            using var station    = Certificate("cs001", Server: false);

            Pinned(node, "cs001", station);

            Assert.That(node.DNSOverTLSServedOn, Is.EqualTo(port), node.DNSOverTLSProblem);

            await using var connection = await DoTConnection.Open(port, station, CancellationToken);

            Assert.That(connection, Is.Not.Null, "the handshake was refused");

            var answer = await connection!.Ask(Name, CancellationToken);
            var json   = node.DNSConfigurationJSON();

            Assert.Multiple(() => {
                Assert.That(AddressesIn(answer),                                               Is.EqualTo(new[] { "127.0.0.42" }));
                Assert.That(answer!.AuthoritativeAnswer,                                       Is.False, "the node answers for no zone of its own");
                Assert.That(node.DNSOverTLSConnections.Select(c => c.Login),                   Is.EqualTo(new[] { "cs001" }));
                Assert.That(json["tls"]!.ToString(Newtonsoft.Json.Formatting.None),            Is.EqualTo($$"""{"enabled":true,"port":{{port}},"clientCertificate":"required"}"""));
                Assert.That(json["tlsStatus"]!["served"]!.Value<Boolean>(),                    Is.True);
                Assert.That(json["tlsStatus"]!["listener"]!.Value<String>(),                   Is.EqualTo("dns-tls"));
                Assert.That(json["tlsStatus"]!["connections"]![0]!["login"]!.Value<String>(), Is.EqualTo("cs001"));
                Assert.That(Said($"DNS over TLS is served on port {port}"),                    Is.True);
            });

        }

        #endregion

        #region WithoutACertificateNothingIsAnsweredWhereOneIsRequired

        /// <summary>
        /// "required": a client without a certificate is answered nothing, and one
        /// whose key is no login's and whose certificate leads to no accepted chain
        /// neither - and the log says why.
        /// </summary>
        [Test]
        [CancelAfter(AtMost)]
        public async Task WithoutACertificateNothingIsAnsweredWhereOneIsRequired(CancellationToken CancellationToken)
        {

            var (node, port)     = await Started(CancellationToken: CancellationToken);
            using var stranger   = Certificate("cs404", Server: false);

            await using var without = await DoTConnection.Open(port, null, CancellationToken);
            await using var unknown = await DoTConnection.Open(port, stranger, CancellationToken);

            var answerWithout = without is null ? null : await without.Ask(Name, CancellationToken);
            var answerUnknown = unknown is null ? null : await unknown.Ask(Name, CancellationToken);

            Assert.Multiple(() => {
                Assert.That(answerWithout,                         Is.Null, "answered without a certificate");
                Assert.That(answerUnknown,                         Is.Null, "answered a certificate nobody knows");
                Assert.That(node.DNSOverTLSConnections,            Is.Empty);
                Assert.That(Said("DNS over TLS: 127.0.0.1"),       Is.True, String.Join(Environment.NewLine, said));
                Assert.That(Said("was turned away: its certificate was refused"), Is.True, String.Join(Environment.NewLine, said));
            });

        }

        #endregion

        #region WithoutACertificateNamesAreAnsweredWhereOneIsOptional

        /// <summary>
        /// "optional": a client without a certificate resolves names, and is listed
        /// without a login; one with a certificate nobody knows is still turned away.
        /// </summary>
        [Test]
        [CancelAfter(AtMost)]
        public async Task WithoutACertificateNamesAreAnsweredWhereOneIsOptional(CancellationToken CancellationToken)
        {

            var (node, port)     = await Started(ClientCertificate: "optional", CancellationToken: CancellationToken);
            using var stranger   = Certificate("cs404", Server: false);

            await using var without = await DoTConnection.Open(port, null, CancellationToken);

            Assert.That(without, Is.Not.Null, "the handshake was refused");

            var answer = await without!.Ask(Name, CancellationToken);

            await using var unknown = await DoTConnection.Open(port, stranger, CancellationToken);

            var answerUnknown = unknown is null ? null : await unknown.Ask(Name, CancellationToken);

            Assert.Multiple(() => {
                Assert.That(AddressesIn(answer),                                Is.EqualTo(new[] { "127.0.0.42" }));
                Assert.That(node.DNSOverTLSConnections.Select(c => c.Login),    Is.EqualTo(new String?[] { null }));
                Assert.That(answerUnknown,                                      Is.Null, "a certificate it shows is judged, optional or not");
            });

        }

        #endregion

        #region ConnectionsAreAskedAgain_WhileTheyEnd

        /// <summary>
        /// The connections are asked whether they may go on while they end: a recheck that
        /// comes upon one just gone goes on with the next, as whoever changed a login waits
        /// for it.
        /// </summary>
        [Test]
        [CancelAfter(AtMost)]
        public async Task ConnectionsAreAskedAgain_WhileTheyEnd(CancellationToken CancellationToken)
        {

            var (node, port)     = await Started(CancellationToken: CancellationToken);
            using var station    = Certificate("cs005", Server: false);

            Pinned(node, "cs005", station);

            using var over       = new CancellationTokenSource();

            var asking           = Enumerable.Range(0, 4).Select(_ => Task.Run(() => {
                                       while (!over.IsCancellationRequested)
                                           node.RecheckSSHSessions();
                                   })).ToArray();

            try
            {
                for (var round = 0; round < 25; round++)
                {

                    var connections = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => DoTConnection.Open(port, station, CancellationToken)));

                    Assert.That(connections, Has.None.Null);
                    Assert.That(AddressesIn(await connections[0]!.Ask(Name, CancellationToken)), Is.EqualTo(new[] { "127.0.0.42" }));

                    await Task.WhenAll(connections.Select(connection => connection!.DisposeAsync().AsTask()));

                }
            }
            finally
            {
                over.Cancel();
            }

            Assert.That(async () => await Task.WhenAll(asking).WaitAsync(CancellationToken), Throws.Nothing);

        }

        #endregion

        #region AGroupWithoutTheChannelIsTurnedAway

        /// <summary>
        /// A login whose group does not give it "dns@open.charging.cloud" is turned
        /// away, its key pinned or not - and the log names the group.
        /// </summary>
        [Test]
        [CancelAfter(AtMost)]
        public async Task AGroupWithoutTheChannelIsTurnedAway(CancellationToken CancellationToken)
        {

            var (node, port)     = await Started(CancellationToken: CancellationToken);
            using var station    = Certificate("cs002", Server: false);

            Assert.That(node.Stations.Logins.TryAddOrUpdateGroup("ocpponly", "OCPP alone", true,
                                                                 [ AuthMethod.KeyPin, AuthMethod.Certificate ],
                                                                 [ WebSocketClientAuthentication.TLSClientCertificate ],
                                                                 null, [], out var error, out _),
                        Is.True, error);

            Pinned(node, "cs002", station, "ocpponly");

            await using var connection = await DoTConnection.Open(port, station, CancellationToken);

            var answer = connection is null ? null : await connection.Ask(Name, CancellationToken);

            Assert.Multiple(() => {
                Assert.That(answer,                                                         Is.Null);
                Assert.That(Said("which does not give it dns@open.charging.cloud"),         Is.True, String.Join(Environment.NewLine, said));
                Assert.That(Said("the login 'cs002' is in the login group 'ocpponly'"),     Is.True, String.Join(Environment.NewLine, said));
            });

        }

        #endregion

        #region AConnectionEndsWhenItsKeyIsTakenAway

        /// <summary>
        /// A connection is asked again whether it may go on, as an SSH session is: the
        /// key pin taken away, it is let go of at once - and the log says so.
        /// </summary>
        [Test]
        [CancelAfter(AtMost)]
        public async Task AConnectionEndsWhenItsKeyIsTakenAway(CancellationToken CancellationToken)
        {

            var (node, port)     = await Started(CancellationToken: CancellationToken);
            using var station    = Certificate("cs003", Server: false);

            Pinned(node, "cs003", station);

            await using var connection = await DoTConnection.Open(port, station, CancellationToken);

            Assert.That(AddressesIn(await connection!.Ask(Name, CancellationToken)), Is.EqualTo(new[] { "127.0.0.42" }));

            Assert.That(node.Stations.Logins.TryRemoveKeyPin(User_Id.Parse("cs003"), KeyPin.FromCertificate(station).ToCurl(), out var error),
                        Is.True, error);

            Assert.That(await Until(() => node.DNSOverTLSConnections.Count == 0, CancellationToken: CancellationToken), Is.True, "the connection is still there");

            await Assert.MultipleAsync(async () => {
                Assert.That(await connection.Ask(Name, CancellationToken),                         Is.Null);
                Assert.That(Said("'cs003' from 127.0.0.1"),                     Is.True, String.Join(Environment.NewLine, said));
                Assert.That(Said("was let go of"),                              Is.True, String.Join(Environment.NewLine, said));
            });

        }

        #endregion

        #region WithoutAnIdentityItIsNotServed_UntilThereIsOne

        /// <summary>
        /// No TLS server identity for "dns-tls": not served, said in the log and on the
        /// page - the node runs all the same; one put in, it is served without a restart.
        /// </summary>
        [Test]
        [CancelAfter(AtMost)]
        public async Task WithoutAnIdentityItIsNotServed_UntilThereIsOne(CancellationToken CancellationToken)
        {

            var (node, port)     = await Started(WithIdentity: false, CancellationToken: CancellationToken);
            using var station    = Certificate("cs004", Server: false);

            Pinned(node, "cs004", station);

            Assert.Multiple(() => {
                Assert.That(node.DNSOverTLSServedOn,                                        Is.Null);
                Assert.That(node.DNSOverTLSProblem,                                         Does.Contain("no TLS server identity for the listener 'dns-tls'"));
                Assert.That(node.DNSConfigurationJSON()["tlsStatus"]!["problem"]!.Value<String>(), Does.Contain("'dns-tls'"));
            });

            using var identity = Certificate("lc.example.test", Server: true);

            Assert.That(node.Certificates.Import(identity.Export(X509ContentType.Pkcs12), CertificateKind.TLSServerIdentity, null, "dns-tls", out _, out var refused),
                        Is.True, refused);

            Assert.That(await Until(() => node.DNSOverTLSServedOn is not null, CancellationToken: CancellationToken), Is.True, node.DNSOverTLSProblem);

            await using var connection = await DoTConnection.Open(port, station, CancellationToken);

            Assert.That(AddressesIn(connection is null ? null : await connection.Ask(Name, CancellationToken)), Is.EqualTo(new[] { "127.0.0.42" }));
            Assert.That(node.DNSOverTLSProblem, Is.Null);

        }

        #endregion

        #region APortThatIsTakenIsSaid_AndTheNodeRuns

        /// <summary>
        /// The port of DNS over TLS taken by another: said in the log and on the page,
        /// with what took it where the system says; the node starts all the same.
        /// </summary>
        [Test]
        [CancelAfter(AtMost)]
        public async Task APortThatIsTakenIsSaid_AndTheNodeRuns(CancellationToken CancellationToken)
        {

            var (first, port)    = await Started(CancellationToken: CancellationToken);

            Assert.That(first.DNSOverTLSServedOn, Is.EqualTo(port), first.DNSOverTLSProblem);

            var otherDirectory   = directory;
            directory            = TestNodes.TemporaryDirectory("dns-over-tls");
            Directory.CreateDirectory(directory);

            try
            {

                var (second, _) = await Started(Port: port, CancellationToken: CancellationToken);

                Assert.Multiple(() => {
                    Assert.That(second.DNSOverTLSServedOn,  Is.Null);
                    Assert.That(second.DNSOverTLSProblem,   Does.Contain("DNS over TLS").And.Contain(port.ToString()).And.Contain("is not served (dns.tls)"));
                    Assert.That(first .DNSOverTLSServedOn,  Is.EqualTo(port), "the first lost its port");
                });

            }
            finally
            {
                TestNodes.Remove(otherDirectory);
            }

        }

        #endregion

        #region ALoginSubscribes_AndIsPushedAChange

        /// <summary>
        /// Step 7b: a station whose certificate named its login subscribes over DNS over
        /// TLS where "dns.push" is on, has the records at once and a change pushed - the
        /// node's push proxy watches the name upwards. Logged as at the SSH logins, and
        /// counted on the page. "dns.tls" off ends the subscription, and the push proxy
        /// goes with it where no other logins have it.
        /// </summary>
        [Test]
        [CancelAfter(AtMost)]
        public async Task ALoginSubscribes_AndIsPushedAChange(CancellationToken CancellationToken)
        {

            try
            {

                var (node, port)     = await Started(Push: """{ "enabled": true }""", CancellationToken: CancellationToken);
                using var station    = Certificate("cs001", Server: false);

                Pinned(node, "cs001", station);

                await using var connection = await DoTConnection.Open(port, station, CancellationToken);

                Assert.That(connection, Is.Not.Null, "the handshake was refused");

                var subscribed = await connection!.Subscribe(1, PushedName, CancellationToken);

                Assert.That(subscribed?.ResponseCode,                        Is.EqualTo(DNSResponseCodes.NoError));
                Assert.That(await connection.Pushed("127.0.0.50", Patience, CancellationToken), Is.True, "the records were not pushed at once");

                zone!.Add(PushedA("127.0.0.51"));

                Assert.That(await connection.Pushed("127.0.0.51", Patience, CancellationToken), Is.True, "the change upstream was not pushed");

                var status = node.DNSConfigurationJSON()["tlsStatus"]!;

                Assert.Multiple(() => {
                    Assert.That(node.DNSPushSubscriptionsOf("cs001"),                          Is.EqualTo(1));
                    Assert.That(node.DNSPushProxy,                                             Is.Not.Null);
                    Assert.That(status["push"]!.Value<Boolean>(),                              Is.True);
                    Assert.That(status["connections"]![0]!["subscriptions"]!.Value<Int32>(),   Is.EqualTo(1));
                    Assert.That(Said("The logins of DNS over TLS may subscribe to names (DNS Push), at most 32 per login"), Is.True, String.Join(Environment.NewLine, said));
                    Assert.That(Said("DNS Push: 'cs001' subscribed to push.example.test A."),  Is.True, "the subscription is not logged");
                });

                Assert.That(node.TryUpdateDNSConfiguration(JObject.Parse("""{ "tls": { "enabled": false } }"""), out var error), Is.True, error);

                Assert.That(await Until(() => node.DNSOverTLSServedOn is null && node.DNSPushProxy is null, CancellationToken: CancellationToken), Is.True, "the push proxy is still there");
                Assert.That(await Until(() => Said("DNS Push: the subscription of 'cs001' to push.example.test A ended: its session ended."), CancellationToken: CancellationToken),
                            Is.True, String.Join(Environment.NewLine, said));

            }
            finally
            {
                PushedNameAsItWas();
            }

        }

        #endregion

        #region WithoutACertificate_ASubscriptionIsNotImplemented

        /// <summary>
        /// "optional": a client without a certificate resolves names, but a SUBSCRIBE is
        /// answered DSOTYPENI, as by a name server that knows no DNS Push (decision Q11) -
        /// while a login on the same node subscribes.
        /// </summary>
        [Test]
        [CancelAfter(AtMost)]
        public async Task WithoutACertificate_ASubscriptionIsNotImplemented(CancellationToken CancellationToken)
        {

            var (node, port)     = await Started("optional", Push: """{ "enabled": true }""", CancellationToken: CancellationToken);
            using var station    = Certificate("cs002", Server: false);

            Pinned(node, "cs002", station);

            await using var without  = await DoTConnection.Open(port, null, CancellationToken);
            await using var with     = await DoTConnection.Open(port, station, CancellationToken);

            Assert.That(without, Is.Not.Null, "the handshake without a certificate was refused");
            Assert.That(with,    Is.Not.Null, "the handshake with a certificate was refused");

            var refused    = await without!.Subscribe(1, PushedName, CancellationToken);
            var answer     = await without. Ask(Name, CancellationToken);
            var subscribed = await with!.   Subscribe(1, PushedName, CancellationToken);

            Assert.Multiple(() => {
                Assert.That(refused?.ResponseCode,                    Is.EqualTo(DNSResponseCodes.DSOTypeNotImplemented));
                Assert.That(AddressesIn(answer),                      Is.EqualTo(new[] { "127.0.0.42" }), "names are no longer answered after the SUBSCRIBE");
                Assert.That(subscribed?.ResponseCode,                 Is.EqualTo(DNSResponseCodes.NoError), "the login could not subscribe");
                Assert.That(node.DNSPushSubscriptionsOf("cs002"),     Is.EqualTo(1));
                Assert.That(node.DNSConfigurationJSON()["tlsStatus"]!["connections"]!.Select(connection => connection["subscriptions"]!.Value<Int32>()).Order(),
                            Is.EqualTo(new[] { 0, 1 }));
            });

        }

        #endregion

        #region ADNSPushChange_EndsTheConnectionsOfLogins_WhichFindItOnTheirReturn

        /// <summary>
        /// "dns.push" off: a login's SUBSCRIBE is answered DSOTYPENI. Switched on while
        /// it is connected, its connection ends - one without a certificate goes on -,
        /// and connected again it subscribes.
        /// </summary>
        [Test]
        [CancelAfter(AtMost)]
        public async Task ADNSPushChange_EndsTheConnectionsOfLogins_WhichFindItOnTheirReturn(CancellationToken CancellationToken)
        {

            var (node, port)     = await Started("optional", CancellationToken: CancellationToken);
            using var station    = Certificate("cs004", Server: false);

            Pinned(node, "cs004", station);

            await using var without  = await DoTConnection.Open(port, null, CancellationToken);
            await using var before   = await DoTConnection.Open(port, station, CancellationToken);

            Assert.That(without, Is.Not.Null);
            Assert.That(before,  Is.Not.Null);

            Assert.That((await before!.Subscribe(1, PushedName, CancellationToken))?.ResponseCode, Is.EqualTo(DNSResponseCodes.DSOTypeNotImplemented));
            Assert.That(node.DNSConfigurationJSON()["tlsStatus"]!["push"]!.Value<Boolean>(), Is.False);

            Assert.That(node.TryUpdateDNSConfiguration(JObject.Parse("""{ "push": { "enabled": true } }"""), out var error), Is.True, error);

            Assert.That(await Until(() => node.DNSOverTLSConnections.All(connection => connection.Login is null), CancellationToken: CancellationToken), Is.True, "the login's connection is still there");

            await Assert.MultipleAsync(async () => {
                Assert.That(await before.Ask(Name, CancellationToken),                                     Is.Null, "the login's connection still answers");
                Assert.That(AddressesIn(await without!.Ask(Name, CancellationToken)),                      Is.EqualTo(new[] { "127.0.0.42" }), "the connection without a certificate ended as well");
                Assert.That(Said("'cs004' from 127.0.0.1"),                             Is.True, String.Join(Environment.NewLine, said));
                Assert.That(Said("was let go of: 'dns.push' changed"),                  Is.True, String.Join(Environment.NewLine, said));
                Assert.That(node.DNSConfigurationJSON()["tlsStatus"]!["push"]!.Value<Boolean>(), Is.True);
            });

            await using var after = await DoTConnection.Open(port, station, CancellationToken);

            Assert.That((await after!.Subscribe(1, PushedName, CancellationToken))?.ResponseCode, Is.EqualTo(DNSResponseCodes.NoError));

        }

        #endregion

        #region ChangedOnThePage_ItIsServedAnew

        /// <summary>
        /// A page that sends only "clientCertificate" keeps the service on, on its
        /// port, and the next handshake is judged by the new rule; a certificate
        /// required again ends a connection without one at once; "enabled": false lets
        /// go of the port.
        /// </summary>
        [Test]
        [CancelAfter(AtMost)]
        public async Task ChangedOnThePage_ItIsServedAnew(CancellationToken CancellationToken)
        {

            var (node, port)  = await Started(CancellationToken: CancellationToken);

            Assert.That(node.TryUpdateDNSConfiguration(JObject.Parse("""{ "tls": { "clientCertificate": "optional" } }"""), out var error), Is.True, error);

            Assert.That(await Until(() => node.DNSOverTLSServedOn is not null &&
                                          node.DNSConfigurationJSON()["tlsStatus"]!["clientCertificate"]!.Value<String>() == "optional", CancellationToken: CancellationToken),
                        Is.True, node.DNSOverTLSProblem);

            await Until(() => node.DNSOverTLSServedOn is not null, CancellationToken: CancellationToken);

            await using (var without = await DoTConnection.Open(port, null, CancellationToken))
            {

                Assert.That(AddressesIn(without is null ? null : await without.Ask(Name, CancellationToken)), Is.EqualTo(new[] { "127.0.0.42" }));

                Assert.That(node.TryUpdateDNSConfiguration(JObject.Parse("""{ "tls": { "clientCertificate": "required" } }"""), out error), Is.True, error);

                Assert.That(await Until(() => node.DNSOverTLSConnections.Count == 0, CancellationToken: CancellationToken), Is.True, "the connection without a certificate is still there");
                Assert.That(await without!.Ask(Name, CancellationToken),                                Is.Null);
                Assert.That(Said("a client certificate is required now"),           Is.True, String.Join(Environment.NewLine, said));

            }

            Assert.That(node.TryUpdateDNSConfiguration(JObject.Parse("""{ "tls": { "enabled": false } }"""), out error), Is.True, error);

            Assert.That(await Until(() => node.DNSOverTLSServedOn is null, CancellationToken: CancellationToken), Is.True);

            using var probe = new TcpClient();

            Assert.That(async () => await probe.ConnectAsync(System.Net.IPAddress.Loopback, port.ToUInt16(), CancellationToken),
                        Throws.InstanceOf<SocketException>(), "the port is still open");

            Assert.That(File.ReadAllText(Path.Combine(directory, WWCPConfigFile.DefaultFileName)), Does.Contain("\"clientCertificate\": \"required\"").And.Contain("\"enabled\": false"));

        }

        #endregion

    }

}
