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

using Newtonsoft.Json.Linq;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

using cloud.charging.open.protocols.WWCP.SSH;
using cloud.charging.open.protocols.WWCP.WebSockets;
using cloud.charging.open.protocols.WWCP.NetworkingNode;
using cloud.charging.open.protocols.WWCP.Node.Web;
using cloud.charging.open.protocols.WWCP.Node.Logins;
using cloud.charging.open.protocols.WWCP.Node.Serving;
using cloud.charging.open.protocols.WWCP.Node.TestKit;
using cloud.charging.open.protocols.WWCP.Node.Connections;
using cloud.charging.open.protocols.WWCP.Node.Configuration;

using ConnectionType = cloud.charging.open.protocols.WWCP.Node.Connections.ConnectionType;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// A message server of a node: its section of the file, who it lets in over
    /// the subprotocols of its versions, and that it listens and stops with the
    /// node - for a protocol of messages that is OCPI here, as a roaming hub and
    /// an EMSP speak it, with wire names made up for the tests.
    /// </summary>
    public partial class MessageServerTests
    {

        #region (class) TestNetworkingNode

        /// <summary>
        /// The networking node of the protocol: it attaches a WebSocket server and
        /// an SSH server, as a protocol's networking node does.
        /// </summary>
        private sealed class TestNetworkingNode() : AWWCPNetworkingNode(NetworkingNode_Id.Parse("hub"))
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
                => AttachSshServer(new WWCPSshServer(this, Subsystem, [ SubprotocolOf(Version) ]));

        }

        #endregion

        #region (class) TestNode

        /// <summary>
        /// A node that speaks the protocol with whoever connects to it: a
        /// connection store of its own, and one message server.
        /// </summary>
        private sealed class TestNode : WWCPNode
        {

            public TestNetworkingNode  Networking    { get; } = new ();

            public MessageServer       OCPIServer    { get; }

            /// <summary>
            /// Holds back what follows a change of the connections - the let-go
            /// of who is in among it - while it is reset; set, nothing waits.
            /// </summary>
            public ManualResetEventSlim  ChangesFollowed { get; } = new (true);

            public TestNode(String                       Directory,
                            MessageServerConfiguration?  Configuration,
                            Boolean                      ConnectionsFirst = true)

                : base(HTTPPort:              TestPorts.Free(),
                       AccountsPath:          Path.Combine(Directory, "accounts"),
                       ConfigFile:            new WWCPConfigFile(Path.Combine(Directory, WWCPConfigFile.DefaultFileName)),
                       CertificatesPath:      Path.Combine(Directory, "certificates"),
                       CertificateListeners:  [ Listener ],
                       LogToConsole:          false,
                       BridgeDebugLog:        false)

            {

                if (ConnectionsFirst)
                {

                    UseConnections(new ConnectionRules {
                                       Types                  = [ ConnectionType.CPO, ConnectionType.EMSP ],
                                       NamesTheNodeItLeadsTo  = false
                                   },
                                   "hub@tests",
                                   "ocpi");

                    // Told before the node follows the inbound connections:
                    // holding this holds back their let-go as well.
                    Connections.OnConnectionsChanged += () => ChangesFollowed.Wait(TimeSpan.FromSeconds(10));

                }

                OCPIServer = AddMessageServer(
                                 new MessageServerProtocol(
                                     "OCPI",
                                     ConnectionUse.OCPI,
                                     [ "2.2.1", "2.3.0" ],
                                     version    => [ SubprotocolOf(version) ],
                                     connection => [ SubprotocolOf(connection.OCPIVersion ?? "") ],
                                     Subsystem,
                                     () => Networking,
                                     (version, settings) => Networking.AttachWebSocketServer(settings),
                                     Networking.AttachSshServer
                                 ),
                                 new MessageServerSetup(
                                     Configuration,
                                     DefaultPort,
                                     Listener,
                                     "roaming partner",
                                     new WebSocketSignInWords {
                                         Port         = "the WebSocket port of OCPI",
                                         Who          = "A roaming partner",
                                         PinnedLogin  = "the roaming partner",
                                         Realm        = "OCPI",
                                         Tags         = [ "ocpi", "partner" ],
                                         InboundTags  = [ "ocpi", "partner" ]
                                     },
                                     [ "ocpi", "partner" ]
                                 )
                             );

            }

            /// <summary>
            /// What a second message server of the same protocol does.
            /// </summary>
            public void AddASecondServer()
                => AddMessageServer(OCPIServer.Protocol, OCPIServer.Setup);

            public List<MessageServerConfiguration> Reconfigured { get; } = [];

            protected internal override void MessageServerReconfigured(InboundServer Server, MessageServerConfiguration Update)
                => Reconfigured.Add(Update);

        }

        #endregion

        #region Data

        private const           String  Listener    = "ocpi";
        private const           String  Subsystem   = "ocpi@tests.open.charging.cloud";
        private static readonly IPPort  DefaultPort = IPPort.Parse(2357);

        private String     directory  = default!;
        private TestNode?  node;

        #endregion

        #region SetUp / TearDown

        [SetUp]
        public void MakeADirectory()
        {
            directory = TestNodes.TemporaryDirectory("message-server");
            Directory.CreateDirectory(directory);
        }

        [TearDown]
        public async Task StopAndRemove()
        {

            if (node is not null)
                await node.DisposeAsync();

            node = null;

            TestNodes.Remove(directory);

        }

        #endregion


        #region (private static) SubprotocolOf(Version)

        private static String SubprotocolOf(String Version)
            => $"ocpi{Version}";

        #endregion

        #region (private) StartANodeThatLetsPartnersIn()

        private async Task<TestNode> StartANodeThatLetsPartnersIn()
        {

            // On fresh ports where one was taken under it before it was bound.
            node = await TestPorts.StartedOnFreshPorts(() => new TestNode(
                                                                 directory,
                                                                 new MessageServerConfiguration(
                                                                     Enabled:               true,
                                                                     Address:               IPv4Address.Parse("127.0.0.1"),
                                                                     TCPPort:               TestPorts.Free(),
                                                                     ClientAuthentication:  [ WebSocketClientAuthentication.HTTPAuthWithoutTLS ]
                                                                 )
                                                             ));

            Assert.That(node.OCPIServer.Running, Is.True, "The WebSocket server of OCPI is switched on, and not running.");

            return node;

        }

        #endregion

        #region (private static) ConnectAs(Node, Login, Password, Subprotocol)

        private static async Task<(WebSocketClient Client, HTTPResponse Response)> ConnectAs(TestNode  Node,
                                                                                             String    Login,
                                                                                             String    Password,
                                                                                             String    Subprotocol)
        {

            var client = new WebSocketClient(
                             URL.Parse($"ws://127.0.0.1:{Node.OCPIServer.Settings.TCPPort}/{Login}"),
                             HTTPAuthentication:     HTTPBasicAuthentication.Create(Login, Password),
                             SecWebSocketProtocols:  [ Subprotocol ]
                         );

            var (_, response) = await client.Connect(MaxNumberOfRetries: 0, HTTPRequestBuilder: Handshakes.Patiently);

            return (client, response);

        }

        #endregion

        #region (private static) APartnerThatConnects(Node, Login, Version, Type)

        private static String APartnerThatConnects(TestNode  Node,
                                                   String    Login,
                                                   String    Password,
                                                   String    Version = "2.2.1",
                                                   String    Type    = "CPO")
        {

            Assert.That(Node.OCPIServer.Logins.TrySetPasswordAuthentication(User_Id.Parse(Login), Password, null, I18NString.Create("tests"), out var error),
                        Is.True, error);

            Assert.That(Node.Connections.TryAddConnection(I18NString.Create("A roaming partner, connecting"),
                                                          URL.Parse($"ws://127.0.0.1:{Node.OCPIServer.Settings.TCPPort}/{Login}"),
                                                          Type, true, null, null,
                                                          out var inbound, out error,
                                                          Inbound:      true,
                                                          OCPIVersion:  Version),
                        Is.True, error);

            return inbound!;

        }

        #endregion

        #region (private static) Until(Condition)

        private static async Task<Boolean> Until(Func<Boolean> Condition, TimeSpan? Within = null)
        {

            var deadline = DateTimeOffset.UtcNow + (Within ?? TimeSpan.FromSeconds(10));

            while (!Condition())
            {

                if (DateTimeOffset.UtcNow > deadline)
                    return false;

                await Task.Delay(TimeSpan.FromMilliseconds(25));

            }

            return true;

        }

        #endregion


        #region TheSection_IsOffAndAtTheKindsPort_WhereItSaysNothing()

        /// <summary>
        /// A section that says nothing is a server that is switched off, at the
        /// port of the node's kind, that lets a client authenticate every way.
        /// </summary>
        [Test]
        public void TheSection_IsOffAndAtTheKindsPort_WhereItSaysNothing()
        {

            var effective = new MessageServerConfiguration().Effective(DefaultPort);

            Assert.Multiple(() => {
                Assert.That(effective.IsEnabled,             Is.False);
                Assert.That(effective.TakesSSH,              Is.False);
                Assert.That(effective.TCPPort,               Is.EqualTo(DefaultPort));
                Assert.That(effective.ClientAuthentication,  Is.EqualTo(WebSocketClientAuthentications.All));
                Assert.That(new MessageServerConfiguration().IsEmpty, Is.True);
            });

        }

        #endregion

        #region TheSection_ComesBackAsItWasWritten()

        /// <summary>
        /// What the section says is read, and written back as it was.
        /// </summary>
        [Test]
        public void TheSection_ComesBackAsItWasWritten()
        {

            var written = new JObject(
                              new JProperty("enabled",               true),
                              new JProperty("address",               "127.0.0.1"),
                              new JProperty("port",                  4711),
                              new JProperty("clientAuthentication",  new JArray("httpAuthOverTLS", "tlsClientCertificate")),
                              new JProperty("ssh",                   new JObject(new JProperty("enabled", true)))
                          );

            Assert.That(MessageServerConfiguration.TryParse(written, "webSocketServer", out var section, out var error), Is.True, error);

            Assert.Multiple(() => {
                Assert.That(section!.IsEnabled,             Is.True);
                Assert.That(section.TakesSSH,               Is.True);
                Assert.That(section.TCPPort,                Is.EqualTo(IPPort.Parse(4711)));
                Assert.That(section.Address?.ToString(),    Is.EqualTo("127.0.0.1"));
                Assert.That(section.ClientAuthentication,   Is.EqualTo(new[] { WebSocketClientAuthentication.HTTPAuthOverTLS, WebSocketClientAuthentication.TLSClientCertificate }));
                Assert.That(section.ToJSON().ToString(),    Is.EqualTo(written.ToString()));
            });

        }

        #endregion

        #region TheSection_IsRefused_WhereItIsWrong(Section, Says)

        /// <summary>
        /// A section that says something wrong is refused with one sentence, naming
        /// the section by the name it was given.
        /// </summary>
        [TestCase("""{ "clientAuthentication": [ "ssh" ] }""",  "no way a client may authenticate")]
        [TestCase("""{ "clientAuthentication": [ ] }""",        "at least one way")]
        [TestCase("""{ "address": "here" }""",                  "must be an IP address")]
        [TestCase("""{ "ssh": true }""",                        "must be a JSON object")]
        public void TheSection_IsRefused_WhereItIsWrong(String  Section,
                                                        String  Says)
        {

            Assert.That(MessageServerConfiguration.TryParse(JObject.Parse(Section), "ocpiServer", out _, out var error), Is.False);

            Assert.Multiple(() => {
                Assert.That(error, Does.Contain(Says));
                Assert.That(error, Does.Contain("ocpiServer"));
            });

        }

        #endregion


        #region AMessageServer_NeedsTheConnectionStoreFirst()

        /// <summary>
        /// Whoever connects is written down in the node's connection store: a
        /// message server of a node without one is refused.
        /// </summary>
        [Test]
        public void AMessageServer_NeedsTheConnectionStoreFirst()
        {

            Assert.That(() => new TestNode(directory, null, ConnectionsFirst: false),
                        Throws.InvalidOperationException.With.Message.Contains("UseConnections"));

        }

        #endregion

        #region ASecondServer_OfTheSameProtocol_IsRefused()

        /// <summary>
        /// One message server per protocol: a second one would let in the same
        /// connections at two doors.
        /// </summary>
        [Test]
        public void ASecondServer_OfTheSameProtocol_IsRefused()
        {

            node = new TestNode(directory, null);

            Assert.Multiple(() => {
                Assert.That(node.MessageServers,  Has.Count.EqualTo(1));
                Assert.That(() => node.AddASecondServer(),
                            Throws.InvalidOperationException.With.Message.Contains("already"));
            });

        }

        #endregion

        #region ASwitchedOffServer_DoesNotListen_AndSaysSo()

        /// <summary>
        /// A server the file does not switch on does not listen when the node
        /// starts, and GET of it says so.
        /// </summary>
        [Test]
        public async Task ASwitchedOffServer_DoesNotListen_AndSaysSo()
        {

            node = await TestPorts.StartedOnFreshPorts(() => new TestNode(directory, null));

            var json = NodeHTTPAPI.MessageServerJSON(node.OCPIServer);

            Assert.Multiple(() => {
                Assert.That(node.OCPIServer.Running,                       Is.False);
                Assert.That(json["protocol"]?.Value<String>(),             Is.EqualTo("OCPI"));
                Assert.That(json["versions"]?.ToObject<String[]>(),        Is.EqualTo(new[] { "2.2.1", "2.3.0" }));
                Assert.That(json["sshSubsystem"]?.Value<String>(),         Is.EqualTo(Subsystem));
                Assert.That(json["section"]?.Value<String>(),              Is.EqualTo("webSocketServer"));
                Assert.That(json["state"]?["running"]?.Value<Boolean>(),   Is.False);
                Assert.That(json["connected"]?.Count(),                    Is.Zero);
            });

        }

        #endregion

        #region APartner_ThatIsWrittenDown_IsLetIn_OverTheSubprotocolOfItsVersion(Version, Type)

        /// <summary>
        /// A roaming partner written down as a connection that comes in - a CPO or
        /// an EMSP -, with a login, gets in over the subprotocol of its version,
        /// is connected, and is said to be.
        /// </summary>
        [TestCase("2.2.1", "CPO")]
        [TestCase("2.3.0", "EMSP")]
        public async Task APartner_ThatIsWrittenDown_IsLetIn_OverTheSubprotocolOfItsVersion(String  Version,
                                                                                            String  Type)
        {

            var node     = await StartANodeThatLetsPartnersIn();
            var password = RandomExtensions.RandomString(32);
            var inbound  = APartnerThatConnects(node, "partner01", password, Version, Type);

            var (client, response) = await ConnectAs(node, "partner01", password, SubprotocolOf(Version));

            try
            {

                Assert.That(response.HTTPStatusCode, Is.EqualTo(HTTPStatusCode.SwitchingProtocols));

                Assert.That(await Until(() => node.ConnectionStates.GetValueOrDefault(inbound)?.Status == ConnectionStatus.Connected),
                            Is.True, "The partner got in, and its connection is not up.");

                var json = NodeHTTPAPI.MessageServerJSON(node.OCPIServer);

                Assert.Multiple(() => {
                    Assert.That(node.OCPIServer.ConnectedIn,                   Is.EqualTo(new[] { "partner01" }));
                    Assert.That(json["state"]?["running"]?.Value<Boolean>(),   Is.True);
                    Assert.That(json["connected"]?.ToObject<String[]>(),       Is.EqualTo(new[] { "partner01" }));
                });

            }
            finally
            {
                await client.Close();
            }

        }

        #endregion

        #region APartner_WhoseConnectionIsTakenAway_IsConnectedUntilItIsLetGoOf()

        /// <summary>
        /// A partner whose connection is taken away is let go of once the
        /// change is followed, after the store's lock: until then it is still
        /// in, and still said to be connected. Then it is neither.
        /// </summary>
        [Test]
        public async Task APartner_WhoseConnectionIsTakenAway_IsConnectedUntilItIsLetGoOf()
        {

            var node     = await StartANodeThatLetsPartnersIn();
            var password = RandomExtensions.RandomString(32);
            var inbound  = APartnerThatConnects(node, "partner09", password);

            var (client, response) = await ConnectAs(node, "partner09", password, SubprotocolOf("2.2.1"));

            try
            {

                Assert.That(response.HTTPStatusCode, Is.EqualTo(HTTPStatusCode.SwitchingProtocols));

                Assert.That(await Until(() => node.OCPIServer.ConnectedIn.Contains("partner09")),
                            Is.True, "The partner got in, and is not said to be connected.");

                node.ChangesFollowed.Reset();

                try
                {

                    Assert.That(node.Connections.TryRemoveConnection(inbound, out var error), Is.True, error);

                    Assert.Multiple(() => {
                        Assert.That(node.OCPIServer.ConnectedIn,                                Is.EqualTo(new[] { "partner09" }),
                                    "The partner is not let go of yet, and not said to be connected.");
                        Assert.That(NodeHTTPAPI.MessageServerJSON(node.OCPIServer)["connected"]?.ToObject<String[]>(),
                                                                                                Is.EqualTo(new[] { "partner09" }));
                    });

                }
                finally
                {
                    node.ChangesFollowed.Set();
                }

                Assert.That(await Until(() => node.OCPIServer.ConnectedIn.Count == 0),
                            Is.True, "The change is followed, and the partner is still said to be connected.");

            }
            finally
            {
                await client.Close();
            }

        }

        #endregion

        #region APartner_DoesNotSignIn_OverTheSubprotocolOfAnotherVersionOrProtocol(Subprotocol)

        /// <summary>
        /// A partner of one version gets in at the server of that version and at
        /// no other - nor over a subprotocol the server does not speak.
        /// </summary>
        [TestCase("ocpi2.3.0")]
        [TestCase("ocpp2.1")]
        public async Task APartner_DoesNotSignIn_OverTheSubprotocolOfAnotherVersionOrProtocol(String Subprotocol)
        {

            var node     = await StartANodeThatLetsPartnersIn();
            var password = RandomExtensions.RandomString(32);

            APartnerThatConnects(node, "partner02", password, "2.2.1");

            var (client, response) = await ConnectAs(node, "partner02", password, Subprotocol);

            try
            {
                Assert.That(response.HTTPStatusCode, Is.Not.EqualTo(HTTPStatusCode.SwitchingProtocols), $"The partner of 2.2.1 got in over {Subprotocol}.");
            }
            finally
            {
                await client.Close();
            }

        }

        #endregion

        #region ALogin_ThatIsNoPartnerThatConnects_IsTurnedAway()

        /// <summary>
        /// A login that no connection comes under is turned away: nothing that is
        /// not written down gets in.
        /// </summary>
        [Test]
        public async Task ALogin_ThatIsNoPartnerThatConnects_IsTurnedAway()
        {

            var node     = await StartANodeThatLetsPartnersIn();
            var password = RandomExtensions.RandomString(32);

            Assert.That(node.OCPIServer.Logins.TrySetPasswordAuthentication(User_Id.Parse("partner03"), password, null, I18NString.Create("tests"), out var error),
                        Is.True, error);

            var (client, response) = await ConnectAs(node, "partner03", password, SubprotocolOf("2.2.1"));

            try
            {
                Assert.That(response.HTTPStatusCode, Is.Not.EqualTo(HTTPStatusCode.SwitchingProtocols));
            }
            finally
            {
                await client.Close();
            }

        }

        #endregion

        #region ASwitchedOffLogin_IsNoLongerLetIn_AndSaysWhy()

        /// <summary>
        /// A partner whose login is switched off is let in no longer, and the
        /// node says why - by the message server, as nothing of the kind says
        /// otherwise.
        /// </summary>
        [Test]
        public async Task ASwitchedOffLogin_IsNoLongerLetIn_AndSaysWhy()
        {

            var node     = await StartANodeThatLetsPartnersIn();
            var password = RandomExtensions.RandomString(32);
            var inbound  = APartnerThatConnects(node, "partner04", password);
            var entry    = node.Connections.Connections.Single(connection => connection.Id == inbound);

            Assert.That(node.OCPIServer.LoginLetsIn(entry), Is.True);

            Assert.That(node.OCPIServer.Logins.TrySetEnabled(User_Id.Parse("partner04"), false, out var error), Is.True, error);

            Assert.Multiple(() => {
                Assert.That(node.OCPIServer.LoginLetsIn(entry),                                       Is.False);
                Assert.That(node.OCPIServer.WhyCanNotSignIn(entry, node.OCPIServer.Servers.First()),  Is.Not.Null);
            });

            var (client, response) = await ConnectAs(node, "partner04", password, SubprotocolOf("2.2.1"));

            try
            {
                Assert.That(response.HTTPStatusCode, Is.Not.EqualTo(HTTPStatusCode.SwitchingProtocols));
            }
            finally
            {
                await client.Close();
            }

        }

        #endregion

        #region TheServer_StopsWithTheNode()

        /// <summary>
        /// The server stops when the node does: it does not listen any more.
        /// </summary>
        [Test]
        public async Task TheServer_StopsWithTheNode()
        {

            var node = await StartANodeThatLetsPartnersIn();

            await node.Stop();

            Assert.That(node.OCPIServer.Running, Is.False);

            var (client, response) = await ConnectAs(node, "partner05", "whatever", SubprotocolOf("2.2.1"));

            try
            {
                Assert.That(response.HTTPStatusCode, Is.Not.EqualTo(HTTPStatusCode.SwitchingProtocols));
            }
            finally
            {
                await client.Close();
            }

        }

        #endregion


        #region AChange_IsWrittenFirst_AndSaysWhatWaitsForTheNextStart()

        /// <summary>
        /// A change of the server by the fields given is written to its section,
        /// with nothing it did not say; what can be is in effect, and what is
        /// decided when the port opens - its number - is said to wait for the
        /// next start, by the change and by GET; the kind is told.
        /// </summary>
        [Test]
        public async Task AChange_IsWrittenFirst_AndSaysWhatWaitsForTheNextStart()
        {

            node = new TestNode(directory, null);

            var change = await node.TryUpdateMessageServer(node.OCPIServer, JObject.Parse("""
                             { "port": 4712, "reachableAs": [ "hub.example.org" ], "logging": { "messages": true } }
                             """));

            var file  = JObject.Parse(File.ReadAllText(node.ConfigFile.Path))["webSocketServer"] as JObject;
            var json  = NodeHTTPAPI.MessageServerJSON(node.OCPIServer);

            Assert.Multiple(() => {

                Assert.That(change.Changed,                                         Is.True, change.Error);
                Assert.That(change.WaitingForARestart,                              Is.EqualTo(new[] { "port" }));

                Assert.That(file?["port"]?.Value<Int32>(),                          Is.EqualTo(4712));
                Assert.That(file?["reachableAs"]?.ToObject<String[]>(),             Is.EqualTo(new[] { "hub.example.org" }));
                Assert.That(file?["logging"]?["messages"]?.Value<Boolean>(),        Is.True);
                Assert.That(file?.ContainsKey("enabled"),                           Is.False, "a field nobody changed was written");

                Assert.That(node.OCPIServer.Settings.TCPPort,                       Is.EqualTo(DefaultPort), "the port changed under a server that was built");
                Assert.That(node.OCPIServer.Settings.Logging?.Messages,             Is.True, "what can be in effect at once is not");

                Assert.That(json["port"]?.Value<Int32>(),                           Is.EqualTo(4712));
                Assert.That(json["reachableAs"]?.ToObject<String[]>(),              Is.EqualTo(new[] { "hub.example.org" }));
                Assert.That(json["logging"]?["messages"]?.Value<Boolean>(),         Is.True);
                Assert.That(json["state"]?["waitingForARestart"]?.ToObject<String[]>(), Is.EqualTo(new[] { "port" }));
                Assert.That(json["state"]?["url"]?.Value<String>(),                 Is.EqualTo("ws://hub.example.org:4712"));
                Assert.That(json["limits"]?["subprotocols"]?.ToObject<String[]>(),  Is.EqualTo(new[] { SubprotocolOf("2.2.1"), SubprotocolOf("2.3.0") }));

                Assert.That(node.Reconfigured,                                      Has.Count.EqualTo(1));

            });

        }

        #endregion

        #region ARefusedChange_WritesNothing(Change, Says)

        /// <summary>
        /// A change that is wrong, or would leave a port nobody can come
        /// through, or a window for logging message contents that is over
        /// before it begins, writes nothing, and says why.
        /// </summary>
        [TestCase("""{ "port": 0 }""",                                                         "port")]
        [TestCase("""{ "subprotocols": [ "ocpp2.1" ] }""",                                     "ocpp2.1")]
        [TestCase("""{ "clientAuthentication": [ "httpAuthOverTLS", "tlsClientCertificate" ] }""", "no server certificate")]
        [TestCase("""{ "logging": { "payloads": true, "payloadsUntil": "2020-01-01T00:00:00Z" } }""", "already passed")]
        public async Task ARefusedChange_WritesNothing(String  Change,
                                                       String  Says)
        {

            node = new TestNode(directory, null);

            var change = await node.TryUpdateMessageServer(node.OCPIServer, JObject.Parse(Change));

            Assert.Multiple(() => {
                Assert.That(change.Changed,                    Is.False);
                Assert.That(change.NotSaved,                   Is.False);
                Assert.That(change.Error,                      Does.Contain(Says));
                Assert.That(File.Exists(node.ConfigFile.Path) &&
                            JObject.Parse(File.ReadAllText(node.ConfigFile.Path)).ContainsKey("webSocketServer"),
                            Is.False, "a refused change was written");
                Assert.That(node.Reconfigured,                 Is.Empty);
            });

        }

        #endregion

        #region ASwitchedOnServer_Listens_AndSwitchedOff_DoesNot()

        /// <summary>
        /// Switched on by a change, a server that was off listens at once, and
        /// switched off again it does not: no start of the node in between.
        /// </summary>
        [Test]
        public async Task ASwitchedOnServer_Listens_AndSwitchedOff_DoesNot()
        {

            var port = TestPorts.Free();

            node = await TestPorts.StartedOnFreshPorts(() => new TestNode(directory, new MessageServerConfiguration(Enabled: false, TCPPort: port)));

            var on   = await node.TryUpdateMessageServer(node.OCPIServer, JObject.Parse("""{ "enabled": true }"""));
            var ran  = node.OCPIServer.Running;
            var off  = await node.TryUpdateMessageServer(node.OCPIServer, JObject.Parse("""{ "enabled": false }"""));

            Assert.Multiple(() => {
                Assert.That(on.Changed,                  Is.True, on.Error);
                Assert.That(ran,                         Is.True, "switched on, it does not listen");
                Assert.That(off.Changed,                 Is.True, off.Error);
                Assert.That(node.OCPIServer.Running,     Is.False, "switched off, it still listens");
            });

        }

        #endregion

    }

}
