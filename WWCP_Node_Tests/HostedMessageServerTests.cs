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

using System.Security.Cryptography.X509Certificates;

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
    /// A message server hosted on the port of another (round 2 of
    /// Node-Connections-Concept.md): OCPI on the port of a server of a kind
    /// that lets in more than who is written down - as OCPP lets in charging
    /// stations at a CSMS -, played here by a PKI server that lets in a
    /// visitor. One port, one door, two protocols, and each lets in whom it
    /// lets in.
    /// </summary>
    public class HostedMessageServerTests
    {

        #region (class) TestNetworkingNode

        /// <summary>
        /// The networking node of a protocol: it attaches a WebSocket server and
        /// an SSH server, as a protocol's networking node does.
        /// </summary>
        private sealed class TestNetworkingNode(String                Id,
                                                String                Subsystem,
                                                Func<String, String>  SubprotocolOf) : AWWCPNetworkingNode(NetworkingNode_Id.Parse(Id))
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

        #region (class) HostServer

        /// <summary>
        /// The server of the port: a kind of its own, that lets in the visitor
        /// without a connection written down.
        /// </summary>
        private sealed class HostServer(WWCPNode               Node,
                                        MessageServerProtocol  Protocol,
                                        MessageServerSetup     Setup) : MessageServer(Node, Protocol, Setup)
        {

            protected override String? LetInOthers(WebSocketServerConnection  Connection,
                                                   String                     Login,
                                                   String                     How,
                                                   String                     Detail,
                                                   X509Certificate2?          ByCertificate)

                => Login == Visitor
                       ? null
                       : base.LetInOthers(Connection, Login, How, Detail, ByCertificate);

        }

        #endregion

        #region (class) TestNode

        /// <summary>
        /// A node with a port of PKI that hosts OCPI.
        /// </summary>
        private sealed class TestNode : WWCPNode
        {

            public TestNetworkingNode  PKINetworking   { get; } = new ("pki",  PKISubsystem,  version => PKISubprotocol);
            public TestNetworkingNode  OCPINetworking  { get; } = new ("ocpi", OCPISubsystem, OCPISubprotocolOf);

            public HostServer          PKIServer       { get; }
            public MessageServer       OCPIServer      { get; }

            public TestNode(String                      Directory,
                            MessageServerConfiguration  Configuration)

                : base(HTTPPort:              TestPorts.Free(),
                       AccountsPath:          Path.Combine(Directory, "accounts"),
                       ConfigFile:            new WWCPConfigFile(Path.Combine(Directory, WWCPConfigFile.DefaultFileName)),
                       CertificatesPath:      Path.Combine(Directory, "certificates"),
                       CertificateListeners:  [ Listener ],
                       LogToConsole:          false,
                       BridgeDebugLog:        false)

            {

                UseConnections(new ConnectionRules {
                                   Types                  = [ ConnectionType.CPO, ConnectionType.EMSP ],
                                   NamesTheNodeItLeadsTo  = false
                               },
                               "csms@tests",
                               "tests");

                PKIServer   = AddInboundServer(new HostServer(this, PKIProtocol(), Setup("PKI", Configuration)));

                OCPIServer  = HostMessageServer(PKIServer, OCPIProtocol(), Setup("OCPI", null));

            }

            public MessageServerProtocol PKIProtocol()

                => new (
                       "PKI",
                       ConnectionUse.PKI,
                       [ "" ],
                       version    => [ PKISubprotocol ],
                       connection => [ PKISubprotocol ],
                       PKISubsystem,
                       () => PKINetworking,
                       (version, settings) => PKINetworking.AttachWebSocketServer(settings),
                       PKINetworking.AttachSshServer
                   );

            public MessageServerProtocol OCPIProtocol()

                => new (
                       "OCPI",
                       ConnectionUse.OCPI,
                       [ "2.2.1", "2.3.0" ],
                       version    => [ OCPISubprotocolOf(version) ],
                       connection => [ OCPISubprotocolOf(connection.OCPIVersion ?? "") ],
                       OCPISubsystem,
                       () => OCPINetworking,
                       (version, settings) => OCPINetworking.AttachWebSocketServer(settings),
                       OCPINetworking.AttachSshServer
                   );

            public static MessageServerSetup Setup(String                       Protocol,
                                                   MessageServerConfiguration?  Configuration)

                => new (
                       Configuration,
                       DefaultPort,
                       Listener,
                       Protocol == "PKI" ? "registration authority" : "roaming partner",
                       new WebSocketSignInWords {
                           Port         = $"the WebSocket port of {Protocol}",
                           Who          = "Somebody",
                           PinnedLogin  = "somebody",
                           Realm        = Protocol,
                           Tags         = [ Protocol.ToLowerInvariant() ],
                           InboundTags  = [ Protocol.ToLowerInvariant() ]
                       },
                       [ Protocol.ToLowerInvariant() ],
                       SectionName: Protocol.ToLowerInvariant() + "Server"
                   );

            public MessageServer HostOCPIAgain()
                => HostMessageServer(PKIServer, OCPIProtocol(), Setup("OCPI", null));

            public MessageServer HostOnTheHosted()
                => HostMessageServer(OCPIServer, PKIProtocol() with { Use = ConnectionUse.Modbus, Name = "Modbus" }, Setup("Modbus", null));

        }

        #endregion

        #region Data

        private const           String  Listener        = "csms";
        private const           String  PKISubsystem    = "pki@tests.open.charging.cloud";
        private const           String  OCPISubsystem   = "ocpi@tests.open.charging.cloud";
        private const           String  PKISubprotocol  = "pki.tests";
        private const           String  Visitor         = "visitor";
        private static readonly IPPort  DefaultPort     = IPPort.Parse(2357);

        private String     directory  = default!;
        private TestNode?  node;

        #endregion

        #region SetUp / TearDown

        [SetUp]
        public void MakeADirectory()
        {
            directory = TestNodes.TemporaryDirectory("hosted-message-server");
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


        #region (private static) OCPISubprotocolOf(Version)

        private static String OCPISubprotocolOf(String Version)
            => $"ocpi{Version}";

        #endregion

        #region (private) StartTheNode(SSH = false)

        private async Task<TestNode> StartTheNode(Boolean SSH = false)
        {

            // On fresh ports where one was taken under it before it was bound.
            node = await TestPorts.StartedOnFreshPorts(() => new TestNode(
                                                                 directory,
                                                                 new MessageServerConfiguration(
                                                                     Enabled:               true,
                                                                     Address:               IPv4Address.Parse("127.0.0.1"),
                                                                     TCPPort:               TestPorts.Free(),
                                                                     ClientAuthentication:  [ WebSocketClientAuthentication.HTTPAuthWithoutTLS ],
                                                                     SSH:                   SSH ? new MessageServerSSH(Enabled: true) : null
                                                                 )
                                                             ));

            Assert.That(node.PKIServer.Running, Is.True, "The port of PKI is switched on, and not running.");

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
                             URL.Parse($"ws://127.0.0.1:{Node.PKIServer.Settings.TCPPort}/{Login}"),
                             HTTPAuthentication:     HTTPBasicAuthentication.Create(Login, Password),
                             SecWebSocketProtocols:  [ Subprotocol ]
                         );

            var (_, response) = await client.Connect(MaxNumberOfRetries: 0, HTTPRequestBuilder: Handshakes.Patiently);

            return (client, response);

        }

        #endregion

        #region (private static) ALogin(Node, Login, Password)

        private static void ALogin(TestNode  Node,
                                   String    Login,
                                   String    Password)
        {
            Assert.That(Node.PKIServer.Logins.TrySetPasswordAuthentication(User_Id.Parse(Login), Password, null, I18NString.Create("tests"), out var error),
                        Is.True, error);
        }

        #endregion

        #region (private static) APartnerThatConnects(Node, Login, Password, Version = "2.2.1", SSH = false)

        private static String APartnerThatConnects(TestNode  Node,
                                                   String    Login,
                                                   String    Password,
                                                   String    Version  = "2.2.1",
                                                   Boolean   SSH      = false)
        {

            ALogin(Node, Login, Password);

            Assert.That(Node.Connections.TryAddConnection(I18NString.Create("A roaming partner, connecting"),
                                                          URL.Parse(SSH
                                                                        ? $"ssh://{Login}@127.0.0.1:2222"
                                                                        : $"ws://127.0.0.1:{Node.PKIServer.Settings.TCPPort}/{Login}"),
                                                          "CPO", true, null, null,
                                                          out var inbound, out var error,
                                                          Inbound:      true,
                                                          OCPIVersion:  Version),
                        Is.True, error);

            return inbound!;

        }

        #endregion

        #region (private static) Until(Condition)

        private static async Task<Boolean> Until(Func<Boolean> Condition)
        {

            var deadline = DateTimeOffset.UtcNow + TimeSpan.FromSeconds(10);

            while (!Condition())
            {

                if (DateTimeOffset.UtcNow > deadline)
                    return false;

                await Task.Delay(TimeSpan.FromMilliseconds(25));

            }

            return true;

        }

        #endregion


        #region AHostedServer_HasTheHostsDoorPortAndSection()

        /// <summary>
        /// A server hosted on the port of another has the host's door - its
        /// logins, accepted chains and sign-ins -, its port and its section, and
        /// GET of either says which hosts which.
        /// </summary>
        [Test]
        public void AHostedServer_HasTheHostsDoorPortAndSection()
        {

            node = new TestNode(directory, new MessageServerConfiguration(Enabled: true, TCPPort: IPPort.Parse(4711)));

            var hostJSON    = NodeHTTPAPI.MessageServerJSON(node.PKIServer);
            var hostedJSON  = NodeHTTPAPI.MessageServerJSON(node.OCPIServer);

            Assert.Multiple(() => {
                Assert.That(node.OCPIServer.Host,                         Is.SameAs(node.PKIServer));
                Assert.That(node.PKIServer.Hosted,                        Is.EqualTo(new[] { node.OCPIServer }));
                Assert.That(node.OCPIServer.Logins,                       Is.SameAs(node.PKIServer.Logins));
                Assert.That(node.OCPIServer.ClientTrust,                  Is.SameAs(node.PKIServer.ClientTrust));
                Assert.That(node.OCPIServer.SignIns,                      Is.SameAs(node.PKIServer.SignIns));
                Assert.That(node.OCPIServer.Settings.IsEnabled,           Is.True);
                Assert.That(node.OCPIServer.Settings.TCPPort,             Is.EqualTo(IPPort.Parse(4711)));
                Assert.That(node.SSHSignIns,                              Has.Count.EqualTo(1), "A node has one kind of SSH logins: the host's.");
                Assert.That(hostedJSON["hostedOn"]?.Value<String>(),      Is.EqualTo("PKI"));
                Assert.That(hostJSON["hosts"]?.ToObject<String[]>(),      Is.EqualTo(new[] { "OCPI" }));
                Assert.That(hostJSON["hostedOn"],                         Is.Null);
            });

        }

        #endregion

        #region HostingTwice_OrOnAHostedServer_IsRefused()

        /// <summary>
        /// One server per protocol, hosted or not; and a hosted server hosts
        /// nothing - its port is the host's.
        /// </summary>
        [Test]
        public void HostingTwice_OrOnAHostedServer_IsRefused()
        {

            node = new TestNode(directory, new MessageServerConfiguration());

            Assert.Multiple(() => {
                Assert.That(() => node.HostOCPIAgain(),    Throws.InvalidOperationException.With.Message.Contains("already"));
                Assert.That(() => node.HostOnTheHosted(),  Throws.ArgumentException.With.Message.Contains("hosts nothing"));
                Assert.That(node.PKIServer.Hosted,         Has.Count.EqualTo(1));
            });

        }

        #endregion

        #region APartner_IsLetIn_OverItsSubprotocol_OnTheHostsPort(Version)

        /// <summary>
        /// A roaming partner written down as a connection of OCPI gets in on the
        /// host's port over the subprotocol of its version, and is connected.
        /// </summary>
        [TestCase("2.2.1")]
        [TestCase("2.3.0")]
        public async Task APartner_IsLetIn_OverItsSubprotocol_OnTheHostsPort(String Version)
        {

            var node     = await StartTheNode();
            var password = RandomExtensions.RandomString(32);
            var inbound  = APartnerThatConnects(node, "partner01", password, Version);

            Assert.That(node.OCPIServer.Running, Is.True, "The hosted server does not listen with its host.");

            var (client, response) = await ConnectAs(node, "partner01", password, OCPISubprotocolOf(Version));

            try
            {

                Assert.That(response.HTTPStatusCode, Is.EqualTo(HTTPStatusCode.SwitchingProtocols));

                Assert.That(await Until(() => node.ConnectionStates.GetValueOrDefault(inbound)?.Status == ConnectionStatus.Connected),
                            Is.True, "The partner got in, and its connection is not up.");

                Assert.Multiple(() => {
                    Assert.That(node.OCPIServer.ConnectedIn,  Is.EqualTo(new[] { "partner01" }));
                    Assert.That(node.PKIServer.ConnectedIn,   Is.Empty);
                });

            }
            finally
            {
                await client.Close();
            }

        }

        #endregion

        #region TheHostsVisitor_IsLetInOverTheHostsProtocol_AndNotOverTheHostedOne()

        /// <summary>
        /// Whom the host lets in without a connection written down - the
        /// visitor, as OCPP lets in charging stations - gets in over the host's
        /// protocol, and not over OCPI: the host's LetInOthers is never asked of
        /// another protocol's server.
        /// </summary>
        [Test]
        public async Task TheHostsVisitor_IsLetInOverTheHostsProtocol_AndNotOverTheHostedOne()
        {

            var node     = await StartTheNode();
            var password = RandomExtensions.RandomString(32);

            ALogin(node, Visitor, password);

            var (overPKI,  pkiResponse)   = await ConnectAs(node, Visitor, password, PKISubprotocol);
            var (overOCPI, ocpiResponse)  = await ConnectAs(node, Visitor, password, OCPISubprotocolOf("2.2.1"));

            try
            {
                Assert.Multiple(() => {
                    Assert.That(pkiResponse.HTTPStatusCode,   Is.EqualTo(HTTPStatusCode.SwitchingProtocols), "The visitor is not let in over the host's protocol.");
                    Assert.That(ocpiResponse.HTTPStatusCode,  Is.Not.EqualTo(HTTPStatusCode.SwitchingProtocols), "The host let its visitor in over OCPI.");
                });
            }
            finally
            {
                await overPKI. Close();
                await overOCPI.Close();
            }

        }

        #endregion

        #region ALogin_ComesInOverTheProtocolsItMay_AsItOrItsGroupSays(ByGroup)

        /// <summary>
        /// A partner whose login - or whose group - may come in over PKI only is
        /// turned away over OCPI, and the node says why; once it may come in over
        /// every protocol again, it gets in.
        /// </summary>
        [TestCase(false)]
        [TestCase(true)]
        public async Task ALogin_ComesInOverTheProtocolsItMay_AsItOrItsGroupSays(Boolean ByGroup)
        {

            var node     = await StartTheNode();
            var password = RandomExtensions.RandomString(32);
            var inbound  = APartnerThatConnects(node, "partner02", password);
            var entry    = node.Connections.Connections.Single(connection => connection.Id == inbound);
            var login    = User_Id.Parse("partner02");

            Assert.That(ByGroup
                            ? node.PKIServer.Logins.TrySetGroupProtocols(WebSocketLoginGroup.DefaultId, [ "pki" ], out var error, out _)
                            : node.PKIServer.Logins.TrySetProtocols     (login,                         [ "PKI" ], out     error, out _),
                        Is.True, error);

            var why = node.OCPIServer.WhyCanNotSignIn(entry, node.OCPIServer.Servers.First());

            Assert.Multiple(() => {
                Assert.That(why,                                                         Does.Contain("may come in over PKI, and not over OCPI"));
                Assert.That(node.PKIServer.Logins.WhyMayNotComeInOver(login, ConnectionUse.PKI),  Is.Null);
            });

            var (turnedAway, refused) = await ConnectAs(node, "partner02", password, OCPISubprotocolOf("2.2.1"));
            await turnedAway.Close();

            Assert.That(refused.HTTPStatusCode, Is.Not.EqualTo(HTTPStatusCode.SwitchingProtocols), "Let in over a protocol its login may not come in over.");

            Assert.That(ByGroup
                            ? node.PKIServer.Logins.TrySetGroupProtocols(WebSocketLoginGroup.DefaultId, null, out error, out _)
                            : node.PKIServer.Logins.TrySetProtocols     (login,                         null, out error, out _),
                        Is.True, error);

            var (client, response) = await ConnectAs(node, "partner02", password, OCPISubprotocolOf("2.2.1"));

            try
            {
                Assert.Multiple(() => {
                    Assert.That(node.OCPIServer.WhyCanNotSignIn(entry, node.OCPIServer.Servers.First()),  Is.Null);
                    Assert.That(response.HTTPStatusCode,                                                   Is.EqualTo(HTTPStatusCode.SwitchingProtocols));
                });
            }
            finally
            {
                await client.Close();
            }

        }

        #endregion

        #region TheHostedServer_StopsWithTheHost()

        /// <summary>
        /// The hosted server stops when its host does: nobody gets in over OCPI
        /// any more.
        /// </summary>
        [Test]
        public async Task TheHostedServer_StopsWithTheHost()
        {

            var node     = await StartTheNode();
            var password = RandomExtensions.RandomString(32);

            APartnerThatConnects(node, "partner03", password);

            await node.Stop();

            Assert.Multiple(() => {
                Assert.That(node.PKIServer.Running,   Is.False);
                Assert.That(node.OCPIServer.Running,  Is.False);
            });

            var (client, response) = await ConnectAs(node, "partner03", password, OCPISubprotocolOf("2.2.1"));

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

        #region TheHostsNodesReplaced_TheHostedServerIsStillHandedItsWebSockets()

        /// <summary>
        /// Where the host serves by new networking nodes - a new listener -, the
        /// hosted server is handed its WebSockets by the new one.
        /// </summary>
        [Test]
        public async Task TheHostsNodesReplaced_TheHostedServerIsStillHandedItsWebSockets()
        {

            var node     = await StartTheNode();
            var password = RandomExtensions.RandomString(32);

            APartnerThatConnects(node, "partner04", password);

            await node.PKIServer.ReplaceNetworkingNodes("tests");

            Assert.That(node.OCPIServer.Running, Is.True, "The hosted server does not listen again with its host.");

            var (client, response) = await ConnectAs(node, "partner04", password, OCPISubprotocolOf("2.2.1"));

            try
            {
                Assert.That(response.HTTPStatusCode, Is.EqualTo(HTTPStatusCode.SwitchingProtocols));
            }
            finally
            {
                await client.Close();
            }

        }

        #endregion

        #region OverSSH_ALoginIsLetInToTheSubsystemOfTheProtocolItIsWrittenDownFor()

        /// <summary>
        /// Over SSH, the host's sign-ins let a partner written down as a
        /// connection of OCPI over SSH in to OCPI's subsystem, and the visitor in
        /// to the host's - and nobody to a subsystem of a protocol it may not
        /// come in over.
        /// </summary>
        [Test]
        public async Task OverSSH_ALoginIsLetInToTheSubsystemOfTheProtocolItIsWrittenDownFor()
        {

            var node     = await StartTheNode(SSH: true);
            var password = RandomExtensions.RandomString(32);

            APartnerThatConnects(node, "partner05", password, SSH: true);
            ALogin(node, Visitor, password);

            Assert.That(node.OCPIServer.OverSSHServed, Is.True, "OCPI is not served over SSH with its host.");

            var signIns = node.SSHSignIns.Single();

            Assert.Multiple(() => {
                Assert.That(signIns.SubsystemsFor(User_Id.Parse("partner05")),  Is.EquivalentTo(new[] { OCPISubsystem }));
                Assert.That(signIns.SubsystemsFor(User_Id.Parse(Visitor)),      Is.EquivalentTo(new[] { PKISubsystem }));
            });

            Assert.That(node.PKIServer.Logins.TrySetProtocols(User_Id.Parse("partner05"), [ "PKI" ], out var error, out _), Is.True, error);
            Assert.That(node.PKIServer.Logins.TrySetProtocols(User_Id.Parse(Visitor),      [ "OCPI" ], out error, out _),    Is.True, error);

            Assert.Multiple(() => {
                Assert.That(signIns.SubsystemsFor(User_Id.Parse("partner05")),  Is.EquivalentTo(new[] { PKISubsystem }), "Not written down over PKI, and still the host's own protocol.");
                Assert.That(signIns.SubsystemsFor(User_Id.Parse(Visitor)),      Is.Empty);
            });

        }

        #endregion

        #region TheProtocols_OfALoginAndAGroup_AreWrittenAndReadBack()

        /// <summary>
        /// What a login and a group may come in over is kept in the file, read
        /// back as it was written, and left as it is where a group is changed
        /// otherwise; a file that says nothing of it is every protocol.
        /// </summary>
        [Test]
        public void TheProtocols_OfALoginAndAGroup_AreWrittenAndReadBack()
        {

            var path    = Path.Combine(directory, "logins.json");
            var logins  = new WebSocketLogins(path);

            Assert.That(logins.TryLoad(out var error), Is.True, error);
            Assert.That(logins.TrySetPasswordAuthentication(User_Id.Parse("cpo01"), RandomExtensions.RandomString(32), null, I18NString.Create("tests"), out error), Is.True, error);
            Assert.That(logins.TrySetPasswordAuthentication(User_Id.Parse("cpo02"), RandomExtensions.RandomString(32), null, I18NString.Create("tests"), out error), Is.True, error);

            Assert.That(logins.TrySetProtocols(User_Id.Parse("cpo01"), [ "ocpi", "PKI" ], out error, out _), Is.True, error);
            Assert.That(logins.TrySetProtocols(User_Id.Parse("cpo02"), [ ],               out error, out _), Is.True, error);
            Assert.That(logins.TrySetGroupProtocols(WebSocketLoginGroup.DefaultId, [ "OCPP" ], out error, out _), Is.True, error);

            var group = logins.GetGroup(WebSocketLoginGroup.DefaultId)!;

            Assert.That(logins.TryAddOrUpdateGroup(group.Id, "Renamed", group.Enabled, group.AuthMethods, group.ClientAuthentication, null, out error), Is.True, error);

            var again = new WebSocketLogins(path);

            Assert.That(again.TryLoad(out error), Is.True, error);
            Assert.That(again.TryGet(User_Id.Parse("cpo01"), out var cpo01), Is.True);
            Assert.That(again.TryGet(User_Id.Parse("cpo02"), out var cpo02), Is.True);

            Assert.Multiple(() => {
                Assert.That(cpo01!.Protocols,                                                     Is.EquivalentTo(new[] { ConnectionUse.OCPI, ConnectionUse.PKI }));
                Assert.That(cpo01.ToJSON()["protocols"]?.ToObject<String[]>(),                    Is.EqualTo(new[] { "OCPI", "PKI" }));
                Assert.That(cpo02!.Protocols,                                                     Is.Empty, "None is none, and not every one.");
                Assert.That(again.GetGroup(WebSocketLoginGroup.DefaultId)!.Protocols,             Is.EquivalentTo(new[] { ConnectionUse.OCPP }));
                Assert.That(again.GetGroup(WebSocketLoginGroup.DefaultId)!.Name,                  Is.EqualTo("Renamed"));
                Assert.That(again.WhyMayNotComeInOver(User_Id.Parse("cpo01"), ConnectionUse.OCPI), Does.Contain("login group 'default'"));
                Assert.That(again.WhyMayNotComeInOver(User_Id.Parse("cpo02"), ConnectionUse.OCPP), Does.Contain("may come in over no protocol"));
                Assert.That(again.WhyMayNotComeInOver(User_Id.Parse("nobody"), ConnectionUse.OCPI), Is.Null);
            });

        }

        #endregion

        #region TheProtocols_AreRefused_WhereTheyAreWrong(JSON, Says)

        /// <summary>
        /// "protocols" that are no list of the names of protocols are refused,
        /// with one sentence that names them.
        /// </summary>
        [TestCase("""{ "login": "cpo01", "protocols": [ "ftp" ] }""",  "'ftp' is no protocol")]
        [TestCase("""{ "login": "cpo01", "protocols": "OCPI" }""",     "must be a list")]
        [TestCase("""{ "login": "cpo01", "protocols": [ 1 ] }""",      "must be a list")]
        public void TheProtocols_AreRefused_WhereTheyAreWrong(String  JSON,
                                                              String  Says)
        {

            Assert.That(WebSocketLogin.TryParse(JObject.Parse(JSON), out _, out var error), Is.False);

            Assert.Multiple(() => {
                Assert.That(error, Does.Contain(Says));
                Assert.That(error, Does.Contain("'cpo01'"));
            });

        }

        #endregion

        #region ALoginThatSaysNothing_ComesInOverEveryProtocol()

        /// <summary>
        /// A login and a group written before there was such a thing say nothing
        /// of it, come in over every protocol of their port, and are written back
        /// without it.
        /// </summary>
        [Test]
        public void ALoginThatSaysNothing_ComesInOverEveryProtocol()
        {

            Assert.That(WebSocketLogin.TryParse(JObject.Parse("""{ "login": "cpo01" }"""), out var login, out var error), Is.True, error);

            Assert.Multiple(() => {
                Assert.That(login!.Protocols,                                 Is.Null);
                Assert.That(login.MayComeInOver(ConnectionUse.OCPP),          Is.True);
                Assert.That(login.MayComeInOver(ConnectionUse.OCPI),          Is.True);
                Assert.That(login.ToJSON().ContainsKey("protocols"),          Is.False);
                Assert.That(WebSocketLoginGroup.Default(DateTimeOffset.UtcNow).ToJSON().ContainsKey("protocols"), Is.False);
            });

        }

        #endregion


        #region AHostedServer_ChangesItsSubprotocols_AndNothingOfItsHosts()

        /// <summary>
        /// Of a server hosted on the port of another only its own subprotocols
        /// are changed: its port, its door and its ways in are the host's, and a
        /// change of them is refused with where to make it.
        /// </summary>
        [Test]
        public async Task AHostedServer_ChangesItsSubprotocols_AndNothingOfItsHosts()
        {

            node = new TestNode(directory, new MessageServerConfiguration(Enabled: true, TCPPort: IPPort.Parse(4711)));

            var port          = await node.TryUpdateMessageServer(node.OCPIServer, JObject.Parse("""{ "port": 4800 }"""));
            var subprotocols  = await node.TryUpdateMessageServer(node.OCPIServer, JObject.Parse("""{ "subprotocols": [ "ocpi2.2.1" ] }"""));

            Assert.Multiple(() => {
                Assert.That(port.Changed,                               Is.False);
                Assert.That(port.Error,                                 Does.Contain("served on the port of PKI"));
                Assert.That(subprotocols.Changed,                       Is.True, subprotocols.Error);
                Assert.That(node.OCPIServer.Settings.TCPPort,           Is.EqualTo(IPPort.Parse(4711)));
                Assert.That(node.OCPIServer.Saved.Subprotocols,         Is.EqualTo(new[] { "ocpi2.2.1" }));
            });

        }

        #endregion

    }

}
