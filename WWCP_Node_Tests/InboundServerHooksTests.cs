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
    /// What a kind of node may say otherwise at a server others connect to -
    /// as the station port of a node of OCPP does: who else is let in, the
    /// section changed while the node runs, HTTP/3 only over TLS, the
    /// subprotocols the section names, the accepted chains looked at, DNS-SD,
    /// and a server the kind starts itself.
    /// </summary>
    [TestFixture]
    public class InboundServerHooksTests
    {

        #region (class) TestNetworkingNode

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

        #region (class) KindsServer

        /// <summary>
        /// A message server of a kind of its own: it lets in the visitor without
        /// a connection written down, and says what it was asked.
        /// </summary>
        private sealed class KindsServer(WWCPNode               Node,
                                         MessageServerProtocol  Protocol,
                                         MessageServerSetup     Setup) : MessageServer(Node, Protocol, Setup)
        {

            public readonly List<Boolean>  HTTP3Taken           = [];
            public          Int32          CertificatesLooked;

            protected override String? LetInOthers(WebSocketServerConnection  Connection,
                                                   String                     Login,
                                                   String                     How,
                                                   String                     Detail,
                                                   X509Certificate2?          ByCertificate)

                => Login == "visitor"
                       ? null
                       : base.LetInOthers(Connection, Login, How, Detail, ByCertificate);

            protected override void TakeHTTP3(Boolean Accept)
            {
                base.TakeHTTP3(Accept);
                HTTP3Taken.Add(Accept);
            }

            protected override void CertificatesChecked()
                => Interlocked.Increment(ref CertificatesLooked);

            protected override IEnumerable<String> ServiceText()
                => [ "kind=tests" ];

            public Task StartNow()
                => Start();

            public Task StopNow()
                => Stop();

        }

        #endregion

        #region (class) TestNode

        private sealed class TestNode : WWCPNode
        {

            public TestNetworkingNode  Networking    { get; } = new ();

            public KindsServer         OCPIServer    { get; }

            public TestNode(String                       Directory,
                            MessageServerConfiguration?  Configuration,
                            Boolean                      StartsWithTheNode = true)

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
                                   OCPP1_6                = false,
                                   NamesTheNodeItLeadsTo  = false
                               },
                               "hub@tests",
                               "ocpi");

                OCPIServer = AddInboundServer(new KindsServer(this, Protocol(), Setup(Configuration)), StartsWithTheNode);

            }

            public MessageServerProtocol Protocol()

                => new (
                       "OCPI",
                       ConnectionUse.OCPI,
                       [ "2.2.1", "2.3.0" ],
                       version    => [ SubprotocolOf(version) ],
                       connection => [ SubprotocolOf(connection.OCPIVersion ?? "") ],
                       Subsystem,
                       () => Networking,
                       (version, settings) => Networking.AttachWebSocketServer(settings),
                       Networking.AttachSshServer
                   );

            public static MessageServerSetup Setup(MessageServerConfiguration? Configuration)

                => new (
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
                       [ "ocpi", "partner" ],
                       DefaultMaxConnections:  250,
                       ServiceType:            "_ocpi._tcp"
                   );

            public void AddASecondServer()
                => AddInboundServer(new KindsServer(this, Protocol(), Setup(null)));

            public void AddAServerSharingADoorByHalves()
                => _ = new KindsServerSharingByHalves(this, Protocol(), Setup(null), OCPIServer.Logins);

        }

        #endregion

        #region (class) KindsServerSharingByHalves

        private sealed class KindsServerSharingByHalves(WWCPNode               Node,
                                                        MessageServerProtocol  Protocol,
                                                        MessageServerSetup     Setup,
                                                        WebSocketLogins        Logins) : MessageServer(Node, Protocol, Setup, Logins);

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
            directory = TestNodes.TemporaryDirectory("inbound-hooks");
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


        #region (private static) SubprotocolOf(Version) / Section(Enabled, ...)

        private static String SubprotocolOf(String Version)
            => $"ocpi{Version}";

        private static MessageServerConfiguration Section(Boolean                 Enabled        = true,
                                                          IReadOnlyList<String>?  Subprotocols   = null,
                                                          Boolean?                HTTP3          = null)

            => new (
                   Enabled:               Enabled,
                   Address:               IPv4Address.Parse("127.0.0.1"),
                   TCPPort:               TestPorts.Free(),
                   ClientAuthentication:  [ WebSocketClientAuthentication.HTTPAuthWithoutTLS ],
                   Subprotocols:          Subprotocols,
                   HTTP3:                 HTTP3
               );

        #endregion

        #region (private) Start(Section, StartsWithTheNode = true)

        private async Task<TestNode> Start(MessageServerConfiguration  Section,
                                           Boolean                     StartsWithTheNode = true)
        {

            // On fresh ports where one was taken under it before it was bound:
            // the section as given first, then with a port of its own again.
            var first = true;

            node = await TestPorts.StartedOnFreshPorts(() => {
                       var section = first ? Section : Section with { TCPPort = TestPorts.Free() };
                       first = false;
                       return new TestNode(directory, section, StartsWithTheNode);
                   });

            return node;

        }

        #endregion

        #region (private static) ConnectAs(Node, Login, Password, Subprotocol)

        private static async Task<HTTPStatusCode> ConnectAs(TestNode  Node,
                                                            String    Login,
                                                            String    Password,
                                                            String    Subprotocol)
        {

            var client = new WebSocketClient(
                             URL.Parse($"ws://127.0.0.1:{Node.OCPIServer.Settings.TCPPort}/{Login}"),
                             HTTPAuthentication:     HTTPBasicAuthentication.Create(Login, Password),
                             SecWebSocketProtocols:  [ Subprotocol ]
                         );

            try
            {
                var (_, response) = await client.Connect(MaxNumberOfRetries: 0);
                return response.HTTPStatusCode;
            }
            finally
            {
                await client.Close();
            }

        }

        #endregion

        #region (private static) ALogin(Node, Login, Password)

        private static void ALogin(TestNode  Node,
                                   String    Login,
                                   String    Password)
        {
            Assert.That(Node.OCPIServer.Logins.TrySetPasswordAuthentication(User_Id.Parse(Login), Password, null, I18NString.Create("tests"), out var error),
                        Is.True, error);
        }

        #endregion

        #region (private static) APartnerThatConnects(Node, Login, Password, Version)

        private static void APartnerThatConnects(TestNode  Node,
                                                 String    Login,
                                                 String    Password,
                                                 String    Version)
        {

            ALogin(Node, Login, Password);

            Assert.That(Node.Connections.TryAddConnection(I18NString.Create("A roaming partner, connecting"),
                                                          URL.Parse($"ws://127.0.0.1:{Node.OCPIServer.Settings.TCPPort}/{Login}"),
                                                          "CPO", true, null, null,
                                                          out _, out var error,
                                                          Inbound:      true,
                                                          OCPIVersion:  Version),
                        Is.True, error);

        }

        #endregion


        #region AKind_LetsInALoginThatIsNoConnection_WhereItSaysSo()

        /// <summary>
        /// What is not written down is turned away - unless the kind lets it in,
        /// as a CSMS lets in its charging stations.
        /// </summary>
        [Test]
        public async Task AKind_LetsInALoginThatIsNoConnection_WhereItSaysSo()
        {

            var node      = await Start(Section());
            var password  = RandomExtensions.RandomString(32);

            ALogin(node, "visitor",  password);
            ALogin(node, "stranger", password);

            Assert.Multiple(async () => {
                Assert.That(await ConnectAs(node, "visitor",  password, SubprotocolOf("2.2.1")), Is.EqualTo(HTTPStatusCode.SwitchingProtocols));
                Assert.That(await ConnectAs(node, "stranger", password, SubprotocolOf("2.2.1")), Is.Not.EqualTo(HTTPStatusCode.SwitchingProtocols));
            });

        }

        #endregion

        #region TheServer_IsSwitchedOnAndOff_WhileTheNodeRuns()

        [Test]
        public async Task TheServer_IsSwitchedOnAndOff_WhileTheNodeRuns()
        {

            var node = await Start(Section(Enabled: false));

            Assert.That(node.OCPIServer.Running, Is.False);

            Assert.That(node.OCPIServer.UpdateSettings(new MessageServerConfiguration(Enabled: true)), Is.Empty);
            await node.OCPIServer.ApplySettings();

            Assert.That(node.OCPIServer.Running, Is.True);

            var password = RandomExtensions.RandomString(32);
            ALogin(node, "visitor", password);

            Assert.That(await ConnectAs(node, "visitor", password, SubprotocolOf("2.2.1")), Is.EqualTo(HTTPStatusCode.SwitchingProtocols));

            node.OCPIServer.UpdateSettings(new MessageServerConfiguration(Enabled: false));
            await node.OCPIServer.ApplySettings();

            Assert.Multiple(() => {
                Assert.That(node.OCPIServer.Running,                       Is.False);
                Assert.That(node.OCPIServer.Configured.Enabled,            Is.False);
                Assert.That(node.OCPIServer.Configured.ToJSON()["enabled"]?.Value<Boolean>(), Is.False);
            });

        }

        #endregion

        #region WhatWaitsForTheNextStart_StaysAsThePortWasOpened()

        [Test]
        public async Task WhatWaitsForTheNextStart_StaysAsThePortWasOpened()
        {

            var node  = await Start(Section());
            var port  = node.OCPIServer.Settings.TCPPort;
            var other = IPPort.Parse((UInt16) (port!.Value.ToUInt16() + 1));

            Assert.That(node.OCPIServer.UpdateSettings(new MessageServerConfiguration(TCPPort: other)), Is.EqualTo(new[] { "port" }));

            Assert.Multiple(() => {
                Assert.That(node.OCPIServer.Settings.TCPPort,    Is.EqualTo(port));
                Assert.That(node.OCPIServer.Configured.TCPPort,  Is.EqualTo(other));
            });

        }

        #endregion

        #region SSH_IsServedAndNoLonger_AsTheSectionSays()

        [Test]
        public async Task SSH_IsServedAndNoLonger_AsTheSectionSays()
        {

            var node = await Start(Section());

            Assert.That(node.OCPIServer.OverSSHServed, Is.False);

            node.OCPIServer.UpdateSettings(new MessageServerConfiguration(SSH: new MessageServerSSH(Enabled: true)));
            await node.OCPIServer.ApplySettings();

            Assert.That(node.OCPIServer.OverSSHServed, Is.True);

            node.OCPIServer.UpdateSettings(new MessageServerConfiguration(SSH: new MessageServerSSH(Enabled: false)));
            await node.OCPIServer.ApplySettings();

            Assert.That(node.OCPIServer.OverSSHServed, Is.False);

        }

        #endregion

        #region HTTP3_IsTakenOnlyOverTLS()

        /// <summary>
        /// HTTP/3 is QUIC, which is TLS always: asked for on a port without TLS,
        /// it is not taken.
        /// </summary>
        [Test]
        public async Task HTTP3_IsTakenOnlyOverTLS()
        {

            var node = await Start(Section(HTTP3: true));

            Assert.Multiple(() => {
                Assert.That(node.OCPIServer.Settings.TakesHTTP3,             Is.True);
                Assert.That(node.OCPIServer.HTTP3Taken,                      Is.EqualTo(new[] { false }));
                Assert.That(node.OCPIServer.Servers.First().AcceptHTTP3,     Is.False);
            });

        }

        #endregion

        #region OnlyTheSubprotocolsOfTheSection_AreOffered()

        [Test]
        public async Task OnlyTheSubprotocolsOfTheSection_AreOffered()
        {

            var node      = await Start(Section(Subprotocols: [ SubprotocolOf("2.3.0") ]));
            var password  = RandomExtensions.RandomString(32);

            APartnerThatConnects(node, "partner21", password, "2.2.1");
            APartnerThatConnects(node, "partner23", password, "2.3.0");

            Assert.Multiple(async () => {
                Assert.That(await ConnectAs(node, "partner21", password, SubprotocolOf("2.2.1")), Is.Not.EqualTo(HTTPStatusCode.SwitchingProtocols));
                Assert.That(await ConnectAs(node, "partner23", password, SubprotocolOf("2.3.0")), Is.EqualTo(HTTPStatusCode.SwitchingProtocols));
            });

        }

        #endregion

        #region TheKindsDefaults_AreTheServersWhereTheSectionSaysNothing()

        [Test]
        public void TheKindsDefaults_AreTheServersWhereTheSectionSaysNothing()
        {

            node = new TestNode(directory, Section());

            Assert.That(node.OCPIServer.Settings.MaxConnections, Is.EqualTo(250));

        }

        #endregion

        #region TheAcceptedChains_AreLookedAt_WhenItStarts()

        [Test]
        public async Task TheAcceptedChains_AreLookedAt_WhenItStarts()
        {

            var node = await Start(Section());

            Assert.That(node.OCPIServer.CertificatesLooked, Is.EqualTo(1));

        }

        #endregion

        #region TheServer_IsAnnouncedByDNSSD_AndWithdrawnWhenItStops()

        [Test]
        public async Task TheServer_IsAnnouncedByDNSSD_AndWithdrawnWhenItStops()
        {

            var node      = await Start(Section());
            var announced = node.AnnouncedServices.SingleOrDefault(service => service.ServiceType == "_ocpi._tcp");

            Assert.That(announced, Is.Not.Null);

            Assert.Multiple(() => {
                Assert.That(announced!.Port,  Is.EqualTo(node.OCPIServer.Settings.TCPPort));
                Assert.That(announced.Text,   Is.EqualTo(new[] { "tls=0", "path=/", "kind=tests" }));
            });

            node.OCPIServer.UpdateSettings(new MessageServerConfiguration(Enabled: false));
            await node.OCPIServer.ApplySettings();

            Assert.That(node.AnnouncedServices.Any(service => service.ServiceType == "_ocpi._tcp"), Is.False);

        }

        #endregion

        #region ASecondServerOfTheSameUse_IsRefused()

        [Test]
        public void ASecondServerOfTheSameUse_IsRefused()
        {

            node = new TestNode(directory, Section());

            Assert.That(() => node.AddASecondServer(), Throws.InvalidOperationException);

        }

        #endregion

        #region ADoor_IsSharedWholeOrNotAtAll()

        [Test]
        public void ADoor_IsSharedWholeOrNotAtAll()
        {

            node = new TestNode(directory, Section());

            Assert.That(() => node.AddAServerSharingADoorByHalves(), Throws.ArgumentException);

        }

        #endregion

        #region AServerTheKindStarts_IsNotStartedByTheNode()

        [Test]
        public async Task AServerTheKindStarts_IsNotStartedByTheNode()
        {

            var node = await Start(Section(), StartsWithTheNode: false);

            Assert.That(node.OCPIServer.Running, Is.False);

            await node.OCPIServer.StartNow();

            Assert.That(node.OCPIServer.Running, Is.True);

            await node.OCPIServer.StopNow();

        }

        #endregion

    }

}
