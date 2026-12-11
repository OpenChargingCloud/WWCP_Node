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
    /// A message server whose versions each have a networking node of their
    /// own - as OCPP has one for 1.6 and one for 2.1 -, that serves by new ones
    /// when the kind makes them, and that connects as its protocol says.
    /// </summary>
    [TestFixture]
    public class MessageServerNodesTests
    {

        #region (class) VersionNode

        private sealed class VersionNode(String Id) : AWWCPNetworkingNode(NetworkingNode_Id.Parse(Id))
        {

            public Int32 Unwired;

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

            protected override void UnwireWebSocketServer(IWWCPWebSocketServer WebSocketServer)
            {
                base.UnwireWebSocketServer(WebSocketServer);
                Interlocked.Increment(ref Unwired);
            }

            protected override void UnwireSshServer(WWCPSshServer SshServer)
            {
                base.UnwireSshServer(SshServer);
                Interlocked.Increment(ref Unwired);
            }

        }

        #endregion

        #region (class) TestNode

        private sealed class TestNode : WWCPNode
        {

            public VersionNode         Node221       { get; set; } = new ("hub221");
            public VersionNode         Node230       { get; set; } = new ("hub230");

            public ConnectingProtocol  OwnConnecting { get; }

            public MessageServer       OCPIServer    { get; }

            public readonly List<String> Replaced = [];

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

                OwnConnecting = new ConnectingProtocol(this);

                UseConnections(new ConnectionRules {
                                   Types                  = [ ConnectionType.CPO, ConnectionType.EMSP ],
                                   NamesTheNodeItLeadsTo  = false
                               },
                               "hub@tests",
                               "ocpi");

                OCPIServer = AddMessageServer(
                                 new MessageServerProtocol(
                                     "OCPI",
                                     ConnectionUse.OCPI,
                                     [ "2.2.1", "2.3.0" ],
                                     version    => [ SubprotocolOf(version) ],
                                     connection => [ SubprotocolOf(connection.OCPIVersion ?? "") ],
                                     Subsystem,
                                     () => Node221,
                                     (version, settings) => NodeOf(version).AttachWebSocketServer(settings),
                                     version             => NodeOf(version).AttachSshServer(version),
                                     NetworkingNodeOf:          NodeOf,
                                     Connecting:                () => OwnConnecting,
                                     OnNetworkingNodeReplaced:  (version, before, now) => Replaced.Add($"{version}: {before.Id} -> {now.Id}")
                                 ),
                                 new MessageServerSetup(
                                     Configuration,
                                     IPPort.Parse(2357),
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

            private VersionNode NodeOf(String Version)
                => Version == "2.2.1" ? Node221 : Node230;

        }

        #endregion

        #region Data

        private const String  Listener   = "ocpi";
        private const String  Subsystem  = "ocpi@tests.open.charging.cloud";

        private String     directory  = default!;
        private TestNode?  node;

        #endregion

        #region SetUp / TearDown

        [SetUp]
        public void MakeADirectory()
        {
            directory = TestNodes.TemporaryDirectory("message-server-nodes");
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


        #region (private static) SubprotocolOf(Version) / Start()

        private static String SubprotocolOf(String Version)
            => $"ocpi{Version}";

        private async Task<TestNode> Start()
        {

            // On fresh ports where one was taken under it before it was bound.
            node = await TestPorts.StartedOnFreshPorts(() => new TestNode(directory,
                                                                          new MessageServerConfiguration(
                                                                              Enabled:               true,
                                                                              Address:               IPv4Address.Parse("127.0.0.1"),
                                                                              TCPPort:               TestPorts.Free(),
                                                                              ClientAuthentication:  [ WebSocketClientAuthentication.HTTPAuthWithoutTLS ]
                                                                          )));

            return node;

        }

        #endregion

        #region (private static) APartnerConnects(Node, Login, Version)

        private static async Task<HTTPStatusCode> APartnerConnects(TestNode  Node,
                                                                   String    Login,
                                                                   String    Version)
        {

            var password = RandomExtensions.RandomString(32);

            Assert.That(Node.OCPIServer.Logins.TrySetPasswordAuthentication(User_Id.Parse(Login), password, null, I18NString.Create("tests"), out var error),
                        Is.True, error);

            Assert.That(Node.Connections.TryAddConnection(I18NString.Create("A roaming partner, connecting"),
                                                          URL.Parse($"ws://127.0.0.1:{Node.OCPIServer.Settings.TCPPort}/{Login}"),
                                                          "CPO", true, null, null,
                                                          out _, out error,
                                                          Inbound:      true,
                                                          OCPIVersion:  Version),
                        Is.True, error);

            var client = new WebSocketClient(
                             URL.Parse($"ws://127.0.0.1:{Node.OCPIServer.Settings.TCPPort}/{Login}"),
                             HTTPAuthentication:     HTTPBasicAuthentication.Create(Login, password),
                             SecWebSocketProtocols:  [ SubprotocolOf(Version) ]
                         );

            try
            {
                var (_, response) = await client.Connect(MaxNumberOfRetries: 0, HTTPRequestBuilder: Handshakes.Patiently);
                return response.HTTPStatusCode;
            }
            finally
            {
                await client.Close();
            }

        }

        #endregion


        #region EachVersion_IsServedByItsOwnNetworkingNode()

        [Test]
        public async Task EachVersion_IsServedByItsOwnNetworkingNode()
        {

            var node = await Start();

            Assert.Multiple(async () => {
                Assert.That(node.Node221.WWCPWebSocketServers.Count(),  Is.EqualTo(1));
                Assert.That(node.Node230.WWCPWebSocketServers.Count(),  Is.EqualTo(1));
                Assert.That(node.Node221.WWCPSshServers.Count(),        Is.EqualTo(1));
                Assert.That(node.Node230.WWCPSshServers.Count(),        Is.EqualTo(1));
                Assert.That(await APartnerConnects(node, "partner221", "2.2.1"), Is.EqualTo(HTTPStatusCode.SwitchingProtocols));
                Assert.That(await APartnerConnects(node, "partner230", "2.3.0"), Is.EqualTo(HTTPStatusCode.SwitchingProtocols));
            });

        }

        #endregion

        #region NewNetworkingNodes_ServeInsteadOfTheOld_AndThePortListensAgain()

        /// <summary>
        /// A kind that makes new networking nodes - a charging station whose
        /// EVSEs changed - is served by them: the old ones let go of their
        /// servers, and unwire them, and whoever wired one is told.
        /// </summary>
        [Test]
        public async Task NewNetworkingNodes_ServeInsteadOfTheOld_AndThePortListensAgain()
        {

            var node    = await Start();
            var old221  = node.Node221;
            var old230  = node.Node230;

            node.Node221 = new ("hub221b");
            node.Node230 = new ("hub230b");

            await node.OCPIServer.ReplaceNetworkingNodes("the EVSEs changed");

            Assert.Multiple(async () => {
                Assert.That(node.OCPIServer.Running,                       Is.True);
                Assert.That(old221.WWCPWebSocketServers,                   Is.Empty);
                Assert.That(old230.WWCPWebSocketServers,                   Is.Empty);
                Assert.That(old221.WWCPSshServers,                         Is.Empty);
                Assert.That(old221.Unwired,                                Is.EqualTo(2));
                Assert.That(old230.Unwired,                                Is.EqualTo(2));
                Assert.That(node.Node221.WWCPWebSocketServers.Count(),     Is.EqualTo(1));
                Assert.That(node.Node230.WWCPWebSocketServers.Count(),     Is.EqualTo(1));
                Assert.That(node.Replaced,                                 Is.EqualTo(new[] { "2.2.1: hub221 -> hub221b", "2.3.0: hub230 -> hub230b" }));
                Assert.That(await APartnerConnects(node, "partner230", "2.3.0"), Is.EqualTo(HTTPStatusCode.SwitchingProtocols));
            });

        }

        #endregion

        #region TheProtocol_SaysHowItConnects()

        [Test]
        public void TheProtocol_SaysHowItConnects()
        {

            node = new TestNode(directory, new MessageServerConfiguration());

            Assert.That(node.ConnectingOf(ConnectionUse.OCPI), Is.SameAs(node.OwnConnecting));

        }

        #endregion

    }

}
