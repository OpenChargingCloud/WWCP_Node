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

using Newtonsoft.Json.Linq;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

using cloud.charging.open.protocols.WWCP.WebSockets;
using cloud.charging.open.protocols.WWCP.NetworkingNode;
using cloud.charging.open.protocols.WWCP.Node.TestKit;
using cloud.charging.open.protocols.WWCP.Node.Connections;
using cloud.charging.open.protocols.WWCP.Node.Configuration;

using ConnectionType = cloud.charging.open.protocols.WWCP.Node.Connections.ConnectionType;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// A server that takes the connection of a node, and agrees on none of the
    /// subprotocols it offered. Its 101 is no connection where the protocol
    /// requires one: the node says so, and does not say that it is connected.
    /// </summary>
    [TestFixture]
    [CancelAfter(60_000)]
    public class ServerWithoutTheSubprotocolTests
    {

        #region (class) VersionNode / TestNode

        /// <summary>
        /// A networking node whose WebSockets need a subprotocol, as OCPI's.
        /// </summary>
        private sealed class VersionNode(Boolean RequireSubprotocol) : AWWCPNetworkingNode(NetworkingNode_Id.Parse("node"))
        {

            protected override void WireWebSocketClient(IWWCPWebSocketClient WebSocketClient)
            {

                base.WireWebSocketClient(WebSocketClient);

                if (WebSocketClient is WWCPWebSocketClient webSocketClient)
                    webSocketClient.RequireSubprotocol = RequireSubprotocol;

            }

        }

        private sealed class TestNode : WWCPNode
        {

            public TestNode(String Directory, Boolean RequireSubprotocol)

                : base(HTTPPort:          TestPorts.Free(),
                       AccountsPath:      Path.Combine(Directory, "accounts"),
                       ConfigFile:        new WWCPConfigFile(Path.Combine(Directory, WWCPConfigFile.DefaultFileName)),
                       CertificatesPath:  Path.Combine(Directory, "certificates"),
                       LogToConsole:      false,
                       BridgeDebugLog:    false)

            {

                UseConnections(new ConnectionRules {
                                   Types                  = [ ConnectionType.CPO, ConnectionType.EMSP ],
                                   NamesTheNodeItLeadsTo  = false
                               },
                               "node@tests",
                               "ocpi");

                var networkingNode = new VersionNode(RequireSubprotocol);

                SetConnectingOf(ConnectionUse.OCPI,
                                RequireSubprotocol
                                    ? new MessageConnecting(this, () => networkingNode, connection => [ "ocpi2.3.0" ], "ocpi@tests.open.charging.cloud")
                                    : new Lenient          (this, () => networkingNode));

            }

            /// <summary>
            /// A protocol that takes a server without a subprotocol.
            /// </summary>
            private sealed class Lenient(WWCPNode Node, Func<AWWCPNetworkingNode> NetworkingNode)

                : MessageConnecting(Node, NetworkingNode, connection => [ "ocpi2.3.0" ], "ocpi@tests.open.charging.cloud")

            {
                public override Boolean RequiresSubprotocol
                    => false;
            }

        }

        #endregion

        #region Data

        private String            directory  = default!;
        private TestNode?         node;
        private WebSocketServer?  server;

        #endregion

        #region SetUp / TearDown

        [SetUp]
        public void Serve()
        {

            directory  = TestNodes.TemporaryDirectory("server-without-the-subprotocol");
            Directory.CreateDirectory(directory);

            // It speaks another one, and says 101 all the same (RFC 6455, section 4.2.2).
            server     = new WebSocketServer(HTTPPort:               IPPort.Zero,
                                             RequireAuthentication:  false,
                                             SecWebSocketProtocols:  [ "ocpi9.9" ],
                                             AutoStart:              true);

        }

        [TearDown]
        public async Task StopAndRemove()
        {

            if (node is not null)
                await node.DisposeAsync();

            node = null;

            if (server is not null)
            {
                await server.Shutdown(Wait: true);
                await server.DisposeAsync();
            }

            server = null;

            TestNodes.Remove(directory);

        }

        #endregion


        #region ItsConnection_IsRefused_AndNotConnected(Required)

        [TestCase(true)]
        [TestCase(false)]
        public async Task ItsConnection_IsRefused_AndNotConnected(Boolean Required, CancellationToken CancellationToken)
        {

            node = new TestNode(directory, Required);

            Assert.That(node.Connections.TryAddConnection(I18NString.Create("The EMSP"),
                                                          URL.Parse($"ws://127.0.0.1:{server!.IPPort}/DE-GEF"),
                                                          "EMSP", true, null, null,
                                                          out var id, out var error,
                                                          OCPIVersion: "2.3.0"),
                        Is.True, error);

            await node.Start().WaitAsync(CancellationToken);

            var until = DateTimeOffset.UtcNow + TimeSpan.FromSeconds(20);

            ConnectionStatus? Status()
                => node.ConnectionStates.GetValueOrDefault(id!)?.Status;

            while (Status() is not (ConnectionStatus.Refused or ConnectionStatus.Connected) && DateTimeOffset.UtcNow < until)
                await Task.Delay(20, CancellationToken);

            Assert.That(Status(),
                        Is.EqualTo(Required ? ConnectionStatus.Refused : ConnectionStatus.Connected),
                        node.ConnectionStates.GetValueOrDefault(id!)?.Said);

            if (Required)
                Assert.That(node.ConnectionStates[id!].Said, Does.Contain("no WebSocket subprotocol"));

        }

        #endregion

        #region ItsTest_SaysWhy(Required)

        /// <summary>
        /// The test of a connection says what the connection would come to.
        /// </summary>
        [TestCase(true)]
        [TestCase(false)]
        public async Task ItsTest_SaysWhy(Boolean Required, CancellationToken CancellationToken)
        {

            node = new TestNode(directory, Required);

            var said = (await node.TestConnection(new JObject(
                                  new JProperty("description",     new JObject(new JProperty("en", "The EMSP"))),
                                  new JProperty("url",             $"ws://127.0.0.1:{server!.IPPort}/DE-GEF"),
                                  new JProperty("connectionType",  "EMSP"),
                                  new JProperty("ocpiVersion",     "2.3.0")
                              ), CancellationToken)).ToString();

            Assert.That(said, Required
                                  ? Does.Contain("no WebSocket subprotocol")
                                  : Does.Contain("named no sub-protocol"));

        }

        #endregion

    }

}
