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

using cloud.charging.open.protocols.WWCP.WebSockets;
using cloud.charging.open.protocols.WWCP.Node.Logins;
using cloud.charging.open.protocols.WWCP.Node.Streams;
using cloud.charging.open.protocols.WWCP.Node.Serving;
using cloud.charging.open.protocols.WWCP.Node.TestKit;
using cloud.charging.open.protocols.WWCP.Node.Connections;
using cloud.charging.open.protocols.WWCP.Node.Configuration;

using ConnectionType = cloud.charging.open.protocols.WWCP.Node.Connections.ConnectionType;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// A stream server of a node: the same port, logins and door as a message
    /// server, and each connection handed to the kind of node as the stream of
    /// bytes it is - an echo here, where the meter serves Modbus.
    /// </summary>
    public class StreamServerTests
    {

        #region (class) TestNode

        /// <summary>
        /// A node that is read over a stream of bytes by whoever connects to it:
        /// a connection store of its own, and one stream server that echoes.
        /// </summary>
        private sealed class TestNode : WWCPNode
        {

            public StreamServer  Echo      { get; }

            public Int32         Served;

            /// <summary>
            /// Holds back what follows a change of the connections - the let-go
            /// of the server among it - while it is reset; set, nothing waits.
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
                                       Types                  = [ ConnectionType.MeterReader ],
                                       Outbound               = false,
                                       NamesTheNodeItLeadsTo  = false
                                   },
                                   "meter@tests",
                                   "echo");

                    // Told before the stream server below is: holding this
                    // holds back its let-go as well.
                    Connections.OnConnectionsChanged += () => ChangesFollowed.Wait(TimeSpan.FromSeconds(10));

                }

                Echo = AddStreamServer(
                           new StreamServerProtocol(
                               "Echo",
                               ProtocolVersion.Modbus,
                               [ Subprotocol ],
                               Subsystem,
                               EchoAsync
                           ),
                           Setup(Configuration)
                       );

            }

            public static MessageServerSetup Setup(MessageServerConfiguration? Configuration)

                => new (Configuration,
                        DefaultPort,
                        Listener,
                        "reader",
                        new WebSocketSignInWords {
                            Port         = "the WebSocket port of the echo",
                            Who          = "A reader",
                            PinnedLogin  = "the reader",
                            Realm        = "Echo",
                            Tags         = [ "echo" ],
                            InboundTags  = [ "echo" ]
                        },
                        [ "echo" ]);

            /// <summary>
            /// What a second server of the same protocol does.
            /// </summary>
            public void AddASecondServer()
                => AddStreamServer(Echo.Protocol, Echo.Setup);

            private async Task EchoAsync(StreamConnection   Connection,
                                         CancellationToken  CancellationToken)
            {

                Interlocked.Increment(ref Served);

                var buffer = new Byte[256];

                while (true)
                {

                    var read = await Connection.Stream.ReadAsync(buffer, CancellationToken);

                    if (read == 0)
                        return;

                    await Connection.Stream.WriteAsync(buffer.AsMemory(0, read), CancellationToken);
                    await Connection.Stream.FlushAsync(CancellationToken);

                }

            }

        }

        #endregion

        #region Data

        private const           String  Listener     = "echo";
        private const           String  Subprotocol  = "echo.tests";
        private const           String  Subsystem    = "echo@tests.open.charging.cloud";
        private static readonly IPPort  DefaultPort  = IPPort.Parse(2357);

        private String     directory  = default!;
        private TestNode?  node;

        #endregion

        #region SetUp / TearDown

        [SetUp]
        public void MakeADirectory()
        {
            directory = TestNodes.TemporaryDirectory("stream-server");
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


        #region (private) StartANodeThatLetsReadersIn()

        private async Task<TestNode> StartANodeThatLetsReadersIn()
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

            Assert.That(node.Echo.Running, Is.True, "The WebSocket server of the echo is switched on, and not running.");

            return node;

        }

        #endregion

        #region (private static) AReader(Node, Login, Password)

        private static String AReader(TestNode  Node,
                                      String    Login,
                                      String    Password)
        {

            Assert.That(Node.Echo.Logins.TrySetPasswordAuthentication(User_Id.Parse(Login), Password, null, I18NString.Create("tests"), out var error),
                        Is.True, error);

            Assert.That(Node.Connections.TryAddConnection(I18NString.Create("A reader, connecting"),
                                                          URL.Parse($"ws://127.0.0.1:{Node.Echo.Settings.TCPPort}/{Login}"),
                                                          "MeterReader", true, null, null,
                                                          out var inbound, out error,
                                                          Inbound: true),
                        Is.True, error);

            return inbound!;

        }

        #endregion

        #region (private static) ConnectAs(Node, Login, Password, Subprotocol)

        private static async Task<(StreamWebSocketClient Client, HTTPResponse Response)> ConnectAs(TestNode  Node,
                                                                                                   String    Login,
                                                                                                   String    Password,
                                                                                                   String    Subprotocol = Subprotocol)
        {

            var client = new StreamWebSocketClient(
                             URL.Parse($"ws://127.0.0.1:{Node.Echo.Settings.TCPPort}/{Login}"),
                             Subprotocol,
                             HTTPBasicAuthentication.Create(Login, Password),
                             null,
                             null,
                             null,
                             null,
                             null,
                             null
                         );

            var (_, response) = await client.Connect(HTTPRequestBuilder: Handshakes.Patiently);

            return (client, response);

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


        #region AStreamServer_NeedsTheConnectionStore_AndOneServerPerProtocol()

        /// <summary>
        /// A stream server writes down who connects in the connection store, so
        /// there is none before it; and a protocol has one server, whichever its
        /// transport.
        /// </summary>
        [Test]
        public void AStreamServer_NeedsTheConnectionStore_AndOneServerPerProtocol()
        {

            Assert.That(() => new TestNode(directory, null, ConnectionsFirst: false),
                        Throws.InvalidOperationException.With.Message.Contains("UseConnections"));

            node = new TestNode(directory, null);

            Assert.That(node.AddASecondServer,
                        Throws.InvalidOperationException.With.Message.Contains("already"));

        }

        #endregion

        #region ASwitchedOffServer_DoesNotListen_AndSaysWhyNothingCanCome()

        /// <summary>
        /// A section that says nothing is a server that is switched off: it does
        /// not listen, and a reader written down is said to be unable to come.
        /// </summary>
        [Test]
        public async Task ASwitchedOffServer_DoesNotListen_AndSaysWhyNothingCanCome()
        {

            // On fresh ports where one was taken under it before it was bound:
            // the reader is written down once, and a node made again reads it
            // back from the connection store.
            String? inbound = null;

            node = await TestPorts.StartedOnFreshPorts(() => {
                       var made = new TestNode(directory, null);
                       inbound ??= AReader(made, "reader01", RandomExtensions.RandomString(32));
                       return made;
                   });

            Assert.Multiple(() => {
                Assert.That(node.Echo.Running,                                     Is.False);
                Assert.That(node.StreamServers,                                    Is.EqualTo(new[] { node.Echo }));
                Assert.That(node.ConnectionStates.GetValueOrDefault(inbound!)?.Said, Does.Contain("is not listening"));
            });

        }

        #endregion

        #region AReader_ThatIsWrittenDown_IsHandedItsStream()

        /// <summary>
        /// A reader written down as a connection that comes in, with a login,
        /// gets in over the subprotocol, is handed to the node as its stream -
        /// what it sends comes back -, is connected while it is in, and is
        /// waited for again once it has left.
        /// </summary>
        [Test]
        public async Task AReader_ThatIsWrittenDown_IsHandedItsStream()
        {

            var node     = await StartANodeThatLetsReadersIn();
            var password = RandomExtensions.RandomString(32);
            var inbound  = AReader(node, "reader02", password);

            Assert.That(await Until(() => node.ConnectionStates.GetValueOrDefault(inbound)?.Status == ConnectionStatus.Waiting),
                        Is.True, "The reader is written down, and not waited for.");

            var (client, response) = await ConnectAs(node, "reader02", password);

            await using (client)
            {

                Assert.That(response.HTTPStatusCode, Is.EqualTo(HTTPStatusCode.SwitchingProtocols));

                var sent = "Hello, stream!"u8.ToArray();

                await client.Stream.WriteAsync(sent);
                await client.Stream.FlushAsync();

                var echoed = new Byte[sent.Length];
                await client.Stream.ReadExactlyAsync(echoed).AsTask().WaitAsync(TimeSpan.FromSeconds(10));

                Assert.Multiple(() => {
                    Assert.That(echoed,                                                    Is.EqualTo(sent));
                    Assert.That(node.Served,                                               Is.EqualTo(1));
                    Assert.That(node.Echo.ConnectedIn,                                     Is.EqualTo(new[] { "reader02" }));
                    Assert.That(node.Echo.LoginsIn,                                        Is.EqualTo(new[] { "reader02" }));
                    Assert.That(node.ConnectionStates.GetValueOrDefault(inbound)?.Status,  Is.EqualTo(ConnectionStatus.Connected));
                });

            }

            Assert.That(await Until(() => node.ConnectionStates.GetValueOrDefault(inbound)?.Status == ConnectionStatus.Waiting),
                        Is.True, "The reader left, and is not waited for again.");

            Assert.That(node.Echo.LoginsIn, Is.Empty);

        }

        #endregion

        #region AReader_WhoseConnectionIsTakenAway_IsInUntilItIsLetGoOf()

        /// <summary>
        /// A reader whose connection is taken away is let go of once the change
        /// is followed, after the store's lock: until then it is still served,
        /// and still one of the logins in. Then it is neither.
        /// </summary>
        [Test]
        public async Task AReader_WhoseConnectionIsTakenAway_IsInUntilItIsLetGoOf()
        {

            var node     = await StartANodeThatLetsReadersIn();
            var password = RandomExtensions.RandomString(32);
            var inbound  = AReader(node, "reader07", password);

            var (client, response) = await ConnectAs(node, "reader07", password);

            await using (client)
            {

                Assert.That(response.HTTPStatusCode, Is.EqualTo(HTTPStatusCode.SwitchingProtocols));

                Assert.That(await Until(() => node.Echo.LoginsIn.Contains("reader07")),
                            Is.True, "The reader got in, and is not one of the logins in.");

                node.ChangesFollowed.Reset();

                try
                {

                    Assert.That(node.Connections.TryRemoveConnection(inbound, out var error), Is.True, error);

                    var sent = "Still there?"u8.ToArray();

                    await client.Stream.WriteAsync(sent);
                    await client.Stream.FlushAsync();

                    var echoed = new Byte[sent.Length];
                    await client.Stream.ReadExactlyAsync(echoed).AsTask().WaitAsync(TimeSpan.FromSeconds(10));

                    Assert.Multiple(() => {
                        Assert.That(echoed,                 Is.EqualTo(sent),                 "The reader is not let go of yet, and is not served.");
                        Assert.That(node.Echo.LoginsIn,     Is.EqualTo(new[] { "reader07" }), "The reader is still served, and not one of the logins in.");
                        Assert.That(node.Echo.ConnectedIn,  Is.EqualTo(new[] { "reader07" }), "The reader is still served, and not said to be connected.");
                    });

                }
                finally
                {
                    node.ChangesFollowed.Set();
                }

                Assert.That(await Until(() => node.Echo.LoginsIn.Count == 0 && node.Echo.ConnectedIn.Count == 0),
                            Is.True, "The change is followed, and the reader is still one of the logins in, or said to be connected.");

                var read = await client.Stream.ReadAsync(new Byte[16]).AsTask().WaitAsync(TimeSpan.FromSeconds(10));

                Assert.That(read, Is.Zero, "The reader is no longer one of the logins in, and still served.");

            }

        }

        #endregion

        #region ALogin_ThatIsNoReader_OrAnotherSubprotocol_IsTurnedAway()

        /// <summary>
        /// A login that no connection comes under is turned away, and so is a
        /// reader asking for a subprotocol the server does not speak: nothing is
        /// handed to the node.
        /// </summary>
        [Test]
        public async Task ALogin_ThatIsNoReader_OrAnotherSubprotocol_IsTurnedAway()
        {

            var node     = await StartANodeThatLetsReadersIn();
            var password = RandomExtensions.RandomString(32);

            Assert.That(node.Echo.Logins.TrySetPasswordAuthentication(User_Id.Parse("reader03"), password, null, I18NString.Create("tests"), out var error),
                        Is.True, error);

            var (stranger, strangerResponse) = await ConnectAs(node, "reader03", password);

            await using (stranger)
                Assert.That(strangerResponse.HTTPStatusCode, Is.Not.EqualTo(HTTPStatusCode.SwitchingProtocols));

            AReader(node, "reader04", password);

            var (other, otherResponse) = await ConnectAs(node, "reader04", password, "ocpp2.1");

            await using (other)
                Assert.That(otherResponse.HTTPStatusCode, Is.Not.EqualTo(HTTPStatusCode.SwitchingProtocols));

            Assert.That(node.Served, Is.Zero);

        }

        #endregion

        #region ASwitchedOffLogin_IsNoLongerLetIn()

        /// <summary>
        /// A reader whose login is switched off is let in no longer, and the
        /// server says why.
        /// </summary>
        [Test]
        public async Task ASwitchedOffLogin_IsNoLongerLetIn()
        {

            var node     = await StartANodeThatLetsReadersIn();
            var password = RandomExtensions.RandomString(32);
            var inbound  = AReader(node, "reader05", password);
            var entry    = node.Connections.Connections.Single(connection => connection.Id == inbound);

            Assert.That(node.Echo.Logins.TrySetEnabled(User_Id.Parse("reader05"), false, out var error), Is.True, error);

            Assert.Multiple(() => {
                Assert.That(node.Echo.LoginLetsIn(entry),            Is.False);
                Assert.That(node.Echo.WhyCanNotSignIn(entry, null),  Is.Not.Null);
            });

            var (client, response) = await ConnectAs(node, "reader05", password);

            await using (client)
                Assert.That(response.HTTPStatusCode, Is.Not.EqualTo(HTTPStatusCode.SwitchingProtocols));

        }

        #endregion

        #region TheServer_StopsWithTheNode_AndLetsGoOfWhoIsIn()

        /// <summary>
        /// The server stops when the node does: whoever is in is let go of, and
        /// it does not listen any more.
        /// </summary>
        [Test]
        public async Task TheServer_StopsWithTheNode_AndLetsGoOfWhoIsIn()
        {

            var node     = await StartANodeThatLetsReadersIn();
            var password = RandomExtensions.RandomString(32);
            var inbound  = AReader(node, "reader06", password);

            var (client, response) = await ConnectAs(node, "reader06", password);

            await using (client)
            {

                Assert.That(response.HTTPStatusCode, Is.EqualTo(HTTPStatusCode.SwitchingProtocols));

                Assert.That(await Until(() => node.ConnectionStates.GetValueOrDefault(inbound)?.Status == ConnectionStatus.Connected),
                            Is.True, "The reader got in, and its connection is not up.");

                await node.Stop();

                Assert.That(node.Echo.Running, Is.False);

                Assert.That(await Until(() => node.Echo.LoginsIn.Count == 0),
                            Is.True, "The node stopped, and the reader is still in.");

            }

            var (late, lateResponse) = await ConnectAs(node, "reader06", password);

            await using (late)
                Assert.That(lateResponse.HTTPStatusCode, Is.Not.EqualTo(HTTPStatusCode.SwitchingProtocols));

        }

        #endregion

    }

}
