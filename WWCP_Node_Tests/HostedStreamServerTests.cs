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
    /// Two bindings of one protocol on one port: a stream server hosted on the
    /// port of another of the same protocol, where the two share no version -
    /// as the grid operator has OpenADR's messages and its REST tunnel side by
    /// side. Each is handed the WebSockets of its own subprotocol and the
    /// connections written down for its binding, and over SSH a VEN is let in
    /// to the subsystem of its own.
    /// </summary>
    public class HostedStreamServerTests
    {

        #region (class) TestNode

        /// <summary>
        /// A node with OpenADR's messages on a port of their own, and its REST
        /// tunnel hosted on the same port - both echoes here, each counting
        /// what it was handed.
        /// </summary>
        private sealed class TestNode : WWCPNode
        {

            public StreamServer  Messages  { get; }
            public StreamServer  REST      { get; }

            public Int32         ServedMessages;
            public Int32         ServedREST;

            public TestNode(String                       Directory,
                            MessageServerConfiguration?  Configuration)

                : base(HTTPPort:              TestPorts.Free(),
                       AccountsPath:          Path.Combine(Directory, "accounts"),
                       ConfigFile:            new WWCPConfigFile(Path.Combine(Directory, WWCPConfigFile.DefaultFileName)),
                       CertificatesPath:      Path.Combine(Directory, "certificates"),
                       CertificateListeners:  [ Listener ],
                       LogToConsole:          false,
                       BridgeDebugLog:        false)

            {

                UseConnections(new ConnectionRules {
                                   Types                  = [ ConnectionType.VEN ],
                                   Outbound               = false,
                                   NamesTheNodeItLeadsTo  = false
                               },
                               "vtn@tests",
                               "vtn");

                Messages  = AddStreamServer (MessagesProtocol(), Setup(Configuration));

                REST      = HostStreamServer(Messages, RESTProtocol(), Setup(null));

            }

            public StreamServerProtocol MessagesProtocol()

                => new ("OpenADR",
                        ProtocolVersion.OpenADR(OpenADRBinding.Messages),
                        [ MessagesSubprotocol ],
                        MessagesSubsystem,
                        (connection, cancellationToken) => EchoAsync(connection, ref ServedMessages, cancellationToken));

            public StreamServerProtocol RESTProtocol()

                => new ("OpenADR REST",
                        ProtocolVersion.OpenADR(OpenADRBinding.REST),
                        [ RESTSubprotocol ],
                        RESTSubsystem,
                        (connection, cancellationToken) => EchoAsync(connection, ref ServedREST, cancellationToken));

            public static MessageServerSetup Setup(MessageServerConfiguration? Configuration)

                => new (Configuration,
                        DefaultPort,
                        Listener,
                        "VEN",
                        new WebSocketSignInWords {
                            Port         = "the WebSocket port of OpenADR",
                            Who          = "A VEN",
                            PinnedLogin  = "the VEN",
                            Realm        = "OpenADR",
                            Tags         = [ "openadr" ],
                            InboundTags  = [ "openadr" ]
                        },
                        [ "openadr" ]);

            /// <summary>
            /// The REST tunnel once more, on the same port.
            /// </summary>
            public void HostTheRESTTunnelAgain()
                => HostStreamServer(Messages, RESTProtocol(), Setup(null));

            /// <summary>
            /// The messages once more, on a port of their own.
            /// </summary>
            public void AddTheMessagesAgain()
                => AddStreamServer(MessagesProtocol(), Setup(null));

            private static Task EchoAsync(StreamConnection   Connection,
                                          ref Int32          Served,
                                          CancellationToken  CancellationToken)
            {
                Interlocked.Increment(ref Served);
                return Echo(Connection, CancellationToken);
            }

            private static async Task Echo(StreamConnection   Connection,
                                           CancellationToken  CancellationToken)
            {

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

        private const           String  Listener             = "openadr";
        private const           String  MessagesSubprotocol  = "openadr.tests";
        private const           String  RESTSubprotocol      = "openadr-rest.tests";
        private const           String  MessagesSubsystem    = "openadr@tests.open.charging.cloud";
        private const           String  RESTSubsystem        = "openadr-rest@tests.open.charging.cloud";
        private static readonly IPPort  DefaultPort          = IPPort.Parse(2358);

        private String     directory  = default!;
        private TestNode?  node;

        #endregion

        #region SetUp / TearDown

        [SetUp]
        public void MakeADirectory()
        {
            directory = TestNodes.TemporaryDirectory("hosted-stream-server");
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

            Assert.Multiple(() => {
                Assert.That(node.Messages.Running,  Is.True, "The port of OpenADR is switched on, and not running.");
                Assert.That(node.REST.Running,      Is.True, "The REST tunnel is hosted on a running port, and not running.");
            });

            return node;

        }

        #endregion

        #region (private static) AVEN(Node, Login, Password, Binding, SSH = false)

        private static ConnectionEntry AVEN(TestNode        Node,
                                            String          Login,
                                            String          Password,
                                            OpenADRBinding  Binding,
                                            Boolean         SSH   = false)
        {

            Assert.That(Node.Messages.Logins.TrySetPasswordAuthentication(User_Id.Parse(Login), Password, null, I18NString.Create("tests"), out var error),
                        Is.True, error);

            Assert.That(Node.Connections.TryAddConnection(I18NString.Create("A VEN, connecting"),
                                                          URL.Parse(SSH
                                                                        ? $"ssh://{Login}@127.0.0.1:2222"
                                                                        : $"ws://127.0.0.1:{Node.Messages.Settings.TCPPort}/{Login}"),
                                                          "VEN", true, null, null,
                                                          out var inbound, out error,
                                                          Inbound:         true,
                                                          OpenADRBinding:  ConnectionEntry.AsText(Binding),
                                                          VEN:             Login),
                        Is.True, error);

            return Node.Connections.Connections.Single(connection => connection.Id == inbound);

        }

        #endregion

        #region (private static) ConnectAs(Node, Login, Password, Subprotocol)

        private static async Task<(StreamWebSocketClient Client, HTTPResponse Response)> ConnectAs(TestNode  Node,
                                                                                                   String    Login,
                                                                                                   String    Password,
                                                                                                   String    Subprotocol)
        {

            var client = new StreamWebSocketClient(
                             URL.Parse($"ws://127.0.0.1:{Node.Messages.Settings.TCPPort}/{Login}"),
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

        #region (private static) EchoesOver(Client)

        private static async Task<Boolean> EchoesOver(StreamWebSocketClient Client)
        {

            var sent = "Hello, binding!"u8.ToArray();

            await Client.Stream.WriteAsync(sent);
            await Client.Stream.FlushAsync();

            var echoed = new Byte[sent.Length];

            await Client.Stream.ReadExactlyAsync(echoed).AsTask().WaitAsync(TimeSpan.FromSeconds(10));

            return echoed.SequenceEqual(sent);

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


        #region TwoBindings_ShareAPort_AndABindingIsServedOnce()

        /// <summary>
        /// Two servers of one protocol are kept where they share no version, the
        /// second hosted on the port of the first; a binding a server serves
        /// already is refused, hosted or on a port of its own.
        /// </summary>
        [Test]
        public void TwoBindings_ShareAPort_AndABindingIsServedOnce()
        {

            node = new TestNode(directory, null);

            Assert.Multiple(() => {

                Assert.That(node.REST.Host,                     Is.SameAs(node.Messages));
                Assert.That(node.Messages.Hosted,               Is.EqualTo(new[] { node.REST }));
                Assert.That(node.StreamServers,                 Is.EqualTo(new[] { node.Messages, node.REST }));
                Assert.That(node.REST.Settings.TCPPort,         Is.EqualTo(node.Messages.Settings.TCPPort));

                Assert.That(node.REST.SharesAVersionWith(node.Messages),  Is.False);
                Assert.That(node.Messages.SharesAVersionWith(node.REST),  Is.False);

                Assert.That(node.HostTheRESTTunnelAgain,        Throws.InvalidOperationException.With.Message.Contains("already"));
                Assert.That(node.AddTheMessagesAgain,           Throws.InvalidOperationException.With.Message.Contains("already"));
                Assert.That(node.Messages.Hosted,               Has.Count.EqualTo(1));

            });

        }

        #endregion

        #region EachServer_ServesTheConnectionsOfItsBinding()

        /// <summary>
        /// A connection written down for a binding is the server's of that
        /// binding, and not the other's: what each waits for, and what the node
        /// finds as the stream server of a connection.
        /// </summary>
        [Test]
        public void EachServer_ServesTheConnectionsOfItsBinding()
        {

            node = new TestNode(directory, null);

            var password  = RandomExtensions.RandomString(32);
            var messages  = AVEN(node, "ven01", password, OpenADRBinding.Messages);
            var rest      = AVEN(node, "ven02", password, OpenADRBinding.REST);

            Assert.Multiple(() => {

                Assert.That(node.Messages.Serves(messages),     Is.True);
                Assert.That(node.Messages.Serves(rest),         Is.False);
                Assert.That(node.REST.    Serves(rest),         Is.True);
                Assert.That(node.REST.    Serves(messages),     Is.False);

                Assert.That(node.StreamServerOf(messages),      Is.SameAs(node.Messages));
                Assert.That(node.StreamServerOf(rest),          Is.SameAs(node.REST));

            });

        }

        #endregion

        #region TheStreamServerOfAConnection_IsFound_WhileTheServersOfTheNodeAreLookedAt()

        /// <summary>
        /// The stream server of a connection is looked for - each server asked
        /// whether the node has another of its protocol - while the servers of
        /// the node are looked at, as a node stopping does, and neither waits
        /// for the other: the first held the lock of the stream servers while
        /// it asked, the second the lock of the other servers while it took
        /// that of the stream servers, and a connection made while the node
        /// stopped hung both (found in StopAndRemove).
        /// </summary>
        [Test]
        public async Task TheStreamServerOfAConnection_IsFound_WhileTheServersOfTheNodeAreLookedAt()
        {

            node = new TestNode(directory, null);

            var testNode  = node;
            var rest      = AVEN(testNode, "ven01", RandomExtensions.RandomString(32), OpenADRBinding.REST);
            var until     = DateTime.UtcNow + TimeSpan.FromSeconds(2);

            var finding   = Task.Factory.StartNew(() => {
                                while (DateTime.UtcNow < until)
                                    Assert.That(testNode.StreamServerOf(rest), Is.SameAs(testNode.REST));
                            }, TaskCreationOptions.LongRunning);

            var looking   = Task.Factory.StartNew(() => {
                                while (DateTime.UtcNow < until)
                                    Assert.That(testNode.HasAnotherServerOf(testNode.Messages), Is.True);
                            }, TaskCreationOptions.LongRunning);

            Assert.That(async () => await Task.WhenAll(finding, looking).WaitAsync(TimeSpan.FromSeconds(30)),
                        Throws.Nothing);

        }

        #endregion

        #region EachBinding_IsHandedItsWebSockets_OnTheOnePort()

        /// <summary>
        /// A VEN of each binding gets in on the one port over the subprotocol
        /// of its binding, and is handed to the server of it - the other is
        /// handed nothing -; each is connected while it is in.
        /// </summary>
        [Test]
        public async Task EachBinding_IsHandedItsWebSockets_OnTheOnePort()
        {

            var node      = await StartTheNode();
            var password  = RandomExtensions.RandomString(32);
            var messages  = AVEN(node, "ven03", password, OpenADRBinding.Messages);
            var rest      = AVEN(node, "ven04", password, OpenADRBinding.REST);

            var (messagesClient, messagesResponse) = await ConnectAs(node, "ven03", password, MessagesSubprotocol);

            await using (messagesClient)
            {

                Assert.That(messagesResponse.HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.SwitchingProtocols));
                Assert.That(await EchoesOver(messagesClient), Is.True);

                var (restClient, restResponse) = await ConnectAs(node, "ven04", password, RESTSubprotocol);

                await using (restClient)
                {

                    Assert.That(restResponse.HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.SwitchingProtocols));
                    Assert.That(await EchoesOver(restClient), Is.True);

                    Assert.Multiple(() => {
                        Assert.That(node.ServedMessages,                                             Is.EqualTo(1));
                        Assert.That(node.ServedREST,                                                 Is.EqualTo(1));
                        Assert.That(node.Messages.LoginsIn,                                          Is.EqualTo(new[] { "ven03" }));
                        Assert.That(node.REST.LoginsIn,                                              Is.EqualTo(new[] { "ven04" }));
                        Assert.That(node.ConnectionStates.GetValueOrDefault(messages.Id)?.Status,    Is.EqualTo(ConnectionStatus.Connected));
                        Assert.That(node.ConnectionStates.GetValueOrDefault(rest.Id)?.Status,        Is.EqualTo(ConnectionStatus.Connected));
                    });

                }

            }

            Assert.That(await Until(() => node.ConnectionStates.GetValueOrDefault(rest.Id)?.Status == ConnectionStatus.Waiting),
                        Is.True, "The VEN of the REST tunnel left, and is not waited for again.");

        }

        #endregion

        #region AVEN_OverTheSubprotocolOfTheOtherBinding_IsTurnedAway()

        /// <summary>
        /// A VEN written down for one binding that asks for the subprotocol of
        /// the other is turned away by the server of the other: nothing is
        /// handed to either.
        /// </summary>
        [Test]
        public async Task AVEN_OverTheSubprotocolOfTheOtherBinding_IsTurnedAway()
        {

            var node      = await StartTheNode();
            var password  = RandomExtensions.RandomString(32);

            AVEN(node, "ven05", password, OpenADRBinding.Messages);

            var (client, response) = await ConnectAs(node, "ven05", password, RESTSubprotocol);

            await using (client)
                Assert.That(response.HTTPStatusCode, Is.Not.EqualTo(HTTPStatusCode.SwitchingProtocols));

            Assert.Multiple(() => {
                Assert.That(node.ServedMessages,  Is.Zero);
                Assert.That(node.ServedREST,      Is.Zero);
            });

        }

        #endregion

        #region OverSSH_AVENIsLetInToTheSubsystemOfItsBinding()

        /// <summary>
        /// Over SSH a VEN is let in to the subsystem of the binding it is
        /// written down for - the REST tunnel's, or the messages' of the port.
        /// </summary>
        [Test]
        public async Task OverSSH_AVENIsLetInToTheSubsystemOfItsBinding()
        {

            var node      = await StartTheNode(SSH: true);
            var password  = RandomExtensions.RandomString(32);

            AVEN(node, "ven06", password, OpenADRBinding.Messages, SSH: true);
            AVEN(node, "ven07", password, OpenADRBinding.REST,     SSH: true);

            Assert.That(node.REST.OverSSHServed, Is.True, "The REST tunnel is not served over SSH with its host.");

            var signIns = node.SSHSignIns.Single();

            Assert.Multiple(() => {
                Assert.That(signIns.SubsystemsFor(User_Id.Parse("ven06")),  Is.EquivalentTo(new[] { MessagesSubsystem }));
                Assert.That(signIns.SubsystemsFor(User_Id.Parse("ven07")),  Is.EquivalentTo(new[] { RESTSubsystem }));
            });

        }

        #endregion

        #region AVEN_WhoseConnectionChanges_IsLetGoOf(Change)

        /// <summary>
        /// A VEN that is in is let go of where its connection changes so that it
        /// may no longer be: switched off, of the other binding now - the other
        /// server's -, or no longer written down; the server it was in at no
        /// longer has it.
        /// </summary>
        [TestCase("switched off")]
        [TestCase("other binding")]
        [TestCase("removed")]
        public async Task AVEN_WhoseConnectionChanges_IsLetGoOf(String Change)
        {

            var node      = await StartTheNode();
            var password  = RandomExtensions.RandomString(32);
            var entry     = AVEN(node, "ven08", password, OpenADRBinding.Messages);

            var (client, response) = await ConnectAs(node, "ven08", password, MessagesSubprotocol);

            await using (client)
            {

                Assert.That(response.HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.SwitchingProtocols));
                Assert.That(await EchoesOver(client), Is.True);
                Assert.That(node.Messages.LoginsIn,   Is.EqualTo(new[] { "ven08" }));

                String? error;

                var changed = Change switch {

                    "switched off"   => node.Connections.TryUpdateConnection(entry.Id, entry.Description, entry.URL, "VEN", false, null, null,
                                                                             out error, Inbound: true),

                    "other binding"  => node.Connections.TryUpdateConnection(entry.Id, entry.Description, entry.URL, "VEN", true, null, null,
                                                                             out error, Inbound: true,
                                                                             OpenADRBinding: ConnectionEntry.AsText(OpenADRBinding.REST)),

                    _                => node.Connections.TryRemoveConnection(entry.Id, out error)

                };

                Assert.That(changed, Is.True, error);

                Assert.That(await Until(() => node.Messages.LoginsIn.Count == 0),
                            Is.True, $"The VEN's connection was {Change}, and it is still in.");

                Assert.That(node.REST.LoginsIn, Is.Empty);

            }

        }

        #endregion

    }

}
