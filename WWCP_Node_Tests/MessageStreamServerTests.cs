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

using cloud.charging.open.protocols.WWCP.WebSockets;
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
    /// A stream server of whole messages: each text message of its WebSockets
    /// handed on whole - OpenADR's messages, beside its REST tunnel on the same
    /// port -, what is sent back sent as a text message, the protocol's own
    /// framing over SSH, and who may no longer be in let go of as for a stream.
    /// </summary>
    public class MessageStreamServerTests
    {

        #region (class) TestNode

        /// <summary>
        /// A node with OpenADR's messages in message mode on a port of their
        /// own - answering each message with it, prefixed -, and its REST
        /// tunnel hosted on the same port.
        /// </summary>
        private sealed class TestNode : WWCPNode
        {

            public StreamServer  Messages  { get; }
            public StreamServer  REST      { get; }

            public Int32         Served;
            public Int32         Ended;

            public TestNode(String                       Directory,
                            MessageServerConfiguration?  Configuration,
                            Boolean                      OwnSSH   = true)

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

                Messages  = AddStreamServer(
                                new StreamServerProtocol(
                                    "OpenADR",
                                    ProtocolVersion.OpenADR(OpenADRBinding.Messages),
                                    [ MessagesSubprotocol ],
                                    MessagesSubsystem,
                                    Serve:          null,
                                    ServeMessages:  AnswerAsync,
                                    ServeOverSSH:   OwnSSH ? (connection, cancellationToken) => Task.CompletedTask : null
                                ),
                                Setup(Configuration)
                            );

                REST      = HostStreamServer(
                                Messages,
                                new StreamServerProtocol(
                                    "OpenADR REST",
                                    ProtocolVersion.OpenADR(OpenADRBinding.REST),
                                    [ RESTSubprotocol ],
                                    RESTSubsystem,
                                    (connection, cancellationToken) => Task.CompletedTask
                                ),
                                Setup(null)
                            );

            }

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
            /// A stream server of a protocol that serves both, or neither.
            /// </summary>
            public void AddAServerOf(Boolean Both)

                => AddStreamServer(
                       new StreamServerProtocol(
                           "PKI",
                           ProtocolVersion.PKI,
                           [ "pki.tests" ],
                           "pki@tests.open.charging.cloud",
                           Serve:          Both ? (connection, cancellationToken) => Task.CompletedTask : null,
                           ServeMessages:  Both ? (connection, cancellationToken) => Task.CompletedTask : null
                       ),
                       Setup(null)
                   );

            private async Task AnswerAsync(MessageConnection  Connection,
                                           CancellationToken  CancellationToken)
            {

                Interlocked.Increment(ref Served);

                try
                {
                    await foreach (var text in Connection.Channel.Received.ReadAllAsync(CancellationToken))
                        await Connection.Channel.Send($"answer: {text}", CancellationToken);
                }
                finally
                {
                    Interlocked.Increment(ref Ended);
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
        private static readonly IPPort  DefaultPort          = IPPort.Parse(2359);

        private String     directory  = default!;
        private TestNode?  node;

        #endregion

        #region SetUp / TearDown

        [SetUp]
        public void MakeADirectory()
        {
            directory = TestNodes.TemporaryDirectory("message-stream-server");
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


        #region (private) StartTheNode(SSH = false, OwnSSH = true)

        private async Task<TestNode> StartTheNode(Boolean SSH     = false,
                                                  Boolean OwnSSH  = true)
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
                                                                 ),
                                                                 OwnSSH
                                                             ));

            Assert.That(node.Messages.Running, Is.True, "The port of OpenADR is switched on, and not running.");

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

        #region (private static) ConnectAs(Node, Login, Password, Subprotocol, Answers)

        private static async Task<(WebSocketClient Client, HTTPResponse Response)> ConnectAs(TestNode                    Node,
                                                                                             String                      Login,
                                                                                             String                      Password,
                                                                                             String                      Subprotocol,
                                                                                             Action<String>?             Answers   = null)
        {

            var client = new WebSocketClient(
                             URL.Parse($"ws://127.0.0.1:{Node.Messages.Settings.TCPPort}/{Login}"),
                             HTTPAuthentication:     HTTPBasicAuthentication.Create(Login, Password),
                             SecWebSocketProtocols:  [ Subprotocol ]
                         );

            client.OnTextMessageReceived += (timestamp, webSocketClient, connection, frame, eventTrackingId, text, cancellationToken) => {
                Answers?.Invoke(text);
                return Task.CompletedTask;
            };

            var (_, response) = await client.Connect(MaxNumberOfRetries: 0, HTTPRequestBuilder: Handshakes.Patiently);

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


        #region AProtocol_ServesAStreamOrWholeMessages_OneOfTheTwo(Both)

        /// <summary>
        /// A protocol serves a stream or whole messages: one of the two, not
        /// both and not neither.
        /// </summary>
        [TestCase(true)]
        [TestCase(false)]
        public void AProtocol_ServesAStreamOrWholeMessages_OneOfTheTwo(Boolean Both)
        {

            node = new TestNode(directory, null);

            Assert.That(() => node.AddAServerOf(Both),
                        Throws.ArgumentException.With.Message.Contains("one of the two"));

        }

        #endregion

        #region AVEN_IsHandedEachTextMessageWhole_AndAnswered()

        /// <summary>
        /// A VEN of the messages gets in over their subprotocol, and each text
        /// message it sends - a line break in it or not - is handed on whole and
        /// in order; what is sent back comes as a text message. It is connected
        /// while it is in, and once it has left its channel is completed.
        /// </summary>
        [Test]
        public async Task AVEN_IsHandedEachTextMessageWhole_AndAnswered()
        {

            var node      = await StartTheNode();
            var password  = RandomExtensions.RandomString(32);
            var entry     = AVEN(node, "ven01", password, OpenADRBinding.Messages);
            var answers   = new List<String>();

            var (client, response) = await ConnectAs(node, "ven01", password, MessagesSubprotocol, text => { lock (answers) answers.Add(text); });

            Assert.That(response.HTTPStatusCode, Is.EqualTo(HTTPStatusCode.SwitchingProtocols));

            await client.SendTextMessage("{ \"first\":\n  1 }");
            await client.SendTextMessage("{ \"second\": 2 }");

            Assert.That(await Until(() => { lock (answers) return answers.Count == 2; }),
                        Is.True, "Two messages were sent, and not both answered.");

            Assert.Multiple(() => {
                Assert.That(answers,                                                         Is.EqualTo(new[] { "answer: { \"first\":\n  1 }", "answer: { \"second\": 2 }" }));
                Assert.That(node.Served,                                                     Is.EqualTo(1));
                Assert.That(node.Messages.LoginsIn,                                          Is.EqualTo(new[] { "ven01" }));
                Assert.That(node.ConnectionStates.GetValueOrDefault(entry.Id)?.Status,       Is.EqualTo(ConnectionStatus.Connected));
            });

            await client.Close();

            Assert.That(await Until(() => node.Ended == 1 && node.Messages.LoginsIn.Count == 0),
                        Is.True, "The VEN left, and its channel was not completed.");

        }

        #endregion

        #region AVEN_OfTheOtherBinding_IsTurnedAway_OverTheSubprotocolOfTheMessages()

        /// <summary>
        /// A VEN written down for the REST tunnel that asks for the subprotocol
        /// of the messages is turned away: nothing is handed on.
        /// </summary>
        [Test]
        public async Task AVEN_OfTheOtherBinding_IsTurnedAway_OverTheSubprotocolOfTheMessages()
        {

            var node      = await StartTheNode();
            var password  = RandomExtensions.RandomString(32);

            AVEN(node, "ven02", password, OpenADRBinding.REST);

            var (client, response) = await ConnectAs(node, "ven02", password, MessagesSubprotocol);

            Assert.That(response.HTTPStatusCode, Is.Not.EqualTo(HTTPStatusCode.SwitchingProtocols));

            await client.Close();

            Assert.That(node.Served, Is.Zero);

        }

        #endregion

        #region AVEN_WhoseConnectionIsSwitchedOff_IsLetGoOf()

        /// <summary>
        /// A VEN of the messages whose connection is switched off while it is in
        /// is let go of: its channel ends and its WebSocket is closed.
        /// </summary>
        [Test]
        public async Task AVEN_WhoseConnectionIsSwitchedOff_IsLetGoOf()
        {

            var node      = await StartTheNode();
            var password  = RandomExtensions.RandomString(32);
            var entry     = AVEN(node, "ven03", password, OpenADRBinding.Messages);

            var (client, response) = await ConnectAs(node, "ven03", password, MessagesSubprotocol);

            try
            {

                Assert.That(response.HTTPStatusCode, Is.EqualTo(HTTPStatusCode.SwitchingProtocols));
                Assert.That(await Until(() => node.Messages.LoginsIn.Count == 1), Is.True, "The VEN got in, and is not in.");

                Assert.That(node.Connections.TryUpdateConnection(entry.Id, entry.Description, entry.URL, "VEN", false, null, null,
                                                                 out var error, Inbound: true),
                            Is.True, error);

                Assert.That(await Until(() => node.Ended == 1 && node.Messages.LoginsIn.Count == 0),
                            Is.True, "The VEN's connection was switched off, and it is still in.");

            }
            finally
            {
                await client.Close();
            }

        }

        #endregion

        #region OverSSH_TheProtocolsOwnFramingIsOffered_AndNoSubsystemWithoutIt(OwnSSH)

        /// <summary>
        /// Over SSH a protocol of whole messages is served where it frames its
        /// channel itself, a VEN let in to the subsystem of its binding; without
        /// a framing of its own it is served over no SSH.
        /// </summary>
        [TestCase(true)]
        [TestCase(false)]
        public async Task OverSSH_TheProtocolsOwnFramingIsOffered_AndNoSubsystemWithoutIt(Boolean OwnSSH)
        {

            var node      = await StartTheNode(SSH: true, OwnSSH: OwnSSH);
            var password  = RandomExtensions.RandomString(32);

            AVEN(node, "ven04", password, OpenADRBinding.Messages, SSH: true);
            AVEN(node, "ven05", password, OpenADRBinding.REST,     SSH: true);

            Assert.That(node.Messages.OverSSHServed, Is.EqualTo(OwnSSH));

            if (OwnSSH)
            {

                var signIns = node.SSHSignIns.Single();

                Assert.Multiple(() => {
                    Assert.That(signIns.SubsystemsFor(User_Id.Parse("ven04")),  Is.EquivalentTo(new[] { MessagesSubsystem }));
                    Assert.That(signIns.SubsystemsFor(User_Id.Parse("ven05")),  Is.EquivalentTo(new[] { RESTSubsystem }));
                });

            }

        }

        #endregion

    }

}
