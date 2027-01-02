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

using cloud.charging.open.protocols.WWCP.Node.TestKit;
using cloud.charging.open.protocols.WWCP.Node.Connections;
using cloud.charging.open.protocols.WWCP.Node.Configuration;

using ConnectionType = cloud.charging.open.protocols.WWCP.Node.Connections.ConnectionType;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// What the Connections page is told beside a connection whose far end said
    /// something of another connection of this node's identity (white paper
    /// "EVQI Transport", section 12.6): a warning after a 4000 at once, after
    /// refusals once there were DuplicateRefusalsToWarn in a row - and one that
    /// stays when the connection is back.
    /// </summary>
    /// <remarks>
    /// The page said nothing of either before: a station kept out by another
    /// connection of its identity showed "not reached", as if its back end were
    /// down, and one whose place was taken showed a loss like any other - and
    /// both looked fine again once it was back, which is when somebody looks.
    /// </remarks>
    [TestFixture]
    public class AnotherConnectionOfThisIdentityTests
    {

        #region (class) TestNode

        /// <summary>
        /// A node whose connections the test makes itself, and whose following
        /// of them it can watch.
        /// </summary>
        private sealed class TestNode(String Directory) : WWCPNode(HTTPPort:          TestPorts.Free(),
                                                                   AccountsPath:      Path.Combine(Directory, "accounts"),
                                                                   ConfigFile:        new WWCPConfigFile(Path.Combine(Directory, WWCPConfigFile.DefaultFileName)),
                                                                   CertificatesPath:  Path.Combine(Directory, "certificates"),
                                                                   LogToConsole:      false,
                                                                   BridgeDebugLog:    false)
        {

            /// <summary>
            /// Say how the connection stands, and follow what becomes of it as the node follows its own.
            /// </summary>
            public void Follows(ConnectionEntry Connection, WebSocketClient Client, Boolean Connected)
            {
                Record(Connection, Connected ? ConnectionStatus.Connected : ConnectionStatus.Trying, "Made by the test.");
                Follow(Connection, Client, Connected);
            }

            public void Says(ConnectionEntry Connection, ConnectionStatus Status)
                => Record(Connection, Status, "Said by the test.");

            public void Hears(ConnectionEntry Connection, WebSocketDuplicateSignal Signal, UInt32 RefusalsInARow)
                => HeardOfAnotherConnection(Connection, "409", Signal, RefusalsInARow);

            public ConnectionState? StateOf(ConnectionEntry Connection)
                => ConnectionStates.GetValueOrDefault(Connection.Id);

        }

        #endregion

        #region (class) ByPathServer

        /// <summary>
        /// A server whose connections are of the identity the last segment of
        /// their path names.
        /// </summary>
        private sealed class ByPathServer() : WebSocketServer(HTTPPort:               IPPort.Zero,
                                                              RequireAuthentication:  false,
                                                              AutoStart:              true)
        {

            protected override WebSocketDuplicateIdentity? DuplicateIdentityOf(WebSocketServerConnection  Connection,
                                                                               HTTPRequest                Request)
            {

                var path = Request.Path.ToString();
                var last = path[(path.LastIndexOf('/') + 1)..];

                return last.Length > 0
                           ? new WebSocketDuplicateIdentity(last)
                           : null;

            }

        }

        #endregion

        #region Data

        private String                           directory  = default!;
        private TestNode?                        node;
        private ByPathServer?                    server;
        private readonly List<WebSocketClient>   clients    = [];

        #endregion

        #region SetUp / TearDown

        [SetUp]
        public void MakeADirectory()
        {
            directory = TestNodes.TemporaryDirectory("another-connection");
            Directory.CreateDirectory(directory);
        }

        [TearDown]
        public async Task StopAndRemove()
        {

            foreach (var client in clients)
                await client.DisposeAsync();

            clients.Clear();

            if (server is not null)
            {
                await server.Shutdown(Wait: true);
                await server.DisposeAsync();
            }

            server = null;

            if (node is not null)
                await node.DisposeAsync();

            node = null;

            TestNodes.Remove(directory);

        }

        #endregion


        #region (private) Serve(Policy)

        private ByPathServer Serve(WebSocketDuplicatePolicy Policy)

            => server = new ByPathServer {
                            DuplicatePolicy      = Policy,
                            DuplicateRetryAfter  = TimeSpan.FromSeconds(1)
                        };

        #endregion

        #region (private) ClientOf(Identity, Policy)

        private WebSocketClient ClientOf(String Identity, WebSocketClientReconnectPolicy? Policy)
        {

            var client = new WebSocketClient(URL.Parse($"ws://127.0.0.1:{server!.IPPort}/{Identity}")) {
                             ReconnectPolicy = Policy
                         };

            clients.Add(client);

            return client;

        }

        #endregion

        #region (private static) EntryOf(Id, URL)

        private static ConnectionEntry EntryOf(String Id, URL URL)

            => new (Id,
                    I18NString.Create("CSMS"),
                    URL,
                    ConnectionType.CSMS,
                    DateTimeOffset.UtcNow);

        #endregion

        #region (private static) Eventually(Condition, Within, CancellationToken)

        private static async Task<Boolean> Eventually(Func<Boolean>      Condition,
                                                      TimeSpan           Within,
                                                      CancellationToken  CancellationToken)
        {

            var until = DateTimeOffset.UtcNow + Within;

            while (DateTimeOffset.UtcNow < until)
            {

                if (Condition())
                    return true;

                await Task.Delay(20, CancellationToken);

            }

            return Condition();

        }

        #endregion


        #region AConnectionSuperseded_IsWarnedOf_AtOnce()

        /// <summary>
        /// Under Replace a second connection of the identity takes the place of
        /// the node's own, which is closed with 4000: the page is told so beside
        /// it, and in what it sends.
        /// </summary>
        [Test]
        [CancelAfter(60_000)]
        public async Task AConnectionSuperseded_IsWarnedOf_AtOnce(CancellationToken CancellationToken)
        {

            Serve(WebSocketDuplicatePolicy.Replace);

            node            = new TestNode(directory);

            var own         = ClientOf("cs1", new WebSocketClientReconnectPolicy(InitialDelay:       TimeSpan.FromMilliseconds(100),
                                                                                 MaxDelay:           TimeSpan.FromMilliseconds(200),
                                                                                 SupersededBackOff:  TimeSpan.FromSeconds(30)));
            var (_, first)  = await own.Connect(HTTPRequestBuilder: Handshakes.Patiently, CancellationToken: CancellationToken);

            Assert.That(first.HTTPStatusCode, Is.EqualTo(HTTPStatusCode.SwitchingProtocols));

            var entry       = EntryOf("csms", own.RemoteURL);

            node.Follows(entry, own, Connected: true);

            var (_, other)  = await ClientOf("cs1", null).Connect(HTTPRequestBuilder: Handshakes.Patiently, CancellationToken: CancellationToken);

            Assert.That(other.HTTPStatusCode, Is.EqualTo(HTTPStatusCode.SwitchingProtocols));

            Assert.That(await Eventually(() => node.StateOf(entry)?.AnotherConnection is not null, TimeSpan.FromSeconds(10), CancellationToken), Is.True,
                        $"Nothing was said of the other connection beside the node's own: {node.StateOf(entry)?.Said}");

            var state       = node.StateOf(entry)!;

            Assert.Multiple(() => {

                Assert.That(state.AnotherConnection!.Signal,  Is.EqualTo(WebSocketDuplicateSignal.Superseded));
                Assert.That(state.Status,                     Is.EqualTo(ConnectionStatus.Lost));

                var json = state.ToJSON()["anotherConnection"];

                Assert.That(json?["signal"]?.Value<String>(), Is.EqualTo("superseded"));
                Assert.That(json?["at"]?.   Value<String>(), Is.Not.Null);

            });

        }

        #endregion

        #region AConnectionRefused_IsWarnedOf_AtItsThirdRefusalInARow_AndStillOnceItIsBack()

        /// <summary>
        /// Under Probe the other connection answers, and the node's own is
        /// refused with 409 again and again: each refusal is said beside it, the
        /// third in a row with a warning - which stays once the other is gone
        /// and the node's own is let in.
        /// </summary>
        [Test]
        [CancelAfter(60_000)]
        public async Task AConnectionRefused_IsWarnedOf_AtItsThirdRefusalInARow_AndStillOnceItIsBack(CancellationToken CancellationToken)
        {

            Serve(WebSocketDuplicatePolicy.Probe);

            node            = new TestNode(directory);

            var other       = ClientOf("cs2", null);
            var (_, first)  = await other.Connect(HTTPRequestBuilder: Handshakes.Patiently, CancellationToken: CancellationToken);

            Assert.That(first.HTTPStatusCode, Is.EqualTo(HTTPStatusCode.SwitchingProtocols));

            var own         = ClientOf("cs2", new WebSocketClientReconnectPolicy(InitialDelay: TimeSpan.FromMilliseconds(100),
                                                                                 MaxDelay:     TimeSpan.FromMilliseconds(200)));
            var (_, refused) = await own.Connect(HTTPRequestBuilder: Handshakes.Patiently, CancellationToken: CancellationToken);

            Assert.That(refused.HTTPStatusCode, Is.EqualTo(HTTPStatusCode.Conflict));

            var entry       = EntryOf("csms", own.RemoteURL);

            node.Follows(entry, own, Connected: false);

            Assert.That(await Eventually(() => node.StateOf(entry)?.Said.Contains("refused 2 time(s) in a row (409)") == true, TimeSpan.FromSeconds(10), CancellationToken), Is.True,
                        $"The second refusal was not said: {node.StateOf(entry)?.Said}");

            Assert.That(node.StateOf(entry)?.AnotherConnection, Is.Null,
                        "Warned of before the third refusal in a row.");

            Assert.That(await Eventually(() => node.StateOf(entry)?.AnotherConnection is not null, TimeSpan.FromSeconds(10), CancellationToken), Is.True,
                        $"Not warned of the third refusal in a row: {node.StateOf(entry)?.Said}");

            Assert.Multiple(() => {
                Assert.That(node.StateOf(entry)!.AnotherConnection!.Signal,          Is.EqualTo(WebSocketDuplicateSignal.Refused));
                Assert.That(node.StateOf(entry)!.AnotherConnection!.RefusalsInARow,  Is.EqualTo(3));
            });

            await other.DisposeAsync();

            Assert.That(await Eventually(() => node.StateOf(entry)?.Status == ConnectionStatus.Connected, TimeSpan.FromSeconds(15), CancellationToken), Is.True,
                        $"The node's own connection did not get in once the other was gone: {node.StateOf(entry)?.Said}");

            Assert.That(node.StateOf(entry)?.AnotherConnection?.Signal, Is.EqualTo(WebSocketDuplicateSignal.Refused),
                        "The warning went once the connection was back.");

        }

        #endregion

        #region AWarning_StaysAtTheSamePlace_GoesWithAnother_AndA4001SaysNothing()

        /// <summary>
        /// What was said of another connection stays as the connection comes and
        /// goes, and goes once it is connected somewhere else; a 4001 - the
        /// node's own connection did not answer a probe - is a network problem,
        /// and says nothing of the kind.
        /// </summary>
        [Test]
        public void AWarning_StaysAtTheSamePlace_GoesWithAnother_AndA4001SaysNothing()
        {

            node        = new TestNode(directory);

            var entry   = EntryOf("csms", URL.Parse("ws://csms.example.org/cs3"));

            node.Says (entry, ConnectionStatus.Connected);
            node.Hears(entry, WebSocketDuplicateSignal.Unresponsive, 0);

            Assert.Multiple(() => {
                Assert.That(node.StateOf(entry)?.AnotherConnection, Is.Null);
                Assert.That(node.StateOf(entry)?.Said,              Is.EqualTo("Said by the test."));
            });

            node.Hears(entry, WebSocketDuplicateSignal.Refused, 1);

            Assert.That(node.StateOf(entry)?.AnotherConnection, Is.Null, "Warned of a first refusal.");

            node.Hears(entry, WebSocketDuplicateSignal.Superseded, 0);
            node.Says (entry, ConnectionStatus.Lost);
            node.Says (entry, ConnectionStatus.Connected);

            Assert.That(node.StateOf(entry)?.AnotherConnection?.Signal, Is.EqualTo(WebSocketDuplicateSignal.Superseded),
                        "The warning went as the connection came and went.");

            node.Says(EntryOf("csms", URL.Parse("ws://other.example.org/cs3")), ConnectionStatus.Connected);

            Assert.That(node.StateOf(entry)?.AnotherConnection, Is.Null,
                        "The warning stayed with a connection changed to another place.");

            node.DuplicateRefusalsToWarn = 0;
            node.Hears(entry, WebSocketDuplicateSignal.Refused, 5);

            Assert.That(node.StateOf(entry)?.AnotherConnection, Is.Null,
                        "Warned of refusals while told to warn never.");

        }

        #endregion

    }

}
