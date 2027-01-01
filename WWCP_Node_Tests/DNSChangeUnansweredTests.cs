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

using System.Collections.Concurrent;
using System.Diagnostics;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

using cloud.charging.open.protocols.WWCP.Node.Connections;
using cloud.charging.open.protocols.WWCP.Node.Configuration;

using ConnectionType = cloud.charging.open.protocols.WWCP.Node.Connections.ConnectionType;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// A change of a name whose name server does not answer when the node asks what is left
    /// ("DNS Push in Operation", section 3.3): that nobody answered is not that no address is
    /// left. A planned move stays planned, a change is looked at again, and DNSChangeNoTarget
    /// is said only where the name servers said so.
    /// </summary>
    /// <remarks>
    /// The name server is asked over TCP and fails where the test says so, by record type.
    /// The node keeps no cache, and the test tells it of a change itself, as a push would.
    /// Its connection is up at 127.0.0.1; where it dials to move is written down instead of
    /// dialled.
    /// </remarks>
    [TestFixture]
    [NonParallelizable]
    public class DNSChangeUnansweredTests
    {

        #region Data

        private const           String          Host      = "csms.example.org";
        private static readonly DNSServiceName  CSMS      = DNSServiceName.Parse("csms.example.org.");
        private static readonly TimeSpan        Patience  = TimeSpan.FromSeconds(30);

        private String                          directory = "";
        private readonly List<IAsyncDisposable> disposing = [];
        private DNSServer?                      nameServer;
        private AZone                           zone      = new ();
        private ConcurrentQueue<(String Type, String TechInfo)>  events  = [];
        private ConcurrentQueue<String>         logged    = [];

        #endregion

        #region (class) AZone

        /// <summary>
        /// The addresses of csms.example.org, and the record types whose questions fail.
        /// </summary>
        private sealed class AZone : IDNSZoneStore
        {

            public volatile String[]                  Addresses  = [ "127.0.0.1", "127.0.0.2" ];
            public volatile DNSResourceRecordTypes[]  Failing    = [];

            /// <summary>
            /// How many questions failed.
            /// </summary>
            public Int32                              Failed;

            public Task<DNSZoneLookupResult> Lookup(DNSQuestion        Question,
                                                    Boolean            DNSSECOK            = false,
                                                    CancellationToken  CancellationToken   = default)
            {

                if (Failing.Contains(Question.QueryType))
                {
                    Interlocked.Increment(ref Failed);
                    return Task.FromResult(DNSZoneLookupResult.ServerFailure());
                }

                var now = new InMemoryDNSZone().Add(new TXT(CSMS, DNSQueryClasses.IN, TimeSpan.FromSeconds(300), "the name is there"));

                foreach (var address in Addresses)
                    now.Add(address.Contains(':')
                                ? new AAAA(CSMS, DNSQueryClasses.IN, TimeSpan.FromSeconds(300), IPv6Address.Parse(address))
                                : new A   (CSMS, DNSQueryClasses.IN, TimeSpan.FromSeconds(300), IPv4Address.Parse(address)));

                return now.Lookup(Question, DNSSECOK, CancellationToken);

            }

        }

        #endregion

        #region (class) ANode

        /// <summary>
        /// A node with a store of connections to a CSMS, whose connection the test makes
        /// itself, and which writes down when it dials to move instead of dialling.
        /// </summary>
        private sealed class ANode : WWCPNode
        {

            public ANode(String Directory)
                : base(AccountsPath:      Path.Combine(Directory, "accounts"),
                       ConfigFile:        new WWCPConfigFile(Path.Combine(Directory, WWCPConfigFile.DefaultFileName)),
                       CertificatesPath:  Path.Combine(Directory, "certificates"),
                       LogToConsole:      false,
                       BridgeDebugLog:    false)
            {
                UseConnections(new ConnectionRules { Types = [ ConnectionType.CSMS ] }, "station@test");
            }

            public ConcurrentQueue<String> Dials { get; } = new ();

            /// <summary>
            /// The connection is up over the given client, as if the node had dialled it.
            /// </summary>
            public void IsConnected(ConnectionEntry  Connection,
                                    WebSocketClient  Client)
            {

                var peer = Connections.PeerOf(Connection.Id)!;

                lock (livePeers)
                    livePeers[peer.Id] = new LiveEndpoint {
                                             PeerId      = peer.Id,
                                             Connection  = Connection.Copy(),
                                             Revision    = Connections.ConnectionRevisionOf(Connection.Id),
                                             Primary     = false,
                                             Index       = 0,
                                             RoundStart  = 0,
                                             Attempts    = 1,
                                             Client      = Client
                                         };

            }

            protected override Task<DNSMoveDial> DialToMoveAsync(ConnectionEntry    Connection,
                                                                 WebSocketClient    Old,
                                                                 CancellationToken  CancellationToken)
            {
                Dials.Enqueue(Connection.Id);
                return Task.FromResult(new DNSMoveDial(null, null, null, "was written down by the test, and not dialled"));
            }

        }

        #endregion

        #region Setup / TearDown

        [SetUp]
        public void Setup()
        {
            directory  = Path.Combine(Path.GetTempPath(), "node-dns-unanswered-" + Guid.NewGuid().ToString("N")[..12]);
            Directory.CreateDirectory(directory);
            zone       = new ();
            events     = [];
            logged     = [];
        }

        [TearDown]
        public async Task TearDown()
        {

            foreach (var disposable in Enumerable.Reverse(disposing))
            {
                try { await disposable.DisposeAsync(); } catch (Exception) { }
            }

            disposing.Clear();

            if (nameServer is not null)
                await nameServer.Stop();

            nameServer = null;

            try
            {
                if (Directory.Exists(directory))
                    Directory.Delete(directory, recursive: true);
            }
            catch (Exception)
            { }

        }

        #endregion


        #region AMoveThatIsDue_AndNotAnswered_StaysPlanned_AndMovesOnceItIs

        /// <summary>
        /// 127.0.0.1 is removed, and when the move is due the name server fails: the move
        /// stays planned, with the time of its next try, is said once as a warning, and is
        /// made once the name server answers - without another change. No event says that no
        /// address was left.
        /// </summary>
        [Test]
        public async Task AMoveThatIsDue_AndNotAnswered_StaysPlanned_AndMovesOnceItIs()
        {

            var (node, connection) = await AConnectedNode(Spread: 2);

            var planned    = await AMoveIsPlanned(node, connection);
            zone.Failing   = [ DNSResourceRecordTypes.A, DNSResourceRecordTypes.AAAA ];

            await Eventually(() => zone.Failed >= 6, "the move tried three times", node);

            await Eventually(() => node.DNSChangeStatusOf(connection)!.Pending?.Contains("could not be asked") == true, "the move still planned", node);

            var waiting    = node.DNSChangeStatusOf(connection)!;

            Assert.Multiple(() => {
                Assert.That(waiting.MoveAt,    Is.GreaterThan(planned), "tried again later");
                Assert.That(waiting.Current,   Is.False);
                Assert.That(node.Dials,        Is.Empty);
                Assert.That(events,            Is.Empty);
                Assert.That(logged.Where(line => line.StartsWith("Warning") && line.Contains("the move stays planned")).ToArray(),
                            Has.Length.EqualTo(1).And.All.Contains("ServerFailure"), "said as a warning once");
            });

            zone.Failing   = [];

            await Eventually(() => !node.Dials.IsEmpty, "the move once the name server answers", node);
            await Eventually(() => !events.IsEmpty,     "what came of it", node);

            Assert.Multiple(() => {
                Assert.That(node.Dials,                                    Is.EqualTo(new[] { connection }));
                Assert.That(events.Select(said => said.Type),              Is.EqualTo(new[] { "DNSChangeMoveFailed" }), "the test's own dial");
                Assert.That(events.First().TechInfo,                       Does.StartWith($"{Host}: 127.0.0.2 was written down by the test"));
                Assert.That(node.DNSChangeStatusOf(connection)!.MoveAt,    Is.Null);
            });

        }

        #endregion

        #region AMoveThatIsDue_WhereTheAddressIsBackOnceAnswered_IsCalledOff

        /// <summary>
        /// While the name server fails, 127.0.0.1 comes back: once it answers, the planned
        /// move is called off, and the connection counts as current again.
        /// </summary>
        [Test]
        public async Task AMoveThatIsDue_WhereTheAddressIsBackOnceAnswered_IsCalledOff()
        {

            var (node, connection) = await AConnectedNode(Spread: 1);

            await AMoveIsPlanned(node, connection);

            zone.Failing   = [ DNSResourceRecordTypes.A, DNSResourceRecordTypes.AAAA ];
            await Eventually(() => zone.Failed >= 2, "the move due", node);

            zone.Addresses = [ "127.0.0.1", "127.0.0.2" ];
            zone.Failing   = [];

            await Eventually(() => node.DNSChangeStatusOf(connection)!.Current, "the connection current again", node);

            Assert.Multiple(() => {
                Assert.That(node.DNSChangeStatusOf(connection)!.MoveAt,    Is.Null);
                Assert.That(node.DNSChangeStatusOf(connection)!.Pending,   Is.Null);
                Assert.That(node.Dials,                                    Is.Empty);
                Assert.That(events,                                        Is.Empty);
                Assert.That(logged,                                        Has.Some.Contains("127.0.0.1 is back among the addresses"));
            });

        }

        #endregion

        #region AMoveThatIsDue_WhereNoAddressIsLeftOnceAnswered_SaysSo

        /// <summary>
        /// While the name server fails, the last address goes as well: once it answers, the
        /// connection stays, and DNSChangeNoTarget is said - then, and not before.
        /// </summary>
        [Test]
        public async Task AMoveThatIsDue_WhereNoAddressIsLeftOnceAnswered_SaysSo()
        {

            var (node, connection) = await AConnectedNode(Spread: 1);

            await AMoveIsPlanned(node, connection);

            zone.Failing   = [ DNSResourceRecordTypes.A, DNSResourceRecordTypes.AAAA ];
            await Eventually(() => zone.Failed >= 2, "the move due", node);

            Assert.That(events, Is.Empty, "nobody said that no address is left");

            zone.Addresses = [];
            zone.Failing   = [];

            await Eventually(() => !events.IsEmpty, "DNSChangeNoTarget", node);

            Assert.Multiple(() => {
                Assert.That(events.Select(said => said.Type),              Is.EqualTo(new[] { "DNSChangeNoTarget" }));
                Assert.That(node.DNSChangeStatusOf(connection)!.MoveAt,    Is.Null);
                Assert.That(node.Dials,                                    Is.Empty);
            });

        }

        #endregion

        #region AChangeThatIsNotAnswered_LeavesAPlannedMovePlanned

        /// <summary>
        /// A second change while a move is planned, and the name server fails when it is
        /// looked at: the move stays planned for the moment it drew, and nobody is told that
        /// no address is left.
        /// </summary>
        [Test]
        public async Task AChangeThatIsNotAnswered_LeavesAPlannedMovePlanned()
        {

            var (node, connection) = await AConnectedNode(Spread: 3600);

            zone.Addresses = [ "127.0.0.2" ];
            await node.ReconsiderConnectionsToAsync(Host);

            var planned    = node.DNSChangeStatusOf(connection)!.MoveAt;

            zone.Failing   = [ DNSResourceRecordTypes.A, DNSResourceRecordTypes.AAAA ];
            await node.ReconsiderConnectionsToAsync(Host);

            Assert.Multiple(() => {
                Assert.That(planned,                                       Is.Not.Null);
                Assert.That(node.DNSChangeStatusOf(connection)!.MoveAt,    Is.EqualTo(planned));
                Assert.That(events,                                        Is.Empty);
                Assert.That(logged,                                        Has.Some.Contains("stays planned"));
            });

        }

        #endregion

        #region AChangeThatIsNotAnswered_IsLookedAtAgain

        /// <summary>
        /// A change with no move planned, and the name server fails: the change is looked at
        /// again until it is answered, and then moves the connection - without another change.
        /// It is said as a warning once.
        /// </summary>
        [Test]
        public async Task AChangeThatIsNotAnswered_IsLookedAtAgain()
        {

            var (node, connection) = await AConnectedNode(Spread: 0);

            zone.Addresses = [ "127.0.0.2" ];
            zone.Failing   = [ DNSResourceRecordTypes.A, DNSResourceRecordTypes.AAAA ];

            await node.ReconsiderConnectionsToAsync(Host);
            await Eventually(() => zone.Failed >= 6, "the change looked at three times", node);

            Assert.Multiple(() => {
                Assert.That(events,       Is.Empty);
                Assert.That(node.Dials,   Is.Empty);
                Assert.That(logged.Count(line => line.StartsWith("Warning") && line.Contains("is asked again")),  Is.EqualTo(1));
            });

            zone.Failing   = [];

            await Eventually(() => !node.Dials.IsEmpty, "the move once the name server answers", node);
            await Task.Delay(TimeSpan.FromSeconds(1));

            Assert.That(node.Dials, Is.EqualTo(new[] { connection }), "once: what waited to look again is called off");

        }

        #endregion

        #region OneFamilyAnswered

        /// <summary>
        /// A answered and AAAA not. With another A record, 127.0.0.1 is gone and there is
        /// somewhere to go: it moves. With none, an AAAA record may be left: nobody is told
        /// that none is, until AAAA is answered as well.
        /// </summary>
        [Test]
        public async Task AMissingAAAAAnswer_KeepsNoMoveBack()
        {

            var (node, connection) = await AConnectedNode(Spread: 0);

            zone.Addresses = [ "127.0.0.2" ];
            zone.Failing   = [ DNSResourceRecordTypes.AAAA ];

            await node.ReconsiderConnectionsToAsync(Host);
            await Eventually(() => !node.Dials.IsEmpty, "the move to 127.0.0.2", node);

            Assert.That(node.Dials, Is.EqualTo(new[] { connection }));

        }

        [Test]
        public async Task NoAAndAMissingAAAAAnswer_IsNotThatNoAddressIsLeft()
        {

            var (node, connection) = await AConnectedNode(Spread: 0);

            zone.Addresses = [];
            zone.Failing   = [ DNSResourceRecordTypes.AAAA ];

            await node.ReconsiderConnectionsToAsync(Host);

            Assert.That(events, Is.Empty, "AAAA was not answered");

            zone.Failing   = [];

            await Eventually(() => !events.IsEmpty, "DNSChangeNoTarget once both are answered", node);

            Assert.Multiple(() => {
                Assert.That(events.Select(said => said.Type),  Is.EqualTo(new[] { "DNSChangeNoTarget" }));
                Assert.That(node.Dials,                        Is.Empty);
            });

        }

        /// <summary>
        /// AAAA answered and A not: whether 127.0.0.1 is gone, nobody said. Nothing moves to
        /// the IPv6 address before A is answered.
        /// </summary>
        [Test]
        public async Task AMissingAAnswer_MovesNothingToIPv6()
        {

            var (node, connection) = await AConnectedNode(Spread: 0);

            zone.Addresses = [ "127.0.0.1", "::1" ];
            zone.Failing   = [ DNSResourceRecordTypes.A ];

            await node.ReconsiderConnectionsToAsync(Host);
            await Eventually(() => zone.Failed >= 2, "A asked again", node);

            Assert.Multiple(() => {
                Assert.That(node.Dials,                                    Is.Empty);
                Assert.That(node.DNSChangeStatusOf(connection)!.MoveAt,    Is.Null);
                Assert.That(node.DNSChangeStatusOf(connection)!.Current,   Is.True, "not known to be gone");
            });

        }

        #endregion


        #region (helpers)

        /// <summary>
        /// A node with the zone's name server and no cache, its one connection up at
        /// 127.0.0.1, dialled as csms.example.org, that asks again after a fifth of a second.
        /// </summary>
        private async Task<(ANode Node, String Connection)> AConnectedNode(Int32 Spread)
        {

            nameServer = new DNSServer(new AuthoritativeDNSRequestHandler(zone),
                                       new DNSServerOptions {
                                           EnableUDPUnicast    = false,
                                           EnableUDPMulticast  = false,
                                           EnableTCPUnicast    = true,
                                           TCPUnicastSocket    = new IPSocket(IPv4Address.Localhost, IPPort.Parse(0))
                                       });

            await nameServer.Start();

            File.WriteAllText(Path.Combine(directory, WWCPConfigFile.DefaultFileName),
                              $$"""
                              { "nts": { "groups": { "legal": { "enabled": false } } },
                                "dns": { "servers": [ { "address": "127.0.0.1", "port": {{nameServer.ActiveTCPUnicastSocket!.Value.Port}}, "transport": "TCP" } ],
                                         "queryTimeoutSeconds": 5, "maxRetries": 0, "useCache": false, "pushMoveSpread": {{Spread}} } }
                              """);

            var node = new ANode(directory) { DNSChangeAskAgainAfter = TimeSpan.FromMilliseconds(200) };
            disposing.Add(node);

            node.Log.OnLogged      += entry => logged.Enqueue($"{entry.Level}: {entry.Message}");
            node.OnDNSChangeEvent  += (connection, type, techInfo) => events.Enqueue((type, techInfo));

            var csms = new WebSocketServer(HTTPPort:               IPPort.Zero,
                                           RequireAuthentication:  false,
                                           AutoStart:              true);

            disposing.Insert(0, csms);

            Assert.That(node.Connections.TryAddConnection(I18NString.Create("The CSMS"),
                                                          URL.Parse($"ws://{Host}:{csms.IPPort}/cs0001"),
                                                          "CSMS",
                                                          false,
                                                          null,
                                                          null,
                                                          out var id,
                                                          out var error),
                        Is.True, error);

            var client = new WebSocketClient(URL.Parse($"ws://127.0.0.1:{csms.IPPort}/cs0001"));
            disposing.Insert(1, client);

            var (_, response) = await client.Connect(HTTPRequestBuilder: Handshakes.Patiently);

            Assert.That(response.HTTPStatusCode, Is.EqualTo(HTTPStatusCode.SwitchingProtocols));

            node.IsConnected(node.Connections.Connections.Single(connection => connection.Id == id), client);

            return (node, id!);

        }

        /// <summary>
        /// 127.0.0.1 is removed, and the move is planned for no sooner than in 300 ms: its
        /// moment is drawn, and the test is to have the name server fail before it comes.
        /// </summary>
        private async Task<DateTimeOffset> AMoveIsPlanned(ANode   Node,
                                                          String  Connection)
        {

            while (true)
            {

                zone.Addresses = [ "127.0.0.2" ];
                await Node.ReconsiderConnectionsToAsync(Host);

                if (Node.DNSChangeStatusOf(Connection)!.MoveAt is DateTimeOffset moveAt &&
                    moveAt - DateTimeOffset.UtcNow > TimeSpan.FromMilliseconds(300))
                {
                    return moveAt;
                }

                // Called off, and drawn anew - whatever came of one drawn too soon.
                zone.Addresses = [ "127.0.0.1", "127.0.0.2" ];

                await Eventually(() => Node.DNSChangeStatusOf(Connection)!.MoveAt is null, "the move drawn too soon through", Node);
                await Task.Delay(200);
                await Node.ReconsiderConnectionsToAsync(Host);

                Node.Dials.Clear();
                events.    Clear();
                logged.    Clear();

            }

        }

        private async Task Eventually(Func<Boolean>  Holds,
                                      String         What,
                                      ANode          Node)
        {

            var since = Stopwatch.GetTimestamp();

            while (!Holds())
            {

                if (Stopwatch.GetElapsedTime(since) > Patience)
                    Assert.Fail($"{What} did not happen within {Patience.TotalSeconds:F0} s; {Node.Dials.Count} dial(s), {zone.Failed} question(s) failed, events: {String.Join("; ", events)}; log:{Environment.NewLine}{String.Join(Environment.NewLine, logged.TakeLast(20))}");

                await Task.Delay(10);

            }

        }

        #endregion

    }

}
