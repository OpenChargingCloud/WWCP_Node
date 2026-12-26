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

using System.Collections.Concurrent;
using System.Diagnostics;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Server;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

using cloud.charging.open.protocols.WWCP.Node.Connections;
using cloud.charging.open.protocols.WWCP.Node.Configuration;

using ConnectionType = cloud.charging.open.protocols.WWCP.Node.Connections.ConnectionType;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// Test criterion T4 of the white paper "DNS Push for OCPP" (chapter 11): a thousand
    /// stations, one removed target, "dns.pushMoveSpread" 600 - their new connections
    /// spread over the 600 s, and none dials before the push.
    /// </summary>
    /// <remarks>
    /// <para>
    /// One node holds the thousand connections, each to "csms.example.org" and each a peer
    /// of its own: every connection draws its moment within the spread by itself, as a
    /// thousand stations of one connection each would. They are connected to 127.0.0.1, one
    /// of the two addresses of the name; the name server pushes 127.0.0.1 away.
    /// </para>
    /// <para>
    /// The node runs on a clock the test moves: 600 s of the spread pass in steps of one
    /// second, and what dials in a step is known to the second. Where a connection dials
    /// (section 3.4, step 3), the test writes down when, and lets the dial fail: whether a
    /// move succeeds is criterion T3, which the station's DNSPushMoveEndToEndTests check
    /// over real connections.
    /// </para>
    /// </remarks>
    [TestFixture]
    [NonParallelizable]
    public class DNSMoveSpreadTests
    {

        #region Data

        private const Int32                     Stations     = 1000;

        private static readonly TimeSpan       Spread       = TimeSpan.FromSeconds(600);
        private static readonly ISshHostKey    hostKey      = SshHostKey.GenerateEd25519();
        private static readonly ISshHostKey    nodeKey      = SshHostKey.GenerateEd25519();
        private static readonly String         print        = SshFingerprint.Sha256(hostKey.PublicKeyBlob);
        private static readonly DNSServiceName CSMS         = DNSServiceName.Parse("csms.example.org.");

        private String                          directory    = "";
        private readonly List<IAsyncDisposable> disposing    = [];
        private readonly List<WebSocketClient>  clients      = [];
        private readonly ConcurrentQueue<String> logged      = [];

        #endregion

        #region (class) TheTestsClock

        /// <summary>
        /// A clock that stands until the test moves it: its timers fire when the test has
        /// moved it to or past their time, on the thread pool, each once per step.
        /// </summary>
        private sealed class TheTestsClock(DateTimeOffset Start) : TimeProvider
        {

            private readonly Object         gate    = new ();
            private readonly List<ItsTimer> timers  = [];
            private DateTimeOffset          now     = Start;

            public override DateTimeOffset GetUtcNow()
            {
                lock (gate)
                    return now;
            }

            public override ITimer CreateTimer(TimerCallback  Callback,
                                               Object?        State,
                                               TimeSpan       DueTime,
                                               TimeSpan       Period)
            {
                var timer = new ItsTimer(this, Callback, State);
                Set(timer, DueTime, Period);
                return timer;
            }

            /// <summary>
            /// Move the clock on, and fire the timers whose time has come.
            /// </summary>
            public void Advance(TimeSpan By)
            {

                ItsTimer[] due;

                lock (gate)
                {

                    now += By;

                    due  = [.. timers.Where(timer => timer.DueAt <= now)];

                    foreach (var timer in due)
                    {
                        if (IsPeriodic(timer.Period))
                            timer.DueAt = now + timer.Period;
                        else
                            timers.Remove(timer);
                    }

                }

                foreach (var timer in due)
                    Fire(timer);

            }

            /// <summary>
            /// How many of the given moments no timer waits for. Task.Delay waits whole
            /// milliseconds: a timer stands in the millisecond of its moment.
            /// </summary>
            public Int32 NotWaitedFor(IEnumerable<DateTimeOffset> Moments)
            {
                lock (gate)
                {
                    var waitedFor = timers.Select(timer => (Int64) (timer.DueAt - Start).TotalMilliseconds).ToHashSet();
                    return Moments.Count(moment => !waitedFor.Contains((Int64) (moment - Start).TotalMilliseconds));
                }
            }

            private void Set(ItsTimer  Timer,
                             TimeSpan  DueTime,
                             TimeSpan  Period)
            {

                var atOnce = false;

                lock (gate)
                {

                    timers.Remove(Timer);

                    Timer.Period = Period;

                    if (DueTime == Timeout.InfiniteTimeSpan)
                        return;

                    if (DueTime <= TimeSpan.Zero)
                    {
                        atOnce = true;
                        if (IsPeriodic(Period))
                        {
                            Timer.DueAt = now + Period;
                            timers.Add(Timer);
                        }
                    }
                    else
                    {
                        Timer.DueAt = now + DueTime;
                        timers.Add(Timer);
                    }

                }

                if (atOnce)
                    Fire(Timer);

            }

            private static Boolean IsPeriodic(TimeSpan Period)
                => Period > TimeSpan.Zero && Period != Timeout.InfiniteTimeSpan;

            private static void Fire(ItsTimer Timer)
                => ThreadPool.QueueUserWorkItem(_ => Timer.Callback(Timer.State));

            private sealed class ItsTimer(TheTestsClock  Clock,
                                          TimerCallback  Callback,
                                          Object?        State) : ITimer
            {

                public TimerCallback   Callback  { get; } = Callback;
                public Object?         State     { get; } = State;
                public DateTimeOffset  DueAt     { get; set; }
                public TimeSpan        Period    { get; set; }

                public Boolean Change(TimeSpan DueTime, TimeSpan Period)
                {
                    Clock.Set(this, DueTime, Period);
                    return true;
                }

                public void Dispose()
                    => Clock.Set(this, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);

                public ValueTask DisposeAsync()
                {
                    Dispose();
                    return ValueTask.CompletedTask;
                }

            }

        }

        #endregion

        #region (class) ANode

        /// <summary>
        /// A node on the test's clock with a store of connections to a CSMS, as a station
        /// has, whose connections the test makes itself, and which writes down when each
        /// dials to move, instead of dialling.
        /// </summary>
        private sealed class ANode : WWCPNode
        {

            public ANode(String        Directory,
                         TimeProvider  Clock)

                : base(AccountsPath:      Path.Combine(Directory, "accounts"),
                       ConfigFile:        new WWCPConfigFile(Path.Combine(Directory, WWCPConfigFile.DefaultFileName)),
                       CertificatesPath:  Path.Combine(Directory, "certificates"),
                       LogToConsole:      false,
                       BridgeDebugLog:    false,
                       TimeProvider:      Clock)

            {
                UseConnections(new ConnectionRules { Types = [ ConnectionType.CSMS ] }, "station@test");
            }

            /// <summary>
            /// The dials to move: which connection, and when by the node's clock.
            /// </summary>
            public ConcurrentQueue<(String ConnectionId, DateTimeOffset At)> Dials { get; } = new ();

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
                Dials.Enqueue((Connection.Id, TimeProvider.GetUtcNow()));
                return Task.FromResult(new DNSMoveDial(null, null, null, "was written down by the test, and not dialled"));
            }

        }

        #endregion

        #region Setup / TearDown

        [SetUp]
        public void Setup()
        {
            directory = Path.Combine(Path.GetTempPath(), "node-dns-move-spread-" + Guid.NewGuid().ToString("N")[..12]);
            Directory.CreateDirectory(directory);
        }

        [TearDown]
        public async Task TearDown()
        {

            // The node first, then its connections, then the servers they reached.
            foreach (var disposable in Enumerable.Reverse(disposing))
            {
                try { await disposable.DisposeAsync(); } catch (Exception) { }
            }

            disposing.Clear();

            foreach (var client in clients)
            {
                try { await client.DisposeAsync(); } catch (Exception) { }
            }

            clients.Clear();
            logged. Clear();

            try
            {
                if (Directory.Exists(directory))
                    Directory.Delete(directory, recursive: true);
            }
            catch (Exception)
            { }

        }

        #endregion


        #region AThousandConnections_LeaveARemovedTarget_SpreadOverTheMoveSpread_AndNoneBeforeThePush

        /// <summary>
        /// T4: before the push, the 600 s of a spread pass without a single dial; with the
        /// push, every one of the thousand connections draws its moment within the next
        /// 600 s - every tenth of the spread takes about a tenth of them, no second more
        /// than a few -, and each dials in the second its moment comes, to the address the
        /// name has left.
        /// </summary>
        [Test]
        [CancelAfter(600_000)]
        public async Task AThousandConnections_LeaveARemovedTarget_SpreadOverTheMoveSpread_AndNoneBeforeThePush(CancellationToken CancellationToken)
        {

            var (zone, nameServerPort) = await NameServer();

            var clock   = new TheTestsClock(DateTimeOffset.UtcNow);
            var node    = await Node(nameServerPort, clock);
            var server  = node.DNSServers[0];

            node.Log.OnLogged += entry => logged.Enqueue($"{entry.Level}: {entry.Message}");

            await Eventually(() => node.DNSPushStatusOf(server) == DNSPushStatus.Subscribed, "the subscription to csms.example.org", TimeSpan.FromSeconds(30));

            var failed  = new ConcurrentQueue<(String ConnectionId, String TechInfo)>();

            node.OnDNSChangeEvent += (connection, type, techInfo) => {
                if (type == "DNSChangeMoveFailed")
                    failed.Enqueue((connection.Id, techInfo));
            };

            #region A thousand connections to csms.example.org, up at 127.0.0.1

            var csms = new WebSocketServer(HTTPPort:               IPPort.Zero,
                                           RequireAuthentication:  false,
                                           AutoStart:              true);

            disposing.Insert(0, csms);

            var ids  = new String[Stations];

            Assert.That(node.Connections.TryTransaction(() => {

                            for (var i = 0; i < Stations; i++)
                            {

                                if (!node.Connections.TryAddConnection(I18NString.Create($"The CSMS of station {i:D4}"),
                                                                       URL.Parse($"ws://csms.example.org:{csms.IPPort}/cs{i:D4}"),
                                                                       "CSMS",
                                                                       false,
                                                                       null,
                                                                       null,
                                                                       out var id,
                                                                       out var error))
                                {
                                    Assert.Fail($"Connection {i} was not added: {error}");
                                }

                                ids[i] = id!;

                            }

                            return true;

                        }, out var notWritten),
                        Is.True, notWritten);

            for (var batch = 0; batch < Stations; batch += 50)
            {
                await Task.WhenAll(Enumerable.Range(batch, Math.Min(50, Stations - batch)).Select(async i => {

                    var client = new WebSocketClient(URL.Parse($"ws://127.0.0.1:{csms.IPPort}/cs{i:D4}"));

                    lock (clients)
                        clients.Add(client);

                    var (_, response) = await client.Connect(HTTPRequestBuilder: Handshakes.Patiently);

                    Assert.That(response.HTTPStatusCode, Is.EqualTo(HTTPStatusCode.SwitchingProtocols), $"station {i}");

                    node.IsConnected(node.Connections.Connections.Single(connection => connection.Id == ids[i]), client);

                }));
            }

            #endregion

            #region Before the push: a whole spread passes, and nothing moves

            for (var second = 0; second < Spread.TotalSeconds; second += 10)
            {
                clock.Advance(TimeSpan.FromSeconds(10));
                await Task.Delay(1, CancellationToken);
            }

            await Task.Delay(500, CancellationToken);

            Assert.Multiple(() => {
                Assert.That(node.Dials,                                                    Is.Empty, "no dial before the push");
                Assert.That(ids.Select(id => node.DNSChangeStatusOf(id)!.MoveAt),          Is.All.Null, "no move before the push");
            });

            #endregion

            #region The push: 127.0.0.1 is removed

            var pushAt = clock.GetUtcNow();

            zone.Set(new A(CSMS, DNSQueryClasses.IN, TimeSpan.FromSeconds(300), IPv4Address.Parse("127.0.0.2")));

            await Eventually(() => {
                                 var dialled = node.Dials.Select(dial => dial.ConnectionId).ToHashSet();
                                 return ids.All(id => dialled.Contains(id) || node.DNSChangeStatusOf(id)!.MoveAt.HasValue);
                             },
                             "a moment drawn by each of the thousand",
                             TimeSpan.FromSeconds(120));

            // A moment drawn within the first millisecond is no wait at all: one of the thousand
            // draws one in every 600 runs, and dials with the clock standing still.
            var atOnce   = node.Dials.Select(dial => dial.ConnectionId).ToHashSet();

            Assert.That(atOnce, Has.Count.LessThanOrEqualTo(3), "dials before the clock moves on: all at once is what the spread is there to prevent");

            var moveAt   = ids.ToDictionary(id => id, id => atOnce.Contains(id) ? pushAt : node.DNSChangeStatusOf(id)!.MoveAt!.Value);
            var delays   = moveAt.Values.Select(at => at - pushAt).ToArray();
            var tenths   = Enumerable.Range(0, 10).Select(tenth => delays.Count(delay => delay >= Spread * tenth / 10 && delay < Spread * (tenth + 1) / 10)).ToArray();
            var busiest  = delays.GroupBy(delay => (Int32) delay.TotalSeconds).Max(second => second.Count());

            Assert.Multiple(() => {

                Assert.That(delays.Where(delay => delay < TimeSpan.Zero || delay >= Spread),  Is.Empty, "within the spread from the push");
                Assert.That(ids.Where(id => !atOnce.Contains(id)).Select(id => node.DNSChangeStatusOf(id)!.Pending),         Has.All.EqualTo("127.0.0.1 was removed from csms.example.org"));

                // A tenth of the spread takes a hundred of them, give or take five sigma.
                Assert.That(tenths,                                                        Has.All.InRange(50, 150), $"each tenth of the spread: {String.Join(", ", tenths)}");

                // A second takes 1.7 of them on average; all at once would be a thousand.
                Assert.That(busiest,                                                       Is.LessThanOrEqualTo(15), "the busiest second");

            });

            #endregion

            // A connection says its moment before it waits for it: were the clock moved on in
            // between, it would wait from there, and dial that much later.
            await Eventually(() => clock.NotWaitedFor(moveAt.Where(moment => !atOnce.Contains(moment.Key)).Select(moment => moment.Value)) == 0,
                             "a timer for each moment drawn",
                             TimeSpan.FromSeconds(20));

            #region The spread passes, second by second: each dials in the second its moment comes

            // Task.Delay waits whole milliseconds: a moment drawn to the tick may come up to
            // a millisecond before it.
            var tick      = TimeSpan.FromMilliseconds(1);
            var firstDial = new Dictionary<String, DateTimeOffset>();

            for (var second = 1; second <= Spread.TotalSeconds; second++)
            {

                clock.Advance(TimeSpan.FromSeconds(1));

                var now   = clock.GetUtcNow();
                var come  = moveAt.Values.Count(at => at - tick <= now);

                await Eventually(() => {
                                     while (node.Dials.TryDequeue(out var dial))
                                         firstDial.TryAdd(dial.ConnectionId, dial.At);
                                     return firstDial.Count >= come;
                                 },
                                 $"the {come} dials due {second} s after the push",
                                 TimeSpan.FromSeconds(20),
                                 () => WhatBecameOf(node, ids, moveAt.Where(moment => moment.Value - tick <= now && !firstDial.ContainsKey(moment.Key)).Select(moment => moment.Key)));

                Assert.That(firstDial.Count, Is.EqualTo(come), $"{second} s after the push, only those whose moment had come");

            }

            await Eventually(() => failed.Select(said => said.ConnectionId).Distinct().Count() == Stations, "DNSChangeMoveFailed for each", TimeSpan.FromSeconds(20));

            Assert.Multiple(() => {

                Assert.That(firstDial.Keys,                                                Is.EquivalentTo(ids), "each of the thousand dialled");

                Assert.That(ids.Where(id => firstDial[id] < moveAt[id] - tick || firstDial[id] >= moveAt[id] + TimeSpan.FromSeconds(1)),
                            Is.Empty, "each dialled in the second its moment came");

                Assert.That(failed.GroupBy(said => said.ConnectionId).Select(said => said.First().TechInfo),
                            Has.All.StartWith("csms.example.org: 127.0.0.2 was written down by the test"), "dialled to the address the name has left");

            });

            #endregion

        }

        #endregion


        #region (helpers)

        /// <summary>
        /// A name server of "example.org" behind an SSH server, with DNS Push, which lets
        /// the node's key in: csms.example.org at 127.0.0.1 and 127.0.0.2.
        /// </summary>
        private async Task<(InMemoryDNSZone Zone, IPPort Port)> NameServer()
        {

            var zone = new InMemoryDNSZone().
                           Add(new SOA(
                                   DomainName.        Parse("example.org."),
                                   DNSQueryClasses.IN,
                                   TimeSpan.          FromSeconds(300),
                                   DomainName.        Parse("ns.example.org."),
                                   SimpleEMailAddress.Parse("hostmaster@example.org"),
                                   1,
                                   TimeSpan.          FromSeconds(3600),
                                   TimeSpan.          FromSeconds(600),
                                   TimeSpan.          FromSeconds(86400),
                                   TimeSpan.          FromSeconds(300)
                               )).
                           Add(new A(CSMS, DNSQueryClasses.IN, TimeSpan.FromSeconds(300), IPv4Address.Parse("127.0.0.1")),
                               new A(CSMS, DNSQueryClasses.IN, TimeSpan.FromSeconds(300), IPv4Address.Parse("127.0.0.2")));

            var dns  = new DNSServer(new AuthoritativeDNSRequestHandler(zone),
                                     new DNSServerOptions {
                                         EnableUDPUnicast    = false,
                                         EnableUDPMulticast  = false,
                                         EnableTCPUnicast    = false,
                                         EnableDNSPush       = true
                                     });

            var ssh  = new SshServer(new SshServerOptions {
                           HostKeys       = [ hostKey ],
                           Authenticator  = SshUserAuthenticator.ForAuthorizedKeys(nodeKey.PublicKeyBlob),
                           Subsystems     = (session, name, ct) => ValueTask.FromResult<SshSubsystemHandler?>(
                                                name == DNSServer.SSHSubsystemName
                                                    ? dns.ServeSSHSubsystemAsync
                                                    : null
                                            )
                       });

            await ssh.StartAsync(new IPSocket(IPv4Address.Localhost, IPPort.Auto));

            disposing.Add(ssh);

            return (zone, ssh.LocalEndPoint.Port);

        }

        /// <summary>
        /// A node on the given clock with the given name server and nothing else to ask,
        /// subscribed to csms.example.org, with a spread of 600 s.
        /// </summary>
        private async Task<ANode> Node(IPPort        NameServerPort,
                                       TimeProvider  Clock)
        {

            File.WriteAllText(Path.Combine(directory, WWCPConfigFile.DefaultFileName),
                              $$"""
                              { "nts": { "groups": { "legal": { "enabled": false } } },
                                "dns": { "servers": [ { "address": "127.0.0.1", "port": {{NameServerPort}}, "transport": "SSH", "push": true, "ssh": { "hostKeyPins": [ "{{print}}" ] } } ],
                                         "queryTimeoutSeconds": 5, "maxRetries": 0, "pushNames": [ "csms.example.org/A" ], "pushMoveSpread": {{(Int32) Spread.TotalSeconds}} } }
                              """);

            Directory.CreateDirectory(Path.Combine(directory, WWCPNode.DefaultSSHDirectory));

            await SshKeyGenerator.WriteKeyPairAsync(nodeKey, Path.Combine(directory, WWCPNode.DefaultSSHDirectory, WWCPNode.DNSSSHClientKeyFileName));

            var node = new ANode(directory, Clock);

            disposing.Add(node);

            return node;

        }

        /// <summary>
        /// What is known of the connections that should have dialled and did not: whether each
        /// still waits, whether it is still up, and what the node said besides the moments
        /// drawn - a move is given up without a word where its name could not be asked.
        /// </summary>
        private String WhatBecameOf(ANode                Node,
                                    String[]             IDs,
                                    IEnumerable<String>  Missing)
        {

            var lines = new List<String>();

            foreach (var id in Missing)
            {

                var status  = Node.DNSChangeStatusOf(id);
                var path    = $"/cs{Array.IndexOf(IDs, id):D4}";

                WebSocketClient? client;

                lock (clients)
                    client = clients.FirstOrDefault(connected => connected.RemoteURL.ToString().EndsWith(path, StringComparison.Ordinal));

                lines.Add($"{path}: {(status?.MoveAt.HasValue == true ? "still waits" : "waits no more")}, {(client?.Connected == true ? "up" : "down")}, {status?.DialledThrough ?? "dialled through nothing"}");

            }

            lines.AddRange(logged.Where(line => !line.Contains("(spread ") && !line.Contains("was written down by the test")).TakeLast(40));

            return Environment.NewLine + String.Join(Environment.NewLine, lines);

        }

        private static async Task Eventually(Func<Boolean>  Holds,
                                             String         What,
                                             TimeSpan       Within,
                                             Func<String>?  Otherwise   = null)
        {

            var since = Stopwatch.GetTimestamp();

            while (!Holds())
            {

                if (Stopwatch.GetElapsedTime(since) > Within)
                    Assert.Fail($"{What} did not happen within {Within.TotalSeconds:F0} s.{Otherwise?.Invoke()}");

                await Task.Delay(5);

            }

        }

        #endregion

    }

}
