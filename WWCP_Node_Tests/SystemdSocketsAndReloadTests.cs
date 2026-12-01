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

using System.Net;
using System.Net.Sockets;
using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;

using cloud.charging.open.protocols.WWCP.Node.CommandLine;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.Logging;
using cloud.charging.open.protocols.WWCP.Node.Systemd;
using cloud.charging.open.protocols.WWCP.Node.TestKit;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// What systemd gives a node beside its environment: the sockets of a
    /// .socket unit, which the listeners of the node take by their ports
    /// rather than binding their own - and SIGHUP, 'systemctl reload', which
    /// reads again what the node keeps in files, telling systemd that it does.
    /// </summary>
    [TestFixture]
    public class SystemdSocketsAndReloadTests
    {

        #region Data

        private String  directory  = default!;

        private static readonly NodeUsage Usage = new ("TestNodeCLI", NodeKind.Default, IPPort.Parse(2593), "libs/x");

        #endregion

        #region (class) RecordingNotifier

        private sealed class RecordingNotifier : ISystemdNotifier
        {

            private readonly List<String> sent = [];

            public IReadOnlyList<String> Sent
            {
                get
                {
                    lock (sent)
                        return [.. sent];
                }
            }

            public Boolean Notify(String State)
            {
                lock (sent)
                    sent.Add(State);
                return true;
            }

        }

        #endregion

        #region SetUp / TearDown

        [SetUp]
        public void MakeADirectory()
        {
            directory = Path.Combine(Path.GetTempPath(), $"node-sockets-{Guid.NewGuid().ToString("N")[..12]}");
            Directory.CreateDirectory(directory);
        }

        [TearDown]
        public void LetTheDirectoryGo()
        {
            try
            {
                Directory.Delete(directory, recursive: true);
            }
            catch (IOException)
            { }
        }

        #endregion


        #region TheDescriptorsAreThoseSystemdHandedToThisProcess()

        /// <summary>
        /// LISTEN_FDS descriptors from 3 on, called what LISTEN_FDNAMES says -
        /// "unknown" where it does not say as many names - and none where
        /// LISTEN_PID names another process, which inherited the variables.
        /// </summary>
        [Test]
        public void TheDescriptorsAreThoseSystemdHandedToThisProcess()
        {

            static IReadOnlyList<(Int32, String)> Of(params (String, String)[] Variables)
                => SystemdEnvironment.Of(Variables.ToDictionary(variable => variable.Item1, variable => variable.Item2), ProcessId: 4711).ListenDescriptors;

            Assert.Multiple(() => {

                Assert.That(Of(("LISTEN_PID", "4711"), ("LISTEN_FDS", "2"), ("LISTEN_FDNAMES", "web:ssh")),
                            Is.EqualTo(new[] { (3, "web"), (4, "ssh") }));

                Assert.That(Of(("LISTEN_PID", "4711"), ("LISTEN_FDS", "2"), ("LISTEN_FDNAMES", "pkicli.socket")),
                            Is.EqualTo(new[] { (3, "unknown"), (4, "unknown") }));

                Assert.That(Of(("LISTEN_PID", "4711"), ("LISTEN_FDS", "1")),
                            Is.EqualTo(new[] { (3, "unknown") }));

                Assert.That(Of(("LISTEN_PID", "1234"), ("LISTEN_FDS", "2")),   Is.Empty, "another process's");
                Assert.That(Of(("LISTEN_FDS", "2")),                           Is.Empty, "nobody's");
                Assert.That(Of(("LISTEN_PID", "4711"), ("LISTEN_FDS", "0")),   Is.Empty);

            });

            Assert.That(SystemdEnvironment.None.ListenDescriptors, Is.Empty, "not on Linux");

        }

        #endregion

        #region ASocketIsTakenByItsPort()

        /// <summary>
        /// A socket handed over is the one for the listener on its port, every
        /// time it is asked for; what is no TCP or UDP socket on an IP address
        /// is said as a problem; and what nobody asked for is left over.
        /// </summary>
        [Test]
        public void ASocketIsTakenByItsPort()
        {

            var path            = Path.Combine(Path.GetTempPath(), $"fifo-{Guid.NewGuid():N}.sock");

            using var web       = ListeningSocket();
            using var ssh       = ListeningSocket();
            using var datagram  = new Socket(AddressFamily.InterNetwork, SocketType.Dgram,   ProtocolType.Udp);
            using var unix      = new Socket(AddressFamily.Unix,         SocketType.Stream,  ProtocolType.Unspecified);

            datagram.Bind(new IPEndPoint(System.Net.IPAddress.Loopback, 0));
            unix.    Bind(new UnixDomainSocketEndPoint(path));

            try
            {

                var systemd  = SystemdEnvironment.Of(new Dictionary<String, String> {
                                   ["LISTEN_PID"]      = "4711",
                                   ["LISTEN_FDS"]      = "4",
                                   ["LISTEN_FDNAMES"]  = "web:ssh:dns:control"
                               });

                var sockets  = SystemdSockets.Of(systemd, descriptor => descriptor switch {
                                                                            3 => web,
                                                                            4 => ssh,
                                                                            5 => datagram,
                                                                            _ => unix
                                                                        });

                Assert.Multiple(() => {

                    Assert.That(sockets.All.Select(socket => socket.Name),  Is.EqualTo(new[] { "web", "ssh", "dns" }));
                    Assert.That(sockets.Problems,                           Has.Count.EqualTo(1));
                    Assert.That(sockets.Problems[0],                        Does.Contain("'control'").And.Contain("no TCP or UDP socket"));

                    Assert.That(sockets.For(PortOf(web))?.Socket,           Is.SameAs(web));
                    Assert.That(sockets.For(PortOf(web))?.Socket,           Is.SameAs(web), "the same socket again, for a listener started again");
                    Assert.That(sockets.For(IPPort.Parse(1)),               Is.Null);

                    // A UDP socket is no socket to accept on, and For() is for those.
                    Assert.That(sockets.For(PortOf(datagram)),              Is.Null);

                    Assert.That(sockets.Untaken.Select(socket => socket.Name), Is.EqualTo(new[] { "ssh", "dns" }));

                });

            }
            finally
            {
                File.Delete(path);
            }

        }

        #endregion

        #region EverySocketOfAPortAndATypeIsTakenTogether()

        /// <summary>
        /// A name server answers UDP and TCP on one port, and on each family
        /// where the .socket unit binds them on sockets of their own: AllFor
        /// gives every socket of the port and the type asked for, and none of
        /// the other type.
        /// </summary>
        [Test]
        public void EverySocketOfAPortAndATypeIsTakenTogether()
        {

            var (udp4, udp6, tcp4, port) = ThreeSocketsOfOnePort();

            using var _udp4 = udp4;
            using var _udp6 = udp6;
            using var _tcp4 = tcp4;

            var sockets     = new SystemdSockets([ new HandedOverSocket("dns", udp4),
                                                   new HandedOverSocket("dns", udp6),
                                                   new HandedOverSocket("dns", tcp4) ]);

            Assert.Multiple(() => {

                Assert.That(sockets.AllFor(IPPort.Parse(port), SocketType.Dgram). Select(socket => socket.Socket), Is.EqualTo(new[] { udp4, udp6 }));
                Assert.That(sockets.AllFor(IPPort.Parse(port), SocketType.Stream).Select(socket => socket.Socket), Is.EqualTo(new[] { tcp4 }));
                Assert.That(sockets.AllFor(IPPort.Parse(1),    SocketType.Dgram),                                  Is.Empty);

                Assert.That(sockets.Untaken,                                                                       Is.Empty);
                Assert.That(sockets.All[0].ToString(),                                                             Does.StartWith("UDP "));

            });

        }

        /// <summary>
        /// A UDP socket on IPv4 and on IPv6 and a listening TCP socket on IPv4, all on one port.
        /// The port the system gives the TCP socket is free for TCP on IPv4 only: for UDP somebody
        /// else may hold it, or Windows may keep it for itself and refuse it with AccessDenied -
        /// then on to another port. Not the next one the system gives: Windows hands out the
        /// ports of a protocol one after the other and keeps blocks of hundreds of them from the
        /// other protocol, so that attempt after attempt would run through one such block. A port
        /// picked at random instead, below the range the system hands out.
        /// </summary>
        private static (Socket UDP4, Socket UDP6, Socket TCP4, UInt16 Port) ThreeSocketsOfOnePort()
        {

            for (var attempt = 1; ; attempt++)
            {

                var udp4 = new Socket(AddressFamily.InterNetwork,   SocketType.Dgram,  ProtocolType.Udp);
                var udp6 = new Socket(AddressFamily.InterNetworkV6, SocketType.Dgram,  ProtocolType.Udp);
                var tcp4 = new Socket(AddressFamily.InterNetwork,   SocketType.Stream, ProtocolType.Tcp);

                try
                {

                    tcp4.Bind(new IPEndPoint(System.Net.IPAddress.Loopback, attempt == 1 ? 0 : Random.Shared.Next(20000, 32768)));
                    tcp4.Listen(1);

                    var port = (UInt16) ((IPEndPoint) tcp4.LocalEndPoint!).Port;

                    udp4.Bind(new IPEndPoint(System.Net.IPAddress.Loopback,     port));
                    udp6.Bind(new IPEndPoint(System.Net.IPAddress.IPv6Loopback, port));

                    return (udp4, udp6, tcp4, port);

                }
                catch (SocketException e) when (attempt < 200 &&
                                                 e.SocketErrorCode is SocketError.AddressAlreadyInUse
                                                                   or SocketError.AccessDenied)
                {
                    udp4.Dispose();
                    udp6.Dispose();
                    tcp4.Dispose();
                }

            }

        }

        #endregion

        #region TheWebInterfaceAcceptsOnTheSocketSystemdHandedOver()

        /// <summary>
        /// A node handed a socket on the port of its web interface answers on
        /// that socket, says so, says which socket no listener took - and leaves
        /// both open when it stops: they are the unit's.
        /// </summary>
        [Test]
        public async Task TheWebInterfaceAcceptsOnTheSocketSystemdHandedOver()
        {

            using var web    = ListeningSocket();
            using var other  = ListeningSocket();

            var node = MakeNode(PortOf(web));

            node.HandedOverSockets = new SystemdSockets([ new HandedOverSocket("web",   web),
                                                          new HandedOverSocket("other", other) ]);

            try
            {

                await node.Start();

                Assert.That(await FirstLineFrom(PortOf(web)), Does.StartWith("HTTP/1.1 "));

                var said = node.Log.Recent(200).Where(entry => entry.Tags.Contains("systemd")).ToArray();

                Assert.Multiple(() => {

                    Assert.That(said, Has.Some.Matches<LogEntry>(entry => entry!.Level == LogLevel.Notice &&
                                                                          entry.Message.StartsWith("The web interface accepts on the socket systemd handed over") &&
                                                                          entry.Message.Contains("'web'")));

                    Assert.That(said, Has.Some.Matches<LogEntry>(entry => entry!.Level == LogLevel.Warning &&
                                                                          entry.Message.Contains("'other'") &&
                                                                          entry.Message.Contains($"no listener of this {node.NodeNoun} is on port {PortOf(other)}")));

                });

            }
            finally
            {
                await node.DisposeAsync();
            }

            Assert.Multiple(() => {
                Assert.That(web.  SafeHandle.IsClosed, Is.False, "the socket is the unit's");
                Assert.That(other.SafeHandle.IsClosed, Is.False, "the socket is the unit's");
            });

        }

        #endregion


        #region AReloadIsToldToSystemd()

        /// <summary>
        /// A reload tells systemd RELOADING=1 with the time of the monotonic
        /// clock, reads again, says so, and tells systemd READY=1 once it has.
        /// </summary>
        [Test]
        public async Task AReloadIsToldToSystemd()
        {

            await using var node = MakeNode(TestPorts.Free());

            var notifier = new RecordingNotifier();

            await new NodeCLI(node).ReloadFor(notifier);

            Assert.Multiple(() => {

                Assert.That(notifier.Sent,     Has.Count.EqualTo(2));
                Assert.That(notifier.Sent[0],  Does.Match(@"^RELOADING=1\nMONOTONIC_USEC=[1-9][0-9]*\nSTATUS=Reloading\.$"));
                Assert.That(notifier.Sent[1],  Does.StartWith("READY=1\nSTATUS="));

                Assert.That(node.Log.Recent(100).Select(entry => entry.Message), Has.Some.EqualTo("Reloaded."));
                Assert.That(node.Log.Recent(100).Where(entry => entry.Tags.Contains("systemd")),
                            Has.None.Matches<LogEntry>(entry => entry!.Level >= LogLevel.Warning));

            });

        }

        #endregion

        #region ALogFileRenamedIsOpenedAnewOnAReopen()

        /// <summary>
        /// A log file logrotate renamed is written into under its new name until
        /// it is opened anew; then the next entry goes into a file of the old name.
        /// </summary>
        [Test]
        public void ALogFileRenamedIsOpenedAnewOnAReopen()
        {

            var log = new EventLog();

            using var fileLog = new FileLog(log, directory);

            log.Notice("Before the rotation.");

            var file = fileLog.CurrentFile!;

            // Renamed under the open writer, as logrotate does: possible on
            // Linux, not on Windows, where an open file cannot be renamed.
            if (OperatingSystem.IsWindows())
            {
                fileLog.Reopen();
                File.Move(file, file + ".1");
            }
            else
            {
                File.Move(file, file + ".1");
                fileLog.Reopen();
            }

            log.Notice("After the rotation.");

            Assert.Multiple(() => {
                Assert.That(Read(file + ".1"),  Does.Contain("Before the rotation.").And.Not.Contain("After the rotation."));
                Assert.That(Read(file),         Does.Contain("After the rotation.").And.Not.Contain("Before the rotation."));
            });

        }

        #endregion


        #region ASocketUnitIsWrittenInsteadOfStarting()

        /// <summary>
        /// --systemd-socket writes the .socket unit of the ports on the command
        /// line, on 127.0.0.1 - and is no argument of the service.
        /// </summary>
        [Test]
        public void ASocketUnitIsWrittenInsteadOfStarting()
        {

            var arguments  = NodeArguments.Parse([ "--systemd-socket", "--port", "8080" ]);
            var output     = new StringWriter();
            var error      = new StringWriter();

            Assert.Multiple(() => {

                Assert.That(arguments.Refused(Usage, output, error),  Is.EqualTo(0));
                Assert.That(error.ToString(),                         Is.Empty);
                Assert.That(arguments.WantsSystemdSocket,             Is.True);
                Assert.That(arguments.ServiceArguments,               Is.EqualTo(new[] { "--port", "8080" }));

                var unit = output.ToString();

                Assert.That(unit, Does.Contain("\n[Socket]\nListenStream=127.0.0.1:8080\nListenStream=127.0.0.1:28080\n\n"));
                Assert.That(unit, Does.Contain("\nWantedBy=sockets.target\n"));
                Assert.That(unit, Does.Not.Contain("BindIPv6Only"));

            });

        }

        #endregion

        #region EveryAddressAndTheRedirectGoIntoTheSocketUnit()

        /// <summary>
        /// With --any every address, on IPv4 and IPv6, and the port of the
        /// redirect to HTTPS beside the others; without SSH no port of it.
        /// </summary>
        [Test]
        public void EveryAddressAndTheRedirectGoIntoTheSocketUnit()
        {

            var unit = SystemdUnit.SocketOf(Usage, NodeArguments.Parse([ "--any", "--https", "--port", "443", "--redirect-port", "80", "--no-ssh" ]));

            Assert.That(unit, Does.Contain("\n[Socket]\nListenStream=443\nListenStream=80\nBindIPv6Only=both\n"));

        }

        #endregion

        #region ANodeWithACommandLineOfItsOwnSaysItsPortsInTheSocketUnit()

        /// <summary>
        /// A node whose switches are not every node's - the energy meter, whose
        /// --port is that of Modbus/TLS - gives its ports itself: each once, in
        /// its order, none for SSH switched off, and lines of its own after
        /// them.
        /// </summary>
        [Test]
        public void ANodeWithACommandLineOfItsOwnSaysItsPortsInTheSocketUnit()
        {

            var onLoopback = SystemdUnit.SocketOf(Usage, [ IPPort.Parse(802), IPPort.Parse(8080), null, IPPort.Parse(802) ], AnyAddress: false);
            var onEvery    = SystemdUnit.SocketOf(Usage, [ IPPort.Parse(8080), IPPort.Parse(28080) ], AnyAddress: true, MoreListens: [ "ListenStream=192.168.7.20:802" ]);

            Assert.Multiple(() => {

                Assert.That(onLoopback, Does.Contain("\n[Socket]\nListenStream=127.0.0.1:802\nListenStream=127.0.0.1:8080\n\n"));
                Assert.That(onLoopback, Does.Not.Contain("BindIPv6Only"));

                Assert.That(onEvery,    Does.Contain("\n[Socket]\nListenStream=8080\nListenStream=28080\nListenStream=192.168.7.20:802\nBindIPv6Only=both\n"));

            });

        }

        #endregion

        #region TheSocketsOfAKindGoIntoTheSocketUnitAsWell()

        /// <summary>
        /// What a kind of node listens on beside every node's ports - a name
        /// server's 53, UDP and TCP - goes into the .socket unit as the kind
        /// says it, each line once.
        /// </summary>
        [Test]
        public void TheSocketsOfAKindGoIntoTheSocketUnitAsWell()
        {

            var output    = new StringWriter();
            var arguments = NodeArguments.Parse([ "--systemd-socket", "--no-ssh" ]);

            Assert.That(arguments.Refused(Usage, Out: output, MoreListens: [ "ListenDatagram=53", "ListenStream=53", "ListenDatagram=53" ]), Is.Zero);

            Assert.That(output.ToString(), Does.Contain($"\n[Socket]\nListenStream=127.0.0.1:{Usage.DefaultPort}\nListenDatagram=53\nListenStream=53\n\n"));

        }

        #endregion

        #region FilesThatAreThereOnlyForTheServiceAreNotLookedAt()

        /// <summary>
        /// certbot's certificate handed over with LoadCredential= is there while
        /// the service runs, and nowhere when its unit is written: the unit is
        /// written all the same, with the paths as they were given.
        /// </summary>
        [Test]
        public void FilesThatAreThereOnlyForTheServiceAreNotLookedAt()
        {

            var arguments  = NodeArguments.Parse([ "--systemd-unit", "--any",
                                                   "--https-cert", "/run/credentials/testnodecli.service/fullchain.pem",
                                                   "--https-key",  "/run/credentials/testnodecli.service/privkey.pem",
                                                   "--redirect-port", "80" ]);
            var output     = new StringWriter();
            var error      = new StringWriter();

            Assert.Multiple(() => {

                Assert.That(arguments.Refused(Usage, output, error),  Is.EqualTo(0), error.ToString());
                Assert.That(error.ToString(),                         Is.Empty);
                Assert.That(output.ToString(),                        Does.Contain(" --https-cert /run/credentials/testnodecli.service/fullchain.pem --https-key /run/credentials/testnodecli.service/privkey.pem --redirect-port 80\n"));

            });

            Assert.That(NodeArguments.Parse([ "--https-cert", "/run/credentials/testnodecli.service/fullchain.pem" ]).Problem,
                        Does.Contain("there is no file"),
                        "without a unit to write, a file that is not there is still refused");

        }

        #endregion

        #region TheServiceIsReloadedWithSIGHUP()

        /// <summary>
        /// The service unit says how it is reloaded: SIGHUP to the node.
        /// </summary>
        [Test]
        public void TheServiceIsReloadedWithSIGHUP()
        {

            var unit = SystemdUnit.Of(Usage, NodeArguments.Parse([]), Program: "/opt/x/X");

            Assert.Multiple(() => {
                Assert.That(unit, Does.Contain("\nExecReload=/bin/kill -HUP $MAINPID\n"));
                Assert.That(unit, Does.Contain("--systemd-socket"), "where the socket unit is said");
            });

        }

        #endregion


        #region (private) helpers

        private static Socket ListeningSocket()
        {

            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);

            socket.Bind(new IPEndPoint(System.Net.IPAddress.Loopback, 0));
            socket.Listen(16);

            return socket;

        }

        /// <summary>
        /// A log file, while the log may still be writing it.
        /// </summary>
        private static String Read(String File)
        {
            using var reader = new StreamReader(new FileStream(File, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete));
            return reader.ReadToEnd();
        }

        private static IPPort PortOf(Socket Socket)
            => IPPort.Parse(((IPEndPoint) Socket.LocalEndPoint!).Port);

        private static async Task<String> FirstLineFrom(IPPort Port)
        {

            using var client   = new TcpClient(AddressFamily.InterNetwork);
            using var timeout  = new CancellationTokenSource(TimeSpan.FromSeconds(10));

            await client.ConnectAsync(System.Net.IPAddress.Loopback, Port.ToUInt16(), timeout.Token);

            var stream = client.GetStream();

            await stream.WriteAsync(Encoding.ASCII.GetBytes($"GET / HTTP/1.1\r\nHost: 127.0.0.1:{Port}\r\nConnection: close\r\n\r\n"), timeout.Token);

            var buffer = new Byte[64];
            var read   = 0;

            while (read < buffer.Length)
            {

                var justRead = await stream.ReadAsync(buffer.AsMemory(read), timeout.Token);

                if (justRead == 0)
                    break;

                read += justRead;

                if (Array.IndexOf(buffer, (Byte) '\n', 0, read) >= 0)
                    break;

            }

            return Encoding.ASCII.GetString(buffer, 0, read);

        }

        private WWCPNode MakeNode(IPPort HTTPPort)
        {

            var configuration = Path.Combine(directory, WWCPConfigFile.DefaultFileName);

            if (!File.Exists(configuration))
                File.WriteAllText(configuration, """{ "dns": { "enabled": false }, "nts": { "groups": { "legal": { "enabled": false } } } }""");

            return new WWCPNode(
                       HTTPPort:          HTTPPort,
                       AccountsPath:      Path.Combine(directory, "accounts"),
                       ConfigFile:        new WWCPConfigFile(configuration),
                       CertificatesPath:  Path.Combine(directory, "certificates"),
                       LogToConsole:      false,
                       BridgeDebugLog:    false
                   );

        }

        #endregion

    }

}
