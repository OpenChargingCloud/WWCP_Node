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

using System.Net.Sockets;
using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

using cloud.charging.open.protocols.WWCP.Node.CommandLine;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.Logging;
using cloud.charging.open.protocols.WWCP.Node.Systemd;
using cloud.charging.open.protocols.WWCP.Node.TestKit;
using cloud.charging.open.protocols.WWCP.Node.Web;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// A node started by systemd: recognised by what systemd puts into its
    /// environment, it has no prompt at its console, tells systemd once it
    /// listens and once it stops, writes its log for the journal, keeps what
    /// it keeps in the directories systemd made for it, keeps the password of
    /// a first start out of the journal - and writes a unit of its own.
    /// </summary>
    [TestFixture]
    public class SystemdTests
    {

        #region Data

        private String  directory  = default!;

        private static readonly NodeUsage Usage = new ("TestNodeCLI", NodeKind.Default, IPPort.Parse(2593), "libs/x");

        #endregion

        #region (class) RecordingNotifier

        /// <summary>
        /// What would have been sent to systemd, in its order.
        /// </summary>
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
            directory = Path.Combine(Path.GetTempPath(), $"node-systemd-{Guid.NewGuid().ToString("N")[..12]}");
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


        #region AServiceIsWhatSystemdStarted()

        /// <summary>
        /// A service is what INVOCATION_ID says, on Linux: not anywhere else,
        /// and nothing systemd would have set counts without it - a STATE_DIRECTORY
        /// left in a shell is no state directory.
        /// </summary>
        [Test]
        public void AServiceIsWhatSystemdStarted()
        {

            var service    = SystemdEnvironment.Of(new Dictionary<String, String> {
                                 ["INVOCATION_ID"]    = "0123456789abcdef",
                                 ["STATE_DIRECTORY"]  = $"/var/lib/pkicli{Path.PathSeparator}/var/lib/other",
                                 ["LOGS_DIRECTORY"]   = "/var/log/pkicli",
                                 ["NOTIFY_SOCKET"]    = "/run/systemd/notify",
                                 ["JOURNAL_STREAM"]   = "8:12345"
                             });

            var noService  = SystemdEnvironment.Of(new Dictionary<String, String> {
                                 ["STATE_DIRECTORY"]  = "/var/lib/pkicli",
                                 ["NOTIFY_SOCKET"]    = "/run/systemd/notify"
                             });

            var windows    = new SystemdEnvironment(name => name == "INVOCATION_ID" ? "0123" : null, OnLinux: false, ProcessId: 1);

            Assert.Multiple(() => {

                Assert.That(service.IsService,          Is.True);
                Assert.That(service.StateDirectory,     Is.EqualTo("/var/lib/pkicli"),   "the first of the directories");
                Assert.That(service.LogsDirectory,      Is.EqualTo("/var/log/pkicli"));
                Assert.That(service.NotifySocket,       Is.EqualTo("/run/systemd/notify"));
                Assert.That(service.LogsToJournal,      Is.True);

                Assert.That(noService.IsService,        Is.False);
                Assert.That(noService.StateDirectory,   Is.Null);
                Assert.That(noService.NotifySocket,     Is.Null);

                Assert.That(windows.IsService,          Is.False);
                Assert.That(SystemdEnvironment.None.IsService, Is.False);

            });

        }

        #endregion

        #region TheWatchdogIsThisProcesssWhereItSaysSo()

        /// <summary>
        /// WATCHDOG_USEC is how often systemd wants to hear from the service -
        /// unless WATCHDOG_PID says it is another process's.
        /// </summary>
        [TestCase(null,   "30000000", 30.0)]
        [TestCase("4711", "30000000", 30.0)]
        [TestCase("4712", "30000000", null)]
        [TestCase(null,   "0",        null)]
        [TestCase(null,   "soon",     null)]
        public void TheWatchdogIsThisProcesssWhereItSaysSo(String? Pid, String Microseconds, Double? Seconds)
        {

            var variables = new Dictionary<String, String> {
                                ["INVOCATION_ID"]  = "0123456789abcdef",
                                ["WATCHDOG_USEC"]  = Microseconds
                            };

            if (Pid is not null)
                variables["WATCHDOG_PID"] = Pid;

            Assert.That(SystemdEnvironment.Of(variables, ProcessId: 4711).WatchdogInterval?.TotalSeconds, Is.EqualTo(Seconds));

        }

        #endregion


        #region TheJournalGetsAPriorityAndNoTime()

        /// <summary>
        /// A line for the journal begins with its syslog priority and has no
        /// time of its own; each further line of a message has the priority
        /// again, for the journal takes every line for an entry of its own.
        /// </summary>
        [Test]
        public void TheJournalGetsAPriorityAndNoTime()
        {

            var at = DateTimeOffset.Parse("2026-11-29T10:11:12Z");

            Assert.Multiple(() => {

                Assert.That(ConsoleLog.JournalLines(new LogEntry(1, at, LogLevel.Warning, [ "ssh" ], "A key was refused.")),
                            Is.EqualTo("<4>[warning ssh] A key was refused."));

                Assert.That(ConsoleLog.JournalLines(new LogEntry(2, at, LogLevel.Info, [], "Two\r\nlines")),
                            Is.EqualTo("<6>[info] Two\n<6>  lines"));

                Assert.That(new[] { LogLevel.Debug, LogLevel.Info, LogLevel.Notice, LogLevel.Warning, LogLevel.Error, LogLevel.Critical }.Select(ConsoleLog.PriorityOf),
                            Is.EqualTo(new[] { 7, 6, 5, 4, 3, 2 }));

            });

        }

        #endregion

        #region AJournalIsNeverInColour()

        /// <summary>
        /// The journal keeps what it is given, escape sequences and all.
        /// </summary>
        [Test]
        public void AJournalIsNeverInColour()
        {

            using var journal = new ConsoleLog(new EventLog(), Colours: true, Journal: true);
            using var console = new ConsoleLog(new EventLog(), Colours: true, Journal: false);

            Assert.Multiple(() => {
                Assert.That(journal.Colours, Is.False);
                Assert.That(console.Colours, Is.True);
            });

        }

        #endregion


        #region WhatANodeKeepsGoesIntoTheStateDirectory()

        /// <summary>
        /// Under systemd everything a node keeps goes below its state directory,
        /// and its log files into its logs directory - unless a switch says
        /// otherwise; anywhere else below the repository root, as before.
        /// </summary>
        [Test]
        public void WhatANodeKeepsGoesIntoTheStateDirectory()
        {

            var systemd    = SystemdEnvironment.Of(new Dictionary<String, String> {
                                 ["INVOCATION_ID"]    = "0123456789abcdef",
                                 ["STATE_DIRECTORY"]  = "/var/lib/testnodecli",
                                 ["LOGS_DIRECTORY"]   = "/var/log/testnodecli"
                             });

            var root       = NodeProgram.RepositoryRoot("WWCP_Node.slnx", systemd);
            var plain      = NodeArguments.Parse([]);
            var logFile    = NodeArguments.Parse([ "--log-file", "/srv/logs" ]);
            var noLogFile  = NodeArguments.Parse([ "--no-log-file" ]);

            Assert.Multiple(() => {

                Assert.That(root,                                     Is.EqualTo("/var/lib/testnodecli"));
                Assert.That(plain.ConfigFilePathBelow(root),          Is.EqualTo(Path.Combine("/var/lib/testnodecli", WWCPConfigFile.DefaultFileName)));
                Assert.That(plain.AccountsPathBelow(root),            Is.EqualTo(Path.Combine("/var/lib/testnodecli", WWCPNode.DefaultAccountsPath)));
                Assert.That(plain.LogPathBelow(root, systemd),        Is.EqualTo("/var/log/testnodecli"));
                Assert.That(logFile.LogPathBelow(root, systemd),      Is.EqualTo("/srv/logs"),  "--log-file wins");
                Assert.That(noLogFile.LogPathBelow(root, systemd),    Is.Null);

                Assert.That(NodeProgram.RepositoryRoot("no-such-marker.slnx", SystemdEnvironment.None),
                            Is.EqualTo(Environment.CurrentDirectory),
                            "anywhere else, where it always was");

                Assert.That(plain.LogPathBelow("/repo", SystemdEnvironment.None),
                            Is.EqualTo(Path.Combine("/repo", WWCPNode.DefaultLogPath)));

            });

        }

        #endregion


        #region ASystemdUnitIsWrittenInsteadOfStarting()

        /// <summary>
        /// --systemd-unit writes the unit and is 0, with the rest of the command
        /// line on ExecStart= - its files not looked at, for they are on the
        /// machine the unit is for.
        /// </summary>
        [Test]
        public void ASystemdUnitIsWrittenInsteadOfStarting()
        {

            var arguments  = NodeArguments.Parse([ "--any", "--systemd-unit", "--authorize-ssh-key", "root=/etc/testnodecli/you.pub" ]);
            var output     = new StringWriter();
            var error      = new StringWriter();

            Assert.Multiple(() => {

                Assert.That(arguments.Refused(Usage, output, error),  Is.EqualTo(0));
                Assert.That(error.ToString(),                         Is.Empty);
                Assert.That(arguments.WantsSystemdUnit,               Is.True);
                Assert.That(arguments.ServiceArguments,               Is.EqualTo(new[] { "--any", "--authorize-ssh-key", "root=/etc/testnodecli/you.pub" }));

                var unit = output.ToString();

                Assert.That(unit, Does.Contain("\nType=notify\n"));
                Assert.That(unit, Does.Contain("\nExecStart=/opt/testnodecli/"));
                Assert.That(unit, Does.Contain(" --any --authorize-ssh-key root=/etc/testnodecli/you.pub\n"));
                Assert.That(unit, Does.Contain("\nRestartPreventExitStatus=1 2\n"));
                Assert.That(unit, Does.Contain("\nStateDirectory=testnodecli\n"));
                Assert.That(unit, Does.Contain("\nStateDirectoryMode=0700\n"));
                Assert.That(unit, Does.Contain("\nLogsDirectory=testnodecli\n"));
                Assert.That(unit, Does.Contain("\nDynamicUser=yes\n"));
                Assert.That(unit, Does.Contain("\nEnvironment=HOME=%S/testnodecli\n"),  "the user systemd makes up has no home, and TLS asks for one");
                Assert.That(unit, Does.Contain("\nProtectSystem=strict\n"));
                Assert.That(unit, Does.Contain("\nCapabilityBoundingSet=\n"),   "2593 and 22593 need no capability");
                Assert.That(unit, Does.Not.Contain("AmbientCapabilities"));
                Assert.That(unit, Does.Contain("on port 22593"),                "where the command line is");

            });

        }

        #endregion

        #region APortBelow1024IsTheOneCapability()

        /// <summary>
        /// A port below 1024 is the one capability the unit gives the node.
        /// </summary>
        [Test]
        public void APortBelow1024IsTheOneCapability()
        {

            var unit = SystemdUnit.Of(Usage, NodeArguments.Parse([ "--port", "443", "--ssh-port", "2222" ]), Program: "/opt/x/X");

            Assert.Multiple(() => {
                Assert.That(unit, Does.Contain("\nExecStart=/opt/x/X --port 443 --ssh-port 2222\n"));
                Assert.That(unit, Does.Contain("\n# Port 443 is below 1024.\n"));
                Assert.That(unit, Does.Contain("\nAmbientCapabilities=CAP_NET_BIND_SERVICE\n"));
                Assert.That(unit, Does.Contain("\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\n"));
            });

        }

        #endregion

        #region APortOfTheNodesOwnBelow1024IsGivenTheCapabilityAsWell()

        /// <summary>
        /// A port of the node's own switches - a download server's --download-port
        /// 443 - below 1024 needs the capability as well; the unit says each such
        /// port once, and one above 1024 needs none.
        /// </summary>
        [Test]
        public void APortOfTheNodesOwnBelow1024IsGivenTheCapabilityAsWell()
        {

            var arguments = NodeArguments.Parse([ "--port", "443", "--download-port", "80" ]);
            var unit      = SystemdUnit.Of(Usage, arguments, Program: "/opt/x/X", MorePorts: [ IPPort.Parse(80), IPPort.Parse(443), null ]);
            var none      = SystemdUnit.Of(Usage, NodeArguments.Parse([ "--download-port", "8365" ]), Program: "/opt/x/X", MorePorts: [ IPPort.Parse(8365) ]);

            var output    = new StringWriter();

            Assert.Multiple(() => {

                Assert.That(unit, Does.Contain("\nExecStart=/opt/x/X --port 443 --download-port 80\n"));
                Assert.That(unit, Does.Contain("\n# Ports 443 and 80 are below 1024.\n"));
                Assert.That(unit, Does.Contain("\nAmbientCapabilities=CAP_NET_BIND_SERVICE\n"));

                Assert.That(none, Does.Contain("\nCapabilityBoundingSet=\n"));
                Assert.That(none, Does.Not.Contain("AmbientCapabilities"));

                Assert.That(NodeArguments.Parse([ "--systemd-unit", "--download-port", "80" ]).Refused(Usage, output, new StringWriter(), MorePorts: [ IPPort.Parse(80) ]), Is.EqualTo(0));
                Assert.That(output.ToString(), Does.Contain("\n# Port 80 is below 1024.\n"));

            });

        }

        #endregion

        #region ADirectoryOfTheNodesOwnOutsideTheStateDirectoryIsWritable()

        /// <summary>
        /// A directory of the node's own switches it writes into - a log
        /// server's --uploads /srv/logs - is writable behind
        /// ProtectSystem=strict, each once; a relative one is beside the
        /// configuration, in the state directory, and needs nothing.
        /// </summary>
        [Test]
        public void ADirectoryOfTheNodesOwnOutsideTheStateDirectoryIsWritable()
        {

            var unit      = SystemdUnit.Of(Usage, NodeArguments.Parse([ "--any" ]), Program: "/opt/x/X",
                                           MoreDirectories: [ "/srv/my uploads/", "uploads", null, "/srv/my uploads", "/var/log/x" ]);
            var none      = SystemdUnit.Of(Usage, NodeArguments.Parse([ "--any" ]), Program: "/opt/x/X",
                                           MoreDirectories: [ "uploads", null ]);

            var output    = new StringWriter();

            Assert.Multiple(() => {

                Assert.That(unit, Does.Contain("\nReadWritePaths=\"/srv/my uploads\"\n"));
                Assert.That(unit, Does.Contain("\nReadWritePaths=/var/log/x\n"));
                Assert.That(unit.Split("ReadWritePaths=").Length - 1,     Is.EqualTo(2), "each once, a relative one not at all");
                Assert.That(unit.IndexOf("\nProtectSystem=strict\n"),     Is.LessThan(unit.IndexOf("\nReadWritePaths=")));

                Assert.That(none, Does.Not.Contain("ReadWritePaths="));

                Assert.That(NodeArguments.Parse([ "--systemd-unit", "--uploads", "/srv/logs" ]).Refused(Usage, output, new StringWriter(), MoreDirectories: [ "/srv/logs" ]), Is.EqualTo(0));
                Assert.That(output.ToString(), Does.Contain("\nReadWritePaths=/srv/logs\n"));

            });

        }

        #endregion

        #region NothingOfTheNodeIsMadeBelowTheProgram()

        /// <summary>
        /// The web interface and the JSON API of a node keep the directory of
        /// their log files where the node keeps its accounts - the state
        /// directory under systemd - and not below the program, where Hermod's
        /// HTTP API makes one without being told: under systemd the program lies
        /// read-only below /opt, and the node could not be set up at all.
        /// </summary>
        [Test]
        public async Task NothingOfTheNodeIsMadeBelowTheProgram()
        {

            var bundle = Path.Combine(directory, "bundle");
            Directory.CreateDirectory(bundle);
            File.WriteAllText(Path.Combine(bundle, "index.html"), "<!doctype html><title>node</title>");

            var configuration = Path.Combine(directory, WWCPConfigFile.DefaultFileName);
            File.WriteAllText(configuration, """{ "dns": { "enabled": false }, "nts": { "groups": { "legal": { "enabled": false } } } }""");

            var accounts = Path.Combine(directory, "accounts");

            await using var node = new WWCPNode(
                                       HTTPPort:          TestPorts.Free(),
                                       AccountsPath:      accounts,
                                       ConfigFile:        new WWCPConfigFile(configuration),
                                       Frontend:          new FileSystemContentSource(bundle),
                                       CertificatesPath:  Path.Combine(directory, "certificates"),
                                       LogToConsole:      false,
                                       BridgeDebugLog:    false
                                   );

            var api = new NodeHTTPAPI(node.HTTPServer, node, node.ExtAPI, node.Log);

            var below = (String Path) => System.IO.Path.GetFullPath(Path).StartsWith(System.IO.Path.GetFullPath(accounts), StringComparison.Ordinal);

            Assert.Multiple(() => {

                Assert.That(node.WebInterface,                 Is.Not.Null, "a bundle with an index.html is a web interface");
                Assert.That(below(node.WebInterface!.LoggingPath), Is.True,  node.WebInterface.LoggingPath);
                Assert.That(below(api.LoggingPath),             Is.True,  api.LoggingPath);

                Assert.That(node.WebInterface.LoggingPath,      Does.Not.StartWith(AppContext.BaseDirectory));
                Assert.That(api.LoggingPath,                    Does.Not.StartWith(AppContext.BaseDirectory));

            });

        }

        #endregion

        #region WhatAKindNeedsBeyondEveryNodeIsGrantedAndSaidWhy()

        /// <summary>
        /// What a kind of node says it needs beyond every node - a vehicle
        /// speaking Ethernet over AF_PACKET with CAP_NET_RAW - is granted in its
        /// unit, beside a port below 1024, with the reason above it; every other
        /// node's unit stays as it was.
        /// </summary>
        [Test]
        public void WhatAKindNeedsBeyondEveryNodeIsGrantedAndSaidWhy()
        {

            var vehicle  = new NodeUsage("TestVehicleCLI", NodeKind.Default, IPPort.Parse(2593), "libs/x",
                                         ServiceNeeds: new ServiceNeeds(
                                                           "SLAC and the 10BASE-T1S bus are Ethernet frames of their own, sent and received over AF_PACKET with CAP_NET_RAW.",
                                                           AddressFamilies: [ "AF_PACKET" ],
                                                           Capabilities:    [ "CAP_NET_RAW" ]
                                                       ));

            var unit     = SystemdUnit.Of(vehicle, NodeArguments.Parse([ "--port", "443" ]), Program: "/opt/x/X");
            var plain    = SystemdUnit.Of(vehicle, NodeArguments.Parse([ ]),                  Program: "/opt/x/X");

            Assert.Multiple(() => {

                Assert.That(unit,   Does.Contain("\nRestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK AF_PACKET\n"));
                Assert.That(unit,   Does.Contain("\nAmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_RAW\n"));
                Assert.That(unit,   Does.Contain("\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_RAW\n"));
                Assert.That(unit,   Does.Contain("\n# SLAC and the 10BASE-T1S bus are Ethernet frames of their own, sent and\n# received over AF_PACKET with CAP_NET_RAW.\n"),
                                    "why, wrapped at 80 columns");

                Assert.That(plain,  Does.Contain("\nAmbientCapabilities=CAP_NET_RAW\n"),   "without a port below 1024 the kind's need alone");
                Assert.That(plain,  Does.Contain("\nCapabilityBoundingSet=CAP_NET_RAW\n"));

                foreach (var line in unit.Split('\n').Where(line => line.Contains("SLAC") || line.Contains("received over")))
                    Assert.That(line.Length, Is.LessThanOrEqualTo(80), line);

                var everyNode = SystemdUnit.Of(Usage, NodeArguments.Parse([ ]), Program: "/opt/x/X");

                Assert.That(everyNode, Does.Contain("\nRestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK\n"));
                Assert.That(everyNode, Does.Contain("\nCapabilityBoundingSet=\n"));
                Assert.That(everyNode, Does.Not.Contain("AF_PACKET"));

            });

        }

        #endregion

        #region WhatTheSwitchesNeedIsGrantedBesideWhatTheKindAlwaysNeeds()

        /// <summary>
        /// What a node needs for the switches its unit starts it with - a
        /// charging station's SLAC for --v2g - is granted beside what its kind
        /// always needs, each with its reason, each address family and each
        /// capability once; without such switches the unit is the kind's.
        /// </summary>
        [Test]
        public void WhatTheSwitchesNeedIsGrantedBesideWhatTheKindAlwaysNeeds()
        {

            var kind     = new NodeUsage("TestStationCLI", NodeKind.Default, IPPort.Parse(2593), "libs/x",
                                         ServiceNeeds: new ServiceNeeds("The kind reads its clock's adjustments.", Capabilities: [ "CAP_SYS_TIME" ]));

            var slac     = new ServiceNeeds("SLAC (--v2g) reads and writes raw Ethernet frames.", [ "AF_PACKET" ], [ "CAP_NET_RAW", "CAP_SYS_TIME" ]);

            var withV2G  = SystemdUnit.Of(kind,  NodeArguments.Parse([ "--port", "443" ]), Program: "/opt/x/X", MoreNeeds: slac);
            var without  = SystemdUnit.Of(kind,  NodeArguments.Parse([ ]),                  Program: "/opt/x/X");
            var plain    = SystemdUnit.Of(Usage, NodeArguments.Parse([ ]),                  Program: "/opt/x/X", MoreNeeds: slac);

            Assert.Multiple(() => {

                Assert.That(withV2G,  Does.Contain("\n# The kind reads its clock's adjustments.\n# SLAC (--v2g) reads and writes raw Ethernet frames.\n" +
                                                   "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK AF_PACKET\n"));
                Assert.That(withV2G,  Does.Contain("\nAmbientCapabilities=CAP_NET_BIND_SERVICE CAP_SYS_TIME CAP_NET_RAW\n"));
                Assert.That(withV2G,  Does.Contain("\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_SYS_TIME CAP_NET_RAW\n"));

                Assert.That(without,  Does.Not.Contain("SLAC"));
                Assert.That(without,  Does.Contain("\nRestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK\n"));
                Assert.That(without,  Does.Contain("\nCapabilityBoundingSet=CAP_SYS_TIME\n"));

                Assert.That(plain,    Does.Contain("\nAmbientCapabilities=CAP_NET_RAW CAP_SYS_TIME\n"),   "a kind that needs nothing always: the switches' needs alone");

            });

        }

        #endregion

        #region TheSwitchesNeedsReachTheUnitThroughRefused()

        /// <summary>
        /// What the node needs for its own switches reaches the unit
        /// --systemd-unit writes, as its own ports and directories do.
        /// </summary>
        [Test]
        public void TheSwitchesNeedsReachTheUnitThroughRefused()
        {

            var output = new StringWriter();

            Assert.Multiple(() => {
                Assert.That(NodeArguments.Parse([ "--systemd-unit", "--any" ]).Refused(Usage, output, new StringWriter(),
                                                                                        MoreNeeds: new ServiceNeeds("SLAC.", [ "AF_PACKET" ], [ "CAP_NET_RAW" ])),
                            Is.EqualTo(0));
                Assert.That(output.ToString(), Does.Contain("\nRestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK AF_PACKET\n"));
                Assert.That(output.ToString(), Does.Contain("\nAmbientCapabilities=CAP_NET_RAW\n"));
            });

        }

        #endregion

        #region ANeedIsWrittenAsSystemdReadsItOrRefused()

        /// <summary>
        /// An address family or a capability systemd would not read - a typing
        /// error, a word in lower case, a space - is refused when the program is
        /// written, and so is a need without a reason.
        /// </summary>
        [TestCase("af_packet",   null)]
        [TestCase("AF_",         null)]
        [TestCase("PACKET",      null)]
        [TestCase(null,          "CAP_NET RAW")]
        [TestCase(null,          "NET_RAW")]
        [TestCase(null,          "CAP_net_raw")]
        public void ANeedIsWrittenAsSystemdReadsItOrRefused(String? AddressFamily, String? Capability)
        {

            Assert.Multiple(() => {

                Assert.That(() => new ServiceNeeds("because",
                                                   AddressFamilies: AddressFamily is null ? null : [ AddressFamily ],
                                                   Capabilities:    Capability    is null ? null : [ Capability ]),
                            Throws.ArgumentException);

                Assert.That(() => new ServiceNeeds(" ", AddressFamilies: [ "AF_PACKET" ]),
                            Throws.ArgumentException, "no reason");

                Assert.That(new ServiceNeeds("because", [ "AF_PACKET", "AF_PACKET" ], [ "CAP_NET_RAW" ]).AddressFamilies,
                            Is.EqualTo(new[] { "AF_PACKET" }), "once");

            });

        }

        #endregion

        #region ANodeWithACommandLineOfItsOwnSaysItsPorts()

        /// <summary>
        /// A node whose command line is not NodeArguments' - the Modbus/TLS
        /// energy meter's, whose --port is 802 - says what the unit starts it
        /// with and which ports it listens on: one below 1024 among them is the
        /// capability, said once however often it is given.
        /// </summary>
        [Test]
        public void ANodeWithACommandLineOfItsOwnSaysItsPorts()
        {

            var unit   = SystemdUnit.Of(Usage,
                                        [ "--any", "--http-port", "8080" ],
                                        [ IPPort.Parse(802), IPPort.Parse(8080), null, IPPort.Parse(802) ],
                                        IPPort.Parse(28080),
                                        Program: "/opt/testnodecli/TestNodeCLI");

            var noSSH  = SystemdUnit.Of(Usage,
                                        [ "--port", "5020", "--no-ssh" ],
                                        [ IPPort.Parse(5020), IPPort.Parse(8080) ],
                                        null,
                                        Program: "/opt/testnodecli/TestNodeCLI");

            Assert.Multiple(() => {

                Assert.That(unit,  Does.Contain("\nExecStart=/opt/testnodecli/TestNodeCLI --any --http-port 8080\n"));
                Assert.That(unit,  Does.Contain("\n# Port 802 is below 1024.\n"));
                Assert.That(unit,  Does.Contain("\nAmbientCapabilities=CAP_NET_BIND_SERVICE\n"));
                Assert.That(unit,  Does.Contain("on port 28080"),                 "where the command line is");

                Assert.That(noSSH, Does.Contain("\nCapabilityBoundingSet=\n"),    "5020 and 8080 need no capability");
                Assert.That(noSSH, Does.Contain("--no-ssh was given"));

            });

        }

        #endregion

        #region AWordOfExecStartIsQuotedAsSystemdReadsIt()

        /// <summary>
        /// A space, a quote or a backslash puts a word in double quotes; '%' and
        /// '$' are doubled, or systemd would take them for a specifier and a
        /// variable.
        /// </summary>
        [TestCase("--any",              "--any")]
        [TestCase("/srv/my node",       "\"/srv/my node\"")]
        [TestCase("say \"hi\"",         "\"say \\\"hi\\\"\"")]
        [TestCase("100%",               "100%%")]
        [TestCase("$HOME",              "$$HOME")]
        [TestCase("",                   "\"\"")]
        public void AWordOfExecStartIsQuotedAsSystemdReadsIt(String Word, String Quoted)
        {
            Assert.That(SystemdUnit.Quote(Word), Is.EqualTo(Quoted));
        }

        #endregion


        #region SystemdIsToldWhenTheNodeIsReadyAndWhenItStops()

        /// <summary>
        /// Under systemd there is no prompt, even with a terminal; systemd is
        /// told READY=1 with where the node is, and STOPPING=1 once it is to
        /// stop - and the journal says that there is no command line at all,
        /// where SSH is off, as it is in a node made in a test.
        /// </summary>
        [Test]
        public async Task SystemdIsToldWhenTheNodeIsReadyAndWhenItStops()
        {

            await using var node = MakeNode();

            var systemd   = SystemdEnvironment.Of(new Dictionary<String, String> { ["INVOCATION_ID"] = "0123456789abcdef" });
            var notifier  = new RecordingNotifier();
            var server    = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var running   = new NodeCLI(node).RunUntilStopped(systemd, notifier, server.Task);

            Assert.That(await Task.WhenAny(running, Task.Delay(300)), Is.Not.SameAs(running),
                        "the console returned before the node was to stop");

            Assert.That(notifier.Sent, Has.Count.EqualTo(1));
            Assert.That(notifier.Sent[0], Does.StartWith($"READY=1\nSTATUS={NodeKind.Default.CapitalisedName} on {node.WebInterfaceURL}"));

            server.SetResult();

            Assert.That(await Task.WhenAny(running, Task.Delay(TimeSpan.FromSeconds(5))), Is.SameAs(running),
                        "the console still ran 5 s after the node was to stop");

            Assert.Multiple(() => {

                Assert.That(notifier.Sent,     Has.Count.EqualTo(2));
                Assert.That(notifier.Sent[^1], Does.StartWith("STOPPING=1"));

                Assert.That(node.Log.Recent(100).Where(entry => entry.Tags.Contains("systemd")).Select(entry => (entry.Level, entry.Message)),
                            Has.Some.Matches<(LogLevel Level, String Message)>(entry => entry.Level   == LogLevel.Warning &&
                                                                                        entry.Message.Contains("has no command line at all")));

            });

        }

        #endregion

        #region TheWatchdogIsFedUntilTheNodeStops()

        /// <summary>
        /// Where the unit asks for a watchdog, WATCHDOG=1 at half its interval,
        /// and none once the node has stopped.
        /// </summary>
        [Test]
        public async Task TheWatchdogIsFedUntilTheNodeStops()
        {

            await using var node = MakeNode();

            var systemd   = SystemdEnvironment.Of(new Dictionary<String, String> {
                                ["INVOCATION_ID"]  = "0123456789abcdef",
                                ["WATCHDOG_USEC"]  = "200000"
                            });
            var notifier  = new RecordingNotifier();
            var server    = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var running   = new NodeCLI(node).RunUntilStopped(systemd, notifier, server.Task);

            await Task.Delay(500);

            server.SetResult();
            await running;

            var afterTheStop = notifier.Sent.Count;

            await Task.Delay(300);

            Assert.Multiple(() => {
                Assert.That(notifier.Sent.Count(state => state == "WATCHDOG=1"), Is.GreaterThanOrEqualTo(2));
                Assert.That(notifier.Sent.Count,                                 Is.EqualTo(afterTheStop), "fed after the stop");
            });

        }

        #endregion


        #region TheFirstPasswordStaysOutOfTheJournal()

        /// <summary>
        /// Under systemd the password of a first start goes into first-start.txt
        /// in the state directory, readable by its owner alone, and the console -
        /// the journal - says where, not what.
        /// </summary>
        [Test]
        public async Task TheFirstPasswordStaysOutOfTheJournal()
        {

            File.WriteAllText(Path.Combine(directory, WWCPConfigFile.DefaultFileName), """{ "dns": { "enabled": false }, "nts": { "groups": { "legal": { "enabled": false } } } }""");

            await using var node = await TestPorts.StartedOnFreshPorts(MakeNode);

            Assume.That(node.GeneratedPassword, Is.Not.Null, "a first start");

            var systemd  = SystemdEnvironment.Of(new Dictionary<String, String> {
                               ["INVOCATION_ID"]    = "0123456789abcdef",
                               ["STATE_DIRECTORY"]  = directory
                           });

            var shown    = String.Join("\n", node.FirstStartBox(systemd));
            var file     = Path.Combine(directory, NodeBanner.FirstStartFileName);

            Assert.Multiple(() => {

                Assert.That(shown,                    Does.Not.Contain(node.GeneratedPassword!));
                Assert.That(shown,                    Does.Contain($"sudo cat {file}"));
                Assert.That(File.ReadAllText(file),   Does.Contain(node.GeneratedPassword!));

                if (!OperatingSystem.IsWindows())
                    Assert.That(File.GetUnixFileMode(file), Is.EqualTo(UnixFileMode.UserRead | UnixFileMode.UserWrite));

                Assert.That(String.Join("\n", node.FirstStartBox(SystemdEnvironment.None)),
                            Does.Contain(node.GeneratedPassword!),
                            "at a console, the box as it always was");

            });

        }

        #endregion


        #region SystemdHearsWhatIsSentToItsSocket()

        /// <summary>
        /// What is sent goes to the datagram socket NOTIFY_SOCKET names, as one
        /// datagram - a path, and a name in Linux's abstract namespace.
        /// </summary>
        [TestCase(false)]
        [TestCase(true)]
        [Platform("Linux")]
        public void SystemdHearsWhatIsSentToItsSocket(Boolean Abstract)
        {

            var name      = Abstract
                                ? "@wwcp-node-notify-" + Guid.NewGuid().ToString("N")[..12]
                                : Path.Combine(directory, "notify");

            using var systemd = new Socket(AddressFamily.Unix, SocketType.Dgram, ProtocolType.Unspecified);

            systemd.Bind(new UnixDomainSocketEndPoint(Abstract ? "\0" + name[1..] : name));
            systemd.ReceiveTimeout = 5000;

            var notifier = SystemdNotifier.For(SystemdEnvironment.Of(new Dictionary<String, String> {
                                                   ["INVOCATION_ID"]  = "0123456789abcdef",
                                                   ["NOTIFY_SOCKET"]  = name
                                               }));

            Assert.That(notifier.Notify("READY=1\nSTATUS=Up."), Is.True);

            var buffer   = new Byte[256];
            var received = systemd.Receive(buffer);

            (notifier as IDisposable)?.Dispose();

            Assert.That(Encoding.UTF8.GetString(buffer, 0, received), Is.EqualTo("READY=1\nSTATUS=Up."));

        }

        #endregion

        #region NobodyIsToldAnythingWithoutASocket()

        /// <summary>
        /// Where systemd gave no socket there is nobody to tell, and nothing fails.
        /// </summary>
        [Test]
        public void NobodyIsToldAnythingWithoutASocket()
        {
            Assert.Multiple(() => {
                Assert.That(SystemdNotifier.For(SystemdEnvironment.None),          Is.SameAs(SystemdNotifier.Nobody));
                Assert.That(SystemdNotifier.For(SystemdEnvironment.None).Notify("READY=1"), Is.False);
            });
        }

        #endregion


        #region (private) MakeNode()

        private WWCPNode MakeNode()
        {

            var configuration = Path.Combine(directory, WWCPConfigFile.DefaultFileName);

            if (!File.Exists(configuration))
                File.WriteAllText(configuration, """{ "dns": { "enabled": false }, "nts": { "groups": { "legal": { "enabled": false } } } }""");

            return new WWCPNode(
                       HTTPPort:          TestPorts.Free(),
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
