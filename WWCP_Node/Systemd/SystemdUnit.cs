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

using System.Reflection;
using System.Text;

using org.GraphDefined.Vanaheimr.Hermod;

using cloud.charging.open.protocols.WWCP.Node.CommandLine;
using cloud.charging.open.protocols.WWCP.Node.SecureShell;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Systemd
{

    /// <summary>
    /// The systemd unit of a node: what --systemd-unit writes, to be put into
    /// /etc/systemd/system/ as it stands.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Type=notify, because the node says READY=1 once it listens - see
    /// <see cref="NodeCLI.RunUntilStopped"/> - so that 'systemctl start' and
    /// every unit ordered after it wait for that, not merely for the process.
    /// </para>
    /// <para>
    /// A crash is restarted; exit codes 1 and 2 are not: a node that could not
    /// be set up, could not have its port, or was given a command line it
    /// refuses will do the same at every start, and stays failed with the
    /// reason in the journal instead of starting every five seconds forever.
    /// </para>
    /// <para>
    /// What the node keeps goes into StateDirectory=, which systemd keeps for
    /// the service alone (0700: a PKI's keys are among it), the log files into
    /// LogsDirectory= - see <see cref="NodeProgram.RepositoryRoot(String, SystemdEnvironment)"/>.
    /// Everything else is read-only to it (ProtectSystem=strict), it runs as
    /// a user of its own made for it (DynamicUser=), and holds no capability
    /// but the one to bind a port below 1024, where one of its ports is - and
    /// what its kind says it needs beyond every node, an address family or a
    /// capability, with the reason above them: see <see cref="ServiceNeeds"/>.
    /// </para>
    /// </remarks>
    public static class SystemdUnit
    {

        #region (static) NameOf(Usage)

        /// <summary>
        /// What the unit and its directories are called: the program in lower
        /// case, "pkicli" - so /etc/systemd/system/pkicli.service and
        /// /var/lib/pkicli.
        /// </summary>
        /// <param name="Usage">What -h shows of the node.</param>
        public static String NameOf(NodeUsage Usage)

            => Usage.Program.ToLowerInvariant();

        #endregion

        #region (static) Of(Usage, Arguments, Program = null, MorePorts = null, MoreDirectories = null, MoreNeeds = null)

        /// <summary>
        /// The unit of the given node, started with the given command line.
        /// </summary>
        /// <param name="Usage">What -h shows of the node: its program, its kind and its default port.</param>
        /// <param name="Arguments">The command line the unit starts it with, which --systemd-unit was given beside.</param>
        /// <param name="Program">The published program the unit starts; /opt/&lt;name&gt;/&lt;this program's assembly&gt; by default.</param>
        /// <param name="MorePorts">The ports of the node's own switches the unit starts it with, beside the web, SSH and redirect ports every node has - a download server's --download-port: one below 1024 needs the capability as well.</param>
        /// <param name="MoreDirectories">The directories of the node's own switches it writes into - a log server's --uploads: one given as an absolute path is writable behind ProtectSystem=strict (ReadWritePaths=); a relative one is beside the configuration, in the state directory, and needs nothing.</param>
        /// <param name="MoreNeeds">What the node needs for the switches the unit starts it with, beside what its kind always needs (<see cref="NodeUsage.ServiceNeeds"/>) - a charging station's SLAC for --v2g: AF_PACKET and CAP_NET_RAW.</param>
        public static String Of(NodeUsage                Usage,
                                NodeArguments            Arguments,
                                String?                  Program          = null,
                                IEnumerable<IPPort?>?    MorePorts        = null,
                                IEnumerable<String?>?    MoreDirectories  = null,
                                ServiceNeeds?            MoreNeeds        = null)
        {

            var webPort  = Arguments.Port ?? Usage.DefaultPort;
            var sshPort  = Arguments.NoSSH ? null : Arguments.SSHPort ?? SSHSettings.DefaultPortFor(webPort);

            return Of(Usage,
                      Arguments.ServiceArguments,
                      [ webPort, sshPort, Arguments.RedirectPort, .. MorePorts ?? [] ],
                      sshPort,
                      Program,
                      MoreDirectories,
                      MoreNeeds);

        }

        #endregion

        #region (static) Of(Usage, ServiceArguments, Ports, SSHPort, Program = null, MoreDirectories = null, MoreNeeds = null)

        /// <summary>
        /// The unit of a node whose command line is its own rather than
        /// <see cref="NodeArguments"/>' - the Modbus/TLS energy meter's, whose
        /// --port is its Modbus/TLS port, 802 by default -, told which ports it
        /// listens on, so that one below 1024 among them is given the
        /// capability to bind it.
        /// </summary>
        /// <param name="Usage">What -h shows of the node: its program, its kind and what it needs of the machine.</param>
        /// <param name="ServiceArguments">The command line the unit starts it with, without --systemd-unit.</param>
        /// <param name="Ports">Every port it listens on; null where one is switched off.</param>
        /// <param name="SSHPort">The port of its command line over SSH; null where SSH is switched off.</param>
        /// <param name="Program">The published program the unit starts; /opt/&lt;name&gt;/&lt;this program's assembly&gt; by default.</param>
        /// <param name="MoreDirectories">The directories it writes into beside the state and logs directories: an absolute one is writable behind ProtectSystem=strict (ReadWritePaths=).</param>
        /// <param name="MoreNeeds">What it needs for the switches the unit starts it with, beside what its kind always needs (<see cref="NodeUsage.ServiceNeeds"/>).</param>
        public static String Of(NodeUsage                Usage,
                                IEnumerable<String>      ServiceArguments,
                                IEnumerable<IPPort?>     Ports,
                                IPPort?                  SSHPort,
                                String?                  Program          = null,
                                IEnumerable<String?>?    MoreDirectories  = null,
                                ServiceNeeds?            MoreNeeds        = null)
        {

            var name     = NameOf(Usage);
            Program    ??= $"/opt/{name}/{Assembly.GetEntryAssembly()?.GetName().Name ?? Usage.Program}";

            var sshPort  = SSHPort;
            var ports    = Ports.ToArray();

            // Absolute paths only, each once. A path is one of the machine the
            // unit is for, so '/' begins it, whatever this machine would say.
            var writable = (MoreDirectories ?? []).Where   (path => path is not null && path.StartsWith('/')).
                                                   Select  (path => path!.Length > 1 ? path.TrimEnd('/') : path!).
                                                   Distinct(StringComparer.Ordinal).
                                                   ToArray ();

            var privileged = ports.Where (port => port is not null && port.Value.ToUInt16() < 1024).
                                   Select(port => port!.Value.ToString()).
                                   Distinct().
                                   ToArray();

            var unit = new StringBuilder();

            void Line(String Text = "")
                => unit.Append(Text).Append('\n');

            Line($"# {Usage.Program} - the {Usage.Kind.Name} - as a systemd service.");
            Line( "#");
            Line($"#   dotnet publish --configuration Release --runtime linux-x64 --output /opt/{name}");
            Line($"#   {Usage.Program} --systemd-unit ... > /etc/systemd/system/{name}.service");
            Line( "#   systemctl daemon-reload");
            Line($"#   systemctl enable --now {name}");
            Line($"#   journalctl -u {name} -f");
            Line( "#");
            Line($"# With {Usage.Program} --systemd-socket ... > /etc/systemd/system/{name}.socket beside it,");
            Line($"# systemd holds the ports instead, and hands them over at the start:");
            Line($"#   systemctl enable --now {name}.socket");
            Line( "#");
            Line($"# There is no command line at the console here - systemd gives the {Usage.Kind.Name}");
            Line(  sshPort is not null
                       ? $"# no terminal - only the one over SSH, on port {sshPort}. Bring your key at the first"
                       :  "# no terminal - and none over SSH either: --no-ssh was given.");
            if (sshPort is not null)
            {
                Line( "# start, rather than having one made up whose private key would have to be");
                Line($"# read from /var/lib/{name}/first-start.txt:");
                Line($"#   {Usage.Program} --systemd-unit --authorize-ssh-key {WWCPNode.DefaultAdminUser}=/etc/{name}/you.pub ...");
                Line($"#   mkdir -p /etc/{name}; cp you.pub /etc/{name}/");
            }
            Line( "#");
            Line($"# What the {Usage.Kind.Name} keeps - its configuration, accounts, certificates and SSH host");
            Line($"# key - lives in /var/lib/{name}, its log files in /var/log/{name}.");
            Line();

            Line("[Unit]");
            Line($"Description=OpenChargingCloud {Usage.Program}: the {Usage.Kind.Name}");
            Line("Wants=network-online.target");
            Line("After=network-online.target");
            Line();

            Line("[Service]");
            Line("Type=notify");
            Line("NotifyAccess=main");
            Line($"ExecStart={String.Join(" ", [ Quote(Program), .. ServiceArguments.Select(Quote) ])}");
            Line();
            Line("# A crash is restarted. Exit codes 1 and 2 are not: a configuration or a");
            Line("# command line the node refused, or a port somebody else holds - starting");
            Line("# again changes none of them, and the reason is in the journal.");
            Line("# 'systemctl reload': the log file opened anew, and the certificates, the");
            Line("# connections and the accepted chains read again - not the ports.");
            Line("ExecReload=/bin/kill -HUP $MAINPID");
            Line();
            Line("Restart=on-failure");
            Line("RestartSec=5s");
            Line("RestartPreventExitStatus=1 2");
            Line("TimeoutStopSec=30s");
            Line();
            Line("# WatchdogSec=30s");
            Line();
            Line($"StateDirectory={name}");
            Line("StateDirectoryMode=0700");
            Line($"LogsDirectory={name}");
            Line("LogsDirectoryMode=0700");
            Line($"ConfigurationDirectory={name}");
            Line($"CacheDirectory={name}");
            Line($"Environment=DOTNET_BUNDLE_EXTRACT_BASE_DIR=%C/{name}");
            Line("# A home: the user systemd makes up (DynamicUser=yes) has none, and .NET");
            Line("# asks for one in every TLS handshake - without it a node cannot present");
            Line("# a TLS server certificate at all.");
            Line($"Environment=HOME=%S/{name}");
            Line("LimitNOFILE=65536");
            Line();
            Line("# Hardening. Not MemoryDenyWriteExecute=yes: the .NET JIT writes the code");
            Line("# it then runs.");
            Line("DynamicUser=yes");
            Line("ProtectSystem=strict");
            if (writable.Length > 0)
            {
                Line("# Directories outside the state directory the node writes into: made");
                Line("# before the start, and writable by the user systemd makes up for it");
                Line("# (DynamicUser=yes) - by a group it is put in with SupplementaryGroups=.");
                foreach (var path in writable)
                    Line($"ReadWritePaths={Quote(path)}");
            }
            Line("ProtectHome=yes");
            Line("PrivateTmp=yes");
            Line("PrivateDevices=yes");
            Line("NoNewPrivileges=yes");
            Line("ProtectKernelTunables=yes");
            Line("ProtectKernelModules=yes");
            Line("ProtectKernelLogs=yes");
            Line("ProtectControlGroups=yes");
            Line("ProtectClock=yes");
            Line("ProtectHostname=yes");
            Line("RestrictNamespaces=yes");
            Line("RestrictRealtime=yes");
            Line("RestrictSUIDSGID=yes");
            Line("LockPersonality=yes");
            Line("# AF_UNIX for the notification socket and the journal, AF_NETLINK for .NET");
            Line("# asking the kernel about network interfaces.");

            // What the kind always needs, and what it needs for these switches.
            ServiceNeeds[] needs  = [ .. new[] { Usage.ServiceNeeds, MoreNeeds }.OfType<ServiceNeeds>() ];
            var families          = (IEnumerable<String>) [ "AF_INET", "AF_INET6", "AF_UNIX", "AF_NETLINK" ];
            var capabilities      = new List<String>();

            foreach (var need in needs)
            {
                foreach (var line in Comment(need.Why))
                    Line(line);
                families = families.Concat(need.AddressFamilies).Distinct(StringComparer.Ordinal);
            }

            Line($"RestrictAddressFamilies={String.Join(" ", families)}");

            if (privileged.Length > 0)
            {
                Line(privileged.Length == 1
                         ? $"# Port {privileged[0]} is below 1024."
                         : $"# Ports {String.Join(" and ", privileged)} are below 1024.");
                capabilities.Add("CAP_NET_BIND_SERVICE");
            }

            foreach (var need in needs)
                capabilities.AddRange(need.Capabilities.Where(capability => !capabilities.Contains(capability)));

            if (capabilities.Count > 0)
            {
                Line($"AmbientCapabilities={String.Join(" ", capabilities)}");
                Line($"CapabilityBoundingSet={String.Join(" ", capabilities)}");
            }
            else
                Line("CapabilityBoundingSet=");

            Line();
            Line("[Install]");
            Line("WantedBy=multi-user.target");

            return unit.ToString();

        }

        #endregion

        #region (private static) Comment(Text)

        /// <summary>
        /// A text as comment lines of the unit, wrapped at 80 columns.
        /// </summary>
        private static IEnumerable<String> Comment(String Text)
        {

            var line = "#";

            foreach (var word in Text.Split((Char[]) [ ' ', '\r', '\n', '\t' ], StringSplitOptions.RemoveEmptyEntries))
            {

                if (line.Length > 1 && line.Length + 1 + word.Length > 80)
                {
                    yield return line;
                    line = "#";
                }

                line += " " + word;

            }

            if (line.Length > 1)
                yield return line;

        }

        #endregion

        #region (static) SocketOf(Usage, Arguments)

        /// <summary>
        /// The .socket unit of the given node, started with the given command
        /// line: its ports, held by systemd and handed over when it starts the
        /// node (socket activation) - see <see cref="Systemd.SystemdSockets"/>.
        /// </summary>
        /// <remarks>
        /// The ports the command line says - the web interface, SSH and the
        /// redirect to HTTPS - where the node listens: on 127.0.0.1, or on
        /// every address with --any. A port the configuration file says is not
        /// known here; the comment at its top says to add it.
        /// </remarks>
        /// <param name="Usage">What -h shows of the node: its program, its kind and its default port.</param>
        /// <param name="Arguments">The command line the unit starts it with, which --systemd-socket was given beside.</param>
        /// <param name="MoreListens">The sockets of the node's own switches, as lines of the unit - a name server's "ListenDatagram=53" and "ListenStream=53" -, beside the web, SSH and redirect ports every node has.</param>
        public static String SocketOf(NodeUsage             Usage,
                                      NodeArguments         Arguments,
                                      IEnumerable<String>?  MoreListens  = null)
        {

            var webPort  = Arguments.Port ?? Usage.DefaultPort;
            var sshPort  = Arguments.NoSSH ? null : Arguments.SSHPort ?? SSHSettings.DefaultPortFor(webPort);

            if (Arguments.SSHListen is { } sshListen && sshPort is IPPort actualSSHPort)
            {

                var listenText = sshListen is IPvXAddress
                                     ? $"{actualSSHPort}"
                                     : sshListen.ToDotNet() is var dotNet && dotNet.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
                                           ? $"[{dotNet}]:{actualSSHPort}"
                                           : $"{dotNet}:{actualSSHPort}";

                var extra = new List<String> { $"ListenStream={listenText}" };

                if (MoreListens is not null)
                    extra.AddRange(MoreListens);

                if (sshListen is IPvXAddress && !Arguments.AnyAddress)
                    extra.Add("BindIPv6Only=both");

                return SocketOf(Usage,
                                [ webPort, Arguments.RedirectPort ],
                                Arguments.AnyAddress,
                                extra);

            }

            return SocketOf(Usage,
                            [ webPort, sshPort, Arguments.RedirectPort ],
                            Arguments.AnyAddress,
                            MoreListens);

        }

        #endregion

        #region (static) SocketOf(Usage, Ports, AnyAddress, MoreListens = null)

        /// <summary>
        /// The .socket unit of a node with a command line of its own: the given
        /// ports, held by systemd and handed over when it starts the node
        /// (socket activation) - see <see cref="Systemd.SystemdSockets"/>.
        /// </summary>
        /// <remarks>
        /// For a program whose switches are not those of <see cref="NodeArguments"/>
        /// - the energy meter, whose --port is that of Modbus/TLS. A port that is
        /// null - SSH switched off - and one given twice are left out.
        /// </remarks>
        /// <param name="Usage">What -h shows of the node: its program, its kind and its default port.</param>
        /// <param name="Ports">Its ports, in the order the unit says them.</param>
        /// <param name="AnyAddress">Whether the node listens on every address (--any), or on 127.0.0.1.</param>
        /// <param name="MoreListens">More lines of the unit - a port on an address of its own: "ListenStream=192.168.7.20:802" -, after those of the ports.</param>
        public static String SocketOf(NodeUsage              Usage,
                                      IEnumerable<IPPort?>   Ports,
                                      Boolean                AnyAddress,
                                      IEnumerable<String>?   MoreListens  = null)
        {

            var name     = NameOf(Usage);

            var unit     = new StringBuilder();

            void Line(String Text = "")
                => unit.Append(Text).Append('\n');

            String Listen(IPPort Port)
                => AnyAddress
                       ? $"ListenStream={Port}"
                       : $"ListenStream=127.0.0.1:{Port}";

            Line($"# The ports of {Usage.Program} - the {Usage.Kind.Name} - held by systemd, and handed over");
            Line($"# when it starts the {Usage.Kind.Name} (socket activation).");
            Line( "#");
            Line($"#   {Usage.Program} --systemd-socket ... > /etc/systemd/system/{name}.socket");
            Line($"#   {Usage.Program} --systemd-unit   ... > /etc/systemd/system/{name}.service");
            Line( "#   systemctl daemon-reload");
            Line($"#   systemctl enable --now {name}.socket {name}.service");
            Line( "#");
            Line($"# The ports are open before the {Usage.Kind.Name} is, and stay open while it restarts:");
            Line( "# a client that connects meanwhile waits rather than being refused, and the first");
            Line($"# one starts the {Usage.Kind.Name} where it is not running. A port below 1024 wants no");
            Line( "# capability of the service this way.");
            Line( "#");
            Line($"# Each socket is taken by the listener of the {Usage.Kind.Name} on the same port. A port");
            Line( "# of the configuration file - that of a message server, say - goes here as well,");
            Line( "# one ListenStream= each; a socket no listener takes is said in the journal.");
            Line();

            Line("[Unit]");
            Line($"Description=OpenChargingCloud {Usage.Program}: the ports of the {Usage.Kind.Name}");
            Line();

            Line("[Socket]");

            foreach (var port in Ports.OfType<IPPort>().Distinct())
                Line(Listen(port));

            foreach (var listen in (MoreListens ?? []).Distinct(StringComparer.Ordinal))
                Line(listen);

            if (AnyAddress)
                Line("BindIPv6Only=both");

            Line();
            Line("[Install]");
            Line("WantedBy=sockets.target");

            return unit.ToString();

        }

        #endregion

        #region (static) Quote(Argument)

        /// <summary>
        /// A word of ExecStart= as systemd reads it back: in double quotes where
        /// it has a space, a quote or a backslash, and with '%' and '$' doubled,
        /// which systemd would otherwise take for a specifier and a variable.
        /// </summary>
        /// <param name="Argument">A word of the command line.</param>
        public static String Quote(String Argument)
        {

            var escaped = Argument.Replace("%", "%%").
                                   Replace("$", "$$");

            if (escaped.Length > 0 && !escaped.Any(c => Char.IsWhiteSpace(c) || c is '"' or '\'' or '\\' or ';'))
                return escaped;

            return "\"" + escaped.Replace("\\", "\\\\").Replace("\"", "\\\"") + "\"";

        }

        #endregion

    }

}
