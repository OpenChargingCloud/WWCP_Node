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

using System.Diagnostics.CodeAnalysis;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

using cloud.charging.open.protocols.WWCP.Node.Logging;
using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.SecureShell;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.Systemd;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.CommandLine
{

    /// <summary>
    /// What the command line of every kind of node says: where the web
    /// interface listens and what it serves, where the accounts, the
    /// configuration and the log files are, how much of the log the console
    /// shows, and what goes into the certificate store at the start - and,
    /// as it was typed, everything else, which is the kind's to read.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Every kind of node read these switches with a loop of its own, the
    /// same cases in the same words; the certificate store's four were in
    /// five of them, measured from two different places. The words that
    /// explain them are <see cref="NodeUsage"/>'s.
    /// </para>
    /// <para>
    /// A switch this does not know is left for the kind, with the words that
    /// follow it: "--name EV01" arrives in <see cref="Rest"/> as it was typed,
    /// so a kind reads its own switches with the loop it had - and a word
    /// neither knows is the kind's to call unknown.
    /// </para>
    /// </remarks>
    public sealed class NodeArguments
    {

        #region Data

        private readonly List<(CertificateKind Kind, String File)>  imports         = [];
        private readonly List<(String Account, String File)>        sshKeys         = [];
        private readonly List<System.Net.IPNetwork>                 trustedProxies  = [];
        private readonly List<String>                               rest            = [];
        private readonly List<String>                               serviceArgs     = [];

        /// <summary>
        /// What --import-certificate named that is no kind of certificate at
        /// all: said with the kinds of the node where the node is known - see
        /// <see cref="Refused(NodeUsage, TextWriter?, TextWriter?)"/>.
        /// </summary>
        private String? notAKind;

        #endregion

        #region Properties

        /// <summary>
        /// The port of the web interface (--port), or null for the kind's own.
        /// </summary>
        public IPPort?   Port                 { get; private set; }

        /// <summary>
        /// Whether the web interface listens on every address (--any), not only on 127.0.0.1.
        /// </summary>
        public Boolean   AnyAddress           { get; private set; }

        /// <summary>
        /// The directory the web interface is served from (--frontend) instead of the bundle a kind embeds.
        /// </summary>
        public String?   FrontendDirectory    { get; private set; }

        /// <summary>
        /// Where the accounts are (--accounts), or null for below the repository root.
        /// </summary>
        public String?   AccountsPath         { get; private set; }

        /// <summary>
        /// Where the configuration file is (--config), or null for below the repository root.
        /// </summary>
        public String?   ConfigFilePath       { get; private set; }

        /// <summary>
        /// Whether the console shows every entry of the log, down to the debug ones (-v, --verbose).
        /// </summary>
        public Boolean   Verbose              { get; private set; }

        /// <summary>
        /// Whether the console shows only warnings and worse (-q, --quiet).
        /// </summary>
        public Boolean   Quiet                { get; private set; }

        /// <summary>
        /// Whether what the libraries below write with DebugX is left where it is (--no-trace).
        /// </summary>
        public Boolean   NoTrace              { get; private set; }

        /// <summary>
        /// Where the log files go (--log-file), or null for below the repository root.
        /// </summary>
        public String?   LogPath              { get; private set; }

        /// <summary>
        /// Whether no log files are written at all (--no-log-file), whatever --log-file said.
        /// </summary>
        public Boolean   NoLogFile            { get; private set; }

        /// <summary>
        /// Where the certificate store is (--certificates), measured from where the node is
        /// started, as every other path on this command line is - or null for what the
        /// configuration file says.
        /// </summary>
        public String?   CertificatesPath     { get; private set; }

        /// <summary>
        /// What opens a protected PKCS#12 being imported (--certificate-password).
        /// </summary>
        public String?   CertificatePassword  { get; private set; }

        /// <summary>
        /// Whether the store is printed at the start (--list-certificates).
        /// </summary>
        public Boolean   ListCertificates     { get; private set; }

        /// <summary>
        /// Whether a systemd unit for this node is asked for (--systemd-unit):
        /// written instead of starting the node.
        /// </summary>
        public Boolean   WantsSystemdUnit     { get; private set; }

        /// <summary>
        /// Whether the systemd .socket unit for this node is asked for
        /// (--systemd-socket): its ports, written instead of starting the node.
        /// </summary>
        public Boolean   WantsSystemdSocket   { get; private set; }

        /// <summary>
        /// The command line as it was typed, without --systemd-unit and --systemd-socket: what the
        /// unit starts the node with.
        /// </summary>
        public IReadOnlyList<String> ServiceArguments
            => serviceArgs;

        /// <summary>
        /// What goes into the store at the start (--import-certificate kind=file), in the order given.
        /// </summary>
        public IReadOnlyList<(CertificateKind Kind, String File)> CertificateImports
            => imports;

        /// <summary>
        /// Whether the web interface is served over TLS with the store's TLS server identity for "web" (--https).
        /// </summary>
        public Boolean   HTTPS                { get; private set; }

        /// <summary>
        /// The PEM file with the web interface's certificate and its intermediates (--https-cert), measured
        /// from where the node is started - or null.
        /// </summary>
        public String?   HTTPSCertificate     { get; private set; }

        /// <summary>
        /// The PEM file with its private key (--https-key), measured from where the node is started - or null
        /// where the key is in the certificate's file.
        /// </summary>
        public String?   HTTPSKey             { get; private set; }

        /// <summary>
        /// The port of plain HTTP that sends every browser to HTTPS (--redirect-port), or null.
        /// </summary>
        public IPPort?   RedirectPort         { get; private set; }

        /// <summary>
        /// The reverse proxies in front whose word is believed (--trusted-proxy address or network), in the order given.
        /// </summary>
        public IReadOnlyList<System.Net.IPNetwork> TrustedProxies
            => trustedProxies;

        /// <summary>
        /// The port of the SSH server (--ssh-port), or null for twenty thousand above the web interface's.
        /// </summary>
        public IPPort?   SSHPort              { get; private set; }

        /// <summary>
        /// The address the SSH server listens on (--ssh-listen), or null for the web interface's address.
        /// </summary>
        public IPAddress? SSHListen           { get; private set; }

        /// <summary>
        /// Whether the command line is not served over SSH (--no-ssh), whatever the configuration file says.
        /// </summary>
        public Boolean   NoSSH                { get; private set; }

        /// <summary>
        /// The keys accounts are let in with over SSH (--authorize-ssh-key account=file), in the order given.
        /// </summary>
        public IReadOnlyList<(String Account, String File)> SSHKeyAuthorizations
            => sshKeys;

        /// <summary>
        /// Whether the usage was asked for (-h, --help).
        /// </summary>
        public Boolean   WantsHelp            { get; private set; }

        /// <summary>
        /// Why the command line cannot be followed, in the words the console shows; null when it can.
        /// </summary>
        public String?   Problem              { get; private set; }

        /// <summary>
        /// Everything this does not know, as it was typed and in its order: the kind's.
        /// </summary>
        public IReadOnlyList<String> Rest
            => rest;


        /// <summary>
        /// Where the web interface listens: every address with --any, 127.0.0.1 otherwise.
        /// </summary>
        public IPAddress  HTTPHostname
            => AnyAddress
                   ? IPvXAddress.Any
                   : IPv4Address.Localhost;

        /// <summary>
        /// What the switches say about the SSH server, for the node to weigh
        /// against its configuration file: on unless something says otherwise,
        /// because a program of a node serves its command line over SSH.
        /// </summary>
        public SSHSettings SSH
            => new (Enabled:      NoSSH ? false : (SSHPort is not null || SSHListen is not null) ? true : null,
                    Port:         SSHPort,
                    OnByDefault:  true,
                    Authorize:    sshKeys,
                    Listen:       SSHListen);

        /// <summary>
        /// What the switches say about TLS and the proxies in front, for the node
        /// to put over the "web" section of its configuration file - see
        /// <see cref="WebConfiguration.Over"/> - or null where they say nothing.
        /// </summary>
        /// <remarks>
        /// Handed to the node by the kind's program, as <see cref="SSH"/> is: a
        /// kind of node that does not pass it on is told so before it starts -
        /// see <see cref="NodeProgram.ImportCertificates"/> - rather than starting
        /// over plain HTTP with --https on its command line.
        /// </remarks>
        public WebConfiguration? Web

            => HTTPS || HTTPSCertificate is not null || trustedProxies.Count > 0
                   ? new WebConfiguration(
                         TrustedProxies:  trustedProxies.Count > 0 ? trustedProxies : null,
                         TLS:             HTTPS || HTTPSCertificate is not null
                                              ? new WebTLSConfiguration(
                                                    HTTPSCertificate is not null
                                                        ? new WebCertificateSource(HTTPSCertificate, HTTPSKey)
                                                        : WebCertificateSource.Store,
                                                    RedirectPort
                                                )
                                              : null
                     )
                   : null;

        /// <summary>
        /// How much of the log the console shows.
        /// </summary>
        public LogLevel    ConsoleLogLevel
            => Verbose ? LogLevel.Debug
             : Quiet   ? LogLevel.Warning
             :           LogLevel.Info;

        /// <summary>
        /// The web interface from the directory --frontend named, or null for the kind's embedded one.
        /// </summary>
        public IStaticContentSource? Frontend
            => FrontendDirectory is not null
                   ? new FileSystemContentSource(FrontendDirectory)
                   : null;

        #endregion

        #region Constructor(s)

        private NodeArguments()
        { }

        #endregion


        #region (static) Parse(Arguments)

        /// <summary>
        /// Read what every kind of node reads from its command line, and leave
        /// the rest for the kind. Stops at -h or --help, and at the first
        /// switch that cannot be followed - see <see cref="Problem"/>.
        /// </summary>
        /// <param name="Arguments">The command line, as Main was handed it.</param>
        public static NodeArguments Parse(IReadOnlyList<String> Arguments)
        {

            var parsed = new NodeArguments();

            parsed.serviceArgs.AddRange(Arguments.Where(argument => argument is not "--systemd-unit" and not "--systemd-socket"));

            // A unit is written for the machine it is for, rarely the one it is
            // written on, and a path on its command line may not be there yet
            // at all - certbot's certificate handed over with LoadCredential=,
            // in /run/credentials/<unit>.service/ while the service runs and
            // nowhere before: then no file of it is looked at (found by the CSMS).
            var forAUnit = Arguments.Any(argument => argument is "--systemd-unit" or "--systemd-socket");

            for (var i = 0; i < Arguments.Count; i++)
            {
                switch (Arguments[i])
                {

                    case "--port":
                        if (i + 1 < Arguments.Count && UInt16.TryParse(Arguments[i + 1], out var port))
                        {
                            parsed.Port = IPPort.Parse(port);
                            i++;
                        }
                        else
                            return parsed.Refusing("Missing or invalid port number after --port!");
                        break;

                    case "--any":
                        parsed.AnyAddress = true;
                        break;

                    case "--https":
                        parsed.HTTPS = true;
                        break;

                    // Measured from where the node is started, as every other
                    // path on this command line is - and there already: a typo
                    // here would be a node that refuses every connection.
                    case "--https-cert":
                        if (!TryTakeValue(Arguments, ref i, out var httpsCertificate))
                            return parsed.Refusing("Missing PEM file after --https-cert!");
                        parsed.HTTPSCertificate = Path.GetFullPath(httpsCertificate);
                        if (!forAUnit && !File.Exists(parsed.HTTPSCertificate))
                            return parsed.Refusing($"--https-cert: there is no file '{httpsCertificate}'.");
                        break;

                    case "--https-key":
                        if (!TryTakeValue(Arguments, ref i, out var httpsKey))
                            return parsed.Refusing("Missing PEM file after --https-key!");
                        parsed.HTTPSKey = Path.GetFullPath(httpsKey);
                        if (!forAUnit && !File.Exists(parsed.HTTPSKey))
                            return parsed.Refusing($"--https-key: there is no file '{httpsKey}'.");
                        break;

                    case "--redirect-port":
                        if (i + 1 < Arguments.Count && UInt16.TryParse(Arguments[i + 1], out var redirectPort) && redirectPort > 0)
                        {
                            parsed.RedirectPort = IPPort.Parse(redirectPort);
                            i++;
                        }
                        else
                            return parsed.Refusing("Missing or invalid port number after --redirect-port!");
                        break;

                    case "--trusted-proxy":

                        if (!TryTakeValue(Arguments, ref i, out var proxy))
                            return parsed.Refusing("Missing address or network after --trusted-proxy!");

                        if (!WebConfiguration.TryParseNetwork(proxy, out var network))
                            return parsed.Refusing($"--trusted-proxy: '{proxy}' is neither an IP address nor a network such as 10.0.0.0/8 with no bits set past its prefix.");

                        if (!parsed.trustedProxies.Contains(network))
                            parsed.trustedProxies.Add(network);

                        break;

                    case "--ssh-port":
                        if (i + 1 < Arguments.Count && UInt16.TryParse(Arguments[i + 1], out var sshPort) && sshPort > 0)
                        {
                            parsed.SSHPort = IPPort.Parse(sshPort);
                            i++;
                        }
                        else
                            return parsed.Refusing("Missing or invalid port number after --ssh-port!");
                        break;

                    case "--ssh-listen":
                        if (!TryTakeValue(Arguments, ref i, out var sshListenText) ||
                            !SSHConfiguration.TryParseListen(sshListenText, out var sshListen))
                            return parsed.Refusing("Missing or invalid address after --ssh-listen: an IPv4 or IPv6 address, or \"any\"!");
                        parsed.SSHListen = sshListen;
                        break;

                    case "--no-ssh":
                        parsed.NoSSH = true;
                        break;

                    case "--authorize-ssh-key":

                        if (!TryTakeValue(Arguments, ref i, out var authorize))
                            return parsed.Refusing("Missing <account>=<file> after --authorize-ssh-key!");

                        var at = authorize.IndexOf('=');

                        if (at <= 0 || at == authorize.Length - 1)
                            return parsed.Refusing($"--authorize-ssh-key wants <account>=<file>, and '{authorize}' is not that.");

                        if (!AuthorizedKeysStore.IsAccountName(authorize[..at]))
                            return parsed.Refusing($"--authorize-ssh-key: '{authorize[..at]}' cannot be the name of an account.");

                        parsed.sshKeys.Add((authorize[..at], authorize[(at + 1)..]));
                        break;

                    case "--frontend":
                        if (!TryTakeValue(Arguments, ref i, out var frontend))
                            return parsed.Refusing("Missing directory after --frontend!");
                        parsed.FrontendDirectory = frontend;
                        break;

                    case "--accounts":
                        if (!TryTakeValue(Arguments, ref i, out var accounts))
                            return parsed.Refusing("Missing directory after --accounts!");
                        parsed.AccountsPath = accounts;
                        break;

                    case "--config":
                        if (!TryTakeValue(Arguments, ref i, out var config))
                            return parsed.Refusing("Missing file after --config!");
                        parsed.ConfigFilePath = config;
                        break;

                    case "-v":
                    case "--verbose":
                        parsed.Verbose = true;
                        break;

                    case "-q":
                    case "--quiet":
                        parsed.Quiet = true;
                        break;

                    case "--no-trace":
                        parsed.NoTrace = true;
                        break;

                    case "--log-file":
                        if (!TryTakeValue(Arguments, ref i, out var logPath))
                            return parsed.Refusing("Missing directory after --log-file!");
                        parsed.LogPath = logPath;
                        break;

                    case "--no-log-file":
                        parsed.NoLogFile = true;
                        break;

                    // Measured from where the node is started, as every other
                    // path on this command line is. Handed on relative, the
                    // node would measure it from the configuration file, which
                    // is where the file's own certificates.directory is from.
                    case "--certificates":
                        if (!TryTakeValue(Arguments, ref i, out var certificates))
                            return parsed.Refusing("Missing directory after --certificates!");
                        parsed.CertificatesPath = Path.GetFullPath(certificates);
                        break;

                    case "--certificate-password":
                        if (!TryTakeValue(Arguments, ref i, out var password))
                            return parsed.Refusing("Missing password after --certificate-password!");
                        parsed.CertificatePassword = password;
                        break;

                    case "--list-certificates":
                        parsed.ListCertificates = true;
                        break;

                    case "--systemd-unit":
                        parsed.WantsSystemdUnit = true;
                        break;

                    case "--systemd-socket":
                        parsed.WantsSystemdSocket = true;
                        break;

                    // Whether this kind of node keeps that kind of certificate
                    // is the kind's to say, which the command line does not
                    // know yet - see Refused(Usage). Here only whether it is
                    // a kind of certificate at all.
                    case "--import-certificate":

                        if (!TryTakeValue(Arguments, ref i, out var import))
                            return parsed.Refusing("Missing <kind>=<file> after --import-certificate!");

                        var split = import.IndexOf('=');

                        if (split <= 0 || split == import.Length - 1)
                            return parsed.Refusing($"--import-certificate wants <kind>=<file>, and '{import}' is not that.");

                        if (!CertificateKindExtensions.TryParseKind(import[..split], out var kind))
                        {
                            parsed.notAKind = import[..split];
                            return parsed.Refusing($"'{import[..split]}' is not a kind of certificate. " +
                                                   $"Use one of {String.Join(", ", CertificateKindExtensions.All.Select(one => one.AsText()))}.");
                        }

                        parsed.imports.Add((kind, import[(split + 1)..]));
                        break;

                    case "-h":
                    case "--help":
                        parsed.WantsHelp = true;
                        return parsed;

                    default:
                        parsed.rest.Add(Arguments[i]);
                        break;

                }
            }

            if (parsed.Verbose && parsed.Quiet)
                return parsed.Refusing("--verbose and --quiet ask for opposite things!");

            if (!forAUnit && parsed.FrontendDirectory is not null && !Directory.Exists(parsed.FrontendDirectory))
                return parsed.Refusing($"The frontend directory '{parsed.FrontendDirectory}' does not exist!");

            if (parsed.NoSSH && parsed.SSHPort is not null)
                return parsed.Refusing("--no-ssh and --ssh-port ask for opposite things!");

            if (parsed.NoSSH && parsed.SSHListen is not null)
                return parsed.Refusing("--no-ssh and --ssh-listen ask for opposite things!");

            if (parsed.HTTPS && parsed.HTTPSCertificate is not null)
                return parsed.Refusing("--https shows the certificate store's identity and --https-cert the one in a file: give one of them.");

            if (parsed.HTTPSKey is not null && parsed.HTTPSCertificate is null)
                return parsed.Refusing("--https-key is the key of the certificate --https-cert names: give that as well.");

            // A certificate without its key, and no file of the key named: the
            // node started, and refused every connection (found by the gateway).
            if (!forAUnit && parsed.HTTPSCertificate is not null && parsed.HTTPSKey is null && !HoldsPrivateKey(parsed.HTTPSCertificate))
                return parsed.Refusing($"--https-cert: '{parsed.HTTPSCertificate}' holds no private key. Give the file of its key with --https-key.");

            if (parsed.RedirectPort is not null && !parsed.HTTPS && parsed.HTTPSCertificate is null)
                return parsed.Refusing("--redirect-port sends browsers to HTTPS: give it with --https or --https-cert.");

            if (parsed.RedirectPort is not null && parsed.RedirectPort == parsed.Port)
                return parsed.Refusing("--redirect-port and --port name the same port, which cannot be HTTPS and the redirect to it at once.");

            return parsed;

        }

        #endregion

        #region (static) TryTakeValue(Arguments, ref Index, out Value)

        /// <summary>
        /// The word after the switch at the given index, and the index moved
        /// onto it - unless there is none, or the next word is a switch of its
        /// own: "--accounts --verbose" is a directory left out, not one called
        /// "--verbose".
        /// </summary>
        /// <param name="Arguments">The command line.</param>
        /// <param name="Index">Where the switch is, and afterwards where its value was.</param>
        /// <param name="Value">The value.</param>
        public static Boolean TryTakeValue(IReadOnlyList<String>              Arguments,
                                           ref Int32                          Index,
                                           [NotNullWhen(true)] out String?    Value)
        {

            if (Index + 1 < Arguments.Count && !Arguments[Index + 1].StartsWith("--"))
            {
                Value = Arguments[++Index];
                return true;
            }

            Value = null;
            return false;

        }

        #endregion


        #region AccountsPathBelow(Root) / ConfigFilePathBelow(Root) / LogPathBelow(Root)

        /// <summary>
        /// Where the accounts are: what --accounts said, or the node's default below the given root.
        /// </summary>
        /// <param name="Root">The repository root - see <see cref="NodeProgram.RepositoryRoot(String)"/>.</param>
        public String AccountsPathBelow(String Root)

            => AccountsPath ?? Path.Combine(Root, WWCPNode.DefaultAccountsPath);

        /// <summary>
        /// Where the configuration file is: what --config said, or the default below the given root.
        /// </summary>
        /// <param name="Root">The repository root - see <see cref="NodeProgram.RepositoryRoot(String)"/>.</param>
        public String ConfigFilePathBelow(String Root)

            => ConfigFilePath ?? Path.Combine(Root, WWCPConfigFile.DefaultFileName);

        /// <summary>
        /// Where the log files go - on unless it is switched off: a console
        /// nobody was watching kept nothing, and the log a browser shows goes
        /// with the process, so the one place a question about last night can
        /// still be answered from is a file. Null with --no-log-file.
        /// </summary>
        /// <param name="Root">The repository root - see <see cref="NodeProgram.RepositoryRoot(String)"/>.</param>
        public String? LogPathBelow(String Root)

            => LogPathBelow(Root, SystemdEnvironment.Current);

        /// <summary>
        /// Where the log files go: what --log-file said, the logs directory
        /// systemd made for the service (LogsDirectory=, /var/log/&lt;name&gt;),
        /// or the default below the given root. Null with --no-log-file.
        /// </summary>
        /// <param name="Root">The repository root - see <see cref="NodeProgram.RepositoryRoot(String)"/>.</param>
        /// <param name="Systemd">What systemd told this process.</param>
        public String? LogPathBelow(String              Root,
                                    SystemdEnvironment  Systemd)

            => NoLogFile
                   ? null
                   : LogPath ?? Systemd.LogsDirectory ?? Path.Combine(Root, WWCPNode.DefaultLogPath);

        #endregion

        #region Refused(Usage, Out = null, Error = null)

        /// <summary>
        /// What Main returns when this command line is not to be run: 0 after
        /// the usage for -h, 2 after the problem for a switch that cannot be
        /// followed, for a certificate of a kind the node does not keep, or for
        /// one in a file that is not there or would not go in; null when it is
        /// to be run.
        /// </summary>
        /// <remarks>
        /// <para>
        /// A kind the node does not keep is said here, before the node is made,
        /// in the node's words and with its kinds. Said once the node was made,
        /// it came after nine lines of log and a mobility operator's root the
        /// EMSP had made meanwhile, and named all eleven kinds there are before
        /// that (found by the hub, the EMSP, the gateway and the CSMS). So is a
        /// file that is not there, which had left a certificate store and a log
        /// with the signing key of the log book behind (found by the hub) - and
        /// a file that is there and would not go in, being no certificate, one
        /// whose password was not given, or one without the key its kind needs:
        /// those left the store, the log with its key and an empty directory of
        /// accounts behind (found by the charging station and the hub). What
        /// only the store can say - a certificate it has already as another
        /// kind - is said once it is there.
        /// </para>
        /// <para>
        /// Each is said in lines of <see cref="NodeUsage.Width"/> columns: a
        /// certificate refused was one line of 355 (found by the hub).
        /// </para>
        /// </remarks>
        /// <param name="Usage">What -h shows, with the kinds of certificate the node keeps.</param>
        /// <param name="Out">Where the usage goes; the console by default.</param>
        /// <param name="Error">Where the problem goes; the console's error stream by default.</param>
        /// <param name="MorePorts">The ports of the node's own switches, for the unit --systemd-unit writes: a download server's --download-port.</param>
        /// <param name="MoreDirectories">The directories of the node's own switches it writes into, for the unit --systemd-unit writes: a log server's --uploads.</param>
        /// <param name="MoreListens">The sockets of the node's own switches, for the .socket unit --systemd-socket writes, as its lines: a name server's "ListenDatagram=53".</param>
        /// <param name="MoreNeeds">What the node needs for its own switches, for the unit --systemd-unit writes: a charging station's AF_PACKET and CAP_NET_RAW for --v2g.</param>
        public Int32? Refused(NodeUsage               Usage,
                              TextWriter?             Out              = null,
                              TextWriter?             Error            = null,
                              IEnumerable<IPPort?>?   MorePorts        = null,
                              IEnumerable<String?>?   MoreDirectories  = null,
                              IEnumerable<String>?    MoreListens      = null,
                              ServiceNeeds?           MoreNeeds        = null)
        {

            if (WantsHelp)
            {
                Usage.WriteTo(Out ?? Console.Out);
                return 0;
            }

            Error ??= Console.Error;

            if (Problem is not null)
            {
                NodeProgram.Say(Error, notAKind is not null
                                           ? NotKeptBy(Usage, notAKind)
                                           : Problem);
                return 2;
            }

            // Before the files are looked at: those named here are files on
            // the machine the unit is for, which is rarely the one it is
            // written on.
            if (WantsSystemdUnit)
            {
                (Out ?? Console.Out).Write(SystemdUnit.Of(Usage, this, MorePorts: MorePorts, MoreDirectories: MoreDirectories, MoreNeeds: MoreNeeds));
                return 0;
            }

            if (WantsSystemdSocket)
            {
                (Out ?? Console.Out).Write(SystemdUnit.SocketOf(Usage, this, MoreListens));
                return 0;
            }

            var password = CertificatePassword ?? Environment.GetEnvironmentVariable(NodeProgram.CertificatePasswordVariable(Usage.Kind));

            foreach (var (kind, file) in imports)
            {

                // With --https, the store keeps TLS server identities, whatever
                // kinds the node keeps otherwise - see WWCPNode.cs. Where only the
                // file asks for them, that is not known yet (found by the gateway).
                if (!Usage.CertificateKinds.Contains(kind) &&
                    !(kind == CertificateKind.TLSServerIdentity && HTTPS && Usage.CertificateKinds.Count > 0))
                {
                    NodeProgram.Say(Error, NotKeptBy(Usage, kind.AsText()));
                    return 2;
                }

                if (!File.Exists(file))
                {
                    NodeProgram.Say(Error, NoFile(file));
                    return 2;
                }

                Byte[] content;

                try
                {
                    content = File.ReadAllBytes(file);
                }
                catch (Exception problem)
                {
                    NodeProgram.Say(Error, NotRead(file, problem));
                    return 2;
                }

                if (!CertificateStore.CouldImport(content, kind, password, out var refused, out var passwordWanted))
                {
                    NodeProgram.Say(Error, passwordWanted
                                               ? $"{NotImported(file, kind, refused)} {GiveThePassword(Usage.Kind)}"
                                               : NotImported(file, kind, refused));
                    return 2;
                }

            }

            foreach (var (_, file) in sshKeys)
            {

                if (!AuthorizedKeysStore.TryReadFile(file, out _, out var refused))
                {
                    NodeProgram.Say(Error, $"--authorize-ssh-key: {refused}");
                    return 2;
                }

            }

            return null;

        }

        #endregion

        #region (internal static) NoFile(File) / NotRead(File, Problem) / NotImported(File, Kind, Refused)

        /// <summary>
        /// A file to import that is not there.
        /// </summary>
        internal static String NoFile(String File)

            => $"--import-certificate: there is no file '{File}'.";

        /// <summary>
        /// A file to import that is there and could not be read.
        /// </summary>
        internal static String NotRead(String     File,
                                       Exception  Problem)

            => $"--import-certificate: '{File}' could not be read: {Problem.Message}";

        /// <summary>
        /// A file to import that was read and would not go in as the kind it
        /// was given as - in the word the command line gave it.
        /// </summary>
        internal static String NotImported(String           File,
                                           CertificateKind  Kind,
                                           String           Refused)

            => $"--import-certificate: {File} could not be imported as {Kind.AsText()}: {Refused}";

        #endregion

        #region (internal static) GiveThePassword(Kind)

        /// <summary>
        /// Where the password goes that a file to import opens only with: the
        /// store can say that one is wanted, and only the command line where it
        /// goes (found by the EMSP).
        /// </summary>
        /// <param name="Kind">The kind of node, whose product names the variable.</param>
        internal static String GiveThePassword(NodeKind Kind)

            => $"Give the password with --certificate-password, or in {NodeProgram.CertificatePasswordVariable(Kind)}.";

        #endregion

        #region (private static) NotKeptBy(Usage, Kind)

        /// <summary>
        /// A kind of certificate the node does not keep, said with the ones it does;
        /// for a TLS server identity, when it would keep one.
        /// </summary>
        private static String NotKeptBy(NodeUsage  Usage,
                                        String     Kind)

            => $"'{Kind}' is not a kind of certificate this {Usage.Kind.Name} keeps. " +
               (Usage.CertificateKinds.Count > 0
                    ? $"Use one of {String.Join(", ", Usage.CertificateKinds.Select(kind => kind.AsText()))}." +
                      (Kind == CertificateKind.TLSServerIdentity.AsText()
                           ? " With --https, it keeps the web interface's as well; where the configuration file asks for it, " +
                             "put it in on the Server identities page."
                           : "")
                    : "It keeps none.");

        #endregion

        #region (private static) HoldsPrivateKey(File)

        /// <summary>
        /// Whether the given PEM file holds a private key beside its certificates;
        /// one that cannot be read is left to the node, which says why.
        /// </summary>
        private static Boolean HoldsPrivateKey(String File)
        {
            try
            {
                return System.IO.File.ReadAllText(File).Contains("PRIVATE KEY-----", StringComparison.Ordinal);
            }
            catch
            {
                return true;
            }
        }

        #endregion

        #region Unknown(Argument, Usage, Out = null, Error = null)

        /// <summary>
        /// What Main returns for a word neither the node nor the kind knows:
        /// 2, after saying which, and the usage.
        /// </summary>
        /// <param name="Argument">The word.</param>
        /// <param name="Usage">What is shown after it.</param>
        /// <param name="Out">Where the usage goes; the console by default.</param>
        /// <param name="Error">Where the word goes; the console's error stream by default.</param>
        public static Int32 Unknown(String       Argument,
                                    NodeUsage    Usage,
                                    TextWriter?  Out    = null,
                                    TextWriter?  Error  = null)
        {

            (Error ?? Console.Error).WriteLine($"Unknown argument '{Argument}'!");
            Usage.WriteTo(Out ?? Console.Out);

            return 2;

        }

        #endregion

        #region RefuseTheRest(Usage, Out = null, Error = null)

        /// <summary>
        /// For a kind with no switches of its own: 2, and the first word of
        /// <see cref="Rest"/> called unknown, where there is any; null otherwise.
        /// </summary>
        /// <param name="Usage">What is shown after the word.</param>
        /// <param name="Out">Where the usage goes; the console by default.</param>
        /// <param name="Error">Where the word goes; the console's error stream by default.</param>
        public Int32? RefuseTheRest(NodeUsage    Usage,
                                    TextWriter?  Out    = null,
                                    TextWriter?  Error  = null)

            => rest.Count > 0
                   ? Unknown(rest[0], Usage, Out, Error)
                   : null;

        #endregion


        #region (private) Refusing(Problem)

        private NodeArguments Refusing(String Problem)
        {
            this.Problem = Problem;
            return this;
        }

        #endregion

    }

}
