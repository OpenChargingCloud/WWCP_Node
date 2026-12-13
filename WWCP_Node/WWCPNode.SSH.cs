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
using System.Net.Sockets;

using org.GraphDefined.Vanaheimr.CLI;
using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Server;

using cloud.charging.open.protocols.WWCP.Node.Logging;
using cloud.charging.open.protocols.WWCP.Node.CommandLine;
using cloud.charging.open.protocols.WWCP.Node.SecureShell;
using cloud.charging.open.protocols.WWCP.Node.Configuration;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// The node's command line over SSH: what somebody signed in with PuTTY or
    /// ssh gets - and, where the configuration file says so, the node's own
    /// files over SFTP (see WWCPNode.Sftp.cs). Nothing else: no shell of the
    /// machine, none of its files, no tunnels.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Hermod's SSH server, on the address the web interface listens on - the
    /// loopback unless --any says every address - and on a port of its own,
    /// twenty thousand above the web interface's unless something says
    /// otherwise: the vehicle's is 22347.
    /// </para>
    /// <para>
    /// Whoever signs in is an account of the node, under its name, with one of
    /// its keys - kept with the account in the HTTPExt API, where the sshKeys
    /// command and the routes below /ext add and remove them - and may do there
    /// what its roles let it do on the web interface. A node none of whose
    /// accounts has a key yet listens, and lets nobody in.
    /// </para>
    /// <para>
    /// The node presents itself with a host key of its own, made at the first
    /// start that serves SSH and kept beside the configuration file: what PuTTY
    /// shows the first time it connects, and what the banner says to compare
    /// it with. Losing it is not repaired by making another one quietly: a
    /// node with a new key is, to every client that knew the old one, a
    /// machine pretending to be this node.
    /// </para>
    /// </remarks>
    public partial class WWCPNode
    {

        #region Data

        /// <summary>
        /// Where the host key is kept, beside the configuration file.
        /// </summary>
        public const String  DefaultSSHDirectory     = "ssh";

        /// <summary>
        /// What the host key's file is called.
        /// </summary>
        public const String  SSHHostKeyFileName      = "ssh_host_ed25519_key";

        /// <summary>
        /// How long somebody has to sign in once connected.
        /// </summary>
        public static readonly TimeSpan  SSHLoginGraceTime  = TimeSpan.FromSeconds(30);

        /// <summary>
        /// How often a session over SSH is asked again whether what let it in
        /// still lets it in - besides before every command that needs a role,
        /// which is asked at once. What is cut by this is a session typing
        /// nothing, and the log it is shown.
        /// </summary>
        public TimeSpan  SSHSessionRecheckEvery { get; set; } = TimeSpan.FromSeconds(5);

        private          SshServer?         sshServer;

        /// <summary>
        /// Who may sign in, and asked again of every session - see
        /// <see cref="NodeSSHAuthenticator.WhyNoLongerIn(SshSessionInfo)"/>.
        /// </summary>
        private          NodeSSHAuthenticator?  sshAuthenticator;

        /// <summary>
        /// Each open session's check of whether it may go on, which ends it where
        /// it may not, by connection.
        /// </summary>
        private readonly ConcurrentDictionary<String, Func<String?>>  sshSessionRechecks  = new ();

        private readonly IPAddress         listenAddress;

        /// <summary>
        /// The address this node listens on - its web interface, its SSH
        /// server - for a server a kind of node starts beside them.
        /// </summary>
        protected IPAddress ListenAddress
            => listenAddress;
        private readonly SSHSettings?       sshSettings;

        /// <summary>
        /// The "ssh" section of the configuration file as it stands - read at
        /// the start, and as the SSH server page saved it since.
        /// </summary>
        private          SSHConfiguration?  sshFile;

        /// <summary>
        /// The web interface's port, which the SSH server's default port is
        /// counted from.
        /// </summary>
        private          IPPort             sshWebInterfacePort;

        /// <summary>
        /// The fingerprint of the key each connection authenticated with, by
        /// connection, until the sign-in is said - the audit events name one
        /// and then the other.
        /// </summary>
        private readonly ConcurrentDictionary<String, String>  sshSignInKeys  = new ();

        /// <summary>
        /// The sign-ins that failed on each connection so far, until the
        /// connection is let in, given up on, or gone - and said then, in one
        /// line. One line for every key and password a client tries is a log
        /// that whoever knocks at the port gets to fill.
        /// </summary>
        private readonly ConcurrentDictionary<String, SSHSignInFailures>  sshSignInFailures  = new ();

        /// <summary>
        /// The sign-ins that failed on one connection: as whom the last one
        /// was, how many there were, and with which methods.
        /// </summary>
        private sealed record SSHSignInFailures(User_Id                Username,
                                                Int32                  Attempts,
                                                IReadOnlyList<String>  Methods)
        {

            public SSHSignInFailures And(AuthMethodFailedEvent Failed)

                => new (Failed.Username,
                        Attempts + 1,
                        Methods.Contains(Failed.Method) ? Methods : [.. Methods, Failed.Method]);

        }

        #endregion

        #region Properties

        /// <summary>
        /// Whether the command line is served over SSH.
        /// </summary>
        public Boolean              SSHEnabled              { get; private set; }

        /// <summary>
        /// The port the SSH server listens on, where it does.
        /// </summary>
        public IPPort?              SSHPort                 { get; private set; }

        /// <summary>
        /// The address the SSH server listens on: what --ssh-listen or
        /// ssh.listen says, or the web interface's address otherwise.
        /// </summary>
        public IPAddress            SSHListenAddress        { get; private set; } = IPv4Address.Localhost;

        /// <summary>
        /// Whether an account's password opens it as well as its keys.
        /// </summary>
        public Boolean              SSHPasswords            { get; private set; }

        /// <summary>
        /// Whether a client must signal strict KEX - the protection against
        /// Terrapin (CVE-2023-48795), which OpenSSH has since 9.6 and PuTTY
        /// since 0.80 - or is turned away before it signs in. Yes unless the
        /// file's ssh.strictKex says no.
        /// </summary>
        public Boolean              SSHStrictKex            { get; private set; } = true;

        /// <summary>
        /// Where the host key is kept: beside the configuration file.
        /// </summary>
        public String               SSHHostKeyPath
            => Beside(ConfigFile.Path, Path.Combine(DefaultSSHDirectory, SSHHostKeyFileName));

        /// <summary>
        /// The host key's type and SHA-256 fingerprint - "ssh-ed25519
        /// SHA256:..." - as PuTTY shows them the first time; null until the SSH
        /// server has started.
        /// </summary>
        public String?              SSHHostKey              { get; private set; }

        /// <summary>
        /// The SSH key made up for the first account at a first start, its
        /// private key to be shown once, as the password is - or null: when
        /// accounts were there already, when SSH is off, and when the command
        /// line brought a key for that account, which is the way recommended
        /// for a first start.
        /// </summary>
        /// <remarks>
        /// Set by <see cref="Start"/>, as <see cref="GeneratedPassword"/> is.
        /// </remarks>
        public GeneratedSSHKey?     GeneratedSSHKey         { get; private set; }

        /// <summary>
        /// Where the SSH server is reached, "ssh://127.0.0.1:22347"; null where
        /// there is none.
        /// </summary>
        public String?              SSHURL
            => SSHEnabled && SSHPort is IPPort port
                   ? $"ssh://{(SSHListenAddress.IsIPv6 && !SSHListenAddress.IsIPv4 ? $"[{SSHListenAddress}]" : SSHListenAddress.ToString())}:{port}"
                   : null;

        /// <summary>
        /// How many SSH connections are open now.
        /// </summary>
        public Int32                SSHConnections
            => sshServer?.ConnectionCount ?? 0;

        #endregion


        #region (private) ResolveSSH(Settings, File, WebInterfacePort)

        /// <summary>
        /// Whether, where and how the command line is served over SSH: a switch,
        /// then the file, then the program's default - see <see cref="SSHSettings"/>.
        /// </summary>
        private void ResolveSSH(SSHSettings?       Settings,
                                SSHConfiguration?  File,
                                IPPort             WebInterfacePort)
        {

            sshFile              = File;
            sshWebInterfacePort  = WebInterfacePort;

            // The hosts this node keeps an SSH connection to, as a client:
            // nothing is connected before something needs it.
            ApplyConfiguredSSHPeers(File?.Peers);

            (SSHEnabled, SSHPort, SSHListenAddress, SSHPasswords, SSHStrictKex) = EffectiveSSH(Settings, File, WebInterfacePort, listenAddress);

            if (SSHEnabled && SSHPort is null)
            {

                SSHEnabled = false;

                Log.Warning($"The command line is not served over SSH: the web interface's port {WebInterfacePort} plus {SSHSettings.DefaultPortOffset} " +
                             "is no port. Give the SSH server one with --ssh-port, or the configuration file's ssh.port.",
                            "ssh");

            }

        }

        #endregion

        #region (private static) EffectiveSSH(Settings, File, WebInterfacePort)

        /// <summary>
        /// Whether the SSH server runs, on which port, whether passwords open it,
        /// and whether a client must signal strict KEX: a switch, then the file,
        /// then the program's default.
        /// </summary>
        private static (Boolean Enabled, IPPort? Port, IPAddress Listen, Boolean Passwords, Boolean StrictKex) EffectiveSSH(SSHSettings?       Settings,
                                                                                                                            SSHConfiguration?  File,
                                                                                                                            IPPort             WebInterfacePort,
                                                                                                                            IPAddress          DefaultListen)

            => (Settings?.Enabled ?? File?.Enabled ?? Settings?.OnByDefault == true,
                Settings?.Port    ?? File?.Port    ?? SSHSettings.DefaultPortFor(WebInterfacePort),
                Settings?.Listen  ?? File?.Listen  ?? DefaultListen,
                File?.Passwords   ?? false,
                File?.StrictKex   ?? true);

        #endregion

        #region (private) AuthorizeSSHKeys(Authorize)

        /// <summary>
        /// Let in over SSH whom the program named, with the keys in the files it
        /// named - kept with the account, with the command line as who let them
        /// in - and stop the start where an account is not this node's, or a
        /// file holds no key, rather than start with somebody locked out who was
        /// meant to be let in.
        /// </summary>
        private async Task AuthorizeSSHKeys(IReadOnlyList<(String Account, String File)>? Authorize)
        {

            foreach (var (account, file) in Authorize ?? [])
            {

                if (User_Id.TryParse(account) is not User_Id login || !ExtAPI.TryGetUser(login, out var user) || user is null)
                    throw new InvalidOperationException(
                              $"--authorize-ssh-key: this {Kind.Name} has no account '{account}'. Its accounts are " +
                              $"{String.Join(", ", ExtAPI.Users.Select(user => user.Id.ToString()).Order(StringComparer.Ordinal))}."
                          );

                if (!AuthorizedKeysStore.TryReadFile(file, out var text, out var refused) ||
                    !AuthorizedKeysStore.TryRead(text, out var lines, out refused))
                    throw new InvalidOperationException($"--authorize-ssh-key: {refused}");

                foreach (var line in lines)
                {

                    var added = await ExtAPI.AddSSHKey(user,
                                                       line,
                                                       Label:      $"--authorize-ssh-key {Path.GetFileName(file)}",
                                                       CreatedBy:  "the command line");

                    switch (added.Outcome)
                    {

                        case AddSSHKeyOutcome.Added:
                            Log.Notice($"The command line let '{account}' in over SSH with the key {added.SSHKey!.Fingerprint}.", "ssh", "auth", "security");
                            break;

                        case AddSSHKeyOutcome.AlreadyThere:
                            Log.Info($"'{account}' had the key {added.SSHKey!.Fingerprint} in '{file}' already.", "ssh", "auth");
                            break;

                        default:
                            throw new InvalidOperationException($"--authorize-ssh-key: '{file}': {added.Reason}");

                    }

                }

            }

        }

        #endregion

        #region (private) GiveTheFirstAccountAKey()

        /// <summary>
        /// At a first start with SSH on, and no key the command line brought for
        /// the first account: an Ed25519 key pair made up for it, its public key
        /// let in, its private key kept in memory for the banner to show once.
        /// </summary>
        /// <remarks>
        /// <para>
        /// Without it nobody could sign in over SSH after a first start: SSH
        /// takes keys, passwords only where the configuration file says so, and
        /// the account the start made up has no key. Its password is shown once
        /// on the console, and this key is shown there too: whoever reads that
        /// console has the password already.
        /// </para>
        /// <para>
        /// The way recommended for a first start is still to bring one's own
        /// key - --authorize-ssh-key root=&lt;file.pub&gt; - so that the private key
        /// never leaves the machine it was made on and no console ever shows
        /// it. Where the command line did, no key is made up here; nor where the
        /// account had a key already.
        /// </para>
        /// </remarks>
        private async Task GiveTheFirstAccountAKey()
        {

            if (GeneratedPassword is null || !SSHEnabled ||
                !ExtAPI.TryGetUser(DefaultAdminUser, out var admin) || admin is null ||
                ExtAPI.GetSSHKeys(admin.Id).Count > 0)
                return;

            var key      = SshKeyGenerator.Generate("ssh-ed25519");
            var comment  = $"{DefaultAdminUser}@{Kind.Tag}-first-start";

            var added    = await ExtAPI.AddSSHKey(admin,
                                                  SshPublicKey.FromHostKey(key, comment).ToAuthorizedKeyLine(),
                                                  Label:      "made up at the first start",
                                                  CreatedBy:  "the first start");

            if (!added.IsAdded)
                throw new InvalidOperationException($"The SSH key made up for '{DefaultAdminUser}' at the first start could not be let in: {added.Reason ?? added.Outcome.ToString()}");

            GeneratedSSHKey = new GeneratedSSHKey(DefaultAdminUser, added.SSHKey!.Fingerprint, OpenSshPrivateKey.Format(key, comment));

            Log.Notice($"No SSH key was given for '{DefaultAdminUser}', so one was made up at the first start and let in: {added.SSHKey.Fingerprint}. " +
                        "Its private key is shown once, on the console - under systemd written to first-start.txt in the state directory instead, never to the journal - and kept nowhere else.",
                       "ssh", "auth", "security");

        }

        #endregion

        #region AccountsWithSSHKeys()

        /// <summary>
        /// The accounts that have at least one SSH key, by name.
        /// </summary>
        public IReadOnlyList<String> AccountsWithSSHKeys()

            => [.. ExtAPI.Users.
                       Where (user => ExtAPI.GetSSHKeys(user.Id).Count > 0).
                       Select(user => user.Id.ToString()).
                       Order (StringComparer.Ordinal)];

        #endregion

        #region AuthorizeSSHKey(Account, Line, CreatedBy = null)

        /// <summary>
        /// Let the given account in over SSH with the key of the given
        /// authorized_keys line - kept with the account, as the sshKeys command
        /// and --authorize-ssh-key keep it.
        /// </summary>
        /// <param name="Account">The account, by name.</param>
        /// <param name="Line">One line, as an authorized_keys file holds it.</param>
        /// <param name="CreatedBy">Who lets the key in, as the database of the accounts writes it down.</param>
        public Task<AddSSHKeyResult> AuthorizeSSHKey(User_Id  Login,
                                                     String   Line,
                                                     String?  CreatedBy = null)

            => ExtAPI.TryGetUser(Login, out var user) && user is not null
                   ? ExtAPI.AddSSHKey(user, Line, CreatedBy: CreatedBy)
                   : Task.FromResult(new AddSSHKeyResult(AddSSHKeyOutcome.UnknownUser, null, $"This {Kind.Name} has no account '{Login}'."));

        #endregion

        #region (private) StartSSH()

        /// <summary>
        /// Start the SSH server, with the host key of this node - made now if
        /// there is none yet.
        /// </summary>
        private async Task StartSSH()
        {

            if (!SSHEnabled || SSHPort is not IPPort port)
                return;

            sshServer = await StartedSSHServer(SSHListenAddress, port, SSHPasswords, SSHStrictKex, sshFile);

            var accounts = AccountsWithSSHKeys();

            Log.Notice($"The command line is served over SSH on {SSHURL}, host key {SSHHostKey}; " +
                       (accounts.Count == 0
                            ? $"no account has a key yet, so nobody can sign in."
                            : $"{accounts.Count} account(s) can sign in with a key: {String.Join(", ", accounts)}.") +
                       (SSHPasswords ? " Passwords open it as well." : "") +
                       (SSHStrictKex ? "" : " A client without strict KEX is let in (ssh.strictKex), which Terrapin can attack.") +
                       (SFTPEnabled
                            ? $" SFTP is served as well: {String.Join(", ", sftpAreasInEffect.Select(area => $"/{area.Path}"))}."
                            : " SFTP is not (ssh.sftp).") +
                       (SSHSubsystems.Count > 0
                            ? $" Subsystems: {String.Join(", ", SSHSubsystems.Select(subsystem => $"{subsystem.Label} ({subsystem.Name})"))}."
                            : ""),
                       "ssh");

            WarnOfSSHClashesAtTheStart();

        }

        #endregion

        #region (private) StartedSSHServer(Port, Passwords, File)

        /// <summary>
        /// An SSH server of this node on the given port, listening - with the
        /// host key of this node, made now if there is none yet, and the limits
        /// the given "ssh" section says.
        /// </summary>
        /// <exception cref="PortUnavailableException">Where the port is taken.</exception>
        private async Task<SshServer> StartedSSHServer(IPAddress          Listen,
                                                       IPPort             Port,
                                                       Boolean            Passwords,
                                                       Boolean            StrictKex,
                                                       SSHConfiguration?  File)
        {

            var hostKey = await LoadOrCreateSSHHostKey();
            var limits  = SSHServerLimits(File);

            SSHHostKey  = $"{hostKey.AlgorithmNames[0]} {SshFingerprint.Sha256(hostKey.PublicKeyBlob)}";

            sshAuthenticator = new NodeSSHAuthenticator(this, Passwords);

            var server  = new SshServer(new SshServerOptions {
                              HostKeys             = [ hostKey ],
                              Authenticator        = sshAuthenticator,
                              AuthorizeSession     = AuthorizeSSHSession,
                              ShellHandler         = ServeShellAsync,
                              SftpSessions         = SftpSessionFor,
                              Subsystems           = SubsystemFor,
                              Destinations         = SSHDestinationFor,
                              AuditSink            = new DelegateAuditSink(Audited),
                              RequireStrictKex     = StrictKex,
                              ShutdownGracePeriod  = TimeSpan.FromSeconds(3),
                              Limits               = limits
                          });

            RememberSSHServerLimits(server, limits);

            try
            {
                // The socket of its port, where systemd handed one over.
                if (HandedOverSocketFor(Port, "The SSH server") is Socket handedOver)
                    await server.StartAsync(handedOver);

                else
                    await server.StartAsync(new IPSocket(Listen, Port));
            }
            catch (SocketException problem)
            {
                await server.DisposeAsync();
                throw new PortUnavailableException(Port, problem, NodePort.SSH);
            }

            return server;

        }

        #endregion

        #region (private) StopSSH()

        /// <summary>
        /// Stop the SSH server: every session is told and given a moment to say
        /// goodbye, then its connection ends.
        /// </summary>
        private async Task StopSSH()
        {

            var server = Interlocked.Exchange(ref sshServer, null);

            if (server is not null)
                await server.DisposeAsync();

        }

        #endregion

        #region (private) LoadOrCreateSSHHostKey()

        /// <summary>
        /// The host key of this node: read where it is, made where there is none.
        /// </summary>
        /// <remarks>
        /// One that is there and cannot be read stops the start, as a
        /// configuration file that cannot be read does. Making a new one
        /// instead would be a new identity, which every client that knew the
        /// old one rightly takes for an impostor.
        /// </remarks>
        private async Task<ISshHostKey> LoadOrCreateSSHHostKey()
        {

            var path = SSHHostKeyPath;

            // The private host key: whoever can read it can pass for this node.
            // Its directory is its owner's alone - at every start, so that one
            // an older version left open is taken back.
            OwnerOnly.Directory(Path.GetDirectoryName(path)!, problem => Log.Warning(problem, Kind.Tag, "ssh", "security"));

            if (File.Exists(path))
            {
                try
                {
                    return SshKeyGenerator.LoadPrivateKey(await File.ReadAllTextAsync(path)).Key;
                }
                catch (Exception problem)
                {
                    throw new InvalidOperationException(
                              $"The SSH host key in '{path}' could not be read: {problem.Message} " +
                              $"Repair it, or remove it for a new one - which every client that knows this {Kind.Name} will take for another machine.",
                              problem
                          );
                }
            }

            var key = SshHostKey.GenerateEd25519();

            await SshKeyGenerator.WriteKeyPairAsync(key, path, Comment: $"{Kind.Tag}@{Environment.MachineName}");

            Log.Metrological(LogLevel.Notice,
                             $"A host key was made for this {Kind.Name}'s SSH server: {key.AlgorithmNames[0]} {SshFingerprint.Sha256(key.PublicKeyBlob)}, " +
                             $"kept in '{path}'.",
                             Kind.Tag, "ssh", "security");

            return key;

        }

        #endregion

        #region CommandLines

        /// <summary>
        /// Makes the command line a session over SSH gets: the kind's own, with
        /// its own commands, where the kind sets one; the node's otherwise.
        /// </summary>
        /// <remarks>
        /// The kind's to say, because what a kind of node can be told is the
        /// kind's and not the program's that runs it: the CSMS, the charging
        /// station, the local controller and the vehicle set their own in
        /// their constructors - the vehicle's "discover" is in EV, not in
        /// EVCLI - so that a test or another program that runs one gets the
        /// same commands. A program with commands of its own sets another
        /// after that. Set before the node starts.
        /// </remarks>
        public Func<ICLITerminal, CLICaller, NodeCLI>?  CommandLines  { get; set; }

        #endregion

        #region SSHSessions / CommandLineSessions

        /// <summary>
        /// One session over SSH: who, from where, with which key, since when -
        /// and at what: the command line, SFTP, or a subsystem a kind serves.
        /// </summary>
        /// <param name="Id">The session's id: its connection's at the command line, and a number after it for SFTP and a subsystem.</param>
        /// <param name="Account">The account - or the login of a kind of node, see <paramref name="Principal"/>.</param>
        /// <param name="From">Where from.</param>
        /// <param name="Key">The fingerprint of the key it signed in with, if one.</param>
        /// <param name="Since">When the session began.</param>
        /// <param name="Kind">At what: <see cref="CommandLine"/>, <see cref="SFTP"/> or <see cref="Subsystem"/>.</param>
        /// <param name="Principal">What signed in: "account", or what a kind lets in besides ("station").</param>
        /// <param name="SubsystemName">The subsystem, where it is one: "ocpp@open.charging.cloud".</param>
        /// <param name="Label">What the subsystem is called, where it is one: "OCPP".</param>
        public sealed record SSHSession(String          Id,
                                        User_Id         Account,
                                        String          From,
                                        String?         Key,
                                        DateTimeOffset  Since,
                                        String          Kind           = SSHSession.CommandLine,
                                        String          Principal      = SSHPrincipal.Account,
                                        String?         SubsystemName  = null,
                                        String?         Label          = null)
        {

            /// <summary>
            /// A session at the command line.
            /// </summary>
            public const String CommandLine  = "cli";

            /// <summary>
            /// A session of SFTP.
            /// </summary>
            public const String SFTP         = "sftp";

            /// <summary>
            /// A session of a subsystem a kind of node serves - see <see cref="SSHSubsystem"/>.
            /// </summary>
            public const String Subsystem    = "subsystem";

            /// <summary>
            /// Who it is, as who and the log write it: "root", or "cs001 (station)".
            /// </summary>
            public String Who
                => Principal == SSHPrincipal.Account
                       ? Account.ToString()
                       : $"{Account} ({Principal})";

            /// <summary>
            /// At what, as somebody says it: "the command line", "SFTP", "OCPP".
            /// </summary>
            public String What
                => Kind switch {
                       SFTP       => "SFTP",
                       Subsystem  => Label ?? SubsystemName ?? "a subsystem",
                       _          => "the command line"
                   };

        }

        private readonly ConcurrentDictionary<String, SSHSession>  sshSessions = new ();

        /// <summary>
        /// The sessions over SSH, open now - at the command line and of SFTP -
        /// the oldest first.
        /// </summary>
        public IReadOnlyList<SSHSession>  SSHSessions
            => [.. sshSessions.Values.OrderBy(session => session.Since)];

        /// <summary>
        /// The command line's sessions over SSH, open now, the oldest first.
        /// </summary>
        public IReadOnlyList<SSHSession>  CommandLineSessions
            => [.. SSHSessions.Where(session => session.Kind == SSHSession.CommandLine)];

        #endregion

        #region RecheckSSHSession(Session)

        /// <summary>
        /// Ask the given session again whether what let it in still lets it in,
        /// and end it where not: why it ends, or null where it goes on.
        /// </summary>
        /// <param name="Session">The session, as it signed in.</param>
        public String? RecheckSSHSession(SshSessionInfo Session)

            => sshSessionRechecks.TryGetValue(Session.ConnectionId, out var recheck)
                   ? recheck()
                   : sshAuthenticator?.WhyNoLongerIn(Session);

        #endregion

        #region MayReadTheLog(User)

        /// <summary>
        /// Whether the given account may read this node's log - as its Logs page
        /// and its event stream ask it.
        /// </summary>
        public Boolean MayReadTheLog(IUser User)

            => JSONAPI?.MayReadTheLogFor(User) ?? true;

        #endregion

        #region (protected virtual) ServeShellAsync(Context, CancellationToken)

        /// <summary>
        /// What somebody signed in over SSH gets: this node's command line, on
        /// their terminal, as the account they signed in as - until they leave,
        /// close their window, or the node stops.
        /// </summary>
        /// <remarks>
        /// <para>
        /// The command line is the console's: the same commands, Tab, the history,
        /// the log above the line being typed. What differs is what ends it -
        /// 'quit', 'exit' and Ctrl+D leave the session and the node keeps running -
        /// and who is asking: an account, whose roles say what it may do, and
        /// whom the log names.
        /// </para>
        /// <para>
        /// Without a terminal there is nothing to type at: a session asked for
        /// without one - ssh -T, or a program feeding it from a pipe - is told
        /// so and ends.
        /// </para>
        /// <para>
        /// A node that stops says so on every session while its channel is still
        /// open, and then ends it.
        /// </para>
        /// <para>
        /// What let the account in is asked again while it is in - before every
        /// command that needs a role, and every few seconds besides: an account
        /// switched off, out of every role or gone, or the key it came with
        /// taken out, switched off or expired, ends the session with a sentence
        /// that says so, the command running in it and its log with it.
        /// </para>
        /// </remarks>
        /// <param name="Context">The session.</param>
        /// <param name="CancellationToken">Fires when the session is over, or the node is stopping.</param>
        protected virtual async ValueTask<Int32> ServeShellAsync(SshShellContext    Context,
                                                                 CancellationToken  CancellationToken)
        {

            var session = Context.Session;

            if (!ExtAPI.TryGetUser(session.Username, out var account) ||
                account is null)
            {
                await Context.WriteAsync($"There is no account '{session.Username}' on this {Kind.Name} any more.\r\n", CancellationToken);
                return 1;
            }

            // The access rules: who may have the command line, from where and to where.
            if (SSHAccessRefusal(session, "shell") is String refused)
            {
                Log.Notice($"'{account.Id}' was refused the command line over SSH: {refused}.", "ssh", "cli", "security");
                await Context.WriteAsync($"The command line of this {Kind.Name} is not permitted to '{account.Id}' from here.\r\n", CancellationToken);
                return 1;
            }

            if (Context.Size is not SshWindowSize size)
            {
                await Context.WriteAsync($"This is the command line of the {Kind.Name}, and it wants a terminal to be typed at: " +
                                          "connect with ssh -t, or with PuTTY.\r\n",
                                         CancellationToken);
                return 1;
            }

            var since     = TimeProvider.GetUtcNow();
            var from      = session.Peer?.ToString() ?? "somewhere";
            var caller    = new CLICaller(account, session);

            // Ended where what let it in no longer does - see RecheckSSHSession.
            using var signedIn  = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
            String?   signedOut = null;

            String? Recheck()
            {

                if (Volatile.Read(ref signedOut) is String already)
                    return already;

                if (WhySSHSessionMayNotGoOn(session, "shell") is not String why)
                    return null;

                if (Interlocked.CompareExchange(ref signedOut, why, null) is null)
                    signedIn.Cancel();

                return Volatile.Read(ref signedOut);

            }

            await using var terminal = new VT100Terminal((bytes, ct) => Context.WriteAsync(bytes, ct),
                                                         Width:         Columns(size),
                                                         TimeProvider:  TimeProvider);

            Context.WindowChanged += changed => terminal.Width = Columns(changed);
            Context.Signalled     += signal  => { if (signal is "INT" or "TERM") terminal.Interrupt(); };

            using var cli = (CommandLines ?? ((t, c) => new NodeCLI(this, t, c)))(terminal, caller);

            // The log from where the console shows it, where the account may read it.
            cli.SessionLog = MayReadTheLog(account)
                                 ? new SessionLog(Log, cli, consoleLog?.MinimumLevel ?? LogLevel.Info, () => Volatile.Read(ref signedOut) is null && MayReadTheLog(account))
                                 : null;

            sshSessions[session.ConnectionId] = new SSHSession(
                                                    session.ConnectionId,
                                                    account.Id,
                                                    from,
                                                    session.PublicKeyFingerprint,
                                                    since
                                                );

            sshSessionRechecks[session.ConnectionId] = Recheck;

            using var watch = TimeProvider.CreateTimer(_ => Recheck(), null, SSHSessionRecheckEvery, SSHSessionRecheckEvery);

            var reading = terminal.ReadFromAsync(Context.Input, CancellationToken);

            try
            {

                terminal.WriteLine($"{Kind.CapitalisedName} v{Version}: signed in as '{account.Id}' from {from}.");
                terminal.WriteLine($"Type 'help' for what can be typed here; 'quit' or Ctrl+D leaves, and the {Kind.Name} keeps running.");
                terminal.WriteLine();

                try
                {
                    await cli.Run(signedIn.Token);
                }
                catch (OperationCanceledException) when (signedOut is not null && !CancellationToken.IsCancellationRequested)
                {
                    // Signed out in the middle of something: said below.
                }

                if (Volatile.Read(ref signedOut) is String why && !Context.Closed.IsCancellationRequested)
                {
                    terminal.WriteLine();
                    terminal.WriteLine($"Signed out: {why}.");
                }

                else if (Context.Stopping.IsCancellationRequested && !Context.Closed.IsCancellationRequested)
                {
                    terminal.WriteLine();
                    terminal.WriteLine($"The {Kind.Name} is shutting down.");
                }

                if (!Context.Closed.IsCancellationRequested)
                    await terminal.FlushAsync().WaitAsync(TimeSpan.FromSeconds(2));

            }
            catch (Exception) when (Context.Closed.IsCancellationRequested || CancellationToken.IsCancellationRequested)
            {
                // The window was closed in the middle of something.
            }
            catch (IOException)
            {
                // The far end stopped taking what it was sent.
            }
            catch (TimeoutException)
            {
                // The goodbye did not get through in time; the session ends regardless.
            }
            finally
            {

                await watch.DisposeAsync();

                sshSessionRechecks.TryRemove(session.ConnectionId, out _);

                if (cli.SessionLog is SessionLog sessionLog)
                    await sessionLog.DisposeAsync();

                sshSessions.TryRemove(session.ConnectionId, out _);

                // A line typed between the account's deletion and the end of
                // its session wrote its history file again: nothing writes it
                // after this - see WWCPNode.History.cs.
                if (!ExtAPI.TryGetUser(account.Id, out var stillThere) || stillThere is null)
                    ForgetTheHistoryOf(account.Id, "deleted");

                var lasted = TimeProvider.GetUtcNow() - since;

                if (Volatile.Read(ref signedOut) is String why)
                    Log.Notice($"'{account.Id}' was signed out of the command line over SSH from {from} after {Lasted(lasted)}: {why}.",
                               "ssh", "cli", "security");

                else
                    Log.Info($"'{account.Id}' left the command line over SSH after {Lasted(lasted)}" +
                             (Context.Stopping.IsCancellationRequested ? $", as the {Kind.Name} stopped." : "."),
                             "ssh", "cli");

            }

            _ = reading.ContinueWith(task => _ = task.Exception, TaskContinuationOptions.OnlyOnFaulted);

            return signedOut is null ? 0 : 1;

        }

        #endregion

        #region (private static) Columns(Size)

        /// <summary>
        /// How wide the terminal is: what the client said - and 80 where it said
        /// 0, which OpenSSH does when its own output is not a terminal, and which
        /// would leave the line being typed one column to be shown in.
        /// </summary>
        private static Int32 Columns(SshWindowSize Size)

            => Size.Columns == 0
                   ? 80
                   : (Int32) Math.Min(Size.Columns, 1000);

        #endregion

        #region (private static) Lasted(Duration)

        /// <summary>
        /// How long something lasted, as somebody says it: "12 s", "4 min", "3 h 5 min".
        /// </summary>
        private static String Lasted(TimeSpan Duration)

            => Duration.TotalSeconds < 60   ? $"{Math.Max(0, (Int32) Duration.TotalSeconds)} s"
             : Duration.TotalMinutes < 60   ? $"{(Int32) Duration.TotalMinutes} min"
             :                                $"{(Int32) Duration.TotalHours} h {Duration.Minutes} min";

        #endregion
        #region (private) Audited(Event)

        /// <summary>
        /// What the SSH server says happened, in the node's log: who signed in
        /// and from where with which key, who could not, which limit was
        /// reached, what was refused - and the rest for the debug log.
        /// </summary>
        private void Audited(SshAuditEvent Event)
        {

            var from = Event.PeerEndpoint is not null ? $" from {Event.PeerEndpoint}" : "";

            switch (Event)
            {

                case AuthMethodSucceededEvent succeeded:
                    if (succeeded.Identity is not null && Event.ConnectionId is not null)
                        sshSignInKeys[Event.ConnectionId] = succeeded.Identity;
                    break;

                case AuthenticationSucceededEvent signedIn:
                    sshSignInKeys.TryRemove(Event.ConnectionId ?? "", out var key);
                    sshSignInFailures.TryRemove(Event.ConnectionId ?? "", out var failedBefore);
                    Log.Notice($"'{signedIn.Username}' signed in over SSH{from}" +
                               (key is not null ? $" with the key {key}" : $" with {String.Join(" and ", signedIn.Methods)}") +
                               (failedBefore is not null ? $", after {failedBefore.Attempts} failed attempt(s)." : "."),
                               "ssh", "auth", "security");
                    break;

                // Each one for the debug log, and counted: the connection's
                // failures are said in one line once it is over - see
                // sshSignInFailures.
                case AuthMethodFailedEvent failed:
                    Log.Debug($"Somebody{from} could not sign in over SSH as '{failed.Username}' with {failed.Method}" +
                              (failed.Identity is not null ? $" ({failed.Identity})." : "."),
                              "ssh", "auth", "security");
                    if (Event.ConnectionId is not null)
                        sshSignInFailures.AddOrUpdate(Event.ConnectionId,
                                                      _          => new SSHSignInFailures(failed.Username, 1, [ failed.Method ]),
                                                      (_, sofar) => sofar.And(failed));
                    else
                        Log.Info($"Somebody{from} could not sign in over SSH as '{failed.Username}' with {failed.Method}.",
                                 "ssh", "auth", "security");
                    break;

                case AuthenticationFailedEvent gaveUp:
                    sshSignInFailures.TryRemove(Event.ConnectionId ?? "", out _);
                    Log.Warning(gaveUp.FailedAttempts > 0
                                    ? $"Somebody{from} failed to sign in over SSH as '{gaveUp.Username}' {gaveUp.FailedAttempts} time(s), and was disconnected."
                                    : $"'{gaveUp.Username}' signed in over SSH{from}, with a credential that may not be used from there, and was disconnected.",
                                "ssh", "auth", "security");
                    break;

                case LimitExceededEvent limit:
                    Log.Warning($"The SSH server refused{from}: {limit.Limit} - {limit.Detail}.", "ssh", "security");
                    break;

                // Refused because it is switched off, or because the account may
                // not go on: SftpSessionFor's refusal says why after "not served: ".
                case PolicyDeniedEvent { PolicyType: "subsystem", Target: "sftp" } sftp:
                    Log.Info($"Refused SFTP over SSH{from}: " +
                             (!SFTPEnabled
                                  ? $"SFTP is switched off on this {Kind.Name} (ssh.sftp)."
                                  : $"{(sftp.Reason.StartsWith("not served: ", StringComparison.Ordinal) ? sftp.Reason["not served: ".Length..] : sftp.Reason)}."),
                             "ssh", "sftp", "security");
                    break;

                // A subsystem a kind serves, refused: not permitted to the
                // credential, or SubsystemFor's refusal after "not served: ".
                case PolicyDeniedEvent { PolicyType: "subsystem" } subsystem when sshSubsystems.TryGetValue(subsystem.Target, out var served):
                    Log.Info($"Refused {served.Label} over SSH{from}: " +
                             $"{(subsystem.Reason.StartsWith("not served: ", StringComparison.Ordinal) ? subsystem.Reason["not served: ".Length..] : subsystem.Reason)}.",
                             "ssh", "subsystem", "security");
                    break;

                // Said already, with the rule, where the node refused it: see AuthorizeSSHSession.
                case PolicyDeniedEvent { PolicyType: "session" }:
                    break;

                // Nobody serves it here: what is.
                case PolicyDeniedEvent { Reason: "not served" } denied:
                    Log.Info($"Refused over SSH{from}: {denied.PolicyType}{(denied.Target.Length > 0 ? $" '{denied.Target}'" : "")} - " +
                             $"only {Served()} {(SFTPEnabled || !sshSubsystems.IsEmpty ? "are" : "is")} served.",
                             "ssh", "security");
                    break;

                // Served, but not to this credential: why.
                case PolicyDeniedEvent denied:
                    Log.Info($"Refused over SSH{from}: {denied.PolicyType}{(denied.Target.Length > 0 ? $" '{denied.Target}'" : "")} - {denied.Reason}.",
                             "ssh", "security");
                    break;

                case DisconnectedEvent { Code: (UInt32) DisconnectReason.ProtocolError } broken:
                    Log.Info($"An SSH connection{from} ended in a protocol error: {broken.Description}", "ssh");
                    break;

                case ConnectionClosedEvent:
                    sshSignInKeys.TryRemove(Event.ConnectionId ?? "", out _);
                    ForgetSSHSignIn(Event.ConnectionId);
                    ReleaseSSHConnection(Event.ConnectionId);
                    if (sshSignInFailures.TryRemove(Event.ConnectionId ?? "", out var failures))
                        Log.Info($"Somebody{from} could not sign in over SSH as '{failures.Username}' {failures.Attempts} time(s) " +
                                 $"with {String.Join(" and ", failures.Methods)}, and left.",
                                 "ssh", "auth", "security");
                    Log.Debug($"An SSH connection{from} ended.", "ssh");
                    break;

                case KexCompletedEvent kex:
                    Log.Debug($"An SSH connection{from}: {kex.KeyExchange}, {kex.Cipher}{(kex.PostQuantum ? ", post-quantum" : "")}.", "ssh");
                    break;

                case VersionExchangedEvent version:
                    Log.Debug($"An SSH client{from}: {version.RemoteVersion}.", "ssh");
                    break;

                default:
                    Log.Debug($"SSH{from}: {Event.EventType}.", "ssh");
                    break;

            }

        }

        #endregion

        #region (private) Served()

        /// <summary>
        /// What the SSH server serves, as somebody says it: "the command line, SFTP and OCPP
        /// (ocpp@open.charging.cloud)".
        /// </summary>
        private String Served()
        {

            var served = new List<String> { "the command line" };

            if (SFTPEnabled)
                served.Add("SFTP");

            served.AddRange(SSHSubsystems.Select(subsystem => $"{subsystem.Label} ({subsystem.Name})"));

            return served.Count == 1
                       ? served[0]
                       : $"{String.Join(", ", served.Take(served.Count - 1))} and {served[^1]}";

        }

        #endregion

    }

}
