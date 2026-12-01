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
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography.X509Certificates;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

using cloud.charging.open.protocols.WWCP.WebSockets;
using cloud.charging.open.protocols.WWCP.NetworkingNode;
using cloud.charging.open.protocols.WWCP.Node.Logins;
using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.Connections;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.SecureShell;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Serving
{

    /// <summary>
    /// A WebSocket port of a node - and an SSH subsystem beside it - that the
    /// other end of a protocol connects to, whatever goes over it: what every
    /// such server has, whichever its transport.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>Whoever connects is written down as a connection</b> - one the other
    /// end makes, of the protocol it speaks - in the connection store of the
    /// node. Nothing that is not written down gets in.
    /// </para>
    /// <para>
    /// <b>Who signs in is decided as at the station port of a node of OCPP</b>,
    /// by the very same checks (<see cref="WebSocketSignIns"/>) and the same
    /// kind of logins (<see cref="WebSocketLogins"/>): a password, a one-time
    /// password, a TLS client certificate of a chain the node accepts or the
    /// key pin of one - and over SSH a password, a one-time password bound to
    /// the session or an SSH key (<see cref="LoginSSHSignIns"/>).
    /// </para>
    /// <para>
    /// <b>What goes over it is the transport's</b>: messages of a networking
    /// node (<see cref="MessageServer"/>), or a stream of bytes handed to the
    /// kind of node as it is (<see cref="StreamServer"/>), Modbus say, beside
    /// Modbus/TCP and Modbus/TLS.
    /// </para>
    /// <para>
    /// Started and stopped with the node: it listens once the web interface
    /// does, before the node calls itself started, and stops after the kind
    /// stopped what it holds open.
    /// </para>
    /// </remarks>
    public abstract class InboundServer
    {

        #region Data

        /// <summary>
        /// The node it is a server of.
        /// </summary>
        protected readonly WWCPNode     node;

        private   readonly LoginSSHSignIns  sshSignIns;

        private   volatile Boolean      started;
        private   volatile Boolean      tls;
        private   volatile Boolean      overSSHServed;
        private            ITimer?      certificateCheckTimer;

        /// <summary>
        /// How often the accepted chains are looked at for what is about to run
        /// out, beside once at every start.
        /// </summary>
        public static readonly TimeSpan CertificateCheckEvery = TimeSpan.FromHours(24);

        #endregion

        #region Properties

        /// <summary>
        /// The node it is a server of.
        /// </summary>
        public WWCPNode                    Node
            => node;

        /// <summary>
        /// What the protocol is called where something is said of it: "OCPI", "Modbus".
        /// </summary>
        public String                      Name                 { get; }

        /// <summary>
        /// What a connection of it carries.
        /// </summary>
        public ConnectionUse               Use                  { get; }

        /// <summary>
        /// The SSH subsystem the protocol goes over.
        /// </summary>
        public String                      SshSubsystem         { get; }

        /// <summary>
        /// What it is made with beside its protocol.
        /// </summary>
        public MessageServerSetup          Setup                { get; }

        /// <summary>
        /// Its section of the configuration file, with every field filled in.
        /// </summary>
        public MessageServerConfiguration  Settings             { get; private set; }

        /// <summary>
        /// The section as the file says it - without what the kind and the
        /// node fill in -, which is what is written back.
        /// </summary>
        public MessageServerConfiguration  Configured           { get; private set; }

        /// <summary>
        /// The port, as a port that can not be had is said.
        /// </summary>
        public NodePort                    Port                 { get; }

        /// <summary>
        /// Who may sign in, and with what.
        /// </summary>
        public WebSocketLogins             Logins               { get; }

        /// <summary>
        /// The chains a TLS client certificate may lead to.
        /// </summary>
        public ClientTrustStore            ClientTrust          { get; }

        /// <summary>
        /// The door of the WebSocket port.
        /// </summary>
        public WebSocketSignIns            SignIns              { get; }

        /// <summary>
        /// What the port presents, out of the node's certificate store.
        /// </summary>
        public ListenerCertificate         ServerCertificate    { get; }

        /// <summary>
        /// Whether it listens now.
        /// </summary>
        public Boolean                     Running
            => started;

        /// <summary>
        /// Whether the port is encrypted.
        /// </summary>
        public Boolean                     TLS
            => tls;

        /// <summary>
        /// Whether the protocol is served over the SSH subsystem now.
        /// </summary>
        public Boolean                     OverSSHServed
            => overSSHServed;

        /// <summary>
        /// The port of the node's SSH server, where the protocol goes over SSH as well.
        /// </summary>
        public IPPort?                     SSHPort
            => node.SSHPort;

        /// <summary>
        /// The names of those connected over the protocol right now, over a
        /// WebSocket or over SSH, in order.
        /// </summary>
        public IReadOnlyList<String> ConnectedIn
        {
            get
            {

                var states = node.ConnectionStates;

                return [.. node.Connections.Connections.
                               Where  (entry => entry.Inbound &&
                                                entry.Use == Use &&
                                                entry.InboundName is not null &&
                                                states.TryGetValue(entry.Id, out var state) &&
                                                state.Status == ConnectionStatus.Connected).
                               Select (entry => entry.InboundName!).
                               Distinct(StringComparer.Ordinal).
                               Order  (StringComparer.Ordinal)];

            }
        }

        /// <summary>
        /// The WebSocket servers of the port: the one that listens first, and
        /// those it hands WebSockets to.
        /// </summary>
        protected abstract IReadOnlyList<WebSocketServer> WebSocketServers { get; }

        #endregion

        #region Constructor(s)

        /// <summary>
        /// What every server of a protocol others connect to has: its section,
        /// its certificate, its logins and accepted chains read, the door of
        /// its port and its sign-ins over SSH. Nothing listens yet.
        /// </summary>
        /// <param name="Node">The node it is a server of; it has its connection store already.</param>
        /// <param name="Name">What the protocol is called where something is said of it.</param>
        /// <param name="Use">What a connection of it carries.</param>
        /// <param name="SshSubsystem">The SSH subsystem the protocol goes over.</param>
        /// <param name="Setup">What it is made with beside its protocol.</param>
        /// <param name="Logins">The logins of a door this server shares - another server's, on whose port it is hosted; its own where null.</param>
        /// <param name="ClientTrust">The accepted chains of that door; its own where null.</param>
        /// <param name="SignIns">The sign-ins of that door; its own where null.</param>
        protected InboundServer(WWCPNode            Node,
                                String              Name,
                                ConnectionUse       Use,
                                String              SshSubsystem,
                                MessageServerSetup  Setup,
                                WebSocketLogins?    Logins        = null,
                                ClientTrustStore?   ClientTrust   = null,
                                WebSocketSignIns?   SignIns       = null)
        {

            if ((Logins is null) != (ClientTrust is null) ||
                (Logins is null) != (SignIns     is null))
                throw new ArgumentException("A door is shared whole - its logins, its accepted chains and its sign-ins - or not at all.");

            this.node          = Node;
            this.Name          = Name;
            this.Use           = Use;
            this.SshSubsystem  = SshSubsystem;
            this.Setup         = Setup;
            this.Configured    = Setup.Configuration ?? new MessageServerConfiguration();
            this.Settings      = EffectiveOf(Configured, Setup);
            this.Port          = Setup.Port ?? new NodePort($"The WebSocket server of {Name}");

            var directory      = Path.GetDirectoryName(Path.GetFullPath(Node.ConfigFile.Path)) ?? ".";

            if (Setup.SubDirectory is String subDirectory)
                directory = Path.Combine(directory, subDirectory);

            #region What it presents, out of the node's store

            Node.ListenerCertificates.KeepServingLast(Setup.Listener);
            ServerCertificate = Node.ListenerCertificates.For(Setup.Listener, PortText);

            #endregion

            #region The two stores of who signs in

            var sharesADoor = Logins is not null;

            this.ClientTrust  = ClientTrust ?? new ClientTrustStore(
                               Path.Combine(directory, ClientTrustStore.DefaultDirectoryName),
                               Node.TimeProvider,
                               Node.NodeNoun,
                               Setup.LoginNoun
                           );

            // A door shared is its owner's to look after: said and kept once.
            if (!sharesADoor)
            {
                this.ClientTrust.OnNotice += (level, message) => Node.Log.Log(level, message, [.. Setup.LogTags, "tls", "trust"]);
                this.ClientTrust.KeepToItsOwner();
            }

            this.Logins       = Logins ?? new WebSocketLogins(
                               Path.Combine(directory, WebSocketLogins.DefaultFileName),
                               Node.TimeProvider,
                               Node.NodeNoun,
                               Setup.LoginNoun
                           );

            if (!sharesADoor)
            {

                this.Logins.OnNotice += (level, message) => Node.Log.Log(level, message, [.. Setup.LogTags, "auth"]);

                if (!this.Logins.TryLoad(out var loginsError))
                    throw new InvalidOperationException($"{loginsError} Repair or remove it and start again.");

            }

            this.Logins.OnChanged += () => {
                foreach (var server in WebSocketServers)
                    this.SignIns!.ApplyLogins(server);
                Node.RecheckSSHSessions();
                LoginsChanged();
            };

            #endregion

            #region The door of the WebSocket port

            this.SignIns      = SignIns ?? new WebSocketSignIns(
                               Logins:               this.Logins,
                               ClientTrust:          this.ClientTrust,
                               SignInBrake:          Node.SignInBrake,
                               Log:                  Node.Log,
                               Authentications:      () => Settings.ClientAuthentication ?? MessageServerConfiguration.DefaultClientAuthentication,
                               OverTLS:              () => tls,
                               ChecksRevocation:     () => Settings.CheckCertificateRevocation == true,
                               SaysSignIns:          () => Settings.Logging?.Authentication != false,
                               InboundConnectionOf:  InboundConnectionOf,
                               LetInAsInbound:       WWCPNode.LetInAsInboundOfMessageServer,
                               LetInOthers:          LetInOthers,
                               Words:                Setup.Words
                           );

            #endregion

            #region The protocol over SSH, on the node's SSH server

            sshSignIns = new LoginSSHSignIns(
                             this.Logins,
                             SshSubsystem,
                             () => overSSHServed,
                             Node.TimeProvider,
                             () => Node.SSHSubsystems.Select(subsystem => subsystem.Name),
                             SSHSubsystemOfLogin
                         );

            // Said as the sign-ins over a WebSocket are: where the section
            // does not switch the logging of the sign-ins off.
            sshSignIns.OnNotice += (level, message) => {
                if (Settings.Logging?.Authentication != false)
                    Node.Log.Log(level, message, [.. Setup.LogTags, "auth", "ssh"]);
            };

            // Told to the node once the node keeps this server - see Register():
            // a server that is made and refused leaves nothing behind.

            #endregion

        }

        #endregion


        #region Serves(Connection)

        /// <summary>
        /// Whether the given connection is one of this server: of its protocol.
        /// </summary>
        /// <param name="Connection">A connection of the node.</param>
        public Boolean Serves(ConnectionEntry Connection)
            => Connection.Use == Use;

        #endregion

        #region TryAddSSHKey(Login, Line, Label, GroupId, Description, CreatedBy, out Key, out Error, out NotSaved)

        /// <summary>
        /// Give whoever signs in under the given login an SSH key for the
        /// protocol over SSH - adding its login where it is not listed yet.
        /// </summary>
        /// <remarks>
        /// Refused where an account of the node has the name: both would sign
        /// in to the same SSH server under it, and a name that is both is let in
        /// as neither.
        /// </remarks>
        /// <param name="Login">The login it signs in to SSH as.</param>
        /// <param name="Line">Its public key, as one line of an authorized_keys file.</param>
        /// <param name="Label">What the key is called, if anything.</param>
        /// <param name="GroupId">The group it should belong to, or null for the one it is in already.</param>
        /// <param name="Description">What it is - in as many languages as it is said in.</param>
        /// <param name="CreatedBy">Who added the key, if anybody said.</param>
        /// <param name="Key">The key, as it was added.</param>
        /// <param name="Error">Why it was refused.</param>
        /// <param name="NotSaved">True where the file could not be written.</param>
        public Boolean TryAddSSHKey(User_Id                               Login,
                                    String?                               Line,
                                    String?                               Label,
                                    String?                               GroupId,
                                    I18NString?                           Description,
                                    String?                               CreatedBy,
                                    [NotNullWhen(true)]  out UserSSHKey?  Key,
                                    [NotNullWhen(false)] out String?      Error,
                                    out Boolean                           NotSaved)
        {

            Key       = null;
            NotSaved  = false;

            if (node.ExtAPI.TryGetUser(Login, out _))
            {
                Error = $"'{Login}' is an account of this {node.NodeNoun}. A {Setup.LoginNoun} of the same name could not sign in over SSH: " +
                         "both would sign in under one name, and a name that is both is let in as neither.";
                return false;
            }

            return Logins.TryAddSSHKey(
                       Login,
                       Line,
                       Label,
                       GroupId,
                       Description,
                       CreatedBy,
                       out Key,
                       out Error,
                       out NotSaved
                   );

        }

        #endregion

        #region LoginLetsIn(Connection) / WhyCanNotSignIn(Connection, Server)

        /// <summary>
        /// Whether the WebSocket login of the name an inbound connection comes
        /// under is switched on - or there is none: then a certificate issued to
        /// that name, of a chain the node accepts, is what lets it in.
        /// </summary>
        /// <param name="Connection">An inbound connection of this server's protocol.</param>
        public Boolean LoginLetsIn(ConnectionEntry Connection)
            => Connection.InboundName is String name &&
               SignIns.LoginLetsIn(name);

        /// <summary>
        /// Why the other end of an inbound connection can not sign in, as its
        /// WebSocket login and the server are now - or null.
        /// </summary>
        /// <param name="Connection">An inbound connection of this server's protocol.</param>
        /// <param name="Server">The server of its version and transport, where there is one of WWCP.</param>
        public String? WhyCanNotSignIn(ConnectionEntry  Connection,
                                       IWWCPServer?     Server)
        {

            var name = Connection.InboundName ?? "";

            if (Connection.IsSSH)
            {

                if (!node.SSHEnabled)
                    return $"the SSH server of this {node.NodeNoun} is off.";

                if (!Logins.TryGet(WebSocketLogins.LoginOf(name), out var sshLogin))
                    return $"there is no WebSocket login '{name}' it could sign in to the SSH server with: add one, with its password, " +
                            "its one-time password or its SSH key.";

                if (!sshLogin.Enabled)
                    return $"its WebSocket login '{name}' is switched off.";

                if (Logins.GroupOf(sshLogin) is not { } sshGroup)
                    return $"its WebSocket login '{name}' belongs to the login group '{sshLogin.GroupId}', which this {node.NodeNoun} does not have.";

                if (!sshGroup.Enabled)
                    return $"its WebSocket login '{name}' is in the login group '{sshGroup.Id}', which is switched off.";

                return null;

            }

            return SignIns.WhyCanNotSignIn(name, started, Server!);

        }

        #endregion


        #region (internal) Start()

        /// <summary>
        /// Listen for whoever connects - where the section switches the server
        /// on: one port, and the SSH subsystem where the section says so.
        /// </summary>
        protected internal async Task Start()
        {

            if (started)
                return;

            // Who connects is written down in the node's connection store:
            // there is one by now, however the kind came to it.
            if (node.Connections is null)
                throw new InvalidOperationException($"A server of this {node.NodeNoun} others connect to writes down who connects in its connection store: call UseConnections first.");

            if (!Settings.IsEnabled)
            {
                Started();
                return;
            }

            var servers = WebSocketServers;

            if (servers.Count == 0)
            {
                node.Log.Warning($"The WebSocket server of {Name} is switched on, and this {node.NodeNoun} speaks no version of {Name} that goes over it.",
                                 [.. Setup.LogTags]);
                return;
            }

            var listening = servers[0];

            var wantsTLS = (Settings.ClientAuthentication ?? MessageServerConfiguration.DefaultClientAuthentication).Any(authentication => authentication.IsOverTLS());

            tls = wantsTLS && ServerCertificate.Choose() is not null;

            listening.ServerCertificateChainSelector = tls
                                                           ? (server, client) => ServerCertificate.Current
                                                           : null;

            if (wantsTLS && !tls)
                node.Log.Warning(
                    "HTTP authentication over TLS or a TLS client certificate is configured, but there is no server certificate - so " +
                    $"{PortText} is unencrypted and only HTTP authentication without TLS can be used on it. Make a TLS server " +
                    $"identity for the listener '{Setup.Listener}'; the port encrypts from the next start.",
                    [.. Setup.LogTags, "tls"]
                );

            else if (!wantsTLS && ServerCertificate.Choose() is not null)
                SayUnencryptedByChoice();

            #region Can the chain that would be presented actually be presented?

            // Asked now rather than found out per connection. .NET builds the
            // chain of the server's own certificate before it can present it,
            // and refuses when it cannot reach a root this machine has - a
            // private authority whose root was never installed, most often.
            // What a client then sees is a TLS handshake reset with nothing
            // said, and this port would turn every one of them away while
            // reporting itself as running and encrypted.
            if (tls)
            {
                try
                {

                    if (ServerCertificate.Current is not ServerCertificateChain chain)
                        node.Log.Critical($"{ThePort} is meant to be encrypted, but no certificate could be chosen for it. No {Setup.LoginNoun} will be able to connect.",
                                          [.. Setup.LogTags, "tls"]);

                    else if (!chain.TryCreateContext(out _, out var why))
                        node.Log.Critical($"{ThePort} is encrypted, but the certificate it would present cannot be served: {why} " +
                                          $"Until this is put right every {Setup.LoginNoun} is turned away during the TLS handshake, " +
                                           "which looks to them like the port simply dropping the connection.",
                                          [.. Setup.LogTags, "tls"]);

                }
                catch (Exception e)
                {
                    node.Log.Critical($"The certificate for {PortText} could not be examined: {e.Message} " +
                                      $"The {Setup.LoginNoun}s may be turned away during the TLS handshake.",
                                      [.. Setup.LogTags, "tls"]);
                }
            }

            #endregion

            // A TCP port and nothing else, unless the file asks for HTTP/3: it
            // opens a UDP port of the same number, which nobody is given who did
            // not ask. And never without TLS.
            TakeHTTP3OrNot();

            try
            {
                await listening.Start();
            }
            catch (SocketException problem)
            {
                throw new PortUnavailableException(
                          Settings.TCPPort ?? Setup.DefaultTCPPort,
                          problem,
                          Port
                      );
            }

            started = true;

            Listening();

            SayListening();

            if (Settings.TakesSSH)
                ServeOverSSH();

            #region The two ways to have a port nobody can come through

            if (!tls && Logins.EnabledCount == 0)
                node.Log.Warning($"No {Setup.LoginNoun} has a login here, so none can sign in.",
                                 [.. Setup.LogTags, "auth"]);

            if ((Settings.ClientAuthentication ?? MessageServerConfiguration.DefaultClientAuthentication).Contains(WebSocketClientAuthentication.TLSClientCertificate) &&
                ClientTrust.EnabledCount == 0 &&
                !Logins.Logins.Any(login => login.HasKeyPin))
                node.Log.Warning($"A TLS client certificate is allowed, but no certificate authority has been named to accept {Setup.LoginNoun}s from, " +
                                 $"and no {Setup.LoginNoun} has a key pin - so none can connect with a certificate. An empty list is 'nobody', not 'everybody'.",
                                 [.. Setup.LogTags, "tls"]);

            #endregion

            // Announced by DNS-SD where the node answers for its name by
            // Multicast DNS, and the kind says under which service type.
            if (Setup.ServiceType is String serviceType)
                node.AnnounceService(new MulticastDNSService(
                                         serviceType,
                                         ServiceInstance,
                                         Settings.TCPPort ?? Setup.DefaultTCPPort,
                                         [ $"tls={(tls ? 1 : 0)}", "path=/", .. ServiceText() ]
                                     ));

            #region What is about to run out, now and every day after this

            CheckCertificates();

            certificateCheckTimer?.Dispose();
            certificateCheckTimer = node.TimeProvider.CreateTimer(
                                        _ => CheckCertificates(),
                                        null,
                                        CertificateCheckEvery,
                                        CertificateCheckEvery
                                    );

            #endregion

            Started();

        }

        #endregion

        #region (internal) Stop()

        /// <summary>
        /// Stop listening: whoever is in is let go of.
        /// </summary>
        protected internal async Task Stop()
        {

            if (!started)
                return;

            started = false;

            var why = $"The WebSocket server of {Name} of this {node.NodeNoun} stopped.";

            certificateCheckTimer?.Dispose();
            certificateCheckTimer = null;

            if (Setup.ServiceType is String serviceType)
                node.WithdrawService(serviceType, ServiceInstance);

            StopServingOverSSH(why);

            Stopping(why);

            foreach (var server in WebSocketServers)
                await server.Shutdown($"The {node.NodeNoun} is shutting down.");

            SayStopped();

        }

        #endregion


        #region (protected) What the transport does

        /// <summary>
        /// The connection the given name comes under at the given WebSocket
        /// server of the port, or null where none is written down.
        /// </summary>
        /// <param name="Server">A WebSocket server of the port.</param>
        /// <param name="Name">The name it comes under.</param>
        protected abstract ConnectionEntry? InboundConnectionOf(AWebSocketEndpoint  Server,
                                                                String              Name);

        /// <summary>
        /// The SSH subsystem to serve the protocol over, or null where there is
        /// nothing to serve over SSH.
        /// </summary>
        protected abstract SSHSubsystem? SubsystemOverSSH();

        /// <summary>
        /// The port listens now.
        /// </summary>
        protected virtual void Listening()
        { }

        /// <summary>
        /// The subsystem is on the node's SSH server now.
        /// </summary>
        protected virtual void ServedOverSSH()
        { }

        /// <summary>
        /// The subsystem is about to be taken off the node's SSH server.
        /// </summary>
        /// <param name="Why">Why, as the other end is told.</param>
        protected virtual void StoppingOverSSH(String Why)
        { }

        /// <summary>
        /// The start is through: the port listens and the subsystem is served
        /// where they are meant to - or the section switches the server off.
        /// </summary>
        protected virtual void Started()
        { }

        /// <summary>
        /// The port is about to stop listening.
        /// </summary>
        /// <param name="Why">Why, as the other end is told.</param>
        protected virtual void Stopping(String Why)
        { }

        /// <summary>
        /// The logins changed, and the servers of the port have them already.
        /// </summary>
        protected virtual void LoginsChanged()
        { }

        /// <summary>
        /// Say in the log what the server will do once the node starts: called
        /// by the transport at the end of its constructor.
        /// </summary>
        /// <param name="Speaking">The subprotocols it speaks.</param>
        protected virtual void SayWhatItWillDo(IEnumerable<String> Speaking)
        {
            node.Log.Info(
                Settings.IsEnabled
                    ? $"The WebSocket server of {Name} will listen on {Settings.Address}:{Settings.TCPPort}, " +
                      $"speaking {String.Join(", ", Speaking)}" +
                      (Settings.TakesSSH ? $", and over the SSH subsystem {SshSubsystem} as well." : ".")
                    : $"The WebSocket server of {Name} is switched off; no {Setup.LoginNoun} can connect over a WebSocket or over SSH.",
                [.. Setup.LogTags]
            );
        }

        #endregion

        #region (internal) Register() / (protected virtual) Registered()

        private volatile Boolean registered;

        /// <summary>
        /// What the node is told once it keeps this server: its sign-ins over
        /// SSH, and what the transport tells it (<see cref="Registered"/>).
        /// Never twice.
        /// </summary>
        internal void Register()
        {

            if (registered)
                return;

            registered = true;

            node.AddSSHSignIns(sshSignIns);

            Registered();

        }

        /// <summary>
        /// What the transport tells the node once it keeps this server: nothing
        /// here; see <see cref="MessageServer"/>.
        /// </summary>
        protected virtual void Registered()
        { }

        #endregion

        #region (protected virtual) What a kind may say otherwise

        /// <summary>
        /// Let in what signed in under a login that is no connection written
        /// down - or say why not, which is what is said here: nothing that is
        /// not written down gets in. A kind that lets others in - a CSMS its
        /// charging stations - says so here.
        /// </summary>
        /// <param name="Connection">The WebSocket connection.</param>
        /// <param name="Login">The login it signed in under.</param>
        /// <param name="How">How it signed in.</param>
        /// <param name="Detail">What more there is to say of that.</param>
        /// <param name="ByCertificate">The certificate it signed in with, if it did.</param>
        /// <returns>Null where it is let in; why not otherwise.</returns>
        protected virtual String? LetInOthers(WebSocketServerConnection  Connection,
                                              String                     Login,
                                              String                     How,
                                              String                     Detail,
                                              X509Certificate2?          ByCertificate)

            => $"'{Login}' is no {Setup.LoginNoun} that connects to this {node.NodeNoun}: no connection is written down that comes under that name";

        /// <summary>
        /// The SSH subsystem the given login is let in to: this server's, where
        /// the kind says nothing else.
        /// </summary>
        /// <param name="Login">The login.</param>
        protected virtual String SSHSubsystemOfLogin(User_Id Login)
            => SshSubsystem;

        /// <summary>
        /// Take WebSockets over HTTP/3 on the listening server, or not: only
        /// where the transport has been shown to work over it. Nothing here;
        /// see <see cref="MessageServer"/>.
        /// </summary>
        /// <param name="Accept">Whether HTTP/3 is taken.</param>
        protected virtual void TakeHTTP3(Boolean Accept)
        { }

        /// <summary>
        /// What the kind does once the accepted chains were looked at - at the
        /// start and every day after: nothing here.
        /// </summary>
        protected virtual void CertificatesChecked()
        { }

        /// <summary>
        /// The instance name it is announced under by DNS-SD: the name the node
        /// answers for by Multicast DNS. OCPP names its networking node instead.
        /// </summary>
        protected virtual String ServiceInstance
            => WWCPNode.InstanceLabel(node.MulticastDNSHostName);

        /// <summary>
        /// What more its DNS-SD announcement says, beside whether it speaks TLS
        /// and its path: nothing here.
        /// </summary>
        protected virtual IEnumerable<String> ServiceText()
            => [];

        /// <summary>
        /// What the port is called where something is said of it, in the middle
        /// of a sentence: "the WebSocket port of OCPI" here; "the charging
        /// station port" of OCPP.
        /// </summary>
        protected virtual String PortText
            => $"the WebSocket port of {Name}";

        /// <summary>
        /// Say where whoever connects connects, now that the port listens.
        /// </summary>
        protected virtual void SayListening()

            => node.Log.Notice(
                   $"The {Setup.LoginNoun}s connect to {(tls ? "wss" : "ws")}://{Settings.Address}:{Settings.TCPPort}/<their name> " +
                   $"({(tls ? "TLS" : "unencrypted")}, {Logins.EnabledCount} login(s), {ClientTrust.EnabledCount} accepted chain(s)).",
                   [.. Setup.LogTags]
               );

        /// <summary>
        /// Say that the port has stopped listening.
        /// </summary>
        protected virtual void SayStopped()
            => node.Log.Info($"The WebSocket server of {Name} has stopped listening.", [.. Setup.LogTags]);

        /// <summary>
        /// Say that the port is unencrypted although it has a certificate to
        /// present: only ways in without TLS are allowed.
        /// </summary>
        protected virtual void SayUnencryptedByChoice()
            => node.Log.Notice($"Only HTTP authentication without TLS is allowed, so {PortText} is unencrypted and the server certificate is not presented.",
                               [.. Setup.LogTags, "tls"]);

        /// <summary>
        /// Say that the protocol is no longer served over SSH.
        /// </summary>
        /// <param name="Why">Why, as the other end is told.</param>
        protected virtual void SayNoLongerServedOverSSH(String Why)
            => node.Log.Info($"{Name} over SSH is no longer served: {Why}.", [.. Setup.LogTags, "ssh"]);

        /// <summary>
        /// Say where whoever connects connects over SSH, now that the protocol is
        /// served over it - or that nobody can, the node's SSH server being off.
        /// </summary>
        protected virtual void SayServedOverSSH()
        {

            if (!node.SSHEnabled)
                node.Log.Warning($"{Name} over SSH is switched on, but the SSH server of this {node.NodeNoun} is off - so no {Setup.LoginNoun} can reach it over SSH.",
                                 [.. Setup.LogTags, "ssh"]);

            else
                node.Log.Notice($"The {Setup.LoginNoun}s may connect over SSH as well: {node.SSHURL}, subsystem {SshSubsystem}, host key {node.SSHHostKey ?? "not known yet"}.",
                                [.. Setup.LogTags, "ssh"]);

        }

        /// <summary>
        /// Put the subsystem on the node's SSH server - or what the kind does
        /// instead, where the subsystem is one it shares: OCPP's, with
        /// commissioning.
        /// </summary>
        /// <param name="Subsystem">The subsystem, as <see cref="SubsystemOverSSH"/> said it.</param>
        /// <returns>Why it could not be put on, or null.</returns>
        protected virtual String? PutOnSSH(SSHSubsystem Subsystem)
        {
            try
            {
                node.AddSSHSubsystem(Subsystem);
                return null;
            }
            catch (Exception e)
            {
                return e.Message;
            }
        }

        /// <summary>
        /// Take the subsystem off the node's SSH server - or what the kind does
        /// instead, where it shares it.
        /// </summary>
        protected virtual void TakeOffSSH()
            => node.RemoveSSHSubsystem(SshSubsystem);

        /// <summary>
        /// <see cref="PortText"/> at the start of a sentence.
        /// </summary>
        private String ThePort
            => PortText.Length > 0
                   ? Char.ToUpperInvariant(PortText[0]) + PortText[1..]
                   : PortText;

        #endregion

        #region UpdateSettings(Update) / ApplySettings()

        /// <summary>
        /// Write the given changes over the section: what it mentions, and
        /// nothing else. Nothing takes effect yet - see <see cref="ApplySettings"/>.
        /// </summary>
        /// <param name="Update">What is changed.</param>
        /// <returns>The fields that wait for the port to be opened anew at the next start.</returns>
        public IReadOnlyList<String> UpdateSettings(MessageServerConfiguration Update)
        {

            var waits   = Configured.NeedsARestartFor(Update);

            Configured  = Configured.Merge(Update);
            Settings    = EffectiveOf(Configured, Setup) with {
                              // What waits for the next start stays as the port was opened.
                              Address         = Settings.Address,
                              TCPPort         = Settings.TCPPort,
                              Subprotocols    = Settings.Subprotocols,
                              MinimumTLSVersion  = Settings.MinimumTLSVersion,
                              MaxConnections  = Settings.MaxConnections,
                              PingEvery       = Settings.PingEvery,
                              CheckCertificateRevocation = Settings.CheckCertificateRevocation
                          };

            return waits;

        }

        /// <summary>
        /// Let what the section now says take effect while the node runs: the
        /// server switched on or off, the port opened anew where it is to be
        /// encrypted otherwise, SSH served or no longer, HTTP/3 taken or not.
        /// </summary>
        public async Task ApplySettings()
        {

            if (!Settings.IsEnabled)
            {
                await Stop();
                return;
            }

            if (!started)
            {
                await Start();
                return;
            }

            if (tls != (WantsTLS && ServerCertificate.Choose() is not null))
            {

                node.Log.Notice($"{ThePort} is opened anew, {(tls ? "unencrypted" : "encrypted")}, as the ways in now ask: " +
                                $"whoever was connected connects again, over {(tls ? "ws" : "wss")}://.",
                                [.. Setup.LogTags, "config"]);

                await Stop();
                await Start();
                return;

            }

            if (Settings.TakesSSH)
                ServeOverSSH();
            else
                StopServingOverSSH($"{Name} over SSH was switched off");

            // Asked again only where the section asks otherwise now: a change
            // of something else is no reason to say it again.
            if (http3Asked != Settings.TakesHTTP3)
                TakeHTTP3OrNot();

        }

        #endregion

        #region (private) EffectiveOf(Configured, Setup) / WantsTLS / TakeHTTP3OrNot() / CheckCertificates()

        private static MessageServerConfiguration EffectiveOf(MessageServerConfiguration  Configured,
                                                              MessageServerSetup          Setup)

            => Configured.Effective(Setup.DefaultTCPPort,
                                    Setup.DefaultSubprotocols,
                                    Setup.DefaultMaxConnections,
                                    Setup.DefaultPingEvery);

        private Boolean WantsTLS

            => (Settings.ClientAuthentication ?? MessageServerConfiguration.DefaultClientAuthentication).Any(authentication => authentication.IsOverTLS());

        private Boolean? http3Asked;

        private void TakeHTTP3OrNot()
        {

            http3Asked = Settings.TakesHTTP3;

            TakeHTTP3(Settings.TakesHTTP3 && tls);

            if (Settings.TakesHTTP3 && !tls)
                node.Log.Warning($"{ThePort} takes no WebSockets over HTTP/3, although the configuration says it shall: " +
                                  "HTTP/3 is QUIC, which is TLS always, and the port is unencrypted.",
                                 [.. Setup.LogTags, "tls"]);

        }

        private void CheckCertificates()
        {

            try
            {
                ClientTrust.CheckExpiry();
            }
            catch (Exception e)
            {
                node.Log.Exception(e, $"The accepted chains of {PortText} could not be checked.", [.. Setup.LogTags, "tls"]);
            }

            try
            {
                CertificatesChecked();
            }
            catch (Exception e)
            {
                node.Log.Exception(e, $"What this {node.NodeNoun} does once the certificates of {PortText} are checked failed.", [.. Setup.LogTags, "tls"]);
            }

        }

        #endregion

        #region (private) ServeOverSSH() / StopServingOverSSH(Why)

        /// <summary>
        /// Serve the protocol over SSH from now on: the subsystem on the node's SSH server.
        /// </summary>
        private void ServeOverSSH()
        {

            if (overSSHServed)
                return;

            if (SubsystemOverSSH() is not SSHSubsystem subsystem)
                return;

            // Before the subsystem is there, so that whoever asks for it the
            // moment it is finds itself let in.
            overSSHServed = true;

            if (PutOnSSH(subsystem) is String problem)
            {
                overSSHServed = false;
                node.Log.Critical($"{Name} over SSH could not be served: {problem}", [.. Setup.LogTags, "ssh"]);
                return;
            }

            ServedOverSSH();

            if (Setup.ServiceTypeOverSSH is String sshServiceType && node.SSHPort is IPPort sshPort)
                node.AnnounceService(new MulticastDNSService(
                                         sshServiceType,
                                         ServiceInstance,
                                         sshPort,
                                         [ $"subsystem={SshSubsystem}", .. ServiceText() ]
                                     ));

            SayServedOverSSH();

        }

        /// <summary>
        /// Serve the protocol over SSH no longer: whoever is connected over it is let go of.
        /// </summary>
        /// <param name="Why">Why, as the other end is told.</param>
        private void StopServingOverSSH(String Why)
        {

            if (!overSSHServed)
                return;

            overSSHServed = false;

            if (Setup.ServiceTypeOverSSH is String sshServiceType)
                node.WithdrawService(sshServiceType, ServiceInstance);

            StoppingOverSSH(Why);

            TakeOffSSH();

            SayNoLongerServedOverSSH(Why);

        }

        #endregion

    }

}
