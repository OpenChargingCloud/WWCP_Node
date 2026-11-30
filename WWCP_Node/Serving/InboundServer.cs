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

        #endregion

        #region Properties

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
        public MessageServerConfiguration  Settings             { get; }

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
        protected InboundServer(WWCPNode            Node,
                                String              Name,
                                ConnectionUse       Use,
                                String              SshSubsystem,
                                MessageServerSetup  Setup)
        {

            this.node          = Node;
            this.Name          = Name;
            this.Use           = Use;
            this.SshSubsystem  = SshSubsystem;
            this.Setup         = Setup;
            this.Settings      = (Setup.Configuration ?? new MessageServerConfiguration()).Effective(Setup.DefaultTCPPort);
            this.Port          = new NodePort($"The WebSocket server of {Name}");

            var directory      = Path.GetDirectoryName(Path.GetFullPath(Node.ConfigFile.Path)) ?? ".";

            if (Setup.SubDirectory is String subDirectory)
                directory = Path.Combine(directory, subDirectory);

            #region What it presents, out of the node's store

            Node.ListenerCertificates.KeepServingLast(Setup.Listener);
            ServerCertificate = Node.ListenerCertificates.For(Setup.Listener, $"the WebSocket port of {Name}");

            #endregion

            #region The two stores of who signs in

            ClientTrust  = new ClientTrustStore(
                               Path.Combine(directory, ClientTrustStore.DefaultDirectoryName),
                               Node.TimeProvider,
                               Node.NodeNoun,
                               Setup.LoginNoun
                           );

            ClientTrust.OnNotice += (level, message) => Node.Log.Log(level, message, [.. Setup.LogTags, "tls", "trust"]);
            ClientTrust.KeepToItsOwner();

            Logins       = new WebSocketLogins(
                               Path.Combine(directory, WebSocketLogins.DefaultFileName),
                               Node.TimeProvider,
                               Node.NodeNoun,
                               Setup.LoginNoun
                           );

            Logins.OnNotice += (level, message) => Node.Log.Log(level, message, [.. Setup.LogTags, "auth"]);

            if (!Logins.TryLoad(out var loginsError))
                throw new InvalidOperationException($"{loginsError} Repair or remove it and start again.");

            Logins.OnChanged += () => {
                foreach (var server in WebSocketServers)
                    SignIns!.ApplyLogins(server);
                Node.RecheckSSHSessions();
                LoginsChanged();
            };

            #endregion

            #region The door of the WebSocket port

            SignIns      = new WebSocketSignIns(
                               Logins:               Logins,
                               ClientTrust:          ClientTrust,
                               SignInBrake:          Node.SignInBrake,
                               Log:                  Node.Log,
                               Authentications:      () => Settings.ClientAuthentication ?? MessageServerConfiguration.DefaultClientAuthentication,
                               OverTLS:              () => tls,
                               ChecksRevocation:     () => Settings.CheckCertificateRevocation == true,
                               SaysSignIns:          () => true,
                               InboundConnectionOf:  InboundConnectionOf,
                               LetInAsInbound:       WWCPNode.LetInAsInboundOfMessageServer,
                               LetInOthers:          (connection, login, how, detail, byCertificate) =>
                                                         $"'{login}' is no {Setup.LoginNoun} that connects to this {Node.NodeNoun}: no connection is written down that comes under that name",
                               Words:                Setup.Words
                           );

            #endregion

            #region The protocol over SSH, on the node's SSH server

            sshSignIns = new LoginSSHSignIns(
                             Logins,
                             SshSubsystem,
                             () => overSSHServed,
                             Node.TimeProvider,
                             () => Node.SSHSubsystems.Select(subsystem => subsystem.Name)
                         );

            sshSignIns.OnNotice += (level, message) => Node.Log.Log(level, message, [.. Setup.LogTags, "auth", "ssh"]);

            Node.AddSSHSignIns(sshSignIns);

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
        internal async Task Start()
        {

            if (started)
                return;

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
                    "HTTP authentication over TLS or a TLS client certificate is configured, but there is no server certificate - so the " +
                    $"WebSocket port of {Name} is unencrypted and only HTTP authentication without TLS can be used on it. Make a TLS server " +
                    $"identity for the listener '{Setup.Listener}'; the port encrypts from the next start.",
                    [.. Setup.LogTags, "tls"]
                );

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

            node.Log.Notice(
                $"The {Setup.LoginNoun}s connect to {(tls ? "wss" : "ws")}://{Settings.Address}:{Settings.TCPPort}/<their name> " +
                $"({(tls ? "TLS" : "unencrypted")}, {Logins.EnabledCount} login(s), {ClientTrust.EnabledCount} accepted chain(s)).",
                [.. Setup.LogTags]
            );

            if (Settings.TakesSSH)
                ServeOverSSH();

            Started();

        }

        #endregion

        #region (internal) Stop()

        /// <summary>
        /// Stop listening: whoever is in is let go of.
        /// </summary>
        internal async Task Stop()
        {

            if (!started)
                return;

            started = false;

            var why = $"The WebSocket server of {Name} of this {node.NodeNoun} stopped.";

            StopServingOverSSH(why);

            Stopping(why);

            foreach (var server in WebSocketServers)
                await server.Shutdown($"The {node.NodeNoun} is shutting down.");

            node.Log.Info($"The WebSocket server of {Name} has stopped listening.", [.. Setup.LogTags]);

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
        protected void SayWhatItWillDo(IEnumerable<String> Speaking)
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

            try
            {
                node.AddSSHSubsystem(subsystem);
            }
            catch (Exception e)
            {
                overSSHServed = false;
                node.Log.Critical($"{Name} over SSH could not be served: {e.Message}", [.. Setup.LogTags, "ssh"]);
                return;
            }

            ServedOverSSH();

            if (!node.SSHEnabled)
                node.Log.Warning($"{Name} over SSH is switched on, but the SSH server of this {node.NodeNoun} is off - so no {Setup.LoginNoun} can reach it over SSH.",
                                 [.. Setup.LogTags, "ssh"]);

            else
                node.Log.Notice($"The {Setup.LoginNoun}s may connect over SSH as well: {node.SSHURL}, subsystem {SshSubsystem}, host key {node.SSHHostKey ?? "not known yet"}.",
                                [.. Setup.LogTags, "ssh"]);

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

            StoppingOverSSH(Why);

            node.RemoveSSHSubsystem(SshSubsystem);

        }

        #endregion

    }

}
