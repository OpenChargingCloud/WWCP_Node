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

using cloud.charging.open.protocols.WWCP.SSH;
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
    /// What a message server of a node is made with, beside its protocol: the
    /// section of the file, the port where the file names none, the listener
    /// of the node's certificate store, and who signs in at it.
    /// </summary>
    /// <param name="Configuration">The section of the configuration file, as it says it - null where there is none.</param>
    /// <param name="DefaultTCPPort">The port of the node's kind, where the file names none.</param>
    /// <param name="Listener">The listener of the node's certificate store the port is: what it presents is a TLS server identity told this.</param>
    /// <param name="LoginNoun">Who signs in: "roaming partner", "CPO".</param>
    /// <param name="Words">What the checks at the door say of the port and of who signs in at it.</param>
    /// <param name="LogTags">What the log says of each line about the server, beside "auth", "ssh" and "tls".</param>
    /// <param name="SectionName">What the section is called in the file.</param>
    /// <param name="SubDirectory">Where the logins and the accepted chains are kept, below the directory of the configuration file: none for right there, as where a node has one message server.</param>
    public sealed record MessageServerSetup(MessageServerConfiguration?  Configuration,
                                            IPPort                       DefaultTCPPort,
                                            String                       Listener,
                                            String                       LoginNoun,
                                            WebSocketSignInWords         Words,
                                            IReadOnlyList<String>        LogTags,
                                            String                       SectionName    = MessageServerConfiguration.DefaultSectionName,
                                            String?                      SubDirectory   = null);


    /// <summary>
    /// A WebSocket server of a node - and the SSH subsystem beside it - that
    /// whoever speaks a protocol of messages with the node connects to, as a
    /// CPO and an EMSP connect to a roaming hub to speak OCPI over a WebSocket
    /// or over SSH rather than over HTTP.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>Whoever connects is written down as a connection</b> - one the other
    /// end makes, of the protocol and the version it speaks - in the
    /// connection store of the node, as a node of OCPP writes down the CSMS
    /// that connects to it. Nothing that is not written down gets in.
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
    /// <b>One server per version</b>, as a node of OCPP has one per version: the
    /// first listens and hands every WebSocket to the one of the subprotocol it
    /// asks for, and the subsystem hands a HELLO to the one of its subprotocol.
    /// A connection is let in at the server of its own version, and at no
    /// other.
    /// </para>
    /// <para>
    /// Made by <see cref="WWCPNode.AddMessageServer"/>, and started and stopped
    /// with the node: it listens once the web interface does, before the node
    /// calls itself started, and stops after the kind stopped what it holds
    /// open.
    /// </para>
    /// </remarks>
    public sealed class MessageServer
    {

        #region Data

        private readonly WWCPNode                                              node;
        private readonly List<(String Version, WWCPWebSocketServer Server)>    servers     = [];
        private readonly List<(String Version, WWCPSshServer Server)>          sshServers  = [];
        private readonly LoginSSHSignIns                                       sshSignIns;

        private volatile Boolean                                               started;
        private volatile Boolean                                               tls;
        private volatile Boolean                                               overSSHServed;

        #endregion

        #region Properties

        /// <summary>
        /// The protocol it speaks.
        /// </summary>
        public MessageServerProtocol       Protocol             { get; }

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
        /// The WebSocket servers, one per version.
        /// </summary>
        public IEnumerable<WWCPWebSocketServer> Servers
        {
            get
            {
                lock (servers)
                    return [.. servers.Select(served => served.Server)];
            }
        }

        /// <summary>
        /// The message servers over the SSH subsystem, one per version.
        /// </summary>
        public IEnumerable<WWCPSshServer> SshServers
        {
            get
            {
                lock (sshServers)
                    return [.. sshServers.Select(served => served.Server)];
            }
        }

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
                                                entry.Use == Protocol.Use &&
                                                entry.InboundName is not null &&
                                                states.TryGetValue(entry.Id, out var state) &&
                                                state.Status == ConnectionStatus.Connected).
                               Select (entry => entry.InboundName!).
                               Distinct(StringComparer.Ordinal).
                               Order  (StringComparer.Ordinal)];

            }
        }

        #endregion

        #region Constructor(s)

        /// <summary>
        /// The message server of the given protocol of the given node: its logins
        /// and accepted chains read, one WebSocket server per version attached
        /// to the protocol's networking node, and nothing listening yet.
        /// </summary>
        /// <param name="Node">The node it is a server of; it has its connection store already.</param>
        /// <param name="Protocol">The protocol it speaks.</param>
        /// <param name="Setup">What it is made with beside its protocol.</param>
        internal MessageServer(WWCPNode               Node,
                               MessageServerProtocol  Protocol,
                               MessageServerSetup     Setup)
        {

            this.node      = Node;
            this.Protocol  = Protocol;
            this.Setup     = Setup;
            this.Settings  = (Setup.Configuration ?? new MessageServerConfiguration()).Effective(Setup.DefaultTCPPort);
            this.Port      = new NodePort($"The WebSocket server of {Protocol.Name}");

            var directory  = Path.GetDirectoryName(Path.GetFullPath(Node.ConfigFile.Path)) ?? ".";

            if (Setup.SubDirectory is String subDirectory)
                directory = Path.Combine(directory, subDirectory);

            #region What it presents, out of the node's store

            Node.ListenerCertificates.KeepServingLast(Setup.Listener);
            ServerCertificate = Node.ListenerCertificates.For(Setup.Listener, $"the WebSocket port of {Protocol.Name}");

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
                foreach (var server in Servers)
                    SignIns!.ApplyLogins(server);
                Node.RecheckSSHSessions();
                Node.FollowInboundConnectionsOfMessageServers();
            };

            #endregion

            #region What connects is connected by the protocol's networking node

            Node.SetConnectingOfMessageServer(Protocol.Use,
                                              new MessageConnecting(
                                                  Node,
                                                  Protocol.NetworkingNode,
                                                  Protocol.Offer,
                                                  Protocol.SshSubsystem
                                              ));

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
                               InboundConnectionOf:  (server, name) => VersionOf(server) is String version
                                                                           ? Node.InboundConnectionOfMessageServer(Protocol.ProtocolVersionOf(version), name)
                                                                           : null,
                               LetInAsInbound:       WWCPNode.LetInAsInboundOfMessageServer,
                               LetInOthers:          (connection, login, how, detail, byCertificate) =>
                                                         $"'{login}' is no {Setup.LoginNoun} that connects to this {Node.NodeNoun}: no connection is written down that comes under that name",
                               Words:                Setup.Words
                           );

            #endregion

            #region The servers, one per version

            foreach (var version in Protocol.Versions)
            {

                var listens = servers.Count == 0;

                var server  = Protocol.AttachWebSocketServer(
                                  version,
                                  new MessageWebSocketServerSettings(
                                      HTTPServiceName:             $"OpenChargingCloud {Node.Kind.Product} v{Node.Version}",
                                      Address:                     Settings.Address ?? IPv4Address.Any,
                                      TCPPort:                     Settings.TCPPort ?? Setup.DefaultTCPPort,
                                      Description:                 I18NString.Create($"The {Setup.LoginNoun}s of {Protocol.Name} {version} of this {Node.NodeNoun}"),
                                      SecWebSocketProtocols:       [.. Protocol.SubprotocolsOf(version)],
                                      // The TLS of the port is the listening server's.
                                      ClientCertificateValidator:  listens ? SignIns.ValidateCertificate : null,
                                      ClientCertificateRequired:   listens ? true                       : null,
                                      CheckCertificateRevocation:  Settings.CheckCertificateRevocation
                                  )
                              );

                // A UDP port is opened by nobody who did not ask for it.
                server.AcceptHTTP3 = false;

                SignIns.Guard(server);

                lock (servers)
                {

                    if (!listens)
                        servers[0].Server.RouteBySubprotocol(server);

                    servers.Add((version, server));

                }

                lock (sshServers)
                    sshServers.Add((version, Protocol.AttachSshServer(version)));

            }

            #endregion

            #region The protocol over SSH, on the node's SSH server

            sshSignIns = new LoginSSHSignIns(
                             Logins,
                             Protocol.SshSubsystem,
                             () => overSSHServed,
                             Node.TimeProvider,
                             () => Node.SSHSubsystems.Select(subsystem => subsystem.Name)
                         );

            sshSignIns.OnNotice += (level, message) => Node.Log.Log(level, message, [.. Setup.LogTags, "auth", "ssh"]);

            Node.AddSSHSignIns(sshSignIns);

            #endregion

            Node.Log.Info(
                Settings.IsEnabled
                    ? $"The WebSocket server of {Protocol.Name} will listen on {Settings.Address}:{Settings.TCPPort}, " +
                      $"speaking {String.Join(", ", Protocol.Versions.SelectMany(Protocol.SubprotocolsOf))}" +
                      (Settings.TakesSSH ? $", and over the SSH subsystem {Protocol.SshSubsystem} as well." : ".")
                    : $"The WebSocket server of {Protocol.Name} is switched off; no {Setup.LoginNoun} can connect over a WebSocket or over SSH.",
                [.. Setup.LogTags]
            );

        }

        #endregion


        #region Serves(Connection)

        /// <summary>
        /// Whether the given connection is one of this server: of its protocol.
        /// </summary>
        /// <param name="Connection">A connection of the node.</param>
        public Boolean Serves(ConnectionEntry Connection)
            => Connection.Use == Protocol.Use;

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
        /// <param name="Server">The server of its version and transport.</param>
        public String? WhyCanNotSignIn(ConnectionEntry  Connection,
                                       IWWCPServer      Server)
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

            return SignIns.WhyCanNotSignIn(name, started, Server);

        }

        #endregion


        #region (internal) Start()

        /// <summary>
        /// Listen for whoever connects - where the section switches the server
        /// on: one port, every version on it, and the SSH subsystem where the
        /// section says so.
        /// </summary>
        internal async Task Start()
        {

            if (started || !Settings.IsEnabled)
                return;

            WWCPWebSocketServer listening;

            lock (servers)
            {

                if (servers.Count == 0)
                {
                    node.Log.Warning($"The WebSocket server of {Protocol.Name} is switched on, and this {node.NodeNoun} speaks no version of {Protocol.Name} that goes over it.",
                                     [.. Setup.LogTags]);
                    return;
                }

                listening = servers[0].Server;

            }

            var wantsTLS = (Settings.ClientAuthentication ?? MessageServerConfiguration.DefaultClientAuthentication).Any(authentication => authentication.IsOverTLS());

            tls = wantsTLS && ServerCertificate.Choose() is not null;

            listening.ServerCertificateChainSelector = tls
                                                           ? (server, client) => ServerCertificate.Current
                                                           : null;

            if (wantsTLS && !tls)
                node.Log.Warning(
                    "HTTP authentication over TLS or a TLS client certificate is configured, but there is no server certificate - so the " +
                    $"WebSocket port of {Protocol.Name} is unencrypted and only HTTP authentication without TLS can be used on it. Make a TLS server " +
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

            foreach (var (version, server) in servers.ToArray())
                node.ServeInboundOfMessageServer(Protocol.ProtocolVersionOf(version), server);

            node.Log.Notice(
                $"The {Setup.LoginNoun}s connect to {(tls ? "wss" : "ws")}://{Settings.Address}:{Settings.TCPPort}/<their name> " +
                $"({(tls ? "TLS" : "unencrypted")}, {Logins.EnabledCount} login(s), {ClientTrust.EnabledCount} accepted chain(s)).",
                [.. Setup.LogTags]
            );

            if (Settings.TakesSSH)
                ServeOverSSH();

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

            StopServingOverSSH($"The WebSocket server of {Protocol.Name} of this {node.NodeNoun} stopped.");

            var all = servers.ToArray();

            foreach (var (version, _) in all)
                node.StopServingInboundOfMessageServer(Protocol.ProtocolVersionOf(version), $"The WebSocket server of {Protocol.Name} of this {node.NodeNoun} stopped.");

            foreach (var (_, server) in all)
                await server.Shutdown($"The {node.NodeNoun} is shutting down.");

            node.Log.Info($"The WebSocket server of {Protocol.Name} has stopped listening.", [.. Setup.LogTags]);

        }

        #endregion


        #region (private) ServeOverSSH() / StopServingOverSSH(Why)

        /// <summary>
        /// Serve the protocol over SSH from now on: the subsystem on the node's
        /// SSH server, each HELLO handed to the server of the version it asks for.
        /// </summary>
        private void ServeOverSSH()
        {

            if (overSSHServed)
                return;

            var all = SshServers.ToArray();

            if (all.Length == 0)
                return;

            // Before the subsystem is there, so that whoever asks for it the
            // moment it is finds itself let in.
            overSSHServed = true;

            try
            {
                node.AddSSHSubsystem(new SSHSubsystem(
                                         Protocol.SshSubsystem,
                                         Protocol.Name,
                                         all.Length == 1
                                             ? all[0].Handler
                                             : SshMessageServer.RoutedBySubprotocol([.. all.Select(server => server.MessageServer)])
                                     ));
            }
            catch (Exception e)
            {
                overSSHServed = false;
                node.Log.Critical($"{Protocol.Name} over SSH could not be served: {e.Message}", [.. Setup.LogTags, "ssh"]);
                return;
            }

            foreach (var (version, server) in sshServers.ToArray())
                node.ServeInboundOfMessageServer(Protocol.ProtocolVersionOf(version), server);

            if (!node.SSHEnabled)
                node.Log.Warning($"{Protocol.Name} over SSH is switched on, but the SSH server of this {node.NodeNoun} is off - so no {Setup.LoginNoun} can reach it over SSH.",
                                 [.. Setup.LogTags, "ssh"]);

            else
                node.Log.Notice($"The {Setup.LoginNoun}s may connect over SSH as well: {node.SSHURL}, subsystem {Protocol.SshSubsystem}, host key {node.SSHHostKey ?? "not known yet"}.",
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

            foreach (var (version, _) in sshServers.ToArray())
                node.StopServingInboundOverSSHOfMessageServer(Protocol.ProtocolVersionOf(version), Why);

            node.RemoveSSHSubsystem(Protocol.SshSubsystem);

        }

        #endregion

        #region (private) VersionOf(Server)

        /// <summary>
        /// The version the given WebSocket server speaks, or null where it is
        /// none of this server's.
        /// </summary>
        private String? VersionOf(AWebSocketEndpoint Server)
        {
            lock (servers)
                return servers.FirstOrDefault(served => ReferenceEquals(served.Server, Server)).Version;
        }

        #endregion

    }

}
