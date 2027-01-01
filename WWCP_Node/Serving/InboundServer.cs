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
    /// <para>
    /// <b>A port may host more than one protocol</b>: a message server hosted
    /// on the port of another server (<see cref="Host"/>, made by
    /// <see cref="WWCPNode.HostMessageServer"/>) has no port of its own. Its
    /// WebSocket servers are handed their WebSockets by the host's listening
    /// one, by the subprotocol a client asks for; it has the host's door - its
    /// logins, accepted chains and sign-ins -, its TLS and its section, and
    /// it listens and stops with the host. A login comes in over the protocols
    /// it may come in over only (<see cref="WebSocketLogins.WhyMayNotComeInOver"/>),
    /// and each protocol lets in whom it lets in: the host's
    /// <see cref="LetInOthers"/> is never asked of another protocol's server.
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

        private readonly   List<InboundServer>         hosted    = [];
        private            MessageServerConfiguration  settings  = default!;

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
        /// <remarks>
        /// A server hosted on the port of another has the host's - all but the
        /// subprotocols it offers, which are its own section's.
        /// </remarks>
        public MessageServerConfiguration  Settings
        {
            get => Host is InboundServer host
                       ? host.Settings with { Subprotocols = settings.Subprotocols }
                       : settings;
            private set => settings = value;
        }

        /// <summary>
        /// The server on whose port this one is hosted, or null where it has a
        /// port of its own.
        /// </summary>
        public InboundServer?              Host                 { get; }

        /// <summary>
        /// The servers hosted on the port of this one, in the order they were added.
        /// </summary>
        public IReadOnlyList<InboundServer> Hosted
        {
            get
            {
                lock (hosted)
                    return [.. hosted];
            }
        }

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
        /// The section as it is saved, every field filled in that has a
        /// default: what the page of the server shows - see <see cref="Settings"/>
        /// for what is in effect, where a field waits for the next start.
        /// </summary>
        public MessageServerConfiguration  Saved
            => Host is not null
                   ? Host.Saved with { Subprotocols = Configured.Subprotocols ?? Setup.DefaultSubprotocols }
                   : EffectiveOf(Configured, Setup);

        /// <summary>
        /// The fields saved and not in effect: what is decided when the port
        /// opens - its address, its number, the subprotocols, the oldest TLS -
        /// waits for the next start. Empty where everything saved is in effect.
        /// A server hosted on the port of another says that one's.
        /// </summary>
        public IReadOnlyList<String>       WaitingForARestart
            => Host is not null
                   ? Host.WaitingForARestart
                   : Settings.NeedsARestartFor(EffectiveOf(Configured, Setup));

        /// <summary>
        /// The subprotocols the server can offer, which its section may choose
        /// from: those of the kind, where it says them.
        /// </summary>
        public virtual IReadOnlyList<String> KnownSubprotocols
            => Setup.DefaultSubprotocols ?? [];

        /// <summary>
        /// The UDP port WebSockets are taken over HTTP/3 on, or null while
        /// none are.
        /// </summary>
        public virtual IPPort?             HTTP3Port
            => null;

        /// <summary>
        /// Why WebSockets are not taken over HTTP/3, although the section asks
        /// for it - or null, where they are, or are not asked for.
        /// </summary>
        public virtual String?             WhyNoHTTP3
            => Settings.TakesHTTP3 && !tls
                   ? "HTTP/3 is QUIC, which is TLS always, and the port is unencrypted"
                   : null;

        /// <summary>
        /// Whether the port has anything to present: an identity of the store
        /// for its listener - or for every listener - or the carrier of a
        /// server key of it.
        /// </summary>
        public Boolean                     HasCertificate
            => ServerCertificate.Choose() is not null;

        /// <summary>
        /// What a client pins to reach the port: the key pin of what it
        /// presents, or null on an unencrypted port.
        /// </summary>
        public KeyPin?                     KeyPin
            => tls
                   ? ServerCertificate.Entry?.KeyPin
                   : null;

        /// <summary>
        /// The key pins of the port's server keys whose end has not passed -
        /// the one presented now first, then by their start, the latest first:
        /// what its clients are to have pinned. Empty on an unencrypted port.
        /// </summary>
        public IReadOnlyList<KeyPin>       KeyPins
            => tls
                   ? [.. node.Certificates.PinnedServerKeys(ServerCertificate.Listener).Select(key => key.KeyPin)]
                   : [];

        /// <summary>
        /// The key pin of the port's server key whose start lies ahead and
        /// comes first - the "next key" of the model before keys had a start
        /// and an end - or null where there is none.
        /// </summary>
        public KeyPin?                     NextKeyPin
        {
            get
            {
                node.Certificates.GetCurrentAndNextKey(ServerCertificate.Listener, out var next);
                return next?.KeyPin;
            }
        }

        /// <summary>
        /// Where the clients are told to connect: the first name it is reached
        /// as, or the address it listens on, and its port.
        /// </summary>
        public String                      URL
        {
            get
            {
                var saved = Saved;
                return $"{(tls ? "wss" : "ws")}://" +
                       $"{(saved.ReachableAs is { Count: > 0 } names ? names[0] : saved.Address?.ToString() ?? "0.0.0.0")}:" +
                       $"{(saved.TCPPort ?? Setup.DefaultTCPPort).ToUInt16()}";
            }
        }

        /// <summary>
        /// The names of those connected over the protocol right now, over a
        /// WebSocket or over SSH, in order: said to be connected, or still in
        /// (<see cref="InNow"/>) - as one whose connection is taken away is,
        /// until it is let go of after the store's lock.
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
                               Concat (InNow).
                               Distinct(StringComparer.Ordinal).
                               Order  (StringComparer.Ordinal)];

            }
        }

        /// <summary>
        /// The names of those in over the protocol now, as the server itself
        /// serves them: until they are let go of, also once their connection
        /// is no longer written down.
        /// </summary>
        protected abstract IEnumerable<String> InNow { get; }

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
        /// <param name="Host">The server on whose port it is hosted - whose door, TLS and section it has -, or null for a port of its own.</param>
        protected InboundServer(WWCPNode            Node,
                                String              Name,
                                ConnectionUse       Use,
                                String              SshSubsystem,
                                MessageServerSetup  Setup,
                                WebSocketLogins?    Logins        = null,
                                ClientTrustStore?   ClientTrust   = null,
                                WebSocketSignIns?   SignIns       = null,
                                InboundServer?      Host          = null)
        {

            if ((Logins is null) != (ClientTrust is null) ||
                (Logins is null) != (SignIns     is null))
                throw new ArgumentException("A door is shared whole - its logins, its accepted chains and its sign-ins - or not at all.");

            if (Host is not null)
            {

                if (Logins is not null)
                    throw new ArgumentException("A server hosted on the port of another has the host's door, and no other.");

                if (!ReferenceEquals(Host.Node, Node))
                    throw new ArgumentException($"The server of {Host.Name} is another node's.", nameof(Host));

                if (Host.Host is not null)
                    throw new ArgumentException($"The server of {Host.Name} is hosted on the port of {Host.Host.Name} itself, and hosts nothing.", nameof(Host));

                // Of the same protocol it may be, as a binding of its own - the
                // REST tunnel of OpenADR beside its messages -; whether the two
                // share a version the node asks before it keeps it (Versions is
                // not known before the kind's constructor has run).

                Logins       = Host.Logins;
                ClientTrust  = Host.ClientTrust;
                SignIns      = Host.SignIns;

            }

            this.Host          = Host;

            this.node          = Node;
            this.Name          = Name;
            this.Use           = Use;
            this.SshSubsystem  = SshSubsystem;
            this.Setup         = Setup;
            this.Configured    = Setup.Configuration ?? new MessageServerConfiguration();
            this.Settings      = EffectiveOf(Configured, Setup);
            this.Port          = Host?.Port ?? Setup.Port ?? new NodePort($"The WebSocket server of {Name}");

            var directory      = Path.GetDirectoryName(Path.GetFullPath(Node.ConfigFile.Path)) ?? ".";

            if (Setup.SubDirectory is String subDirectory)
                directory = Path.Combine(directory, subDirectory);

            #region What it presents, out of the node's store

            // The host's, where it is hosted: the TLS of the port is the listener's.
            if (Host is not null)
                ServerCertificate = Host.ServerCertificate;

            else
            {
                Node.ListenerCertificates.KeepServingLast(Setup.Listener);
                ServerCertificate = Node.ListenerCertificates.For(Setup.Listener, PortText);
            }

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

            this.Logins.OnChanged       += () => {
                foreach (var server in WebSocketServers)
                    this.SignIns!.ApplyLogins(server);
                WhoMayComeInChanged();
            };

            this.ClientTrust.OnChanged  += WhoMayComeInChanged;

            // Whoever is in by what was taken away is let go of: over SSH and
            // DNS over TLS, over a connection written down, and anybody else -
            // a charging station at a node of OCPP.
            void WhoMayComeInChanged()
            {
                Node.RecheckSSHSessions();
                LoginsChanged();
                this.SignIns!.LetGoOfWhoIsNoLongerLetIn();
            }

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
                               // The server a connection arrives at says who it is let in as,
                               // where the port hosts more than one protocol.
                               InboundConnectionOf:  (server, name) => ServerAt(server).InboundConnectionOf(server, name),
                               LetInAsInbound:       WWCPNode.LetInAsInboundOfMessageServer,
                               LetInOthers:          (connection, login, how, detail, certificate) => ServerAt(connection.WebSocketServer).LetInOthers(connection, login, how, detail, certificate),
                               Words:                Setup.Words,
                               ProtocolOf:           server => ServerAt(server).Use
                           );

            #endregion

            #region The protocol over SSH, on the node's SSH server

            sshSignIns = new LoginSSHSignIns(
                             this.Logins,
                             SshSubsystem,
                             () => overSSHServed,
                             Node.TimeProvider,
                             () => Node.SSHSubsystems.Select(subsystem => subsystem.Name),
                             SubsystemOfLogin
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


        #region Versions / Serves(Connection) / SharesAVersionWith(Other)

        /// <summary>
        /// The versions of its protocol this server serves - or null for every
        /// version of it, where it says none.
        /// </summary>
        /// <remarks>
        /// Two servers of one protocol may be kept by a node where they share no
        /// version: OpenADR's messages and its REST tunnel, each a binding of
        /// its own, on one port.
        /// </remarks>
        public virtual IReadOnlyList<ProtocolVersion>? Versions
            => null;

        /// <summary>
        /// Whether the given connection is one of this server: of its protocol -
        /// and, where the node has another server of the same protocol, of a
        /// version this one serves.
        /// </summary>
        /// <param name="Connection">A connection of the node.</param>
        public Boolean Serves(ConnectionEntry Connection)

            => Connection.Use == Use &&
               (Versions is not IReadOnlyList<ProtocolVersion> versions ||
                versions.Contains(Connection.Protocol) ||
                !node.HasAnotherServerOf(this));

        /// <summary>
        /// Whether the given server is of the same protocol as this one and
        /// serves a version this one serves - every version, where either says
        /// none.
        /// </summary>
        /// <param name="Other">Another server.</param>
        public Boolean SharesAVersionWith(InboundServer Other)

            => Other.Use == Use &&
               (Versions       is not { Count: > 0 } versions ||
                Other.Versions is not { Count: > 0 } others   ||
                versions.Intersect(others).Any());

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
               SignIns.LoginLetsIn(name) &&
               // A login that may come in over this protocol no longer is let
               // go of; rights that shrink take effect from the next message.
               Logins.WhyMayNotComeInOver(WebSocketLogins.LoginOf(name), Use) is null;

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

                if (Logins.WhyMayNotComeInOver(sshLogin.Login, Use) is String notOver)
                    return $"{notOver}.";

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

            if (Host is not null)
            {
                StartHosted();
                return;
            }

            await StartThePort();

            foreach (var hostedServer in Hosted)
                hostedServer.StartHosted();

        }

        /// <summary>
        /// Listen on the port of this server.
        /// </summary>
        private async Task StartThePort()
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

            // The socket of its port, where systemd handed one over.
            if (node.HandedOverSocketFor(Settings.TCPPort ?? Setup.DefaultTCPPort, $"The WebSocket server of {Name}") is Socket handedOver)
                listening.TCPListener.ListenOn(handedOver);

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

        #region (private) StartHosted()

        /// <summary>
        /// Listen on the port of the host, as it does: where it listens, and the
        /// SSH subsystem where its section says so.
        /// </summary>
        private void StartHosted()
        {

            if (started || Host is null)
                return;

            if (node.Connections is null)
                throw new InvalidOperationException($"A server of this {node.NodeNoun} others connect to writes down who connects in its connection store: call UseConnections first.");

            // A port switched off, or not listening: nothing to listen on.
            if (!Host.Running)
            {
                Started();
                return;
            }

            if (WebSocketServers.Count == 0)
            {
                node.Log.Warning($"The WebSocket server of {Name} is hosted on {Host.PortText}, and this {node.NodeNoun} speaks no version of {Name} that goes over it.",
                                 [.. Setup.LogTags]);
                return;
            }

            tls      = Host.TLS;
            started  = true;

            Listening();
            SayListening();

            if (Settings.TakesSSH)
                ServeOverSSH();

            if (Setup.ServiceType is String serviceType)
                node.AnnounceService(new MulticastDNSService(
                                         serviceType,
                                         ServiceInstance,
                                         Settings.TCPPort ?? Setup.DefaultTCPPort,
                                         [ $"tls={(tls ? 1 : 0)}", "path=/", .. ServiceText() ]
                                     ));

            Started();

        }

        #endregion

        #region (internal) Stop()

        /// <summary>
        /// Stop listening: whoever is in is let go of.
        /// </summary>
        protected internal async Task Stop()
        {

            // What is hosted on the port stops first: it goes with it.
            foreach (var hostedServer in Hosted)
                await hostedServer.Stop();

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
        /// The logins changed, and the servers of the port have them already -
        /// or the accepted chains did.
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

        #region (private) ServerAt(Server) / SubsystemOfLogin(Login)

        /// <summary>
        /// The server of the port the given WebSocket server is of: one hosted
        /// here, or this one.
        /// </summary>
        private InboundServer ServerAt(Object? Server)
        {

            foreach (var hostedServer in Hosted)
                if (hostedServer.WebSocketServers.Any(server => ReferenceEquals(server, Server)))
                    return hostedServer;

            return this;

        }

        /// <summary>
        /// The SSH subsystem the given login is let in to - or none, where it may
        /// come in over none of the protocols of the port: that of a protocol
        /// hosted here, where the login is written down as a connection of it
        /// over SSH, and what the kind says otherwise (<see cref="SSHSubsystemOfLogin"/>).
        /// </summary>
        private String? SubsystemOfLogin(User_Id Login)
        {

            var name = Login.ToString();

            foreach (var hostedServer in Hosted)
                if (hostedServer.OverSSHServed &&
                    Logins.WhyMayNotComeInOver(Login, hostedServer.Use) is null &&
                    node.Connections?.Connections.Any(entry => entry.Inbound &&
                                                               entry.IsSSH &&
                                                               hostedServer.Serves(entry) &&
                                                               entry.InboundName == name) == true)
                {
                    return hostedServer.SshSubsystem;
                }

            var subsystem = SSHSubsystemOfLogin(Login);

            // The kind's own protocol, as far as the login may come in over it;
            // what the kind says of another is the kind's.
            return subsystem != SshSubsystem || Logins.WhyMayNotComeInOver(Login, Use) is null
                       ? subsystem
                       : null;

        }

        #endregion

        #region (protected internal virtual) Actions / Presets

        /// <summary>
        /// The actions of the protocol, and what each needs: what the
        /// permissions of a rights profile allow - see <see cref="MessageServerProtocol.Actions"/>.
        /// None here.
        /// </summary>
        protected internal virtual IReadOnlyList<ActionPermission>? Actions
            => null;

        /// <summary>
        /// The rights profiles the protocol brings - see <see cref="MessageServerProtocol.Presets"/>.
        /// None here.
        /// </summary>
        protected internal virtual IEnumerable<RightsProfile> Presets
            => [];

        #endregion

        #region (internal) RouteOnto(Before, Listener)

        /// <summary>
        /// Have the WebSocket servers of this hosted server handed their
        /// WebSockets by the given listener of the host - and no longer by the
        /// one before, where its networking nodes were replaced.
        /// </summary>
        /// <param name="Before">The listener of the host before, or null.</param>
        /// <param name="Listener">The listener of the host now.</param>
        internal void RouteOnto(AWebSocketServer?  Before,
                                AWebSocketServer   Listener)
        {
            foreach (var server in WebSocketServers)
            {
                Before?.StopRouting(server);
                Listener.RouteBySubprotocol(server);
            }
        }

        /// <summary>
        /// The WebSocket server of the port that listens: the first.
        /// </summary>
        internal AWebSocketServer? Listener
            => WebSocketServers.Count > 0 ? WebSocketServers[0] : null;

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

            // The port speaks this protocol, and what it brings of rights
            // profiles is written into the file of its logins - once.
            Logins.AddPortProtocol(Use);

            if (Logins.WritePresets(Presets) is String notWritten)
                node.Log.Warning($"The rights profiles {Name} brings could not be written: {notWritten}", [.. Setup.LogTags, "auth", "rights"]);

            // A hosted server is the host's over SSH as well: a node has one
            // kind of SSH logins, and the host's give its subsystem.
            if (Host is not null)
            {
                lock (Host.hosted)
                    Host.hosted.Add(this);
            }

            else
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

            // Hosted: as the host's port is now.
            if (Host is not null)
            {

                if (!Settings.IsEnabled || !Host.Running)
                {
                    await Stop();
                    return;
                }

                if (!started)
                {
                    StartHosted();
                    return;
                }

                if (Settings.TakesSSH)
                    ServeOverSSH();
                else
                    StopServingOverSSH($"{Name} over SSH was switched off");

                return;

            }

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

            foreach (var hostedServer in Hosted)
                await hostedServer.ApplySettings();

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
