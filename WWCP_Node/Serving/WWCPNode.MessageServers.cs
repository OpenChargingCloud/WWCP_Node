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

using org.GraphDefined.Vanaheimr.Hermod.Messaging;

using cloud.charging.open.protocols.WWCP.SSH;
using cloud.charging.open.protocols.WWCP.WebSockets;
using cloud.charging.open.protocols.WWCP.Node.Serving;
using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.Connections;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// The message servers of a node - see <see cref="MessageServer"/> - and the
    /// connection store of a node that has one, beside the connections it
    /// makes itself.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A kind of node that speaks a protocol of messages with whoever connects
    /// to it gives itself a connection store with <see cref="UseConnections"/>
    /// and a message server per protocol with <see cref="AddMessageServer"/>,
    /// when it is made. From then on the node does the rest: the servers
    /// listen once the web interface does - before the node calls itself
    /// started, so that a port that can not be had ends the start -, the
    /// connections it makes by itself are made once it is started, and both
    /// are let go of when it stops.
    /// </para>
    /// <para>
    /// Whether the login of an inbound connection lets it in, and why it can
    /// not sign in, is its message server's to say, where the kind says
    /// nothing else (<see cref="InboundLoginLetsIn"/>, <see cref="WhyInboundCanNotSignIn"/>).
    /// </para>
    /// <para>
    /// A protocol that goes as a stream of bytes - Modbus, beside Modbus/TCP
    /// and Modbus/TLS - has a stream server instead (<see cref="AddStreamServer"/>,
    /// <see cref="StreamServer"/>): the same port, logins and door, and each
    /// connection handed to the kind of node as the stream it is.
    /// </para>
    /// </remarks>
    public partial class WWCPNode
    {

        #region Data

        // The lists are locked in one order: otherServers first, then
        // messageServers or streamServers - InboundServers, ServersOfTheNode
        // and AddInboundServer hold otherServers while they take the other
        // two. Under the lock of messageServers or streamServers nothing else
        // is locked and no server is asked anything: a server asked whether it
        // serves a connection looks at all the servers of the node
        // (InboundServer.Serves, HasAnotherServerOf), which takes otherServers.
        private readonly List<MessageServer>  messageServers  = [];
        private readonly List<StreamServer>   streamServers   = [];
        private readonly List<InboundServer>  otherServers    = [];
        private readonly HashSet<InboundServer> startedByTheKind = [];

        private volatile Boolean              connectsByItself;
        private volatile Boolean              usesConnections;

        #endregion

        #region Properties

        /// <summary>
        /// The message servers of this node, in the order they were added.
        /// </summary>
        public IReadOnlyList<MessageServer> MessageServers
        {
            get
            {
                lock (messageServers)
                    return [.. messageServers];
            }
        }

        /// <summary>
        /// The stream servers of this node, in the order they were added.
        /// </summary>
        public IReadOnlyList<StreamServer> StreamServers
        {
            get
            {
                lock (streamServers)
                    return [.. streamServers];
            }
        }

        /// <summary>
        /// Every server others connect to: the message servers, then the stream servers.
        /// </summary>
        private IReadOnlyList<InboundServer> InboundServers
        {
            get
            {
                lock (otherServers)
                    return [.. MessageServers, .. StreamServers, .. otherServers];
            }
        }

        /// <summary>
        /// The servers this node starts and stops itself: all but those the
        /// kind starts at a moment of its own.
        /// </summary>
        private IReadOnlyList<InboundServer> ServersOfTheNode
        {
            get
            {
                lock (otherServers)
                    return [.. InboundServers.Where(server => !startedByTheKind.Contains(server) &&
                                                              server.Host is null)];
            }
        }

        #endregion


        #region (protected) UseConnections(Rules, SshKeyComment, params LogTags)

        /// <summary>
        /// Give this node its connection store - beside the configuration file -,
        /// the key pinning of the servers it connects to, and the SSH key it
        /// signs in with where it connects over ssh://.
        /// </summary>
        /// <remarks>
        /// A connection changed while the node connects by itself is let go of
        /// and connected again as it is written now.
        /// </remarks>
        /// <param name="Rules">What may be written down as a connection of this node.</param>
        /// <param name="SshKeyComment">The comment of its SSH key: "hub@host".</param>
        /// <param name="LogTags">What the log says of each line about a connection, beside "connections".</param>
        protected ConnectionStore UseConnections(ConnectionRules  Rules,
                                                 String           SshKeyComment,
                                                 params String[]  LogTags)
        {

            var directory = Path.GetDirectoryName(Path.GetFullPath(ConfigFile.Path)) ?? ".";

            Connections = new ConnectionStore(
                              Path.Combine(directory, ConnectionStore.DefaultDirectoryName),
                              TimeProvider,
                              NodeNoun,
                              Rules
                          );

            Connections.OnConnectionsChanged += () => {
                                                    if (connectsByItself)
                                                        _ = ApplyConnectionChanges();
                                                };

            // The hosts of its OCPP connections are names this node dials (DNS Push).
            Connections.OnConnectionsChanged += () => _ = ReconcileDNSSubscriptionsAsync();

            Connections.KnownCertificateIds  = () => Certificates.ByKind(CertificateKind.TLSIdentity).Select(entry => entry.Id);
            Connections.OnNotice            += (level, message) => Log.Log(level, message, [.. LogTags, "connections"]);
            Connections.OnSshHostKeysChanged += WhenSshHostKeysChanged;

            // How the servers this node connects to over wss:// are believed by
            // their key pins, where they are.
            keyPinning = NewKeyPinning();

            SshKey = new SshClientKey(
                         Path.Combine(Connections.Path, SshClientKey.DirectoryName),
                         SshKeyComment,
                         NodeNoun: NodeNoun
                     );

            SshKey.OnNotice += (level, message) => Log.Log(level, message, [.. LogTags, "connections", "ssh", "security"]);

            usesConnections = true;

            // What peers may do: refused when saved, told when changed, the
            // presets of the protocols given so far written (section 3.6 of
            // Node-Connections-Concept.md).
            UsePeerRights();

            return Connections;

        }

        #endregion

        #region (protected) AddMessageServer(Protocol, Setup)

        /// <summary>
        /// Give this node a message server of the given protocol: its logins and
        /// accepted chains read, one WebSocket server per version, nothing
        /// listening until the node starts.
        /// </summary>
        /// <remarks>
        /// After <see cref="UseConnections"/>: whoever connects is written down
        /// in the connection store.
        /// </remarks>
        /// <param name="Protocol">The protocol it speaks.</param>
        /// <param name="Setup">What it is made with beside its protocol.</param>
        protected MessageServer AddMessageServer(MessageServerProtocol  Protocol,
                                                 MessageServerSetup     Setup)
        {

            if (!usesConnections)
                throw new InvalidOperationException($"A message server of this {NodeNoun} writes down who connects in its connection store: call UseConnections first.");

            if (ServerOfAVersionOf(Protocol.Use, [.. Protocol.Versions.Select(Protocol.ProtocolVersionOf)]) is not null)
                throw new InvalidOperationException($"This {NodeNoun} has a server of {Protocol.Name} already.");

            var messageServer = new MessageServer(this, Protocol, Setup);

            lock (messageServers)
                messageServers.Add(messageServer);

            messageServer.Register();

            return messageServer;

        }

        #endregion

        #region (protected) HostMessageServer(Host, Protocol, Setup)

        /// <summary>
        /// Give this node a message server of the given protocol hosted on the
        /// port of the given server - OCPI on the station port of a CSMS: one
        /// WebSocket server per version, each handed its WebSockets by the
        /// host's listener by the subprotocol a client asks for; the host's
        /// door, TLS and section; listening and stopping with the host.
        /// </summary>
        /// <remarks>
        /// Of its own section only the subprotocols it offers count; its setup
        /// says what is said of it and of who signs in at it.
        /// </remarks>
        /// <param name="Host">A server of this node with a port of its own.</param>
        /// <param name="Protocol">The protocol it speaks.</param>
        /// <param name="Setup">What it is made with beside its protocol.</param>
        protected MessageServer HostMessageServer(InboundServer          Host,
                                                  MessageServerProtocol  Protocol,
                                                  MessageServerSetup     Setup)
        {

            if (!InboundServers.Contains(Host))
                throw new InvalidOperationException($"The server of {Host.Name} is none this {NodeNoun} keeps.");

            if (ServerOfAVersionOf(Protocol.Use, [.. Protocol.Versions.Select(Protocol.ProtocolVersionOf)]) is not null)
                throw new InvalidOperationException($"This {NodeNoun} has a server of {Protocol.Name} already.");

            return AddInboundServer(new MessageServer(this, Protocol, Setup, Host: Host));

        }

        #endregion

        #region (protected) AddStreamServer(Protocol, Setup)

        /// <summary>
        /// Give this node a stream server of the given protocol: its logins and
        /// accepted chains read, its WebSocket server made, nothing listening
        /// until the node starts.
        /// </summary>
        /// <remarks>
        /// After <see cref="UseConnections"/>: whoever connects is written down
        /// in the connection store.
        /// </remarks>
        /// <param name="Protocol">The protocol it speaks.</param>
        /// <param name="Setup">What it is made with beside its protocol.</param>
        protected StreamServer AddStreamServer(StreamServerProtocol  Protocol,
                                               MessageServerSetup    Setup)
        {

            if (!usesConnections)
                throw new InvalidOperationException($"A stream server of this {NodeNoun} writes down who connects in its connection store: call UseConnections first.");

            if (ServerOfAVersionOf(Protocol.Version.Use, [ Protocol.Version ]) is not null)
                throw new InvalidOperationException($"This {NodeNoun} has a server of {Protocol.Name} already.");

            var streamServer = new StreamServer(this, Protocol, Setup);

            lock (streamServers)
                streamServers.Add(streamServer);

            streamServer.Register();

            return streamServer;

        }

        #endregion

        #region (protected) HostStreamServer(Host, Protocol, Setup)

        /// <summary>
        /// Give this node a stream server of the given protocol hosted on the
        /// port of the given server - the REST tunnel of OpenADR beside its
        /// messages: handed its WebSockets by the host's listener by the
        /// subprotocol a client asks for; the host's door, TLS and section;
        /// listening and stopping with the host.
        /// </summary>
        /// <remarks>
        /// The host may be of the same protocol where the two share no version
        /// (<see cref="InboundServer.Versions"/>): each then serves the
        /// connections of its own, and over SSH a login is let in to the
        /// subsystem of the one it is written down for.
        /// </remarks>
        /// <param name="Host">A server of this node with a port of its own.</param>
        /// <param name="Protocol">The protocol it speaks.</param>
        /// <param name="Setup">What it is made with beside its protocol.</param>
        protected StreamServer HostStreamServer(InboundServer         Host,
                                                StreamServerProtocol  Protocol,
                                                MessageServerSetup    Setup)
        {

            if (!usesConnections)
                throw new InvalidOperationException($"A stream server of this {NodeNoun} writes down who connects in its connection store: call UseConnections first.");

            if (!InboundServers.Contains(Host))
                throw new InvalidOperationException($"The server of {Host.Name} is none this {NodeNoun} keeps.");

            if (ServerOfAVersionOf(Protocol.Version.Use, [ Protocol.Version ]) is not null)
                throw new InvalidOperationException($"This {NodeNoun} has a server of {Protocol.Name} already.");

            return AddInboundServer(new StreamServer(this, Protocol, Setup, Host: Host));

        }

        #endregion

        #region (private) ServerOfAVersionOf(Use, Versions) / (internal) HasAnotherServerOf(Server)

        /// <summary>
        /// The server of the given protocol that serves one of the given
        /// versions - any of it, where either side names none -, or null.
        /// </summary>
        /// <param name="Use">The protocol.</param>
        /// <param name="Versions">The versions a new server would serve.</param>
        private InboundServer? ServerOfAVersionOf(ConnectionUse                   Use,
                                                  IReadOnlyList<ProtocolVersion>  Versions)

            => InboundServers.FirstOrDefault(server => server.Use == Use &&
                                                       (Versions.Count == 0 ||
                                                        server.Versions is not { Count: > 0 } versions ||
                                                        versions.Intersect(Versions).Any()));

        /// <summary>
        /// Whether this node keeps a server of the protocol of the given one
        /// beside it.
        /// </summary>
        /// <param name="Server">A server of this node.</param>
        internal Boolean HasAnotherServerOf(InboundServer Server)

            => InboundServers.Any(server => !ReferenceEquals(server, Server) &&
                                            server.Use == Server.Use);

        #endregion

        #region (protected) AddInboundServer(Server, StartsWithTheNode = true)

        /// <summary>
        /// A server others connect to that the kind made itself - a message
        /// server of its own kind, say, that lets in more than who is written
        /// down -, kept by this node as the servers it makes are: one per
        /// version of a protocol, whatever its transport.
        /// </summary>
        /// <param name="Server">The server; nothing listens yet.</param>
        /// <param name="StartsWithTheNode">Whether this node starts and stops it with itself; the kind does, at a moment of its own, where not.</param>
        protected TServer AddInboundServer<TServer>(TServer  Server,
                                                    Boolean  StartsWithTheNode   = true)

            where TServer : InboundServer

        {

            // Whether there is a connection store is asked when the server
            // starts (InboundServer.Start): a kind of OCPP builds its store
            // itself, and may do so after its station port (round 3 of
            // Node-Connections-Concept.md makes it UseConnections).

            if (!ReferenceEquals(Server.Node, this))
                throw new InvalidOperationException($"The server of {Server.Name} is another node's.");

            if (Server.Host is InboundServer host && !InboundServers.Contains(host))
                throw new InvalidOperationException($"The server of {Server.Name} is hosted on the server of {host.Name}, which is none this {NodeNoun} keeps.");

            lock (otherServers)
            {

                if (InboundServers.Any(server => server.SharesAVersionWith(Server)))
                    throw new InvalidOperationException($"This {NodeNoun} has a server of {Server.Name} already.");

                switch (Server)
                {

                    case MessageServer messageServer:
                        lock (messageServers)
                            messageServers.Add(messageServer);
                        break;

                    case StreamServer streamServer:
                        lock (streamServers)
                            streamServers.Add(streamServer);
                        break;

                    default:
                        otherServers.Add(Server);
                        break;

                }

                if (!StartsWithTheNode)
                    startedByTheKind.Add(Server);

            }

            Server.Register();

            // Hosted on a port that listens already: it listens with it.
            if (Server.Host is { Running: true })
                Server.Start().GetAwaiter().GetResult();

            return Server;

        }

        #endregion

        #region MessageServerOf(Connection)

        /// <summary>
        /// The message server of the protocol of the given connection, or none.
        /// </summary>
        /// <remarks>
        /// Asked of a copy of the list, outside its lock: Serves takes the lock
        /// of the other servers, which a node stopping holds while it waits for
        /// this one - a connection made while the node stopped hung both (found
        /// in HostedStreamServerTests.StopAndRemove).
        /// </remarks>
        /// <param name="Connection">A connection of this node.</param>
        public MessageServer? MessageServerOf(ConnectionEntry Connection)

            => MessageServers.FirstOrDefault(server => server.Serves(Connection));

        /// <summary>
        /// The stream server of the protocol of the given connection, or none.
        /// </summary>
        /// <remarks>
        /// Asked of a copy of the list, outside its lock - see <see cref="MessageServerOf"/>.
        /// </remarks>
        /// <param name="Connection">A connection of this node.</param>
        public StreamServer? StreamServerOf(ConnectionEntry Connection)

            => StreamServers.FirstOrDefault(server => server.Serves(Connection));

        #endregion


        #region (private) StartMessageServers() / StopMessageServers()

        /// <summary>
        /// Let every message server and stream server listen - the ones the file switches on.
        /// </summary>
        private async Task StartMessageServers()
        {
            foreach (var server in ServersOfTheNode)
                await server.Start();
        }

        /// <summary>
        /// Stop every message server and stream server: whoever is in is let go
        /// of. A server that fails to stop does not keep the others listening.
        /// </summary>
        private async Task StopMessageServers()
        {
            foreach (var server in ServersOfTheNode)
            {
                try
                {
                    await server.Stop();
                }
                catch (Exception e)
                {
                    Log.Warning($"The WebSocket server of {server.Name} could not be stopped: {e.Message}", [.. server.Setup.LogTags]);
                }
            }
        }

        #endregion

        #region (private) ConnectByItself() / HangUpByItself()

        /// <summary>
        /// Make every connection of the store that connects by itself, once the
        /// node is started - where it has a store of its own (<see cref="UseConnections"/>).
        /// </summary>
        /// <remarks>
        /// Nothing here throws: a connection that can not be made is a line in
        /// the log and a state the page shows.
        /// </remarks>
        private async Task ConnectByItself()
        {

            if (!usesConnections)
                return;

            connectsByItself = true;

            var ownConnections = Connections.Connections.Count(connection => connection.AutoConnect && !connection.Inbound);

            if (ownConnections > 0)
                Log.Notice($"This {NodeNoun} makes {ownConnections} connection{(ownConnections == 1 ? "" : "s")} by itself.",
                           "connections");

            try
            {
                await ConnectConfiguredConnections();
            }
            catch (Exception e)
            {
                Log.Warning($"The connections of this {NodeNoun} could not be made: {e.Message}", "connections");
            }

        }

        /// <summary>
        /// Hang up on everything this node connected to by itself.
        /// </summary>
        private async Task HangUpByItself()
        {

            if (!connectsByItself)
                return;

            connectsByItself = false;

            try
            {
                await HangUp();
            }
            catch (Exception e)
            {
                Log.Warning($"Hanging up on what this {NodeNoun} connected to failed: {e.Message}", "connections");
            }

        }

        #endregion


        #region (internal) What a message server asks of the node

        // A message server is the node's, not the kind's: what it asks of the
        // node is what a kind of node asks, and the same for every kind.

        internal void SetConnectingOfMessageServer(ConnectionUse       Use,
                                                   ConnectingProtocol  Protocol)

            => SetConnectingOf(Use, Protocol);

        internal ConnectionEntry? InboundConnectionOfMessageServer(ProtocolVersion  Version,
                                                                   String           Name)

            => InboundConnectionOf(Version, Name);

        internal static void LetInAsInboundOfMessageServer(IMessageConnection  Connection,
                                                           ConnectionEntry     Entry)

            => LetInAsInbound(Connection, Entry);

        internal void FollowInboundConnectionsOfMessageServers()

            => FollowInboundConnections();

        internal void RecordOfInboundServer(ConnectionEntry   Connection,
                                            ConnectionStatus  Status,
                                            String            What)

            => Record(Connection, Status, What);

        internal void ServeInboundOfMessageServer(ProtocolVersion      Version,
                                                  WWCPWebSocketServer  Server)

            => ServeInbound(Version, Server);

        internal void ServeInboundOfMessageServer(ProtocolVersion  Version,
                                                  WWCPSshServer    Server)

            => ServeInbound(Version, Server);

        internal void StopServingInboundOfMessageServer(ProtocolVersion  Version,
                                                        String           Why)

            => StopServingInbound(Version, Why);

        internal void StopServingInboundOverSSHOfMessageServer(ProtocolVersion  Version,
                                                               String           Why)

            => StopServingInboundOverSSH(Version, Why);

        #endregion

    }

}
