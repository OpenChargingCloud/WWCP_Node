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
    /// <param name="Port">What the port is called where it cannot be opened; "The WebSocket server of" the protocol where null.</param>
    public sealed record MessageServerSetup(MessageServerConfiguration?  Configuration,
                                            IPPort                       DefaultTCPPort,
                                            String                       Listener,
                                            String                       LoginNoun,
                                            WebSocketSignInWords         Words,
                                            IReadOnlyList<String>        LogTags,
                                            String                       SectionName              = MessageServerConfiguration.DefaultSectionName,
                                            String?                      SubDirectory             = null,
                                            IReadOnlyList<String>?       DefaultSubprotocols      = null,
                                            UInt32?                      DefaultMaxConnections    = null,
                                            TimeSpan?                    DefaultPingEvery         = null,
                                            String?                      ServiceType              = null,
                                            String?                      ServiceTypeOverSSH       = null,
                                            NodePort?                    Port                     = null);


    /// <summary>
    /// A WebSocket server of a node - and the SSH subsystem beside it - that
    /// whoever speaks a protocol of messages with the node connects to, as a
    /// CPO and an EMSP connect to a roaming hub to speak OCPI over a WebSocket
    /// or over SSH rather than over HTTP.
    /// </summary>
    /// <remarks>
    /// <para>
    /// What every server others connect to has - who is written down, who
    /// signs in, the port and the SSH subsystem - is its <see cref="InboundServer"/>.
    /// What is its own are the messages: they go through the protocol's
    /// networking node, which makes the node's own connections of the
    /// protocol as well.
    /// </para>
    /// <para>
    /// <b>One server per version</b>, as a node of OCPP has one per version: the
    /// first listens and hands every WebSocket to the one of the subprotocol it
    /// asks for, and the subsystem hands a HELLO to the one of its subprotocol.
    /// A connection is let in at the server of its own version, and at no
    /// other.
    /// </para>
    /// <para>
    /// <b>Hosted on the port of another server</b> - OCPI on the station port
    /// of a CSMS -, none of its servers listens: each is handed its WebSockets
    /// by the host's listening server, by the subprotocol a client asks for.
    /// </para>
    /// <para>
    /// Made by <see cref="WWCPNode.AddMessageServer"/>, or by
    /// <see cref="WWCPNode.HostMessageServer"/> on the port of another.
    /// </para>
    /// </remarks>
    public class MessageServer : InboundServer
    {

        #region Data

        private readonly List<(String Version, WWCPWebSocketServer Server, AWWCPNetworkingNode Node)>  servers     = [];
        private readonly List<(String Version, WWCPSshServer Server, AWWCPNetworkingNode Node)>        sshServers  = [];

        #endregion

        #region Properties

        /// <summary>
        /// The protocol it speaks.
        /// </summary>
        public MessageServerProtocol  Protocol    { get; }

        /// <summary>
        /// The versions it serves, as the protocol names them.
        /// </summary>
        public override IReadOnlyList<ProtocolVersion> Versions
            => [.. Protocol.Versions.Select(Protocol.ProtocolVersionOf)];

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

        /// <inheritdoc/>
        protected override IReadOnlyList<WebSocketServer> WebSocketServers
        {
            get
            {
                lock (servers)
                    return [.. servers.Select(served => (WebSocketServer) served.Server)];
            }
        }

        /// <inheritdoc/>
        protected override IEnumerable<String> InNow
            => node.InboundNamesIn(Protocol.Use);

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
        /// <param name="Logins">The logins of a door this server shares; its own where null.</param>
        /// <param name="ClientTrust">The accepted chains of that door; its own where null.</param>
        /// <param name="SignIns">The sign-ins of that door; its own where null.</param>
        /// <param name="Host">The server on whose port it is hosted, or null for a port of its own.</param>
        protected internal MessageServer(WWCPNode               Node,
                                         MessageServerProtocol  Protocol,
                                         MessageServerSetup     Setup,
                                         WebSocketLogins?       Logins        = null,
                                         ClientTrustStore?      ClientTrust   = null,
                                         WebSocketSignIns?      SignIns       = null,
                                         InboundServer?         Host          = null)

            : base(Node,
                   Protocol.Name,
                   Protocol.Use,
                   Protocol.SshSubsystem,
                   Setup,
                   Logins,
                   ClientTrust,
                   SignIns,
                   Host)

        {

            this.Protocol = Protocol;

            BuildServers();

            SayWhatItWillDo(Protocol.Versions.SelectMany(Protocol.SubprotocolsOf));

        }

        #endregion


        #region ServerOf(Version) / SshServerOf(Version)

        /// <summary>
        /// The WebSocket server of the given version, or null where it serves
        /// none: while its networking nodes are replaced, say.
        /// </summary>
        /// <param name="Version">The version, as the protocol labels it.</param>
        public WWCPWebSocketServer? ServerOf(String Version)
        {
            lock (servers)
                return servers.FirstOrDefault(served => served.Version == Version).Server;
        }

        /// <summary>
        /// The message server of the given version over the SSH subsystem, or
        /// null where it serves none.
        /// </summary>
        /// <param name="Version">The version, as the protocol labels it.</param>
        public WWCPSshServer? SshServerOf(String Version)
        {
            lock (sshServers)
                return sshServers.FirstOrDefault(served => served.Version == Version).Server;
        }

        #endregion

        #region (private) BuildServers()

        /// <summary>
        /// The servers, one per version, each attached to the networking node of
        /// its version: the first listens and hands every WebSocket to the one
        /// of the subprotocol it asks for. Nothing listens yet.
        /// </summary>
        private void BuildServers()
        {

            foreach (var version in Protocol.Versions)
            {

                var networkingNode = Protocol.NodeOf(version);

                // Hosted, none listens: the host's listener hands on.
                var listens = servers.Count == 0 && Host is null;

                var server  = Protocol.AttachWebSocketServer(
                                  version,
                                  new MessageWebSocketServerSettings(
                                      HTTPServiceName:             $"OpenChargingCloud {Node.Kind.Product} v{Node.Version}",
                                      Address:                     Settings.Address ?? IPv4Address.Any,
                                      TCPPort:                     Settings.TCPPort ?? Setup.DefaultTCPPort,
                                      Description:                 I18NString.Create($"The {Setup.LoginNoun}s of {Protocol.Name} {version} of this {Node.NodeNoun}"),
                                      SecWebSocketProtocols:       [.. OfferedOf(version)],
                                      // The TLS of the port is the listening server's.
                                      ClientCertificateValidator:  listens ? this.SignIns.ValidateCertificate : null,
                                      ClientCertificateRequired:   listens ? true                       : null,
                                      CheckCertificateRevocation:  Settings.CheckCertificateRevocation,
                                      MaxConnections:              Settings.MaxConnections,
                                      PingEvery:                   Settings.PingEvery,
                                      MinimumTLSVersion:           Settings.MinimumTLSVersion
                                  )
                              );

                // A UDP port is opened by nobody who did not ask for it.
                server.AcceptHTTP3 = false;

                this.SignIns.Guard(server);

                lock (servers)
                {

                    if (Host is not null)
                        Host.Listener?.RouteBySubprotocol(server);

                    else if (!listens)
                        servers[0].Server.RouteBySubprotocol(server);

                    servers.Add((version, server, networkingNode));

                }

                lock (sshServers)
                    sshServers.Add((version, Protocol.AttachSshServer(version), networkingNode));

            }

        }

        #endregion

        #region ReplaceNetworkingNodes(Why)

        /// <summary>
        /// Serve by the networking nodes the protocol names now - a kind that
        /// made new ones, as a charging station does when its EVSEs change:
        /// the servers of the nodes before are detached from them (and unwired
        /// by them), new ones are attached to the new nodes, and a port that
        /// listened listens again. Whoever was connected connects again.
        /// </summary>
        /// <param name="Why">Why, as it is said to whoever was connected.</param>
        public async Task ReplaceNetworkingNodes(String Why)
        {

            var wasRunning = Running;

            if (wasRunning)
                await Stop();

            (String Version, WWCPWebSocketServer Server, AWWCPNetworkingNode Node)[]  oldServers;
            (String Version, WWCPSshServer       Server, AWWCPNetworkingNode Node)[]  oldSshServers;

            lock (servers)
            {
                oldServers = [.. servers];
                servers.Clear();
            }

            lock (sshServers)
            {
                oldSshServers = [.. sshServers];
                sshServers.Clear();
            }

            // Handed nothing more by the host's listener, where it is hosted.
            if (Host?.Listener is AWebSocketServer hostListener)
                foreach (var (_, server, _) in oldServers)
                    hostListener.StopRouting(server);

            foreach (var (_, server, networkingNode) in oldServers)
                networkingNode.DetachWebSocketServer(server);

            foreach (var (_, server, networkingNode) in oldSshServers)
                networkingNode.DetachSshServer(server);

            BuildServers();

            // What is hosted on the port is handed on by the new listener.
            if (Listener is AWebSocketServer listener)
                foreach (var hostedServer in Hosted)
                    hostedServer.RouteOnto(oldServers.Length > 0 ? oldServers[0].Server : null, listener);

            foreach (var (version, _, before) in oldServers)
            {
                var now = Protocol.NodeOf(version);
                if (!ReferenceEquals(before, now))
                    Protocol.OnNetworkingNodeReplaced?.Invoke(version, before, now);
            }

            node.Log.Info($"The WebSocket server of {Name} serves by new networking nodes: {Why}.", [.. Setup.LogTags]);

            if (wasRunning)
                await Start();

        }

        #endregion


        #region (protected override) Registered()

        /// <summary>
        /// What connects is connected by the protocol's networking node - from
        /// the moment the node keeps this server -, and its peers are held to
        /// rights read with the protocol's catalogue, from the presets it
        /// brings for them.
        /// </summary>
        protected override void Registered()

            => node.SetConnectingOfMessageServer(Protocol.Use,
                                                 Protocol.Connecting?.Invoke() ??
                                                 new MessageConnecting(
                                                     node,
                                                     Protocol.NetworkingNode,
                                                     Protocol.Offer,
                                                     Protocol.SshSubsystem,
                                                     Protocol.Actions,
                                                     Protocol.PeerPresets
                                                 ));

        #endregion

        #region (protected override) Actions / Presets

        /// <inheritdoc/>
        protected internal override IReadOnlyList<ActionPermission>? Actions
            => Protocol.Actions;

        /// <inheritdoc/>
        protected internal override IEnumerable<RightsProfile> Presets
            => Protocol.Presets ?? [];

        #endregion

        #region (protected override) TakeHTTP3(Accept)

        /// <inheritdoc/>
        protected override void TakeHTTP3(Boolean Accept)
        {
            lock (servers)
                if (servers.Count > 0)
                    servers[0].Server.AcceptHTTP3 = Accept;
        }

        #endregion

        #region (override) KnownSubprotocols / HTTP3Port / WhyNoHTTP3

        /// <summary>
        /// The subprotocols of every version of the protocol: what its section
        /// may choose from.
        /// </summary>
        public override IReadOnlyList<String> KnownSubprotocols
            => [ .. Protocol.Versions.SelectMany(Protocol.SubprotocolsOf).Distinct() ];

        /// <inheritdoc/>
        public override IPPort? HTTP3Port
        {
            get
            {
                lock (servers)
                    return servers.Count > 0 ? servers[0].Server.HTTP3Port : null;
            }
        }

        /// <inheritdoc/>
        public override String? WhyNoHTTP3
        {
            get
            {

                if (base.WhyNoHTTP3 is String unencrypted)
                    return unencrypted;

                lock (servers)
                    return Settings.TakesHTTP3 && servers.Count > 0 && servers[0].Server.HTTP3Port is null
                               ? servers[0].Server.WhyNoHTTP3
                               : null;

            }
        }

        #endregion

        #region (private) OfferedOf(Version)

        /// <summary>
        /// The subprotocols of the given version that are offered: those the
        /// section names, where it names any, and all of them otherwise.
        /// </summary>
        private IEnumerable<String> OfferedOf(String Version)

            => Protocol.SubprotocolsOf(Version).
                        Where(subprotocol => Settings.Subprotocols is null ||
                                             Settings.Subprotocols.Contains(subprotocol));

        #endregion

        #region (protected) What the messages do

        /// <inheritdoc/>
        protected override ConnectionEntry? InboundConnectionOf(AWebSocketEndpoint  Server,
                                                                String              Name)

            => VersionOf(Server) is String version
                   ? node.InboundConnectionOfMessageServer(Protocol.ProtocolVersionOf(version), Name)
                   : null;

        /// <inheritdoc/>
        protected override SSHSubsystem? SubsystemOverSSH()
        {

            var all = SshServers.ToArray();

            if (all.Length == 0)
                return null;

            // Each HELLO handed to the server of the version it asks for.
            return new SSHSubsystem(
                       Protocol.SshSubsystem,
                       Protocol.Name,
                       all.Length == 1
                           ? all[0].Handler
                           : SshMessageServer.RoutedBySubprotocol([.. all.Select(server => server.MessageServer)])
                   );

        }

        /// <inheritdoc/>
        protected override void Listening()
        {
            foreach (var (version, server, _) in servers.ToArray())
                node.ServeInboundOfMessageServer(Protocol.ProtocolVersionOf(version), server);
        }

        /// <inheritdoc/>
        protected override void ServedOverSSH()
        {
            foreach (var (version, server, _) in sshServers.ToArray())
                node.ServeInboundOfMessageServer(Protocol.ProtocolVersionOf(version), server);
        }

        /// <inheritdoc/>
        protected override void StoppingOverSSH(String Why)
        {
            foreach (var (version, _, _) in sshServers.ToArray())
                node.StopServingInboundOverSSHOfMessageServer(Protocol.ProtocolVersionOf(version), Why);
        }

        /// <inheritdoc/>
        protected override void Stopping(String Why)
        {
            foreach (var (version, _, _) in servers.ToArray())
                node.StopServingInboundOfMessageServer(Protocol.ProtocolVersionOf(version), Why);
        }

        /// <inheritdoc/>
        protected override void LoginsChanged()
            => node.FollowInboundConnectionsOfMessageServers();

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
