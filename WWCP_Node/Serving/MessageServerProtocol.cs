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

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.TCP;

using cloud.charging.open.protocols.WWCP.SSH;
using cloud.charging.open.protocols.WWCP.WebSockets;
using cloud.charging.open.protocols.WWCP.NetworkingNode;
using cloud.charging.open.protocols.WWCP.Node.Logins;
using cloud.charging.open.protocols.WWCP.Node.Connections;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Serving
{

    /// <summary>
    /// What a WebSocket server of a message server is made with: what it calls
    /// itself, where it listens, the subprotocols of its version, and how a
    /// TLS client certificate is believed.
    /// </summary>
    /// <param name="HTTPServiceName">What the server calls itself.</param>
    /// <param name="Address">The address it listens on.</param>
    /// <param name="TCPPort">The port it listens on.</param>
    /// <param name="Description">What it is.</param>
    /// <param name="SecWebSocketProtocols">The subprotocols of its version.</param>
    /// <param name="ClientCertificateValidator">Whether a client certificate is believed - on the server that listens, and on no other.</param>
    /// <param name="ClientCertificateRequired">Whether a client is asked for its certificate - on the server that listens, and on no other.</param>
    /// <param name="CheckCertificateRevocation">Whether a client certificate is checked for revocation.</param>
    /// <param name="MaxConnections">How many clients may be connected at once; the transport's own limit where null.</param>
    /// <param name="PingEvery">How often a silent connection is pinged; the transport's own where null.</param>
    /// <param name="MinimumTLSVersion">The oldest TLS accepted; the transport's own where null.</param>
    public sealed record MessageWebSocketServerSettings(String                                                    HTTPServiceName,
                                                        IPAddress                                                 Address,
                                                        IPPort                                                    TCPPort,
                                                        I18NString                                                Description,
                                                        IReadOnlyList<String>                                     SecWebSocketProtocols,
                                                        RemoteTLSClientCertificateValidationHandler<ITCPServer>?  ClientCertificateValidator,
                                                        Boolean?                                                  ClientCertificateRequired,
                                                        Boolean?                                                  CheckCertificateRevocation,
                                                        UInt32?                                                   MaxConnections      = null,
                                                        TimeSpan?                                                 PingEvery           = null,
                                                        System.Security.Authentication.SslProtocols?             MinimumTLSVersion   = null);


    /// <summary>
    /// What a protocol of messages says of the message server of a node that
    /// speaks it - OCPI, say, which a CPO and an EMSP speak with a roaming hub
    /// over a WebSocket or over SSH rather than over HTTP: its versions, their
    /// subprotocols and SSH subsystem, and the networking node whose servers
    /// they are.
    /// </summary>
    /// <remarks>
    /// The protocol's library says the wire names - OCPI's are OCPIWireNames
    /// of WWCP_OCPI -, and the node says which of the versions it speaks. Who
    /// connects, how they sign in and how a node connects to the other end is
    /// the same for every protocol, and the message server's.
    /// </remarks>
    /// <param name="Name">What the protocol is called where something is said of it: "OCPI".</param>
    /// <param name="Use">What a connection of it carries: <see cref="ConnectionUse.OCPI"/>.</param>
    /// <param name="Versions">The versions the node serves, one WebSocket server each; the first listens.</param>
    /// <param name="SubprotocolsOf">The subprotocols of a version, as its WebSocket server and its SSH server speak them.</param>
    /// <param name="Offer">The subprotocols a connection of the node offers, best first: by its version and the way its messages are written.</param>
    /// <param name="SshSubsystem">The SSH subsystem the protocol goes over: "ocpi@open.charging.cloud".</param>
    /// <param name="NetworkingNode">The networking node that makes the connections and whose servers they are - asked for whenever it is needed.</param>
    /// <param name="AttachWebSocketServer">A WebSocket server of the given version, attached to the networking node; nothing listens yet.</param>
    /// <param name="AttachSshServer">A message server of the given version over the SSH subsystem, attached to the networking node.</param>
    /// <param name="NetworkingNodeOf">The networking node of the given version, where each version has one of its own - OCPP's 1.6 and 2.1 -; <paramref name="NetworkingNode"/> for every version where null.</param>
    /// <param name="Connecting">How the node connects to the other end of the protocol, where the protocol says so itself - OCPP does -; a MessageConnecting by the networking node where null.</param>
    /// <param name="OnNetworkingNodeReplaced">Told of every version whose networking node was replaced (see MessageServer.ReplaceNetworkingNodes), for whoever wired the one before.</param>
    /// <param name="Actions">Its actions, and what each needs - "resource:operation", by fields of its payload where it depends on them -, as the signature policy reads them: what the permissions of a rights profile allow (see RightsProfile). Null where it says none: then a profile allows an action by its name or by "*" alone.</param>
    /// <param name="Presets">The rights profiles it brings - "readOnly", say -, written into the file of the logins once, and the node's from then on; "full" every protocol has.</param>
    /// <param name="PeerPresets">The rights profiles it brings for the peers of the node that speak it - one per role but Custom, "peer.observer" and so on, and any other a peer may be given by its name -, written into peers.json once, and the node's from then on. None where null: a peer without rights of its own may then do anything. Read, with <paramref name="Actions"/> as their catalogue, by the MessageConnecting the server gives the node where <paramref name="Connecting"/> is null; a protocol that connects by itself brings its own.</param>
    public sealed record MessageServerProtocol(String                                                              Name,
                                               ConnectionUse                                                       Use,
                                               IReadOnlyList<String>                                               Versions,
                                               Func<String, IEnumerable<String>>                                   SubprotocolsOf,
                                               Func<ConnectionEntry, IEnumerable<String>>                          Offer,
                                               String                                                              SshSubsystem,
                                               Func<AWWCPNetworkingNode>                                           NetworkingNode,
                                               Func<String, MessageWebSocketServerSettings, WWCPWebSocketServer>   AttachWebSocketServer,
                                               Func<String, WWCPSshServer>                                         AttachSshServer,
                                               Func<String, AWWCPNetworkingNode>?                                  NetworkingNodeOf           = null,
                                               Func<ConnectingProtocol>?                                           Connecting                 = null,
                                               Action<String, AWWCPNetworkingNode, AWWCPNetworkingNode>?           OnNetworkingNodeReplaced   = null,
                                               IReadOnlyList<ActionPermission>?                                    Actions                    = null,
                                               IReadOnlyList<RightsProfile>?                                       Presets                    = null,
                                               IReadOnlyList<RightsProfile>?                                       PeerPresets                = null)
    {

        /// <summary>
        /// The networking node of the given version, now.
        /// </summary>
        /// <param name="Version">The version, as the protocol labels it.</param>
        public AWWCPNetworkingNode NodeOf(String Version)
            => NetworkingNodeOf?.Invoke(Version) ?? NetworkingNode();

        /// <summary>
        /// The protocol and version of the given version of this protocol.
        /// </summary>
        /// <param name="Version">The version, as the protocol labels it: "2.2.1".</param>
        public ProtocolVersion ProtocolVersionOf(String Version)
            => new (Use, Version);

    }

}
