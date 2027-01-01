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

using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography.X509Certificates;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Client;

using cloud.charging.open.protocols.WWCP.NetworkingNode;
using cloud.charging.open.protocols.WWCP.Node.Connections;
using cloud.charging.open.protocols.WWCP.Node.Logins;
using cloud.charging.open.protocols.WWCP.Node.KeyPins;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// What the protocol a node speaks over its connections says of them: by
    /// which networking node they are connected, which subprotocols they offer,
    /// how their messages are written, which SSH subsystem they go over, and
    /// what is executed while a learned key pin is on probation.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A node has one for each protocol its connections carry - see
    /// <see cref="WWCPNode.ConnectingOf(ConnectionEntry)"/> - and the connecting of
    /// <see cref="WWCPNode"/> asks the one of a connection whatever is a matter
    /// of the protocol rather than of the node. This one speaks no protocol: a
    /// node that has it connects to nothing, and says so. A node that speaks one
    /// gives itself the protocol's - OCPP's is OCPPConnecting of WWCP_OCPP_Node,
    /// and one whose connections carry messages and nothing beside them is a
    /// <see cref="MessageConnecting"/>, as OCPI's.
    /// </para>
    /// <para>
    /// What is the node's own - whether a connection that is up is told
    /// anything, the networking mode it is connected in, what it depends on -
    /// stays with the node, as virtual members of <see cref="WWCPNode"/>.
    /// </para>
    /// </remarks>
    /// <param name="Node">The node whose connections these are.</param>
    public class ConnectingProtocol(WWCPNode Node)
    {

        #region Properties

        /// <summary>
        /// The node whose connections these are.
        /// </summary>
        public WWCPNode  WWCPNode    { get; } = Node;

        #endregion


        #region ConnectingNodes / ConnectingNodeOrNoneOf(Connection)

        /// <summary>
        /// The networking nodes the node connects with - none.
        /// </summary>
        public virtual IEnumerable<AWWCPNetworkingNode> ConnectingNodes

            => [];

        /// <summary>
        /// The networking node that makes the given connection, or none where
        /// the node does not speak what it carries - none.
        /// </summary>
        public virtual AWWCPNetworkingNode? ConnectingNodeOrNoneOf(ConnectionEntry Connection)

            => null;

        #endregion

        #region SetSignatureFormatsOf(Connection, Client) / SignatureFormatsOf(Connection)

        /// <summary>
        /// Say which signatures the messages over the given client of the
        /// given connection get, before the first of them is signed: nothing.
        /// </summary>
        public virtual void SetSignatureFormatsOf(ConnectionEntry  Connection,
                                                  IWWCPClient      Client)
        { }

        /// <summary>
        /// Which signatures the networking node writes for the given
        /// connection now - or null, where its signature policy decides.
        /// </summary>
        public virtual SignatureFormats? SignatureFormatsOf(ConnectionEntry Connection)

            => null;

        #endregion

        #region ConnectOverWebSocket(Connection, Basic, Validator, Certificates, TOTP, TOTPLogin, CancellationToken)

        /// <summary>
        /// Open the WebSocket of the given connection, by the networking node
        /// that makes it: under a name of its own, and the primary under the
        /// name of the node at the other end as well - see NextHopOf and CSMSNamesOf.
        /// </summary>
        /// <param name="Connection">The connection.</param>
        /// <param name="Basic">The password it signs in with, where it has one.</param>
        /// <param name="Validator">How the server is believed: by its key pins, by its CA, or not asked where there is no TLS.</param>
        /// <param name="Certificates">The client certificate it holds up, with its chain, where it has one.</param>
        /// <param name="TOTP">The one-time password it signs in with, where it has one.</param>
        /// <param name="TOTPLogin">The login the one-time password is sent under.</param>
        /// <param name="CancellationToken">Ends the attempt.</param>
        public virtual Task<HTTPResponse> ConnectOverWebSocket(ConnectionEntry                                                 Connection,
                                                               IHTTPAuthentication?                                            Basic,
                                                               RemoteTLSServerCertificateValidationHandler<IWebSocketClient>?  Validator,
                                                               X509Certificate2[]?                                             Certificates,
                                                               TOTPConfig?                                                     TOTP,
                                                               String?                                                         TOTPLogin,
                                                               CancellationToken                                               CancellationToken)

            => WWCPNode.ConnectingNodeOf(Connection).ConnectWebSocketClient(
                   RemoteURL:                   Connection.URL,
                   NetworkingMode:              WWCPNode.NetworkingModeOf(Connection),
                   NextHopNetworkingNodeId:     WWCPNode.NextHopOf(Connection),
                   RoutingNetworkingNodeIds:    WWCPNode.CSMSNamesOf(Connection),
                   SecWebSocketProtocols:       WWCPNode.SubProtocolsOf(Connection),
                   HTTPAuthentication:          Basic,
                   RemoteCertificateValidator:  Validator,
                   ClientCertificates:          WWCPNode.CertificateShownAlone(Certificates),
                   ClientCertificateChain:      WWCPNode.CertificateWithItsChain(Certificates),
                   TOTPConfig:                  TOTP,
                   TOTPLogin:                   TOTPLogin,
                   DNSClient:                   WWCPNode.NameResolver,
                   CancellationToken:           CancellationToken
               );

        #endregion

        #region SubProtocolsOf(Connection) / IsCBORSubprotocol(Subprotocol)

        /// <summary>
        /// The subprotocols the given connection offers, best first: none.
        /// </summary>
        public virtual String[] SubProtocolsOf(ConnectionEntry Connection)

            => [];

        /// <summary>
        /// Whether the given subprotocol has every message as CBOR in a binary
        /// frame: one that ends in "cbor", as "ocpp2.1cbor" does.
        /// </summary>
        public virtual Boolean IsCBORSubprotocol(String? Subprotocol)

            => Subprotocol is not null &&
               Subprotocol.Length > 4  &&
               Subprotocol.EndsWith("cbor", StringComparison.Ordinal);

        #endregion

        #region CBORFrameOf(Text) / TryCBORAsJSON(Frame, out JSON, out Error)

        /// <summary>
        /// The request of a connection test as the frame of a connection that
        /// agreed on CBOR: none, as nothing is written as CBOR.
        /// </summary>
        public virtual Byte[] CBORFrameOf(String Text)

            => throw new NotSupportedException($"This {WWCPNode.NodeNoun} writes nothing as CBOR.");

        /// <summary>
        /// What the given CBOR frame stands for, as JSON: nothing is read as CBOR.
        /// </summary>
        public virtual Boolean TryCBORAsJSON(Byte[]                                Frame,
                                             [NotNullWhen(true)]  out JArray?  JSON,
                                             [NotNullWhen(false)] out String?  Error)
        {
            JSON   = null;
            Error  = $"This {WWCPNode.NodeNoun} reads nothing as CBOR.";
            return false;
        }

        #endregion

        #region RequiresSubprotocol

        /// <summary>
        /// Whether a connection is ended where its server agrees on none of the
        /// subprotocols offered, as nobody says then what is spoken. The networking
        /// node of the protocol holds its own WebSockets to it; this is what
        /// connections over ssh:// and the connection test go by. No, unless the
        /// protocol says so.
        /// </summary>
        public virtual Boolean RequiresSubprotocol
            => false;

        #endregion

        #region SshSubsystem / ConnectOverSSH(Connection, NetworkingNode, Login, SshConnection, CancellationToken)

        /// <summary>
        /// The SSH subsystem the messages of a connection over ssh:// go over: none.
        /// </summary>
        public virtual String? SshSubsystem

            => null;

        /// <summary>
        /// Open the given connection over SSH, by the given networking node:
        /// nothing goes over SSH.
        /// </summary>
        /// <param name="Connection">The connection.</param>
        /// <param name="NetworkingNode">The networking node that makes it.</param>
        /// <param name="Login">How it signs in, and how the server is believed.</param>
        /// <param name="SshConnection">The SSH connection of the peer it is a channel of, where it shares one.</param>
        /// <param name="CancellationToken">Ends the attempt.</param>
        public virtual Task<(IWWCPClient? Client, Boolean IsConnected, Exception? Error)>

            ConnectOverSSH(ConnectionEntry                                    Connection,
                           AWWCPNetworkingNode                                NetworkingNode,
                           SSHClientOptions                                   Login,
                           Func<CancellationToken, ValueTask<SSHClient>>?     SshConnection,
                           CancellationToken                                  CancellationToken)

            => Task.FromResult<(IWWCPClient?, Boolean, Exception?)>(
                   (null, false, new NotSupportedException($"This {WWCPNode.NodeNoun} connects to nothing over SSH."))
               );

        #endregion

        #region ProbationRules(Probation, Action, Payload)

        /// <summary>
        /// Why the given request is not executed while the key pin of its
        /// connection is on probation - or null, where it may be: nothing is.
        /// </summary>
        public virtual String? ProbationRules(Probation  Probation,
                                              String     Action,
                                              JObject?   Payload)

            => $"This {WWCPNode.NodeNoun} believes its server by a key pin it learned on its first connection, " +
                "which is on probation: until a signed pin set confirms it, nothing is executed.";

        #endregion

        #region SignsInAtSSHPeersWithItsKey / DefaultSSHPeerUser

        /// <summary>
        /// Whether the node signs in at its SSH peers with the key of its
        /// connections (<see cref="WWCPNode.SshKey"/>), as a peer it connected to
        /// over ssh:// shares it - and names the hosts of those connections as
        /// its peers to be. Not where it connects to nothing: it signs in with a key
        /// of its own.
        /// </summary>
        public virtual Boolean SignsInAtSSHPeersWithItsKey

            => false;

        /// <summary>
        /// The user the node signs in as at an SSH peer that says none - or
        /// null for the node's own default.
        /// </summary>
        public virtual User_Id? DefaultSSHPeerUser

            => null;

        #endregion

        #region Probe(Connection)

        /// <summary>
        /// What a connection test asks over the given connection once it is
        /// connected, to see whether the protocol is spoken there - or null,
        /// where the protocol asks nothing and the test ends at the handshake.
        /// </summary>
        /// <remarks>
        /// Nothing: what is asked is the protocol's - OCPP's connecting asks a
        /// Heartbeat (Node-Connections-Concept.md 3.3).
        /// </remarks>
        /// <param name="Connection">The connection tested.</param>
        public virtual ConnectionProbe? Probe(ConnectionEntry Connection)

            => null;

        #endregion

        #region Actions / PeerPresets / PrimaryOnlyActions / WhyPrimaryOnly(Action, Payload)

        /// <summary>
        /// The actions of the protocol and what each needs - the catalogue the
        /// rights of its peers are read with (section 3.6 of
        /// Node-Connections-Concept.md) -, or null where it says none: then an
        /// entry of a peer's rights is the name of an action or "*", and
        /// nothing else allows anything.
        /// </summary>
        public virtual IReadOnlyList<ActionPermission>? Actions
            => null;

        /// <summary>
        /// The rights profiles the protocol brings for its peers: one per role
        /// but Custom - "peer.primary", "peer.successor" and so on -, and any
        /// other a peer may be given by its name, "readOnly", say. Written into
        /// peers.json once, and the node's from then on, to change or to remove.
        /// None by default: a peer of a protocol that brings none, and has no
        /// rights of its own, may do anything, as before rights were enforced.
        /// </summary>
        public virtual IReadOnlyList<RightsProfile> PeerPresets
            => [];

        /// <summary>
        /// The actions only the primary asks of this node, whatever they carry
        /// and whatever the rights of a secondary say: a profile of a secondary
        /// that names one, or holds a permission that covers one, is refused
        /// when it is saved. What is the primary's only for some of what it
        /// carries is not here, but in <see cref="WhyPrimaryOnly"/>. None by
        /// default.
        /// </summary>
        public virtual IReadOnlyCollection<String> PrimaryOnlyActions
            => [];

        /// <summary>
        /// Why the given request is the primary's alone - whatever the rights of
        /// a secondary say -, or null where a secondary may be allowed it: asked
        /// of what a peer that is not the primary asks of this node, before its
        /// rights. Nothing is the primary's by default.
        /// </summary>
        /// <param name="Action">The action, as on the wire.</param>
        /// <param name="Payload">What it carries; null where it is not JSON.</param>
        public virtual String? WhyPrimaryOnly(String    Action,
                                              JObject?  Payload)
            => null;

        #endregion

        #region ReadyOnceConnected(Connection)

        /// <summary>
        /// Whether the peer of the given connection may be sent what waits for
        /// it as soon as the connection is up - or only once it has accepted this
        /// node, which the protocol then says by <see cref="WWCPNode.ReadyToSend(ConnectionEntry)"/>.
        /// </summary>
        /// <remarks>
        /// Ready once connected: a protocol that registers first says otherwise -
        /// OCPP's connecting, as until its back end accepted a BootNotification
        /// nothing but the BootNotification is sent to it (section 11.4.1 of
        /// EVQI Transport; Node-Connections-Concept.md 3.3).
        /// </remarks>
        /// <param name="Connection">The connection that is up.</param>
        public virtual Boolean ReadyOnceConnected(ConnectionEntry Connection)

            => true;

        #endregion

        #region ReadyToSend(Connection)

        /// <summary>
        /// The peer of the given connection may be sent to now: send what
        /// waited for it while it could not be reached, or had not accepted
        /// this node yet - see <see cref="WWCPNode.ReadyToSend(ConnectionEntry)"/>.
        /// </summary>
        /// <remarks>
        /// Nothing waits in the node itself: OCPP's connecting sends the queue
        /// of the node of the connection's version.
        /// </remarks>
        /// <param name="Connection">The connection whose peer is ready.</param>
        public virtual Task ReadyToSend(ConnectionEntry Connection)

            => Task.CompletedTask;

        #endregion

        #region WaitForRequestsInFlightAsync(Connection, Within, CancellationToken)

        /// <summary>
        /// Wait until the requests sent over the given connection before now have their
        /// answers, or the given while is over: a connection that is left for another
        /// is drained before it is closed (white paper "DNS Push in Operation", section
        /// 3.4, step 5). Nothing to wait for, unless the protocol says otherwise.
        /// </summary>
        /// <param name="Connection">The connection that is left.</param>
        /// <param name="Within">How long it is waited at most.</param>
        /// <param name="CancellationToken">Ends the wait.</param>
        public virtual Task WaitForRequestsInFlightAsync(ConnectionEntry    Connection,
                                                         TimeSpan           Within,
                                                         CancellationToken  CancellationToken)

            => Task.CompletedTask;

        #endregion

        #region ReportSecurityEvent(Connection, Type, TechInfo)

        /// <summary>
        /// Tell of a security event of the given connection - or of the node
        /// itself, where none is given - in this protocol, now or once its peer
        /// is in reach. See <see cref="WWCPNode.ReportSecurityEvent(ConnectionEntry?, String, String)"/>.
        /// </summary>
        /// <remarks>
        /// Not told: a security event is OCPP's, and its connecting tells it to
        /// the CSMS. A protocol that has none says nothing of it.
        /// </remarks>
        /// <param name="Connection">The connection it happened on; null for the node's own.</param>
        /// <param name="Type">What happened, as OCPP names it.</param>
        /// <param name="TechInfo">What else is known of it; at most 255 characters.</param>
        public virtual void ReportSecurityEvent(ConnectionEntry?  Connection,
                                                String            Type,
                                                String            TechInfo)
        { }

        #endregion

        #region InChargeWithoutARole(Connection) / NamesBesideItsOwn(Connection) / MovesWithThePrimary

        /// <summary>
        /// Whether the given connection leads to the back end in charge of its
        /// protocol where no peer's role says so - see <see cref="WWCPNode.IsPrimary(ConnectionEntry)"/>.
        /// </summary>
        /// <remarks>
        /// Never: the primary is whom a peer's role says. OCPP's connecting
        /// says more - a node of OCPP has a node per version, and the node of a
        /// version the primary does not speak is in charge of by the oldest
        /// connection of that version, as before there were roles.
        /// </remarks>
        /// <param name="Connection">The connection.</param>
        public virtual Boolean InChargeWithoutARole(ConnectionEntry Connection)

            => false;

        /// <summary>
        /// The names the given connection is reached by beside its own - see
        /// <see cref="WWCPNode.CSMSNamesOf(ConnectionEntry)"/>.
        /// </summary>
        /// <remarks>
        /// None: OCPP's connecting names the primary "CSMS", in OCPP 1.6
        /// "CentralSystem", by which a node sends what it says by itself.
        /// </remarks>
        /// <param name="Connection">The connection.</param>
        public virtual NetworkingNode_Id[] NamesBesideItsOwn(ConnectionEntry Connection)

            => [];

        /// <summary>
        /// Whether a connection of this protocol that is up is changed when it
        /// comes to lead to the primary, or no longer does: moved by
        /// <see cref="WWCPNode.MovePrimaryLive(ConnectionEntry, Object?, Boolean)"/>,
        /// or else connected anew.
        /// </summary>
        /// <remarks>
        /// Not changed: nothing goes with the primary but its role. Over OCPP
        /// the names of the back end in charge and its registration go with it.
        /// </remarks>
        public virtual Boolean MovesWithThePrimary

            => false;

        #endregion

        #region FarEndNameOf(Connection) / LetsInWhomItDoesNotKnowOverSSH

        /// <summary>
        /// What the far end of the given connection answers to in the overlay
        /// network of this protocol, whose messages name whom they are for,
        /// where the connection names no node at its other end - see
        /// <see cref="WWCPNode.FarEndNameOf(ConnectionEntry)"/>. Null where
        /// the protocol has no overlay network: the routing of the node that
        /// makes the connection is told nothing then.
        /// </summary>
        /// <remarks>
        /// None: the overlay network is OCPP's, and its connecting names the
        /// far end "CSMS", in OCPP 1.6 "CentralSystem".
        /// </remarks>
        /// <param name="Connection">The connection.</param>
        public virtual NetworkingNode_Id? FarEndNameOf(ConnectionEntry Connection)

            => null;

        /// <summary>
        /// Whether a server of this protocol over SSH leaves one that comes under
        /// a name that is no connection of this node to the networking node of
        /// its version - or lets it go.
        /// </summary>
        /// <remarks>
        /// Lets it go: what is no connection of its own there is nobody's - a
        /// charging station, say, that came to the subsystem of OCPI. OCPP's
        /// connecting leaves it: charging stations come under their own names.
        /// </remarks>
        public virtual Boolean LetsInWhomItDoesNotKnowOverSSH

            => false;

        #endregion

        #region ResolveDNSAsync(Connection, Queries, Timeout, Via, CancellationToken)

        /// <summary>
        /// Ask the node at the other end of the given connection - one this node
        /// dialled - to answer DNS queries: one answer for every query, in their
        /// order (white paper "DNS over OCPP", chapter 3). The connection is the
        /// name server of an entry of "dns.servers" with a transport of this
        /// protocol - see <see cref="Configuration.DNSOverOCPP"/>.
        /// </summary>
        /// <remarks>
        /// Not implemented: a protocol that carries no DNS answers so, and the name
        /// server over it is not asked.
        /// </remarks>
        /// <param name="Connection">The connection, which this node dialled.</param>
        /// <param name="Queries">The queries, complete DNS messages: 1 to 16.</param>
        /// <param name="Timeout">How long the asker waits, 1 to 30 seconds.</param>
        /// <param name="Via">The nodes the queries came through before, the first first; empty where this node asks for itself.</param>
        /// <param name="CancellationToken">A cancellation token.</param>
        public virtual Task<DNSOverConnectionAnswer> ResolveDNSAsync(ConnectionEntry        Connection,
                                                                     IReadOnlyList<Byte[]>  Queries,
                                                                     TimeSpan               Timeout,
                                                                     IReadOnlyList<String>  Via,
                                                                     CancellationToken      CancellationToken)

            => Task.FromResult(DNSOverConnectionAnswer.Failed(DNSOverConnectionStatus.NotImplemented,
                                                              $"The connection '{Connection.Id}' carries no DNS."));

        #endregion

        #region SubscribeDNSAsync(Connection, Messages, CancellationToken)

        /// <summary>
        /// Send DSO messages - SUBSCRIBE, UNSUBSCRIBE, RECONFIRM - to the node at the
        /// other end of the given connection, one this node dialled, and give back
        /// the answers: one DSO response for every SUBSCRIBE, in its order (white
        /// paper "DNS Push for OCPP", section 4.3). What that node pushes comes back
        /// in a message of its own - see <see cref="WWCPNode.ReceivePushDNSAsync"/>.
        /// </summary>
        /// <remarks>
        /// Not implemented: a protocol that carries no DNS Push, and the name server
        /// over it is one that knows none.
        /// </remarks>
        /// <param name="Connection">The connection, which this node dialled.</param>
        /// <param name="Messages">The DSO messages: 1 to 16.</param>
        /// <param name="CancellationToken">A cancellation token.</param>
        public virtual Task<DNSOverConnectionAnswer> SubscribeDNSAsync(ConnectionEntry        Connection,
                                                                       IReadOnlyList<Byte[]>  Messages,
                                                                       CancellationToken      CancellationToken)

            => Task.FromResult(DNSOverConnectionAnswer.Failed(DNSOverConnectionStatus.NotImplemented,
                                                              $"The connection '{Connection.Id}' carries no DNS Push."));

        #endregion

    }

}
