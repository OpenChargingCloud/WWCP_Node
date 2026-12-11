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
using cloud.charging.open.protocols.WWCP.Node.KeyPins;
using cloud.charging.open.protocols.WWCP.Node.Certificates;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// What the connecting asks beyond what is the same for every node: of the
    /// protocol a connection carries (<see cref="ConnectingOf(ConnectionEntry)"/>),
    /// and of the node itself - nothing, unless it says otherwise.
    /// </summary>
    /// <remarks>
    /// A node has one <see cref="ConnectingProtocol"/> for each protocol its
    /// connections carry - see <see cref="ConnectionUse"/>: OCPP's for what it
    /// connects to over OCPP, OCPI's for an EMSP a CSMS connects to. Whatever is
    /// asked of a connection is asked of the protocol of that connection, and of
    /// no other.
    /// </remarks>
    public partial class WWCPNode
    {

        #region Data

        /// <summary>
        /// The protocols the connections of this node carry, by what they are
        /// used for.
        /// </summary>
        private readonly ConcurrentDictionary<ConnectionUse, ConnectingProtocol> connectings = new ();

        #endregion

        #region ConnectingOf(Use) / ConnectingOf(Connection) / SetConnectingOf(Use, Protocol)

        /// <summary>
        /// What the protocol of the given use says of the connections that
        /// carry it - one that speaks none, where this node was given none for it:
        /// a connection of it is connected to nothing, and says so.
        /// </summary>
        /// <param name="Use">What the connections are used for: OCPP, OCPI.</param>
        public ConnectingProtocol ConnectingOf(ConnectionUse Use)

            => connectings.GetOrAdd(Use, _ => new ConnectingProtocol(this));

        /// <summary>
        /// What the protocol the given connection carries says of it.
        /// </summary>
        /// <param name="Connection">A connection.</param>
        public ConnectingProtocol ConnectingOf(ConnectionEntry Connection)

            => ConnectingOf(Connection.Use);

        /// <summary>
        /// Give this node the protocol of the given use: from now on, what is
        /// asked of a connection that carries it is asked of that protocol.
        /// </summary>
        /// <param name="Use">What the connections are used for: OCPP, OCPI.</param>
        /// <param name="Protocol">What the protocol says of them.</param>
        protected void SetConnectingOf(ConnectionUse       Use,
                                       ConnectingProtocol  Protocol)
        {

            connectings[Use] = Protocol;

            // What it brings for its peers, written into peers.json once.
            WritePeerPresetsOf(Protocol);

        }

        #endregion

        #region (protected) SignsInAtSSHPeersWithItsKey / DefaultSSHPeerUserOfItsProtocols

        /// <summary>
        /// Whether a protocol of this node signs in at its SSH peers with the key
        /// of its connections - see <see cref="ConnectingProtocol.SignsInAtSSHPeersWithItsKey"/>.
        /// </summary>
        protected Boolean SignsInAtSSHPeersWithItsKey

            => connectings.Values.Any(protocol => protocol.SignsInAtSSHPeersWithItsKey);

        /// <summary>
        /// The user this node signs in as at an SSH peer that says none, as a
        /// protocol of it says - or null for the node's own default.
        /// </summary>
        protected User_Id? DefaultSSHPeerUserOfItsProtocols

            => connectings.Values.
                   Select        (protocol => protocol.DefaultSSHPeerUser).
                   FirstOrDefault(user     => user is not null);

        #endregion


        #region (protected internal virtual) ConnectingNodes / ConnectingNodeOrNoneOf(Connection) / ConnectingNodeOf(Connection)

        /// <summary>
        /// The networking nodes this node connects with, as its protocols say:
        /// those of every one of them.
        /// </summary>
        protected internal virtual IEnumerable<AWWCPNetworkingNode> ConnectingNodes

            => connectings.Values.
                   SelectMany(protocol => protocol.ConnectingNodes).
                   Distinct  ();

        /// <summary>
        /// The networking node that makes the given connection, or none where
        /// this node does not speak what it carries.
        /// </summary>
        protected internal virtual AWWCPNetworkingNode? ConnectingNodeOrNoneOf(ConnectionEntry Connection)

            => ConnectingOf(Connection).ConnectingNodeOrNoneOf(Connection);

        /// <summary>
        /// The networking node that makes the given connection.
        /// </summary>
        protected internal AWWCPNetworkingNode ConnectingNodeOf(ConnectionEntry Connection)

            => ConnectingNodeOrNoneOf(Connection)
                   ?? throw new InvalidOperationException($"This {NodeNoun} does not speak {Connection.Protocol}.");

        #endregion

        #region (protected internal virtual) SetSignatureFormatsOf(Connection, Client) / SignatureFormatsOf(Connection)

        /// <summary>
        /// Say which signatures the messages over the given client of the
        /// given connection get, before the first of them is signed.
        /// </summary>
        protected internal virtual void SetSignatureFormatsOf(ConnectionEntry  Connection,
                                                              IWWCPClient      Client)

            => ConnectingOf(Connection).SetSignatureFormatsOf(Connection, Client);

        /// <summary>
        /// Which signatures the networking node of this node writes for the
        /// given connection now - or null, where its signature policy decides.
        /// </summary>
        public virtual SignatureFormats? SignatureFormatsOf(ConnectionEntry Connection)

            => ConnectingOf(Connection).SignatureFormatsOf(Connection);

        #endregion

        #region (protected internal virtual) ConnectOverWebSocket(Connection, Basic, Validator, Certificates, TOTP, TOTPLogin, CancellationToken)

        /// <summary>
        /// Open the WebSocket of the given connection, as the protocol of this
        /// node opens one.
        /// </summary>
        /// <remarks>
        /// A node that has more to say of its lines - the networking mode, how
        /// often it pings, how long it waits, which versions of TLS it speaks -
        /// opens it itself.
        /// </remarks>
        /// <param name="Connection">The connection.</param>
        /// <param name="Basic">The password it signs in with, where it has one.</param>
        /// <param name="Validator">How the server is believed: by its key pins, by its CA, or not asked where there is no TLS.</param>
        /// <param name="Certificates">The client certificate it holds up, with its chain, where it has one.</param>
        /// <param name="TOTP">The one-time password it signs in with, where it has one.</param>
        /// <param name="TOTPLogin">The login the one-time password is sent under.</param>
        /// <param name="CancellationToken">Ends the attempt.</param>
        protected internal virtual Task<HTTPResponse> ConnectOverWebSocket(ConnectionEntry                                                 Connection,
                                                                           IHTTPAuthentication?                                            Basic,
                                                                           RemoteTLSServerCertificateValidationHandler<IWebSocketClient>?  Validator,
                                                                           X509Certificate2[]?                                             Certificates,
                                                                           TOTPConfig?                                                     TOTP,
                                                                           String?                                                         TOTPLogin,
                                                                           CancellationToken                                               CancellationToken)
        {

            // Its client presents the continuity token of the last connection to its endpoint.
            WatchContinuityOf(ConnectingNodeOrNoneOf(Connection));

            return ConnectingOf(Connection).ConnectOverWebSocket(Connection, Basic, Validator, Certificates, TOTP, TOTPLogin, CancellationToken);

        }

        #endregion

        #region (protected internal virtual) SubProtocolsOf(Connection) / IsCBORSubprotocol(Connection, Subprotocol)

        /// <summary>
        /// The subprotocols the given connection offers, best first.
        /// </summary>
        protected internal virtual String[] SubProtocolsOf(ConnectionEntry Connection)

            => ConnectingOf(Connection).SubProtocolsOf(Connection);

        /// <summary>
        /// Whether the given subprotocol of the given connection has every
        /// message as CBOR in a binary frame.
        /// </summary>
        protected internal virtual Boolean IsCBORSubprotocol(ConnectionEntry  Connection,
                                                             String?          Subprotocol)

            => ConnectingOf(Connection).IsCBORSubprotocol(Subprotocol);

        #endregion

        #region (protected internal virtual) CBORFrameOf(Connection, Text) / TryCBORAsJSON(Connection, Frame, out JSON, out Error)

        /// <summary>
        /// The request of a connection test as the frame of a connection that
        /// agreed on CBOR.
        /// </summary>
        protected internal virtual Byte[] CBORFrameOf(ConnectionEntry  Connection,
                                                      String           Text)

            => ConnectingOf(Connection).CBORFrameOf(Text);

        /// <summary>
        /// What the given CBOR frame of the given connection stands for, as JSON.
        /// </summary>
        protected internal virtual Boolean TryCBORAsJSON(ConnectionEntry                   Connection,
                                                         Byte[]                            Frame,
                                                         [NotNullWhen(true)]  out JArray?  JSON,
                                                         [NotNullWhen(false)] out String?  Error)

            => ConnectingOf(Connection).TryCBORAsJSON(Frame, out JSON, out Error);

        #endregion

        #region (protected internal virtual) SshSubsystemOf(Connection) / ConnectOverSSH(Connection, NetworkingNode, Login, SshConnection, CancellationToken)

        /// <summary>
        /// The SSH subsystem the messages of the given connection over ssh://
        /// go over.
        /// </summary>
        protected internal virtual String? SshSubsystemOf(ConnectionEntry Connection)

            => ConnectingOf(Connection).SshSubsystem;

        /// <summary>
        /// Open the given connection over SSH, by the given networking node.
        /// </summary>
        /// <param name="Connection">The connection.</param>
        /// <param name="NetworkingNode">The networking node that makes it.</param>
        /// <param name="Login">How it signs in, and how the server is believed.</param>
        /// <param name="SshConnection">The SSH connection of the peer it is a channel of, where it shares one.</param>
        /// <param name="CancellationToken">Ends the attempt.</param>
        protected internal virtual Task<(IWWCPClient? Client, Boolean IsConnected, Exception? Error)>

            ConnectOverSSH(ConnectionEntry                                    Connection,
                           AWWCPNetworkingNode                                NetworkingNode,
                           SSHClientOptions                                   Login,
                           Func<CancellationToken, ValueTask<SSHClient>>?     SshConnection,
                           CancellationToken                                  CancellationToken)

            => ConnectingOf(Connection).ConnectOverSSH(Connection, NetworkingNode, Login, SshConnection, CancellationToken);

        #endregion

        #region (protected internal virtual) ProbationRules(Probation, Action, Payload)

        /// <summary>
        /// Why the given request is not executed while the key pin of its
        /// connection is on probation - or null, where it may be. Asked of the
        /// protocol of the connection, whose messages the gate of a probation
        /// is in front of; of every protocol of this node where the connection
        /// is none of its store - a connection test's -, and the first that
        /// refuses it says why.
        /// </summary>
        protected internal virtual String? ProbationRules(Probation  Probation,
                                                          String     Action,
                                                          JObject?   Payload)

            => Connections?.CopyOf(Probation.EndpointId) is ConnectionEntry connection
                   ? ConnectingOf(connection).ProbationRules(Probation, Action, Payload)
                   : connectings.IsEmpty
                         ? new ConnectingProtocol(this).ProbationRules(Probation, Action, Payload)
                         : connectings.Values.Distinct().
                                       Select        (protocol => protocol.ProbationRules(Probation, Action, Payload)).
                                       FirstOrDefault(why      => why is not null);

        #endregion

        #region (protected internal static) CertificateShownAlone(Certificates) / CertificateWithItsChain(Certificates)

        /// <summary>
        /// What a connection proves itself with, as a client that shows one
        /// certificate takes it: the certificate, where nothing travels with
        /// it - and null where something does, see
        /// <see cref="CertificateWithItsChain"/>.
        /// </summary>
        /// <remarks>
        /// One or the other, never both: a client given its certificates and
        /// a chain as well shows the certificates and sends no chain.
        /// </remarks>
        /// <param name="Certificates">The certificate with the key first, then what travels with it - as WhatItProvesItselfWith gives it.</param>
        protected internal static X509Certificate2[]? CertificateShownAlone(X509Certificate2[]? Certificates)
            => Certificates is { Length: > 1 }
                   ? null
                   : Certificates;

        /// <summary>
        /// What a connection proves itself with, as a client that sends a
        /// chain takes it: the certificate with the key first and the
        /// certificates of the CAs above it after it - or null, where nothing
        /// travels with the certificate.
        /// </summary>
        /// <param name="Certificates">The certificate with the key first, then what travels with it - as WhatItProvesItselfWith gives it.</param>
        protected internal static X509Certificate2[]? CertificateWithItsChain(X509Certificate2[]? Certificates)
            => Certificates is { Length: > 1 }
                   ? Certificates
                   : null;

        #endregion


        #region (protected internal virtual) NetworkingModeOf(Connection)

        /// <summary>
        /// The networking mode the given connection is connected in, or null
        /// for what the networking node does where nothing is said: the plain
        /// frame of its protocol.
        /// </summary>
        /// <remarks>
        /// A node that connects downwards says it by what is at the other end:
        /// a local controller and a gateway are spoken to in the overlay
        /// network, so that the charging stations behind them are reached
        /// through them; a charging station in the plain frame.
        /// </remarks>
        protected internal virtual NetworkingMode? NetworkingModeOf(ConnectionEntry Connection)

            => null;

        #endregion

        #region (protected internal virtual) WhatItIsConnectedOn(Connection)

        /// <summary>
        /// What the connecting of the given connection depends on beyond what
        /// is written of it, as a text that is another once it changed - or
        /// null, where it depends on nothing else.
        /// </summary>
        /// <remarks>
        /// Asked when a connection is made and again whenever the
        /// connections are gone through (ApplyConnectionChanges): a
        /// connection whose answer changed is let go of and connected again,
        /// as one that was written anew is. A node that connects downwards says
        /// here what the login of the node at the other end says of it -
        /// switched off, a local controller or not - and goes through its
        /// connections when a login changes.
        /// </remarks>
        protected internal virtual String? WhatItIsConnectedOn(ConnectionEntry Connection)

            => null;

        #endregion

        #region (protected internal virtual) WhyItIsNotConnected(Connection)

        /// <summary>
        /// Why the given connection is not connected, for something beyond
        /// what is written of it - or null, where nothing stands in its way.
        /// </summary>
        /// <remarks>
        /// Asked before anything of the connection is tried. A reason given
        /// leaves it not connected, with the reason beside it - a refusal of
        /// this node's own, not an end that could not be reached. A node that
        /// connects downwards says here what the login of the node at the other
        /// end says against it - switched off, or marked as another kind of
        /// node than the connection says; WhatItIsConnectedOn has it connected
        /// again once that changes.
        /// </remarks>
        protected internal virtual String? WhyItIsNotConnected(ConnectionEntry Connection)

            => null;

        #endregion

        #region ConnectionsCertificateUsage

        /// <summary>
        /// What the certificate of the server of a connection is judged
        /// for, and remembered under: the use a root of this node's
        /// certificate store is kept for where it vouches for one.
        /// </summary>
        public virtual String ConnectionsCertificateUsage

            => OCPPCertificateUsage;

        #endregion

        #region CertificateUsageOf(Connection)

        /// <summary>
        /// What the certificate of the server of the given connection is
        /// judged for, and remembered under: "meter" for a connection to an
        /// energy meter, which is believed as a meter read over Modbus/TLS is;
        /// <see cref="ConnectionsCertificateUsage"/> for every other connection,
        /// and where there is no connection to ask.
        /// </summary>
        /// <remarks>
        /// The roots, the groups of roots "&lt;usage&gt;ca-&lt;group&gt;" and
        /// the last judgement of a server are this usage's: a root kept for a
        /// back end does not vouch for a meter, nor one kept for meters for a
        /// back end. See the white paper "Secure Modbus", section 9.5.
        /// </remarks>
        /// <param name="Connection">The connection, or null.</param>
        public virtual String CertificateUsageOf(ConnectionEntry? Connection)

            => Connection?.ConnectionType == WWCP.Node.Connections.ConnectionType.EnergyMeter
                   ? CertificateUsages.Meter
                   : ConnectionsCertificateUsage;

        #endregion

        #region DescribeServer(Service, Server)

        /// <summary>
        /// The server of a judgement as a security event names it to a back
        /// end: as it is judged ("10.0.0.5:802") where this node knows nothing
        /// more of it, and with what it serves where it does - a charging
        /// station names the EVSEs whose meter it is.
        /// </summary>
        /// <param name="Service">What it was judged for: "meter", "dns", ...</param>
        /// <param name="Server">The server as it was judged.</param>
        public virtual String DescribeServer(String  Service,
                                             String  Server)

            => Service == MeterCertificateUsage && MeterIdsAt(Server) is { Count: > 0 } meters
                   ? DescribeMeterServer(meters, Server)
                   : Server;

        #endregion

        #region (protected internal virtual) ConnectionIsUp(Connection)

        /// <summary>
        /// The given connection is up, now or again. A charging station
        /// tells its CSMS that it started and sends what waited; a local
        /// controller has nothing of the kind to say.
        /// </summary>
        protected internal virtual void ConnectionIsUp(ConnectionEntry Connection)
        { }

        /// <summary>
        /// The given connection is up, now or again: the kind of node is told,
        /// and where the protocol is ready once it is connected, what waits for
        /// the peer is sent - see <see cref="ConnectingProtocol.ReadyOnceConnected(ConnectionEntry)"/>.
        /// </summary>
        private void ItIsUp(ConnectionEntry Connection)
        {

            ConnectionIsUp(Connection);

            if (ConnectingOf(Connection).ReadyOnceConnected(Connection))
                SendWhatWaits(Connection);

        }

        #endregion

        #region (protected internal static) TagsOf(Connection, More)

        /// <summary>
        /// The tags a line of the log about the given connection is found by:
        /// the protocol it carries - "ocpp", "ocpi" - before the given ones;
        /// only those, where it is of no connection.
        /// </summary>
        /// <param name="Connection">The connection the line is about, if one.</param>
        /// <param name="More">The tags beside: "connections", "ssh".</param>
        protected internal static String[] TagsOf(ConnectionEntry?  Connection,
                                                  params String[]   More)

            => Connection is null
                   ? More
                   : [ Connection.Use.ToString().ToLowerInvariant(), .. More ];

        #endregion

        #region (protected internal virtual) ReadyToSend(Connection)

        /// <summary>
        /// The peer of the given connection may be sent to now: send what
        /// waited for it while it could not be reached, or had not accepted
        /// this node yet.
        /// </summary>
        /// <remarks>
        /// <para>
        /// Asked by <see cref="SendWhatWaits(ConnectionEntry)"/>: once the
        /// connection is up, where its protocol is ready then, and where it
        /// registers first - OCPP - once the protocol says it is accepted.
        /// </para>
        /// <para>
        /// What waits is the protocol's to send - see
        /// <see cref="ConnectingProtocol.ReadyToSend(ConnectionEntry)"/>: OCPP's
        /// connecting sends the queue of the node of the connection's version.
        /// </para>
        /// </remarks>
        /// <param name="Connection">The connection whose peer is ready.</param>
        protected internal virtual Task ReadyToSend(ConnectionEntry Connection)

            => ConnectingOf(Connection).ReadyToSend(Connection);

        #endregion

        #region (protected internal virtual) MovePrimaryLive(Connection, Client, Primary)

        /// <summary>
        /// The given connection, which is up, leads to the primary now - or no
        /// longer: move what goes with that onto it, or off it, without closing
        /// it. Answers whether the protocol could; where not, the connection
        /// is hung up and connected anew, as the names it is reached by are
        /// then written down when it is made.
        /// </summary>
        /// <remarks>
        /// A connection is closed by an explicit command only ("CSMS Migration
        /// with EVQI Transport Extensions", section 3.4): a switchover is none.
        /// </remarks>
        /// <param name="Connection">The connection.</param>
        /// <param name="Client">Its client, as it was made.</param>
        /// <param name="Primary">Whether it leads to the primary now.</param>
        protected internal virtual Task<Boolean> MovePrimaryLive(ConnectionEntry  Connection,
                                                                 Object?          Client,
                                                                 Boolean          Primary)

            => Task.FromResult(false);

        #endregion

        #region (protected internal virtual) AfterSwitch(Use, From, To)

        /// <summary>
        /// Another peer is the primary of the given protocol now: it was
        /// switched over to, explicitly (section 11.3 of EVQI Transport). The
        /// connections were connected anew as the switch asks; what the
        /// protocol does beyond - OCPP tells its new back end how everything
        /// stands - is done here.
        /// </summary>
        /// <param name="Use">The protocol whose primary changed.</param>
        /// <param name="From">The primary before, if there was one and it is still a peer.</param>
        /// <param name="To">The primary now.</param>
        protected internal virtual Task AfterSwitch(ConnectionUse  Use,
                                                    PeerEntry?     From,
                                                    PeerEntry      To)

            => Task.CompletedTask;

        #endregion

        #region (protected internal virtual) ReportSecurityEvent(Connection, Type, TechInfo)

        /// <summary>
        /// Tell of a security event of the given connection - or of the node
        /// itself, where none is given - in the protocol of the connection, now
        /// or once its peer is in reach.
        /// </summary>
        /// <remarks>
        /// The protocol of the connection tells it, and every protocol of the
        /// node where it is the node's own - see
        /// <see cref="ConnectingProtocol.ReportSecurityEvent(ConnectionEntry?, String, String)"/>.
        /// A security event is OCPP's: its connecting tells it to the CSMS by the
        /// node of the connection's version, or by every one where it is the
        /// node's own.
        /// </remarks>
        /// <param name="Connection">The connection it happened on; null for the node's own.</param>
        /// <param name="Type">What happened, as OCPP names it.</param>
        /// <param name="TechInfo">What else is known of it; at most 255 characters.</param>
        protected internal virtual void ReportSecurityEvent(ConnectionEntry?  Connection,
                                                            String            Type,
                                                            String            TechInfo)
        {

            if (Connection is not null)
            {
                ConnectingOf(Connection).ReportSecurityEvent(Connection, Type, TechInfo);
                return;
            }

            foreach (var protocol in connectings.Values.Distinct())
                protocol.ReportSecurityEvent(null, Type, TechInfo);

        }

        #endregion

        #region (protected internal virtual) EndRegistrations(Nodes)

        /// <summary>
        /// Nothing more is asked of a CSMS for the given nodes, nor waited
        /// for: they are let go of.
        /// </summary>
        protected internal virtual void EndRegistrations(params AWWCPNetworkingNode?[] Nodes)
        { }

        #endregion

        #region (private) ConnectionsThatShow(Handle, Kind)

        /// <summary>
        /// What of this node uses an identity of its certificate store: the
        /// connections that show it when they are made.
        /// </summary>
        /// <remarks>
        /// Deleted from under them, they would be connected with an identity
        /// that is not there, and refused at the next handshake rather than
        /// here. Switching it off is what takes an identity out of service;
        /// choosing another one for its connections is what lets it go.
        /// </remarks>
        private String? ConnectionsThatShow(String            Handle,
                                            CertificateKind?  Kind)
        {

            if (Connections is not null && (Kind is null || Kind == CertificateKind.TLSIdentity))
            {

                var showing = Connections.Connections.
                                  Where (connection => !connection.IsSSH && connection.Identities.Any(identity => identity.Id == Handle)).
                                  Select(connection => connection.Description).
                                  ToArray();

                if (showing.Length > 0)
                    return (showing.Length == 1
                                ? $"The connection '{showing[0]}' shows it"
                                : $"{showing.Length} connections show it ({String.Join(", ", showing.Select(name => $"'{name}'"))})") +
                           $" when this {NodeNoun} connects. Choose another identity on the Connections page first - or switch this one off, which keeps it.";

            }

            return null;

        }

        #endregion

    }

}
