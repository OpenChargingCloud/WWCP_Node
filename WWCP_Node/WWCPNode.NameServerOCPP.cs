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

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.Connections;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// The name servers this node asks over a connection of its own - DNS over
    /// OCPP, the client side (white paper "DNS over OCPP").
    /// </summary>
    /// <remarks>
    /// <para>
    /// To the DNS client such a server is one of <see cref="DNSTransport.Delegated"/>,
    /// whose queries it collects into batches; the batches go to the protocol
    /// of the connection, which carries them as it can - see
    /// <see cref="ConnectingProtocol.ResolveDNSAsync"/>. The node knows nothing
    /// of the protocol, only which connection, what came of the last request,
    /// and the rules of the white paper that are not the protocol's.
    /// </para>
    /// <para>
    /// A batch a node forwards for somebody else carries a
    /// <see cref="DNSForwardingContext"/>: it never goes back over the
    /// connection it came in on, never to a node it came through, never a
    /// fifth hop, and waits a second less than its asker (section 5.4).
    /// </para>
    /// </remarks>
    public partial class WWCPNode
    {

        #region Data

        /// <summary>
        /// The most nodes a query may come through: a fifth hop is answered
        /// SERVFAIL (white paper "DNS over OCPP", section 5.4).
        /// </summary>
        public const Int32 MaxDNSHops = 4;

        /// <summary>
        /// How each of the name servers over an OCPP connection is asked, as the
        /// list of servers says it.
        /// </summary>
        private IReadOnlyDictionary<DNSServerConfig, DNSOverOCPP> dnsOCPP = new Dictionary<DNSServerConfig, DNSOverOCPP>();

        /// <summary>
        /// What the last request to each name server over a connection came to,
        /// by its name: its OCPPStatus.
        /// </summary>
        private readonly ConcurrentDictionary<String, (DNSOverConnectionStatus Status, String? Description, DateTimeOffset When)> dnsOverConnectionStates = new (StringComparer.Ordinal);

        #endregion


        #region OCPPConnectionIds

        /// <summary>
        /// The connections a name server over OCPP may name: those of OCPP this
        /// node dials.
        /// </summary>
        public IReadOnlyList<String> OCPPConnectionIds

            => Connections is ConnectionStore store
                   ? [.. store.Connections.Where (connection => connection.Use == ConnectionUse.OCPP && !connection.Inbound).
                                           Select(connection => connection.Id)]
                   : [];

        #endregion

        #region NameServerOCPPOf(Server) / NameServerOCPPStatusOf(Server)

        /// <summary>
        /// How the given name server is asked over a connection of this node,
        /// or null where it is not.
        /// </summary>
        public DNSOverOCPP? NameServerOCPPOf(DNSServerConfig Server)

            => dnsOCPP.GetValueOrDefault(Server);

        /// <summary>
        /// What the last request to the given name server over a connection came
        /// to - its OCPPStatus - or null before the first.
        /// </summary>
        public DNSOverConnectionStatus? NameServerOCPPStatusOf(DNSServerConfig Server)

            => dnsOCPP.TryGetValue(Server, out var ocpp) &&
               dnsOverConnectionStates.TryGetValue(ocpp.Name, out var state)
                   ? state.Status
                   : null;

        #endregion

        #region ConnectionOfNameServer(OCPP)

        /// <summary>
        /// The connection a name server over OCPP is asked over: the one of its
        /// id, or for "CentralSystem" the first this node dials to a CSMS - or to
        /// whatever it dials over OCPP where it dials no CSMS.
        /// </summary>
        public ConnectionEntry? ConnectionOfNameServer(DNSOverOCPP OCPP)
        {

            if (Connections is not ConnectionStore store)
                return null;

            var dialled = store.Connections.Where(connection => connection.Use == ConnectionUse.OCPP && !connection.Inbound).ToArray();

            if (String.Equals(OCPP.Connection, DNSOverOCPP.CentralSystem, StringComparison.OrdinalIgnoreCase))
                return dialled.FirstOrDefault(connection => connection.ConnectionType == ConnectionType.CSMS) ??
                       dialled.FirstOrDefault();

            return dialled.FirstOrDefault(connection => String.Equals(connection.Id, OCPP.Connection, StringComparison.OrdinalIgnoreCase));

        }

        #endregion

        #region (static) IsEncryptedConnection(Connection)

        /// <summary>
        /// Whether a connection is encrypted: wss://, https:// or ssh://. A name
        /// server over one in clear text is not asked while only encrypted name
        /// servers are (white paper "DNS over OCPP", section 7.1).
        /// </summary>
        public static Boolean IsEncryptedConnection(ConnectionEntry Connection)

            => Connection.IsSecure || Connection.IsSSH;

        #endregion


        #region (private) WithOCPP(Servers) / WithOCPP(Server)

        /// <summary>
        /// The given name servers as the DNS client is given them: each one over
        /// a connection of this node bound to that connection.
        /// </summary>
        private IReadOnlyList<DNSServerConfig> WithOCPP(IEnumerable<DNSServerConfig> Servers)

            => [.. Servers.Select(WithOCPP)];

        private DNSServerConfig WithOCPP(DNSServerConfig Server)

            => dnsOCPP.TryGetValue(Server, out var ocpp)
                   ? ocpp.ServerConfig((queries, timeout, context, cancellationToken) => AskOverConnectionAsync(ocpp, queries, timeout, context, cancellationToken),
                                       Server.QueryTimeout,
                                       DSOOf(ocpp))
                   : Server;

        #endregion

        #region (private) AskOverConnectionAsync(OCPP, Queries, Timeout, Context, CancellationToken)

        /// <summary>
        /// Send a batch of queries to a name server over a connection of this
        /// node, and remember what came of it. Anything but answers throws: the
        /// DNS client asks its other name servers, or serves what it has stale.
        /// </summary>
        /// <param name="Record">Whether what came of it is remembered as the server's OCPPStatus: not for a dry run.</param>
        private async Task<IReadOnlyList<Byte[]>> AskOverConnectionAsync(DNSOverOCPP            OCPP,
                                                                         IReadOnlyList<Byte[]>  Queries,
                                                                         TimeSpan               Timeout,
                                                                         Object?                Context,
                                                                         CancellationToken      CancellationToken,
                                                                         Boolean                Record   = true)
        {

            var forwarding = Context as DNSForwardingContext;

            if (ConnectionOfNameServer(OCPP) is not ConnectionEntry connection)
                throw Failed(OCPP, DNSOverConnectionStatus.NotConnected, $"'{OCPP.Connection}' is no OCPP connection this {Kind.Name} dials.", Record);

            // Neither back over the connection the queries came in on, nor to a
            // node they came through, nor a fifth hop (section 5.4) - none of which
            // says anything about the server.
            if (forwarding is not null)
            {

                if (String.Equals(forwarding.CameInOver, connection.Id, StringComparison.OrdinalIgnoreCase))
                    throw new DNSOverConnectionException(DNSOverConnectionStatus.Refused, $"DNS queries never go back over the connection '{connection.Id}' they came in on.");

                if (forwarding.Via.Count >= MaxDNSHops)
                    throw new DNSOverConnectionException(DNSOverConnectionStatus.Refused, $"DNS queries that came through {forwarding.Via.Count} nodes are not forwarded once more.");

                if (connection.RemoteNodeId is String next && forwarding.Via.Contains(next, StringComparer.OrdinalIgnoreCase))
                    throw new DNSOverConnectionException(DNSOverConnectionStatus.Refused, $"DNS queries that came through '{next}' do not go back to it.");

            }

            // Nothing but what keeps it up is sent over a connection whose key
            // is on probation (white paper "DNS over OCPP", T12).
            if (probations.IsEndpointOnProbation(connection.Id))
                throw Failed(OCPP, DNSOverConnectionStatus.OnProbation, $"The connection '{connection.Id}' is on probation, and sends nothing but what keeps it up.", Record);

            // Over a connection in clear text, not while only encrypted name
            // servers are asked (section 7.1).
            if (DNSEncryptedOnly && !IsEncryptedConnection(connection))
                throw new DNSOverConnectionException(DNSOverConnectionStatus.Refused, $"The connection '{connection.Id}' is not encrypted, and only encrypted name servers are asked.");

            // Its own timeout, never more than the asker waits less a second, and
            // in whole seconds: 1 to 30.
            var seconds   = Math.Min(OCPP.Timeout.TotalSeconds, Timeout.TotalSeconds);

            if (forwarding is not null)
                seconds   = Math.Min(seconds, forwarding.Timeout.TotalSeconds);

            var timeout   = TimeSpan.FromSeconds(Math.Clamp(Math.Floor(seconds), 1, 30));

            DNSOverConnectionAnswer answer;

            // Over ssh://, a channel of DNS-over-SSH of that connection first,
            // with its own flow control; OCPP where its far end serves none
            // (section 6.2, decision Q9).
            if (connection.IsSSH &&
                await AskOverSSHChannelAsync(connection, Queries, timeout, CancellationToken).ConfigureAwait(false) is DNSOverConnectionAnswer overSSH)
            {
                answer = overSSH;
            }

            else
            {
                try
                {
                    answer = await ConnectingOf(connection).ResolveDNSAsync(connection,
                                                                            Queries,
                                                                            timeout,
                                                                            forwarding?.Via ?? [],
                                                                            CancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!CancellationToken.IsCancellationRequested)
                {
                    answer = DNSOverConnectionAnswer.Failed(DNSOverConnectionStatus.TimedOut);
                }
            }

            if (answer.Status != DNSOverConnectionStatus.Accepted || answer.Answers is null)
                throw Failed(OCPP, answer.Status == DNSOverConnectionStatus.Accepted ? DNSOverConnectionStatus.Refused : answer.Status, answer.Description, Record);

            if (Record)
                Remember(OCPP, DNSOverConnectionStatus.Accepted, null);

            return answer.Answers;

        }

        #endregion

        #region (private) Remember(OCPP, Status, Description) / Failed(OCPP, Status, Description)

        private void Remember(DNSOverOCPP              OCPP,
                              DNSOverConnectionStatus  Status,
                              String?                  Description)
        {

            var before = dnsOverConnectionStates.TryGetValue(OCPP.Name, out var was) ? was.Status : (DNSOverConnectionStatus?) null;

            dnsOverConnectionStates[OCPP.Name] = (Status, Description, TimeProvider.GetUtcNow());

            // Said when it changes, not at every request.
            if (before != Status)
            {
                if (Status == DNSOverConnectionStatus.Accepted)
                    Log.Info   ($"DNS: the name server over the connection '{OCPP.Connection}' answers.", "dns");
                else
                    Log.Warning($"DNS: the name server over the connection '{OCPP.Connection}' did not answer: {Status}{(Description is { Length: > 0 } ? $" - {Description}" : "")}.", "dns");
            }

        }

        private DNSOverConnectionException Failed(DNSOverOCPP              OCPP,
                                                  DNSOverConnectionStatus  Status,
                                                  String?                  Description,
                                                  Boolean                  Record   = true)
        {

            // A dry run says nothing about the server.
            if (Record)
                Remember(OCPP, Status, Description);

            return new DNSOverConnectionException(Status, Description ?? Status.ToString());
        }

        #endregion

    }


    /// <summary>
    /// DNS queries a connection of the node did not answer, and why.
    /// </summary>
    /// <param name="Status">What came of them.</param>
    /// <param name="Message">What the other end, or the node, said.</param>
    public sealed class DNSOverConnectionException(DNSOverConnectionStatus  Status,
                                                   String                   Message) : Exception(Message)
    {

        /// <summary>
        /// What came of the queries.
        /// </summary>
        public DNSOverConnectionStatus Status { get; } = Status;

    }

}
