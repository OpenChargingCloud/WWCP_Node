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

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Messaging;

using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.Connections;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// DNS Push over a connection of this node - the client side of SubscribeDNS
    /// and PushDNS (white paper "DNS Push for OCPP", section 4.3).
    /// </summary>
    /// <remarks>
    /// <para>
    /// A name server over OCPP carries a DSO session of its own: the connection is
    /// the session, so it has no Keepalive and no timers, and it ends with the
    /// connection. Its subscriptions go up in SubscribeDNS, what is pushed comes
    /// down in PushDNS. The DNS client and its watcher see it as one more name
    /// server that takes subscriptions - whether this node subscribes there is
    /// "push" of its entry, as over TLS and SSH.
    /// </para>
    /// <para>
    /// The session is there once the connection is ready to be sent to - for
    /// OCPP, once the back end accepted this node -, and the subscriptions it had
    /// are made anew at once then; until then, and after the connection went, it
    /// is not connected.
    /// </para>
    /// </remarks>
    public partial class WWCPNode
    {

        #region Data

        /// <summary>
        /// The DSO session of every name server over OCPP, by the connection of its entry.
        /// </summary>
        private readonly ConcurrentDictionary<String, DNSDelegatedDSO> dnsOCPPSessions = new (StringComparer.OrdinalIgnoreCase);

        /// <summary>
        /// The connections that are ready to be sent to now, by their id.
        /// </summary>
        private readonly ConcurrentDictionary<String, Boolean>         readyForDNSPush = new (StringComparer.OrdinalIgnoreCase);

        #endregion


        #region (private) DSOOf(OCPP)

        /// <summary>
        /// The DSO session of the given name server over OCPP: one per connection,
        /// kept as long as the node, whatever entries name it.
        /// </summary>
        private DNSDelegatedDSO DSOOf(DNSOverOCPP OCPP)

            => dnsOCPPSessions.GetOrAdd(OCPP.Connection,
                                        _ => new DNSDelegatedDSO(OCPP.Name,
                                                                 (messages, cancellationToken) => SubscribeOverConnectionAsync(OCPP, messages, cancellationToken),
                                                                 Connected: ConnectionOfNameServer(OCPP) is ConnectionEntry connection &&
                                                                            readyForDNSPush.ContainsKey(connection.Id)));

        #endregion

        #region (private) SubscribeOverConnectionAsync(OCPP, Messages, CancellationToken)

        /// <summary>
        /// Send a batch of DSO messages to a name server over a connection of this
        /// node - SubscribeDNS -, and give its answers back: one for every message
        /// that asks for one. A far end that knows no SubscribeDNS is a name server
        /// that knows no DNS Push; anything else that is not answers throws, and
        /// the session ends.
        /// </summary>
        private async Task<IReadOnlyList<Byte[]>?> SubscribeOverConnectionAsync(DNSOverOCPP            OCPP,
                                                                                IReadOnlyList<Byte[]>  Messages,
                                                                                CancellationToken      CancellationToken)
        {

            if (ConnectionOfNameServer(OCPP) is not ConnectionEntry connection)
                throw new DNSOverConnectionException(DNSOverConnectionStatus.NotConnected, $"'{OCPP.Connection}' is no OCPP connection this {Kind.Name} dials.");

            // Nothing but what keeps it up is sent over a connection whose key
            // is on probation (white paper "DNS over OCPP", T12).
            if (probations.IsEndpointOnProbation(connection.Id))
                throw new DNSOverConnectionException(DNSOverConnectionStatus.OnProbation, $"The connection '{connection.Id}' is on probation, and sends nothing but what keeps it up.");

            // Not over a connection in clear text, while only encrypted name
            // servers are asked ("DNS over OCPP", section 7.1).
            if (DNSEncryptedOnly && !IsEncryptedConnection(connection))
                throw new DNSOverConnectionException(DNSOverConnectionStatus.Refused, $"The connection '{connection.Id}' is not encrypted, and only encrypted name servers are asked.");

            var answer = await ConnectingOf(connection).SubscribeDNSAsync(connection,
                                                                          Messages,
                                                                          CancellationToken).ConfigureAwait(false);

            return answer.Status switch {
                       DNSOverConnectionStatus.Accepted        => answer.Answers ?? [],
                       DNSOverConnectionStatus.NotImplemented  => throw new NotSupportedException(answer.Description ?? $"The far end of '{connection.Id}' knows no SubscribeDNS."),
                       _                                       => throw new DNSOverConnectionException(answer.Status, answer.Description ?? $"SubscribeDNS over '{connection.Id}': {answer.Status}.")
                   };

        }

        #endregion

        #region ReceivePushDNSAsync(Connection, Messages)

        /// <summary>
        /// What a name server pushed over a connection this node dialled - PushDNS -:
        /// for the DSO session of that connection. False where it has none, or the
        /// messages are not those of its session; the protocol answers so.
        /// </summary>
        /// <param name="Connection">The connection PushDNS came in over.</param>
        /// <param name="Messages">The DSO messages: PUSH, or a Retry Delay that ends the session.</param>
        public async Task<Boolean> ReceivePushDNSAsync(IMessageConnection?    Connection,
                                                       IReadOnlyList<Byte[]>  Messages)
        {

            // Pushed downwards alone: over a connection this node dialled.
            if (Connection?.Role != ConnectionRole.Client ||
                EndpointIdOf(Connection) is not String id)
            {
                Log.Warning($"DNS Push: {Messages.Count} DSO message(s) were pushed over a connection this {Kind.Name} did not dial: refused.", "dns", "push", "security");
                return false;
            }

            var sessions = SessionsOver(id);

            if (sessions.Count == 0)
            {
                Log.Warning($"DNS Push: {Messages.Count} DSO message(s) were pushed over '{id}', where this {Kind.Name} asks no name server: refused.", "dns", "push", "security");
                return false;
            }

            var taken = false;

            foreach (var session in sessions)
                taken |= await session.ReceiveAsync(Messages).ConfigureAwait(false);

            return taken;

        }

        #endregion

        #region (private) DNSPushConnectionReady(Connection) / DNSPushConnectionDown(Connection)

        /// <summary>
        /// The given connection is ready to be sent to: the DSO sessions over it are
        /// there, and subscribe again at once.
        /// </summary>
        private void DNSPushConnectionReady(ConnectionEntry Connection)
        {

            readyForDNSPush[Connection.Id] = true;

            var sessions = SessionsOver(Connection.Id);

            if (sessions.Count > 0)
                Log.Debug($"DNS Push: '{Connection.Id}' is ready: the name server(s) {String.Join(", ", sessions.Select(session => session.Name))} over it subscribe again.", "dns", "push");

            foreach (var session in sessions)
                session.Connected();
        }

        /// <summary>
        /// The given connection is not: the DSO sessions over it end, and so do
        /// their subscriptions, whose records count for their time to live from
        /// now on.
        /// </summary>
        private void DNSPushConnectionDown(ConnectionEntry Connection)
        {

            readyForDNSPush.TryRemove(Connection.Id, out _);

            foreach (var session in SessionsOver(Connection.Id))
                if (session.IsConnected)
                    session.Disconnected();
        }

        /// <summary>
        /// The DSO sessions of the name servers over the connection of the given id.
        /// </summary>
        private IReadOnlyList<DNSDelegatedDSO> SessionsOver(String ConnectionId)

            => [.. dnsOCPPSessions.Where(session => dnsOCPP.Values.FirstOrDefault(ocpp => String.Equals(ocpp.Connection, session.Key, StringComparison.OrdinalIgnoreCase)) is DNSOverOCPP ocpp &&
                                                    ConnectionOfNameServer(ocpp) is ConnectionEntry connection &&
                                                    String.Equals(connection.Id, ConnectionId, StringComparison.OrdinalIgnoreCase)).
                                   Select(session => session.Value)];

        #endregion

    }

}
