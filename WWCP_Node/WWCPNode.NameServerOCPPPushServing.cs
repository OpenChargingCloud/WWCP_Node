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

using HermodDNSServer = org.GraphDefined.Vanaheimr.Hermod.DNS.DNSServer;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// What came of DSO messages a node below sent over its connection to this one
    /// - SubscribeDNS -: the DSO responses, one for every SUBSCRIBE in their order,
    /// or a refusal of the whole request, which the protocol says as its own error.
    /// </summary>
    /// <param name="Answers">The responses, where it was answered.</param>
    /// <param name="Refusal">Why nothing was answered.</param>
    public sealed record SubscribeDNSServed(IReadOnlyList<Byte[]>?  Answers,
                                            String?                 Refusal)
    {

        /// <summary>
        /// Whether it was answered.
        /// </summary>
        public Boolean IsAnswered
            => Answers is not null;

    }


    /// <summary>
    /// DNS Push for the nodes below, over their connections to this one - the
    /// server side of SubscribeDNS and PushDNS (white paper "DNS Push for OCPP",
    /// sections 4.3 and 5).
    /// </summary>
    /// <remarks>
    /// <para>
    /// Every connection that subscribes has a DSO session of its own on one name
    /// server of this node, which pushes over that connection. It answers from
    /// the node's zone for the nodes below, and every other name from the push
    /// proxy that the SSH logins share - one subscription upwards per name and
    /// type for all of them. "dns.push" says whether it pushes at all, how many
    /// subscriptions an identity may hold, and where it looks upwards.
    /// </para>
    /// <para>
    /// Granted as ResolveDNS is: the action in the rights profile, checked by the
    /// protocol as for every message, and the names and types beside it - a name
    /// that may not be resolved may not be subscribed to.
    /// </para>
    /// </remarks>
    public partial class WWCPNode
    {

        #region Data

        /// <summary>
        /// The name server that serves the DSO sessions of the connections below,
        /// made with the first of them, and anew when "dns.push" changes.
        /// </summary>
        private          HermodDNSServer?                                                 ocppPushNameServer;

        /// <summary>
        /// The DSO session of every connection below that subscribed.
        /// </summary>
        private readonly ConcurrentDictionary<IMessageConnection, DNSDelegatedDSOSession>  ocppPushSessions       = new ();

        private readonly SemaphoreSlim                                                    ocppPushSessionsLock   = new (1, 1);

        /// <summary>
        /// How often sessions of connections that are gone are let go of.
        /// </summary>
        public static readonly TimeSpan                                                   DNSPushSessionSweep    = TimeSpan.FromSeconds(30);

        private          Timer?                                                           ocppPushSweep;

        #endregion

        #region Properties

        /// <summary>
        /// How many connections below hold a DSO session at this node now.
        /// </summary>
        public Int32 DNSPushSessionsOverOCPP
            => ocppPushSessions.Count;

        #endregion


        #region AnswerSubscribeDNSAsync(Connection, Protocol, Asker, Messages, Push, CancellationToken = default)

        /// <summary>
        /// Answer the DSO messages a node below sent over the given connection, in
        /// the DSO session of that connection, which pushes by the given sender.
        /// </summary>
        /// <param name="Connection">The connection the request came in over.</param>
        /// <param name="Protocol">The protocol of the request.</param>
        /// <param name="Asker">The identity of the node that sent it.</param>
        /// <param name="Messages">The DSO messages: SUBSCRIBE, UNSUBSCRIBE, RECONFIRM.</param>
        /// <param name="Push">How what is pushed is sent over the connection: PushDNS. Taken from the request that opens the session.</param>
        /// <param name="CancellationToken">An optional cancellation token.</param>
        public async Task<SubscribeDNSServed> AnswerSubscribeDNSAsync(IMessageConnection?    Connection,
                                                                      ConnectionUse          Protocol,
                                                                      String                 Asker,
                                                                      IReadOnlyList<Byte[]>  Messages,
                                                                      DNSDSOPushSender       Push,
                                                                      CancellationToken      CancellationToken   = default)
        {

            // Subscribed upwards alone: over a connection this node dialled, the
            // node that accepted it never subscribes.
            if (Connection is null || Connection.Role == ConnectionRole.Client)
            {
                Log.Warning($"DNS Push: '{Asker}' subscribed over a connection this {Kind.Name} dialled, over which nothing is subscribed: refused.", "dns", "push", "security");
                return new SubscribeDNSServed(null, $"DNS subscriptions go upwards alone: this {Kind.Name} dialled the connection.");
            }

            // Granted as ResolveDNS is: off, and nothing is resolved or subscribed
            // to ("DNS over OCPP", section 5.2, decision Q7).
            if (!dnsOCPPResolver.IsEnabled)
            {
                Log.Info($"DNS Push: '{Asker}' subscribed at this {Kind.Name}, which answers no DNS queries ('dns.ocppResolver.enabled' is off).", "dns", "push", "security");
                return new SubscribeDNSServed(null, $"This {Kind.Name} answers no DNS queries.");
            }

            var session = await SessionOfAsync(Connection, Protocol, Asker, Push).ConfigureAwait(false);

            try
            {
                return new SubscribeDNSServed(await session.AnswerAsync(Messages, CancellationToken).ConfigureAwait(false), null);
            }
            catch (ArgumentException e)
            {
                Log.Warning($"DNS Push: '{Asker}' sent DSO messages that are none of a session: {e.Message}", "dns", "push", "security");
                return new SubscribeDNSServed(null, e.Message);
            }

        }

        #endregion

        #region EndDNSPushSessionOf(Connection)

        /// <summary>
        /// The given connection is gone: its DSO session ends, and so do its
        /// subscriptions.
        /// </summary>
        /// <param name="Connection">A connection below.</param>
        public async Task EndDNSPushSessionOf(IMessageConnection Connection)
        {
            if (ocppPushSessions.TryRemove(Connection, out var session))
                await EndAsync(session).ConfigureAwait(false);
        }

        #endregion


        #region (private) SessionOfAsync(Connection, Protocol, Asker, Push)

        /// <summary>
        /// The DSO session of the given connection: the one it has, or one made now on
        /// the name server for the connections below, which is made first where there
        /// is none yet.
        /// </summary>
        private async Task<DNSDelegatedDSOSession> SessionOfAsync(IMessageConnection  Connection,
                                                                  ConnectionUse       Protocol,
                                                                  String              Asker,
                                                                  DNSDSOPushSender    Push)
        {

            if (ocppPushSessions.TryGetValue(Connection, out var known))
                return known;

            // A node that comes back before the sweep: what its connection that is
            // gone holds is not counted against it any more.
            await SweepDNSPushSessionsAsync().ConfigureAwait(false);

            var server = ocppPushNameServer ?? await PushNameServerForOCPPAsync().ConfigureAwait(false);

            await ocppPushSessionsLock.WaitAsync().ConfigureAwait(false);

            try
            {

                if (ocppPushSessions.TryGetValue(Connection, out known))
                    return known;

                // Counted per identity over all its sessions (section 5.2): the
                // login, or the peer, or the node that asks.
                var identity  = LoginOf(Connection) ?? EndpointIdOf(Connection) ?? Asker;

                var session   = server.OpenDelegatedDSOSession(
                                    Push,
                                    Connection.LocalSocket,
                                    Connection.RemoteSocket,
                                    "OCPP",
                                    identity,
                                    AdmitSubscription: question => AdmitSubscription(Connection, Protocol, Asker, identity, question)
                                );

                ocppPushSessions[Connection] = session;

                return session;

            }
            finally
            {
                ocppPushSessionsLock.Release();
            }

        }

        #endregion

        #region (private) AdmitSubscription(Connection, Protocol, Asker, Identity, Question)

        /// <summary>
        /// Whether the node below may subscribe to the given name and type: as it may
        /// resolve it, by the rights profiles of its login as they are now.
        /// </summary>
        private ExtendedDNSErrorCode? AdmitSubscription(IMessageConnection  Connection,
                                                        ConnectionUse       Protocol,
                                                        String              Asker,
                                                        String              Identity,
                                                        DNSQuestion         Question)
        {

            var refusal = ResolveDNSLimitsOf(Connection, Protocol).Select(limit => limit.Admits(Question)).FirstOrDefault(said => said is not null);

            if (refusal is not null)
                Log.Warning($"DNS Push: '{Asker}' ({Identity}) subscribed to {Question.DomainName} ({Question.QueryType}), which its rights profile does not allow it to resolve: refused.", "dns", "push", "security");

            return refusal;

        }

        #endregion

        #region (private) PushNameServerForOCPPAsync()

        /// <summary>
        /// The name server for the DSO sessions of the connections below: the zone for
        /// the nodes below, then the node's DNS client - and DNS Push as "dns.push"
        /// says, with the push proxy the SSH logins share, made now where there is none.
        /// Its listeners are none of this: it is never started.
        /// </summary>
        private async Task<HermodDNSServer> PushNameServerForOCPPAsync()
        {

            await namesAndTimeLock.WaitAsync().ConfigureAwait(false);

            try
            {

                if (ocppPushNameServer is HermodDNSServer known)
                    return known;

                var server = new HermodDNSServer(
                                 new ForwardingDNSRequestHandler(() => DNSClient, Local: OCPPZoneHandler()),
                                 await WithoutOwnSubscriptionWatcherAsync(DNSPushServerOptions).ConfigureAwait(false)
                             );

                TellOfDNSPush(server);

                ocppPushNameServer  = server;
                ocppPushSweep     ??= new Timer(_ => _ = SweepDNSPushSessionsAsync(), null, DNSPushSessionSweep, DNSPushSessionSweep);

                Log.Notice($"Names are subscribed to by the nodes below over their OCPP connections (SubscribeDNS): " +
                           (server.Options.EnableDNSPush
                                ? $"at most {server.Options.DNSPushMaxSubscriptionsPerClient} per identity, " +
                                  (dnsPushProxy is null
                                       ? "and nothing outside the zone for the nodes below is pushed (dns.push.upstream: none)."
                                       : $"watched upwards once for all of them ({DNSPushConfiguration.UpstreamName(dnsPush.UpstreamInEffect)}).")
                                : "answered as by a name server that knows no DNS Push ('dns.push.enabled' is off)."),
                           "dns", "push");

                return server;

            }
            finally
            {
                namesAndTimeLock.Release();
            }

        }

        #endregion

        #region (private) StopServingDNSPushOverOCPPAsync()

        /// <summary>
        /// End every DSO session of the connections below - each told so with a
        /// Retry Delay, after which it subscribes again at the name server made anew
        /// - and let go of the name server, and of the push proxy where the SSH
        /// logins have none. Under the lock of the names of the SSH logins.
        /// </summary>
        private async Task StopServingDNSPushOverOCPPAsync()
        {

            var server = ocppPushNameServer;

            ocppPushNameServer = null;

            if (ocppPushSweep is Timer sweep)
            {
                ocppPushSweep = null;
                await sweep.DisposeAsync().ConfigureAwait(false);
            }

            var sessions = ocppPushSessions.ToArray();

            ocppPushSessions.Clear();

            await Task.WhenAll(sessions.Select(session => EndAsync(session.Value))).ConfigureAwait(false);

            if (server is not null && loginNameServer is null && dnsOverTLSNameServer is null)
                await StopDNSPushUpstream().ConfigureAwait(false);

        }

        #endregion

        #region (private) ServeDNSPushOverOCPPAnew()

        /// <summary>
        /// End the DSO sessions of the connections below, whose name server answered
        /// from a zone that is no more: they subscribe again, after a Retry Delay, at
        /// one made anew with the first of them.
        /// </summary>
        private async Task ServeDNSPushOverOCPPAnew()
        {

            await namesAndTimeLock.WaitAsync().ConfigureAwait(false);

            try
            {
                await StopServingDNSPushOverOCPPAsync().ConfigureAwait(false);
            }
            catch (Exception e)
            {
                Log.Error($"DNS Push: the sessions of the nodes below could not be ended: {e.Message}", "dns", "push");
            }
            finally
            {
                namesAndTimeLock.Release();
            }

        }

        #endregion

        #region (private) SweepDNSPushSessionsAsync()

        /// <summary>
        /// Let go of the sessions of connections that are gone, which nothing said.
        /// </summary>
        private async Task SweepDNSPushSessionsAsync()
        {
            try
            {
                foreach (var connection in ocppPushSessions.Keys.Where(connection => !connection.IsAlive).ToArray())
                    await EndDNSPushSessionOf(connection).ConfigureAwait(false);
            }
            catch (Exception e)
            {
                Log.Warning($"DNS Push: the sessions of connections that are gone could not all be let go of: {e.Message}", "dns", "push");
            }
        }

        #endregion

        #region (private) EndAsync(Session)

        private async Task EndAsync(DNSDelegatedDSOSession Session)
        {
            try
            {
                await Session.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception e)
            {
                Log.Warning($"DNS Push: the session of '{Session.Name}' could not be ended: {e.Message}", "dns", "push");
            }
        }

        #endregion

    }

}
