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
using System.Globalization;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.Messaging;

using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.Connections;
using cloud.charging.open.protocols.WWCP.Node.Serving;
using cloud.charging.open.protocols.WWCP.Node.Logins;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// What came of DNS queries a node below asked over its connection to this
    /// one: answers, one for every query in their order - or a refusal of the
    /// whole request, which the protocol says as its own error.
    /// </summary>
    /// <param name="Answers">The answers, where it was answered.</param>
    /// <param name="Refusal">Why nothing was answered: the resolver of this node is off.</param>
    public sealed record ResolveDNSServed(IReadOnlyList<Byte[]>?  Answers,
                                          String?                 Refusal)
    {

        /// <summary>
        /// Whether it was answered.
        /// </summary>
        public Boolean IsAnswered
            => Answers is not null;

    }


    /// <summary>
    /// The resolver of this node for the nodes below it - DNS over OCPP, the
    /// server side (white paper "DNS over OCPP", chapter 5).
    /// </summary>
    /// <remarks>
    /// <para>
    /// A zone of its own first, then its cache, then its own DNS client - over
    /// whatever it asks its own name servers, a name server over OCPP further
    /// up included, which is how a query is forwarded (section 5.4).
    /// </para>
    /// <para>
    /// Whether a login may send the request at all is its rights profile's, as
    /// for every message, and checked before the request reaches this; here are
    /// the names, types and rate beside that right, and the switch that keeps a
    /// node from becoming a resolver it never meant to be.
    /// </para>
    /// </remarks>
    public partial class WWCPNode
    {

        #region Data

        private DNSOCPPResolverConfiguration  dnsOCPPResolver   = new ();
        private InMemoryDNSZone?              dnsOCPPZone;

        /// <summary>
        /// One limiter per rate and burst, each with a bucket per login.
        /// </summary>
        private readonly ConcurrentDictionary<(Double Rate, Int32 Burst), InMemoryTokenBucketRateLimiter>  resolveDNSLimiters  = new ();

        #endregion

        #region Properties

        /// <summary>
        /// Whether this node answers the DNS queries of the nodes below it
        /// ("dns.ocppResolver.enabled").
        /// </summary>
        public Boolean DNSOCPPResolverEnabled
            => dnsOCPPResolver.IsEnabled;

        /// <summary>
        /// "dns.ocppResolver" as it is in effect.
        /// </summary>
        public DNSOCPPResolverConfiguration DNSOCPPResolver
            => dnsOCPPResolver;

        #endregion


        #region AnswerResolveDNSAsync(Connection, Protocol, Asker, OwnIds, Queries, Timeout, Via, CancellationToken = default)

        /// <summary>
        /// Answer the DNS queries a node below asked over the given connection:
        /// its login - or the peer it is an endpoint of - and what their rights
        /// profiles allow beside the right to "ResolveDNS", which the protocol
        /// checked already as for every message.
        /// </summary>
        /// <param name="Connection">The connection the request came in over.</param>
        /// <param name="Protocol">The protocol of the request.</param>
        /// <param name="Asker">The identity of the node that asked.</param>
        /// <param name="OwnIds">The identities this node is known by.</param>
        /// <param name="Queries">The queries, each a DNS message in wire format.</param>
        /// <param name="Timeout">How long the asker waits.</param>
        /// <param name="Via">The nodes the queries came through before the asker, the first first.</param>
        /// <param name="CancellationToken">An optional cancellation token.</param>
        public Task<ResolveDNSServed> AnswerResolveDNSAsync(IMessageConnection?    Connection,
                                                            ConnectionUse          Protocol,
                                                            String                 Asker,
                                                            IEnumerable<String>    OwnIds,
                                                            IReadOnlyList<Byte[]>  Queries,
                                                            TimeSpan               Timeout,
                                                            IReadOnlyList<String>  Via,
                                                            CancellationToken      CancellationToken   = default)
        {

            // Queries go upwards alone: over a connection this node dialled, the
            // node that accepted it never asks (section 1.3).
            if (Connection?.Role == ConnectionRole.Client)
            {
                Log.Warning($"DNS: '{Asker}' asked {Queries.Count} DNS {(Queries.Count == 1 ? "query" : "queries")} over a connection this {Kind.Name} dialled, which is never asked through: refused.", "dns", "security");
                return Task.FromResult(new ResolveDNSServed(null, $"DNS queries go upwards alone: this {Kind.Name} dialled the connection."));
            }

            var endpoint = EndpointIdOf(Connection);

            return AnswerResolveDNSAsync(Asker,
                                         LoginOf(Connection) ?? endpoint ?? Asker,
                                         ResolveDNSLimitsOf(Connection, Protocol),
                                         OwnIds,
                                         endpoint,
                                         Queries,
                                         Timeout,
                                         Via,
                                         CancellationToken);

        }

        #endregion

        #region ResolveDNSLimitsOf(Connection, Protocol)

        /// <summary>
        /// What the login of the given connection may ask for with "ResolveDNS"
        /// over the given protocol: the limits of its rights profile and of its
        /// group's, both of which a query has to pass - or, for a connection
        /// without a login, those of the peer it is an endpoint of. The defaults
        /// where none of them says any.
        /// </summary>
        public IReadOnlyList<ResolveDNSLimits> ResolveDNSLimitsOf(IMessageConnection?  Connection,
                                                                  ConnectionUse        Protocol)
        {

            IEnumerable<RightsProfile> profiles = [];

            if (LoginOf(Connection) is String name)
            {
                if (InboundServers.Where  (server => server.Use == Protocol).
                                   OrderBy(server => server.Actions is null).
                                   FirstOrDefault() is InboundServer server)
                {
                    profiles = server.Logins.RightsProfilesOf(WebSocketLogins.LoginOf(name), Protocol);
                }
            }

            else if (PeerOf(Connection) is PeerEntry peer)
                profiles = [ PeerProfileOf(peer) ];

            var limits = profiles.Select(profile => profile.ResolveDNS).OfType<ResolveDNSLimits>().ToList();

            return limits.Count > 0
                       ? limits
                       : [ ResolveDNSLimits.Default ];

        }

        #endregion

        #region AnswerResolveDNSAsync(Asker, Login, Limits, OwnIds, CameInOver, Queries, Timeout, Via, CancellationToken = default)

        /// <summary>
        /// Answer the DNS queries a node below asked over its connection to this
        /// one.
        /// </summary>
        /// <param name="Asker">The identity of the node that asked, as it signed in: it is the last of the way the queries go on with.</param>
        /// <param name="Login">The login it signed in with: what its rate is counted by.</param>
        /// <param name="Limits">The names, types and rates of its rights profiles, all of which a query has to pass; the defaults where null or empty.</param>
        /// <param name="OwnIds">The identities this node is known by: a request that came through one of them came round in a loop.</param>
        /// <param name="CameInOver">The id of the connection it came in over, which a forwarded query never goes back over; null where it is none of this node's list.</param>
        /// <param name="Queries">The queries, each a DNS message in wire format.</param>
        /// <param name="Timeout">How long the asker waits.</param>
        /// <param name="Via">The nodes the queries came through before the asker, the first first.</param>
        /// <param name="CancellationToken">An optional cancellation token.</param>
        public async Task<ResolveDNSServed> AnswerResolveDNSAsync(String                 Asker,
                                                                  String                 Login,
                                                                  IReadOnlyList<ResolveDNSLimits>?  Limits,
                                                                  IEnumerable<String>    OwnIds,
                                                                  String?                CameInOver,
                                                                  IReadOnlyList<Byte[]>  Queries,
                                                                  TimeSpan               Timeout,
                                                                  IReadOnlyList<String>  Via,
                                                                  CancellationToken      CancellationToken   = default)
        {

            // Off: nothing is resolved, and the protocol says so as an error
            // of its own (section 5.2, decision Q7).
            if (!dnsOCPPResolver.IsEnabled)
            {
                Log.Info($"DNS: '{Asker}' asked {Queries.Count} DNS {(Queries.Count == 1 ? "query" : "queries")} of this {Kind.Name}, which answers none ('dns.ocppResolver.enabled' is off).", "dns", "security");
                return new ResolveDNSServed(null, $"This {Kind.Name} answers no DNS queries.");
            }

            IReadOnlyList<ResolveDNSLimits> limits = Limits is { Count: > 0 } ? Limits : [ ResolveDNSLimits.Default ];
            var rate       = limits.Min(limit => limit.Rate);
            var capacity   = limits.Min(limit => limit.Capacity);
            var responder  = new DNSBatchResponder(new ForwardingDNSRequestHandler(() => dnsClient, Local: OCPPZoneHandler()));

            // Through this node already: round in a loop, and answered
            // SERVFAIL, every one of them (section 5.4).
            var ownIds     = OwnIds.Where(id => !String.IsNullOrEmpty(id)).ToArray();

            if (Via.Any(hop => ownIds.Contains(hop, StringComparer.OrdinalIgnoreCase)))
            {
                Log.Warning($"DNS: '{Asker}' asked {Queries.Count} DNS {(Queries.Count == 1 ? "query" : "queries")} that came through this {Kind.Name} already ({String.Join(" > ", Via)}): answered SERVFAIL.", "dns", "security");
                return new ResolveDNSServed(responder.FailAll(Queries, DNSResponseCodes.ServerFailure, ExtendedDNSErrorCode.Other), null);
            }

            // Asked too much: REFUSED, Blocked - every query of the request.
            var limiter    = resolveDNSLimiters.GetOrAdd((rate, capacity),
                                                         key => new InMemoryTokenBucketRateLimiter(key.Burst,
                                                                                                   TimeSpan.FromSeconds(key.Burst / key.Rate)));

            if (!limiter.TryAcquire(Login, TimeProvider.GetUtcNow()).Allowed)
            {
                Log.Warning($"DNS: '{Asker}' ({Login}) asked more than {rate.ToString(CultureInfo.InvariantCulture)} requests a second, {capacity} at once: {Queries.Count} DNS {(Queries.Count == 1 ? "query" : "queries")} refused.", "dns", "security");
                return new ResolveDNSServed(responder.FailAll(Queries, DNSResponseCodes.Refused, ExtendedDNSErrorCode.Blocked), null);
            }

            // Asked for a name or a type the login may not ask for: REFUSED,
            // Prohibited - that query alone, and said with who and what.
            ExtendedDNSErrorCode? Admit(DNSQuestion Question)
            {

                var refusal = limits.Select(limit => limit.Admits(Question)).FirstOrDefault(said => said is not null);

                if (refusal is not null)
                    Log.Warning($"DNS: '{Asker}' ({Login}) asked for {Question.DomainName} ({Question.QueryType}), which its rights profile does not allow: refused.", "dns", "security");

                return refusal;

            }

            // Forwarded, if at all, with the way so far and the asker at its
            // end, never back over the connection it came in on, and waiting a
            // second less than the asker (section 5.4).
            var forwarding = new DNSForwardingContext([.. Via, Asker],
                                                      CameInOver,
                                                      Timeout - TimeSpan.FromSeconds(1) > TimeSpan.Zero
                                                          ? Timeout - TimeSpan.FromSeconds(1)
                                                          : TimeSpan.FromMilliseconds(500));

            var before = DNSDelegatedClient.BatchContext;

            try
            {

                DNSDelegatedClient.BatchContext = forwarding;

                var answers = await responder.AnswerAsync(Queries,
                                                          Timeout,
                                                          Admit,
                                                          CancellationToken).ConfigureAwait(false);

                return new ResolveDNSServed(answers, null);

            }
            finally
            {
                DNSDelegatedClient.BatchContext = before;
            }

        }

        #endregion

        #region (private static) TryChangeOCPPZone(Zone, Before, Now)

        /// <summary>
        /// Change the given zone from the records it was given before to those it is
        /// given now: what is no longer there taken away, every name that is set anew.
        /// </summary>
        private static Boolean TryChangeOCPPZone(InMemoryDNSZone               Zone,
                                                 DNSOCPPResolverConfiguration  Before,
                                                 DNSOCPPResolverConfiguration  Now)
        {

            if (!Before.TryReadRecords(out _, out var was, out _) ||
                !Now.   TryReadRecords(out _, out var is_, out _))
            {
                return false;
            }

            var kept = is_.Select(record => (record.DomainName, record.Type, record.Class)).ToHashSet();

            foreach (var (name, type, @class) in was.Select(record => (record.DomainName, record.Type, record.Class)).Distinct().Where(key => !kept.Contains(key)))
                Zone.Remove(name, type, @class);

            if (is_.Count > 0)
                Zone.Set(is_);

            return true;

        }

        #endregion

        #region (private) OCPPZoneHandler()

        private IDNSRequestHandler? OCPPZoneHandler()

            => dnsOCPPZone is InMemoryDNSZone zone
                   ? new AuthoritativeDNSRequestHandler(zone, RecursionAvailable: true)
                   : null;

        #endregion

        #region (private) ApplyDNSOCPPResolver(Configuration)

        /// <summary>
        /// Put "dns.ocppResolver" into effect, and say what changed.
        /// </summary>
        private IReadOnlyList<String> ApplyDNSOCPPResolver(DNSOCPPResolverConfiguration? Configuration)
        {

            if (Configuration is null)
                return [];

            var changed = new List<String>();

            if (Configuration.IsEnabled != dnsOCPPResolver.IsEnabled)
                changed.Add(Configuration.IsEnabled
                                ? "answering the DNS queries of the nodes below"
                                : "answering no DNS queries of the nodes below");

            var zoneChanged = !String.Equals(Configuration.ZoneName, dnsOCPPResolver.ZoneName, StringComparison.OrdinalIgnoreCase) ||
                              !(Configuration.ZoneRecords ?? []).SequenceEqual(dnsOCPPResolver.ZoneRecords ?? [], StringComparer.Ordinal);

            if (zoneChanged)
            {

                // The same zone with other records: changed where it is, so that
                // what was subscribed to in it is pushed at once (white paper "DNS
                // Push for OCPP", section 5.1). Another zone, or none: made anew -
                // read when it was parsed, a zone that cannot be read never gets here.
                if (!(dnsOCPPZone is InMemoryDNSZone same &&
                      String.Equals(Configuration.ZoneName, dnsOCPPResolver.ZoneName, StringComparison.OrdinalIgnoreCase) &&
                      TryChangeOCPPZone(same, dnsOCPPResolver, Configuration)))
                {

                    dnsOCPPZone = Configuration.TryBuildZone(out var zone, out _) ? zone : null;

                    // The DSO sessions of the nodes below were on the old one: they
                    // subscribe again, after a Retry Delay, at a name server made anew.
                    if (ocppPushNameServer is not null)
                        _ = ServeDNSPushOverOCPPAnew();

                }

                changed.Add(Configuration.ZoneName is null
                                ? "no zone of its own for them"
                                : $"zone {Configuration.ZoneName} with {Configuration.ZoneRecords?.Count ?? 0} record(s) for them");

            }

            dnsOCPPResolver = Configuration;

            return changed;

        }

        #endregion

    }

}
