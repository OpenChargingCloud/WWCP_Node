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

using cloud.charging.open.protocols.WWCP.Node.Configuration;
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


        #region AnswerResolveDNSAsync(Asker, Login, Limits, OwnIds, CameInOver, Queries, Timeout, Via, CancellationToken = default)

        /// <summary>
        /// Answer the DNS queries a node below asked over its connection to this
        /// one.
        /// </summary>
        /// <param name="Asker">The identity of the node that asked, as it signed in: it is the last of the way the queries go on with.</param>
        /// <param name="Login">The login it signed in with: what its rate is counted by.</param>
        /// <param name="Limits">The names, types and rate of its rights profile; the defaults where null.</param>
        /// <param name="OwnIds">The identities this node is known by: a request that came through one of them came round in a loop.</param>
        /// <param name="CameInOver">The id of the connection it came in over, which a forwarded query never goes back over; null where it is none of this node's list.</param>
        /// <param name="Queries">The queries, each a DNS message in wire format.</param>
        /// <param name="Timeout">How long the asker waits.</param>
        /// <param name="Via">The nodes the queries came through before the asker, the first first.</param>
        /// <param name="CancellationToken">An optional cancellation token.</param>
        public async Task<ResolveDNSServed> AnswerResolveDNSAsync(String                 Asker,
                                                                  String                 Login,
                                                                  ResolveDNSLimits?      Limits,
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

            var limits     = Limits ?? ResolveDNSLimits.Default;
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
            var limiter    = resolveDNSLimiters.GetOrAdd((limits.Rate, limits.Capacity),
                                                         key => new InMemoryTokenBucketRateLimiter(key.Burst,
                                                                                                   TimeSpan.FromSeconds(key.Burst / key.Rate)));

            if (!limiter.TryAcquire(Login, TimeProvider.GetUtcNow()).Allowed)
            {
                Log.Warning($"DNS: '{Asker}' ({Login}) asked more than {limits.Rate.ToString(CultureInfo.InvariantCulture)} requests a second, {limits.Capacity} at once: {Queries.Count} DNS {(Queries.Count == 1 ? "query" : "queries")} refused.", "dns", "security");
                return new ResolveDNSServed(responder.FailAll(Queries, DNSResponseCodes.Refused, ExtendedDNSErrorCode.Blocked), null);
            }

            // Asked for a name or a type the login may not ask for: REFUSED,
            // Prohibited - that query alone, and said with who and what.
            ExtendedDNSErrorCode? Admit(DNSQuestion Question)
            {

                var refusal = limits.Admits(Question);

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

                // Read when it was parsed: a zone that cannot be read never
                // gets here.
                dnsOCPPZone = Configuration.TryBuildZone(out var zone, out _) ? zone : null;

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
