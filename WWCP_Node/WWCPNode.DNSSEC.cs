/*
 * Copyright (c) 2014-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of WWCP Node <https://github.com/OpenChargingCloud/WWCP_Node>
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

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.Connections;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// Whether a node can validate the zones of <see cref="WWCPNode.DNSSECValidateZones"/>
    /// (DNSClientController.DNSSECStatus; white paper "DNS Push in Operation", section 6.2).
    /// </summary>
    public static class DNSSECStatuses
    {

        /// <summary>
        /// No zone is validated.
        /// </summary>
        public const String Off            = "Off";

        /// <summary>
        /// The zones are validated.
        /// </summary>
        public const String Validating     = "Validating";

        /// <summary>
        /// The node's clock is not set by its time servers yet, and no signature can be
        /// judged before it is (section 4.4).
        /// </summary>
        public const String NoTime         = "NoTime";

        /// <summary>
        /// No trust anchor: never so in this implementation, as the root's are always
        /// there.
        /// </summary>
        public const String NoTrustAnchor  = "NoTrustAnchor";

    }


    /// <summary>
    /// What a name, asked again with the DO bit, validated as, and the records of the
    /// answer.
    /// </summary>
    /// <param name="Result">Secure, Insecure, Bogus or Indeterminate.</param>
    /// <param name="Records">The records of the types asked, as answered.</param>
    /// <param name="AnsweredBy">The name server that answered, where one did.</param>
    /// <param name="Why">In words.</param>
    public sealed record DNSSECAnswer(DNSSECValidationResult             Result,
                                      IReadOnlyList<IDNSResourceRecord>  Records,
                                      String?                            AnsweredBy,
                                      String                             Why);


    /// <summary>
    /// DNSSEC for the pushed changes of the zones a node validates (white paper "DNS Push in
    /// Operation", chapter 4; decided by Achim Friedland on 2026-12-12: validated in the
    /// node, before a move, and nowhere else).
    /// </summary>
    /// <remarks>
    /// <para>
    /// A push for a name at or below one of <see cref="DNSSECValidateZones"/> is a reason to
    /// ask, never a reason to move (approach A of section 4.2, and section 4.3): the node
    /// asks its name servers again, in their order, with the DO bit, and validates the
    /// answer with Hermod's validator from the IANA root's anchors and its own. Secure: it
    /// moves as its peer says, and only to an address of that answer. Insecure, proven by
    /// the chain: as a name it does not validate. Bogus, no answer, or a clock not set by
    /// its time servers yet: it does not move, and says <c>DNSChangeBogus</c> once per name.
    /// </para>
    /// <para>
    /// Ordinary dials stay as they are: what a connection dials is checked by its TLS or SSH
    /// handshake, and a forged address there costs a failed dial, not a move.
    /// </para>
    /// </remarks>
    public partial class WWCPNode
    {

        #region Data

        private          IReadOnlyList<String>                                 dnssecValidateZones    = [];
        private          IReadOnlyList<DS>                                     dnssecTrustAnchors     = [];

        /// <summary>
        /// The addresses of each validated name its last Secure answer had: the only ones a
        /// connection dialled by it moves to.
        /// </summary>
        private readonly ConcurrentDictionary<String, IReadOnlyList<String>>  dnssecSecureAddresses  = new (StringComparer.OrdinalIgnoreCase);

        /// <summary>
        /// The names DNSChangeBogus was said for, until they validate again.
        /// </summary>
        private readonly ConcurrentDictionary<String, Byte>                   dnssecBogusSaid        = new (StringComparer.OrdinalIgnoreCase);

        /// <summary>
        /// What each name and type of a validated zone this node holds validated as last.
        /// </summary>
        private readonly ConcurrentDictionary<DNSPushName, DNSSECValidationResult>  dnssecOfPushNames  = new ();

        /// <summary>
        /// How many validations were started per push name and per host: what one finds is
        /// written only where none was started after it. Validations run side by side, one
        /// per change, and the one started last need not end last; written as they end, an
        /// older Secure came in after a newer Bogus and stayed, until the next change.
        /// </summary>
        private readonly ConcurrentDictionary<String, Int64>                  dnssecGenerations      = new (StringComparer.OrdinalIgnoreCase);

        #endregion

        #region Properties

        /// <summary>
        /// The zones whose pushed changes this node validates before it moves
        /// (DNSClientController.ValidateZones), in lower case, without their trailing dot.
        /// </summary>
        public IReadOnlyList<String>  DNSSECValidateZones
            => dnssecValidateZones;

        /// <summary>
        /// The trust anchors of its own, beside the IANA root's.
        /// </summary>
        public IReadOnlyList<DS>      DNSSECTrustAnchors
            => dnssecTrustAnchors;

        /// <summary>
        /// Whether validation can run (DNSClientController.DNSSECStatus): Off, Validating
        /// or NoTime.
        /// </summary>
        public String                 DNSSECStatus

            => dnssecValidateZones.Count == 0
                   ? DNSSECStatuses.Off
                   : ClockIsSetForDNSSEC
                         ? DNSSECStatuses.Validating
                         : DNSSECStatuses.NoTime;

        /// <summary>
        /// Whether this node's clock can judge a signature: set by its legal time servers
        /// (section 4.4).
        /// </summary>
        protected virtual Boolean     ClockIsSetForDNSSEC
            => ClockIsSynchronised;

        #endregion


        #region ValidatesDNSSEC(Name)

        /// <summary>
        /// Whether the given name is at or below a zone this node validates.
        /// </summary>
        public Boolean ValidatesDNSSEC(String? Name)
        {

            var name = Name?.Trim().TrimEnd('.').ToLowerInvariant();

            if (String.IsNullOrEmpty(name) || System.Net.IPAddress.TryParse(name.Trim('[', ']'), out _))
                return false;

            return dnssecValidateZones.Any(zone => name == zone || name.EndsWith("." + zone, StringComparison.Ordinal));

        }

        #endregion

        #region (private) ApplyDNSSEC(Configuration)

        /// <summary>
        /// Take "dns.dnssec" into effect: what it names, and nothing else.
        /// </summary>
        private IReadOnlyList<String> ApplyDNSSEC(DNSSECConfiguration? Configuration)
        {

            var changed = new List<String>();

            if (Configuration is null)
                return changed;

            if (Configuration.ValidateZones is not null && !Configuration.ValidateZones.SequenceEqual(dnssecValidateZones))
            {

                dnssecValidateZones = Configuration.ValidateZones;

                // What was validated before is not what is validated now.
                dnssecSecureAddresses.Clear();
                dnssecBogusSaid.      Clear();
                dnssecOfPushNames.    Clear();

                changed.Add($"validated zones = {(dnssecValidateZones.Count > 0 ? String.Join(", ", dnssecValidateZones) : "none")}");

            }

            if (Configuration.TrustAnchors is not null &&
               (Configuration.TrustAnchors.Count != dnssecTrustAnchors.Count ||
                Configuration.TrustAnchors.Where((anchor, index) => !DNSSECConfiguration.Same(anchor, dnssecTrustAnchors[index])).Any()))
            {

                dnssecTrustAnchors = Configuration.TrustAnchors;

                dnssecSecureAddresses.Clear();
                dnssecBogusSaid.      Clear();
                dnssecOfPushNames.    Clear();

                changed.Add($"DNSSEC trust anchors = {(dnssecTrustAnchors.Count > 0 ? String.Join(", ", dnssecTrustAnchors.Select(anchor => $"{anchor.DomainName.FullName.TrimEnd('.')}/{anchor.KeyTag}")) : "the root's only")}");

            }

            return changed;

        }

        #endregion

        #region (private) DNSSECJSON()

        /// <summary>
        /// "dns.dnssec" as it is in effect.
        /// </summary>
        private JObject DNSSECJSON()

            => new (
                   new JProperty(DNSSECConfiguration.ValidateZonesKey,  new JArray(dnssecValidateZones)),
                   new JProperty(DNSSECConfiguration.TrustAnchorsKey,   new JArray(dnssecTrustAnchors.Select(DNSSECConfiguration.TextOf)))
               );

        #endregion


        #region ValidatedAsync(Name, Types, CancellationToken = default)

        /// <summary>
        /// Ask this node's name servers, one by one and in their order, for the given name
        /// with the DO bit, and validate what the first that answers says.
        /// </summary>
        /// <param name="Name">The name.</param>
        /// <param name="Types">The record types, each asked and validated by itself.</param>
        /// <param name="CancellationToken">Ends it.</param>
        public async Task<DNSSECAnswer> ValidatedAsync(DomainName                            Name,
                                                       IReadOnlyList<DNSResourceRecordTypes>  Types,
                                                       CancellationToken                     CancellationToken = default)
        {

            if (!ClockIsSetForDNSSEC)
                return new (DNSSECValidationResult.Indeterminate, [], null, $"this {Kind.Name}'s clock is not set by its time servers yet, so no signature can be judged");

            var servers = dnsClient.DNSServers.ToArray();

            if (servers.Length == 0)
                return new (DNSSECValidationResult.Indeterminate, [], null, $"this {Kind.Name} has no name server to ask");

            var why = new List<String>();

            foreach (var server in servers)
            {

                CancellationToken.ThrowIfCancellationRequested();

                await using var client = ClientFor(server);

                client.DnssecOK = true;

                var validator = DNSSECValidator.WithRootTrustAnchor(client);

                foreach (var anchor in dnssecTrustAnchors)
                    validator.AddTrustAnchor(anchor);

                var results  = new List<DNSSECValidationResult>();
                var records  = new List<IDNSResourceRecord>();
                String? failed = null;

                foreach (var type in Types)
                {

                    DNSInfo response;

                    try
                    {

                        response = await client.Query(
                                             Name,
                                             [ type ],
                                             CancellationToken: CancellationToken
                                         ).ConfigureAwait(false);

                    }
                    catch (OperationCanceledException) when (CancellationToken.IsCancellationRequested)
                    {
                        throw;
                    }
                    catch (Exception e)
                    {
                        failed = e.Message;
                        break;
                    }

                    if (!response.IsValid || response.IsTimeout ||
                        (response.ResponseCode != DNSResponseCodes.NoError && response.ResponseCode != DNSResponseCodes.NameError))
                    {
                        failed = response.IsTimeout ? "no answer in time" : $"answered {response.ResponseCode}";
                        break;
                    }

                    DNSSECValidationResult result;

                    try
                    {

                        result = await validator.ValidateAsync(
                                           response,
                                           (Name, type),
                                           TimeProvider.GetUtcNow(),
                                           CancellationToken
                                       ).ConfigureAwait(false);

                    }
                    catch (OperationCanceledException) when (CancellationToken.IsCancellationRequested)
                    {
                        throw;
                    }
                    catch (Exception e)
                    {
                        result = DNSSECValidationResult.Indeterminate;
                        why.Add($"{TextOf(server)}: validating {type} failed: {e.Message}");
                    }

                    results.Add(result);
                    records.AddRange(response.Answers.Where(record => record.Type == type));

                }

                if (failed is not null)
                {
                    why.Add($"{TextOf(server)}: {failed}");
                    continue;
                }

                var worst = results.Count == 0
                                ? DNSSECValidationResult.Indeterminate
                                : results.MaxBy(Weight);

                return new (worst,
                            records,
                            TextOf(server),
                            $"{TextOf(server)} answered {String.Join(", ", Types)} of {Name.FullName.TrimEnd('.')}: {worst}" +
                            (why.Count > 0 ? $" ({String.Join("; ", why)})" : ""));

            }

            return new (DNSSECValidationResult.Indeterminate, [], null, "no name server gave an answer: " + String.Join("; ", why));

        }

        /// <summary>
        /// Which of two results counts: Bogus before Indeterminate before Insecure before
        /// Secure - an answer is as good as its worst part.
        /// </summary>
        private static Int32 Weight(DNSSECValidationResult Result)

            => Result switch {
                   DNSSECValidationResult.Secure         => 0,
                   DNSSECValidationResult.Insecure       => 1,
                   DNSSECValidationResult.Indeterminate  => 2,
                   _                                     => 3
               };

        #endregion

        #region (private) ValidatedAddressesOfAsync(Connection, Host, ConnectedTo)

        /// <summary>
        /// The addresses of a validated name as a move may take them: those of a Secure
        /// answer; those the node's DNS client has, where the chain proves the zone
        /// unsigned; and none - no move, and none tried again before the next change - where
        /// the answer is Bogus, none came, or the clock cannot judge it (section 4.3).
        /// </summary>
        private async Task<DNSAddresses> ValidatedAddressesOfAsync(ConnectionEntry  Connection,
                                                                   String           Host,
                                                                   String           ConnectedTo)
        {

            DNSSECAnswer answer;

            var key         = $"host {Host}";
            var generation  = NextDNSSECGeneration(key);

            try
            {
                answer = await ValidatedAsync(DomainName.Parse(Host), [ DNSResourceRecordTypes.A, DNSResourceRecordTypes.AAAA ]).ConfigureAwait(false);
            }
            catch (Exception e)
            {
                answer = new (DNSSECValidationResult.Indeterminate, [], null, e.Message);
            }

            switch (answer.Result)
            {

                case DNSSECValidationResult.Secure:
                {

                    var addresses = answer.Records.OfType<A>().   Select(record => Normalized(record.IPv4Address.ToString())!).
                                            Concat(answer.Records.OfType<AAAA>().Select(record => Normalized(record.IPv6Address.ToString())!)).
                                            Distinct().
                                            ToArray();

                    WhereLatest(key, generation, () => dnssecSecureAddresses[Host] = addresses);

                    if (dnssecBogusSaid.TryRemove(Host, out _))
                        Log.Info($"DNSSEC: {Host} validates again ({answer.AnsweredBy}): {(addresses.Length > 0 ? String.Join(", ", addresses) : "no address")}.", "dns", "dnssec", "push");

                    return new (addresses);

                }

                case DNSSECValidationResult.Insecure:

                    // Proven unsigned by the chain: a name like any other.
                    WhereLatest(key, generation, () => dnssecSecureAddresses.TryRemove(Host, out _));
                    dnssecBogusSaid.      TryRemove(Host, out _);

                    Log.Debug($"DNSSEC: {Host} is in a zone this {Kind.Name} validates, and is proven unsigned: its pushed changes are taken as they are.", "dns", "dnssec", "push");

                    return await UnvalidatedAddressesOfAsync(Connection, ConnectedTo).ConfigureAwait(false);

                default:

                    WhereLatest(key, generation, () => dnssecSecureAddresses.TryRemove(Host, out _));

                    if (dnssecBogusSaid.TryAdd(Host, 0))
                        DNSChangeEvent(Connection,
                                       "DNSChangeBogus",
                                       $"{Host}: {answer.Result}; {answer.Why}",
                                       $"DNSSEC: a pushed change of {Host} did not validate ({answer.Result}): {answer.Why}. " +
                                       $"'{Connection.Description.FirstText()}' stays where it is, until a change of {Host} validates.");

                    else
                        Log.Info($"DNSSEC: a pushed change of {Host} did not validate ({answer.Result}): {answer.Why}; '{Connection.Description.FirstText()}' stays where it is.",
                                 "dns", "dnssec", "push");

                    return new (null);

            }

        }

        #endregion

        #region (private) NextDNSSECGeneration(Key) / WhereLatest(Key, Generation, Write)

        /// <summary>
        /// A validation started for the given push name or host: its number.
        /// </summary>
        private Int64 NextDNSSECGeneration(String Key)

            => dnssecGenerations.AddOrUpdate(Key, 1, (_, generation) => generation + 1);

        /// <summary>
        /// Write what a validation found, where none was started after it: a newer one
        /// writes what it finds itself, and an older one is not written over it.
        /// </summary>
        private void WhereLatest(String Key, Int64 Generation, Action Write)
        {
            lock (dnssecGenerations)
            {
                if (dnssecGenerations.TryGetValue(Key, out var latest) && latest == Generation)
                    Write();
            }
        }

        #endregion

        #region (private) IsValidatedTarget(Host, Address)

        /// <summary>
        /// Whether a move dialled by the given name may stay where it went: anywhere, for a
        /// name this node does not validate or one proven unsigned; to an address of the
        /// last Secure answer otherwise.
        /// </summary>
        private Boolean IsValidatedTarget(String?  Host,
                                          String?  Address)

            => !ValidatesDNSSEC(Host) ||
               !dnssecSecureAddresses.TryGetValue(Host!, out var secure) ||
               (Normalized(Address) is String address && secure.Contains(address));

        #endregion

        #region (private) DNSSECOfPushName(Name) / ValidatePushNameLater(Name)

        /// <summary>
        /// What a name this node holds validated as last, where its zone is validated; null
        /// where it is not.
        /// </summary>
        private String? DNSSECOfPushName(DNSPushName Name)

            => ValidatesDNSSEC(Name.Name.FullName)
                   ? (dnssecOfPushNames.TryGetValue(Name, out var result) ? result : DNSSECValidationResult.Indeterminate).ToString()
                   : null;

        /// <summary>
        /// A change of a name of a validated zone this node holds: validated, for the
        /// inventory (section 5.2). Not waited for.
        /// </summary>
        private void ValidatePushNameLater(DNSPushName Name)
        {

            if (!ValidatesDNSSEC(Name.Name.FullName))
                return;

            var key         = $"push {Name.Name.FullName}/{Name.Type}";
            var generation  = NextDNSSECGeneration(key);

            _ = Task.Run(async () => {

                DNSSECValidationResult result;

                try
                {
                    result = (await ValidatedAsync(DomainName.Parse(Name.Name.FullName), [ Name.Type ]).ConfigureAwait(false)).Result;
                }
                catch (Exception e)
                {
                    result = DNSSECValidationResult.Indeterminate;
                    Log.Debug($"DNSSEC: {Name} could not be validated: {e.Message}", "dns", "dnssec", "push");
                }

                WhereLatest(key, generation, () => dnssecOfPushNames[Name] = result);

            });

        }

        #endregion

    }

}
