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

using System.Diagnostics.CodeAnalysis;
using System.Globalization;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Logins
{

    /// <summary>
    /// What the logins of an OCPP rights profile that allows "ResolveDNS" may
    /// ask for, beside the right: which names, which record types, and how
    /// often (white paper "DNS over OCPP", section 5.2). Without it, any name
    /// and type, at the default rate.
    /// </summary>
    /// <param name="Names">The names they may ask for: "station.internal" for that name and every name below it, "*.cpo.example" for every name below it alone; any where null.</param>
    /// <param name="Types">The record types they may ask for, by their mnemonics; any where null.</param>
    /// <param name="RequestsPerSecond">How many requests a login may send in a second, on average.</param>
    /// <param name="Burst">How many it may send at once.</param>
    public sealed record ResolveDNSLimits(IReadOnlyList<String>?  Names               = null,
                                          IReadOnlyList<String>?  Types               = null,
                                          Double?                 RequestsPerSecond   = null,
                                          Int32?                  Burst               = null)
    {

        #region Data

        /// <summary>
        /// The key beside "inbound" in a rights profile.
        /// </summary>
        public const String  Key                       = "resolveDNS";

        /// <summary>
        /// Requests per second where the profile says none.
        /// </summary>
        public const Double  DefaultRequestsPerSecond  = 10;

        /// <summary>
        /// The burst where the profile says none.
        /// </summary>
        public const Int32   DefaultBurst              = 20;

        /// <summary>
        /// The most names or types a profile may list.
        /// </summary>
        public const Int32   MaxEntries                = 100;

        /// <summary>
        /// The limits of a profile that says nothing.
        /// </summary>
        public static readonly ResolveDNSLimits  Default  = new ();

        #endregion

        #region Properties

        /// <summary>
        /// Requests per second, as said or by default.
        /// </summary>
        public Double  Rate
            => RequestsPerSecond ?? DefaultRequestsPerSecond;

        /// <summary>
        /// The burst, as said or by default.
        /// </summary>
        public Int32   Capacity
            => Burst ?? DefaultBurst;

        #endregion


        #region Admits(Question)

        /// <summary>
        /// Whether a question may be asked: null where it may, "Prohibited"
        /// where its name or its type is not one of those listed.
        /// </summary>
        public ExtendedDNSErrorCode? Admits(DNSQuestion Question)
        {

            if (Types is { Count: > 0 } &&
                !Types.Any(type => String.Equals(type, Question.QueryType.ToString(), StringComparison.OrdinalIgnoreCase)))
            {
                return ExtendedDNSErrorCode.Prohibited;
            }

            if (Names is { Count: > 0 } &&
                !Names.Any(name => Covers(name, Question.DomainName.ToString())))
            {
                return ExtendedDNSErrorCode.Prohibited;
            }

            return null;

        }

        /// <summary>
        /// Whether an entry of the list covers a name.
        /// </summary>
        public static Boolean Covers(String Entry,
                                     String Name)
        {

            var name   = Name. Trim().TrimEnd('.').ToLowerInvariant();
            var entry  = Entry.Trim().TrimEnd('.').ToLowerInvariant();

            if (entry.StartsWith("*.", StringComparison.Ordinal))
                return name.EndsWith(entry[1..], StringComparison.Ordinal);

            return name == entry ||
                   name.EndsWith("." + entry, StringComparison.Ordinal);

        }

        #endregion

        #region (static) TryParse(JSON, Whose, out Limits, out Error)

        /// <summary>
        /// The "resolveDNS" of a rights profile, or the sentence that says what
        /// is wrong with it.
        /// </summary>
        /// <param name="JSON">The object.</param>
        /// <param name="Whose">Whose it is, to say which one is wrong: "the rights profile 'stations'".</param>
        public static Boolean TryParse(JToken                                       JSON,
                                       String                                       Whose,
                                       [NotNullWhen(true)]  out ResolveDNSLimits?  Limits,
                                       [NotNullWhen(false)] out String?            Error)
        {

            Limits = null;
            Error  = null;

            if (JSON is not JObject json)
            {
                Error = $"'{Key}' of {Whose} must be an object: {{ \"names\": [ \"*.cpo.example\" ], \"types\": [ \"A\", \"AAAA\" ], \"requestsPerSecond\": 10, \"burst\": 20 }}.";
                return false;
            }

            if (!TryList(json, "names", Whose, out var names, out Error) ||
                !TryList(json, "types", Whose, out var types, out Error))
            {
                return false;
            }

            foreach (var name in names ?? [])
            {
                var plain = name.StartsWith("*.", StringComparison.Ordinal) ? name[2..] : name;
                if (!DomainName.TryParse(plain.TrimEnd('.') + ".", out _, out _))
                {
                    Error = $"'{name}' of '{Key}.names' of {Whose} is no name: a name such as \"station.internal\", or \"*.\" and a name.";
                    return false;
                }
            }

            foreach (var type in types ?? [])
                if (!Enum.TryParse<DNSResourceRecordTypes>(type, true, out var known) || Int32.TryParse(type, out _) ||
                    !String.Equals(known.ToString(), type, StringComparison.OrdinalIgnoreCase))
                {
                    Error = $"'{type}' of '{Key}.types' of {Whose} is no record type: a mnemonic such as A, AAAA, SRV, HTTPS or TLSA.";
                    return false;
                }

            Double? rate  = null;
            Int32?  burst = null;

            if (json["requestsPerSecond"] is JToken rateToken && rateToken.Type != JTokenType.Null)
            {
                if (rateToken.Type is not (JTokenType.Integer or JTokenType.Float) ||
                    rateToken.Value<Double>() is not (>= 0.01 and <= 10000))
                {
                    Error = $"'{Key}.requestsPerSecond' of {Whose} must be a number from 0.01 to 10000.";
                    return false;
                }
                rate = rateToken.Value<Double>();
            }

            if (json["burst"] is JToken burstToken && burstToken.Type != JTokenType.Null)
            {
                if (burstToken.Type != JTokenType.Integer ||
                    burstToken.Value<Int64>() is not (>= 1 and <= 100000))
                {
                    Error = $"'{Key}.burst' of {Whose} must be a whole number from 1 to 100000.";
                    return false;
                }
                burst = burstToken.Value<Int32>();
            }

            Limits = new ResolveDNSLimits(names, types, rate, burst);
            return true;

        }

        private static Boolean TryList(JObject                                   JSON,
                                       String                                    Name,
                                       String                                    Whose,
                                       out IReadOnlyList<String>?                List,
                                       [NotNullWhen(false)] out String?          Error)
        {

            List  = null;
            Error = null;

            if (JSON[Name] is not JToken said || said.Type == JTokenType.Null)
                return true;

            if (said is not JArray array || array.Any(token => token.Type != JTokenType.String))
            {
                Error = $"'{Key}.{Name}' of {Whose} must be a list of texts.";
                return false;
            }

            var list = array.Select (token => token.Value<String>()!.Trim()).
                             Where  (text  => text.Length > 0).
                             Distinct(StringComparer.OrdinalIgnoreCase).
                             ToList ();

            if (list.Count > MaxEntries)
            {
                Error = $"'{Key}.{Name}' of {Whose} lists {list.Count}, and may list at most {MaxEntries}.";
                return false;
            }

            List = list;
            return true;

        }

        #endregion

        #region ToJSON()

        /// <summary>
        /// The "resolveDNS" of a rights profile, as the file writes it.
        /// </summary>
        public JObject ToJSON()
        {

            var json = new JObject();

            if (Names is not null)              json.Add("names",              new JArray(Names));
            if (Types is not null)              json.Add("types",              new JArray(Types));
            if (RequestsPerSecond.HasValue)     json.Add("requestsPerSecond",  RequestsPerSecond.Value);
            if (Burst.HasValue)                 json.Add("burst",              Burst.Value);

            return json;

        }

        #endregion

        #region SameAs(Other)

        /// <summary>
        /// Whether two say the same: their lists compared item by item.
        /// </summary>
        public Boolean SameAs(ResolveDNSLimits? Other)

            => Other is not null &&
               (Names ?? []).SequenceEqual(Other.Names ?? [], StringComparer.OrdinalIgnoreCase) &&
               (Names is null) == (Other.Names is null) &&
               (Types ?? []).SequenceEqual(Other.Types ?? [], StringComparer.OrdinalIgnoreCase) &&
               (Types is null) == (Other.Types is null) &&
               RequestsPerSecond == Other.RequestsPerSecond &&
               Burst             == Other.Burst;

        #endregion

        #region (override) ToString()

        /// <inheritdoc/>
        public override String ToString()

            => $"names {(Names is null ? "any" : String.Join(", ", Names))}; types {(Types is null ? "any" : String.Join(", ", Types))}; " +
               $"{Rate.ToString(CultureInfo.InvariantCulture)} requests/s, burst {Capacity}";

        #endregion

    }

}
