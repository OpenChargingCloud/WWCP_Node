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

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Configuration
{

    /// <summary>
    /// "dns.ocppResolver": whether this node answers the DNS queries the nodes
    /// below it send over their OCPP connection to it, and from which zone of
    /// its own (white paper "DNS over OCPP", sections 5.1 and 7.6).
    /// </summary>
    /// <remarks>
    /// <para>
    /// Off where absent: a node that never meant to be a resolver does not
    /// become one by a rights profile that allows everything. Who may ask, for
    /// which names and types and how much, is not said here but in the OCPP
    /// rights profile of the logins (section 5.2).
    /// </para>
    /// <para>
    /// The zone is answered authoritatively, before anything else; every other
    /// name goes to this node's own name servers, as its own questions do.
    /// </para>
    /// </remarks>
    /// <param name="Enabled">Whether it answers at all.</param>
    /// <param name="ZoneName">The name of its zone, e.g. "station.internal"; none where null.</param>
    /// <param name="ZoneRecords">The records of its zone, each one line of a zone file, relative to the zone's name: "lc1 300 IN A 10.10.0.1".</param>
    public sealed record DNSOCPPResolverConfiguration(Boolean?                Enabled       = null,
                                                      String?                 ZoneName      = null,
                                                      IReadOnlyList<String>?  ZoneRecords   = null)
    {

        #region Data

        /// <summary>
        /// The key of this part of the "dns" section.
        /// </summary>
        public const String  Key          = "ocppResolver";

        /// <summary>
        /// Where it stands in the configuration file.
        /// </summary>
        public const String  Path         = $"{DNSConfiguration.SectionName}.{Key}";

        /// <summary>
        /// The most records the zone may hold.
        /// </summary>
        public const Int32   MaxRecords   = 500;

        #endregion

        #region IsEnabled

        /// <summary>
        /// Whether it answers.
        /// </summary>
        public Boolean IsEnabled
            => Enabled ?? false;

        #endregion


        #region (static) TryParse(JSON, out Configuration, out Error)

        /// <summary>
        /// "dns.ocppResolver", or the one sentence that says what is wrong with it.
        /// </summary>
        public static Boolean TryParse(JToken                                                   JSON,
                                       [NotNullWhen(true)]  out DNSOCPPResolverConfiguration?  Configuration,
                                       [NotNullWhen(false)] out String?                         Error)
        {

            Configuration = null;

            if (JSON is not JObject json)
            {
                Error = $"'{Path}' must be an object.";
                return false;
            }

            if (!ConfigurationReader.TryReadBoolean(json, "enabled", Path, out var enabled, out Error))
                return false;

            String?                 zoneName     = null;
            IReadOnlyList<String>?  zoneRecords  = null;

            if (json["zone"] is JToken zoneToken && zoneToken.Type != JTokenType.Null)
            {

                if (zoneToken is not JObject zone)
                {
                    Error = $"'{Path}.zone' must be an object: {{ \"name\": \"station.internal\", \"records\": [ \"lc1 300 IN A 10.10.0.1\" ] }}.";
                    return false;
                }

                if (!ConfigurationReader.TryReadString (zone, "name",    $"{Path}.zone", 253,             out zoneName,    out Error) ||
                    !ConfigurationReader.TryReadStrings(zone, "records", $"{Path}.zone", MaxRecords, 512, out zoneRecords, out Error))
                {
                    return false;
                }

                if (zoneName is null)
                {
                    Error = $"'{Path}.zone.name' must name the zone its records are of.";
                    return false;
                }

            }

            var configuration = new DNSOCPPResolverConfiguration(enabled, zoneName, zoneRecords);

            // Read once here, so that a zone that cannot be read is refused
            // where it is written, not found broken when it is first asked.
            if (configuration.ZoneName is not null &&
                !configuration.TryBuildZone(out _, out Error))
            {
                return false;
            }

            Configuration = configuration;
            Error         = null;
            return true;

        }

        #endregion

        #region TryBuildZone(out Zone, out Error)

        /// <summary>
        /// The zone it answers from, or null where it has none. Without an SOA
        /// of its own the zone gets one: a store becomes a zone - answered
        /// authoritatively, its missing names NXDOMAIN - only by its SOA.
        /// </summary>
        public Boolean TryBuildZone(out InMemoryDNSZone?                Zone,
                                    [NotNullWhen(false)] out String?    Error)
        {

            Zone  = null;

            if (!TryReadRecords(out var origin, out var records, out Error))
                return false;

            if (origin is null)
                return true;

            var zone = new InMemoryDNSZone();

            if (!records.Any(record => record is SOA))
                zone.Add(new SOA(
                             origin,
                             DNSQueryClasses.IN,
                             TimeSpan.FromSeconds(300),
                             DomainName.Parse("ns." + origin),
                             SimpleEMailAddress.Parse("hostmaster@" + origin.ToString().TrimEnd('.')),
                             1,
                             TimeSpan.FromSeconds(3600),
                             TimeSpan.FromSeconds(600),
                             TimeSpan.FromSeconds(86400),
                             TimeSpan.FromSeconds(300)
                         ));

            zone.Add(records);

            Zone = zone;
            return true;

        }

        #endregion

        #region TryReadRecords(out Origin, out Records, out Error)

        /// <summary>
        /// The name of the zone and its records as they are written, without the SOA
        /// a zone gets where it has none; a null name where it has no zone.
        /// </summary>
        public Boolean TryReadRecords(out DomainName?                   Origin,
                                      out List<IDNSResourceRecord>      Records,
                                      [NotNullWhen(false)] out String?  Error)
        {

            Origin   = null;
            Records  = [];
            Error    = null;

            if (ZoneName is null)
                return true;

            if (!DomainName.TryParse(ZoneName.TrimEnd('.') + ".", out var origin, out var nameError))
            {
                Error = $"'{Path}.zone.name' is no domain name: {nameError}";
                return false;
            }

            if (ZoneRecords is { Count: > 0 } &&
                !DNSZoneFile.TryParse(String.Join("\n", ZoneRecords),
                                      out Records,
                                      out var recordsError,
                                      origin,
                                      TimeSpan.FromSeconds(300)))
            {
                Error = $"'{Path}.zone.records' cannot be read: {recordsError}";
                return false;
            }

            Origin = origin;
            return true;

        }

        #endregion

        #region ToJSON()

        /// <summary>
        /// "dns.ocppResolver", as the file writes it.
        /// </summary>
        public JObject ToJSON()
        {

            var json = new JObject();

            if (Enabled.HasValue)
                json.Add("enabled", Enabled.Value);

            if (ZoneName is not null)
                json.Add("zone", new JObject(
                                     new JProperty("name",     ZoneName),
                                     new JProperty("records",  new JArray(ZoneRecords ?? []))
                                 ));

            return json;

        }

        #endregion

    }

}
