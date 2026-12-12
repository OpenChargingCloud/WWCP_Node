/*
 * Copyright (c) 2014-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

using System.Diagnostics.CodeAnalysis;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Configuration
{

    /// <summary>
    /// The zones whose pushed changes a node validates with DNSSEC before it moves a
    /// connection, and the trust anchors of its own beside the IANA root's ("dns.dnssec";
    /// white paper "DNS Push in Operation", sections 4.2, 4.3, 4.7 and 6.2).
    /// </summary>
    /// <remarks>
    /// <para>
    /// A push for a name at or below one of <paramref name="ValidateZones"/> is no reason
    /// to move by itself: the node asks again with the DO bit and validates the answer,
    /// and moves only where it is Secure, and only to an address of that answer.
    /// </para>
    /// <para>
    /// The root's anchors (KSK-2017 and KSK-2024) are always there.
    /// <paramref name="TrustAnchors"/> adds a CPO's own, for private zones; they are
    /// set in the file and on the node's own pages, never over OCPP, as a node's trust
    /// in names must not be widened by what it is told over the connection it guards.
    /// </para>
    /// </remarks>
    /// <param name="ValidateZones">The zones validated, at most <see cref="MaxZones"/>; empty: none.</param>
    /// <param name="TrustAnchors">The DS records of a node's own trust anchors, at most <see cref="MaxTrustAnchors"/>.</param>
    public sealed record DNSSECConfiguration(IReadOnlyList<String>?  ValidateZones  = null,
                                             IReadOnlyList<DS>?      TrustAnchors   = null)
    {

        #region Data

        /// <summary>
        /// The key of this part of the "dns" section.
        /// </summary>
        public const String  Key                = "dnssec";

        /// <summary>
        /// The key of the zones validated.
        /// </summary>
        public const String  ValidateZonesKey   = "validateZones";

        /// <summary>
        /// The key of the trust anchors.
        /// </summary>
        public const String  TrustAnchorsKey    = "trustAnchors";

        /// <summary>
        /// The most zones validated (DNSClientController.ValidateZones, section 6.2).
        /// </summary>
        public const Int32   MaxZones           = 16;

        /// <summary>
        /// The most trust anchors of a node's own.
        /// </summary>
        public const Int32   MaxTrustAnchors    = 16;

        #endregion


        #region (static) TryParse(JSON, out Configuration, out Error)

        /// <summary>
        /// Read "dns.dnssec": what it does not name stays as it is.
        /// </summary>
        public static Boolean TryParse(JToken                                         JSON,
                                       [NotNullWhen(true)]  out DNSSECConfiguration?  Configuration,
                                       [NotNullWhen(false)] out String?               Error)
        {

            Configuration  = null;
            Error          = null;

            if (JSON is not JObject section)
            {
                Error = $"'dns.{Key}' must be an object.";
                return false;
            }

            List<String>? zones = null;

            if (section[ValidateZonesKey] is JToken zonesToken && zonesToken.Type != JTokenType.Null)
            {

                if (zonesToken is not JArray zoneArray)
                {
                    Error = $"'dns.{Key}.{ValidateZonesKey}' must be an array of zones.";
                    return false;
                }

                if (!TryParseZones(zoneArray.Select(zone => zone.Type == JTokenType.String ? zone.Value<String>() : null), out zones, out Error))
                    return false;

            }

            List<DS>? anchors = null;

            if (section[TrustAnchorsKey] is JToken anchorsToken && anchorsToken.Type != JTokenType.Null)
            {

                if (anchorsToken is not JArray anchorArray)
                {
                    Error = $"'dns.{Key}.{TrustAnchorsKey}' must be an array of DS records.";
                    return false;
                }

                if (anchorArray.Count > MaxTrustAnchors)
                {
                    Error = $"'dns.{Key}.{TrustAnchorsKey}' may name at most {MaxTrustAnchors} trust anchors.";
                    return false;
                }

                anchors = [];

                foreach (var anchorToken in anchorArray)
                {

                    if (anchorToken.Type != JTokenType.String ||
                        !TryParseTrustAnchor(anchorToken.Value<String>()!, out var anchor, out Error))
                    {
                        Error ??= $"'dns.{Key}.{TrustAnchorsKey}' must be an array of DS records as text.";
                        return false;
                    }

                    if (!anchors.Any(known => Same(known, anchor)))
                        anchors.Add(anchor);

                }

            }

            Configuration = new DNSSECConfiguration(zones, anchors);
            return true;

        }

        #endregion

        #region (static) TryParseZones(Zones, out Parsed, out Error)

        /// <summary>
        /// The zones validated, each in lower case and without its trailing dot; the same
        /// zone twice once. The root is no zone to name: it would validate every name.
        /// </summary>
        public static Boolean TryParseZones(IEnumerable<String?>                    Zones,
                                            [NotNullWhen(true)]  out List<String>?  Parsed,
                                            [NotNullWhen(false)] out String?        Error)
        {

            Parsed  = [];
            Error   = null;

            foreach (var given in Zones)
            {

                var zone = given?.Trim().TrimEnd('.').ToLowerInvariant();

                if (zone is null || zone.Length == 0)
                {
                    Parsed = null;
                    Error  = $"A zone of 'dns.{Key}.{ValidateZonesKey}' is empty; the root cannot be named, as it would validate every name.";
                    return false;
                }

                if (!DomainName.TryParse(zone, out _, out _) || zone.Contains(' '))
                {
                    Parsed = null;
                    Error  = $"'{given}' of 'dns.{Key}.{ValidateZonesKey}' is no zone.";
                    return false;
                }

                if (!Parsed.Contains(zone))
                    Parsed.Add(zone);

            }

            if (Parsed.Count > MaxZones)
            {
                Parsed = null;
                Error  = $"'dns.{Key}.{ValidateZonesKey}' may name at most {MaxZones} zones.";
                return false;
            }

            return true;

        }

        #endregion

        #region (static) TryParseTrustAnchor(Text, out Anchor, out Error)

        /// <summary>
        /// A trust anchor as a DS record in presentation format:
        /// "example.org. IN DS 12345 13 2 0123…" - the time to live and the class may be
        /// left out, and the digest may be written in parts.
        /// </summary>
        public static Boolean TryParseTrustAnchor(String                         Text,
                                                  [NotNullWhen(true)]  out DS?   Anchor,
                                                  [NotNullWhen(false)] out String? Error)
        {

            Anchor  = null;
            Error   = null;

            var parts = (Text ?? "").Split((Char[]) [ ' ', '\t' ], StringSplitOptions.RemoveEmptyEntries).ToList();
            var why   = $"'{Text}' is no DS record, as in \"example.org. IN DS 12345 13 2 0123456789ABCDEF…\".";

            if (parts.Count < 5 || !DomainName.TryParse(parts[0], out var owner, out _) || owner is null)
            {
                Error = why;
                return false;
            }

            var at = 1;

            // A time to live, where one is written: a number before the class or the type.
            if (UInt32.TryParse(parts[at], out _) &&
                (parts[at + 1].Equals("IN", StringComparison.OrdinalIgnoreCase) || parts[at + 1].Equals("DS", StringComparison.OrdinalIgnoreCase)))
                at++;

            if (at < parts.Count && parts[at].Equals("IN", StringComparison.OrdinalIgnoreCase))
                at++;

            if (at < parts.Count && parts[at].Equals("DS", StringComparison.OrdinalIgnoreCase))
                at++;

            else
            {
                Error = why;
                return false;
            }

            if (parts.Count < at + 4 ||
                !UInt16.TryParse(parts[at],     out var keyTag)     ||
                !Byte.  TryParse(parts[at + 1], out var algorithm)  ||
                !Byte.  TryParse(parts[at + 2], out var digestType))
            {
                Error = why;
                return false;
            }

            Byte[] digest;

            try
            {
                digest = Convert.FromHexString(String.Concat(parts.Skip(at + 3)));
            }
            catch (FormatException)
            {
                Error = $"The digest of '{Text}' is not hexadecimal.";
                return false;
            }

            var expected = digestType switch {
                               1 => 20,
                               2 => 32,
                               4 => 48,
                               _ => 0
                           };

            if (expected == 0)
            {
                Error = $"'{Text}': digest type {digestType} is not one a validator can check (1 SHA-1, 2 SHA-256, 4 SHA-384).";
                return false;
            }

            if (digest.Length != expected)
            {
                Error = $"'{Text}': a digest of type {digestType} has {expected} bytes, not {digest.Length}.";
                return false;
            }

            Anchor = new DS(owner,
                            DNSQueryClasses.IN,
                            TimeSpan.FromDays(36500),
                            keyTag,
                            algorithm,
                            digestType,
                            digest);

            return true;

        }

        #endregion

        #region (static) TextOf(Anchor) / Same(A, B)

        /// <summary>
        /// A trust anchor as the file writes it.
        /// </summary>
        public static String TextOf(DS Anchor)

            => $"{Anchor.DomainName.FullName.TrimEnd('.').ToLowerInvariant()}. IN DS {Anchor.KeyTag} {Anchor.Algorithm} {Anchor.DigestType} {Convert.ToHexString(Anchor.Digest)}";

        /// <summary>
        /// Whether two trust anchors are the same.
        /// </summary>
        public static Boolean Same(DS A, DS B)

            => String.Equals(A.DomainName.FullName.TrimEnd('.'), B.DomainName.FullName.TrimEnd('.'), StringComparison.OrdinalIgnoreCase) &&
               A.KeyTag     == B.KeyTag     &&
               A.Algorithm  == B.Algorithm  &&
               A.DigestType == B.DigestType &&
               A.Digest.AsSpan().SequenceEqual(B.Digest);

        #endregion

        #region ToJSON()

        /// <summary>
        /// As the file has it: what this part was not told is not written.
        /// </summary>
        public JObject ToJSON()
        {

            var json = new JObject();

            if (ValidateZones is not null)
                json.Add(ValidateZonesKey, new JArray(ValidateZones));

            if (TrustAnchors is not null)
                json.Add(TrustAnchorsKey,  new JArray(TrustAnchors.Select(TextOf)));

            return json;

        }

        #endregion

    }

}
