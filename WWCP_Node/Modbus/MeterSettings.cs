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

using cloud.charging.open.protocols.WWCP.Node.Configuration;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Modbus
{

    /// <summary>
    /// What a meter is read for, beside being shown (white paper "Secure
    /// Modbus", section 9.7.3).
    /// </summary>
    public enum MeterPurpose
    {

        /// <summary>
        /// Shown, and nothing else: the default.
        /// </summary>
        Other,

        /// <summary>
        /// The meter at the grid connection point: what load management and the
        /// reports to the grid operator go by. Several are added up, for a pool
        /// with several feeds.
        /// </summary>
        GridConnection,

        /// <summary>
        /// A photovoltaic system or a storage behind the grid connection: shown
        /// and reported.
        /// </summary>
        Generation

    }

    /// <summary>
    /// The words of a meter's purpose, as the file and OCPP write them.
    /// </summary>
    public static class MeterPurposeExtensions
    {

        /// <summary>
        /// The purpose as the file writes it: "gridConnection", "generation", "other".
        /// </summary>
        public static String AsText(this MeterPurpose Purpose)

            => Purpose switch {
                   MeterPurpose.GridConnection  => "gridConnection",
                   MeterPurpose.Generation      => "generation",
                   _                            => "other"
               };

        /// <summary>
        /// The purpose of these words, in any case; null for none.
        /// </summary>
        public static MeterPurpose? TryParse(String? Text)

            => Text?.Trim().ToLowerInvariant() switch {
                   "gridconnection"  => MeterPurpose.GridConnection,
                   "generation"      => MeterPurpose.Generation,
                   "other"           => MeterPurpose.Other,
                   _                 => null
               };

    }


    /// <summary>
    /// How a meter is read, as an entry of a node's "meters" section says it,
    /// whatever else the entry says about it - the EVSE it is the meter of at a
    /// charging station, its name at a Local Controller (white paper "Secure
    /// Modbus", section 9.7): where it is read, whom it is believed to be, and
    /// whom the node is to it to read and to write.
    /// </summary>
    /// <remarks>
    /// <c>{ "host": "10.0.0.5", "port": 802, "unit": 1, "identities": { "read":
    /// "…", "write": "…" }, "certificateFingerprint": "…", "trustOnFirstUse":
    /// "certificate" }</c> - or a "url" instead of the host and the port (see
    /// <see cref="MeterEndpoint"/>), and what the meter is held to as
    /// <see cref="ServerPins"/> says it. "purpose" says what it is read for,
    /// "readingTimeout" how many seconds its last reading counts without a new
    /// one.
    /// </remarks>
    /// <param name="Endpoint">Where it is read.</param>
    /// <param name="Pins">What its certificate is held to, beyond what every meter's is; null for nothing.</param>
    /// <param name="ReadIdentity">The id of the TLS identity shown to it to read; null for the least that may.</param>
    /// <param name="WriteIdentity">The id of the TLS identity shown to it to write; null for writing nothing.</param>
    /// <param name="Purpose">What it is read for, beside being shown.</param>
    /// <param name="ReadingTimeout">How long its last reading counts without a new one; null for the reader's own (three read intervals and a timeout).</param>
    public sealed record MeterSettings(MeterEndpoint  Endpoint,
                                       ServerPins?    Pins            = null,
                                       String?        ReadIdentity    = null,
                                       String?        WriteIdentity   = null,
                                       MeterPurpose   Purpose         = MeterPurpose.Other,
                                       TimeSpan?      ReadingTimeout  = null)
    {

        #region Data

        /// <summary>
        /// The longest the id of an identity may be written.
        /// </summary>
        public const Int32  MaxIdentityLength  = 64;

        /// <summary>
        /// The longest a reading may count without a new one, in seconds.
        /// </summary>
        public const Int32  MaxReadingTimeout  = 3600;

        #endregion


        #region (static) TryParse(JSON, Path, out Settings, out Error)

        /// <summary>
        /// How the entry says a meter is read, or the one sentence that says
        /// what is wrong with it.
        /// </summary>
        /// <param name="JSON">The entry.</param>
        /// <param name="Path">Where it is, for the sentence of a refusal: "meters[0]".</param>
        /// <param name="Settings">How the meter is read; null where the entry has no host, which is no meter to read.</param>
        /// <param name="Error">Why it was refused.</param>
        public static Boolean TryParse(JObject                            JSON,
                                       String                             Path,
                                       out MeterSettings?                 Settings,
                                       [NotNullWhen(false)] out String?   Error)
        {

            Settings = null;

            if (!MeterEndpoint.TryParse(JSON, Path, out var endpoint, out Error))
                return false;

            if (!ServerPins.TryParse(JSON, Path, out var pins, out Error))
                return false;

            String? read  = null;
            String? write = null;

            if (JSON["identities"] is JToken identitiesToken && identitiesToken.Type != JTokenType.Null)
            {

                if (identitiesToken is not JObject identities)
                {
                    Error = $"'{Path}.identities' must be an object: the id of the TLS identity shown to read, and of the one shown to write.";
                    return false;
                }

                if (!TryReadIdentity(identities, "read",  Path, out read,  out Error) ||
                    !TryReadIdentity(identities, "write", Path, out write, out Error))
                    return false;

            }

            var purpose = MeterPurpose.Other;

            if (JSON["purpose"] is JToken purposeToken && purposeToken.Type != JTokenType.Null)
            {

                if (purposeToken.Type != JTokenType.String || MeterPurposeExtensions.TryParse(purposeToken.Value<String>()) is not MeterPurpose parsed)
                {
                    Error = $"'{Path}.purpose' must be \"gridConnection\", \"generation\" or \"other\".";
                    return false;
                }

                purpose = parsed;

            }

            TimeSpan? readingTimeout = null;

            if (JSON["readingTimeout"] is JToken timeoutToken && timeoutToken.Type != JTokenType.Null)
            {

                if (timeoutToken.Type != JTokenType.Integer || timeoutToken.Value<Int64>() is < 1 or > MaxReadingTimeout)
                {
                    Error = $"'{Path}.readingTimeout' must be a number of seconds from 1 to {MaxReadingTimeout}: how long the meter's last reading counts without a new one.";
                    return false;
                }

                readingTimeout = TimeSpan.FromSeconds(timeoutToken.Value<Int64>());

            }

            if (endpoint is not null)
                Settings = new MeterSettings(endpoint, pins, read, write, purpose, readingTimeout);

            return true;

        }

        #endregion

        #region (private static) TryReadIdentity(Identities, Name, Path, out Id, out Error)

        private static Boolean TryReadIdentity(JObject                           Identities,
                                               String                            Name,
                                               String                            Path,
                                               out String?                       Id,
                                               [NotNullWhen(false)] out String?  Error)
        {

            Id    = null;
            Error = null;

            if (Identities[Name] is not JToken token || token.Type == JTokenType.Null)
                return true;

            var text = token.Type == JTokenType.String ? token.Value<String>()!.Trim() : null;

            if (text is null || text.Length > MaxIdentityLength || text.Any(Char.IsWhiteSpace))
            {
                Error = $"'{Path}.identities.{Name}' must be the id of a TLS identity of the certificate store.";
                return false;
            }

            Id = text.Length == 0 ? null : text.ToLowerInvariant();
            return true;

        }

        #endregion

        #region SameReadingAs(Other)

        /// <summary>
        /// Whether a meter read this way is read as the other way reads it -
        /// where, held to what, and shown which identity to read. A change to
        /// the identity it is written with alone leaves it being read as it is,
        /// and so does one of its purpose; how long a reading counts is the
        /// reader's.
        /// </summary>
        public Boolean SameReadingAs(MeterSettings? Other)

            => Other is not null                                                          &&
               Endpoint == Other.Endpoint                                                 &&
               (Pins ?? ServerPins.None).SameAs(Other.Pins)                               &&
               String.Equals(ReadIdentity, Other.ReadIdentity, StringComparison.OrdinalIgnoreCase) &&
               ReadingTimeout == Other.ReadingTimeout;

        #endregion

        #region WriteInto(JSON)

        /// <summary>
        /// Write how the meter is read into its entry, as the file keeps it.
        /// </summary>
        public void WriteInto(JObject JSON)
        {

            Endpoint.WriteInto(JSON);

            if (ReadIdentity is not null || WriteIdentity is not null)
            {

                var identities = new JObject();

                if (ReadIdentity  is not null) identities["read"]  = ReadIdentity;
                if (WriteIdentity is not null) identities["write"] = WriteIdentity;

                JSON["identities"] = identities;

            }

            Pins?.WriteInto(JSON);

            if (Purpose != MeterPurpose.Other)
                JSON["purpose"] = Purpose.AsText();

            if (ReadingTimeout is TimeSpan timeout)
                JSON["readingTimeout"] = (Int64) timeout.TotalSeconds;

        }

        #endregion

        #region (override) ToString()

        public override String ToString()

            => $"{Endpoint}" +
               (ReadIdentity  is not null ? $", read as {ReadIdentity}"     : "") +
               (WriteIdentity is not null ? $", written as {WriteIdentity}" : ", never written") +
               (Pins?.Text    is String held ? $", held to {held}"          : "") +
               (Purpose != MeterPurpose.Other ? $", for {Purpose.AsText()}"  : "") +
               (ReadingTimeout is TimeSpan timeout ? $", a reading counting {(Int64) timeout.TotalSeconds} s" : "");

        #endregion

    }

}
