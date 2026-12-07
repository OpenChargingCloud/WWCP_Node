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

using System.Globalization;
using System.Diagnostics.CodeAnalysis;

using Newtonsoft.Json.Linq;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Configuration
{

    /// <summary>
    /// The local time the node shows its people - on the display of a charging
    /// station and on its web pages: the section "localTime".
    /// </summary>
    /// <remarks>
    /// <para>
    /// Either a time zone, by its IANA name ("Europe/Berlin"), from which the
    /// offset now, the next one and when it changes are worked out; or an
    /// offset by hand, with the offset after the next transition and when that
    /// is, as OCPP's ClockCtrlr says them - and at that moment the next offset
    /// becomes the offset, and the transition is gone. Never both: a time zone
    /// says what the offsets are.
    /// </para>
    /// <para>
    /// Nothing set is the machine's own time zone, as before there was this
    /// section. Only what is shown changes: the clock is UTC, and so are the
    /// logs.
    /// </para>
    /// </remarks>
    /// <param name="TimeZone">The time zone, by its IANA name.</param>
    /// <param name="Offset">The offset from UTC now, without a time zone.</param>
    /// <param name="NextOffset">The offset from UTC after the next transition, without a time zone.</param>
    /// <param name="NextTransition">When the next offset becomes the offset, without a time zone.</param>
    public sealed record LocalTimeConfiguration(String?          TimeZone        = null,
                                                TimeSpan?        Offset          = null,
                                                TimeSpan?        NextOffset      = null,
                                                DateTimeOffset?  NextTransition  = null)
    {

        #region Data

        /// <summary>
        /// The name of the section in the configuration file.
        /// </summary>
        public const  String    SectionName        = "localTime";

        /// <summary>
        /// The longest name of a time zone taken: the longest IANA name has 30
        /// characters.
        /// </summary>
        public const  Int32     MaxTimeZoneLength  = 64;

        /// <summary>
        /// The offsets there are: from UTC-12:00 to UTC+14:00.
        /// </summary>
        public static readonly TimeSpan MinOffset  = TimeSpan.FromHours(-12);

        /// <summary>
        /// The offsets there are: from UTC-12:00 to UTC+14:00.
        /// </summary>
        public static readonly TimeSpan MaxOffset  = TimeSpan.FromHours(14);

        /// <summary>
        /// How far ahead the next transition of a time zone is looked for: a
        /// zone that has not changed its offset within two years is taken to
        /// keep it.
        /// </summary>
        private const Int32     LookAheadDays      = 2 * 366;

        #endregion

        #region Properties

        /// <summary>
        /// Whether nothing is set: the machine's own time zone is shown.
        /// </summary>
        public Boolean IsEmpty

            => TimeZone       is null &&
               !Offset.        HasValue &&
               !NextOffset.    HasValue &&
               !NextTransition.HasValue;

        /// <summary>
        /// The time zone, where there is one and the machine knows it.
        /// </summary>
        public TimeZoneInfo? Zone

            => TimeZone is not null && TryFindZone(TimeZone, out var zone, out _)
                   ? zone
                   : null;

        #endregion


        #region At(Now)

        /// <summary>
        /// What is in effect at the given moment: the time zone, the offset, the
        /// next offset and when it comes - worked out from the time zone, or as
        /// set by hand, the next offset already the offset where its transition
        /// has passed.
        /// </summary>
        /// <param name="Now">The moment.</param>
        public LocalTimeState At(DateTimeOffset Now)
        {

            if (Zone is TimeZoneInfo zone)
            {

                var next = NextTransitionOf(zone, Now);

                return new LocalTimeState(TimeZone,
                                          zone.GetUtcOffset(Now),
                                          next?.Offset,
                                          next?.At);

            }

            if (NextTransition.HasValue && NextTransition.Value <= Now)
                return new LocalTimeState(null, NextOffset ?? Offset, null, null);

            return new LocalTimeState(null, Offset, NextOffset, NextTransition);

        }

        #endregion

        #region Settled(Now)

        /// <summary>
        /// The section as it is to be written once a transition set by hand has
        /// passed: its next offset the offset, and the transition gone. Null
        /// where there is nothing to settle.
        /// </summary>
        /// <param name="Now">The moment.</param>
        public LocalTimeConfiguration? Settled(DateTimeOffset Now)

            => TimeZone is null && NextTransition.HasValue && NextTransition.Value <= Now
                   ? new LocalTimeConfiguration(Offset: NextOffset ?? Offset)
                   : null;

        #endregion


        #region (static) TryParse(JSON, out Configuration, out Error)

        /// <summary>
        /// Read the section "localTime".
        /// </summary>
        public static Boolean TryParse(JObject                                         JSON,
                                       [NotNullWhen(true)]  out LocalTimeConfiguration?  Configuration,
                                       [NotNullWhen(false)] out String?                  Error)
        {

            Configuration = null;

            if (JSON.Properties().FirstOrDefault(property => property.Name is not ("timeZone" or "offset" or "nextOffset" or "nextTransition")) is JProperty unknown)
            {
                Error = $"'{SectionName}.{unknown.Name}' is not a setting of the local time: it has 'timeZone', or 'offset', 'nextOffset' and 'nextTransition'.";
                return false;
            }

            if (!ConfigurationReader.TryReadString   (JSON, "timeZone",       SectionName, MaxTimeZoneLength, out var timeZone,       out Error) ||
                !TryReadOffset                       (JSON, "offset",                                         out var offset,         out Error) ||
                !TryReadOffset                       (JSON, "nextOffset",                                     out var nextOffset,     out Error) ||
                !ConfigurationReader.TryReadTimestamp(JSON, "nextTransition", SectionName,                    out var nextTransition, out Error))
                return false;

            if (timeZone is not null)
            {

                if (!TryFindZone(timeZone, out _, out Error))
                    return false;

                var byHand = new[] {
                                 offset.        HasValue ? "offset"         : null,
                                 nextOffset.    HasValue ? "nextOffset"     : null,
                                 nextTransition.HasValue ? "nextTransition" : null
                             }.Where(name => name is not null).ToArray();

                if (byHand.Length > 0)
                {
                    Error = $"'{SectionName}.timeZone' says what the offsets are: leave out '{String.Join("', '", byHand.Select(name => $"{SectionName}.{name}"))}', or the time zone.";
                    return false;
                }

            }

            Configuration = new LocalTimeConfiguration(timeZone, offset, nextOffset, nextTransition);
            return true;

        }

        #endregion

        #region ToJSON()

        /// <summary>
        /// The section as it is written to the file.
        /// </summary>
        public JObject ToJSON()
        {

            var json = new JObject();

            if (TimeZone is not null)
                json.Add("timeZone",        TimeZone);

            if (Offset.HasValue)
                json.Add("offset",          OffsetText(Offset.Value));

            if (NextOffset.HasValue)
                json.Add("nextOffset",      OffsetText(NextOffset.Value));

            if (NextTransition.HasValue)
                json.Add("nextTransition",  TimestampText(NextTransition.Value));

            return json;

        }

        #endregion


        #region (static) TryFindZone(Name, out Zone, out Error)

        /// <summary>
        /// The time zone of the given IANA name, as this machine knows it - or
        /// why not: not known, or a Windows name rather than an IANA one.
        /// </summary>
        /// <param name="Name">The IANA name, e.g. "Europe/Berlin".</param>
        /// <param name="Zone">The time zone.</param>
        /// <param name="Error">Why there is none.</param>
        public static Boolean TryFindZone(String                                  Name,
                                          [NotNullWhen(true)]  out TimeZoneInfo?  Zone,
                                          [NotNullWhen(false)] out String?        Error)
        {

            Zone   = null;
            Error  = null;

            // An IANA name for UTC is an IANA name, whatever the machine calls it.
            var iana = TimeZoneInfo.TryConvertIanaIdToWindowsId(Name, out _);

            if (!iana && TimeZoneInfo.TryConvertWindowsIdToIanaId(Name, out var ianaName))
            {
                Error = $"'{Name}' is the Windows name of a time zone: '{SectionName}.timeZone' is its IANA name, \"{ianaName}\".";
                return false;
            }

            if (!iana || !TimeZoneInfo.TryFindSystemTimeZoneById(Name, out Zone))
            {
                Error = $"'{Name}' is no time zone this machine knows: '{SectionName}.timeZone' is the IANA name of one, e.g. \"Europe/Berlin\".";
                return false;
            }

            return true;

        }

        #endregion

        #region (static) TryParseOffset(Text, out Offset)

        /// <summary>
        /// An offset from UTC as OCPP writes it, "+01:00" or "-05:30": a sign,
        /// two digits of hours and two of minutes, from -12:00 to +14:00.
        /// </summary>
        /// <param name="Text">The offset as text.</param>
        /// <param name="Offset">The offset.</param>
        public static Boolean TryParseOffset(String?       Text,
                                             out TimeSpan  Offset)
        {

            Offset = TimeSpan.Zero;

            if (Text is null || Text.Length != 6 || Text[0] is not ('+' or '-') || Text[3] != ':' ||
                !Byte.TryParse(Text.AsSpan(1, 2), NumberStyles.None, CultureInfo.InvariantCulture, out var hours) ||
                !Byte.TryParse(Text.AsSpan(4, 2), NumberStyles.None, CultureInfo.InvariantCulture, out var minutes) ||
                minutes > 59)
                return false;

            var offset = new TimeSpan(hours, minutes, 0);

            Offset = Text[0] == '-' ? -offset : offset;

            return Offset >= MinOffset && Offset <= MaxOffset;

        }

        #endregion

        #region (static) OffsetText(Offset)

        /// <summary>
        /// An offset from UTC as OCPP writes it: "+01:00", "-05:30", "+00:00".
        /// </summary>
        public static String OffsetText(TimeSpan Offset)

            => (Offset < TimeSpan.Zero ? "-" : "+") + Offset.Duration().ToString(@"hh\:mm", CultureInfo.InvariantCulture);

        #endregion

        #region (static) TimestampText(Timestamp)

        /// <summary>
        /// A moment as the section writes it: UTC, to the second.
        /// </summary>
        public static String TimestampText(DateTimeOffset Timestamp)

            => Timestamp.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);

        #endregion

        #region (static) NextTransitionOf(Zone, After)

        /// <summary>
        /// When the offset of the given time zone changes next after the given
        /// moment, to the second, and to what - or null where it does not
        /// within two years.
        /// </summary>
        /// <param name="Zone">The time zone.</param>
        /// <param name="After">The moment after which.</param>
        public static (TimeSpan Offset, DateTimeOffset At)? NextTransitionOf(TimeZoneInfo    Zone,
                                                                             DateTimeOffset  After)
        {

            var start  = After.ToUnixTimeSeconds();
            var now    = Zone.GetUtcOffset(DateTimeOffset.FromUnixTimeSeconds(start));

            for (var day = 1; day <= LookAheadDays; day++)
            {

                var to = start + day * 86400L;

                if (Zone.GetUtcOffset(DateTimeOffset.FromUnixTimeSeconds(to)) == now)
                    continue;

                // The offset of the first second after the day before is still
                // the one now; halve until the first second of the new one.
                var from = to - 86400L;

                while (to - from > 1)
                {

                    var middle = from + (to - from) / 2;

                    if (Zone.GetUtcOffset(DateTimeOffset.FromUnixTimeSeconds(middle)) == now)
                        from = middle;
                    else
                        to   = middle;

                }

                var at = DateTimeOffset.FromUnixTimeSeconds(to);

                return (Zone.GetUtcOffset(at), at);

            }

            return null;

        }

        #endregion

        #region (private static) TryReadOffset(JSON, Name, out Offset, out Error)

        private static Boolean TryReadOffset(JObject                           JSON,
                                             String                            Name,
                                             out TimeSpan?                     Offset,
                                             [NotNullWhen(false)] out String?  Error)
        {

            Offset  = null;
            Error   = null;

            if (!ConfigurationReader.TryReadString(JSON, Name, SectionName, 16, out var text, out Error))
                return false;

            if (text is null)
                return true;

            if (!TryParseOffset(text, out var offset))
            {
                Error = $"'{SectionName}.{Name}' must be an offset from UTC from \"-12:00\" to \"+14:00\", e.g. \"+01:00\".";
                return false;
            }

            Offset = offset;
            return true;

        }

        #endregion


        #region (override) ToString()

        public override String ToString()

            => TimeZone is not null
                   ? $"local time of {TimeZone}"
                   : Offset.HasValue || NextOffset.HasValue
                         ? $"local time at UTC{(Offset.HasValue ? OffsetText(Offset.Value) : " of the machine")}" +
                           (NextOffset.HasValue && NextTransition.HasValue ? $", UTC{OffsetText(NextOffset.Value)} from {TimestampText(NextTransition.Value)}" : "")
                         : "local time of the machine";

        #endregion

    }


    /// <summary>
    /// The local time in effect at a moment: the time zone, where there is one,
    /// the offset from UTC, the offset after the next transition and when that
    /// is. Nothing where it is not known: the machine's own time zone is shown.
    /// </summary>
    /// <param name="TimeZone">The time zone, by its IANA name.</param>
    /// <param name="Offset">The offset from UTC.</param>
    /// <param name="NextOffset">The offset from UTC after the next transition.</param>
    /// <param name="NextTransition">When the next transition is.</param>
    public sealed record LocalTimeState(String?          TimeZone,
                                        TimeSpan?        Offset,
                                        TimeSpan?        NextOffset,
                                        DateTimeOffset?  NextTransition)
    {

        /// <summary>
        /// What the web pages and the display are told: the time zone, or the
        /// offsets by hand - and nothing where nothing is set.
        /// </summary>
        public JObject? ToJSON()
        {

            if (TimeZone is not null)
                return new JObject(new JProperty("timeZone", TimeZone));

            if (!Offset.HasValue && !NextOffset.HasValue)
                return null;

            var json = new JObject();

            if (Offset.HasValue)
                json.Add("offset",          LocalTimeConfiguration.OffsetText(Offset.Value));

            if (NextOffset.HasValue && NextTransition.HasValue)
            {
                json.Add("nextOffset",      LocalTimeConfiguration.OffsetText(NextOffset.Value));
                json.Add("nextTransition",  LocalTimeConfiguration.TimestampText(NextTransition.Value));
            }

            return json;

        }

    }

}
