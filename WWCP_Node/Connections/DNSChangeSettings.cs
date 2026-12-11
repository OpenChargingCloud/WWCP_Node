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

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Connections
{

    /// <summary>
    /// What a connection does when a record it was dialled through changes (white paper
    /// "DNS Push in Operation", section 3.3).
    /// </summary>
    public enum OnDNSChange
    {

        /// <summary>
        /// Left alone: the new records are used at the next dial.
        /// </summary>
        Ignore,

        /// <summary>
        /// Moved, make-before-break and within the spread, when what it is connected to
        /// is removed. The default of a back end's connection.
        /// </summary>
        MoveOnRemoval,

        /// <summary>
        /// As MoveOnRemoval, and moved to a better target as well once it stayed for
        /// "settle" - which takes effect only where a connection is dialled through targets
        /// of SRV or HTTPS records, and not between the addresses of one name (Achim,
        /// 2026-12-11): until then as MoveOnRemoval.
        /// </summary>
        MoveToBetter,

        /// <summary>
        /// Hung up, then dialled again, within the spread: for a peer that refuses a second
        /// connection of the same identity, and for a device that cannot hold two.
        /// </summary>
        Reconnect

    }


    /// <summary>
    /// How a connection follows the changes of what it was dialled through - "dnsChanges" of
    /// a peer (white paper "DNS Push in Operation", section 6.1). What it does not say is the
    /// default of its kind of peer, and the spread that of the node's DNS client
    /// ("dns.pushMoveSpread").
    /// </summary>
    public sealed record DNSChangeSettings(OnDNSChange?  Mode,
                                           UInt32?       MoveSpread,
                                           UInt32?       Settle,
                                           Byte?         MaxMovesPerHour)
    {

        #region Data

        /// <summary>
        /// The name of the object in the configuration.
        /// </summary>
        public const String  Key                     = "dnsChanges";

        /// <summary>
        /// The longest spread and settle: a day.
        /// </summary>
        public const UInt32  MaxSeconds              = 86400;

        /// <summary>
        /// The most moves an hour that may be allowed.
        /// </summary>
        public const Byte    MaxMovesPerHourAllowed  = 60;

        /// <summary>
        /// How long a better target must stay before a connection moves to it.
        /// </summary>
        public const UInt32  DefaultSettle           = 300;

        /// <summary>
        /// How many moves an hour a connection makes at most (decision Q10).
        /// </summary>
        public const Byte    DefaultMaxMovesPerHour  = 3;

        /// <summary>
        /// Nothing said: every value the default.
        /// </summary>
        public static readonly DNSChangeSettings Defaults = new (null, null, null, null);

        #endregion

        #region Properties

        /// <summary>
        /// Whether it says anything at all.
        /// </summary>
        public Boolean SaysAnything

            => Mode.HasValue || MoveSpread.HasValue || Settle.HasValue || MaxMovesPerHour.HasValue;

        #endregion


        #region (static) DefaultModeOf(Kind)

        /// <summary>
        /// What a connection to a peer of the given kind does where nobody said: a back end
        /// - a CSMS, a Local Controller, a gateway - is moved when what it is connected to is
        /// removed; an energy manager and a service are left alone (section 3.3).
        /// </summary>
        public static OnDNSChange DefaultModeOf(PeerKind Kind)

            => Kind switch {
                   PeerKind.EnergyManager or PeerKind.Service  => OnDNSChange.Ignore,
                   _                                           => OnDNSChange.MoveOnRemoval
               };

        #endregion

        #region ModeFor(Kind) / SettleOrDefault / MaxMovesPerHourOrDefault

        /// <summary>
        /// What a connection to a peer of the given kind does.
        /// </summary>
        public OnDNSChange ModeFor(PeerKind Kind)

            => Mode ?? DefaultModeOf(Kind);

        /// <summary>
        /// How long a better target must stay, in seconds.
        /// </summary>
        public UInt32 SettleOrDefault

            => Settle ?? DefaultSettle;

        /// <summary>
        /// How many moves an hour the connection makes at most.
        /// </summary>
        public Byte MaxMovesPerHourOrDefault

            => MaxMovesPerHour ?? DefaultMaxMovesPerHour;

        #endregion


        #region (static) TryParseMode(Text, out Mode) / AsText(Mode)

        /// <summary>
        /// One of Ignore, MoveOnRemoval, MoveToBetter or Reconnect, in any case.
        /// </summary>
        public static Boolean TryParseMode(String? Text, out OnDNSChange Mode)
        {

            foreach (var mode in Enum.GetValues<OnDNSChange>())
                if (String.Equals(Text?.Trim(), mode.ToString(), StringComparison.OrdinalIgnoreCase))
                {
                    Mode = mode;
                    return true;
                }

            Mode = OnDNSChange.Ignore;
            return false;

        }

        public static String AsText(OnDNSChange Mode)
            => Mode.ToString();

        #endregion

        #region (static) TryParse(JSON, out Settings, out Error)

        /// <summary>
        /// "dnsChanges" as a peer has it: {"onDNSChange", "moveSpread", "settle", "maxMovesPerHour"},
        /// each optional; null or absent for nothing said.
        /// </summary>
        public static Boolean TryParse(JToken?                                      JSON,
                                       [NotNullWhen(true)]  out DNSChangeSettings?  Settings,
                                       [NotNullWhen(false)] out String?             Error)
        {

            Settings = null;

            if (JSON is null || JSON.Type == JTokenType.Null)
            {
                Settings  = Defaults;
                Error     = null;
                return true;
            }

            if (JSON is not JObject json)
            {
                Error = $"'{Key}' is an object of \"onDNSChange\", \"moveSpread\", \"settle\" and \"maxMovesPerHour\".";
                return false;
            }

            foreach (var property in json.Properties())
                if (property.Name is not ("onDNSChange" or "moveSpread" or "settle" or "maxMovesPerHour"))
                {
                    Error = $"'{Key}' knows no \"{property.Name}\": it has \"onDNSChange\", \"moveSpread\", \"settle\" and \"maxMovesPerHour\".";
                    return false;
                }

            OnDNSChange? mode = null;

            if (json["onDNSChange"] is JToken modeJSON && modeJSON.Type != JTokenType.Null)
            {

                if (modeJSON.Type != JTokenType.String || !TryParseMode(modeJSON.Value<String>(), out var parsed))
                {
                    Error = $"'{Key}.onDNSChange' is one of Ignore, MoveOnRemoval, MoveToBetter or Reconnect, not '{modeJSON}'.";
                    return false;
                }

                mode = parsed;

            }

            if (!TrySeconds(json["moveSpread"], "moveSpread", out var moveSpread, out Error) ||
                !TrySeconds(json["settle"],     "settle",     out var settle,     out Error))
            {
                return false;
            }

            Byte? maxMoves = null;

            if (json["maxMovesPerHour"] is JToken movesJSON && movesJSON.Type != JTokenType.Null)
            {

                if (movesJSON.Type != JTokenType.Integer ||
                    movesJSON.Value<Int64>() is < 0 or > MaxMovesPerHourAllowed)
                {
                    Error = $"'{Key}.maxMovesPerHour' is a whole number from 0 to {MaxMovesPerHourAllowed}, not '{movesJSON}': 0 never moves.";
                    return false;
                }

                maxMoves = (Byte) movesJSON.Value<Int64>();

            }

            Settings  = new DNSChangeSettings(mode, moveSpread, settle, maxMoves);
            Error     = null;
            return true;

        }

        private static Boolean TrySeconds(JToken?                           JSON,
                                          String                            Name,
                                          out UInt32?                       Seconds,
                                          [NotNullWhen(false)] out String?  Error)
        {

            Seconds = null;

            if (JSON is null || JSON.Type == JTokenType.Null)
            {
                Error = null;
                return true;
            }

            if (JSON.Type != JTokenType.Integer || JSON.Value<Int64>() is < 0 or > MaxSeconds)
            {
                Error = $"'{Key}.{Name}' is a number of seconds from 0 to {MaxSeconds}, not '{JSON}'.";
                return false;
            }

            Seconds  = (UInt32) JSON.Value<Int64>();
            Error    = null;
            return true;

        }

        #endregion

        #region ToJSON()

        /// <summary>
        /// What it says, and nothing it leaves to the defaults; null where it says nothing.
        /// </summary>
        public JObject? ToJSON()
        {

            if (!SaysAnything)
                return null;

            var json = new JObject();

            if (Mode.HasValue)             json.Add(new JProperty("onDNSChange",      AsText(Mode.Value)));
            if (MoveSpread.HasValue)       json.Add(new JProperty("moveSpread",       MoveSpread.Value));
            if (Settle.HasValue)           json.Add(new JProperty("settle",           Settle.Value));
            if (MaxMovesPerHour.HasValue)  json.Add(new JProperty("maxMovesPerHour",  MaxMovesPerHour.Value));

            return json;

        }

        #endregion

    }

}
