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

using org.GraphDefined.Vanaheimr.Hermod;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Certificates
{

    /// <summary>
    /// A server key of one listener of this node: a key made here that the
    /// clients of that listener may pin, presented in a self-signed carrier
    /// certificate made from it until - and after - a certificate authority
    /// issues one for it, between its start and its end.
    /// </summary>
    /// <remarks>
    /// <para>
    /// What a certificate cannot say about itself, and the index therefore
    /// has to: which listener the key is for, and from when until when it may
    /// be presented. Everything else - the key, its carrier, whatever was
    /// issued for it - is a TLS server identity of the store like any other,
    /// and found by its key pin.
    /// </para>
    /// <para>
    /// <b>A listener holds one or more keys, each with an optional start and
    /// end</b> (Achim, 2026-12-07; Key Pins Specification, section 9, rule 1):
    /// two, three or more where its operator wants them. A key is valid from
    /// its start - from when it was made, where it has none - until its end,
    /// none where it has none, and a handshake presents the newest key that is
    /// already valid: the one with the latest start. Nothing switches, ends or
    /// takes out a key because another one was made or is presented.
    /// </para>
    /// <para>
    /// Keyed by the key pin and not by a certificate, because the key is what
    /// the clients pinned: it outlives every certificate issued for it, and
    /// is the same in its carrier and in each of them.
    /// </para>
    /// </remarks>
    /// <param name="KeyPin">The key pin of the key: SHA-256 over its SubjectPublicKeyInfo.</param>
    /// <param name="Listener">The listener it is a server key of, e.g. "ocpp".</param>
    /// <param name="Algorithm">What kind of key it is, as <see cref="org.GraphDefined.Vanaheimr.Hermod.PKI.KeyAlgorithm"/> names it, e.g. "ecdsa-p256".</param>
    /// <param name="CreatedAt">When it was made, by the clock of the store.</param>
    /// <param name="CarrierId">The handle of its carrier certificate in the store.</param>
    /// <param name="ValidFrom">From when it may be presented; null for from when it was made.</param>
    /// <param name="ValidUntil">Until when it may be presented; null for no end.</param>
    /// <param name="Announced">Whether somebody made it as the "next key" of the transition - and not, say,
    /// a key with no start yet that waits for the certificate an enrollment asked for: only an announced
    /// key with no start yet is the one the switch of the transition gives the start now.</param>
    public sealed record ServerKey(KeyPin            KeyPin,
                                   CertificateUsage  Listener,
                                   String            Algorithm,
                                   DateTimeOffset    CreatedAt,
                                   String            CarrierId,
                                   DateTimeOffset?   ValidFrom    = null,
                                   DateTimeOffset?   ValidUntil   = null,
                                   Boolean           Announced    = false)
    {

        #region Data

        /// <summary>
        /// The start of a key that nobody gave a start yet and that is not to be
        /// presented before somebody does: 9999-12-31T23:59:59Z. What an old
        /// index's announced next key, and the "next key" of the transition
        /// calls, are made with.
        /// </summary>
        public static readonly DateTimeOffset NoStartYet = new (9999, 12, 31, 23, 59, 59, TimeSpan.Zero);

        #endregion

        #region Properties

        /// <summary>
        /// What the key is called: the first sixteen hexadecimal digits of its
        /// key pin - which is what a signing request made here for a key is
        /// called as well, so that one key never answers to two names.
        /// </summary>
        public String Id
            => KeyPin.ToHex()[..CertificateEntry.IdLength];

        /// <summary>
        /// From when it may be presented: its start, or when it was made.
        /// </summary>
        public DateTimeOffset Start
            => ValidFrom ?? CreatedAt;

        /// <summary>
        /// Whether it waits for a start somebody has yet to give it.
        /// </summary>
        public Boolean HasNoStartYet
            => ValidFrom >= NoStartYet;

        /// <summary>
        /// Whether it is the announced "next key" of the transition: made as
        /// that, and with no start yet.
        /// </summary>
        public Boolean IsAnnouncedNext
            => Announced && HasNoStartYet;

        #endregion


        #region IsValidAt(Moment) / HasEndedAt(Moment) / HasNotBegunAt(Moment)

        /// <summary>
        /// Whether it may be presented at the given moment: from its start, and
        /// before its end.
        /// </summary>
        public Boolean IsValidAt(DateTimeOffset Moment)

            => Start <= Moment &&
               (ValidUntil is null || Moment < ValidUntil.Value);

        /// <summary>
        /// Whether its end has passed at the given moment.
        /// </summary>
        public Boolean HasEndedAt(DateTimeOffset Moment)

            => ValidUntil is DateTimeOffset end && end <= Moment;

        /// <summary>
        /// Whether its start still lies ahead at the given moment.
        /// </summary>
        public Boolean HasNotBegunAt(DateTimeOffset Moment)

            => Moment < Start;

        #endregion

        #region (static) TryCheckWindow(ValidFrom, ValidUntil, CreatedAt, out Error)

        /// <summary>
        /// Whether a start and an end make a window a key can have - an end
        /// after the start - or why not.
        /// </summary>
        /// <param name="ValidFrom">The start, or null for from when the key was made.</param>
        /// <param name="ValidUntil">The end, or null for none.</param>
        /// <param name="CreatedAt">When the key was made.</param>
        /// <param name="Error">Why not.</param>
        public static Boolean TryCheckWindow(DateTimeOffset?                   ValidFrom,
                                             DateTimeOffset?                   ValidUntil,
                                             DateTimeOffset                    CreatedAt,
                                             [NotNullWhen(false)] out String?  Error)
        {

            Error = null;

            if (ValidUntil is DateTimeOffset end && end <= (ValidFrom ?? CreatedAt))
            {
                Error = $"The end {end:o} is not after the start {(ValidFrom ?? CreatedAt):o}{(ValidFrom is null ? " (when the key was made)" : "")}.";
                return false;
            }

            return true;

        }

        #endregion


        #region (static) TryParse(KeyPinText, JSON, out Key, out Error)

        /// <summary>
        /// One server key as the index holds it - under its key pin - or the
        /// one sentence that says what is wrong with it.
        /// </summary>
        /// <remarks>
        /// An index written before keys had a start and an end says "next" and
        /// "currentSince" instead; the store reads those - see
        /// <see cref="IsOfAnOldIndex"/>.
        /// </remarks>
        /// <param name="KeyPinText">The key pin it is held under, in hexadecimal.</param>
        /// <param name="JSON">What the index says of it.</param>
        /// <param name="Key">The server key.</param>
        /// <param name="Error">What is wrong with it.</param>
        public static Boolean TryParse(String                               KeyPinText,
                                       JObject                              JSON,
                                       [NotNullWhen(true)]  out ServerKey?  Key,
                                       [NotNullWhen(false)] out String?     Error)
        {

            Key    = null;
            Error  = null;

            if (!KeyPin.TryParse(KeyPinText, out var keyPin))
            {
                Error = $"a server key under '{KeyPinText}', which is no key pin.";
                return false;
            }

            if (!CertificateUsage.TryParse(JSON.Value<String>("listener"), out var listener))
            {
                Error = $"the server key '{keyPin.ToHex()}' has no 'listener'.";
                return false;
            }

            var carrier = JSON.Value<String>("carrier")?.Trim();

            if (carrier is null or { Length: 0 })
            {
                Error = $"the server key '{keyPin.ToHex()}' has no 'carrier'.";
                return false;
            }

            Key = new ServerKey(
                      keyPin,
                      listener,
                      JSON.Value<String>("algorithm") ?? "",
                      Moment(JSON, "createdAt") ?? DateTimeOffset.MinValue,
                      carrier,
                      Moment(JSON, "validFrom"),
                      Moment(JSON, "validUntil"),
                      JSON.Value<Boolean?>("announced") ?? false
                  );

            return true;

        }

        #endregion

        #region (static) IsOfAnOldIndex(JSON, out WasNext, out CurrentSince)

        /// <summary>
        /// Whether what the index says of a key was written before keys had a
        /// start and an end - with "next" and "currentSince" in their place -
        /// and what it said.
        /// </summary>
        /// <param name="JSON">What the index says of it.</param>
        /// <param name="WasNext">Whether it was the announced next key.</param>
        /// <param name="CurrentSince">Since when it was the current key, or null for one that was not.</param>
        internal static Boolean IsOfAnOldIndex(JObject              JSON,
                                               out Boolean          WasNext,
                                               out DateTimeOffset?  CurrentSince)
        {

            WasNext       = JSON.Value<Boolean?>("next") ?? false;
            CurrentSince  = Moment(JSON, "currentSince");

            return !JSON.ContainsKey("validFrom") &&
                   !JSON.ContainsKey("validUntil") &&
                   (JSON.ContainsKey("next") || JSON.ContainsKey("currentSince"));

        }

        #endregion

        #region (internal static) Moment(JSON, Name)

        /// <summary>
        /// One moment out of the index, as written by <see cref="ToJSON"/>: a
        /// string in ISO 8601, which the JSON reader may have turned into a date
        /// already - see <see cref="CertificateEntry"/> for why that is taken as
        /// it comes rather than cast.
        /// </summary>
        internal static DateTimeOffset? Moment(JObject  JSON,
                                               String   Name)
        {

            if (!JSON.TryGetValue(Name, out var token) || token.Type == JTokenType.Null)
                return null;

            return Moment(token);

        }

        /// <summary>
        /// One moment as JSON says it - see <see cref="Moment(JObject, String)"/>.
        /// </summary>
        internal static DateTimeOffset? Moment(JToken Token)
        {

            // A reader that makes local dates of the moments it reads makes
            // DateTime.MaxValue of one that is past the year 9999 in local
            // time - east of UTC, NoStartYet: read back an hour or more
            // earlier, it would be a start in 9999 rather than none. The store
            // writes no other moment that late.
            if (Token.Type == JTokenType.Date)
                return Token.ToObject<Object>() switch {
                           DateTime       moment  when moment == DateTime.MaxValue
                                                  => NoStartYet,
                           DateTime       moment  => new DateTimeOffset(moment.ToUniversalTime(), TimeSpan.Zero),
                           DateTimeOffset moment  => moment,
                           _                      => null
                       };

            return DateTimeOffset.TryParse(Token.Value<String>(),
                                           System.Globalization.CultureInfo.InvariantCulture,
                                           System.Globalization.DateTimeStyles.AdjustToUniversal |
                                           System.Globalization.DateTimeStyles.AssumeUniversal,
                                           out var parsed)
                       ? parsed
                       : null;

        }

        #endregion

        #region ToJSON()

        /// <summary>
        /// This server key as the index holds it, under its key pin - which is
        /// therefore not in it. A start or an end it does not have is left out.
        /// </summary>
        public JObject ToJSON()
        {

            var json = new JObject(
                           new JProperty("listener",   Listener.ToString()),
                           new JProperty("algorithm",  Algorithm),
                           new JProperty("createdAt",  CreatedAt.ToString("o")),
                           new JProperty("carrier",    CarrierId)
                       );

            if (ValidFrom.HasValue)
                json.Add("validFrom",  ValidFrom. Value.ToString("o"));

            if (ValidUntil.HasValue)
                json.Add("validUntil", ValidUntil.Value.ToString("o"));

            if (Announced)
                json.Add("announced",  true);

            return json;

        }

        #endregion

        #region (override) ToString()

        public override String ToString()

            => $"{Id} ({Algorithm}) of '{Listener}', key pin {KeyPin.ToHex()}" +
               (HasNoStartYet       ? ", no start yet"                  : ValidFrom.HasValue ? $", from {ValidFrom:o}" : "") +
               (ValidUntil.HasValue ? $", until {ValidUntil:o}"         : "");

        #endregion

    }


    /// <summary>
    /// Why a start or an end of a server key was not written.
    /// </summary>
    public enum ServerKeyRefusal
    {

        /// <summary>
        /// It was.
        /// </summary>
        None,

        /// <summary>
        /// There is no server key with that key pin.
        /// </summary>
        UnknownKey,

        /// <summary>
        /// The end would not be after the start.
        /// </summary>
        InvalidValue,

        /// <summary>
        /// The listener has a key valid now, and would have none.
        /// </summary>
        NoValidKey,

        /// <summary>
        /// The index could not be written.
        /// </summary>
        NotSaved

    }

}
