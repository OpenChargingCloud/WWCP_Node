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

using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.Modbus;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// An entry of the section "meters" as a page reads it and saves it - the
    /// same for the meter of an EVSE at a charging station as for a meter of a
    /// Local Controller, which only name it otherwise: by the EVSE, by an id.
    /// </summary>
    public partial class WWCPNode
    {

        #region MeterDefaultsJSON()

        /// <summary>
        /// What a meter's entry means where it says nothing: the port, the unit,
        /// and how long a reading counts - three read intervals and a timeout,
        /// as <see cref="MeterReader.StaleAfter"/>.
        /// </summary>
        public JObject MeterDefaultsJSON()

            => new (
                   new JProperty("port",            MeterEndpoint.DefaultPort.ToUInt16()),
                   new JProperty("unit",            MeterEndpoint.DefaultUnit),
                   new JProperty("readingTimeout",  (Int32) Math.Ceiling((3 * MeterReadInterval + MeterReader.DefaultTimeout).TotalSeconds))
               );

        #endregion

        #region (protected) MeterEntryJSON(Meter)

        /// <summary>
        /// A meter, as it is configured to be read and as the node last judged
        /// it: whether it is read, where, whom this node is to it, what it is
        /// read for and how long a reading counts, what its certificate is held
        /// to, and how it was judged and known.
        /// </summary>
        /// <param name="Meter">How it is read; null for nowhere.</param>
        protected JObject MeterEntryJSON(MeterSettings? Meter)
        {

            var server     = Meter?.Endpoint.Server;
            var judgement  = server is null ? null : LastJudgementOf(MeterCertificateUsage, server);

            JObject? judged = null;

            if (judgement is not null)
            {
                judged = judgement.ToJSON();
                judged["steps"] = new JArray(judgement.Steps.Select(step => new JObject(
                                                 new JProperty("level",  step.Level),
                                                 new JProperty("text",   step.Text)
                                             )));
            }

            return new JObject(

                       new JProperty("read",            Meter is not null),

                       new JProperty("host",            Meter?.Endpoint.Host),
                       new JProperty("port",            Meter?.Endpoint.Port.ToUInt16()),
                       new JProperty("unit",            Meter?.Endpoint.Unit),
                       new JProperty("server",          server),

                       new JProperty("identities",      new JObject(
                                                            new JProperty("read",   Meter?.ReadIdentity),
                                                            new JProperty("write",  Meter?.WriteIdentity)
                                                        )),

                       // What it is read for, and how long its last reading
                       // counts without a new one - null for the node's own.
                       new JProperty("purpose",         (Meter?.Purpose ?? MeterPurpose.Other).AsText()),
                       new JProperty("readingTimeout",  Meter?.ReadingTimeout is TimeSpan readingTimeout
                                                            ? (Int32) readingTimeout.TotalSeconds
                                                            : null),

                       new JProperty("heldTo",          Meter?.Pins is { SaysAnything: true } pins ? pins.ToJSON() : null),
                       new JProperty("judgement",       judged),
                       new JProperty("known",           server is not null && KnownServers.Get(MeterCertificateUsage, server) is KnownServer known
                                                            ? new JObject(
                                                                  new JProperty("certificate",  known.Certificate),
                                                                  new JProperty("root",         known.Root),
                                                                  new JProperty("since",        known.Since.ToString("o"))
                                                              )
                                                            : null)

                   );

        }

        #endregion

        #region (protected) TryCheckMeterEntry(JSON, Path, Sent, out Shown, out HasShown, out Error)

        /// <summary>
        /// What a page saving a meter's entry sent beside how it is read: what
        /// it showed the meter held to - <see cref="ServerPins.AsShownKey"/> -,
        /// and whether the identities it names may be shown to a meter.
        /// </summary>
        /// <param name="JSON">The entry saved.</param>
        /// <param name="Path">Where it is, for the sentence of a refusal: "meters".</param>
        /// <param name="Sent">How it is to be read; null for nowhere.</param>
        /// <param name="Shown">What the page showed the meter held to.</param>
        /// <param name="HasShown">Whether it said that.</param>
        /// <param name="Error">Why it is refused.</param>
        protected Boolean TryCheckMeterEntry(JObject                           JSON,
                                             String                            Path,
                                             MeterSettings?                    Sent,
                                             out ServerPins?                   Shown,
                                             out Boolean                       HasShown,
                                             [NotNullWhen(false)] out String?  Error)
        {

            Shown     = null;
            HasShown  = false;
            Error     = null;

            if (JSON[ServerPins.AsShownKey] is JToken shownToken && shownToken.Type != JTokenType.Null)
            {

                if (shownToken is not JObject shownJSON)
                {
                    Error = $"'{Path}.{ServerPins.AsShownKey}' must be an object: what the page showed the meter held to.";
                    return false;
                }

                if (!ServerPins.TryParse(shownJSON, $"{Path}.{ServerPins.AsShownKey}", out Shown, out Error))
                    return false;

                HasShown = true;

            }

            foreach (var (what, id) in new[] { ("read", Sent?.ReadIdentity), ("write", Sent?.WriteIdentity) })
            {

                if (id is null)
                    continue;

                if (Certificates.Get(id) is not CertificateEntry entry || entry.Kind != CertificateKind.TLSIdentity)
                {
                    Error = $"'{id}' is no TLS identity of the certificate store, so it cannot be shown to the meter to {what}.";
                    return false;
                }

                if (!TryLoadMeterIdentity(entry, out var identity))
                {
                    Error = $"The TLS identity '{entry.Label}' carries no SunSpec role a meter knows, or has no private key, so a meter would not let it {what}.";
                    return false;
                }

                identity.Dispose();

            }

            return true;

        }

        #endregion

        #region (protected static) TryMeterSettingsAfterASave(JSON, Path, Sent, Before, HasShown, Shown, out Changed, out Error)

        /// <summary>
        /// How a meter is read once a page saved its entry: as it was sent,
        /// keeping what it is read for and how long a reading counts where the
        /// entry does not say them - a client that knows neither does not take
        /// away what a CSMS set -, and holding it to what the page saved, as
        /// <see cref="ServerPins.TryAfterAPageSaved"/> takes it: a pin learned
        /// while the page was open stays, unless the page took away what it
        /// showed.
        /// </summary>
        /// <param name="JSON">The entry saved.</param>
        /// <param name="Path">Where it is, for the sentence of a refusal.</param>
        /// <param name="Sent">How it is to be read, as sent; null for nowhere.</param>
        /// <param name="Before">How it is read now, in the file; null for nowhere.</param>
        /// <param name="HasShown">Whether the page said what it showed it held to.</param>
        /// <param name="Shown">What the page showed it held to.</param>
        /// <param name="Changed">How it is read from now on; null for nowhere.</param>
        /// <param name="Error">Why not.</param>
        protected static Boolean TryMeterSettingsAfterASave(JObject                           JSON,
                                                            String                            Path,
                                                            MeterSettings?                    Sent,
                                                            MeterSettings?                    Before,
                                                            Boolean                           HasShown,
                                                            ServerPins?                       Shown,
                                                            out MeterSettings?                Changed,
                                                            [NotNullWhen(false)] out String?  Error)
        {

            Changed  = Sent;
            Error    = null;

            if (Changed is null)
                return true;

            if (Before is not null)
                Changed = Changed with {
                              Purpose         = JSON.ContainsKey("purpose")        ? Changed.Purpose        : Before.Purpose,
                              ReadingTimeout  = JSON.ContainsKey("readingTimeout") ? Changed.ReadingTimeout : Before.ReadingTimeout
                          };

            if (HasShown)
            {

                if (!ServerPins.TryAfterAPageSaved(Before?.Pins, Shown, Sent!.Pins, Path, out var pins, out Error))
                    return false;

                Changed = Changed with { Pins = pins };

            }

            return true;

        }

        #endregion

    }

}
