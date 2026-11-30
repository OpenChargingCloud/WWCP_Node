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

namespace cloud.charging.open.protocols.WWCP.Node.Configuration
{

    /// <summary>
    /// The "logging" object of the section of a server others connect to (see
    /// <see cref="MessageServerConfiguration"/>): what of it ends up in the
    /// event log.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Several switches rather than one level, because these are not degrees of
    /// the same thing. Who came and went is worth keeping forever; which
    /// handshakes were refused is what somebody reads after a break-in attempt;
    /// which messages went by is a debugging aid that fills a log in minutes;
    /// and the contents of those messages are something else again.
    /// </para>
    /// <para>
    /// <b>The contents are not a verbosity setting.</b> A message of OCPP or
    /// OCPI carries identification tokens, card numbers and meter readings -
    /// who charged, where and how much. Switching that on is a decision about
    /// personal data, so it is off by default, it cannot be switched on without
    /// saying when it goes off again, and it goes off by itself at that moment
    /// whether or not anybody remembered.
    /// </para>
    /// <para>
    /// As in every section, null means "the file does not say".
    /// </para>
    /// </remarks>
    /// <param name="Connections">Whether whoever connects and disconnects is logged.</param>
    /// <param name="Authentication">Whether refused sign-ins and failed TLS handshakes are logged.</param>
    /// <param name="Messages">Whether every message is logged, by name and identification.</param>
    /// <param name="Payloads">Whether the contents of those messages are logged as well.</param>
    /// <param name="PayloadsUntil">When the contents stop being logged again.</param>
    /// <param name="Pings">Whether the pings that keep a connection open are logged.</param>
    public sealed record MessageServerLogging(Boolean?         Connections      = null,
                                              Boolean?         Authentication   = null,
                                              Boolean?         Messages         = null,
                                              Boolean?         Payloads         = null,
                                              DateTimeOffset?  PayloadsUntil    = null,
                                              Boolean?         Pings            = null)
    {

        #region Data

        /// <summary>
        /// The name of this object inside its section.
        /// </summary>
        public const String   FieldName               = "logging";

        /// <summary>
        /// Whether whoever connects and disconnects is logged, when nothing says
        /// otherwise. They are: a log that cannot say when somebody was last
        /// seen cannot answer the question that is actually asked of it.
        /// </summary>
        public const Boolean  DefaultConnections      = true;

        /// <summary>
        /// Whether refused sign-ins and failed handshakes are logged, when
        /// nothing says otherwise. They are, and this is the switch to leave
        /// alone: it is the only record of somebody trying.
        /// </summary>
        public const Boolean  DefaultAuthentication   = true;

        /// <summary>
        /// Whether every message is logged, when nothing says otherwise.
        /// </summary>
        public const Boolean  DefaultMessages         = false;

        /// <summary>
        /// Whether message contents are logged, when nothing says otherwise.
        /// </summary>
        public const Boolean  DefaultPayloads         = false;

        /// <summary>
        /// Whether pings are logged, when nothing says otherwise.
        /// </summary>
        public const Boolean  DefaultPings            = false;

        /// <summary>
        /// How long a web interface offers to log message contents for, which is
        /// a suggestion to whoever is debugging and not a limit.
        /// </summary>
        public static readonly TimeSpan  SuggestedPayloadWindow = TimeSpan.FromHours(1);

        #endregion

        #region Properties

        /// <summary>
        /// Whether this object says anything at all.
        /// </summary>
        public Boolean IsEmpty

            => !Connections.   HasValue &&
               !Authentication.HasValue &&
               !Messages.      HasValue &&
               !Payloads.      HasValue &&
               !PayloadsUntil. HasValue &&
               !Pings.         HasValue;

        #endregion


        #region (static) TryParse(JSON, Path, out Logging, out Error)

        /// <summary>
        /// The "logging" object, or the one sentence that says what is wrong
        /// with it.
        /// </summary>
        /// <param name="JSON">The object, as the file has it.</param>
        /// <param name="Path">Where it is in the file, for what is said of it: "webSocketServer.logging".</param>
        /// <param name="Logging">The object.</param>
        /// <param name="Error">What is wrong with it.</param>
        public static Boolean TryParse(JObject                                         JSON,
                                       String                                          Path,
                                       [NotNullWhen(true)]  out MessageServerLogging?  Logging,
                                       [NotNullWhen(false)] out String?                Error)
        {

            Logging  = null;

            if (!ConfigurationReader.TryReadBoolean  (JSON, "connections",     Path, out var connections,    out Error) ||
                !ConfigurationReader.TryReadBoolean  (JSON, "authentication",  Path, out var authentication, out Error) ||
                !ConfigurationReader.TryReadBoolean  (JSON, "messages",        Path, out var messages,       out Error) ||
                !ConfigurationReader.TryReadBoolean  (JSON, "payloads",        Path, out var payloads,       out Error) ||
                !ConfigurationReader.TryReadBoolean  (JSON, "pings",           Path, out var pings,          out Error) ||
                !ConfigurationReader.TryReadTimestamp(JSON, "payloadsUntil",   Path, out var payloadsUntil,  out Error))
            {
                return false;
            }

            // Switching the contents on without saying when they go off again
            // is the one combination that is refused rather than defaulted:
            // whoever turns this on is turning on the logging of who charged
            // and where, and "until further notice" is not an answer anybody
            // gives on purpose.
            if (payloads == true && !payloadsUntil.HasValue)
            {
                Error = $"'{Path}.payloads' needs a '{Path}.payloadsUntil' saying when the contents of the messages stop being logged again. " +
                         "They name charging cards and meter readings, so this is a window and not a setting.";
                return false;
            }

            Logging = new MessageServerLogging(
                          connections,
                          authentication,
                          messages,
                          payloads,
                          payloadsUntil,
                          pings
                      );

            Error = null;
            return true;

        }

        #endregion

        #region Merge(Update) / Effective()

        /// <summary>
        /// This object with the fields the update mentions written over it, and
        /// the ones it does not mention left as they are.
        /// </summary>
        /// <param name="Update">What is changed.</param>
        public MessageServerLogging Merge(MessageServerLogging? Update)

            => Update is null
                   ? this
                   : new MessageServerLogging(
                         Update.Connections    ?? Connections,
                         Update.Authentication ?? Authentication,
                         Update.Messages       ?? Messages,
                         Update.Payloads       ?? Payloads,
                         // Taken over together with the switch rather than
                         // merged into it: an update that says "payloads off"
                         // must not leave yesterday's window behind for the next
                         // one to inherit.
                         Update.Payloads.HasValue ? Update.PayloadsUntil : (Update.PayloadsUntil ?? PayloadsUntil),
                         Update.Pings          ?? Pings
                     );

        /// <summary>
        /// This object with every field filled in, so that whoever reads it
        /// never has to know what the defaults are.
        /// </summary>
        public MessageServerLogging Effective()

            => new (
                   Connections    ?? DefaultConnections,
                   Authentication ?? DefaultAuthentication,
                   Messages       ?? DefaultMessages,
                   Payloads       ?? DefaultPayloads,
                   PayloadsUntil,
                   Pings          ?? DefaultPings
               );

        #endregion

        #region PayloadsAt(Now)

        /// <summary>
        /// Whether the contents of the messages are being logged at this
        /// moment - which is the switch and the window together, because the
        /// window running out is how it goes off again.
        /// </summary>
        /// <param name="Now">The moment asked about.</param>
        public Boolean PayloadsAt(DateTimeOffset Now)

            => Payloads == true &&
               PayloadsUntil.HasValue &&
               PayloadsUntil.Value > Now;

        #endregion

        #region ToJSON()

        /// <summary>
        /// The object as it is written to the file: what it says, and nothing
        /// it was not told.
        /// </summary>
        public JObject ToJSON()
        {

            var json = new JObject();

            if (Connections.   HasValue)  json.Add("connections",     Connections.   Value);
            if (Authentication.HasValue)  json.Add("authentication",  Authentication.Value);
            if (Messages.      HasValue)  json.Add("messages",        Messages.      Value);
            if (Payloads.      HasValue)  json.Add("payloads",        Payloads.      Value);
            if (PayloadsUntil. HasValue)  json.Add("payloadsUntil",   PayloadsUntil. Value.ToString("o"));
            if (Pings.         HasValue)  json.Add("pings",           Pings.         Value);

            return json;

        }

        #endregion

    }

}
