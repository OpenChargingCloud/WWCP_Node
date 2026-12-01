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

using cloud.charging.open.protocols.WWCP.Node.Connections;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Logins
{

    /// <summary>
    /// The protocols a login, or the logins of a group, may come in over -
    /// where a port hosts more than one: OCPP and OCPI on the port of a CSMS,
    /// say.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>Null is every protocol of the port</b>, as it was before there was
    /// such a thing: a file written before says nothing of it, and what signed
    /// in yesterday signs in today. A protocol other than the port's own still
    /// lets in only who is written down as a connection of it.
    /// </para>
    /// <para>
    /// <b>Empty is none</b>, as everywhere else a list of what is allowed is:
    /// a list that means "everything" once its last entry is deleted opens the
    /// door.
    /// </para>
    /// <para>
    /// Written as the protocols are called: "OCPP", "OCPI", "Modbus",
    /// "OpenADR", "PKI"; read whatever their case.
    /// </para>
    /// </remarks>
    public static class LoginProtocols
    {

        #region Names

        /// <summary>
        /// The protocols, as they are written.
        /// </summary>
        public static IReadOnlyList<String> Names { get; }
            = [.. Enum.GetValues<ConnectionUse>().Select(use => use.ToString())];

        #endregion

        #region TryCreate(Names, out Protocols, out Error)

        /// <summary>
        /// The given names as protocols: each one of <see cref="Names"/>.
        /// </summary>
        /// <param name="Names">The names.</param>
        /// <param name="Protocols">The protocols - none where none were named.</param>
        /// <param name="Error">Why a name is none.</param>
        public static Boolean TryCreate(IEnumerable<String?>                                   Names,
                                        [NotNullWhen(true)]  out IReadOnlySet<ConnectionUse>?  Protocols,
                                        [NotNullWhen(false)] out String?                       Error)
        {

            var protocols = new HashSet<ConnectionUse>();

            foreach (var name in Names)
            {

                if (!TryParse(name, out var protocol))
                {
                    Protocols  = null;
                    Error      = $"'{name}' is no protocol a login comes in over; there are {String.Join(", ", LoginProtocols.Names)}.";
                    return false;
                }

                protocols.Add(protocol);

            }

            Protocols  = protocols;
            Error      = null;
            return true;

        }

        #endregion

        #region TryParse(JSON, Whose, out Protocols, out Error)

        /// <summary>
        /// The "protocols" of a login or a group, as the file says them: null
        /// where it says nothing.
        /// </summary>
        /// <param name="JSON">The login or the group.</param>
        /// <param name="Whose">Whose they are, as the error says it: "the login 'cpo01'".</param>
        /// <param name="Protocols">The protocols, or null for every protocol of the port.</param>
        /// <param name="Error">Why they can not be read.</param>
        public static Boolean TryParse(JObject                                   JSON,
                                       String                                    Whose,
                                       out IReadOnlySet<ConnectionUse>?          Protocols,
                                       [NotNullWhen(false)] out String?          Error)
        {

            Protocols  = null;
            Error      = null;

            if (JSON["protocols"] is not JToken said || said.Type == JTokenType.Null)
                return true;

            if (said is not JArray names ||
                names.Any(name => name.Type != JTokenType.String))
            {
                Error = $"the 'protocols' of {Whose} must be a list of the names of protocols: {String.Join(", ", Names)}.";
                return false;
            }

            if (!TryCreate(names.Select(name => name.Value<String>()), out var protocols, out var problem))
            {
                Error = $"the 'protocols' of {Whose}: {problem}";
                return false;
            }

            Protocols = protocols;
            return true;

        }

        #endregion

        #region ToJSON(Protocols) / AsText(Protocols)

        /// <summary>
        /// The given protocols, as they are written: in the order of <see cref="Names"/>.
        /// </summary>
        public static JArray ToJSON(IReadOnlySet<ConnectionUse> Protocols)

            => new (Protocols.Order().Select(protocol => protocol.ToString()));

        /// <summary>
        /// The given protocols, as a sentence says them.
        /// </summary>
        public static String AsText(IReadOnlySet<ConnectionUse>? Protocols)

            => Protocols is null
                   ? "every protocol"
                   : Protocols.Count == 0
                         ? "no protocol"
                         : String.Join(" and ", Protocols.Order().Select(protocol => protocol.ToString()));

        #endregion

        #region Allows(Protocols, Use)

        /// <summary>
        /// Whether the given protocols allow the given one: null allows every one.
        /// </summary>
        public static Boolean Allows(IReadOnlySet<ConnectionUse>?  Protocols,
                                     ConnectionUse                 Use)

            => Protocols is null || Protocols.Contains(Use);

        #endregion

        #region (private) TryParse(Name, out Protocol)

        private static Boolean TryParse(String?            Name,
                                        out ConnectionUse  Protocol)
        {

            Protocol = default;

            var trimmed = Name?.Trim();

            if (String.IsNullOrEmpty(trimmed) || !Char.IsLetter(trimmed[0]))
                return false;

            return Enum.TryParse(trimmed, ignoreCase: true, out Protocol) &&
                   Enum.IsDefined(Protocol);

        }

        #endregion

    }

}
