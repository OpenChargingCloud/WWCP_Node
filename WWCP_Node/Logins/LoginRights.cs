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
    /// The rights profile a login, or the logins of a group, have over each
    /// protocol: "rights": { "OCPP": "readOnly" } - see <see cref="RightsProfile"/>.
    /// </summary>
    /// <remarks>
    /// A protocol that is not named is "full", everything, as before there was
    /// such a thing. A profile named that the node does not have is nothing:
    /// what somebody narrowed stays narrow when its profile goes missing.
    /// </remarks>
    public static class LoginRights
    {

        #region TryCreate(Rights, out Map, out Error)

        /// <summary>
        /// The given rights - a protocol and the identification of a profile
        /// each - checked: every protocol one of <see cref="LoginProtocols.Names"/>,
        /// every profile an identification.
        /// </summary>
        /// <param name="Rights">The rights, by the names of the protocols.</param>
        /// <param name="Map">The rights; none where none were named.</param>
        /// <param name="Error">Why they are none.</param>
        public static Boolean TryCreate(IEnumerable<KeyValuePair<String, String?>>                         Rights,
                                        [NotNullWhen(true)]  out IReadOnlyDictionary<ConnectionUse, String>?  Map,
                                        [NotNullWhen(false)] out String?                                    Error)
        {

            var map = new Dictionary<ConnectionUse, String>();

            foreach (var (name, profile) in Rights)
            {

                if (!LoginProtocols.TryCreate([ name ], out var protocols, out Error) || protocols.Count != 1)
                {
                    Map    = null;
                    Error ??= $"'{name}' is no protocol.";
                    return false;
                }

                var id = profile?.Trim();

                if (!RightsProfile.IsId(id))
                {
                    Map    = null;
                    Error  = $"'{profile}' of {name} can be no rights profile: a letter, then letters, digits, '-' or '_', at most {RightsProfile.MaxIdLength} characters.";
                    return false;
                }

                map[protocols.First()] = id!;

            }

            Map    = map;
            Error  = null;
            return true;

        }

        #endregion

        #region TryParse(JSON, Whose, out Rights, out Error)

        /// <summary>
        /// The "rights" of a login or a group, as the file says them: null where
        /// it says nothing.
        /// </summary>
        /// <param name="JSON">The login or the group.</param>
        /// <param name="Whose">Whose they are, as the error says it: "'cpo01'".</param>
        /// <param name="Rights">The rights, or null for "full" over every protocol.</param>
        /// <param name="Error">Why they can not be read.</param>
        public static Boolean TryParse(JObject                                        JSON,
                                       String                                         Whose,
                                       out IReadOnlyDictionary<ConnectionUse, String>?  Rights,
                                       [NotNullWhen(false)] out String?               Error)
        {

            Rights  = null;
            Error   = null;

            if (JSON["rights"] is not JToken said || said.Type == JTokenType.Null)
                return true;

            if (said is not JObject rights ||
                rights.Properties().Any(property => property.Value.Type != JTokenType.String))
            {
                Error = $"the 'rights' of {Whose} must be an object of the names of protocols and the rights profiles over them: {{ \"OCPP\": \"readOnly\" }}.";
                return false;
            }

            if (!TryCreate(rights.Properties().Select(property => new KeyValuePair<String, String?>(property.Name, property.Value.Value<String>())),
                           out var map,
                           out var problem))
            {
                Error = $"the 'rights' of {Whose}: {problem}";
                return false;
            }

            Rights = map.Count > 0 ? map : null;
            return true;

        }

        #endregion

        #region ToJSON(Rights) / AsText(Rights)

        /// <summary>
        /// The given rights, as they are written: by protocol, in the order of the protocols.
        /// </summary>
        public static JObject ToJSON(IReadOnlyDictionary<ConnectionUse, String> Rights)

            => new (Rights.OrderBy(right => right.Key).
                           Select (right => new JProperty(right.Key.ToString(), right.Value)));

        /// <summary>
        /// The given rights, as a sentence says them.
        /// </summary>
        public static String AsText(IReadOnlyDictionary<ConnectionUse, String>? Rights)

            => Rights is null || Rights.Count == 0
                   ? "full rights over every protocol"
                   : String.Join(", ", Rights.OrderBy(right => right.Key).Select(right => $"{right.Value} over {right.Key}"));

        #endregion

        #region ProfileOf(Rights, Protocol)

        /// <summary>
        /// The identification of the profile the given rights name for the given
        /// protocol: "full" where they name none.
        /// </summary>
        public static String ProfileOf(IReadOnlyDictionary<ConnectionUse, String>?  Rights,
                                       ConnectionUse                                Protocol)

            => Rights?.GetValueOrDefault(Protocol) ?? RightsProfile.FullId;

        #endregion

    }

}
