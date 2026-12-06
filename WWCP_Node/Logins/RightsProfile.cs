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

using org.GraphDefined.Vanaheimr.Illias;

using cloud.charging.open.protocols.WWCP.Node.Serving;
using cloud.charging.open.protocols.WWCP.Node.Connections;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Logins
{

    /// <summary>
    /// What a login may do over a protocol, once it is in (round 2b of
    /// Node-Connections-Concept.md, §3.4): what it may ask of this node
    /// (<see cref="Inbound"/>) and what this node sends to it (<see cref="Outbound"/>).
    /// </summary>
    /// <remarks>
    /// <para>
    /// An entry is the name of an action as it goes over the wire
    /// ("GetVariables", "Reset"), a permission as the node's role model writes
    /// it - "resource:operation", "*" for every resource, as the signer roles of
    /// signed messages have them ("*:read", "reset:run") -, or "*" for
    /// everything. A permission entry allows an action whose entry of the
    /// protocol's catalogue (<see cref="MessageServerProtocol.Actions"/>) needs
    /// it: all of what it needs.
    /// </para>
    /// <para>
    /// A node's profiles are its own: what a protocol brings
    /// (<see cref="MessageServerProtocol.Presets"/>) is written into the file of
    /// the logins once, and changed or removed there as somebody sees fit.
    /// "full" is always there, and is everything.
    /// </para>
    /// </remarks>
    /// <param name="Id">What it is called in the file and in the logins that name it: "readOnly".</param>
    /// <param name="Name">What it is called on screen: "Read only".</param>
    /// <param name="Protocol">The protocol it is of.</param>
    /// <param name="Inbound">What a login of it may ask of this node.</param>
    /// <param name="Outbound">What this node sends to a login of it.</param>
    /// <param name="Description">What it is for.</param>
    public sealed record RightsProfile(String                 Id,
                                       String                 Name,
                                       ConnectionUse          Protocol,
                                       IReadOnlyList<String>  Inbound,
                                       IReadOnlyList<String>  Outbound,
                                       I18NString?            Description   = null)
    {

        #region Data

        /// <summary>
        /// The profile every protocol has, and that can not be changed: everything.
        /// </summary>
        public const String  FullId             = "full";

        /// <summary>
        /// Everything, as an entry.
        /// </summary>
        public const String  Everything         = "*";

        /// <summary>
        /// The longest an identification may be.
        /// </summary>
        public const Int32   MaxIdLength        = 32;

        /// <summary>
        /// The longest a name may be.
        /// </summary>
        public const Int32   MaxNameLength      = 60;

        /// <summary>
        /// How many entries a direction may have.
        /// </summary>
        public const Int32   MaxEntries         = 500;

        /// <summary>
        /// How many profiles may be listed, of all protocols together.
        /// </summary>
        public const Int32   MaxProfiles        = 100;

        #endregion

        #region (static) Full(Protocol)

        /// <summary>
        /// Everything, over the given protocol.
        /// </summary>
        public static RightsProfile Full(ConnectionUse Protocol)

            => new (FullId,
                    "Full",
                    Protocol,
                    [ Everything ],
                    [ Everything ]);

        #endregion

        #region ResolveDNS

        /// <summary>
        /// What its logins may ask for with "ResolveDNS", beside the right to
        /// send it: which names and types, and how often (white paper "DNS over
        /// OCPP", section 5.2). Null: any name and type, at the default rate.
        /// </summary>
        public ResolveDNSLimits? ResolveDNS { get; init; }

        #endregion

        #region IsFull

        /// <summary>
        /// Whether it is the profile of everything.
        /// </summary>
        public Boolean IsFull
            => Id == FullId;

        #endregion

        #region Replaces / (record) Earlier(Inbound, Outbound)

        /// <summary>
        /// What a preset said in the versions a protocol brought it in before,
        /// oldest first. A node that wrote one of them, and still has it as it
        /// was written - nobody changed it -, is given this one in its place.
        /// One that was changed stays as it is: it is the node's.
        /// </summary>
        public IReadOnlyList<Earlier> Replaces { get; init; } = [];

        /// <summary>
        /// What a preset said in a version before: what a login of it might
        /// ask, and what it was sent.
        /// </summary>
        /// <param name="Inbound">What it might ask of the node.</param>
        /// <param name="Outbound">What the node sent to it.</param>
        public sealed record Earlier(IReadOnlyList<String>  Inbound,
                                     IReadOnlyList<String>  Outbound);

        /// <summary>
        /// Whether the given profile says what the given lists say, in any
        /// order.
        /// </summary>
        public static Boolean SameEntries(RightsProfile          Profile,
                                          IReadOnlyList<String>  Inbound,
                                          IReadOnlyList<String>  Outbound)

            => new HashSet<String>(Profile.Inbound,  StringComparer.Ordinal).SetEquals(Inbound) &&
               new HashSet<String>(Profile.Outbound, StringComparer.Ordinal).SetEquals(Outbound);

        #endregion


        #region (static) TryCreate(Id, Name, Protocol, Inbound, Outbound, Description, out Profile, out Error)

        /// <summary>
        /// A profile, with everything about it checked.
        /// </summary>
        public static Boolean TryCreate(String?                                  Id,
                                        String?                                  Name,
                                        ConnectionUse                            Protocol,
                                        IEnumerable<String?>?                    Inbound,
                                        IEnumerable<String?>?                    Outbound,
                                        I18NString?                              Description,
                                        [NotNullWhen(true)]  out RightsProfile?  Profile,
                                        [NotNullWhen(false)] out String?         Error)
        {

            Profile  = null;
            Error    = null;

            var id = Id?.Trim() ?? "";

            if (!IsId(id))
            {
                Error = $"'{Id}' can be no rights profile: a letter, then letters, digits, '-', '_' or '.' - not two dots in a row, nor one at the end -, at most {MaxIdLength} characters.";
                return false;
            }

            if (id == FullId)
            {
                Error = $"'{FullId}' is the rights profile of everything, which every protocol has, and is not changed.";
                return false;
            }

            var name = Name?.Trim();

            if (String.IsNullOrEmpty(name))
                name = id;

            if (name.Length > MaxNameLength)
            {
                Error = $"The name of the rights profile '{id}' is longer than {MaxNameLength} characters.";
                return false;
            }

            if (!TryEntries(Inbound,  $"the rights profile '{id}'", "inbound",  out var inbound,  out Error) ||
                !TryEntries(Outbound, $"the rights profile '{id}'", "outbound", out var outbound, out Error))
            {
                return false;
            }

            Profile = new RightsProfile(
                          id,
                          name,
                          Protocol,
                          inbound,
                          outbound,
                          Description.IsNotNullOrEmpty() ? Description : null
                      );

            return true;

        }

        #endregion

        #region (static) IsId(Text) / IsEntry(Text)

        /// <summary>
        /// Whether the text can be the identification of a profile: a letter,
        /// then letters, digits, '-', '_' or '.' - the presets of the roles of
        /// peers are "peer.primary" and the like -, but not two dots in a row,
        /// nor one at the end.
        /// </summary>
        public static Boolean IsId(String? Text)

            => Text is { Length: > 0 and <= MaxIdLength } &&
               Char.IsAsciiLetter(Text[0]) &&
               Text.All(character => Char.IsAsciiLetterOrDigit(character) || character is '-' or '_' or '.') &&
              !Text.Contains("..", StringComparison.Ordinal) &&
              !Text.EndsWith('.');

        /// <summary>
        /// Whether the text can be an entry of a profile: "*", a permission as
        /// "resource:operation", the name of an action, or the name of an
        /// action with the variant of it the catalogue calls so -
        /// "SetChargingProfile:ChargingStationExternalConstraints".
        /// </summary>
        /// <remarks>
        /// An action with a variant is not written in lower case alone, as the
        /// resource of a permission is: "things:look" is a permission with an
        /// operation there is none of, and refused.
        /// </remarks>
        public static Boolean IsEntry(String? Text)

            => Text == Everything ||
               SignerPermissions.IsPermission(Text) ||
               IsActionName(Text) ||
               (Text?.Split(':') is [ var action, var qualifier ] &&
                IsActionName(action) &&
                action != action.ToLowerInvariant() &&
                ActionPermission.IsQualifier(qualifier));

        private static Boolean IsActionName(String? Text)

            => Text is { Length: > 0 and <= 100 } &&
               Char.IsAsciiLetter(Text[0]) &&
               Text.All(character => Char.IsAsciiLetterOrDigit(character) || character is '-' or '_' or '.');

        #endregion

        #region WhyNotKnownTo(Catalogue)

        /// <summary>
        /// Why this profile names what the given catalogue does not know - a
        /// variant of an action it has no entry of, nor one that reads its
        /// qualifier off the message -, or null where it does not. Nothing is unknown where there is no catalogue: names are taken
        /// as they are.
        /// </summary>
        /// <param name="Catalogue">The actions of the protocol and what each needs; null where it says none.</param>
        public String? WhyNotKnownTo(IReadOnlyList<ActionPermission>? Catalogue)
        {

            if (Catalogue is null)
                return null;

            foreach (var (direction, entries) in new[] { ("inbound", Inbound), ("outbound", Outbound) })
                foreach (var entry in entries)
                    if (!SignerPermissions.IsPermission(entry) &&
                        entry.Split(':') is [ var action, var qualifier ] &&
                        !Catalogue.Any(permission => permission.Action == action &&
                                                     (permission.Qualifier == qualifier || permission.QualifierOf is not null)))
                        return $"the rights profile '{Id}' names '{entry}' ({direction}), and {action} has no variant '{qualifier}'";

            return null;

        }

        #endregion

        #region (private static) TryEntries(Entries, Whose, Direction, out List, out Error)

        private static Boolean TryEntries(IEnumerable<String?>?                            Entries,
                                          String                                           Whose,
                                          String                                           Direction,
                                          [NotNullWhen(true)]  out IReadOnlyList<String>?  List,
                                          [NotNullWhen(false)] out String?                 Error)
        {

            var list = new List<String>();

            foreach (var entry in Entries ?? [])
            {

                var text = entry?.Trim();

                if (!IsEntry(text))
                {
                    List   = null;
                    Error  = $"'{entry}' of {Whose} ({Direction}) is neither \"*\", nor a permission as \"resource:operation\" with read, edit or run, nor the name of an action.";
                    return false;
                }

                if (!list.Contains(text!, StringComparer.Ordinal))
                    list.Add(text!);

            }

            if (list.Count > MaxEntries)
            {
                List   = null;
                Error  = $"{Whose} has {list.Count} {Direction} entries, and may have at most {MaxEntries}.";
                return false;
            }

            List   = list;
            Error  = null;
            return true;

        }

        #endregion


        #region WhyNot(Catalogue, Action, Payload, Direction, ConnectionId = null, PeerId = null)

        /// <summary>
        /// Why a login or a peer of this profile may not do the given action in
        /// the given direction - or null where it may.
        /// </summary>
        /// <remarks>
        /// The catalogue is read as the signature policy reads it: of the entries
        /// of the action whose conditions all hold for the payload, the one with
        /// the most conditions; the first of them where several have as many.
        /// "*" allows everything, even what the catalogue refuses whoever asks;
        /// any other profile refuses that. The name of the action allows it,
        /// every variant of it; the name with a qualifier allows the entry of
        /// that variant alone - or, of an entry that reads its qualifier off
        /// the message (a vendorId), the messages of that qualifier alone;
        /// permissions allow it where they hold everything
        /// its entry needs. An action the catalogue has no entry for is allowed
        /// by its name or by "*" alone. What is allowed is then asked of the
        /// condition of its entry, where it has one: it may still say no.
        /// </remarks>
        /// <param name="Catalogue">The actions of the protocol and what each needs; null where it says none.</param>
        /// <param name="Action">The action, as on the wire.</param>
        /// <param name="Payload">What it carries, where it is JSON; null otherwise - then only entries without conditions are matched.</param>
        /// <param name="Direction">Asked of this node, or sent by it.</param>
        /// <param name="ConnectionId">For a peer: the id of its endpoint the message goes over, for the condition of the entry.</param>
        /// <param name="PeerId">For a peer: its id, for the condition of the entry.</param>
        public String? WhyNot(IReadOnlyList<ActionPermission>?  Catalogue,
                              String                            Action,
                              JObject?                          Payload,
                              MessageDirection                  Direction,
                              String?                           ConnectionId   = null,
                              String?                           PeerId         = null)
        {

            var entries = Direction == MessageDirection.In ? Inbound : Outbound;

            var needs = Catalogue?.Where (permission => permission.Action == Action &&
                                                        permission.Where.All(condition => condition.Matches(Payload))).
                                   MaxBy (permission => permission.Where.Count);

            if (!entries.Contains(Everything, StringComparer.Ordinal))
            {

                if (needs?.RefusedBecause is String refused)
                    return refused;

                var variant = needs?.QualifiedNameFor(Payload);

                var named = entries.Contains(Action, StringComparer.Ordinal) ||
                            (variant is not null && variant != Action && entries.Contains(variant, StringComparer.Ordinal));

                if (!named)
                {

                    if (needs is null)
                        return $"its rights profile '{Id}' names neither {Action} nor everything{(Direction == MessageDirection.In ? " it may ask" : " it is sent")}, and nothing says what {Action} needs";

                    var needed  = needs.Permissions.Concat(needs.AdditionalPermissions?.Invoke() ?? []).ToArray();
                    var lacking = needed.Where(permission => !entries.Any(entry => SignerPermissions.IsPermission(entry) &&
                                                                                   SignerPermissions.Covers(entry, permission))).
                                         ToArray();

                    if (lacking.Length > 0)
                        return $"its rights profile '{Id}' does not hold {String.Join(" and ", lacking)}, which {variant} needs";

                }

            }

            return needs?.Condition?.Invoke(ConnectionId, PeerId, Payload);

        }

        #endregion


        #region (static) TryParse(JSON, out Profile, out Error)

        /// <summary>
        /// A profile, as the file and the API say it.
        /// </summary>
        public static Boolean TryParse(JObject                                  JSON,
                                       [NotNullWhen(true)]  out RightsProfile?  Profile,
                                       [NotNullWhen(false)] out String?         Error)
        {

            Profile = null;

            if (!LoginProtocols.TryCreate([ JSON.Value<String>("protocol") ], out var protocols, out Error) ||
                protocols.Count != 1)
            {
                Error = $"the rights profile '{JSON.Value<String>("id")}' needs a 'protocol': {String.Join(", ", LoginProtocols.Names)}.";
                return false;
            }

            if (!TryList(JSON, "inbound",  out var inbound,  out Error) ||
                !TryList(JSON, "outbound", out var outbound, out Error))
            {
                return false;
            }

            // The names, types and rate beside the right to ResolveDNS.
            ResolveDNSLimits? resolveDNS = null;

            if (JSON[ResolveDNSLimits.Key] is JToken resolveDNSToken && resolveDNSToken.Type != JTokenType.Null &&
                !ResolveDNSLimits.TryParse(resolveDNSToken, $"the rights profile '{JSON.Value<String>("id")}'", out resolveDNS, out Error))
            {
                return false;
            }

            if (!TryCreate(
                       JSON.Value<String>("id"),
                       JSON.Value<String>("name"),
                       protocols.First(),
                       inbound,
                       outbound,
                       JSON["description"] is JObject descriptionJSON &&
                       I18NString.TryParse(descriptionJSON, out I18NString? description, out _)
                           ? description
                           : null,
                       out Profile,
                       out Error
                   ))
            {
                return false;
            }

            if (resolveDNS is not null)
                Profile = Profile with { ResolveDNS = resolveDNS };

            return true;

        }

        private static Boolean TryList(JObject                                   JSON,
                                       String                                    Key,
                                       out IReadOnlyList<String?>                List,
                                       [NotNullWhen(false)] out String?          Error)
        {

            List   = [];
            Error  = null;

            if (JSON[Key] is not JToken said || said.Type == JTokenType.Null)
                return true;

            if (said is not JArray array || array.Any(token => token.Type != JTokenType.String))
            {
                Error = $"'{Key}' of the rights profile '{JSON.Value<String>("id")}' must be a list of texts.";
                return false;
            }

            List = [.. array.Select(token => token.Value<String>())];
            return true;

        }

        #endregion

        #region ToJSON()

        /// <summary>
        /// The profile, for the file and for the API alike.
        /// </summary>
        public JObject ToJSON()
        {

            var json = new JObject(
                           new JProperty("id",        Id),
                           new JProperty("name",      Name),
                           new JProperty("protocol",  Protocol.ToString()),
                           new JProperty("inbound",   new JArray(Inbound)),
                           new JProperty("outbound",  new JArray(Outbound))
                       );

            if (IsFull)
                json.Add("builtIn", true);

            if (ResolveDNS is not null)
                json.Add(ResolveDNSLimits.Key, ResolveDNS.ToJSON());

            if (Description.IsNotNullOrEmpty())
                json.Add("description", Description.ToJSON());

            return json;

        }

        #endregion

        #region (override) ToString()

        public override String ToString()

            => $"{Protocol}/{Id}: asks {(Inbound.Count == 0 ? "nothing" : String.Join(", ", Inbound))}; is sent {(Outbound.Count == 0 ? "nothing" : String.Join(", ", Outbound))}";

        #endregion

    }

}
