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

using cloud.charging.open.protocols.WWCP.Node.Logins;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Connections
{

    /// <summary>
    /// What a back end is to this station - a label, nothing reads it.
    /// </summary>
    public enum PeerKind
    {
        CSMS,
        LocalController,
        Gateway,
        EnergyManager,
        Service
    }

    /// <summary>
    /// What a back end may do here (section 11.3.3 of EVQI Transport).
    /// </summary>
    /// <remarks>
    /// The role names the preset of the rights of a peer that has none of its
    /// own - "peer.successor" and the like, as its protocol brings them (section
    /// 3.6 of Node-Connections-Concept.md) -; the primary has every right.
    /// </remarks>
    public enum PeerRole
    {

        /// <summary>
        /// The one back end that controls the station.
        /// </summary>
        Primary,

        /// <summary>
        /// The back end that is to take over, in a parallel run.
        /// </summary>
        Successor,

        /// <summary>
        /// Told a part of what the station says, and asks nothing.
        /// </summary>
        Observer,

        /// <summary>
        /// Limits the power of the EVSEs it is in charge of.
        /// </summary>
        EnergyManager,

        /// <summary>
        /// Connected to on demand only: diagnostics, commissioning, a back end kept
        /// ready for the day somebody needs it.
        /// </summary>
        Service,

        /// <summary>
        /// No preset: its two lists of rights are taken as given.
        /// </summary>
        Custom

    }

    public static class PeerRoleExtensions
    {

        /// <summary>
        /// The role with the article it takes: "an Observer", "an EnergyManager",
        /// "a Successor".
        /// </summary>
        public static String WithArticle(this PeerRole Role)
        {
            var name = Role.ToString();
            return $"{("AEIOU".Contains(name[0]) ? "an" : "a")} {name}";
        }

    }


    /// <summary>
    /// What a secondary may ask of this node, and what it is sent (section
    /// 11.3.3 of EVQI Transport, section 3.6 of Node-Connections-Concept.md):
    /// a rights profile by its name, or two lists of its own.
    /// </summary>
    /// <remarks>
    /// <para>
    /// In peers.json, "rights" is one of three: absent or null for the preset
    /// of the peer's role ("peer.successor", ...), the id of a rights profile
    /// of the peers' protocol ("readOnly"), or an object with an "inbound"
    /// and an "outbound" list. The entries of the lists are those of a
    /// rights profile: "*", a permission as "resource:operation", the name of
    /// an action, or the name of an action with a qualifier,
    /// "SetChargingProfile:ChargingStationExternalConstraints".
    /// </para>
    /// <para>
    /// Lists written before rights were enforced may name what that grammar
    /// refuses: read from the file, such an entry is dropped - a right only
    /// ever gets narrower - and said; asked for through the API, it is refused.
    /// </para>
    /// </remarks>
    public sealed class PeerRights
    {

        public const Int32 MaxEntries      = 200;
        public const Int32 MaxEntryLength  = 120;

        /// <summary>
        /// The id of the rights profile these rights are, or null for lists of
        /// their own.
        /// </summary>
        public String?               ProfileId  { get; }

        /// <summary>
        /// What this node sends to the peer, where the rights are lists of their own.
        /// </summary>
        public IReadOnlyList<String> Outbound   { get; }

        /// <summary>
        /// What the peer may ask of this node, where the rights are lists of their own.
        /// </summary>
        public IReadOnlyList<String> Inbound    { get; }

        /// <summary>
        /// Whether the rights are a rights profile by its name.
        /// </summary>
        public Boolean               IsNamed
            => ProfileId is not null;

        /// <summary>
        /// Two lists of their own.
        /// </summary>
        public PeerRights(IEnumerable<String>  Outbound,
                          IEnumerable<String>  Inbound)
        {
            this.Outbound  = [.. Outbound];
            this.Inbound   = [.. Inbound];
        }

        /// <summary>
        /// The rights profile of the given id.
        /// </summary>
        public PeerRights(String ProfileId)
        {
            this.ProfileId  = ProfileId;
            this.Outbound   = [];
            this.Inbound    = [];
        }

        #region (static) TryParse(JSON, out Rights, out Error) / TryParse(JSON, DropRefused, out Rights, out Dropped, out Error)

        /// <summary>
        /// Rights as the API is given them: what the grammar of rights
        /// profiles refuses is refused.
        /// </summary>
        public static Boolean TryParse(JToken?                                    JSON,
                                       out PeerRights?                            Rights,
                                       [NotNullWhen(false)] out String?           Error)

            => TryParse(JSON, false, out Rights, out _, out Error);

        /// <summary>
        /// Rights as peers.json or the API says them: null, the id of a rights
        /// profile, or an "outbound" and an "inbound" list.
        /// </summary>
        /// <param name="JSON">What was written.</param>
        /// <param name="DropRefused">Whether an entry the grammar of rights profiles refuses is dropped - as it is when the file is read -, rather than refused.</param>
        /// <param name="Rights">The rights, or null for the preset of the role.</param>
        /// <param name="Dropped">What was dropped, as "outbound 'x'".</param>
        /// <param name="Error">Why the rights could not be read.</param>
        public static Boolean TryParse(JToken?                                    JSON,
                                       Boolean                                    DropRefused,
                                       out PeerRights?                            Rights,
                                       out IReadOnlyList<String>                  Dropped,
                                       [NotNullWhen(false)] out String?           Error)
        {

            Rights   = null;
            Dropped  = [];
            Error    = null;

            if (JSON is null || JSON.Type == JTokenType.Null)
                return true;

            if (JSON.Type == JTokenType.String)
            {

                var id = JSON.Value<String>()?.Trim();

                if (!Logins.RightsProfile.IsId(id))
                {
                    Error = $"'{JSON.Value<String>()}' can be no rights profile of a peer: a letter, then letters, digits, '-', '_' or '.', at most {Logins.RightsProfile.MaxIdLength} characters.";
                    return false;
                }

                Rights = new PeerRights(id!);
                return true;

            }

            if (JSON is not JObject rights)
            {
                Error = "The rights of a peer are null for the preset of its role, the id of a rights profile, or an object with an 'outbound' and an 'inbound' list.";
                return false;
            }

            var dropped = new List<String>();

            if (!TryParseList(rights["outbound"], "outbound", DropRefused, dropped, out var outbound, out Error) ||
                !TryParseList(rights["inbound"],  "inbound",  DropRefused, dropped, out var inbound,  out Error))
                return false;

            Rights   = new PeerRights(outbound, inbound);
            Dropped  = dropped;
            return true;

        }

        private static Boolean TryParseList(JToken?                           JSON,
                                            String                            Name,
                                            Boolean                           DropRefused,
                                            List<String>                      Dropped,
                                            out List<String>                  List,
                                            [NotNullWhen(false)] out String?  Error)
        {

            List  = [];
            Error = null;

            if (JSON is null || JSON.Type == JTokenType.Null)
                return true;

            if (JSON is not JArray array)
            {
                Error = $"The '{Name}' rights of a peer are a list of entries.";
                return false;
            }

            if (array.Count > MaxEntries)
            {
                Error = $"The '{Name}' rights of a peer have at most {MaxEntries} entries.";
                return false;
            }

            foreach (var item in array)
            {

                var name = item.Type == JTokenType.String ? item.Value<String>()?.Trim() : null;

                if (String.IsNullOrEmpty(name) || name.Length > MaxEntryLength || !Logins.RightsProfile.IsEntry(name))
                {

                    var said = item.ToString(Newtonsoft.Json.Formatting.None);

                    if (DropRefused)
                    {
                        Dropped.Add($"{Name} {said}");
                        continue;
                    }

                    Error = $"{said} can be no entry of the '{Name}' rights of a peer: \"*\", a permission as \"resource:operation\" with read, edit or run, the name of an action, or one with a qualifier, as \"SetChargingProfile:ChargingStationExternalConstraints\".";
                    return false;

                }

                if (!List.Contains(name))
                    List.Add(name);

            }

            return true;

        }

        #endregion

        #region ToJSON()

        /// <summary>
        /// The id of the rights profile, or the two lists.
        /// </summary>
        public JToken ToJSON()

            => ProfileId is not null
                   ? new JValue(ProfileId)
                   : new JObject(new JProperty("outbound", new JArray(Outbound)),
                                 new JProperty("inbound",  new JArray(Inbound)));

        #endregion

        #region (override) ToString()

        public override String ToString()

            => ProfileId is not null
                   ? $"the rights profile '{ProfileId}'"
                   : $"its own lists: asks {(Inbound.Count == 0 ? "nothing" : String.Join(", ", Inbound))}; is sent {(Outbound.Count == 0 ? "nothing" : String.Join(", ", Outbound))}";

        #endregion

    }


    /// <summary>
    /// A back end this station talks to: a CSMS, a Local Controller, a
    /// gateway, an energy manager, a service back end (section 11.3 of EVQI
    /// Transport).
    /// </summary>
    /// <remarks>
    /// A peer is reached by one or more endpoints, which are the connections
    /// written down here: tried in order, as alternatives to one another, the
    /// way OCPP's network profile slots are. The endpoints are kept by the
    /// store, under their own ids, so that everything that already names a
    /// connection - its state, its host key, its next hop - names it still.
    /// </remarks>
    public sealed class PeerEntry
    {

        #region Data

        public const Int32 MaxDescriptionLength  = ConnectionEntry.MaxDescriptionLength;
        public const Int32 MaxIdentityLength     = 128;

        private readonly List<String> endpointIds = [];

        #endregion

        #region Properties

        /// <summary>
        /// Local and stable; the id of the connection it was made from, where
        /// it was made from one.
        /// </summary>
        public String                 Id             { get; }

        public I18NString             Description    { get; internal set; }

        public PeerKind               Kind           { get; internal set; }

        public PeerRole               Role           { get; internal set; }

        /// <summary>
        /// Every endpoint of a peer speaks it.
        /// </summary>
        public OCPPVersion            OCPPVersion    { get; internal set; }

        /// <summary>
        /// The identity the station uses towards this peer; its own unless set.
        /// </summary>
        /// <remarks>
        /// Recorded; the connections still say what their URLs say.
        /// </remarks>
        public String?                Identity       { get; internal set; }

        /// <summary>
        /// Only a secondary has rights of its own; without them its role's
        /// preset applies.
        /// </summary>
        public PeerRights?            Rights         { get; internal set; }

        /// <summary>
        /// What the file named of its rights and the grammar of rights
        /// profiles refused, when it was read: dropped, and to be said.
        /// </summary>
        internal IReadOnlyList<String> DroppedRights { get; set; } = [];

        /// <summary>
        /// Whether the peer is activated: one that is not is kept, tested on
        /// demand, and not connected to - neither by itself nor on demand
        /// (section 3.1 of "CSMS Migration with EVQI Transport Extensions").
        /// A peer written via OCPP starts disabled; one written any other way
        /// is enabled.
        /// </summary>
        public Boolean                Enabled        { get; internal set; } = true;

        /// <summary>
        /// Whether the peer, as a successor, may take over by putting the
        /// primary on demand (section 11 of "CSMS Migration with EVQI Transport
        /// Extensions", decided 2026-12-05). Only the primary or the node itself
        /// changes it; true unless it was said otherwise.
        /// </summary>
        public Boolean                MayTakeOver    { get; internal set; } = true;

        /// <summary>
        /// How its connections follow the changes of what they were dialled through
        /// (white paper "DNS Push in Operation", section 6.1): what nobody said is the
        /// default of its kind - see <see cref="DNSChangeSettings.DefaultModeOf(PeerKind)"/>.
        /// </summary>
        public DNSChangeSettings      DNSChanges     { get; internal set; } = DNSChangeSettings.Defaults;

        public DateTimeOffset         CreatedAt      { get; }

        /// <summary>
        /// The ids of its endpoints, in the order they are tried.
        /// </summary>
        public IReadOnlyList<String>  EndpointIds    => endpointIds;

        #endregion

        #region Constructor(s)

        public PeerEntry(String          Id,
                         I18NString      Description,
                         PeerKind        Kind,
                         PeerRole        Role,
                         OCPPVersion     OCPPVersion,
                         DateTimeOffset  CreatedAt)
        {

            this.Id           = Id;
            this.Description  = Description;
            this.Kind         = Kind;
            this.Role         = Role;
            this.OCPPVersion  = OCPPVersion;
            this.CreatedAt    = CreatedAt;

        }

        #endregion


        #region (internal) Endpoints

        public void AddEndpoint(String Id, Int32? Position = null)
        {
            endpointIds.Remove(Id);
            endpointIds.Insert(Math.Clamp(Position ?? endpointIds.Count, 0, endpointIds.Count), Id);
        }

        public Boolean RemoveEndpoint(String Id)
            => endpointIds.Remove(Id);

        public PeerEntry Copy()
        {

            var copy = new PeerEntry(Id, Description, Kind, Role, OCPPVersion, CreatedAt) {
                           Identity  = Identity,
                           Rights    = Rights,
                           Enabled      = Enabled,
                           MayTakeOver  = MayTakeOver,
                           DNSChanges   = DNSChanges
                       };

            copy.endpointIds.AddRange(endpointIds);
            return copy;

        }

        #endregion


        #region (static) Kind and role as text

        public static Boolean TryParseKind(String? Text, out PeerKind Kind)
        {
            foreach (var kind in Enum.GetValues<PeerKind>())
                if (String.Equals(kind.ToString(), Text?.Trim(), StringComparison.OrdinalIgnoreCase))
                {
                    Kind = kind;
                    return true;
                }
            Kind = PeerKind.CSMS;
            return false;
        }

        public static Boolean TryParseRole(String? Text, out PeerRole Role)
        {
            foreach (var role in Enum.GetValues<PeerRole>())
                if (String.Equals(role.ToString(), Text?.Trim(), StringComparison.OrdinalIgnoreCase))
                {
                    Role = role;
                    return true;
                }
            Role = PeerRole.Service;
            return false;
        }

        /// <summary>
        /// What a connection of the given type is as a peer.
        /// </summary>
        public static PeerKind KindOf(ConnectionType Type)

            => Type switch {
                   ConnectionType.LocalController  => PeerKind.LocalController,
                   ConnectionType.EMSP        or
                   ConnectionType.CPO         or
                   ConnectionType.EnergyMeter or
                   ConnectionType.MeterReader or
                   ConnectionType.GridOperator or
                   ConnectionType.VEN         or
                   ConnectionType.PKI         or
                   ConnectionType.RegistrationAuthority
                                                   => PeerKind.Service,
                   _                               => PeerKind.CSMS
               };

        /// <summary>
        /// Whether a peer of this role is connected to by itself: every role but
        /// Service.
        /// </summary>
        public static Boolean IsConnectedByItself(PeerRole Role)
            => Role != PeerRole.Service;

        #endregion

        #region (static) TryParse(JSON, out Peer, out Endpoints, out Error)

        /// <summary>
        /// A peer from peers.json, and the JSON of its endpoints, each with the
        /// peer's OCPP version put in so that it reads as the connection it is.
        /// </summary>
        public static Boolean TryParse(JObject                                    JSON,
                                       [NotNullWhen(true)]  out PeerEntry?        Peer,
                                       out List<JObject>                          Endpoints,
                                       [NotNullWhen(false)] out String?           Error)
        {

            Peer       = null;
            Endpoints  = [];
            Error      = null;

            var id = JSON.Value<String>("id")?.Trim();

            if (String.IsNullOrEmpty(id))
            {
                Error = "A peer has no id.";
                return false;
            }

            if (!Descriptions.TryCheck(ConnectionEntry.DescriptionOf(JSON), MaxDescriptionLength, out var checkedDescription, out _))
            {
                Error = $"The description of peer '{id}' is longer than {MaxDescriptionLength} characters, in a language it is said in.";
                return false;
            }

            var description = checkedDescription ?? I18NString.Empty;

            if (!TryParseKind(JSON.Value<String>("kind"), out var kind))
            {
                Error = $"Peer '{id}' is of no kind known here: '{JSON.Value<String>("kind")}'.";
                return false;
            }

            if (!TryParseRole(JSON.Value<String>("role"), out var role))
            {
                Error = $"Peer '{id}' has no role known here: '{JSON.Value<String>("role")}'.";
                return false;
            }

            // What its endpoints carry, as a node writes it beside its OCPP
            // version: read for what it says of that version, where that is
            // not there - a file of a node that writes it no more.
            ProtocolVersion? protocol = null;

            if (JSON[ConnectionEntry.ProtocolKey] is JToken protocolJSON && protocolJSON.Type != JTokenType.Null)
            {

                if (protocolJSON.Type != JTokenType.String || !ProtocolVersion.TryParse(protocolJSON.Value<String>(), out var said))
                {
                    Error = $"Peer '{id}' carries no protocol known here: '{protocolJSON}'.";
                    return false;
                }

                protocol = said;

            }

            var versionText = JSON.Value<String>("ocppVersion") ??
                              (protocol is { Use: ConnectionUse.OCPP } ocpp ? ocpp.Version : null) ??
                              (protocol is not null ? ConnectionEntry.AsText(OCPPVersion.OCPP2_1) : null);

            if (!ConnectionEntry.TryParseVersion(versionText, out var version))
            {
                Error = $"Peer '{id}' speaks no OCPP version known here: '{JSON.Value<String>("ocppVersion")}'.";
                return false;
            }

            if (protocol is { Use: ConnectionUse.OCPP } ocppProtocol && ocppProtocol != (ProtocolVersion) version)
            {
                Error = $"Peer '{id}' carries {ocppProtocol.AsText()} as '{ConnectionEntry.ProtocolKey}' says, and {ConnectionEntry.AsText(version)} as 'ocppVersion' says.";
                return false;
            }

            // Read as written before rights were enforced: what the grammar
            // of rights profiles refuses is dropped, and said by the store.
            if (!PeerRights.TryParse(JSON["rights"], true, out var rights, out var dropped, out Error))
            {
                Error = $"The rights of peer '{id}': {Error}";
                return false;
            }

            if (!DNSChangeSettings.TryParse(JSON[DNSChangeSettings.Key], out var dnsChanges, out var wrongDNSChanges))
            {
                Error = $"Peer '{id}': {wrongDNSChanges}";
                return false;
            }

            var identity = JSON.Value<String>("identity")?.Trim();

            if (identity is not null && (identity.Length == 0 || identity.Length > MaxIdentityLength))
            {
                Error = $"The identity of peer '{id}' is empty or longer than {MaxIdentityLength} characters.";
                return false;
            }

            if (JSON["endpoints"] is not JArray endpoints || endpoints.Count == 0)
            {
                Error = $"Peer '{id}' has no endpoints.";
                return false;
            }

            foreach (var endpoint in endpoints)
            {

                if (endpoint is not JObject endpointJSON)
                {
                    Error = $"An endpoint of peer '{id}' is no object.";
                    return false;
                }

                var copy = (JObject) endpointJSON.DeepClone();
                copy["ocppVersion"] = ConnectionEntry.AsText(version);
                copy.Remove(ConnectionEntry.ProtocolKey);
                Endpoints.Add(copy);

            }

            Peer = new PeerEntry(id,
                                 description,
                                 kind,
                                 role,
                                 version,
                                 AuthenticationEntry.Written(JSON.Value<String>("createdAt"))) {
                       Identity       = identity,
                       Rights         = rights,
                       DroppedRights  = dropped,
                       Enabled        = JSON.Value<Boolean?>("enabled")     ?? true,
                       MayTakeOver    = JSON.Value<Boolean?>("mayTakeOver") ?? true,
                       DNSChanges     = dnsChanges
                   };

            return true;

        }

        #endregion

        #region ToJSON(Endpoints)

        /// <summary>
        /// The peer as peers.json holds it, with its endpoints in it; an
        /// endpoint leaves its OCPP version, and what it carries, to its peer.
        /// </summary>
        public JObject ToJSON(IEnumerable<ConnectionEntry> Endpoints)
        {

            var endpoints = Endpoints.ToArray();

            var json = new JObject(
                           new JProperty("id",           Id),
                           new JProperty("description",  Description.ToJSON()),
                           new JProperty("kind",         Kind.ToString()),
                           new JProperty("role",         Role.ToString()),
                           new JProperty(ConnectionEntry.ProtocolKey, ProtocolOf(endpoints).AsText()),
                           new JProperty("ocppVersion",  ConnectionEntry.AsText(OCPPVersion))
                       );

            if (Identity is not null)  json.Add(new JProperty("identity",  Identity));
            if (Rights   is not null)  json.Add(new JProperty("rights",    Rights.ToJSON()));

            // Only where it says something: a file of peers that are all
            // enabled reads as it did before there was a word for it.
            if (!Enabled)              json.Add(new JProperty("enabled",   false));
            if (!MayTakeOver)          json.Add(new JProperty("mayTakeOver", false));

            if (DNSChanges.ToJSON() is JObject dnsChanges)
                json.Add(new JProperty(DNSChangeSettings.Key, dnsChanges));

            json.Add(new JProperty("createdAt",  CreatedAt.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")));

            json.Add(new JProperty("endpoints",  new JArray(
                endpoints.Select(endpoint => {
                    var endpointJSON = endpoint.ToJSON();
                    endpointJSON.Remove("ocppVersion");
                    endpointJSON.Remove(ConnectionEntry.ProtocolKey);
                    endpointJSON.Remove("warnings");
                    return endpointJSON;
                }))));

            return json;

        }

        #endregion

        #region ToAPIJSON()

        /// <summary>
        /// The peer as the web interface is told of it: its endpoints by id,
        /// since the connections are listed beside it with their warnings.
        /// </summary>
        /// <param name="Endpoints">Its endpoints, for what they carry; none to say only its OCPP version.</param>
        public JObject ToAPIJSON(IEnumerable<ConnectionEntry>? Endpoints = null)
        {

            var json = new JObject(
                           new JProperty("id",           Id),
                           new JProperty("description",  Description.ToJSON()),
                           new JProperty("kind",         Kind.ToString()),
                           new JProperty("role",         Role.ToString())
                       );

            if (Endpoints is not null)
                json.Add(new JProperty(ConnectionEntry.ProtocolKey, ProtocolOf([.. Endpoints]).AsText()));

            json.Add(new JProperty("ocppVersion",  ConnectionEntry.AsText(OCPPVersion)));

            if (Identity is not null)  json.Add(new JProperty("identity",  Identity));
            if (Rights   is not null)  json.Add(new JProperty("rights",    Rights.ToJSON()));

            json.Add(new JProperty("enabled",    Enabled));
            json.Add(new JProperty("mayTakeOver", MayTakeOver));

            // What it says, and what it does where it says nothing.
            json.Add(new JProperty(DNSChangeSettings.Key,  DNSChanges.ToJSON() ?? new JObject()));
            json.Add(new JProperty("onDNSChangeDefault",   DNSChangeSettings.AsText(DNSChangeSettings.DefaultModeOf(Kind))));

            json.Add(new JProperty("createdAt",  CreatedAt.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")));
            json.Add(new JProperty("endpoints",  new JArray(endpointIds)));

            return json;

        }

        #endregion

        #region ProtocolOf(Endpoints)

        /// <summary>
        /// What a peer carries: what its first endpoint does - its endpoints are
        /// alternatives of one another -, and its OCPP version where it has none.
        /// </summary>
        /// <param name="Endpoints">Its endpoints, in their order.</param>
        public ProtocolVersion ProtocolOf(IReadOnlyList<ConnectionEntry> Endpoints)

            => Endpoints.Count > 0
                   ? Endpoints[0].Protocol
                   : OCPPVersion;

        #endregion

        #region (override) ToString()

        public override String ToString()

            => $"'{Description.FirstText()}' ({Id}): {Kind}, {Role}, {ConnectionEntry.AsText(OCPPVersion)}, {endpointIds.Count} endpoint(s)";

        #endregion

    }


    /// <summary>
    /// What became of connections.json when the peers were made of it: kept in
    /// peers.json, so that whoever looks later can read why a connection is
    /// the peer it is.
    /// </summary>
    public sealed class PeerMigration
    {

        public DateTimeOffset         At     { get; }
        public IReadOnlyList<String>  Notes  { get; }

        public PeerMigration(DateTimeOffset       At,
                             IEnumerable<String>  Notes)
        {
            this.At     = At;
            this.Notes  = [.. Notes];
        }

        public static PeerMigration? TryParse(JToken? JSON)

            => JSON is JObject migration
                   ? new PeerMigration(AuthenticationEntry.Written(migration.Value<String>("at")),
                                       (migration["notes"] as JArray)?.Select(note => note.Value<String>() ?? "") ?? [])
                   : null;

        public JObject ToJSON()

            => new (new JProperty("at",     At.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")),
                    new JProperty("from",   ConnectionStore.ConnectionsFileName),
                    new JProperty("notes",  new JArray(Notes)));

    }

}
