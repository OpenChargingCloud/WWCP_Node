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

using org.GraphDefined.Vanaheimr.Illias;

using cloud.charging.open.protocols.WWCP.Node.Logging;
using cloud.charging.open.protocols.WWCP.Node.Logins;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Connections
{

    /// <summary>
    /// The rights of peers (section 3.6 of Node-Connections-Concept.md): the
    /// rights profiles of peers.json, and what each peer may ask of this node
    /// and is sent by it - the preset of its role, a profile by its name, or
    /// lists of its own.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The profiles of peers are kept in peers.json, beside the peers, and not
    /// in the file of the logins of a port: a node may dial a protocol it has
    /// no port of, and a peer belongs to no port. What a protocol brings for
    /// its peers is written there once, as the logins' presets are, and is
    /// the node's from then on; "full" is always there, and is everything.
    /// </para>
    /// <para>
    /// The store keeps the file and resolves the rights; what a protocol
    /// refuses - a right that is the primary's alone, given to a secondary,
    /// or a variant of an action it does not know - is asked of the node,
    /// through <see cref="CheckPeerRights"/>.
    /// </para>
    /// </remarks>
    public sealed partial class ConnectionStore
    {

        #region Data

        /// <summary>
        /// The id of the profile of a peer's own lists, as its effective rights
        /// say it.
        /// </summary>
        public const String OwnRightsId = "own";

        /// <summary>
        /// What the preset of the role of a peer is called: "peer.", and the
        /// role as it is written in JSON - "peer.energyManager".
        /// </summary>
        public const String PresetPrefix = "peer.";

        private readonly Dictionary<(ConnectionUse Protocol, String Id), RightsProfile>  peerProfiles        = [];
        private readonly HashSet<String>                                                 peerPresetsWritten  = new (StringComparer.Ordinal);
        private          Dictionary<String, RightsProfile>                               rightsAsLastSaid    = [];

        #endregion

        #region Events and checks

        /// <summary>
        /// What the protocol of a peer refuses of its rights, before they are
        /// saved: given the peer as it would be, the protocol of its endpoints
        /// and the rights profile it would have, why not - or null. Set by the
        /// node, which knows its protocols; nothing is refused without it.
        /// </summary>
        public Func<PeerEntry, ConnectionUse, RightsProfile, String?>? CheckPeerRights { get; set; }

        /// <summary>
        /// The rights of a peer changed and were saved: the peer, what it had
        /// and what it has now. In force from its next message on; told
        /// outside the lock, so that whoever follows may ask again.
        /// </summary>
        public event Action<PeerEntry, RightsProfile, RightsProfile>? OnPeerRightsChanged;

        #endregion


        #region (static) PresetIdOf(Role)

        /// <summary>
        /// The id of the preset of the given role: "peer.successor" - or null
        /// for Custom, which has none.
        /// </summary>
        public static String? PresetIdOf(PeerRole Role)
        {

            if (Role == PeerRole.Custom)
                return null;

            var name = Role.ToString();

            return $"{PresetPrefix}{Char.ToLowerInvariant(name[0])}{name[1..]}";

        }

        #endregion

        #region PeerRightsProfiles / GetPeerRightsProfile(Protocol, Id)

        /// <summary>
        /// The rights profiles of peers, of every protocol - but "full", which
        /// every protocol has.
        /// </summary>
        public IReadOnlyList<RightsProfile> PeerRightsProfiles
        {
            get
            {
                lock (updateLock)
                    return [.. peerProfiles.Values.OrderBy(profile => profile.Protocol).
                                                   ThenBy (profile => profile.Id, StringComparer.Ordinal)];
            }
        }

        /// <summary>
        /// The rights profile of peers of the given protocol and id - "full"
        /// for every protocol -, or null where there is none of that name.
        /// </summary>
        public RightsProfile? GetPeerRightsProfile(ConnectionUse  Protocol,
                                                   String         Id)
        {

            if (Id == RightsProfile.FullId)
                return RightsProfile.Full(Protocol);

            lock (updateLock)
                return peerProfiles.GetValueOrDefault((Protocol, Id));

        }

        #endregion

        #region PeerProfileOf(Peer) / (private) PeerProfileOfUnlocked(Peer, Role = null, Rights = null)

        /// <summary>
        /// The rights profile the given peer is held to, both ways: "full" for
        /// the primary; the profile its rights name; one of its own lists,
        /// called "own"; or, without rights, the preset of its role.
        /// </summary>
        /// <remarks>
        /// A peer of a protocol that brought no preset of its role, and has no
        /// rights of its own, has "full", as before rights were enforced. One
        /// whose rights name a profile that is not there - a hand edited the
        /// file -, or whose role is Custom without rights, has nothing.
        /// </remarks>
        public RightsProfile PeerProfileOf(PeerEntry Peer)
        {
            lock (updateLock)
                return PeerProfileOfUnlocked(Peer);
        }

        /// <summary>
        /// Called under the lock.
        /// </summary>
        private RightsProfile PeerProfileOfUnlocked(PeerEntry Peer)

            => ProfileOfUnlocked(UseOfUnlocked(Peer), Peer.Role, Peer.Rights);

        /// <summary>
        /// Called under the lock.
        /// </summary>
        private RightsProfile ProfileOfUnlocked(ConnectionUse  Use,
                                                PeerRole       Role,
                                                PeerRights?    Rights)
        {

            if (Role == PeerRole.Primary)
                return RightsProfile.Full(Use);

            if (Rights is { ProfileId: String id })
                return id == RightsProfile.FullId
                           ? RightsProfile.Full(Use)
                           : peerProfiles.GetValueOrDefault((Use, id)) ?? Nothing(Use, id);

            if (Rights is not null)
                return new RightsProfile(OwnRightsId, "Own", Use, Rights.Inbound, Rights.Outbound);

            if (PresetIdOf(Role) is not String preset)
                return Nothing(Use, OwnRightsId);

            return peerProfiles.GetValueOrDefault((Use, preset)) ??
                   (peerPresetsWritten.Contains($"{Use}/{preset}")
                        ? Nothing(Use, preset)
                        : RightsProfile.Full(Use));

        }

        private static RightsProfile Nothing(ConnectionUse Use, String Id)
            => new (Id, Id, Use, [], []);

        #endregion

        #region (private) WhyRefusedUnlocked(Peer, Role, Rights)

        /// <summary>
        /// Why the given peer may not have the given role and rights - or null.
        /// Called under the lock.
        /// </summary>
        private String? WhyRefusedUnlocked(PeerEntry    Peer,
                                           PeerRole     Role,
                                           PeerRights?  Rights)
        {

            if (Role == PeerRole.Primary)
                return null;

            var use = UseOfUnlocked(Peer);

            if (Role == PeerRole.Custom && Rights is null)
                return $"A Custom peer has no preset: give '{Peer.Description.FirstText()}' rights of its own, or the name of a rights profile.";

            if (Rights is { ProfileId: String id } && id != RightsProfile.FullId && !peerProfiles.ContainsKey((use, id)))
                return $"There is no rights profile '{id}' of {use} for peers.";

            if (Rights is null &&
                PresetIdOf(Role) is String preset &&
                peerPresetsWritten.Contains($"{use}/{preset}") &&
                !peerProfiles.ContainsKey((use, preset)))
            {
                return $"The preset '{preset}' of {use}, which {Role.WithArticle()} without rights of its own has, was removed. Give '{Peer.Description.FirstText()}' rights of its own, or the name of a rights profile.";
            }

            if (CheckPeerRights is null)
                return null;

            var asItWouldBe = Peer.Copy();
            asItWouldBe.Role    = Role;
            asItWouldBe.Rights  = Rights;

            return CheckPeerRights(asItWouldBe, use, ProfileOfUnlocked(use, Role, Rights));

        }

        #endregion

        #region WritePeerPresets(Presets)

        /// <summary>
        /// Write what a protocol brings for its peers into peers.json, where it
        /// was never written before: from then on the node's, to change or to
        /// remove.
        /// </summary>
        /// <remarks>
        /// A preset written before, by an earlier version of the protocol, and
        /// still as it was written then - one of <see cref="RightsProfile.Replaces"/> -
        /// is brought up to what the protocol brings now: nobody changed it, so
        /// nobody chose it. Its name and description stay. One that was changed,
        /// or removed, stays so.
        /// </remarks>
        /// <param name="Presets">The rights profiles a protocol brings for its peers.</param>
        /// <returns>Why the file could not be written, or null.</returns>
        public String? WritePeerPresets(IEnumerable<RightsProfile> Presets)
        {

            var added    = new List<RightsProfile>();
            var updated  = new List<RightsProfile>();

            lock (updateLock)
            {

                var written = false;

                foreach (var preset in Presets)
                {

                    if (preset.IsFull)
                        continue;

                    if (!peerPresetsWritten.Add($"{preset.Protocol}/{preset.Id}"))
                    {

                        if (peerProfiles.TryGetValue((preset.Protocol, preset.Id), out var stored) &&
                            !RightsProfile.SameEntries(stored, preset.Inbound, preset.Outbound) &&
                            preset.Replaces.Any(earlier => RightsProfile.SameEntries(stored, earlier.Inbound, earlier.Outbound)))
                        {
                            peerProfiles[(preset.Protocol, preset.Id)] = stored with { Inbound = preset.Inbound, Outbound = preset.Outbound };
                            updated.Add(preset);
                            written = true;
                        }

                        continue;

                    }

                    written = true;

                    if (peerProfiles.TryAdd((preset.Protocol, preset.Id), preset))
                        added.Add(preset);

                }

                if (!written)
                    return null;

                if (!TrySaveConnections(out var error))
                    return error;

            }

            if (added.Count > 0)
                Notice(LogLevel.Info, $"The rights profiles of peers {String.Join(", ", added.Select(profile => $"'{profile.Id}' of {profile.Protocol}"))} were written, as their protocols bring them.");

            if (updated.Count > 0)
                Notice(LogLevel.Notice, $"The rights profiles of peers {String.Join(", ", updated.Select(profile => $"'{profile.Id}' of {profile.Protocol}"))} were brought up to what their protocols bring now: they were as an earlier version wrote them, unchanged.");

            return null;

        }

        #endregion

        #region TryAddOrUpdatePeerRightsProfile(Profile, out Error [, out NotSaved])

        /// <summary>
        /// Make a rights profile of peers, or change one: the peers of it are
        /// held to what it says from their next message on.
        /// </summary>
        /// <remarks>
        /// Refused where it would give a peer of it what its protocol refuses a
        /// secondary - an action that is the primary's alone -, naming the peer.
        /// </remarks>
        public Boolean TryAddOrUpdatePeerRightsProfile(RightsProfile                     Profile,
                                                       [NotNullWhen(false)] out String?  Error)

            => TryAddOrUpdatePeerRightsProfile(Profile, out Error, out _);

        public Boolean TryAddOrUpdatePeerRightsProfile(RightsProfile                     Profile,
                                                       [NotNullWhen(false)] out String?  Error,
                                                       out Boolean                       NotSaved)
        {

            Error     = null;
            NotSaved  = false;

            if (Profile.IsFull)
            {
                Error = $"'{RightsProfile.FullId}' is the rights profile of everything, which every protocol has, and is not changed.";
                return false;
            }

            if (Profile.Id == OwnRightsId)
            {
                Error = $"'{OwnRightsId}' is what the rights of a peer of its own lists are called, and no profile.";
                return false;
            }

            lock (updateLock)
            {

                var key       = (Profile.Protocol, Profile.Id);
                var existing  = peerProfiles.GetValueOrDefault(key);

                if (existing is null && peerProfiles.Count >= RightsProfile.MaxProfiles)
                {
                    Error = $"At most {RightsProfile.MaxProfiles} rights profiles of peers may be listed here.";
                    return false;
                }

                peerProfiles[key] = Profile;

                foreach (var peer in OrderedPeers().Where(peer => UseOfUnlocked(peer) == Profile.Protocol &&
                                                                  PeerProfileOfUnlocked(peer).Id == Profile.Id))
                {
                    if (WhyRefusedUnlocked(peer, peer.Role, peer.Rights) is String refused)
                    {
                        Error = $"Peer {peer.Id} '{peer.Description.FirstText()}' has the rights profile '{Profile.Id}': {refused}";
                        break;
                    }
                }

                if (Error is null && !TrySaveConnections(out Error))
                    NotSaved = true;

                if (Error is not null)
                {

                    if (existing is not null)
                        peerProfiles[key] = existing;
                    else
                        peerProfiles.Remove(key);

                    return false;

                }

                Notice(LogLevel.Notice,
                       existing is null
                           ? $"The rights profile of peers '{Profile.Id}' of {Profile.Protocol} was added: {Profile}."
                           : $"The rights profile of peers '{Profile.Id}' of {Profile.Protocol} was changed: {Profile}.");

                return true;

            }

        }

        #endregion

        #region TryRemovePeerRightsProfile(Protocol, Id, out Error [, out NotSaved])

        /// <summary>
        /// Forget a rights profile of peers no peer has.
        /// </summary>
        /// <remarks>
        /// One that a peer has stays - by its name, or as the preset of its role:
        /// a peer whose profile went missing would have nothing, a quiet
        /// narrowing. Whoever wants it gone gives its peers another first.
        /// </remarks>
        public Boolean TryRemovePeerRightsProfile(ConnectionUse                     Protocol,
                                                  String                            Id,
                                                  [NotNullWhen(false)] out String?  Error)

            => TryRemovePeerRightsProfile(Protocol, Id, out Error, out _);

        public Boolean TryRemovePeerRightsProfile(ConnectionUse                     Protocol,
                                                  String                            Id,
                                                  [NotNullWhen(false)] out String?  Error,
                                                  out Boolean                       NotSaved)
        {

            Error     = null;
            NotSaved  = false;

            lock (updateLock)
            {

                if (!peerProfiles.TryGetValue((Protocol, Id), out var profile))
                {
                    Error = Id == RightsProfile.FullId
                                ? $"'{RightsProfile.FullId}' is the rights profile of everything, which every protocol has."
                                : $"There is no rights profile of peers '{Id}' of {Protocol}.";
                    return false;
                }

                var haveIt = OrderedPeers().Where(peer => UseOfUnlocked(peer) == Protocol &&
                                                          peer.Role != PeerRole.Primary &&
                                                          (peer.Rights?.ProfileId == Id ||
                                                           (peer.Rights is null && PresetIdOf(peer.Role) == Id))).
                                            Select(peer => $"peer {peer.Id} '{peer.Description.FirstText()}'").
                                            ToArray();

                if (haveIt.Length > 0)
                {
                    Error = $"The rights profile of peers '{Id}' of {Protocol} is had by {String.Join(", ", haveIt.Take(5))}{(haveIt.Length > 5 ? $" and {haveIt.Length - 5} more" : "")}: give them another first.";
                    return false;
                }

                peerProfiles.Remove((Protocol, Id));

                if (!TrySaveConnections(out Error))
                {
                    NotSaved = true;
                    peerProfiles[(Protocol, Id)] = profile;
                    return false;
                }

                Notice(LogLevel.Notice, $"The rights profile of peers '{Id}' of {Protocol} was removed.");

                return true;

            }

        }

        #endregion


        #region (private) ReadPeerProfiles(File) / PeerProfilesJSON(JSON)

        /// <summary>
        /// The rights profiles of peers.json, and which presets were written
        /// into it. Called under the lock.
        /// </summary>
        private void ReadPeerProfiles(JObject File)
        {

            if (File["rightsProfiles"] is JArray profiles)
            {
                foreach (var json in profiles)
                {

                    if (json is not JObject profileJSON)
                    {
                        Notice(LogLevel.Warning, "A rights profile of peers is no object, and is ignored.");
                        continue;
                    }

                    if (!RightsProfile.TryParse(profileJSON, out var profile, out var problem))
                    {
                        Notice(LogLevel.Warning, $"A rights profile of peers could not be read and is ignored: {problem}");
                        continue;
                    }

                    if (profile.IsFull || profile.Id == OwnRightsId)
                    {
                        Notice(LogLevel.Warning, $"'{profile.Id}' can be no rights profile of peers written in {PeersFileName}, and is ignored.");
                        continue;
                    }

                    if (!peerProfiles.TryAdd((profile.Protocol, profile.Id), profile))
                        Notice(LogLevel.Warning, $"The rights profile of peers '{profile.Id}' of {profile.Protocol} is written down twice; the second one is ignored.");

                }
            }

            if (File["presetsWritten"] is JArray written)
                foreach (var token in written)
                    if (token.Type == JTokenType.String)
                        peerPresetsWritten.Add(token.Value<String>()!);

        }

        /// <summary>
        /// The rights profiles of peers, into the given peers.json. Called under
        /// the lock.
        /// </summary>
        private void PeerProfilesJSON(JObject JSON)
        {

            if (peerProfiles.Count > 0)
                JSON.Add(new JProperty("rightsProfiles", new JArray(
                             peerProfiles.Values.OrderBy(profile => profile.Protocol).
                                                 ThenBy (profile => profile.Id, StringComparer.Ordinal).
                                                 Select (profile => profile.ToJSON()))));

            if (peerPresetsWritten.Count > 0)
                JSON.Add(new JProperty("presetsWritten", new JArray(peerPresetsWritten.Order(StringComparer.Ordinal))));

        }

        #endregion

        #region (private) TellRightsChanges(Raise)

        /// <summary>
        /// The rights of every peer as they are now, against those last said:
        /// whose changed is told (<see cref="OnPeerRightsChanged"/>), where
        /// asked to. Called under the lock, after the peers were saved or read.
        /// </summary>
        private void TellRightsChanges(Boolean Raise)
        {

            var now      = peers.Values.ToDictionary(peer => peer.Id, PeerProfileOfUnlocked);
            var changed  = new List<(PeerEntry Peer, RightsProfile Before, RightsProfile After)>();

            if (Raise)
                foreach (var (id, after) in now)
                    if (rightsAsLastSaid.TryGetValue(id, out var before) && !SameRights(before, after))
                        changed.Add((peers[id].Copy(), before, after));

            rightsAsLastSaid = now;

            foreach (var (peer, before, after) in changed)
                Notice(LogLevel.Notice, $"The rights of peer {peer.Id} '{peer.Description.FirstText()}' are those of '{after.Id}' now, from its next message on; they were those of '{before.Id}'.");

            if (changed.Count > 0 && OnPeerRightsChanged is Action<PeerEntry, RightsProfile, RightsProfile> told)
                Task.Run(() => {
                    foreach (var (peer, before, after) in changed)
                        told(peer, before, after);
                });

        }

        private static Boolean SameRights(RightsProfile A, RightsProfile B)

            => A.Id       == B.Id       &&
               A.Protocol == B.Protocol &&
               A.Inbound. SequenceEqual(B.Inbound,  StringComparer.Ordinal) &&
               A.Outbound.SequenceEqual(B.Outbound, StringComparer.Ordinal) &&
               (A.ResolveDNS?.SameAs(B.ResolveDNS) ?? B.ResolveDNS is null);

        #endregion

    }

}
