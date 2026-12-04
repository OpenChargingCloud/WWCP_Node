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

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.Messaging;

using cloud.charging.open.protocols.WWCP.SSH;
using cloud.charging.open.protocols.WWCP.WebSockets;
using cloud.charging.open.protocols.WWCP.NetworkingNode;
using cloud.charging.open.protocols.WWCP.Node.Logins;
using cloud.charging.open.protocols.WWCP.Node.Serving;
using cloud.charging.open.protocols.WWCP.Node.Connections;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// What a peer may do (section 3.6 of Node-Connections-Concept.md): what
    /// it may ask of this node and what it is sent, by the rights profile it
    /// is held to - the preset of its role, a profile by its name, or lists of
    /// its own -, after what is the primary's alone.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Asked by the protocol, which knows what a message is - OCPP in the
    /// gates of its connections - through the same
    /// <see cref="WhyMayNotHandle"/> as for logins; and before a message is
    /// put in the queue of a peer, through <see cref="WhyMayNotSend"/>, so that
    /// a queue only ever holds what its peer may have.
    /// </para>
    /// <para>
    /// For a peer that is not the primary, in this order: what the protocol
    /// says is the primary's alone (<see cref="ConnectingProtocol.WhyPrimaryOnly"/>),
    /// asked of what it asks of this node; then its rights profile, read with
    /// the protocol's catalogue (<see cref="ConnectingProtocol.Actions"/>);
    /// then the condition of the catalogue's entry. The primary has every
    /// right. The role of the connection and of the signer stay where they
    /// are checked, in the protocol.
    /// </para>
    /// </remarks>
    public partial class WWCPNode
    {

        #region ConnectionKey

        /// <summary>
        /// What a connection this node dialled carries: the id of the endpoint
        /// it was dialled for - as one let in carries it under
        /// <see cref="InboundConnectionKey"/>.
        /// </summary>
        public const String ConnectionKey = "connection";

        #endregion

        #region OnPeerRightsChanged

        /// <summary>
        /// The rights of a peer changed and were saved: the peer, what it had
        /// and what it has now. In force from its next message on: the
        /// protocol that keeps a queue for the peer takes out of it what the
        /// peer may no longer have, and says what it dropped.
        /// </summary>
        public event Action<PeerEntry, RightsProfile, RightsProfile>? OnPeerRightsChanged;

        /// <summary>
        /// Whether the rights of peers are in use: once this node has its
        /// connection store - see <see cref="UsePeerRights"/>.
        /// </summary>
        private volatile Boolean peerRightsUsed;

        #endregion


        #region EndpointIdOf(Connection) / PeerOf(Connection)

        /// <summary>
        /// The id of the endpoint of a peer the given connection is: one let
        /// in as an inbound connection, or one this node dialled - or null, for
        /// a connection of neither, as one of a login.
        /// </summary>
        /// <param name="Connection">A connection of a networking node of this node.</param>
        public String? EndpointIdOf(IMessageConnection? Connection)
        {

            if (Connection is null)
                return null;

            if (Connection.TryGetCustomData(InboundConnectionKey) is String inbound)
                return inbound;

            if (Connection.TryGetCustomData(ConnectionKey) is String dialled)
                return dialled;

            // Dialled before the key could be set, or over a connection made
            // anew by its client: found by the client it belongs to.
            if (Connection.Role != ConnectionRole.Client ||
                Connection.WWCPClientOf() is not IWWCPClient client)
                return null;

            String? id;

            lock (livePeers)
                id = livePeers.Values.FirstOrDefault(live => !live.LetGo && ReferenceEquals(live.Client, client))?.Connection.Id;

            if (id is not null)
                Connection.TryAddCustomData(ConnectionKey, id);

            return id;

        }

        /// <summary>
        /// The peer the given connection is an endpoint of - or null, for a
        /// connection of no peer, as one of a login.
        /// </summary>
        /// <param name="Connection">A connection of a networking node of this node.</param>
        public PeerEntry? PeerOf(IMessageConnection? Connection)

            => peerRightsUsed && EndpointIdOf(Connection) is String id
                   ? Connections.PeerOf(id)
                   : null;

        #endregion

        #region (protected) MarkDialled(Connection, Client)

        /// <summary>
        /// Write onto the connection the given client made the id of the
        /// endpoint it was made for, where it has one by now.
        /// </summary>
        protected static void MarkDialled(ConnectionEntry  Connection,
                                          Object?          Client)
        {

            var connection = Client switch {
                                 WWCPWebSocketClient webSocketClient  => webSocketClient.WebSocketClientConnection as IMessageConnection,
                                 WWCPSshClient       sshClient        => sshClient.MessageClient.Connection,
                                 _                                    => null
                             };

            connection?.TryAddCustomData(ConnectionKey, Connection.Id);

        }

        #endregion

        #region PeerProfileOf(Peer)

        /// <summary>
        /// The rights profile the given peer is held to, both ways - see
        /// <see cref="ConnectionStore.PeerProfileOf"/>.
        /// </summary>
        public RightsProfile PeerProfileOf(PeerEntry Peer)

            => Connections.PeerProfileOf(Peer);

        #endregion

        #region WhyMayNotSend(Peer, Protocol, Action, Payload) / MaySend(...)

        /// <summary>
        /// Why the given message may not be sent to the given peer - asked
        /// before it is put in that peer's queue -, or null where it may. Every
        /// refusal is said in the log.
        /// </summary>
        /// <param name="Peer">The peer.</param>
        /// <param name="Protocol">The protocol.</param>
        /// <param name="Action">The action, as on the wire.</param>
        /// <param name="Payload">What it carries, where it is JSON; null otherwise.</param>
        public String? WhyMayNotSend(PeerEntry      Peer,
                                     ConnectionUse  Protocol,
                                     String         Action,
                                     JObject?       Payload)

            => WhyPeerMayNot(Peer, null, Protocol, Action, Payload, MessageDirection.Out);

        /// <summary>
        /// Whether the given message may be sent to the given peer - see
        /// <see cref="WhyMayNotSend"/>.
        /// </summary>
        public Boolean MaySend(PeerEntry      Peer,
                               ConnectionUse  Protocol,
                               String         Action,
                               JObject?       Payload)

            => WhyMayNotSend(Peer, Protocol, Action, Payload) is null;

        #endregion

        #region (private) WhyPeerMayNot(Peer, EndpointId, Protocol, Action, Payload, Direction)

        private String? WhyPeerMayNot(PeerEntry         Peer,
                                      String?           EndpointId,
                                      ConnectionUse     Protocol,
                                      String            Action,
                                      JObject?          Payload,
                                      MessageDirection  Direction)
        {

            if (Peer.Role == PeerRole.Primary)
                return null;

            var connecting  = ConnectingOf(Protocol);
            var who         = $"peer {Peer.Id} '{Peer.Description.FirstText()}', {Peer.Role.WithArticle()},";

            var why         = Direction == MessageDirection.In &&
                              connecting.WhyPrimaryOnly(Action, Payload) is String primaryOnly

                                  ? $"{who} is no primary, and {primaryOnly.TrimEnd('.')}"

                                  : PeerProfileOf(Peer).WhyNot(connecting.Actions,
                                                               Action,
                                                               Payload,
                                                               Direction,
                                                               EndpointId,
                                                               Peer.Id) is String notAllowed
                                        ? $"{who} - {notAllowed}"
                                        : null;

            if (why is not null)
                Log.Warning(Direction == MessageDirection.In
                                ? $"{Action} over {Protocol} was refused: {why}."
                                : $"{Action} over {Protocol} was not sent: {why}.",
                            [ Protocol.ToString().ToLowerInvariant(), "peers", "rights" ]);

            return why;

        }

        #endregion


        #region (private) CheckPeerRights(Peer, Protocol, Profile)

        /// <summary>
        /// What the protocol of a peer refuses of the rights profile it would
        /// have, before it is saved (section 3.6.7, point 6, of
        /// Node-Connections-Concept.md): an entry its catalogue does not know -
        /// a variant of an action -, and for a secondary an action that is the
        /// primary's alone, named or covered by a permission. "*" is read as
        /// everything but the primary's.
        /// </summary>
        private String? CheckPeerRights(PeerEntry      Peer,
                                        ConnectionUse  Protocol,
                                        RightsProfile  Profile)
        {

            var connecting = ConnectingOf(Protocol);

            if (Profile.WhyNotKnownTo(connecting.Actions) is String unknown)
                return $"{Char.ToUpperInvariant(unknown[0])}{unknown[1..]}.";

            if (Peer.Role == PeerRole.Primary)
                return null;

            if (PrimaryOnlyOf(Profile, connecting).FirstOrDefault(found => found.By != RightsProfile.Everything) is (String action, String by))
                return by == action
                           ? $"{action} is the primary's alone, and the rights profile '{Profile.Id}' names it for what peer {Peer.Id} '{Peer.Description.FirstText()}', {Peer.Role.WithArticle()}, may ask."
                           : $"{action} is the primary's alone, and '{by}' of the rights profile '{Profile.Id}' covers it for what peer {Peer.Id} '{Peer.Description.FirstText()}', {Peer.Role.WithArticle()}, may ask.";

            return null;

        }

        /// <summary>
        /// The actions only the primary asks that the given profile would
        /// allow - with the entry that would allow each: "*", its name, its
        /// name with a qualifier, or a permission that covers what it needs.
        /// </summary>
        private static IEnumerable<(String Action, String By)> PrimaryOnlyOf(RightsProfile       Profile,
                                                                             ConnectingProtocol  Connecting)
        {

            foreach (var action in Connecting.PrimaryOnlyActions.Order(StringComparer.Ordinal))
            {

                var by = Profile.Inbound.FirstOrDefault(entry => entry == action || entry.StartsWith($"{action}:", StringComparison.Ordinal));

                if (by is null)
                    foreach (var needs in Connecting.Actions?.Where(permission => permission.Action == action && permission.Permissions.Count > 0) ?? [])
                        if (Profile.Inbound.FirstOrDefault(entry => SignerPermissions.IsPermission(entry) &&
                                                                    needs.Permissions.All(permission => SignerPermissions.Covers(entry, permission))) is String covering)
                        {
                            by = covering;
                            break;
                        }

                if (by is null && Profile.Inbound.Contains(RightsProfile.Everything, StringComparer.Ordinal))
                    by = RightsProfile.Everything;

                if (by is not null)
                    yield return (action, by);

            }

        }

        #endregion

        #region EffectiveRightsJSON(Peer)

        /// <summary>
        /// What the given peer may do, as the API shows it beside its rights as
        /// they are written: the profile it is held to - its id, "own" for
        /// lists of its own -, both lists, and what the rule of the primary
        /// takes away from a secondary.
        /// </summary>
        public JObject EffectiveRightsJSON(PeerEntry Peer)
        {

            var profile     = PeerProfileOf(Peer);
            var connecting  = ConnectingOf(Connections.UseOf(Peer));

            return new JObject(
                       new JProperty("profile",      profile.Id),
                       new JProperty("inbound",      new JArray(profile.Inbound)),
                       new JProperty("outbound",     new JArray(profile.Outbound)),
                       new JProperty("primaryOnly",  new JArray(
                           Peer.Role == PeerRole.Primary
                               ? []
                               : PrimaryOnlyOf(profile, connecting).Select(found => found.Action)))
                   );

        }

        #endregion


        #region (protected) UsePeerRights()

        /// <summary>
        /// The rights of peers, once this node has its connection store: what
        /// is refused when saved, what is told when they change, and the
        /// presets of every protocol it was given so far. Once: called by
        /// UseConnections, and by a node that builds its connection store
        /// itself - a charging station, a local controller - right after it
        /// built it; until then no connection is a peer's.
        /// </summary>
        protected void UsePeerRights()
        {

            if (Connections is null || peerRightsUsed)
                return;

            peerRightsUsed = true;

            Connections.CheckPeerRights      = CheckPeerRights;
            Connections.OnPeerRightsChanged += (peer, before, after) => OnPeerRightsChanged?.Invoke(peer, before, after);

            foreach (var connecting in connectings.Values)
                WritePeerPresetsOf(connecting);

        }

        /// <summary>
        /// What the given protocol brings for its peers, written into peers.json
        /// once - where this node has its connection store.
        /// </summary>
        private void WritePeerPresetsOf(ConnectingProtocol Connecting)
        {

            if (!peerRightsUsed || Connecting.PeerPresets.Count == 0)
                return;

            if (Connections.WritePeerPresets(Connecting.PeerPresets) is String notWritten)
                Log.Warning($"The rights profiles of peers {String.Join(", ", Connecting.PeerPresets.Select(profile => $"'{profile.Id}'"))} could not be written: {notWritten}",
                            "connections", "peers", "rights");

        }

        #endregion

    }

}
