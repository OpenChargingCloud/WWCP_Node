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

using System.Collections.Concurrent;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

using cloud.charging.open.protocols.WWCP.SSH;
using cloud.charging.open.protocols.WWCP.WebSockets;
using cloud.charging.open.protocols.WWCP.NetworkingNode;
using cloud.charging.open.protocols.WWCP.Node.Connections;
using cloud.charging.open.protocols.WWCP.Node.Configuration;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// What a connection to a peer was dialled through, and what became of the changes of
    /// it (white paper "DNS Push in Operation", sections 3 and 6.1).
    /// </summary>
    /// <param name="ConnectionId">The id of the endpoint it is made to.</param>
    /// <param name="PeerId">The peer it belongs to.</param>
    /// <param name="Mode">What it does on a change: what its peer says, or the default of its kind.</param>
    /// <param name="DialledThrough">The chain of its last dial - the name, then the address it connected to -, comma separated; null where it follows no name.</param>
    /// <param name="Current">False while a change concerns it: its address or all of its name's addresses are gone.</param>
    /// <param name="MoveAt">When it moves, where a move is pending.</param>
    /// <param name="Pending">Why it moves, where a move is pending.</param>
    /// <param name="MovesInTheLastHour">How often it moved within the last hour.</param>
    /// <param name="LastMoveAt">When it moved last, if it did.</param>
    public sealed record DNSChangeStatus(String           ConnectionId,
                                         String           PeerId,
                                         OnDNSChange      Mode,
                                         String?          DialledThrough,
                                         Boolean          Current,
                                         DateTimeOffset?  MoveAt,
                                         String?          Pending,
                                         Int32            MovesInTheLastHour,
                                         DateTimeOffset?  LastMoveAt)
    {

        /// <summary>
        /// As the Connections page reads it.
        /// </summary>
        public JObject ToJSON()
        {

            var json = new JObject(
                           new JProperty("onDNSChange",         DNSChangeSettings.AsText(Mode)),
                           new JProperty("current",             Current),
                           new JProperty("movesInTheLastHour",  MovesInTheLastHour)
                       );

            if (DialledThrough is not null)
                json.Add(new JProperty("dialledThrough",  DialledThrough));

            if (MoveAt.HasValue)
                json.Add(new JProperty("moveAt",          MoveAt.Value.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")));

            if (Pending is not null)
                json.Add(new JProperty("pending",         Pending));

            if (LastMoveAt.HasValue)
                json.Add(new JProperty("lastMoveAt",      LastMoveAt.Value.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")));

            return json;

        }

    }


    /// <summary>
    /// What came of dialling a connection anew to move it (white paper "DNS Push in
    /// Operation", section 3.4, steps 3 and 4).
    /// </summary>
    /// <param name="Client">The new client, up and checked as any connection; null where it is not.</param>
    /// <param name="StatusCode">What the far end answered, where it answered: 409 where another connection of this identity is alive there.</param>
    /// <param name="Target">The address it went to, where it is known.</param>
    /// <param name="Why">Why it is not up, where it is not.</param>
    public sealed record DNSMoveDial(WebSocketClient?  Client,
                                     HTTPStatusCode?   StatusCode,
                                     String?           Target,
                                     String?           Why)
    {

        /// <summary>
        /// Whether the far end refused it as a second connection of the same identity.
        /// </summary>
        public Boolean IsConflict
            => StatusCode == HTTPStatusCode.Conflict;

    }


    public partial class WWCPNode
    {

        #region Data

        /// <summary>
        /// What is known of one connection's changes: one per endpoint.
        /// </summary>
        private sealed class DNSChangeTrack
        {

            public readonly SemaphoreSlim         Gate                = new (1, 1);
            public readonly List<DateTimeOffset>  Moves               = [];
            public readonly HashSet<String>       FailedTargetsSaid   = new (StringComparer.OrdinalIgnoreCase);

            public String?                        DialledThrough;
            public Boolean                        Current             = true;
            public CancellationTokenSource?       PendingMove;
            public DateTimeOffset?                MoveAt;
            public String?                        Pending;
            public Boolean                        Moving;
            public Boolean                        ChangedWhileMoving;
            public Boolean                        NoTargetSaid;
            public DateTimeOffset?                BudgetSaidAt;
            public Boolean                        IgnoredSaid;

        }

        private readonly ConcurrentDictionary<String, DNSChangeTrack>  dnsChangeTracks  = new (StringComparer.OrdinalIgnoreCase);

        #endregion

        #region Properties

        /// <summary>
        /// How long the requests sent over a connection that is left are waited for
        /// before it is closed (section 3.4, step 5): their timeout.
        /// </summary>
        public TimeSpan  DNSMoveDrainTime    { get; set; } = TimeSpan.FromSeconds(30);

        #endregion

        #region Events

        /// <summary>
        /// A security event of a connection that follows the changes of its name:
        /// DNSPushMovedTarget, DNSChangeMoveFailed, DNSChangeNoTarget or DNSChangeMoveBudget
        /// - told as well in the protocol of the connection.
        /// </summary>
        public event Action<ConnectionEntry, String, String>?  OnDNSChangeEvent;

        #endregion


        #region DNSChangeStatusOf(ConnectionId) / DNSChangeStatusOfPeer(PeerId)

        /// <summary>
        /// What the given connection was dialled through, and what became of the changes
        /// of it; null where it is no connection to a peer.
        /// </summary>
        public DNSChangeStatus? DNSChangeStatusOf(String ConnectionId)
        {

            var peer = Connections.PeerOf(ConnectionId);

            if (peer is null)
                return null;

            LiveEndpoint? live;

            lock (livePeers)
                live = livePeers.Values.FirstOrDefault(endpoint => !endpoint.LetGo && String.Equals(endpoint.Connection.Id, ConnectionId, StringComparison.OrdinalIgnoreCase));

            var track    = dnsChangeTracks.GetValueOrDefault(ConnectionId);
            var through  = live is not null ? DialledThroughOf(live) : null;

            var now    = TimeProvider.GetUtcNow();
            var moves  = Array.Empty<DateTimeOffset>();

            if (track is not null)
                lock (track.Moves)
                    moves = [.. track.Moves];

            return new DNSChangeStatus(ConnectionId,
                                       peer.Id,
                                       peer.DNSChanges.ModeFor(peer.Kind),
                                       through ?? track?.DialledThrough,
                                       track?.Current ?? true,
                                       track?.MoveAt,
                                       track?.Pending,
                                       moves.Count(at => at > now - TimeSpan.FromHours(1)),
                                       moves.Length > 0 ? moves[^1] : null);

        }

        /// <summary>
        /// The status of the connection a peer is connected to by itself now; null where
        /// it has none.
        /// </summary>
        public DNSChangeStatus? DNSChangeStatusOfPeer(String PeerId)
        {

            String? connectionId;

            lock (livePeers)
                connectionId = livePeers.Values.FirstOrDefault(endpoint => !endpoint.LetGo && String.Equals(endpoint.PeerId, PeerId, StringComparison.OrdinalIgnoreCase))?.Connection.Id;

            return connectionId is not null
                       ? DNSChangeStatusOf(connectionId)
                       : null;

        }

        #endregion


        #region (private) DNSNameChanged(Name)

        /// <summary>
        /// The records of a name this node subscribes to changed: the connections dialled
        /// through it are looked at anew (section 3.1). Not waited for.
        /// </summary>
        private void DNSNameChanged(DNSPushName Name)
        {

            // What it validates as now, where its zone is validated (section 5.2).
            ValidatePushNameLater(Name);

            if (Name.Type is not (DNSResourceRecordTypes.A or DNSResourceRecordTypes.AAAA or DNSResourceRecordTypes.HTTPS))
                return;

            var host = Name.Name.FullName.TrimEnd('.');

            _ = Task.Run(async () => {

                try
                {
                    await ReconsiderConnectionsToAsync(host).ConfigureAwait(false);
                }
                catch (Exception e)
                {
                    Log.Warning($"DNS Push: the connections to {host} could not be looked at anew after a change: {e.Message}", "dns", "push", "connections");
                }

            });

        }

        #endregion

        #region ReconsiderConnectionsToAsync(Host)

        /// <summary>
        /// Look at the connections dialled through the given name anew, as after a pushed
        /// change of it: one whose address is gone moves, as its peer says.
        /// </summary>
        /// <param name="Host">The name, without its trailing dot.</param>
        public async Task ReconsiderConnectionsToAsync(String Host)
        {

            LiveEndpoint[] lives;

            lock (livePeers)
                lives = [.. livePeers.Values.Where(live => !live.LetGo && String.Equals(HostOf(live.Connection), Host, StringComparison.OrdinalIgnoreCase))];

            foreach (var live in lives)
                await ReconsiderAsync(live).ConfigureAwait(false);

        }

        #endregion

        #region (private) ReconsiderAsync(Live)

        /// <summary>
        /// What a change of its name means for one connection (section 3.3): its address
        /// is still there - nothing; all are gone (C3) - it stays and says so once; its
        /// address is gone (C1) - it moves within the spread, unless its peer says Ignore
        /// or its moves of the hour are used up.
        /// </summary>
        private async Task ReconsiderAsync(LiveEndpoint Live)
        {

            var connection = Live.Connection;

            // A connection that this node dialled by itself, to a name: over a WebSocket,
            // or over SSH, where the whole SSH connection moves (section 3.7).
            if (connection.Inbound || connection.Use != ConnectionUse.OCPP || HostOf(connection) is not String host)
                return;

            if (Connections.Peers.FirstOrDefault(peer => peer.Id == Live.PeerId) is not PeerEntry peer)
                return;

            if (ConnectedAddressOf(Live) is not String connectedTo)
                return;

            var settings  = peer.DNSChanges;
            var mode      = settings.ModeFor(peer.Kind);
            var track     = dnsChangeTracks.GetOrAdd(connection.Id, _ => new DNSChangeTrack());

            await track.Gate.WaitAsync().ConfigureAwait(false);

            try
            {

                track.DialledThrough = $"{host}, {connectedTo}";

                if (await AddressesOfAsync(connection).ConfigureAwait(false) is not IReadOnlyList<String> addresses)
                    return;

                #region C3: nothing left - it stays

                if (addresses.Count == 0)
                {

                    CancelMove(track);
                    track.Current = false;

                    if (!track.NoTargetSaid)
                    {

                        track.NoTargetSaid = true;

                        DNSChangeEvent(connection,
                                       "DNSChangeNoTarget",
                                       $"{host}: no address is left; the connection stays at {connectedTo}",
                                       $"DNS Push: every address of {host} was removed; '{connection.Description.FirstText()}' stays at {connectedTo}, " +
                                        "and is dialled with the names as they are when it is dialled again.");

                    }

                    return;

                }

                track.NoTargetSaid = false;

                #endregion

                #region Its address is there: nothing, and a pending move is called off

                if (addresses.Contains(connectedTo))
                {

                    if (CancelMove(track))
                        Log.Info($"DNS Push: {connectedTo} is back among the addresses of {host}; '{connection.Description.FirstText()}' stays where it is.",
                                 "dns", "push", "connections");

                    track.Current      = true;
                    track.IgnoredSaid  = false;

                    return;

                }

                #endregion

                #region C1: its address is gone

                track.Current = false;

                if (mode == OnDNSChange.Ignore || settings.MaxMovesPerHourOrDefault == 0)
                {

                    if (!track.IgnoredSaid)
                    {
                        track.IgnoredSaid = true;
                        Log.Info($"DNS Push: {connectedTo} was removed from {host}; '{connection.Description.FirstText()}' is left as it is " +
                                 $"({(mode == OnDNSChange.Ignore ? "onDNSChange Ignore" : "maxMovesPerHour 0")}), and takes the new addresses when it is dialled again.",
                                 "dns", "push", "connections");
                    }

                    return;

                }

                if (track.PendingMove is not null)
                    return;

                // Looked at again once the move that is tried now is through.
                if (track.Moving)
                {
                    track.ChangedWhileMoving = true;
                    return;
                }

                if (!WithinBudget(connection, track, settings))
                    return;

                var spread  = settings.MoveSpread.HasValue
                                  ? TimeSpan.FromSeconds(settings.MoveSpread.Value)
                                  : DNSPushMoveSpread;

                var delay   = spread > TimeSpan.Zero
                                  ? TimeSpan.FromMilliseconds(Random.Shared.NextDouble() * spread.TotalMilliseconds)
                                  : TimeSpan.Zero;

                var pending = new CancellationTokenSource();

                track.PendingMove  = pending;
                track.MoveAt       = TimeProvider.GetUtcNow() + delay;
                track.Pending      = $"{connectedTo} was removed from {host}";

                Log.Info($"DNS Push: {connectedTo} was removed from {host}; '{connection.Description.FirstText()}' " +
                         (mode == OnDNSChange.Reconnect ? "is dialled again" : "moves to another of its addresses") +
                         $" in {delay.TotalSeconds:F1} s (spread {spread.TotalSeconds:F0} s).",
                         "dns", "push", "connections");

                _ = Task.Run(() => Live.Client is WWCPSshClient
                                       ? MoveLaterOverSSHAsync(Live, track, delay, pending.Token)
                                       : MoveLaterAsync       (Live, track, delay, pending.Token));

                #endregion

            }
            finally
            {
                track.Gate.Release();
            }

        }

        #endregion

        #region (private) MoveLaterAsync(Live, Track, Delay, CancellationToken)

        /// <summary>
        /// Wait for the drawn part of the spread, look again whether the change still
        /// stands, then move - or dial again, where its peer says Reconnect.
        /// </summary>
        private async Task MoveLaterAsync(LiveEndpoint       Live,
                                          DNSChangeTrack     Track,
                                          TimeSpan           Delay,
                                          CancellationToken  CancellationToken)
        {

            try
            {

                if (Delay > TimeSpan.Zero)
                    await Task.Delay(Delay, TimeProvider, CancellationToken).ConfigureAwait(false);

            }
            catch (OperationCanceledException)
            {
                return;
            }

            var connection  = Live.Connection;
            var host        = HostOf(connection)!;

            WebSocketClient?        old;
            String?                 oldTarget;
            IReadOnlyList<String>   left;
            OnDNSChange             mode;

            await Track.Gate.WaitAsync(CancellationToken.None).ConfigureAwait(false);

            try
            {

                if (CancellationToken.IsCancellationRequested)
                    return;

                Track.PendingMove?.Dispose();
                Track.PendingMove  = null;
                Track.MoveAt       = null;
                Track.Pending      = null;

                // Still the connection, still up, its address still gone, and still to be moved.
                if (LiveOf(connection) != Live                                                              ||
                    Live.Client is not WebSocketClient client || !client.Connected                       ||
                    AddressOf(client) is not String connectedTo                                              ||
                    Connections.Peers.FirstOrDefault(peer => peer.Id == Live.PeerId) is not PeerEntry peer  ||
                    await AddressesOfAsync(connection).ConfigureAwait(false) is not { Count: > 0 } addresses ||
                    addresses.Contains(connectedTo))
                {
                    return;
                }

                mode = peer.DNSChanges.ModeFor(peer.Kind);

                if (mode == OnDNSChange.Ignore || !WithinBudget(connection, Track, peer.DNSChanges))
                    return;

                old           = client;
                oldTarget     = connectedTo;
                left          = addresses;
                Track.Moving  = true;

            }
            finally
            {
                Track.Gate.Release();
            }

            // Whether it moved: dialled again counts, as that is within the budget of moves.
            var moved = false;

            try
            {

                if (mode == OnDNSChange.Reconnect)
                {
                    await DialAgainAsync(Live, Track, old, host, oldTarget).ConfigureAwait(false);
                    moved = true;
                }

                else
                    moved = await MoveAsync(Live, Track, old, host, oldTarget, left).ConfigureAwait(false);

            }
            catch (Exception e)
            {
                Log.Warning($"DNS Push: '{connection.Description.FirstText()}' could not be moved: {e.Message}", "dns", "push", "connections");
            }
            finally
            {
                Track.Moving = false;
            }

            // Where it went may be gone meanwhile as well. A move that failed is tried again
            // at the next change, not at once - over and over, as fast as the name resolves -,
            // a change that came while it was tried included.
            if (await LookAgainAfterMoveAsync(Track, moved).ConfigureAwait(false) &&
                LiveOf(connection) is LiveEndpoint now)
            {
                await ReconsiderAsync(now).ConfigureAwait(false);
            }

        }

        #endregion

        #region (private) MoveAsync(Live, Track, Old, Host, OldTarget, Left)

        /// <summary>
        /// Move a connection make-before-break (section 3.4): dial anew as the same
        /// identity, where the removed address is no longer among those of its name; check
        /// it as any connection; hand the routes and what waits to the new connection;
        /// wait for what was asked over the old one; close the old one with 1001 Going
        /// Away; subscribe again over the new one; and say so - DNSPushMovedTarget. No
        /// BootNotification: a move is not a restart. A new connection that is refused
        /// or fails its checks is let go, the old one stays, and DNSChangeMoveFailed is
        /// said once per target. Whether it moved.
        /// </summary>
        private async Task<Boolean> MoveAsync(LiveEndpoint           Live,
                                              DNSChangeTrack         Track,
                                              WebSocketClient        Old,
                                              String                 Host,
                                              String                 OldTarget,
                                              IReadOnlyList<String>  Left)
        {

            var connection  = Live.Connection;
            var name        = connection.Description.FirstText();

            // A far end that replaces the old connection with the new one closes it with
            // 4000 Superseded meanwhile: not a loss, and not dialled again - the station
            // holds a newer connection of its own (section 3.4, step 6).
            var policy      = Old.ReconnectPolicy;
            Old.ReconnectPolicy = null;

            var dial        = await DialToMoveAsync(connection, Old, CancellationToken.None).ConfigureAwait(false);

            // Dialled by a validated name: only to an address of its Secure answer
            // ("DNS Push in Operation", section 4.3).
            if (dial.Client is WebSocketClient dialled && !IsValidatedTarget(Host, AddressOf(dialled)))
            {
                await LetGoOfMoveClient(connection, dialled, Old).ConfigureAwait(false);
                dial = new DNSMoveDial(null, dial.StatusCode, AddressOf(dialled), "is not among the addresses of " + Host + " that validated with DNSSEC");
            }

            if (dial.Client is not WebSocketClient moved)
            {

                Old.ReconnectPolicy = policy;

                // Lost while the new one was tried: dialled again as any connection.
                if (!Old.Connected)
                {
                    Fail(connection, ConnectionStatus.Lost, $"'{name}' was lost while it was moved from {OldTarget}; it is dialled again.");
                    _ = Task.Run(() => ConnectTo(connection, CancellationToken.None));
                }

                // Where it was dialled by its name: what the name had left when the move was
                // decided, which is what it was tried at - said once per such target. Not asked
                // again: a dial refused at once can come back before the push that set it off
                // is in the cache, which then still has the addresses before it.
                var target = dial.Target ??
                             (Left.Count > 0
                                  ? String.Join(", ", Left)
                                  : Host);

                Boolean first;

                lock (Track.FailedTargetsSaid)
                    first = Track.FailedTargetsSaid.Add(target);

                var why = $"{Host}: {target} {dial.Why ?? "could not be reached"}; the connection stays at {OldTarget}";

                if (first)
                    DNSChangeEvent(connection,
                                   "DNSChangeMoveFailed",
                                   why,
                                   $"DNS Push: '{name}' did not move from {OldTarget}, which was removed from {Host}: {target} {dial.Why ?? "could not be reached"}. " +
                                    "It stays where it is, and tries again at the next change.");

                else
                    Log.Info($"DNS Push: '{name}' did not move: {why}.", "dns", "push", "connections");

                return false;

            }

            var newTarget = AddressOf(moved) ?? Host;

            RecordMove(Track);

            RememberClient(connection, moved);

            if (moved is IWWCPClient itsClient)
                SetSignatureFormatsOf(connection, itsClient);

            Follow(connection, moved, Connected: true);

            Note(connection, $"Connected, moved from {OldTarget} to {newTarget} as a pushed change of {Host} said, and will come back by itself if it drops.");

            // What waits goes over the new connection: the routes are its own since it was
            // accepted. Not registered anew.
            ItIsUp(connection);

            // What was asked over the old one is answered over it.
            await ConnectingOf(connection).WaitForRequestsInFlightAsync(connection, DNSMoveDrainTime, CancellationToken.None).ConfigureAwait(false);

            await CloseLeft(connection, Old, $"Moved to another address of {Host}").ConfigureAwait(false);

            // Its DSO sessions ended with the old connection at the far end: subscribed
            // again over the new one.
            var wasReady = readyForDNSPush.ContainsKey(connection.Id);

            DNSPushConnectionDown(connection);

            if (wasReady)
                DNSPushConnectionReady(connection);

            await Track.Gate.WaitAsync().ConfigureAwait(false);

            try
            {
                lock (Track.FailedTargetsSaid)
                    Track.FailedTargetsSaid.Clear();

                Track.DialledThrough  = $"{Host}, {newTarget}";
                Track.Current         = true;
                Track.IgnoredSaid     = false;
            }
            finally
            {
                Track.Gate.Release();
            }

            DNSChangeEvent(connection,
                           "DNSPushMovedTarget",
                           $"{Host}: {OldTarget} -> {newTarget}; {OldTarget} was removed",
                           $"DNS Push: '{name}' moved from {OldTarget} to {newTarget}: {OldTarget} was removed from {Host}.");

            return true;

        }

        #endregion


        #region (private) LookAgainAfterMoveAsync(Track, Moved)

        /// <summary>
        /// Whether a connection is looked at again after a move was tried: where it moved,
        /// as where it went may be gone meanwhile; where it did not, only where its name
        /// changed while the move was tried - else at the next change (section 3.3).
        /// </summary>
        private static async Task<Boolean> LookAgainAfterMoveAsync(DNSChangeTrack  Track,
                                                                   Boolean         Moved)
        {

            await Track.Gate.WaitAsync().ConfigureAwait(false);

            try
            {
                var changed = Track.ChangedWhileMoving;
                Track.ChangedWhileMoving = false;
                return Moved || changed;
            }
            finally
            {
                Track.Gate.Release();
            }

        }

        #endregion

        #region (private) DialAgainAsync(Live, Track, Old, Host, OldTarget)

        /// <summary>
        /// Hang up, then dial (section 3.3, Reconnect): break-before-make, for a peer that
        /// refuses a second connection of the same identity. Dialled as any connection;
        /// one that does not get through is tried again as any.
        /// </summary>
        private async Task DialAgainAsync(LiveEndpoint     Live,
                                          DNSChangeTrack   Track,
                                          WebSocketClient  Old,
                                          String           Host,
                                          String           OldTarget)
        {

            var connection = Live.Connection;

            RecordMove(Track);

            Log.Info($"DNS Push: '{connection.Description.FirstText()}' hangs up at {OldTarget}, which was removed from {Host}, and is dialled again (onDNSChange Reconnect).",
                     "dns", "push", "connections");

            Old.ReconnectPolicy = null;

            DNSPushConnectionDown(connection);

            await CloseLeft(connection, Old, $"Dialled again: {OldTarget} was removed from {Host}").ConfigureAwait(false);

            await ConnectTo(connection, CancellationToken.None).ConfigureAwait(false);

            if (LiveOf(connection)?.Client is WebSocketClient now && now.Connected && AddressOf(now) is String newTarget)
            {

                Track.DialledThrough = $"{Host}, {newTarget}";

                DNSChangeEvent(connection,
                               "DNSPushMovedTarget",
                               $"{Host}: {OldTarget} -> {newTarget}; {OldTarget} was removed (reconnect)",
                               $"DNS Push: '{connection.Description.FirstText()}' was dialled again, from {OldTarget} to {newTarget}: {OldTarget} was removed from {Host}.");

            }

        }

        #endregion

        #region (protected virtual) DialToMoveAsync(Connection, Old, CancellationToken)

        /// <summary>
        /// Dial the given connection anew beside the client it has, as the same identity,
        /// with the same credentials, and check what answers as any connection is checked
        /// (section 3.4, steps 3 and 4). What is not up is let go of again, and the routes
        /// stay with the old client.
        /// </summary>
        /// <remarks>
        /// Where a continuity token is presented (EVQI Transport, section 12.5), it is
        /// presented here; a far end that refuses a second connection of this identity
        /// answers 409 - <see cref="DNSMoveDial.IsConflict"/>.
        /// </remarks>
        /// <param name="Connection">The connection.</param>
        /// <param name="Old">The client it has now.</param>
        /// <param name="CancellationToken">Ends the attempt.</param>
        protected virtual async Task<DNSMoveDial> DialToMoveAsync(ConnectionEntry    Connection,
                                                                  WebSocketClient    Old,
                                                                  CancellationToken  CancellationToken)
        {

            if (!WhatItProvesItselfWith(Connection, out var basic, out var totp, out var totpLogin, out var certificates, out _, out var wrong))
                return new DNSMoveDial(null, null, null, $"was not dialled: {wrong}");

            var keyPins = KeyPinTrustFor(Connection, out var notByKeyPin);

            if (notByKeyPin is not null)
                return new DNSMoveDial(null, null, null, $"was not dialled: {notByKeyPin}");

            var validator = keyPins is not null
                                ? keyPins.Validator
                                : Connection.IsSecure
                                      ? JudgedAsAServer(Connection.Id, Connection.URL)
                                      : null;

            HTTPResponse? response  = null;
            Exception?    failed    = null;

            try
            {
                response = await ConnectOverWebSocket(Connection, basic, validator, certificates, totp, totpLogin?.ToString(), CancellationToken).ConfigureAwait(false);
            }
            catch (Exception e)
            {
                failed = e;
            }

            var client = ClientOf(Connection);

            if (ReferenceEquals(client, Old))
                client = null;

            var target = client is not null ? AddressOf(client) : null;

            if (failed is not null || response is null)
            {
                await LetGoOfMoveClient(Connection, client, Old).ConfigureAwait(false);
                return new DNSMoveDial(null, null, target, $"could not be reached: {failed?.Message ?? "no answer"}");
            }

            if (response.HTTPStatusCode != HTTPStatusCode.SwitchingProtocols || keyPins?.Refused == true)
            {

                await LetGoOfMoveClient(Connection, client, Old).ConfigureAwait(false);

                return new DNSMoveDial(null,
                                       response.HTTPRequest is not null ? response.HTTPStatusCode : null,
                                       target,
                                       keyPins?.Refused == true
                                           ? $"was not believed: {keyPins.WhyRefused()}"
                                           : response.HTTPRequest is null
                                                 ? "could not be reached, or did not pass the checks of the connection"
                                                 : response.HTTPStatusCode == HTTPStatusCode.Conflict
                                                       ? "answered 409: another connection of this identity is alive there"
                                                       : $"answered {response.HTTPStatusCode}");

            }

            if (client is null)
                return new DNSMoveDial(null, response.HTTPStatusCode, null, "connected, but its client could not be found again");

            if (keyPins is not null)
                FollowKeyPins(Connection, client, keyPins, Connection.URL, true);

            // A connection that says "cbor" speaks nothing else.
            if (Connection.Encoding == MessageEncodings.CBOR &&
                !IsCBORSubprotocol(Connection, SubprotocolInUseAt(Connection.URL)))
            {
                await LetGoOfMoveClient(Connection, client, Old).ConfigureAwait(false);
                return new DNSMoveDial(null, response.HTTPStatusCode, target, "took the connection without agreeing on CBOR");
            }

            return new DNSMoveDial(client, response.HTTPStatusCode, target, null);

        }

        #endregion

        #region (private) LetGoOfMoveClient(Connection, Client, Old) / CloseLeft(Connection, Client, Reason)

        /// <summary>
        /// Let go of a client dialled to move that is not taken, and give the routes back
        /// to the old one where the new one took them when it was accepted.
        /// </summary>
        private async Task LetGoOfMoveClient(ConnectionEntry   Connection,
                                             WebSocketClient?  Client,
                                             WebSocketClient   Old)
        {

            var node = ConnectingNodeOrNoneOf(Connection);

            if (Client is not null)
            {

                Client.ReconnectPolicy = null;

                if (node is not null && Client is IWWCPClient wwcpClient)
                    await node.DisconnectClient(wwcpClient, "Not moved to").ConfigureAwait(false);

                else
                    await Client.Close(WebSocketFrame.ClosingStatusCode.NormalClosure, "Not moved to").ConfigureAwait(false);

            }

            if (node is not null && Old is IWWCPClient oldClient && Old.Connected)
            {

                node.Routing.AddOrUpdateStaticRouting(NextHopOf(Connection), oldClient, 0, 1, Timestamp.Now);

                if (CSMSNamesOf(Connection) is { Length: > 0 } names)
                    node.Routing.AddOrUpdateStaticRouting(names, oldClient, 0, 1, Timestamp.Now);

            }

        }

        /// <summary>
        /// Close a connection that is left with 1001 Going Away, and let go of its client
        /// for good. Its policy is gone before: its close is not a loss.
        /// </summary>
        private async Task CloseLeft(ConnectionEntry  Connection,
                                     WebSocketClient  Client,
                                     String           Reason)
        {

            Client.ReconnectPolicy = null;

            try
            {
                await Client.Close(WebSocketFrame.ClosingStatusCode.GoingAway, Reason).ConfigureAwait(false);
            }
            catch (Exception e)
            {
                Log.Debug($"Closing the connection left by '{Connection.Description.FirstText()}': {e.Message}", "dns", "push", "connections");
            }

            // Closed already: forgotten by the node, and closed no further.
            if (ConnectingNodeOrNoneOf(Connection) is AWWCPNetworkingNode node && Client is IWWCPClient wwcpClient)
                await node.DisconnectClient(wwcpClient, Reason).ConfigureAwait(false);

        }

        #endregion

        #region (private) WithinBudget(Connection, Track, Settings) / RecordMove(Track) / CancelMove(Track)

        /// <summary>
        /// Whether the connection may move once more within the hour; where not, the
        /// change is taken at the next dial, and DNSChangeMoveBudget said once an hour.
        /// </summary>
        private Boolean WithinBudget(ConnectionEntry    Connection,
                                     DNSChangeTrack     Track,
                                     DNSChangeSettings  Settings)
        {

            var now  = TimeProvider.GetUtcNow();
            var max  = Settings.MaxMovesPerHourOrDefault;

            lock (Track.Moves)
            {

                Track.Moves.RemoveAll(at => at <= now - TimeSpan.FromHours(1));

                if (Track.Moves.Count < max)
                    return true;

            }

            if (Track.BudgetSaidAt is null || Track.BudgetSaidAt <= now - TimeSpan.FromHours(1))
            {

                Track.BudgetSaidAt = now;

                DNSChangeEvent(Connection,
                               "DNSChangeMoveBudget",
                               $"{HostOf(Connection)}: {max} moves within the hour; further changes are taken at the next dial",
                               $"DNS Push: '{Connection.Description.FirstText()}' moved {max} times within the hour (maxMovesPerHour); " +
                                "further changes are taken when it is dialled again.");

            }

            return false;

        }

        private void RecordMove(DNSChangeTrack Track)
        {
            lock (Track.Moves)
                Track.Moves.Add(TimeProvider.GetUtcNow());
        }

        /// <summary>
        /// Call off a pending move; whether there was one.
        /// </summary>
        private static Boolean CancelMove(DNSChangeTrack Track)
        {

            if (Track.PendingMove is not CancellationTokenSource pending)
                return false;

            pending.Cancel();
            pending.Dispose();

            Track.PendingMove  = null;
            Track.MoveAt       = null;
            Track.Pending      = null;

            return true;

        }

        #endregion

        #region (private) DNSChangeEvent(Connection, Type, TechInfo, Said)

        /// <summary>
        /// Say a security event of a connection that follows the changes of its name: in
        /// the log, to whoever listens, and in the protocol of the connection.
        /// </summary>
        private void DNSChangeEvent(ConnectionEntry  Connection,
                                    String           Type,
                                    String           TechInfo,
                                    String           Said)
        {

            if (Type is "DNSPushMovedTarget")
                Log.Notice(Said, TagsOf(Connection, "dns", "push", "connections"));
            else
                Log.Warning(Said, TagsOf(Connection, "dns", "push", "connections"));

            try
            {
                OnDNSChangeEvent?.Invoke(Connection, Type, TechInfo);
            }
            catch (Exception e)
            {
                Log.Warning($"A listener to {Type} failed: {e.Message}", "dns", "push");
            }

            SshSecurityEvent(Connection, Type, TechInfo);

        }

        #endregion

        #region (private static) HostOf(Connection) / AddressOf(Client) / DialledThroughOf(Live)

        /// <summary>
        /// The name a connection is dialled through, without its trailing dot; null where
        /// it is an address, a name of Multicast DNS, or localhost: nothing to follow.
        /// </summary>
        private static String? HostOf(ConnectionEntry Connection)
        {

            if (Connection.URL.Host.DomainName is not DomainName domain)
                return null;

            var host = domain.FullName.TrimEnd('.');

            return host.Length > 0                                                  &&
                   !System.Net.IPAddress.TryParse(host, out _)                      &&
                   !host.EndsWith(".local", StringComparison.OrdinalIgnoreCase)     &&
                   !host.Equals("localhost", StringComparison.OrdinalIgnoreCase)
                       ? host
                       : null;

        }

        /// <summary>
        /// The address a client is connected to, as the records name it: an IPv4 address
        /// mapped into IPv6 as the IPv4 address.
        /// </summary>
        private static String? AddressOf(WebSocketClient Client)
            => Normalized((Client.RemoteIPAddressInUse ?? Client.RemoteIPAddress)?.ToString());

        private static String? Normalized(String? Address)
        {

            if (Address is null || !System.Net.IPAddress.TryParse(Address.Trim('[', ']'), out var address))
                return Address;

            if (address.IsIPv4MappedToIPv6)
                address = address.MapToIPv4();

            if (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
                address.ScopeId = 0;

            return address.ToString();

        }

        private static String? DialledThroughOf(LiveEndpoint Live)

            => HostOf(Live.Connection) is String host
                   ? ConnectedAddressOf(Live) is String address
                         ? $"{host}, {address}"
                         : host
                   : null;

        /// <summary>
        /// The address the client of a connection is connected to now - over a WebSocket
        /// or over SSH -, or null where it is not connected.
        /// </summary>
        private static String? ConnectedAddressOf(LiveEndpoint Live)

            => Live.Client switch {
                   WebSocketClient  webSocket when webSocket.Connected  => AddressOf(webSocket),
                   WWCPSshClient    ssh       when ssh.IsConnected      => AddressOf(ssh),
                   _                                                    => null
               };

        #endregion

        #region (private) AddressesOfAsync(Connection)

        /// <summary>
        /// The addresses of the name a connection is dialled through as the node's DNS
        /// client answers now - from the pushed records, where it holds a subscription;
        /// null where it could not be asked.
        /// </summary>
        private async Task<IReadOnlyList<String>?> AddressesOfAsync(ConnectionEntry Connection)

            // A name of a zone this node validates: asked again with the DO bit
            // ("DNS Push in Operation", sections 4.2 and 4.3).
            => HostOf(Connection) is String host && ValidatesDNSSEC(host)
                   ? await ValidatedAddressesOfAsync(Connection, host).ConfigureAwait(false)
                   : await UnvalidatedAddressesOfAsync(Connection).ConfigureAwait(false);

        /// <summary>
        /// The addresses of the name a connection is dialled through as the node's DNS
        /// client answers now, unvalidated.
        /// </summary>
        private async Task<IReadOnlyList<String>?> UnvalidatedAddressesOfAsync(ConnectionEntry Connection)
        {

            try
            {

                var addresses = await NameResolver.Query_IPAddresses(Connection.URL).ConfigureAwait(false);

                return [.. addresses.Select(address => Normalized(address.ToString())!).Distinct()];

            }
            catch (Exception e)
            {
                Log.Debug($"DNS Push: the addresses of {HostOf(Connection)} could not be asked: {e.Message}", "dns", "push");
                return null;
            }

        }

        #endregion

    }

}
