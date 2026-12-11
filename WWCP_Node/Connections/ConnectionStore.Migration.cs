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
using System.Text.RegularExpressions;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Illias;

using cloud.charging.open.protocols.WWCP.Node.Logging;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Connections
{

    /// <summary>
    /// Peers as a CSMS migration needs them (the white paper "CSMS Migration
    /// with EVQI Transport Extensions"): a peer made under an id of its
    /// choosing, disabled until it is enabled; a peer connected to always or on
    /// demand; and a successor that takes over by putting the primary on
    /// demand.
    /// </summary>
    public sealed partial class ConnectionStore
    {

        #region Data

        /// <summary>
        /// What the id of a peer made under an id of its own may be: what an
        /// instance of OCPPPeerController and a key of OCPP 1.6 can carry.
        /// </summary>
        public static readonly Regex PeerIdPattern = new ("^[A-Za-z0-9][A-Za-z0-9._-]{0,35}$", RegexOptions.CultureInvariant);

        /// <summary>
        /// The peers put on demand by TrySetConnectionMode whose connection, where
        /// it is up, stays up until it is closed: unlike switching off that an
        /// endpoint connects by itself on the page, which hangs it up.
        /// </summary>
        private readonly HashSet<String> keptUpOnDemand = [];

        /// <summary>
        /// Whether a connection is up now, as the node that keeps it says: how a
        /// connection that is up is reached is read-only ("CSMS Migration with
        /// EVQI Transport Extensions", section 3.5). Nothing is up where nobody
        /// says so.
        /// </summary>
        public Func<String, Boolean>? IsConnectedNow { get; set; }

        /// <summary>
        /// The connections that are up now, asked of the node before the lock of
        /// this store is taken: the node holds the lock of its connection states
        /// while it asks this store, so asking the node under this store's lock
        /// would have both wait for each other.
        /// </summary>
        private HashSet<String> ConnectedNow()
        {

            if (transactionConnectedNow is not null)
                return transactionConnectedNow;

            if (IsConnectedNow is not Func<String, Boolean> isUp)
                return [];

            String[] ids;

            lock (updateLock)
                ids = [.. connections.Keys];

            return [.. ids.Where(isUp)];

        }

        /// <summary>
        /// Why a change of how the given connection is reached is refused: it is
        /// one this node makes, and it is up. Null where it may be changed - a
        /// connection the other end makes is let go of where it changes.
        /// </summary>
        private static String? WhyReadOnly(ConnectionEntry       Connection,
                                           IReadOnlySet<String>  ConnectedNow)

            => !Connection.Inbound && ConnectedNow.Contains(Connection.Id)
                   ? $"'{Connection.Description.FirstText()}' is connected now, and how a connection that is up is reached is read-only: " +
                      "a change would close it and open another. Write a new connection with what is to change, test it, and migrate to it - " +
                      "or hang this one up first (switch off that it connects by itself, or close it), and change it then."
                   : null;

        #endregion


        #region TryTransaction(Actions, out Error, NotifyConnectionsChangedAfter = null)

        /// <summary>
        /// Execute a sequence of store mutations as one atomic transaction:
        /// either every change is persisted together and announced once, or
        /// the entire store is rolled back to its previous state with nothing
        /// written to disk and no change events fired.
        /// </summary>
        /// <param name="Actions">The mutations to apply; return true to commit or false to roll back.</param>
        /// <param name="Error">Why committing to disk failed, when <paramref name="Actions"/> returned true but persistence failed.</param>
        /// <param name="NotifyConnectionsChangedAfter">Optional delay before raising OnConnectionsChanged after commit (e.g. so an OCPP response can leave the wire before a switchover reconnects).</param>
        public Boolean TryTransaction(Func<Boolean>  Actions,
                                      out String?    Error,
                                      TimeSpan?      NotifyConnectionsChangedAfter   = null)
        {

            Error = null;

            // Asked before the lock: see ConnectedNow.
            var connected = ConnectedNow();

            List<Action>? deferred = null;

            lock (updateLock)
            {

                var authSnapshot       = authentications.Values.Select(entry => entry.Copy()).ToArray();
                var connSnapshot       = connections.    Values.Select(entry => entry.Copy()).ToArray();
                var peerSnapshot       = SnapshotPeers();
                var revisionsSnapshot  = new Dictionary<String, Int64>(connectionRevisions);
                var savesSnapshot      = new Dictionary<String, Int64>(connectionSaves);
                var hangsUpSnapshot    = new Dictionary<String, Int64>(hangsUpFromRevisions);
                var keptUpSnapshot     = new HashSet<String>(keptUpOnDemand);
                var closeLimitWas      = CloseConnectionsPerMinute;
                var testLimitWas       = TestConnectionsPerMinute;

                void RestoreAll()
                {

                    authentications.Clear();
                    foreach (var entry in authSnapshot)
                        authentications[entry.Id] = entry;

                    connections.Clear();
                    foreach (var entry in connSnapshot)
                        connections[entry.Id] = entry;

                    RestorePeers(peerSnapshot);

                    connectionRevisions.Clear();
                    foreach (var (k, v) in revisionsSnapshot)
                        connectionRevisions[k] = v;

                    connectionSaves.Clear();
                    foreach (var (k, v) in savesSnapshot)
                        connectionSaves[k] = v;

                    hangsUpFromRevisions.Clear();
                    foreach (var (k, v) in hangsUpSnapshot)
                        hangsUpFromRevisions[k] = v;

                    keptUpOnDemand.Clear();
                    foreach (var id in keptUpSnapshot)
                        keptUpOnDemand.Add(id);

                    CloseConnectionsPerMinute  = closeLimitWas;
                    TestConnectionsPerMinute   = testLimitWas;

                }

                inTransaction                    = true;
                transactionConnectedNow          = connected;
                transactionAuthenticationsDirty  = false;
                transactionConnectionsDirty      = false;
                transactionPinSetSignersDirty    = false;
                transactionDeferredEvents        = [];

                Boolean committed;

                try
                {
                    committed = Actions();
                }
                catch
                {
                    inTransaction                    = false;
                    transactionConnectedNow          = null;
                    transactionDeferredEvents        = null;
                    RestoreAll();
                    throw;
                }

                var authDirty     = transactionAuthenticationsDirty;
                var connDirty     = transactionConnectionsDirty;
                var pinDirty      = transactionPinSetSignersDirty;
                var events        = transactionDeferredEvents;

                inTransaction                    = false;
                transactionConnectedNow          = null;
                transactionAuthenticationsDirty  = false;
                transactionConnectionsDirty      = false;
                transactionPinSetSignersDirty    = false;
                transactionDeferredEvents        = null;

                if (!committed)
                {
                    RestoreAll();
                    return false;
                }

                var savedAuth = false;

                if (authDirty)
                {
                    if (!TrySaveAuthentications(out Error))
                    {
                        RestoreAll();
                        return false;
                    }
                    savedAuth = true;
                }

                if (connDirty && !TrySaveConnections(out Error, NotifyConnectionsChangedAfter))
                {
                    RestoreAll();
                    if (savedAuth)
                        TrySaveAuthentications(out _);
                    return false;
                }

                if (pinDirty && !TrySavePinSetSigners(out Error))
                {
                    RestoreAll();
                    if (savedAuth)
                        TrySaveAuthentications(out _);
                    if (connDirty)
                        TrySaveConnections(out _);
                    return false;
                }

                deferred = events;

            }

            if (deferred is not null)
                foreach (var fire in deferred)
                    fire();

            return true;

        }

        #endregion


        #region TryAddPeer(PeerId, Description, URL, OCPPVersion, AuthenticationId, out ConnectionId, out Error)

        /// <summary>
        /// Write down a back end under the given id, with one endpoint: a
        /// successor that is connected to always - once it is enabled. It is
        /// not enabled yet: a peer that is written one setting at a time is
        /// never connected to half written (section 3.1 of the white paper).
        /// </summary>
        /// <param name="PeerId">The id of the new peer.</param>
        /// <param name="Description">What it is.</param>
        /// <param name="URL">Where its endpoint is.</param>
        /// <param name="OCPPVersion">Which OCPP it speaks.</param>
        /// <param name="AuthenticationId">The credentials it is signed in at with, by id; none for none.</param>
        /// <param name="ConnectionId">The id of its endpoint.</param>
        /// <param name="Error">Why not.</param>
        public Boolean TryAddPeer(String?                           PeerId,
                                  I18NString?                       Description,
                                  URL?                              URL,
                                  String?                           OCPPVersion,
                                  String?                           AuthenticationId,
                                  [NotNullWhen(true)]  out String?  ConnectionId,
                                  [NotNullWhen(false)] out String?  Error)
        {

            ConnectionId = null;

            var peerId = PeerId?.Trim() ?? "";

            if (!PeerIdPattern.IsMatch(peerId))
            {
                Error = "The id of a peer is 1 to 36 letters, digits, '.', '_' or '-', and begins with a letter or a digit.";
                return false;
            }

            lock (updateLock)
            {
                if (peers.ContainsKey(peerId))
                {
                    Error = $"There is a peer '{peerId}' already.";
                    return false;
                }
            }

            // Written as one that does not connect by itself - a service, which
            // nobody connects to -, and made the peer it is below.
            if (!TryAddConnection(Description, URL, "CSMS", false, AuthenticationId, null, out var connectionId, out Error, OCPPVersion: OCPPVersion))
                return false;

            lock (updateLock)
            {

                if (PeerOfUnlocked(connectionId) is not PeerEntry made || peers.ContainsKey(peerId))
                {
                    connections.Remove(connectionId);
                    Normalize();
                    TrySaveConnections(out _);
                    Error = $"There is a peer '{peerId}' already.";
                    return false;
                }

                var before = SnapshotPeers();

                peers.Remove(made.Id);

                var peer = new PeerEntry(peerId,
                                         made.Description,
                                         made.Kind,
                                         PeerRole.Successor,
                                         made.OCPPVersion,
                                         made.CreatedAt) {
                               Enabled = false
                           };

                peer.AddEndpoint(connectionId);
                peers[peerId] = peer;

                connections[connectionId].AutoConnect = true;
                BumpConnectionRevision(connectionId);

                var notes = Normalize();

                if (!TrySaveConnections(out Error))
                {
                    RestorePeers(before);
                    connections[connectionId].AutoConnect = false;
                    return false;
                }

                Notice(LogLevel.Info, $"Peer written down: {peer}, not enabled yet.");
                Tell(notes, LogLevel.Notice);

                ConnectionId = connectionId;
                return true;

            }

        }

        #endregion

        #region TrySetPeerEnabled(PeerId, Enabled, out Error)

        /// <summary>
        /// Enable a peer - it is connected to as its mode says from now on -, or
        /// disable it - it is hung up, kept, and connected to no more.
        /// </summary>
        /// <remarks>
        /// The primary cannot be disabled: another one is made the primary first.
        /// </remarks>
        public Boolean TrySetPeerEnabled(String?                           PeerId,
                                         Boolean                           Enabled,
                                         [NotNullWhen(false)] out String?  Error)
        {

            lock (updateLock)
            {

                if (PeerId is null || !peers.TryGetValue(PeerId, out var peer))
                {
                    Error = "There is no peer here under that identification.";
                    return false;
                }

                if (peer.Enabled == Enabled)
                {
                    Error = null;
                    return true;
                }

                if (!Enabled && peer.Role == PeerRole.Primary)
                {
                    Error = $"'{peer.Description.FirstText()}' is the primary, and the primary is not disabled: make another peer the primary first.";
                    return false;
                }

                peer.Enabled = Enabled;

                var notes = Normalize();

                if (!TrySaveConnections(out Error))
                {
                    peer.Enabled = !Enabled;
                    return false;
                }

                Notice(LogLevel.Notice, $"Peer {peer.Id} '{peer.Description.FirstText()}' is {(Enabled ? "enabled" : "disabled")} now.");
                Tell(notes, LogLevel.Notice);

                return true;

            }

        }

        #endregion

        #region TrySetMayTakeOver(PeerId, MayTakeOver, out Error)

        /// <summary>
        /// Say whether a peer, as a successor, may take over by putting the
        /// primary on demand.
        /// </summary>
        public Boolean TrySetMayTakeOver(String?                           PeerId,
                                         Boolean                           MayTakeOver,
                                         [NotNullWhen(false)] out String?  Error)
        {

            lock (updateLock)
            {

                if (PeerId is null || !peers.TryGetValue(PeerId, out var peer))
                {
                    Error = "There is no peer here under that identification.";
                    return false;
                }

                if (peer.MayTakeOver == MayTakeOver)
                {
                    Error = null;
                    return true;
                }

                peer.MayTakeOver = MayTakeOver;

                if (!TrySaveConnections(out Error))
                {
                    peer.MayTakeOver = !MayTakeOver;
                    return false;
                }

                Notice(LogLevel.Notice, $"Peer {peer.Id} '{peer.Description.FirstText()}' {(MayTakeOver ? "may" : "may not")} take over now.");

                return true;

            }

        }

        #endregion

        #region TrySetDNSChanges(PeerId, Settings, out Error)

        /// <summary>
        /// Say how the connections of a peer follow the changes of what they were dialled
        /// through (white paper "DNS Push in Operation", section 6.1).
        /// </summary>
        public Boolean TrySetDNSChanges(String?                           PeerId,
                                        DNSChangeSettings                 Settings,
                                        [NotNullWhen(false)] out String?  Error)
        {

            lock (updateLock)
            {

                if (PeerId is null || !peers.TryGetValue(PeerId, out var peer))
                {
                    Error = "There is no peer here under that identification.";
                    return false;
                }

                if (peer.DNSChanges == Settings)
                {
                    Error = null;
                    return true;
                }

                var before = peer.DNSChanges;

                peer.DNSChanges = Settings;

                if (!TrySaveConnections(out Error))
                {
                    peer.DNSChanges = before;
                    return false;
                }

                Notice(LogLevel.Notice, $"Peer {peer.Id} '{peer.Description.FirstText()}' follows DNS changes: {Settings.ToJSON()?.ToString(Newtonsoft.Json.Formatting.None) ?? "as its kind does"}.");

                return true;

            }

        }

        #endregion

        #region IsPersistent(Peer)

        /// <summary>
        /// Whether a peer is connected to always ("Persistent") rather than on
        /// demand ("OnDemand"): whether one of its endpoints connects by itself.
        /// </summary>
        public Boolean IsPersistent(PeerEntry Peer)
        {
            lock (updateLock)
                return IsConnectedTo(Peer);
        }

        #endregion

        #region TrySetConnectionMode(PeerId, Persistent, By, out Error, out Switchover)

        /// <summary>
        /// Have a peer connected to always, or on demand only (section 3.2 of
        /// the white paper). A peer on demand is a service; one connected to
        /// always again is an observer.
        /// </summary>
        /// <remarks>
        /// The primary is put on demand only by a successor - the one given as
        /// <paramref name="By"/> -, and that is a switchover: the successor is
        /// the primary then, and the one that was a service on demand (section
        /// 3.3 of the white paper, decided by Achim 2026-12-02). Anybody else
        /// makes another peer the primary first.
        /// </remarks>
        /// <param name="PeerId">The peer.</param>
        /// <param name="Persistent">Connected to always, or on demand.</param>
        /// <param name="By">The peer that asks for it, where a peer asks: a successor may take over this way.</param>
        /// <param name="Error">Why not.</param>
        /// <param name="Switchover">What became of the primary, where it changed.</param>
        public Boolean TrySetConnectionMode(String?                           PeerId,
                                            Boolean                           Persistent,
                                            String?                           By,
                                            [NotNullWhen(false)] out String?  Error,
                                            out String?                       Switchover)
        {

            Switchover = null;

            lock (updateLock)
            {

                if (PeerId is null || !peers.TryGetValue(PeerId, out var peer))
                {
                    Error = "There is no peer here under that identification.";
                    return false;
                }

                if (IsConnectedTo(peer) == Persistent)
                {
                    Error = null;
                    return true;
                }

                PeerEntry? takingOver = null;

                if (!Persistent && peer.Role == PeerRole.Primary)
                {

                    if (By is null || !peers.TryGetValue(By, out takingOver) || takingOver.Role != PeerRole.Successor)
                    {
                        Error = $"'{peer.Description.FirstText()}' is the primary. It is put on demand by a successor, which takes over that way, " +
                                 "or after another peer was made the primary.";
                        return false;
                    }

                    if (!takingOver.Enabled)
                    {
                        Error = $"'{takingOver.Description.FirstText()}' is not enabled, and takes over nothing.";
                        return false;
                    }

                    if (!takingOver.MayTakeOver)
                    {
                        Error = $"'{takingOver.Description.FirstText()}' may not take over: the primary said so.";
                        return false;
                    }

                    if (UseOfUnlocked(takingOver) != UseOfUnlocked(peer))
                    {
                        Error = $"'{takingOver.Description.FirstText()}' carries {UseOfUnlocked(takingOver)}, and the primary of {UseOfUnlocked(peer)} is another one's to be.";
                        return false;
                    }

                }

                var before      = SnapshotPeers();
                var autoConnect = peer.EndpointIds.Where(connections.ContainsKey).ToDictionary(id => id, id => connections[id].AutoConnect);

                // How it is connected does not change - no revision is raised -, so
                // that what is up stays up: a connection is closed by an explicit
                // command only (section 3.4 of the white paper).
                foreach (var id in autoConnect.Keys)
                    connections[id].AutoConnect = Persistent;

                if (takingOver is not null)
                {
                    takingOver.Role  = PeerRole.Primary;
                    takingOver.Rights = null;
                    peer.Role        = PeerRole.Service;
                    Switchover       = $"Switchover: peer {takingOver.Id} '{takingOver.Description.FirstText()}' is the primary now, in place of peer {peer.Id} " +
                                       $"'{peer.Description.FirstText()}', which it put on demand: it took over.";
                }

                // A service connected to always again is an observer; one put on
                // demand is a service - both as Normalize has it.
                var notes = Normalize();

                if (!TrySaveConnections(out Error))
                {
                    RestorePeers(before);
                    foreach (var (id, was) in autoConnect)
                        connections[id].AutoConnect = was;
                    Switchover = null;
                    return false;
                }

                if (Persistent)
                    keptUpOnDemand.Remove(peer.Id);
                else
                    keptUpOnDemand.Add(peer.Id);

                Notice(LogLevel.Notice, $"Peer {peer.Id} '{peer.Description.FirstText()}' is connected to {(Persistent ? "always" : "on demand")} now" +
                                        (By is not null ? $", as peer {By} asked." : "."));

                if (Switchover is not null)
                    Notice(LogLevel.Notice, Switchover);

                Tell(notes, LogLevel.Notice);

                return true;

            }

        }

        #endregion

        #region TakeKeptUpOnDemand(PeerId)

        /// <summary>
        /// Whether the connection of the given peer, which was put on demand by
        /// <see cref="TrySetConnectionMode"/>, stays up as one connected on
        /// demand - asked once, by whoever takes the change.
        /// </summary>
        public Boolean TakeKeptUpOnDemand(String PeerId)
        {
            lock (updateLock)
                return keptUpOnDemand.Remove(PeerId);
        }

        #endregion

        #region TryRemovePeer(PeerId, out Error)

        /// <summary>
        /// Take a peer away, and its endpoints with it. Not the primary.
        /// </summary>
        public Boolean TryRemovePeer(String?                           PeerId,
                                     [NotNullWhen(false)] out String?  Error)
        {

            String[] endpoints;

            lock (updateLock)
            {

                if (PeerId is null || !peers.TryGetValue(PeerId, out var peer))
                {
                    Error = "There is no peer here under that identification.";
                    return false;
                }

                if (peer.Role == PeerRole.Primary)
                {
                    Error = $"'{peer.Description.FirstText()}' is the primary, and the primary is not taken away: make another peer the primary first.";
                    return false;
                }

                endpoints = [.. peer.EndpointIds];

            }

            foreach (var id in endpoints)
                if (!TryRemoveConnection(id, out Error))
                    return false;

            Error = null;
            return true;

        }

        #endregion

    }

}
