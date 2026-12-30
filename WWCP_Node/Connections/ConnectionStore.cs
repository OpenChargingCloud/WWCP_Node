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
using System.Security.Cryptography;

using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.Logging;

using cloud.charging.open.protocols.WWCP.Node.KeyPins;
using cloud.charging.open.protocols.WWCP.Node.Logins;
using cloud.charging.open.protocols.WWCP.Node.SecureShell;
using org.GraphDefined.Vanaheimr.Illias;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Connections
{

    /// <summary>
    /// What the server of a wss:// connection is to be held to, as a page or
    /// the API sends it - see <see cref="ConnectionEntry.Pins"/>.
    /// </summary>
    /// <param name="Sent">What it is to be held to; null for nothing.</param>
    /// <param name="Shown">What the page showed it held to when it was drawn; null for nothing.</param>
    /// <param name="SaysWhatWasShown">Whether the page said what it showed. Where it did, what it changed is taken and what the server is held to since - learned on first use, or taken from a signed pin set - stays; where it did not, what was sent is what the server is held to.</param>
    public sealed record ServerPinsChange(ServerPins?  Sent,
                                          ServerPins?  Shown             = null,
                                          Boolean      SaysWhatWasShown  = false);


    /// <summary>
    /// The places this charging station connects to, and the credentials it proves
    /// itself with when it gets there.
    /// </summary>
    /// <remarks>
    /// Two lists in one place, because the thing that has to hold is the
    /// reference between them: a connection names its credentials rather than
    /// repeating them, so that a password written down once is a password
    /// changed once. Splitting them into two stores would put that reference
    /// across a seam where nothing checks it, and the first thing anybody
    /// would do is delete a login that three connections were using.
    ///
    /// Two files rather than one, and for a reason that is not tidiness: the
    /// credentials hold secrets and are written so that only their owner may
    /// read them, and the connections hold none and are ordinary. A single
    /// file would have to be treated as secret throughout, which makes it
    /// harder to hand somebody the half that is safe to hand over.
    ///
    /// <b>The secrets never come back out.</b> A password or a shared secret
    /// goes in and is written to disk; what the web interface is told is
    /// whether one is set. Changing a record with the secret field left empty
    /// keeps the secret that is already there, which is what lets somebody fix
    /// a typo in a description without being shown - or having to retype - the
    /// password.
    /// </remarks>
    public sealed partial class ConnectionStore : IPinnedTLSEndpoints
    {

        #region IPinnedTLSEndpoints

        // What the key-pin core of WWCP_OCPP_Node asks of the connections: the
        // wss:// ones, a copy of one, and connecting one again - beside the
        // writes, which are this store's own methods of the same names.

        IEnumerable<IPinnedTLSEndpoint> IPinnedTLSEndpoints.Secure
            => Connections.Where(entry => entry.IsSecure);

        IPinnedTLSEndpoint? IPinnedTLSEndpoints.CopyOf(String Id)
            => CopyOf(Id);

        void IPinnedTLSEndpoints.ConnectAgain(String Id, Boolean AtTheNextConnect)
            => ConnectAgain(Id, AtTheNextConnect);

        #endregion


        #region Data

        /// <summary>
        /// The directory beside the configuration file, when nobody says
        /// otherwise.
        /// </summary>
        /// <remarks>
        /// It was <see cref="OldDirectoryName"/> while the connections of a node
        /// were OCPP's alone; a store made where that one is and this one is not
        /// yet moves it here once - see the constructor.
        /// </remarks>
        public const String  DefaultDirectoryName    = "connections";

        /// <summary>
        /// The directory the connections lived in before round 3 of
        /// Node-Connections-Concept.md: moved to <see cref="DefaultDirectoryName"/>
        /// when a store is first made beside it.
        /// </summary>
        public const String  OldDirectoryName        = "ocpp-connections";

        /// <summary>
        /// The file the credentials live in - owner-readable only.
        /// </summary>
        public const String  AuthenticationsFileName = "authentications.json";

        /// <summary>
        /// The file the connections lived in until they were made peers: read
        /// once, to make the peers of it, and left as it was.
        /// </summary>
        public const String  ConnectionsFileName     = "connections.json";

        /// <summary>
        /// The file the peers live in, with their endpoints in them (section
        /// 11.7.1 of EVQI Transport).
        /// </summary>
        public const String  PeersFileName           = "peers.json";

        /// <summary>
        /// The file the keys a pin set is believed of are kept in.
        /// </summary>
        public const String  PinSetSignersFileName   = "pinSetSigners.json";

        private readonly Object                                   updateLock       = new ();
        private readonly Dictionary<String, AuthenticationEntry>  authentications  = [];
        private readonly Dictionary<String, ConnectionEntry>      connections      = [];
        private readonly Dictionary<String, PeerEntry>            peers            = [];
        private readonly Dictionary<String, Int64>                connectionRevisions    = [];
        private readonly Dictionary<String, Int64>                connectionSaves        = [];

        // The revision from which on a connection that is up is hung up for
        // the change: one the system made by itself is taken at the next
        // connect - see HangsUpFromRevisionOf.
        private readonly Dictionary<String, Int64>                hangsUpFromRevisions   = [];

        // Active atomic transaction state (all guarded by updateLock).
        private          Boolean                                  inTransaction;
        private          HashSet<String>?                         transactionConnectedNow;
        private          Boolean                                  transactionAuthenticationsDirty;
        private          Boolean                                  transactionConnectionsDirty;
        private          Boolean                                  transactionPinSetSignersDirty;
        private          List<Action>?                            transactionDeferredEvents;

        #endregion

        #region Properties

        /// <summary>
        /// The directory the two files live in.
        /// </summary>
        public String                              Path                      { get; }

        /// <summary>
        /// The clock that stamps a record when it is written down.
        /// </summary>
        public TimeProvider                        TimeProvider              { get; }

        /// <summary>
        /// Which client certificates exist, for the connections that name one.
        /// </summary>
        /// <remarks>
        /// A function rather than a list, because the answer changes while
        /// this store is alive - somebody may remove a certificate on the page
        /// next door - and because this store has no business holding on to
        /// the certificate store itself. Left unset, a connection naming a
        /// certificate is taken at its word; the station sets it.
        /// </remarks>
        public Func<IEnumerable<String>>?          KnownCertificateIds       { get; set; }

        /// <summary>
        /// The same for the SSH keys an ssh:// connection may name.
        /// </summary>
        public Func<IEnumerable<String>>?          KnownSshKeyIds            { get; set; }

        /// <summary>
        /// Why a connection the other end makes can not come under the given
        /// name, or null where it can: asked of a node whose server lets
        /// others in as well - a local controller, whose charging stations
        /// come under names of their own.
        /// </summary>
        public Func<String, String?>?              WhyInboundNameIsTaken     { get; set; }

        /// <summary>
        /// What this kind of node writes down as a connection, and what not,
        /// and what its protocols say of their connections - given when the
        /// store is made, so the first read of the files holds to them.
        /// </summary>
        public ConnectionRules                     Rules                     { get; }

        /// <summary>
        /// What the node calls itself in what this store says: "this station
        /// cannot ..." - the node's own word, or the process's where none was
        /// given.
        /// </summary>
        public String NodeNoun
            => nodeNoun ?? NodeWording.Noun;

        private readonly String? nodeNoun;

        /// <summary>
        /// Why a connection can not lead to the node of the given name, or
        /// null where it can: asked of a node that connects downwards and
        /// knows what is below it - a CSMS, whose charging stations and
        /// local controllers are written down with what they may do. Not asked
        /// of who is at the other end of a connection nothing is routed over,
        /// a roaming partner over OCPI: that is no node below it.
        /// </summary>
        public Func<String, String?>?              WhyItLeadsToNoSuchNode    { get; set; }

        /// <summary>
        /// Every set of credentials, newest first.
        /// </summary>
        public IReadOnlyList<AuthenticationEntry>  Authentications
        {
            get
            {
                lock (updateLock)
                    return [.. authentications.Values.OrderByDescending(entry => entry.CreatedAt)];
            }
        }

        /// <summary>
        /// Every connection, newest first.
        /// </summary>
        public IReadOnlyList<ConnectionEntry> Connections
        {
            get
            {
                lock (updateLock)
                {
                    CheckEverything();
                    return [.. connections.Values.OrderByDescending(entry => entry.CreatedAt)];
                }
            }
        }

        /// <summary>
        /// Every peer, oldest first, with the ids of its endpoints - which are
        /// the connections above.
        /// </summary>
        public IReadOnlyList<PeerEntry> Peers
        {
            get
            {
                lock (updateLock)
                    return [.. OrderedPeers()];
            }
        }

        /// <summary>
        /// The peer the given connection is an endpoint of.
        /// </summary>
        public PeerEntry? PeerOf(String ConnectionId)
        {
            lock (updateLock)
                return PeerOfUnlocked(ConnectionId);
        }

        /// <summary>
        /// What the endpoints of the given peer carry - for one without
        /// endpoints, what a connection that says nothing does.
        /// </summary>
        public ConnectionUse UseOf(PeerEntry Peer)
        {
            lock (updateLock)
                return UseOfUnlocked(Peer);
        }

        /// <summary>
        /// The primary of every protocol that has one: that of the protocol the
        /// rules give one by itself - the back end in charge of this node -, and
        /// that of any other protocol somebody made one of (round 3 of
        /// Node-Connections-Concept.md).
        /// </summary>
        public IReadOnlyDictionary<ConnectionUse, PeerEntry> Primaries
        {
            get
            {
                lock (updateLock)
                    return peers.Values.
                               Where       (peer => peer.Role == PeerRole.Primary).
                               GroupBy     (UseOfUnlocked).
                               ToDictionary(sameUse => sameUse.Key,
                                            sameUse => sameUse.First());
            }
        }

        /// <summary>
        /// What became of connections.json when the peers were made of it, if
        /// they were.
        /// </summary>
        public PeerMigration? Migration { get; private set; }

        /// <summary>
        /// How many CloseConnection requests one sender may make of this node
        /// in a minute, unless it was said otherwise ("CSMS Migration with
        /// EVQI Transport Extensions", section 11, decided 2026-12-05).
        /// </summary>
        public const UInt32 DefaultCloseConnectionsPerMinute  = 3;

        /// <summary>
        /// How many TestConnection requests one sender may make of this node in
        /// a minute, unless it was said otherwise.
        /// </summary>
        public const UInt32 DefaultTestConnectionsPerMinute   = 5;

        /// <summary>
        /// How many CloseConnection requests one sender may make of this node
        /// in a minute; 0 refuses every one.
        /// </summary>
        public UInt32 CloseConnectionsPerMinute { get; private set; } = DefaultCloseConnectionsPerMinute;

        /// <summary>
        /// How many TestConnection requests one sender may make of this node in
        /// a minute; 0 refuses every one.
        /// </summary>
        public UInt32 TestConnectionsPerMinute  { get; private set; } = DefaultTestConnectionsPerMinute;

        /// <summary>
        /// Say how many CloseConnection and TestConnection requests one sender
        /// may make of this node in a minute; null leaves one as it is.
        /// </summary>
        public Boolean TrySetConnectionRequestLimits(UInt32?                           CloseConnectionsPerMinute,
                                                     UInt32?                           TestConnectionsPerMinute,
                                                     [NotNullWhen(false)] out String?  Error)
        {

            lock (updateLock)
            {

                var close  = this.CloseConnectionsPerMinute;
                var test   = this.TestConnectionsPerMinute;

                this.CloseConnectionsPerMinute  = CloseConnectionsPerMinute ?? close;
                this.TestConnectionsPerMinute   = TestConnectionsPerMinute  ?? test;

                if (this.CloseConnectionsPerMinute == close && this.TestConnectionsPerMinute == test)
                {
                    Error = null;
                    return true;
                }

                if (!TrySaveConnections(out Error))
                {
                    this.CloseConnectionsPerMinute  = close;
                    this.TestConnectionsPerMinute   = test;
                    return false;
                }

                Notice(LogLevel.Notice, $"One sender may ask this node to close {this.CloseConnectionsPerMinute} and to test {this.TestConnectionsPerMinute} connections a minute now.");
                return true;

            }

        }

        private JObject? ConnectionRequestLimitsJSON()
        {

            var json = new JObject();

            if (CloseConnectionsPerMinute != DefaultCloseConnectionsPerMinute)
                json.Add(new JProperty("closeConnectionsPerMinute", CloseConnectionsPerMinute));

            if (TestConnectionsPerMinute  != DefaultTestConnectionsPerMinute)
                json.Add(new JProperty("testConnectionsPerMinute",  TestConnectionsPerMinute));

            return json.Count > 0 ? json : null;

        }

        /// <summary>
        /// How often the way the given connection is made was changed since
        /// this store was made: its address, its version, whether it connects by
        /// itself, the credentials it names or what they hold, its certificate,
        /// the host key somebody pinned and how it is trusted.
        /// </summary>
        /// <remarks>
        /// What the station compares with the revision it connected with, to connect a
        /// changed connection again at once. A description written anew, a host
        /// key learned on first use or a signed pin set taken are no change of
        /// it: the connection that is up stays up.
        /// </remarks>
        public Int64 ConnectionRevisionOf(String ConnectionId)
        {
            lock (updateLock)
                return connectionRevisions.GetValueOrDefault(ConnectionId);
        }

        /// <summary>
        /// The revision of the given connection from which on one that is up
        /// is hung up for the change - see <see cref="ConnectionRevisionOf"/>.
        /// </summary>
        /// <remarks>
        /// A change the system makes by itself - the certificate a CSMS signed,
        /// a signed pin set that makes a connection key-pinned or no longer -
        /// closes no connection that is up: only an explicit command does
        /// ("CSMS Migration with EVQI Transport Extensions", section 3.5). It
        /// raises the revision, but not this one, and is taken the next time
        /// the connection is made: when it dropped, or was hung up. A
        /// connection that is up with a revision at or above this one stays
        /// up.
        /// </remarks>
        public Int64 HangsUpFromRevisionOf(String ConnectionId)
        {
            lock (updateLock)
                return Math.Min(hangsUpFromRevisions.GetValueOrDefault(ConnectionId),
                                connectionRevisions. GetValueOrDefault(ConnectionId));
        }

        /// <summary>
        /// How often the given connection was saved since this store was made,
        /// changed or not.
        /// </summary>
        /// <remarks>
        /// What the station compares with the count it connected with, to dial
        /// a connection that waits after an answer that meant no at once when
        /// somebody saves it as it is - having set it right at the far end
        /// (Achim, 2026-12-03). A connection that is up is not connected again
        /// for it.
        /// </remarks>
        public Int64 ConnectionSavesOf(String ConnectionId)
        {
            lock (updateLock)
                return connectionSaves.GetValueOrDefault(ConnectionId);
        }

        #endregion

        #region Events

        /// <summary>
        /// Something happened here that belongs in the log of the station: a
        /// connection written down, a login removed, a file that could not be
        /// read, the connections made peers.
        /// </summary>
        /// <remarks>
        /// What is said while the store is being made, before anybody can have
        /// listened, is kept and told to the first one who does: the store reads
        /// its files when it is made, and a file that cannot be read, or the
        /// peers made of connections.json, would otherwise be told to nobody.
        /// </remarks>
        public event Action<LogLevel, String>? OnNotice
        {

            add
            {

                List<(LogLevel Level, String Message)>? untoldSoFar;

                lock (updateLock)
                {
                    onNotice    += value;
                    untoldSoFar  = untold;
                    untold       = null;
                }

                foreach (var (level, message) in untoldSoFar ?? [])
                    value?.Invoke(level, message);

            }

            remove
            {
                lock (updateLock)
                    onNotice -= value;
            }

        }

        private Action<LogLevel, String>?                 onNotice;
        private List<(LogLevel Level, String Message)>?   untold = [];

        /// <summary>
        /// Tell whoever listens, or keep it for the first one who will.
        /// </summary>
        private void Notice(LogLevel Level, String Message)
        {

            if (onNotice is Action<LogLevel, String> listeners)
                listeners(Level, Message);

            else if (untold is not null && untold.Count < 1000)
                untold.Add((Level, Message));

        }

        #endregion

        #region Constructor(s)

        /// <summary>
        /// The connections and credentials in the given directory; it need not
        /// exist yet.
        /// </summary>
        /// <remarks>
        /// A directory named <see cref="DefaultDirectoryName"/> that is not there
        /// yet, beside one named <see cref="OldDirectoryName"/>, is that one: it
        /// is moved, once, as a whole - see <see cref="MoveTheOldDirectory"/>.
        /// </remarks>
        /// <param name="Path">The directory.</param>
        /// <param name="TimeProvider">What the time is.</param>
        /// <param name="NodeNoun">What the node calls itself.</param>
        /// <param name="Rules">What this kind of node writes down as a connection, and what its protocols say of their connections; untold, nothing a protocol says.</param>
        public ConnectionStore(String?           Path           = null,
                               TimeProvider?     TimeProvider   = null,
                               String?           NodeNoun       = null,
                               ConnectionRules?  Rules          = null)
        {

            this.TimeProvider  = TimeProvider ?? System.TimeProvider.System;
            this.nodeNoun      = NodeNoun;
            this.Rules         = Rules ?? new ();
            this.Path          = MoveTheOldDirectory(System.IO.Path.GetFullPath(Path ?? DefaultDirectoryName));

            Reload();

        }

        #endregion


        #region (private) MoveTheOldDirectory(Path)

        /// <summary>
        /// The directory the store is in: the given one, after the one it was
        /// called before round 3 is moved to it where that is still there and
        /// the given one is not yet.
        /// </summary>
        /// <remarks>
        /// <para>
        /// Moved and not copied, as Achim decided: a move within one directory
        /// is one step that either happens or does not, and every file in it -
        /// the credentials, the private keys of the SSH client in their
        /// directory - keeps who may read it. A copy would have to give each of
        /// them its restriction again, and would leave two directories that
        /// drift apart. A version of the node from before, started afterwards,
        /// finds no connections where it looks.
        /// </para>
        /// <para>
        /// Where it cannot be moved - something holds it open, the directory
        /// above is not writable - the store stays in the old one, and says so:
        /// a node that starts with its connections is worth more than one in a
        /// directory with the right name. It is tried again at the next start.
        /// </para>
        /// <para>
        /// Only where the given directory is named <see cref="DefaultDirectoryName"/>:
        /// a store somebody put elsewhere on purpose is left where it was put.
        /// </para>
        /// </remarks>
        /// <param name="Path">The directory the store was given, in full.</param>
        private String MoveTheOldDirectory(String Path)
        {

            var given = Path.TrimEnd(System.IO.Path.DirectorySeparatorChar, System.IO.Path.AltDirectorySeparatorChar);

            if (System.IO.Path.GetFileName(given) != DefaultDirectoryName ||
                Directory.Exists(given) ||
                File.     Exists(given) ||
                System.IO.Path.GetDirectoryName(given) is not String parent)
            {
                return Path;
            }

            var old = System.IO.Path.Combine(parent, OldDirectoryName);

            if (!Directory.Exists(old))
                return Path;

            try
            {

                Directory.Move(old, given);

                Notice(LogLevel.Info, $"The connections are in '{given}' now: '{old}' was moved there, as a {NodeNoun}'s connections are no longer OCPP's alone. " +
                                      $"A version of this {NodeNoun} from before would look for them where they were.");

                return given;

            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {

                Notice(LogLevel.Warning, $"The connections could not be moved from '{old}' to '{given}' ({e.Message}), and are read where they are. " +
                                         "It is tried again at the next start.");

                return old;

            }

        }

        #endregion


        #region Reload()

        /// <summary>
        /// Read both files again, from nothing.
        /// </summary>
        /// <remarks>
        /// <para>
        /// A record that cannot be read is skipped with a line in the log
        /// rather than thrown: one connection written down wrongly must not
        /// stop a station that has another which works, and the one that works
        /// is frequently the one keeping it reachable.
        /// </para>
        /// <para>
        /// What was read is told as every change is, by OnConnectionsChanged:
        /// a connection a hand changed in the file in how it is connected has
        /// a new revision, and is connected again by whoever connects it; and
        /// by OnServerPinsChanged, as the file's, where what its server is held
        /// to changed.
        /// </para>
        /// </remarks>
        public void Reload()
        {

            // What each server was held to, to tell what a hand changed in the
            // file - of a connection that goes where it went.
            var pinsChanged = new List<(ConnectionEntry Connection, protocols.WWCP.Node.Configuration.ServerPins? Before)>();
            var keysChanged = new List<(ConnectionEntry Connection, String? Before)>();

            lock (updateLock)
            {

                var before = connections.Values.ToDictionary(entry => entry.Id, entry => entry.Copy());

                authentications.Clear();
                connections.    Clear();

                foreach (var json in Read(AuthenticationsFileName))
                {
                    if (AuthenticationEntry.TryParse(json, out var entry, out var problem, NodeNoun))
                        authentications[entry.Id] = entry;
                    else
                        Notice(LogLevel.Warning, $"A set of credentials could not be read: {problem}");
                }

                peers.Clear();
                peerProfiles.Clear();
                peerPresetsWritten.Clear();
                Migration = null;

                if (File.Exists(System.IO.Path.Combine(Path, PeersFileName)))
                    ReadPeers();

                else
                {

                    foreach (var json in Read(ConnectionsFileName))
                    {
                        if (ConnectionEntry.TryParse(json, out var entry, out var problem, NodeNoun))
                            connections[entry.Id] = entry;
                        else
                            Notice(LogLevel.Warning, $"A connection could not be read: {problem}");
                    }

                    if (connections.Count > 0)
                        Migrate();

                }

                pinSetSigners.Clear();

                foreach (var json in Read(PinSetSignersFileName))
                {
                    if (PinSetSigner.TryParse(json) is PinSetSigner signer)
                        pinSetSigners.Add(signer);
                    else
                        Notice(LogLevel.Warning, $"A signer of pin sets could not be read: {json.ToString(Newtonsoft.Json.Formatting.None)}");
                }

                // What was read is what the rights are from here on: told when
                // they change, not now.
                TellRightsChanges(false);

                foreach (var entry in connections.Values)
                {

                    if (!before.TryGetValue(entry.Id, out var was))
                        continue;

                    if (ChangesHowItIsConnected(was, entry))
                        BumpConnectionRevision(entry.Id);

                    if (was.URL == entry.URL &&
                        !(was.Pins ?? protocols.WWCP.Node.Configuration.ServerPins.None).SameAs(entry.Pins))
                        pinsChanged.Add((entry.Copy(), was.Pins));

                    if (was.URL == entry.URL && entry.IsSSH && was.SshHostKey != entry.SshHostKey)
                        keysChanged.Add((entry.Copy(), was.SshHostKey));

                }

            }

            foreach (var (connection, pinsBefore) in pinsChanged)
                TellServerPins(connection, pinsBefore, ChangeOrigin.File);

            foreach (var (connection, keysBefore) in keysChanged)
                TellSshHostKeys(connection, keysBefore, ChangeOrigin.File);

            // Told outside the lock, as after every change.
            if (OnConnectionsChanged is Action changed)
                Task.Run(changed);

        }

        #endregion

        #region (private) Read(FileName) / TrySaveAuthentications(out Error) / TrySaveConnections(out Error)

        /// <summary>
        /// Called under the lock.
        /// </summary>
        private IEnumerable<JObject> Read(String FileName)
        {

            var file = System.IO.Path.Combine(Path, FileName);

            if (!File.Exists(file))
                return [];

            try
            {
                return JArray.Parse(File.ReadAllText(file)).OfType<JObject>().ToArray();
            }
            catch (Exception e)
            {
                Notice(LogLevel.Error, $"'{FileName}' could not be read and is being ignored: {e.Message}");
                return [];
            }

        }

        /// <summary>
        /// The credentials, written out. Called under the lock, once a change
        /// of them is made, and before it is said to be.
        /// </summary>
        /// <remarks>
        /// They hold the secrets, so they are written the way the private keys
        /// next door are - and the mode goes on at creation, not afterwards.
        /// </remarks>
        private Boolean TrySaveAuthentications([NotNullWhen(false)] out String? Error)
        {

            if (inTransaction)
            {
                transactionAuthenticationsDirty = true;
                Error = null;
                return true;
            }

            return TrySave(AuthenticationsFileName,
                           new JArray(authentications.Values.
                                          OrderBy(entry => entry.CreatedAt).
                                          Select (entry => entry.ToJSON(IncludeSecrets: true))),
                           true,
                           out Error);

        }

        /// <summary>
        /// The peers and their endpoints - the connections - written out to
        /// peers.json. Called under the lock, once a change of them is made,
        /// and before it is said to be.
        /// </summary>
        private Boolean TrySaveConnections([NotNullWhen(false)] out String?  Error,
                                           TimeSpan?                         NotifyDelay   = null)
        {

            if (inTransaction)
            {
                transactionConnectionsDirty = true;
                Error = null;
                return true;
            }

            var json = new JObject(
                           new JProperty("peers", new JArray(
                               OrderedPeers().Select(peer => peer.ToJSON(peer.EndpointIds.
                                                                             Where (connections.ContainsKey).
                                                                             Select(id => connections[id])))))
                       );

            if (Migration is not null)
                json.Add(new JProperty("migration", Migration.ToJSON()));

            // Only where it says something other than the defaults.
            if (ConnectionRequestLimitsJSON() is JObject limits)
                json.Add(new JProperty("requestLimits", limits));

            PeerProfilesJSON(json);

            if (!TrySave(PeersFileName, json, false, out Error))
                return false;

            TellRightsChanges(true);

            // Told outside the lock, so that whoever follows may ask again.
            if (OnConnectionsChanged is Action changed)
            {
                if (NotifyDelay is TimeSpan wait && wait > TimeSpan.Zero)
                    _ = Task.Run(async () => {
                        await Task.Delay(wait).ConfigureAwait(false);
                        changed();
                    });
                else
                    Task.Run(changed);
            }

            return true;

        }

        private Boolean TrySavePinSetSigners([NotNullWhen(false)] out String? Error)
        {

            if (inTransaction)
            {
                transactionPinSetSignersDirty = true;
                Error = null;
                return true;
            }

            return TrySave(PinSetSignersFileName,
                           new JArray(pinSetSigners.Select(signer => signer.ToJSON())),
                           false,
                           out Error);

        }

        /// <summary>
        /// The connections were changed and saved: written down, changed, taken
        /// away, a host key learned or forgotten, a pin set taken.
        /// </summary>
        public event Action? OnConnectionsChanged;

        /// <summary>
        /// What the server of a wss:// connection is held to beside its CA was
        /// changed: the connection as it is now, what it was held to before
        /// (null for nothing), and who changed it - see ChangeOrigin -, or null
        /// where nobody said. Told when somebody changed it, through
        /// TryUpdateConnection or TrySetPins, and for every connection whose
        /// pins a reload found changed in the file ("file"); a pin learned on
        /// first use and a signed pin set are told by news of their own.
        /// </summary>
        /// <remarks>
        /// Told after the change was saved, outside the lock, one listener after
        /// the other; one that throws is written to the log and keeps the rest
        /// from nothing.
        /// </remarks>
        public event Action<ConnectionEntry, protocols.WWCP.Node.Configuration.ServerPins?, String?>? OnServerPinsChanged;

        /// <summary>
        /// Tell OnServerPinsChanged, outside the lock.
        /// </summary>
        private void TellServerPins(ConnectionEntry                                Connection,
                                    protocols.WWCP.Node.Configuration.ServerPins?  Before,
                                    String?                                        Origin)
        {

            if (inTransaction && transactionDeferredEvents is not null)
            {
                var snapshot = Connection.Copy();
                transactionDeferredEvents.Add(() => TellServerPins(snapshot, Before, Origin));
                return;
            }

            if (OnServerPinsChanged is not Action<ConnectionEntry, protocols.WWCP.Node.Configuration.ServerPins?, String?> changed)
                return;

            foreach (var listener in changed.GetInvocationList().Cast<Action<ConnectionEntry, protocols.WWCP.Node.Configuration.ServerPins?, String?>>())
            {
                try
                {
                    listener(Connection, Before, Origin);
                }
                catch (Exception e)
                {
                    Notice(LogLevel.Warning, $"Telling that '{Connection.Description.FirstText()}' holds its server to something else failed: {e.Message}");
                }
            }

        }

        /// <summary>
        /// What the server of an ssh:// connection is held to - its host keys
        /// and CAs - was changed: the connection as it is now, its host keys
        /// as they were written before (null for none), and who changed it -
        /// see ChangeOrigin -, or null where nobody said. Told when somebody
        /// changed it through TryUpdateConnection, a signed pin set or the
        /// confirmation of a key, and for every connection a reload found
        /// changed in the file ("file") - of a connection that still goes where
        /// it went. A key learned on first use is told by news of its own.
        /// </summary>
        public event Action<ConnectionEntry, String?, String?>? OnSshHostKeysChanged;

        /// <summary>
        /// Tell OnSshHostKeysChanged, outside the lock.
        /// </summary>
        private void TellSshHostKeys(ConnectionEntry  Connection,
                                     String?          Before,
                                     String?          Origin)
        {

            if (inTransaction && transactionDeferredEvents is not null)
            {
                var snapshot = Connection.Copy();
                transactionDeferredEvents.Add(() => TellSshHostKeys(snapshot, Before, Origin));
                return;
            }

            if (OnSshHostKeysChanged is not Action<ConnectionEntry, String?, String?> changed)
                return;

            foreach (var listener in changed.GetInvocationList().Cast<Action<ConnectionEntry, String?, String?>>())
            {
                try
                {
                    listener(Connection, Before, Origin);
                }
                catch (Exception e)
                {
                    Notice(LogLevel.Warning, $"Telling that '{Connection.Description.FirstText()}' holds its SSH server to something else failed: {e.Message}");
                }
            }

        }

        private readonly List<PinSetSigner> pinSetSigners = [];

        /// <summary>
        /// The keys a pin set is believed of, in the order they were written down.
        /// </summary>
        public IReadOnlyList<PinSetSigner> PinSetSigners
        {
            get
            {
                lock (updateLock)
                    return [.. pinSetSigners];
            }
        }

        /// <summary>
        /// Write down a key a pin set is believed of.
        /// </summary>
        public Boolean TryAddPinSetSigner(String?                           PublicKey,
                                          String?                           Description,
                                          [NotNullWhen(false)] out String?  Error,
                                          out Boolean                       NotSaved)
        {

            NotSaved = false;

            if (!PinSetSigner.TryNormalize(PublicKey, out var publicKey, out Error))
                return false;

            var description = (Description ?? "").Trim();

            if (description.Length == 0 || description.Length > ConnectionEntry.MaxDescriptionLength)
            {
                Error = $"Say whose key it is, in at most {ConnectionEntry.MaxDescriptionLength} characters.";
                return false;
            }

            lock (updateLock)
            {

                if (pinSetSigners.Any(signer => signer.PublicKey == publicKey))
                {
                    Error = "That key is written down already.";
                    return false;
                }

                var signer = new PinSetSigner(publicKey, description, TimeProvider.GetUtcNow());

                pinSetSigners.Add(signer);

                if (!TrySavePinSetSigners(out Error))
                {
                    pinSetSigners.Remove(signer);
                    NotSaved = true;
                    return false;
                }

                Notice(LogLevel.Notice, $"A pin set signed by '{description}' ({publicKey}) is believed from now on.");
                return true;

            }

        }

        /// <summary>
        /// Take away a key a pin set is believed of.
        /// </summary>
        public Boolean TryRemovePinSetSigner(String?                           PublicKey,
                                             [NotNullWhen(false)] out String?  Error,
                                             out Boolean                       NotSaved)
        {

            NotSaved = false;

            if (!PinSetSigner.TryNormalize(PublicKey, out var publicKey, out Error))
                return false;

            lock (updateLock)
            {

                var signer = pinSetSigners.FirstOrDefault(signer => signer.PublicKey == publicKey);

                if (signer is null)
                {
                    Error = "That key is not written down here.";
                    return false;
                }

                pinSetSigners.Remove(signer);

                if (!TrySavePinSetSigners(out Error))
                {
                    pinSetSigners.Add(signer);
                    NotSaved = true;
                    return false;
                }

                Notice(LogLevel.Notice, $"A pin set signed by '{signer.Description}' is no longer believed.");
                return true;

            }

        }

        /// <summary>
        /// One of the two files, written whole: to a file of its own first, and
        /// moved over the old one, so that it is the old one or the new one and
        /// never half of each.
        /// </summary>
        /// <remarks>
        /// Whole files rather than one record at a time: there are a handful
        /// of these, and a rewrite that either happened or did not is easier
        /// to reason about than a directory half-way through being changed.
        /// Only the file that was changed is written. Where it cannot be, the
        /// caller puts the change back: both files were written in place, and
        /// one that could not be threw out of a change already made - the page
        /// was answered 500 by the web server, and the station went on with
        /// what it had not kept until it was started again.
        /// </remarks>
        /// <param name="FileName">Which of the two.</param>
        /// <param name="Entries">What it is to hold.</param>
        /// <param name="OwnerOnly">Whether only its owner may read it.</param>
        /// <param name="Error">Why it was not written.</param>
        private Boolean TrySave(String                            FileName,
                                JToken                            Entries,
                                Boolean                           OwnerOnly,
                                [NotNullWhen(false)] out String?  Error)
        {

            var file       = System.IO.Path.Combine(Path, FileName);
            var temporary  = file + ".tmp";

            try
            {

                Directory.CreateDirectory(Path);

                // Made anew, so that the mode goes on at its creation: one left
                // over from before would keep the mode it was made with.
                File.Delete(temporary);

                if (OwnerOnly)
                    OwnerOnlyFile.Write(temporary, Entries.ToString(Formatting.Indented));

                else
                    File.WriteAllText(temporary, Entries.ToString(Formatting.Indented));

                File.Move(temporary, file, overwrite: true);

                Error = null;
                return true;

            }
            catch (Exception e)
            {

                // What holds the secrets is not left lying about beside them.
                try
                {
                    if (File.Exists(temporary))
                        File.Delete(temporary);
                }
                catch
                { }

                Error = $"'{file}' could not be written: {e.Message}";
                return false;

            }

        }

        #endregion

        #region (private static) NewId()

        /// <summary>
        /// A fresh identification, which is only ever compared and never read
        /// out loud.
        /// </summary>
        private static String NewId()
            => Convert.ToHexString(RandomNumberGenerator.GetBytes(8)).ToLowerInvariant();

        #endregion


        #region TryAddBasicAuthentication(Login, Password,     Description, out Id, out Error [, out NotSaved])

        /// <summary>
        /// Write down HTTP Basic credentials: a login and a password.
        /// </summary>
        /// <param name="Login">The name the other end knows this node by.</param>
        /// <param name="Password">The password.</param>
        /// <param name="Description">What the credentials are for, e.g. "CSMS login".</param>
        public Boolean TryAddPasswordAuthentication(User_Id?                          Login,
                                                    String?                           Password,
                                                    I18NString?                       Description,
                                                    [NotNullWhen(true)]  out String?  Id,
                                                    [NotNullWhen(false)] out String?  Error)

            => TryAddBasicAuthentication(
                   Login,
                   Password,
                   Description,
                   out Id,
                   out Error,
                   out _
               );


        /// <summary>
        /// Write down HTTP Basic credentials - and say whether a refusal was
        /// the file's rather than theirs.
        /// </summary>
        /// <param name="Login">The name the other end knows this node by.</param>
        /// <param name="Password">The password.</param>
        /// <param name="Description">What the credentials are for, e.g. "CSMS login".</param>
        /// <param name="NotSaved">True where the file of the credentials could not be written: nothing about them was wrong, and they were not taken.</param>
        public Boolean TryAddBasicAuthentication(User_Id?                          Login,
                                                 String?                           Password,
                                                 I18NString?                       Description,
                                                 [NotNullWhen(true)]  out String?  Id,
                                                 [NotNullWhen(false)] out String?  Error,
                                                 out Boolean                       NotSaved)
        {

            Id        = null;
            NotSaved  = false;

            if (!AuthenticationEntry.ValidateBasic(Description, Login, Password, out Error))
                return false;

            if (String.IsNullOrWhiteSpace(Password))
            {
                Error = "A password is needed. It can be changed later without being shown again, but it has to be set once.";
                return false;
            }

            if (!HTTPBasicAuthentication.TryCreate(Login!.Value.ToString(), Password.Trim(), out var basic))
            {
                Error = $"A login is needed: it is the name the other end knows this {NodeNoun} by.";
                return false;
            }

            return TryAdd(
                       AuthenticationEntry.Kept(Description!),
                       basic,
                       out Id,
                       out Error,
                       out NotSaved
                   );

        }

        #endregion

        #region TryAddTOTPAuthentication (Login, SharedSecret, Description, out Id, out Error [, out NotSaved], ...)

        /// <summary>
        /// Write down HTTP TOTP credentials: a login and the shared secret a
        /// time-based one-time password is worked out from.
        /// </summary>
        /// <param name="Login">The name the other end knows this node by.</param>
        /// <param name="SharedSecret">The shared secret.</param>
        /// <param name="Description">What the credentials are for, e.g. "CSMS login".</param>
        /// <param name="ValiditySeconds">How long one password is good for; none, or no seconds, for the default.</param>
        /// <param name="Length">How many characters it has; none for the default.</param>
        /// <param name="Alphabet">Which characters it is drawn from; none for the default.</param>
        /// <param name="HashAlgorithm">"SHA256", "SHA384" or "SHA512"; none for HMAC-SHA256.</param>
        /// <param name="TLSChannelBinding">Whether the password is bound to the TLS session it is sent over; none for unbound.</param>
        public Boolean TryAddTOTPAuthentication(User_Id?                          Login,
                                                String?                           SharedSecret,
                                                I18NString?                       Description,
                                                [NotNullWhen(true)]  out String?  Id,
                                                [NotNullWhen(false)] out String?  Error,
                                                Double?                           ValiditySeconds     = null,
                                                UInt32?                           Length              = null,
                                                String?                           Alphabet            = null,
                                                String?                           HashAlgorithm       = null,
                                                Boolean?                          TLSChannelBinding   = null)

            => TryAddTOTPAuthentication(
                   Login,
                   SharedSecret,
                   Description,
                   out Id,
                   out Error,
                   out _,
                   ValiditySeconds,
                   Length,
                   Alphabet,
                   HashAlgorithm,
                   TLSChannelBinding
               );

        /// <summary>
        /// Write down HTTP TOTP credentials - and say whether a refusal was
        /// the file's rather than theirs.
        /// </summary>
        /// <param name="Login">The name the other end knows this node by.</param>
        /// <param name="SharedSecret">The shared secret.</param>
        /// <param name="Description">What the credentials are for, e.g. "CSMS login".</param>
        /// <param name="NotSaved">True where the file of the credentials could not be written: nothing about them was wrong, and they were not taken.</param>
        /// <param name="ValiditySeconds">How long one password is good for; none, or no seconds, for the default.</param>
        /// <param name="Length">How many characters it has; none for the default.</param>
        /// <param name="Alphabet">Which characters it is drawn from; none for the default.</param>
        /// <param name="HashAlgorithm">"SHA256", "SHA384" or "SHA512"; none for HMAC-SHA256.</param>
        /// <param name="TLSChannelBinding">Whether the password is bound to the TLS session it is sent over; none for unbound.</param>
        public Boolean TryAddTOTPAuthentication(User_Id?                          Login,
                                                String?                           SharedSecret,
                                                I18NString?                       Description,
                                                [NotNullWhen(true)]  out String?  Id,
                                                [NotNullWhen(false)] out String?  Error,
                                                out Boolean                       NotSaved,
                                                Double?                           ValiditySeconds     = null,
                                                UInt32?                           Length              = null,
                                                String?                           Alphabet            = null,
                                                String?                           HashAlgorithm       = null,
                                                Boolean?                          TLSChannelBinding   = null)
        {

            Id        = null;
            NotSaved  = false;

            if (!AuthenticationEntry.ValidateTOTP(Description, Login, SharedSecret, Alphabet, Length, out Error))
                return false;

            if (String.IsNullOrWhiteSpace(SharedSecret))
            {
                Error = "A shared secret is needed. It can be changed later without being shown again, but it has to be set once.";
                return false;
            }

            if (!HTTPTOTPAuthentication.TryCreate(Login!.Value.ToString(),
                                                  AuthenticationEntry.TOTPConfigOf(SharedSecret,
                                                                                   ValiditySeconds,
                                                                                   Length,
                                                                                   Alphabet,
                                                                                   HashAlgorithm,
                                                                                   // Left out, unbound,
                                                                                   // see AuthenticationEntry.TLSChannelBinding.
                                                                                   TLSChannelBinding ?? false),
                                                  out var totp))
            {
                Error = $"A login is needed: it is the name the other end knows this {NodeNoun} by.";
                return false;
            }

            return TryAdd(AuthenticationEntry.Kept(Description!), totp, out Id, out Error, out NotSaved);

        }

        #endregion

        #region TryAddTokenAuthentication(Token,               Description, out Id, out Error [, out NotSaved])

        /// <summary>
        /// Write down HTTP Token credentials: a token and nothing else.
        /// </summary>
        /// <param name="Token">The token.</param>
        /// <param name="Description">What the credentials are for, e.g. "CSMS login".</param>
        public Boolean TryAddTokenAuthentication(String?                           Token,
                                                 I18NString?                       Description,
                                                 [NotNullWhen(true)]  out String?  Id,
                                                 [NotNullWhen(false)] out String?  Error)

            => TryAddTokenAuthentication(
                   Token,
                   Description,
                   out Id,
                   out Error,
                   out _
               );

        /// <summary>
        /// Write down HTTP Token credentials - and say whether a refusal was
        /// the file's rather than theirs.
        /// </summary>
        /// <param name="Token">The token.</param>
        /// <param name="Description">What the credentials are for, e.g. "CSMS login".</param>
        /// <param name="NotSaved">True where the file of the credentials could not be written: nothing about them was wrong, and they were not taken.</param>
        public Boolean TryAddTokenAuthentication(String?                           Token,
                                                 I18NString?                       Description,
                                                 [NotNullWhen(true)]  out String?  Id,
                                                 [NotNullWhen(false)] out String?  Error,
                                                 out Boolean                       NotSaved)
        {

            Id        = null;
            NotSaved  = false;

            if (!AuthenticationEntry.ValidateToken(Description, Token, out Error))
                return false;

            if (!HTTPTokenAuthentication.TryCreate(Token ?? "", out var token))
            {
                Error = "A token is needed. It can be changed later without being shown again, but it has to be set once.";
                return false;
            }

            return TryAdd(AuthenticationEntry.Kept(Description!), token, out Id, out Error, out NotSaved);

        }

        #endregion

        #region (private) TryAdd(Description, Authentication, out Id, out Error, out NotSaved)

        /// <summary>
        /// Write down credentials that were found to be right.
        /// </summary>
        private Boolean TryAdd(I18NString                         Description,
                               IHTTPAuthentication               Authentication,
                               [NotNullWhen(true)]  out String?  Id,
                               [NotNullWhen(false)] out String?  Error,
                               out Boolean                       NotSaved)
        {

            Id        = null;
            NotSaved  = false;

            lock (updateLock)
            {

                var entry = new AuthenticationEntry(
                                NewId(),
                                Description,
                                Authentication,
                                TimeProvider.GetUtcNow()
                            );

                authentications[entry.Id] = entry;

                if (!TrySaveAuthentications(out Error))
                {
                    authentications.Remove(entry.Id);
                    NotSaved = true;
                    return false;
                }

                Notice(LogLevel.Info, $"Credentials written down: {entry}.");

                Id = entry.Id;
                return true;

            }

        }

        #endregion


        #region TryUpdateBasicAuthentication(Id, Login, Password,     Description, out Error [, out NotSaved])

        /// <summary>
        /// Change one set of credentials to HTTP Basic, or change the HTTP
        /// Basic credentials they are.
        /// </summary>
        /// <remarks>
        /// An empty password keeps whatever is already there. That is the
        /// whole reason this is not a delete and an add: somebody fixing a
        /// description should not have to know the password, and asking them
        /// for it again is how a password ends up written on a sticky note.
        /// </remarks>
        /// <param name="Id">Which credentials.</param>
        /// <param name="Login">The name the other end knows this node by.</param>
        /// <param name="Password">The password; none to keep the one there is.</param>
        /// <param name="Description">What the credentials are for.</param>
        public Boolean TryUpdateBasicAuthentication(String?                           Id,
                                                    User_Id?                          Login,
                                                    String?                           Password,
                                                    I18NString?                       Description,
                                                    [NotNullWhen(false)] out String?  Error)

            => TryUpdateBasicAuthentication(
                   Id,
                   Login,
                   Password,
                   Description,
                   out Error,
                   out _
               );

        /// <summary>
        /// Change one set of credentials to HTTP Basic - and say whether a
        /// refusal was the file's rather than the change's.
        /// </summary>
        /// <param name="Id">Which credentials.</param>
        /// <param name="Login">The name the other end knows this node by.</param>
        /// <param name="Password">The password; none to keep the one there is.</param>
        /// <param name="Description">What the credentials are for.</param>
        /// <param name="NotSaved">True where the file of the credentials could not be written: nothing about the change was wrong, and they stay as they were.</param>
        public Boolean TryUpdateBasicAuthentication(String?                           Id,
                                                    User_Id?                          Login,
                                                    String?                           Password,
                                                    I18NString?                       Description,
                                                    [NotNullWhen(false)] out String?  Error,
                                                    out Boolean                       NotSaved)
        {

            NotSaved = false;

            if (!AuthenticationEntry.ValidateBasic(Description, Login, Password, out Error))
                return false;

            return TryUpdate(
                       Id,
                       AuthenticationEntry.Kept(Description!),
                       AuthenticationKind.Basic,
                       (AuthenticationEntry was, out String? error) => {

                           var password = String.IsNullOrWhiteSpace(Password)
                                              ? was.ToBasicAuthentication()?.Password
                                              : Password.Trim();

                           if (password is null)
                           {
                               error = NeedsASecret(was, AuthenticationKind.Basic);
                               return null;
                           }

                           error = null;
                           return HTTPBasicAuthentication.Create(Login!.Value.ToString(), password);

                       },
                       out Error,
                       out NotSaved
                   );

        }

        #endregion

        #region TryUpdateTOTPAuthentication (Id, Login, SharedSecret, Description, out Error [, out NotSaved], ...)

        /// <summary>
        /// Change one set of credentials to HTTP TOTP, or change the HTTP TOTP
        /// credentials they are. An empty shared secret keeps whatever is
        /// already there, see <see cref="TryUpdateBasicAuthentication(String?, String?, String?, String?, out String?)"/>.
        /// </summary>
        /// <param name="Id">Which credentials.</param>
        /// <param name="Login">The name the other end knows this node by.</param>
        /// <param name="SharedSecret">The shared secret; none to keep the one there is.</param>
        /// <param name="Description">What the credentials are for.</param>
        /// <param name="ValiditySeconds">How long one password is good for; none, or no seconds, for the default.</param>
        /// <param name="Length">How many characters it has; none for the default.</param>
        /// <param name="Alphabet">Which characters it is drawn from; none for the default.</param>
        /// <param name="HashAlgorithm">"SHA256", "SHA384" or "SHA512"; none for HMAC-SHA256.</param>
        /// <param name="TLSChannelBinding">Whether the password is bound to the TLS session it is sent over; none to leave it as it is.</param>
        public Boolean TryUpdateTOTPAuthentication(String?                           Id,
                                                   User_Id?                          Login,
                                                   String?                           SharedSecret,
                                                   I18NString?                       Description,
                                                   [NotNullWhen(false)] out String?  Error,
                                                   Double?                           ValiditySeconds     = null,
                                                   UInt32?                           Length              = null,
                                                   String?                           Alphabet            = null,
                                                   String?                           HashAlgorithm       = null,
                                                   Boolean?                          TLSChannelBinding   = null)

            => TryUpdateTOTPAuthentication(
                   Id,
                   Login,
                   SharedSecret,
                   Description,
                   out Error,
                   out _,
                   ValiditySeconds,
                   Length,
                   Alphabet,
                   HashAlgorithm,
                   TLSChannelBinding
               );

        /// <summary>
        /// Change one set of credentials to HTTP TOTP - and say whether a
        /// refusal was the file's rather than the change's.
        /// </summary>
        /// <param name="Id">Which credentials.</param>
        /// <param name="Login">The name the other end knows this node by.</param>
        /// <param name="SharedSecret">The shared secret; none to keep the one there is.</param>
        /// <param name="Description">What the credentials are for.</param>
        /// <param name="NotSaved">True where the file of the credentials could not be written: nothing about the change was wrong, and they stay as they were.</param>
        /// <param name="ValiditySeconds">How long one password is good for; none, or no seconds, for the default.</param>
        /// <param name="Length">How many characters it has; none for the default.</param>
        /// <param name="Alphabet">Which characters it is drawn from; none for the default.</param>
        /// <param name="HashAlgorithm">"SHA256", "SHA384" or "SHA512"; none for HMAC-SHA256.</param>
        /// <param name="TLSChannelBinding">Whether the password is bound to the TLS session it is sent over; none to leave it as it is.</param>
        public Boolean TryUpdateTOTPAuthentication(String?                           Id,
                                                   User_Id?                          Login,
                                                   String?                           SharedSecret,
                                                   I18NString?                       Description,
                                                   [NotNullWhen(false)] out String?  Error,
                                                   out Boolean                       NotSaved,
                                                   Double?                           ValiditySeconds     = null,
                                                   UInt32?                           Length              = null,
                                                   String?                           Alphabet            = null,
                                                   String?                           HashAlgorithm       = null,
                                                   Boolean?                          TLSChannelBinding   = null)
        {

            NotSaved = false;

            if (!AuthenticationEntry.ValidateTOTP(Description, Login, SharedSecret, Alphabet, Length, out Error))
                return false;

            return TryUpdate(
                       Id,
                       AuthenticationEntry.Kept(Description!),
                       AuthenticationKind.TOTP,
                       (AuthenticationEntry was, out String? error) => {

                           var sharedSecret = String.IsNullOrWhiteSpace(SharedSecret)
                                                  ? was.ToTOTPConfig()?.SharedSecret
                                                  : SharedSecret.Trim();

                           if (sharedSecret is null)
                           {
                               error = NeedsASecret(was, AuthenticationKind.TOTP);
                               return null;
                           }

                           error = null;
                           return HTTPTOTPAuthentication.Create(
                                      Login!.Value.ToString(),
                                      AuthenticationEntry.TOTPConfigOf(
                                          sharedSecret,
                                          ValiditySeconds,
                                          Length,
                                          Alphabet,
                                          HashAlgorithm,
                                          // Left out, it is what it was - unbound for credentials
                                          // that were not TOTP, see AuthenticationEntry.TLSChannelBinding.
                                          TLSChannelBinding ?? was.TLSChannelBinding
                                      )
                                  );

                       },
                       out Error,
                       out NotSaved
                   );

        }

        #endregion

        #region TryUpdateTokenAuthentication(Id, Token,               Description, out Error [, out NotSaved])

        /// <summary>
        /// Change one set of credentials to HTTP Token, or change the HTTP
        /// Token credentials they are. An empty token keeps whatever is
        /// already there, see <see cref="TryUpdateBasicAuthentication(String?, String?, String?, String?, out String?)"/>.
        /// </summary>
        /// <param name="Id">Which credentials.</param>
        /// <param name="Token">The token; none to keep the one there is.</param>
        /// <param name="Description">What the credentials are for.</param>
        public Boolean TryUpdateTokenAuthentication(String?                           Id,
                                                    String?                           Token,
                                                    I18NString?                       Description,
                                                    [NotNullWhen(false)] out String?  Error)

            => TryUpdateTokenAuthentication(
                   Id,
                   Token,
                   Description,
                   out Error,
                   out _
               );

        /// <summary>
        /// Change one set of credentials to HTTP Token - and say whether a
        /// refusal was the file's rather than the change's.
        /// </summary>
        /// <param name="Id">Which credentials.</param>
        /// <param name="Token">The token; none to keep the one there is.</param>
        /// <param name="Description">What the credentials are for.</param>
        /// <param name="NotSaved">True where the file of the credentials could not be written: nothing about the change was wrong, and they stay as they were.</param>
        public Boolean TryUpdateTokenAuthentication(String?                           Id,
                                                    String?                           Token,
                                                    I18NString?                       Description,
                                                    [NotNullWhen(false)] out String?  Error,
                                                    out Boolean                       NotSaved)
        {

            NotSaved = false;

            if (!AuthenticationEntry.ValidateToken(Description, Token, out Error))
                return false;

            return TryUpdate(
                       Id,
                       AuthenticationEntry.Kept(Description!),
                       AuthenticationKind.Token,
                       (AuthenticationEntry was, out String? error) => {

                           var token = String.IsNullOrWhiteSpace(Token)
                                           ? was.Token
                                           : Token.Trim();

                           if (token is null)
                           {
                               error = NeedsASecret(was, AuthenticationKind.Token);
                               return null;
                           }

                           error = null;
                           return HTTPTokenAuthentication.Create(token);

                       },
                       out Error,
                       out NotSaved
                   );

        }

        #endregion

        #region (private) TryUpdate(Id, Description, Kind, Authentication, out Error, out NotSaved) / NeedsASecret(Was, Kind)

        /// <summary>
        /// Whether two versions of credentials prove the same: everything but
        /// their description and when they were changed.
        /// </summary>
        private static Boolean SameProof(AuthenticationEntry Was, AuthenticationEntry Now)
        {

            var was = Was.ToJSON(IncludeSecrets: true);
            var now = Now.ToJSON(IncludeSecrets: true);

            foreach (var json in new[] { was, now })
            {
                json.Remove("description");
                json.Remove("lastChangeAt");
            }

            return JToken.DeepEquals(was, now);

        }

        /// <summary>
        /// What the credentials are to be, worked out from what they were.
        /// Called under the lock.
        /// </summary>
        private delegate IHTTPAuthentication? AuthenticationOf(AuthenticationEntry Was, out String? Error);

        /// <summary>
        /// Change credentials whose change was found to be right.
        /// </summary>
        private Boolean TryUpdate(String?                           Id,
                                  I18NString                         Description,
                                  AuthenticationKind                Kind,
                                  AuthenticationOf                  Authentication,
                                  [NotNullWhen(false)] out String?  Error,
                                  out Boolean                       NotSaved)
        {

            NotSaved = false;

            // Asked before the lock: see ConnectedNow.
            var connectedNow = ConnectedNow();

            lock (updateLock)
            {

                if (Id is null || !authentications.TryGetValue(Id, out var entry))
                {
                    Error = "There are no credentials here under that identification.";
                    return false;
                }

                if (Authentication(entry, out Error) is not IHTTPAuthentication authentication)
                {
                    Error ??= $"These credentials can not be changed to {KindName(Kind)}.";
                    return false;
                }

                var was = entry.Copy();

                entry.Description     = Description;
                entry.Authentication  = authentication;
                entry.LastChangeAt    = TimeProvider.GetUtcNow();

                // What a connection that is up proves itself with is read-only, as
                // how it is reached is: a new secret is a new connection, migrated to.
                if (!SameProof(was, entry) &&
                    connections.Values.Where(connection => connection.AuthenticationId == Id).
                                       Select(connection => WhyReadOnly(connection, connectedNow)).
                                       FirstOrDefault(why => why is not null) is String readOnly)
                {
                    authentications[Id] = was;
                    Error = $"These credentials are in use: {readOnly}";
                    return false;
                }

                if (!TrySaveAuthentications(out Error))
                {
                    authentications[Id] = was;
                    NotSaved = true;
                    return false;
                }

                Notice(LogLevel.Info, $"Credentials changed: {entry}.");

                // What a connection proves itself with changed for every one
                // that names them: they are connected again with it.
                var naming = connections.Values.Where(connection => connection.AuthenticationId == Id).ToArray();

                foreach (var connection in naming)
                    BumpConnectionRevision(connection.Id);

                if (naming.Length > 0 && OnConnectionsChanged is Action changed)
                    Task.Run(changed);

                Error = null;
                return true;

            }

        }

        /// <summary>
        /// Why credentials can not be changed without the secret of their new
        /// kind: where they were another kind, the secret that is there is the
        /// wrong kind of secret.
        /// </summary>
        private static String NeedsASecret(AuthenticationEntry  Was,
                                           AuthenticationKind   Kind)

            => Was.Kind == Kind
                   ? $"{SecretName(Kind)} is needed. It can be changed later without being shown again, but it has to be set once."
                   : $"Changing these to {KindName(Kind)} needs {SecretName(Kind).ToLowerInvariant()}: {SecretName(Was.Kind).ToLowerInvariant()} is not one.";

        private static String KindName(AuthenticationKind Kind)

            => Kind switch {
                   AuthenticationKind.TOTP   => "HTTP TOTP",
                   AuthenticationKind.Token  => "HTTP Token",
                   _                         => "HTTP Basic"
               };

        private static String SecretName(AuthenticationKind Kind)

            => Kind switch {
                   AuthenticationKind.TOTP   => "A shared secret",
                   AuthenticationKind.Token  => "A token",
                   _                         => "A password"
               };

        #endregion

        #region TryRemoveAuthentication(Id, out Error [, out NotSaved])

        /// <summary>
        /// Take one set of credentials away, for good.
        /// </summary>
        /// <remarks>
        /// Refused while a connection is using it, and the refusal names the
        /// connection. The alternative - removing it and leaving the
        /// connection pointing at nothing - turns one deliberate act into a
        /// station that cannot connect home and gives nobody a reason why.
        /// </remarks>
        public Boolean TryRemoveAuthentication(String?                          Id,
                                               [NotNullWhen(false)] out String? Error)

            => TryRemoveAuthentication(Id, out Error, out _);

        /// <summary>
        /// Take one set of credentials away - and say whether a refusal was
        /// the file's rather than the request's.
        /// </summary>
        /// <param name="NotSaved">True where the file of the credentials could not be written: nothing about the request was wrong, and they stay.</param>
        public Boolean TryRemoveAuthentication(String?                          Id,
                                               [NotNullWhen(false)] out String? Error,
                                               out Boolean                      NotSaved)
        {

            NotSaved = false;

            lock (updateLock)
            {

                if (Id is null || !authentications.TryGetValue(Id, out var entry))
                {
                    Error = "There are no credentials here under that identification.";
                    return false;
                }

                var used = connections.Values.
                               Where(connection => connection.AuthenticationId == Id).
                               ToArray();

                if (used.Length > 0)
                {
                    Error = $"These credentials are in use by {String.Join(", ", used.Select(one => $"'{one.Description.FirstText()}'"))}. " +
                             "Point those somewhere else first.";
                    return false;
                }

                authentications.Remove(Id);

                if (!TrySaveAuthentications(out Error))
                {
                    authentications[Id] = entry;
                    NotSaved = true;
                    return false;
                }

                Notice(LogLevel.Info, $"Credentials removed: {entry}.");

                Error = null;
                return true;

            }

        }

        #endregion


        #region TryAddConnection   (Description, URL, ConnectionType, ..., out Id, out Error [, out NotSaved])

        /// <summary>
        /// Write down one connection.
        /// </summary>
        /// <param name="URL">Where it goes: ws://, wss:// or ssh://. Read a URL somebody typed with <see cref="ConnectionEntry.TryParseURL"/>, which says what is wrong with it.</param>
        public Boolean TryAddConnection(I18NString?                       Description,
                                        URL?                              URL,
                                        String?                           ConnectionType,
                                        Boolean?                          AutoConnect,
                                        String?                           AuthenticationId,
                                        String?                           CertificateId,
                                        [NotNullWhen(true)]  out String?  Id,
                                        [NotNullWhen(false)] out String?  Error,

                                        String?                           OCPPVersion        = null,

                                        String?                           SshHostKey         = null,
                                        SshTrustSettings?                 SshTrust           = null,
                                        String?                           ServerKeyPins      = null,
                                        ServerKeyPinSettings?             KeyPinTrust        = null,
                                        ServerPinsChange?                 Pins               = null,
                                        String?                           HTTPVersion        = null,
                                        String?                           Encoding           = null,
                                        String?                           SignatureFormats   = null,
                                        IEnumerable<ConnectionIdentity>?  Identities         = null,
                                        Boolean?                          Inbound            = null,
                                        String?                           RemoteNodeId       = null,
                                        String?                           OCPIVersion        = null,
                                        String?                           OpenADRBinding     = null,
                                        String?                           VEN                = null,
                                        SshFPSettings?                    SshFP              = null)

            => TryAddConnection(
                   Description,
                   URL,
                   ConnectionType,
                   AutoConnect,
                   AuthenticationId,
                   CertificateId,
                   out Id,
                   out Error,
                   out _,
                   OCPPVersion,
                   SshHostKey,
                   SshTrust,
                   ServerKeyPins,
                   KeyPinTrust,
                   Pins,
                   HTTPVersion,
                   Encoding,
                   SignatureFormats,
                   Identities,
                   Inbound,
                   RemoteNodeId,
                   OCPIVersion,
                   OpenADRBinding,
                   VEN,
                   SshFP
               );


        /// <summary>
        /// Write down one connection - and say whether a refusal was the
        /// file's rather than the connection's.
        /// </summary>
        /// <param name="URL">Where it goes: ws://, wss:// or ssh://. Read a URL somebody typed with <see cref="ConnectionEntry.TryParseURL"/>, which says what is wrong with it.</param>
        /// <param name="NotSaved">True where the file of the connections could not be written: nothing about this one was wrong, and it was not taken.</param>
        /// <param name="SshHostKey">The host keys the server of an ssh:// connection may show, separated by commas; none where it is not connected to or learns one on first use.</param>
        /// <param name="SshTrust">How an ssh:// connection believes its server beyond its pins; none for no trust on first use, mismatches refused.</param>
        /// <param name="ServerKeyPins">The key pins of the keys the server of a wss:// connection may show, separated by commas; none where it is checked by its CA or learns one on first use.</param>
        /// <param name="KeyPinTrust">Whether a wss:// connection offers raw public keys and learns a key pin on first use, and how long that waits; none for neither.</param>
        /// <param name="Pins">What the server of a wss:// connection checked by its CA is held to beside that; none for nothing.</param>
        /// <param name="HTTPVersion">The version of HTTP the WebSocket is opened over - "auto", "1.1" or "2"; none for "auto".</param>
        /// <param name="Encoding">How its messages are written - "json", "cbor" or "auto"; none for "json".</param>
        /// <param name="SignatureFormats">Which signatures it writes - "jws", "cose" or "both"; none, or "policy", for what the signature policy says.</param>
        /// <param name="Inbound">Whether the other end connects, see <see cref="ConnectionEntry.Inbound"/>; none for a connection this node makes.</param>
        /// <param name="RemoteNodeId">The node at the other end, see <see cref="ConnectionEntry.RemoteNodeId"/>; none where this node connects to its back end.</param>
        /// <param name="OCPIVersion">Which OCPI a connection to an EMSP or a CPO carries - "2.1.1", "2.2.1" or "2.3.0" -, see <see cref="ConnectionEntry.OCPIVersion"/>; none for a connection of OCPP.</param>
        /// <param name="OpenADRBinding">How OpenADR goes over a connection to a grid operator or of a VEN - "messages" or "rest" -, see <see cref="ConnectionEntry.OpenADRBinding"/>; none for messages, and for a connection of anything else.</param>
        /// <param name="VEN">The VEN a connection that a VEN makes to this grid operator is taken as, see <see cref="ConnectionEntry.VEN"/>; none for every other connection.</param>
        public Boolean TryAddConnection(I18NString?                       Description,
                                        URL?                              URL,
                                        String?                           ConnectionType,
                                        Boolean?                          AutoConnect,
                                        String?                           AuthenticationId,
                                        String?                           CertificateId,
                                        [NotNullWhen(true)]  out String?  Id,
                                        [NotNullWhen(false)] out String?  Error,
                                        out Boolean                       NotSaved,
                                        String?                           OCPPVersion        = null,
                                        String?                           SshHostKey         = null,
                                        SshTrustSettings?                 SshTrust           = null,
                                        String?                           ServerKeyPins      = null,
                                        ServerKeyPinSettings?             KeyPinTrust        = null,
                                        ServerPinsChange?                 Pins               = null,
                                        String?                           HTTPVersion        = null,
                                        String?                           Encoding           = null,
                                        String?                           SignatureFormats   = null,
                                        IEnumerable<ConnectionIdentity>?  Identities         = null,
                                        Boolean?                          Inbound            = null,
                                        String?                           RemoteNodeId       = null,
                                        String?                           OCPIVersion        = null,
                                        String?                           OpenADRBinding     = null,
                                        String?                           VEN                = null,
                                        SshFPSettings?                    SshFP              = null)
        {

            Id        = null;
            NotSaved  = false;

            if (!ConnectionEntry.Validate(Description, URL, ConnectionType, OCPPVersion,
                                          out var url, out var type, out var version, out Error, NodeNoun))
                return false;

            if (!ConnectionEntry.ValidateOCPIVersion(type, OCPIVersion, out var ocpiVersion, out Error, NodeNoun))
                return false;

            if (!ConnectionEntry.ValidateOpenADR(type, Inbound ?? false, OpenADRBinding, VEN, out var openADRBinding, out var ven, out Error))
                return false;

            if (!ConnectionEntry.TryParseHTTPVersion(url, HTTPVersion, out var httpVersion, out Error))
                return false;

            if (!ConnectionEntry.TryParseEncoding(version, Encoding, out var encoding, out Error))
                return false;

            if (!ConnectionEntry.TryParseSignatureFormats(version, SignatureFormats, out var saysSignatureFormats, out var signatureFormats, out Error))
                return false;

            if (!ConnectionEntry.ValidateHostKey(url, SshHostKey, out var hostKey, out Error))
                return false;

            if (!ConnectionEntry.ValidateSshTrust(SshTrust?.TrustOnFirstUse, SshTrust?.OnPinMismatch, SshTrust?.ProbationSeconds,
                                                  out var trustOnFirstUse, out var onPinMismatch, out var probationTime, out Error))
                return false;

            if (!ConnectionEntry.ValidateSshFP(SshFP, SSHFPExtensions.DefaultLevel, SSHFPExtensions.DefaultUpdates, [],
                                               out var sshfpLevel, out var sshfpUpdates, out var sshfpPins, out Error))
                return false;

            if (!ConnectionEntry.ValidateServerKeyPins(url, ServerKeyPins, out var serverKeyPins, out Error))
                return false;

            if (!ConnectionEntry.ValidateKeyPinTrust(url, KeyPinTrust?.RawPublicKeys, KeyPinTrust?.TrustOnFirstUse, KeyPinTrust?.ProbationSeconds,
                                                     out var rawPublicKeys, out var keyTrustOnFirstUse, out var keyPinProbationTime, out Error))
                return false;

            if (!ConnectionEntry.CheckKeyPinned(serverKeyPins, rawPublicKeys, keyTrustOnFirstUse, out Error))
                return false;

            var pins = Pins?.Sent is { SaysAnything: true } sent ? sent : null;

            if (pins is not null && url.Scheme != URIScheme.wss && url.Scheme != URIScheme.https)
            {
                Error = $"'{url}' makes no TLS handshake, so its server shows no certificate to hold it to.";
                return false;
            }

            if (!ConnectionEntry.CheckOneWay(serverKeyPins, keyTrustOnFirstUse, pins, out Error))
                return false;

            var inbound = Inbound ?? false;

            if (!ConnectionEntry.ValidateRemoteNodeId(RemoteNodeId, out var remoteNodeId, out Error, NodeNoun))
                return false;

            // What connects is named by its URL, and by nothing else.
            if (inbound)
                remoteNodeId = null;

            if (!Rules.Check(url, type, ProtocolOf(type, version, ocpiVersion, openADRBinding), inbound, remoteNodeId, out Error, NodeNoun))
                return false;

            if (remoteNodeId is not null &&
                Rules.RoutesOver.Contains(ProtocolOf(type, version, ocpiVersion, openADRBinding).Use) &&
                WhyItLeadsToNoSuchNode?.Invoke(remoteNodeId) is String noSuchNode)
            {
                Error = noSuchNode;
                return false;
            }

            if (inbound && !CheckInbound(url, hostKey, serverKeyPins, rawPublicKeys, keyTrustOnFirstUse, pins, httpVersion, out Error))
                return false;

            lock (updateLock)
            {

                if (!CheckReferences(AuthenticationId, CertificateId, Identities, url.Scheme == URIScheme.ssh,
                                     out var authenticationId, out var identities, out Error))
                    return false;

                if (inbound && !CheckInboundReferences(null, url, ProtocolOf(type, version, ocpiVersion, openADRBinding), authenticationId, identities, out Error))
                    return false;

                var entry = new ConnectionEntry(
                                NewId(),
                                ConnectionEntry.Kept(Description!),
                                url,
                                type,
                                TimeProvider.GetUtcNow()
                            ) {
                                OCPPVersion                = version,
                                OCPIVersion                = ocpiVersion,
                                OpenADRBinding             = openADRBinding,
                                VEN                        = ven,
                                AutoConnect                = AutoConnect ?? false,
                                Inbound                    = inbound,
                                RemoteNodeId               = remoteNodeId,
                                AuthenticationId           = authenticationId,
                                Identities                 = identities,
                                SshHostKey                 = hostKey,
                                SshTrustOnFirstUse         = url.Scheme == URIScheme.ssh ? trustOnFirstUse : SshTrustOnFirstUse.None,
                                SshOnPinMismatch           = url.Scheme == URIScheme.ssh ? onPinMismatch   : SshOnPinMismatch.Refuse,
                                SshProbationTime           = probationTime,
                                SshFPLevel                 = sshfpLevel,
                                SshFPUpdates               = sshfpUpdates,
                                SshFPHostKeyPins           = url.Scheme == URIScheme.ssh ? sshfpPins : [],
                                ServerKeyPins              = serverKeyPins,
                                RawPublicKeys              = rawPublicKeys,
                                TrustOnFirstUse            = keyTrustOnFirstUse,
                                ServerKeyPinProbationTime  = keyPinProbationTime,
                                Pins                       = pins,
                                HTTPVersion                = httpVersion ?? WebSocketHTTPVersion.Auto,
                                Encoding                   = encoding    ?? WebSockets.MessageEncodings.JSON,
                                SignatureFormats           = signatureFormats
                            };

                var peersBefore = SnapshotPeers();

                connections[entry.Id] = entry;

                // A peer of its own, with this one endpoint: the primary if it
                // connects by itself, carries the protocol whose back end is in
                // charge of the node and nothing else of it is, an observer if
                // it connects by itself, a service if not. A connection of any
                // other protocol is the primary of it only where somebody makes
                // it one: an observer.
                var peer = NewPeerOf(entry);
                peer.Role = !entry.AutoConnect
                                ? PeerRole.Service
                                : entry.Use != Rules.PrimaryByItself || peers.Values.Any(other => other.Role == PeerRole.Primary && UseOfUnlocked(other) == entry.Use)
                                      ? PeerRole.Observer
                                      : PeerRole.Primary;
                peers[peer.Id] = peer;

                var notes = Normalize();

                if (!TrySaveConnections(out Error))
                {
                    connections.Remove(entry.Id);
                    RestorePeers(peersBefore);
                    NotSaved = true;
                    return false;
                }

                Notice(LogLevel.Info, $"Connection written down: {entry}, as peer {peer}.");
                Tell(notes, LogLevel.Notice);

                Id = entry.Id;
                return true;

            }

        }

        #endregion

        #region TryUpdateConnection(Id, Description, URL, ConnectionType, ..., out Error [, out NotSaved])

        /// <summary>
        /// Change one connection.
        /// </summary>
        /// <param name="URL">Where it goes: ws://, wss:// or ssh://. Read a URL somebody typed with <see cref="ConnectionEntry.TryParseURL"/>, which says what is wrong with it.</param>
        public Boolean TryUpdateConnection(String?                          Id,
                                           I18NString?                      Description,
                                           URL?                             URL,
                                           String?                          ConnectionType,
                                           Boolean?                         AutoConnect,
                                           String?                          AuthenticationId,
                                           String?                          CertificateId,
                                           [NotNullWhen(false)] out String? Error,
                                           String?                          OCPPVersion            = null,
                                           String?                          SshHostKey             = null,
                                           String?                          SshHostKeyAsShown      = null,
                                           SshTrustSettings?                SshTrust               = null,
                                           String?                          ServerKeyPins          = null,
                                           String?                          ServerKeyPinsAsShown   = null,
                                           ServerKeyPinSettings?            KeyPinTrust            = null,
                                           ServerPinsChange?                Pins                   = null,
                                           String?                          HTTPVersion            = null,
                                           String?                          Encoding               = null,
                                           String?                          SignatureFormats       = null,
                                           IEnumerable<ConnectionIdentity>? Identities             = null,
                                           Boolean?                         Inbound                = null,
                                           String?                          RemoteNodeId           = null,
                                           String?                          OCPIVersion            = null,
                                           String?                          OpenADRBinding         = null,
                                           String?                          VEN                    = null,
                                           String?                          Origin                 = null,
                                           SshFPSettings?                   SshFP                  = null)

            => TryUpdateConnection(Id, Description, URL, ConnectionType, AutoConnect, AuthenticationId, CertificateId,
                                   out Error, out _, OCPPVersion, SshHostKey, SshHostKeyAsShown, SshTrust,
                                   ServerKeyPins, ServerKeyPinsAsShown, KeyPinTrust, Pins, HTTPVersion, Encoding, SignatureFormats, Identities,
                                   Inbound, RemoteNodeId, OCPIVersion, OpenADRBinding, VEN, Origin, SshFP);

        /// <summary>
        /// Change one connection - and say whether a refusal was the file's
        /// rather than the change's.
        /// </summary>
        /// <param name="URL">Where it goes: ws://, wss:// or ssh://. Read a URL somebody typed with <see cref="ConnectionEntry.TryParseURL"/>, which says what is wrong with it.</param>
        /// <param name="NotSaved">True where the file of the connections could not be written: nothing about the change was wrong, and the connection stays as it was.</param>
        /// <param name="SshHostKey">The host keys the server of an ssh:// connection may show, separated by commas: "" for none, and nothing to keep those there are.</param>
        /// <param name="SshHostKeyAsShown">The host keys the page showed when it was drawn. Where <paramref name="SshHostKey"/> is still that, those there are now stay: a signed pin set taken meanwhile is not undone by a change of something else.</param>
        /// <param name="SshTrust">How an ssh:// connection believes its server beyond its pins; nothing to keep what it says.</param>
        /// <param name="ServerKeyPins">The key pins of the keys the server of a wss:// connection may show, separated by commas: "" for none, and nothing to keep those there are.</param>
        /// <param name="ServerKeyPinsAsShown">The key pins the page showed when it was drawn. Where <paramref name="ServerKeyPins"/> are still those, those there are now stay: a signed pin set taken meanwhile is not undone by a change of something else.</param>
        /// <param name="KeyPinTrust">Whether a wss:// connection offers raw public keys and learns a key pin on first use, and how long that waits; nothing to keep what it says.</param>
        /// <param name="Pins">What the server of a wss:// connection checked by its CA is held to beside that; nothing to keep what it is held to.</param>
        /// <param name="HTTPVersion">The version of HTTP the WebSocket is opened over - "auto", "1.1" or "2"; nothing to keep the one it has.</param>
        /// <param name="Encoding">How its messages are written - "json", "cbor" or "auto"; nothing to keep what it says.</param>
        /// <param name="SignatureFormats">Which signatures it writes - "jws", "cose", "both", or "policy" for what the signature policy says; nothing to keep what it says.</param>
        /// <param name="Inbound">Whether the other end connects, see <see cref="ConnectionEntry.Inbound"/>; nothing to keep what it says.</param>
        /// <param name="RemoteNodeId">The node at the other end, see <see cref="ConnectionEntry.RemoteNodeId"/>; nothing to keep what it says, an empty text for none.</param>
        /// <param name="OCPIVersion">Which OCPI a connection to an EMSP or a CPO carries, see <see cref="ConnectionEntry.OCPIVersion"/>; nothing to keep the one it has.</param>
        /// <param name="OpenADRBinding">How OpenADR goes over a connection to a grid operator or of a VEN, see <see cref="ConnectionEntry.OpenADRBinding"/>; nothing to keep the one it has.</param>
        /// <param name="VEN">The VEN a connection that a VEN makes to this grid operator is taken as, see <see cref="ConnectionEntry.VEN"/>; nothing to keep the one it has.</param>
        /// <param name="Origin">Who made the change - see ChangeOrigin -, or null where nobody said: told with OnServerPinsChanged where what its server is held to changed.</param>
        public Boolean TryUpdateConnection(String?                          Id,
                                           I18NString?                      Description,
                                           URL?                             URL,
                                           String?                          ConnectionType,
                                           Boolean?                         AutoConnect,
                                           String?                          AuthenticationId,
                                           String?                          CertificateId,
                                           [NotNullWhen(false)] out String? Error,
                                           out Boolean                      NotSaved,
                                           String?                          OCPPVersion            = null,
                                           String?                          SshHostKey             = null,
                                           String?                          SshHostKeyAsShown      = null,
                                           SshTrustSettings?                SshTrust               = null,
                                           String?                          ServerKeyPins          = null,
                                           String?                          ServerKeyPinsAsShown   = null,
                                           ServerKeyPinSettings?            KeyPinTrust            = null,
                                           ServerPinsChange?                Pins                   = null,
                                           String?                          HTTPVersion            = null,
                                           String?                          Encoding               = null,
                                           String?                          SignatureFormats       = null,
                                           IEnumerable<ConnectionIdentity>? Identities             = null,
                                           Boolean?                         Inbound                = null,
                                           String?                          RemoteNodeId           = null,
                                           String?                          OCPIVersion            = null,
                                           String?                          OpenADRBinding         = null,
                                           String?                          VEN                    = null,
                                           String?                          Origin                 = null,
                                           SshFPSettings?                   SshFP                  = null)
        {

            // Asked before the lock: see ConnectedNow.
            var connectedNow = ConnectedNow();

            NotSaved = false;

            // What its server was held to, where that changed: told once the
            // lock is let go.
            ConnectionEntry?                               pinsChanged  = null;
            protocols.WWCP.Node.Configuration.ServerPins?  pinsBefore   = null;
            ConnectionEntry?                               keysChanged  = null;
            String?                                        keysBefore   = null;

            if (!ConnectionEntry.Validate(Description, URL, ConnectionType, OCPPVersion,
                                          out var url, out var type, out var version, out Error, NodeNoun))
                return false;

            if (!ConnectionEntry.TryParseHTTPVersion(url, HTTPVersion, out var httpVersion, out Error))
                return false;

            if (!ConnectionEntry.TryParseEncoding(version, Encoding, out var encoding, out Error))
                return false;

            if (!ConnectionEntry.TryParseSignatureFormats(version, SignatureFormats, out var saysSignatureFormats, out var signatureFormats, out Error))
                return false;

            // Whether the host key is to stay as it is: left out, or sent back
            // as the page showed it.
            var keepsHostKey = SshHostKey is null ||
                               (SshHostKeyAsShown is not null &&
                                ConnectionEntry.Named(SshHostKey) == ConnectionEntry.Named(SshHostKeyAsShown));

            String? hostKey = null;

            if (!keepsHostKey && !ConnectionEntry.ValidateHostKey(url, SshHostKey, out hostKey, out Error))
                return false;

            var trustOnFirstUse  = SshTrustOnFirstUse.None;
            var onPinMismatch    = SshOnPinMismatch.Refuse;
            var probationTime    = ConnectionEntry.DefaultSshProbationTime;

            if (SshTrust is not null &&
                !ConnectionEntry.ValidateSshTrust(SshTrust.TrustOnFirstUse, SshTrust.OnPinMismatch, SshTrust.ProbationSeconds,
                                                  out trustOnFirstUse, out onPinMismatch, out probationTime, out Error))
                return false;

            // The same for the key pins of a wss:// connection: left out, or sent
            // back as the page showed them.
            var keepsKeyPins = ServerKeyPins is null ||
                               (ServerKeyPinsAsShown is not null && SamePins(ServerKeyPins, ServerKeyPinsAsShown));

            IReadOnlyList<KeyPin> keyPins = [];

            if (!keepsKeyPins && !ConnectionEntry.ValidateServerKeyPins(url, ServerKeyPins, out keyPins, out Error))
                return false;

            var rawPublicKeys        = RawPublicKeyMode.Off;
            var keyTrustOnFirstUse   = KeyTrustOnFirstUse.None;
            var keyPinProbationTime  = ConnectionEntry.DefaultServerKeyPinProbationTime;

            if (KeyPinTrust is not null &&
                !ConnectionEntry.ValidateKeyPinTrust(url, KeyPinTrust.RawPublicKeys, KeyPinTrust.TrustOnFirstUse, KeyPinTrust.ProbationSeconds,
                                                     out rawPublicKeys, out keyTrustOnFirstUse, out keyPinProbationTime, out Error))
                return false;

            var overTLS = url.Scheme == URIScheme.wss || url.Scheme == URIScheme.https;

            lock (updateLock)
            {

                if (Id is null || !connections.TryGetValue(Id, out var entry))
                {
                    Error = "There is no connection here under that identification.";
                    return false;
                }

                if (!CheckReferences(AuthenticationId, CertificateId, Identities, url.Scheme == URIScheme.ssh,
                                     out var authenticationId, out var identities, out Error))
                    return false;

                if (!ConnectionEntry.ValidateSshFP(SshFP, entry.SshFPLevel, entry.SshFPUpdates, entry.SshFPHostKeyPins,
                                                   out var sshfpLevel, out var sshfpUpdates, out var sshfpPins, out Error))
                    return false;

                // A host key kept goes with a connection that is no longer
                // ssh://: there is nothing left that would check it.
                if (keepsHostKey)
                    hostKey = url.Scheme == URIScheme.ssh ? entry.SshHostKey : null;

                var inbound  = Inbound ?? entry.Inbound;

                // Whether it is turned around: made by the other end where
                // this node made it, or the other way round. Then the key pins,
                // and what a certificate is held to, were about the other end in
                // the other direction - the key of its server, or of its client
                // certificate - and what was kept of them is not kept: only what
                // is written anew is about the end that shows a certificate now.
                var turned   = inbound != entry.Inbound;

                // So do key pins with a connection that is no longer wss://, and
                // what it said of raw public keys and of trust on first use.
                if (keepsKeyPins)
                    keyPins = overTLS && !turned ? entry.ServerKeyPins : [];

                if (KeyPinTrust is null)
                {
                    rawPublicKeys        = overTLS && !turned ? entry.RawPublicKeys   : RawPublicKeyMode.Off;
                    keyTrustOnFirstUse   = overTLS && !turned ? entry.TrustOnFirstUse : KeyTrustOnFirstUse.None;
                    keyPinProbationTime  = entry.ServerKeyPinProbationTime;
                }

                if (!ConnectionEntry.CheckKeyPinned(keyPins, rawPublicKeys, keyTrustOnFirstUse, out Error))
                    return false;

                // What it is held to: as it is, where nothing was sent; what
                // the page changed of what it showed, where it said what it
                // showed, so that a root learned or a signed pin set taken
                // meanwhile stays; and what was sent otherwise. All of it goes
                // with a connection that is no longer wss://.
                var pins = entry.Pins;

                if (!overTLS)
                {

                    if (Pins?.Sent is { SaysAnything: true })
                    {
                        Error = $"'{url}' makes no TLS handshake, so its server shows no certificate to hold it to.";
                        return false;
                    }

                    pins = null;

                }

                else if (turned)
                {

                    // Turned around: what the page showed was about the other
                    // direction, and only what it changed is about this one.
                    pins = Pins is null || (Pins.SaysWhatWasShown && SamePinsAsShown(Pins))
                               ? null
                               : Pins.Sent is { SaysAnything: true } sent ? sent : null;

                }

                else if (Pins is not null)
                {

                    if (!Pins.SaysWhatWasShown)
                        pins = Pins.Sent is { SaysAnything: true } sent ? sent : null;

                    else if (!ServerPins.TryAfterAPageSaved(entry.Pins, Pins.Shown, Pins.Sent, $"connection '{entry.Id}'.{(entry.Inbound ? ConnectionEntry.ClientPinsKey : ConnectionEntry.PinsKey)}", out pins, out Error))
                        return false;

                }

                if (!ConnectionEntry.CheckOneWay(keyPins, keyTrustOnFirstUse, pins, out Error))
                    return false;

                // Kept where the change does not say; an empty text says none.
                String? remoteNodeId = entry.RemoteNodeId;

                if (RemoteNodeId is not null &&
                    !ConnectionEntry.ValidateRemoteNodeId(RemoteNodeId, out remoteNodeId, out Error, NodeNoun))
                    return false;

                // What connects is named by its URL, and by nothing else.
                if (inbound)
                    remoteNodeId = null;

                // Kept where the change does not say, and it carries OCPI still.
                if (!ConnectionEntry.ValidateOCPIVersion(type,
                                                         OCPIVersion ?? (ConnectionEntry.UseOf(type) == ConnectionUse.OCPI ? entry.OCPIVersion : null),
                                                         out var ocpiVersion,
                                                         out Error,
                                                         NodeNoun))
                    return false;

                // Kept where the change does not say, and it carries OpenADR still.
                var openADRStill = ConnectionEntry.UseOf(type) == ConnectionUse.OpenADR && entry.Use == ConnectionUse.OpenADR;

                if (!ConnectionEntry.ValidateOpenADR(type,
                                                     inbound,
                                                     OpenADRBinding ?? (openADRStill            ? ConnectionEntry.AsText(entry.OpenADRBinding) : null),
                                                     VEN            ?? (openADRStill && inbound ? entry.VEN                                     : null),
                                                     out var openADRBinding,
                                                     out var ven,
                                                     out Error))
                    return false;

                if (!Rules.Check(url, type, ProtocolOf(type, version, ocpiVersion, openADRBinding), inbound, remoteNodeId, out Error, NodeNoun))
                    return false;

                if (remoteNodeId is not null &&
                    Rules.RoutesOver.Contains(ProtocolOf(type, version, ocpiVersion, openADRBinding).Use) &&
                    WhyItLeadsToNoSuchNode?.Invoke(remoteNodeId) is String noSuchNode)
                {
                    Error = noSuchNode;
                    return false;
                }

                if (inbound &&
                    (!CheckInbound(url, hostKey, keyPins, rawPublicKeys, keyTrustOnFirstUse, pins, httpVersion ?? entry.HTTPVersion, out Error) ||
                     !CheckInboundReferences(entry.Id, url, ProtocolOf(type, version, ocpiVersion, openADRBinding), authenticationId, identities, out Error)))
                    return false;

                var peer = PeerOfUnlocked(entry.Id);

                if (peer is not null && peer.EndpointIds.Count > 1 && version != peer.OCPPVersion)
                {
                    Error = $"Every endpoint of a peer speaks one OCPP version, and '{peer.Description.FirstText()}' speaks {ConnectionEntry.AsText(peer.OCPPVersion)}. " +
                            "Make this connection a peer of its own first.";
                    return false;
                }

                var peersBefore = SnapshotPeers();
                var was = entry.Copy();

                entry.Description         = ConnectionEntry.Kept(Description!);
                entry.URL                 = url;
                entry.ConnectionType      = type;
                entry.OCPPVersion         = version;
                entry.OCPIVersion         = ocpiVersion;
                entry.OpenADRBinding      = openADRBinding;
                entry.VEN                 = ven;
                entry.AutoConnect  = AutoConnect ?? false;
                entry.Inbound             = inbound;
                entry.RemoteNodeId        = remoteNodeId;
                entry.AuthenticationId    = authenticationId;
                entry.Identities          = identities;

                // Kept where the change does not say, and nothing of an
                // ssh:// connection, which a ws:// one may have become.
                entry.HTTPVersion         = url.Scheme == URIScheme.ssh
                                                ? WebSocketHTTPVersion.Auto
                                                : httpVersion ?? entry.HTTPVersion;

                // Kept where the change does not say.
                entry.Encoding            = encoding ?? entry.Encoding;

                // Kept where the change does not say; "policy" says that the
                // connection says nothing any more.
                entry.SignatureFormats    = saysSignatureFormats
                                                ? signatureFormats
                                                : entry.SignatureFormats;

                // A key learned on probation goes with the pins somebody wrote,
                // and with a server elsewhere; so does the version of the
                // signed pin set the pins came from.
                if (!keepsHostKey || was.URL != url)
                {
                    entry.SshLearnedHostKey   = null;
                    entry.SshLearnedAt        = null;
                }

                if (!keepsHostKey)
                    entry.SshHostKeysVersion  = 0;

                entry.SshHostKey          = hostKey;

                // Kept where the change does not say. A host key adopted from
                // SSHFP records was shown by the server at that host and port:
                // it goes with a server elsewhere, and with an ssh:// connection
                // that is no longer one (SSHFP has no port, so another port is
                // another server under the same records).
                entry.SshFPLevel          = sshfpLevel;
                entry.SshFPUpdates        = sshfpUpdates;
                entry.SshFPHostKeyPins    = url.Scheme != URIScheme.ssh
                                                ? []
                                                : SshFP is { SaysAdoptedPins: true } || SameSshServer(was.URL, url)
                                                      ? sshfpPins
                                                      : [];

                if (url.Scheme != URIScheme.ssh)
                {
                    entry.SshTrustOnFirstUse  = SshTrustOnFirstUse.None;
                    entry.SshOnPinMismatch    = SshOnPinMismatch.Refuse;
                    entry.SshLearnedHostKey   = null;
                    entry.SshLearnedAt        = null;
                }
                else if (SshTrust is not null)
                {
                    entry.SshTrustOnFirstUse  = trustOnFirstUse;
                    entry.SshOnPinMismatch    = onPinMismatch;
                    entry.SshProbationTime    = probationTime;
                }

                // A key pin learned on probation goes with the pins somebody
                // wrote, with a server elsewhere, and with trust on first use
                // switched off; the version of the signed pin set, and that it
                // confirmed what was learned, go with the pins.
                if (!keepsKeyPins || was.URL != url || keyTrustOnFirstUse == KeyTrustOnFirstUse.None || keyPins.Count > 0)
                {
                    entry.ServerKeyPinLearned    = null;
                    entry.ServerKeyPinLearnedAt  = null;
                }

                if (!keepsKeyPins || keyPins.Count == 0)
                {
                    entry.ServerKeyPinsVersion    = 0;
                    entry.ServerKeyPinsConfirmed  = false;
                }

                entry.ServerKeyPins              = keyPins;
                entry.RawPublicKeys              = rawPublicKeys;
                entry.TrustOnFirstUse            = keyTrustOnFirstUse;
                entry.ServerKeyPinProbationTime  = keyPinProbationTime;

                // The version of the signed pin set goes with roots somebody
                // wrote: what a hand changed is no longer what was signed.
                if (pins is not { Roots.Count: > 0 } ||
                    !pins.Roots.SequenceEqual(was.Pins?.Roots ?? [], StringComparer.OrdinalIgnoreCase))
                {
                    entry.PinsVersion            = 0;
                }

                entry.Pins                       = pins;

                // Saved again by somebody: a key turned down holds it off no
                // longer, and what waited for an admin went with another server.
                entry.KeyRejected    = null;
                entry.KeyRejectedBy  = null;
                entry.KeyRejectedAt  = null;

                if (was.URL != url || hostKey is not null)
                {
                    entry.SshAwaitingHostKey  = null;
                    entry.SshAwaitingSince    = null;
                }

                if (was.URL != url || keyPins.Count > 0)
                {
                    entry.ServerKeyPinAwaiting       = null;
                    entry.ServerKeyPinAwaitingSince  = null;
                }

                // A peer of this one endpoint follows it: its version, its kind
                // where that came from the connection's type, its description
                // where that was the connection's.
                if (peer is not null && peer.EndpointIds.Count == 1)
                {

                    peer.OCPPVersion = version;

                    if (peer.Kind is PeerKind.CSMS or PeerKind.LocalController)
                        peer.Kind = PeerEntry.KindOf(type);

                    if (peer.Description == was.Description)
                        peer.Description = entry.Description;

                }

                // How a connection that is up is reached is read-only. Switching
                // off that it connects by itself is a hang-up, which may be asked
                // for; anything else is refused before it is made.
                if (ChangesHowItIsConnected(was, entry) &&
                    !OnlyHangsUp(was, entry) &&
                    WhyReadOnly(was, connectedNow) is String readOnly)
                {
                    connections[Id] = was;
                    RestorePeers(peersBefore);
                    Error = readOnly;
                    return false;
                }

                var notes = Normalize();

                Int64? revisionWas = ChangesHowItIsConnected(was, entry) ? BumpConnectionRevision(Id) : null;

                if (!TrySaveConnections(out Error))
                {
                    connections[Id] = was;
                    RestorePeers(peersBefore);
                    if (revisionWas is Int64 revision)
                        connectionRevisions[Id] = revision;
                    NotSaved = true;
                    return false;
                }

                connectionSaves[Id] = connectionSaves.GetValueOrDefault(Id) + 1;

                Notice(LogLevel.Info, $"Connection changed: {entry}.");
                Tell(notes, LogLevel.Notice);

                if (!(was.Pins ?? protocols.WWCP.Node.Configuration.ServerPins.None).SameAs(entry.Pins))
                {
                    pinsChanged  = entry.Copy();
                    pinsBefore   = was.Pins;
                }

                if (was.URL == entry.URL && entry.IsSSH && was.SshHostKey != entry.SshHostKey)
                {
                    keysChanged  = entry.Copy();
                    keysBefore   = was.SshHostKey;
                }

                Error = null;

            }

            if (pinsChanged is not null)
                TellServerPins(pinsChanged, pinsBefore, Origin);

            if (keysChanged is not null)
                TellSshHostKeys(keysChanged, keysBefore, Origin);

            return true;

        }

        #endregion

        #region TrySetCertificate(Id, CertificateId, out Error)

        /// <summary>
        /// Have one connection show the certificate of another key, and nothing
        /// else about it changed: what CertificateSigned does once the
        /// certificate a station asked its CSMS for has come.
        /// </summary>
        /// <remarks>
        /// Shown at the next connect: one that is up stays up with the
        /// certificate it showed, as nobody asked for it to be closed - see
        /// <see cref="HangsUpFromRevisionOf"/>. One that is not up is
        /// connected again with it at once.
        /// </remarks>
        /// <param name="Id">The connection.</param>
        /// <param name="CertificateId">The key whose certificate it shows from now on.</param>
        /// <param name="Error">Why it was not changed.</param>
        public Boolean TrySetCertificate(String                           Id,
                                         String                           CertificateId,
                                         [NotNullWhen(false)] out String? Error)
        {

            lock (updateLock)
            {

                if (!connections.TryGetValue(Id, out var entry))
                {
                    Error = $"There is no connection '{Id}' here.";
                    return false;
                }

                if (!entry.IsSecure || entry.IsSSH)
                {
                    Error = $"'{entry.Description.FirstText()}' makes no TLS handshake a certificate could be shown in.";
                    return false;
                }

                if (KnownCertificateIds is not null && !KnownCertificateIds().Contains(CertificateId))
                {
                    Error = $"This {NodeNoun} has no identity '{CertificateId}'.";
                    return false;
                }

                // Shown from now on, before whatever was written down to
                // follow at a time that has not come: that still follows.
                var now        = TimeProvider.GetUtcNow();

                IReadOnlyList<ConnectionIdentity> shownNow = [ new ConnectionIdentity(CertificateId),
                                                               .. entry.Identities.Where(identity => identity.Id != CertificateId &&
                                                                                                     identity.From is DateTimeOffset from &&
                                                                                                     from > now) ];

                if (entry.Identities.SequenceEqual(shownNow))
                {
                    Error = null;
                    return true;
                }

                var was          = entry.Copy();
                var revisionWas  = BumpConnectionRevision(Id, AtTheNextConnect: true);

                entry.Identities = shownNow;

                if (!TrySaveConnections(out Error))
                {
                    connections[Id]    = was;
                    connectionRevisions[Id]  = revisionWas;
                    return false;
                }

                Notice(LogLevel.Notice,
                       $"'{entry.Description.FirstText()}' shows the certificate of the key {CertificateId} from now on" +
                       (was.CertificateId is not null ? $", and no longer that of {was.CertificateId}" : "") +
                        ", from its next connect on.");

                Error = null;
                return true;

            }

        }

        #endregion

        #region TryLearnHostKey(Id, URL, HostKey, out Error)

        /// <summary>
        /// Write down the host key the first connection of an ssh:// connection
        /// that trusts on first use was shown: on probation, until a signed pin
        /// set confirms it (white paper "OCPP-over-SSH", section 10.4).
        /// </summary>
        /// <remarks>
        /// Only where nothing changed meanwhile: the connection is still there,
        /// still goes where it went when it was connected to, still trusts on first
        /// use, and pins and learned no host key yet. Written down rather than
        /// only remembered, so that a restart does not learn again from whoever
        /// answers first - and so that the probation runs on.
        /// </remarks>
        /// <param name="Id">The connection.</param>
        /// <param name="URL">Where it went when it was connected to.</param>
        /// <param name="HostKey">The host key it was shown, as a fingerprint.</param>
        /// <param name="Error">Why it was not written down - nothing where it was not to be.</param>
        /// <returns>Whether it was written down.</returns>
        public Boolean TryLearnHostKey(String       Id,
                                       URL          URL,
                                       String       HostKey,
                                       out String?  Error)
        {

            Error = null;

            lock (updateLock)
            {

                if (!connections.TryGetValue(Id, out var entry)                  ||
                    entry.URL != URL                                             ||
                    entry.URL.Scheme != URIScheme.ssh                            ||
                    entry.SshTrustOnFirstUse != SshTrustOnFirstUse.HostKey       ||
                    entry.SshHostKey is not null                                 ||
                    entry.SshLearnedHostKey is not null)
                {
                    return false;
                }

                entry.SshLearnedHostKey  = HostKey;
                entry.SshLearnedAt       = TimeProvider.GetUtcNow();

                if (!TrySaveConnections(out Error))
                {
                    entry.SshLearnedHostKey  = null;
                    entry.SshLearnedAt       = null;
                    return false;
                }

                Notice(LogLevel.Notice,
                                 $"'{entry.Description.FirstText()}' pins no host key and trusts on first use, so the one its server showed on the first " +
                                 $"connection was learned: {HostKey}. It is on probation for {entry.SshProbationTime.TotalMinutes:0.#} minute(s), " +
                                  "until a signed pin set confirms it; until then nothing but such a pin set is executed.");

                return true;

            }

        }

        #endregion

        #region TryAdoptSshFPHostKeyPins(Id, URL, Before, Now, out Error)

        /// <summary>
        /// Write down the host keys an ssh:// connection adopted from SSHFP
        /// records in a login that worked - first, or in place of those
        /// adopted before. Nothing where the connection changed meanwhile: it
        /// goes elsewhere, is held to host keys or CAs somebody configured, no
        /// longer looks SSHFP records up, or adopted others since.
        /// </summary>
        /// <remarks>
        /// What it learned on first use and what waited for an admin go: the
        /// DNS names its server now. It is no other server, so the connection
        /// goes on as it is.
        /// </remarks>
        /// <param name="Id">The connection.</param>
        /// <param name="URL">Where it went when it was connected to.</param>
        /// <param name="Before">The host keys adopted before, as the handshake found them.</param>
        /// <param name="Now">The host keys adopted from now on.</param>
        /// <param name="Error">Why they were not written down - nothing where they were not to be.</param>
        /// <returns>Whether they were written down.</returns>
        public Boolean TryAdoptSshFPHostKeyPins(String                 Id,
                                                URL                    URL,
                                                IReadOnlyList<String>  Before,
                                                IReadOnlyList<String>  Now,
                                                out String?            Error)
        {

            Error = null;

            lock (updateLock)
            {

                if (!connections.TryGetValue(Id, out var entry)                         ||
                    entry.URL != URL                                                    ||
                    entry.URL.Scheme != URIScheme.ssh                                   ||
                    entry.SshHostKey is not null                                        ||
                    entry.SshFPLevel == SSHFPLevel.Off                                  ||
                    !entry.SshFPHostKeyPins.SequenceEqual(Before, StringComparer.Ordinal))
                {
                    return false;
                }

                var was = entry.Copy();

                entry.SshFPHostKeyPins    = Now;
                entry.SshLearnedHostKey   = null;
                entry.SshLearnedAt        = null;
                entry.SshAwaitingHostKey  = null;
                entry.SshAwaitingSince    = null;

                if (!TrySaveConnections(out Error))
                {
                    connections[Id] = was;
                    return false;
                }

                return true;

            }

        }

        #endregion

        #region (private static) SameSshServer(Was, Now)

        /// <summary>
        /// Whether two ssh:// URLs go to the same server: the same host and
        /// the same port.
        /// </summary>
        private static Boolean SameSshServer(URL Was, URL Now)

            => Was.Scheme == URIScheme.ssh &&
               Now.Scheme == URIScheme.ssh &&
               String.Equals(Was.Host.ToString().TrimEnd('.'), Now.Host.ToString().TrimEnd('.'), StringComparison.OrdinalIgnoreCase) &&
               (Was.Port ?? IPPort.SSH) == (Now.Port ?? IPPort.SSH);

        #endregion

        #region TryChangeSshTrust(Id, Settings, out Error)

        /// <summary>
        /// Change how a connection over SSH believes its server beyond its pins - what a signed pin set of
        /// SSHClientController says: what is not said stays.
        /// </summary>
        public Boolean TryChangeSshTrust(String                            Id,
                                         SshTrustSettings                  Settings,
                                         [NotNullWhen(false)] out String?  Error)
        {

            lock (updateLock)
            {

                if (!connections.TryGetValue(Id, out var entry) || !entry.IsSSH)
                {
                    Error = $"There is no connection over SSH '{Id}' here.";
                    return false;
                }

                if (!ConnectionEntry.ValidateSshTrust(Settings.TrustOnFirstUse  ?? entry.SshTrustOnFirstUse.ToString(),
                                                      Settings.OnPinMismatch    ?? entry.SshOnPinMismatch.  ToString(),
                                                      Settings.ProbationSeconds ?? (Int64) entry.SshProbationTime.TotalSeconds,
                                                      out var trustOnFirstUse,
                                                      out var onPinMismatch,
                                                      out var probationTime,
                                                      out Error))
                    return false;

                var was = entry.Copy();

                entry.SshTrustOnFirstUse  = trustOnFirstUse;
                entry.SshOnPinMismatch    = onPinMismatch;
                entry.SshProbationTime    = probationTime;

                if (!TrySaveConnections(out Error))
                {
                    connections[Id] = was;
                    return false;
                }

                Notice(LogLevel.Notice,
                                 $"'{entry.Description.FirstText()}' believes its server as a signed pin set said: trust on first use {trustOnFirstUse}, " +
                                 $"a mismatch {onPinMismatch}, a probation of {probationTime.TotalSeconds:0} s.");

                Error = null;
                return true;

            }

        }

        #endregion

        #region TryChangeSshFP(Id, Settings, out Error)

        /// <summary>
        /// Change how a connection over SSH takes SSHFP records - what a signed
        /// pin set of SSHClientController says (white paper "SSH Host Key
        /// Fingerprints in the DNS", section 9): what is not said stays, and
        /// the host keys adopted from them are only cleared, so that the next
        /// connection adopts anew.
        /// </summary>
        public Boolean TryChangeSshFP(String                            Id,
                                      SshFPSettings                     Settings,
                                      [NotNullWhen(false)] out String?  Error)
        {

            lock (updateLock)
            {

                if (!connections.TryGetValue(Id, out var entry) || !entry.IsSSH)
                {
                    Error = $"There is no connection over SSH '{Id}' here.";
                    return false;
                }

                if (Settings.SaysAdoptedPins && Settings.AdoptedPins is { Count: > 0 })
                {
                    Error = "The host keys adopted from SSHFP records are written by this node from the records alone: they are only cleared.";
                    return false;
                }

                if (!ConnectionEntry.ValidateSshFP(Settings,
                                                   entry.SshFPLevel,
                                                   entry.SshFPUpdates,
                                                   entry.SshFPHostKeyPins,
                                                   out var level,
                                                   out var updates,
                                                   out var adoptedPins,
                                                   out Error))
                    return false;

                var was = entry.Copy();

                entry.SshFPLevel        = level;
                entry.SshFPUpdates      = updates;
                entry.SshFPHostKeyPins  = adoptedPins;

                if (!TrySaveConnections(out Error))
                {
                    connections[Id] = was;
                    return false;
                }

                Notice(LogLevel.Notice,
                       $"'{entry.Description.FirstText()}' takes SSHFP records as a signed pin set said: {level.AsText()}, updates {updates.AsText()}" +
                       (Settings.SaysAdoptedPins && was.SshFPHostKeyPins.Count > 0 ? ", the host keys adopted from them cleared." : "."));

                Error = null;
                return true;

            }

        }

        #endregion

        #region TryForgetLearnedHostKey(Id, HostKey)

        /// <summary>
        /// Forget the host key learned on first use - after a probation that
        /// ran out without a signed pin set - so that the next connection
        /// learns again.
        /// </summary>
        /// <param name="Id">The connection.</param>
        /// <param name="HostKey">The host key learned, so that one learned again meanwhile is not forgotten.</param>
        /// <returns>Whether it was forgotten.</returns>
        public Boolean TryForgetLearnedHostKey(String  Id,
                                               String  HostKey)
        {

            lock (updateLock)
            {

                if (!connections.TryGetValue(Id, out var entry) || entry.SshLearnedHostKey != HostKey)
                    return false;

                var learnedAt = entry.SshLearnedAt;

                entry.SshLearnedHostKey  = null;
                entry.SshLearnedAt       = null;

                if (!TrySaveConnections(out var error))
                {
                    entry.SshLearnedHostKey  = HostKey;
                    entry.SshLearnedAt       = learnedAt;
                    Notice(LogLevel.Warning, $"'{entry.Description.FirstText()}' could not forget the host key it learned: {error}.");
                    return false;
                }

                Notice(LogLevel.Warning,
                                 $"'{entry.Description.FirstText()}' forgot the host key {HostKey} it learned on its first connection: no signed pin set " +
                                  "confirmed it in time. The next connection learns again.");

                return true;

            }

        }

        #endregion

        #region TryTakeSignedHostKeys(Id, HostKeys, Version, out Confirmed, out Error)

        /// <summary>
        /// Take the host keys of a signed pin set as the connection's pins: only
        /// with a higher version than the one it holds, so that an older pin
        /// set cannot be brought back (white paper "OCPP-over-SSH", section
        /// 10.4; "Key Pins and Raw Public Keys", section 5.7).
        /// </summary>
        /// <param name="Id">The connection.</param>
        /// <param name="HostKeys">The host keys of the pin set, separated by commas.</param>
        /// <param name="Version">The version of the pin set.</param>
        /// <param name="Learned">The host key that was learned on probation and is among them, or the one that is not; null where none was learned.</param>
        /// <param name="Confirmed">Whether the host key learned on probation is among them.</param>
        /// <param name="Error">Why they were not taken.</param>
        /// <param name="Origin">Who sent the pin set - see ChangeOrigin -, or null where nobody said: told with OnSshHostKeysChanged.</param>
        public Boolean TryTakeSignedHostKeys(String                           Id,
                                             String                           HostKeys,
                                             UInt64                           Version,
                                             out String?                      Learned,
                                             out Boolean                      Confirmed,
                                             [NotNullWhen(false)] out String? Error,
                                             String?                          Origin   = null)
        {

            Learned    = null;
            Confirmed  = false;

            ConnectionEntry? keysChanged = null;
            String?          keysBefore  = null;

            lock (updateLock)
            {

                if (!connections.TryGetValue(Id, out var entry))
                {
                    Error = $"There is no connection '{Id}' here.";
                    return false;
                }

                if (!ConnectionEntry.ValidateHostKey(entry.URL, HostKeys, out var hostKey, out Error))
                    return false;

                if (hostKey is null)
                {
                    Error = "A signed pin set without a host key would leave the connection with nothing to believe its server by.";
                    return false;
                }

                if (Version <= entry.SshHostKeysVersion)
                {
                    Error = $"The pin set has version {Version}, and the connection holds version {entry.SshHostKeysVersion}: " +
                             "only a higher one is taken, so that an older pin set cannot be brought back.";
                    return false;
                }

                var was     = entry.Copy();

                var learned = entry.SshLearnedHostKey;

                Learned     = learned;
                Confirmed   = learned is not null &&
                              ConnectionEntry.SplitHostKeys(hostKey).Any(pin => String.Equals(pin, learned, StringComparison.Ordinal));

                entry.SshHostKey          = hostKey;
                entry.SshHostKeysVersion  = Version;
                entry.SshLearnedHostKey   = null;
                entry.SshLearnedAt        = null;

                if (!TrySaveConnections(out Error))
                {
                    connections[Id] = was;
                    return false;
                }

                Notice(LogLevel.Notice,
                                 $"'{entry.Description.FirstText()}' took the host keys of the signed pin set of version {Version}: {hostKey}" +
                                 (Learned is null
                                      ? "."
                                      : Confirmed
                                            ? $"; they confirm the one learned on its first connection ({Learned}), and its probation ends."
                                            : $"; the one learned on its first connection ({Learned}) is not among them, so that server is not believed any more."));

                if (was.SshHostKey != entry.SshHostKey)
                {
                    keysChanged  = entry.Copy();
                    keysBefore   = was.SshHostKey;
                }

                Error = null;

            }

            if (keysChanged is not null)
                TellSshHostKeys(keysChanged, keysBefore, Origin);

            return true;

        }

        #endregion


        #region TryLearnServerKeyPin(Id, URL, Pin, out Error)

        /// <summary>
        /// Write down the key pin of the key the first handshake of a wss://
        /// connection that trusts on first use was shown: on probation, until a
        /// signed pin set confirms it ("Key Pins and Raw Public Keys", section
        /// 5.6).
        /// </summary>
        /// <remarks>
        /// Only where nothing changed meanwhile: the connection is still there,
        /// still goes where it went when it was connected to, still trusts on first
        /// use, and pins and learned no key yet. Written down rather than only
        /// remembered, so that a restart does not learn again from whoever
        /// answers first - and so that the probation runs on.
        /// </remarks>
        /// <param name="Id">The connection.</param>
        /// <param name="URL">Where it went when it was connected to.</param>
        /// <param name="Pin">The key pin of the key it was shown.</param>
        /// <param name="Error">Why it was not written down - nothing where it was not to be.</param>
        /// <returns>Whether it was written down.</returns>
        public Boolean TryLearnServerKeyPin(String       Id,
                                            URL          URL,
                                            KeyPin       Pin,
                                            out String?  Error)
        {

            Error = null;

            lock (updateLock)
            {

                if (!connections.TryGetValue(Id, out var entry)                     ||
                    entry.URL != URL                                                ||
                    !entry.IsSecure                                                 ||
                    entry.Inbound                                                   ||
                    entry.TrustOnFirstUse != KeyTrustOnFirstUse.Key                 ||
                    entry.ServerKeyPins.Count > 0                                   ||
                    entry.ServerKeyPinLearned is not null)
                {
                    return false;
                }

                entry.ServerKeyPinLearned    = Pin;
                entry.ServerKeyPinLearnedAt  = TimeProvider.GetUtcNow();

                if (!TrySaveConnections(out Error))
                {
                    entry.ServerKeyPinLearned    = null;
                    entry.ServerKeyPinLearnedAt  = null;
                    return false;
                }

                Notice(LogLevel.Notice,
                       $"'{entry.Description.FirstText()}' pins no key and trusts on first use, so the key pin of the one its server showed on the first " +
                       $"connection was learned: {Pin}. It is on probation for {entry.ServerKeyPinProbationTime.TotalMinutes:0.#} minute(s), " +
                        "until a signed pin set confirms it; until then nothing but such a pin set is executed.");

                return true;

            }

        }

        #endregion

        #region TryForgetLearnedServerKeyPin(Id, Pin)

        /// <summary>
        /// Forget the key pin learned on first use - after a probation that ran
        /// out without a signed pin set - so that the next connection learns
        /// again.
        /// </summary>
        /// <param name="Id">The connection.</param>
        /// <param name="Pin">The key pin learned, so that one learned again meanwhile is not forgotten.</param>
        /// <returns>Whether it was forgotten.</returns>
        public Boolean TryForgetLearnedServerKeyPin(String  Id,
                                                    KeyPin  Pin)
        {

            lock (updateLock)
            {

                if (!connections.TryGetValue(Id, out var entry) || entry.ServerKeyPinLearned != Pin)
                    return false;

                var learnedAt = entry.ServerKeyPinLearnedAt;

                entry.ServerKeyPinLearned    = null;
                entry.ServerKeyPinLearnedAt  = null;

                if (!TrySaveConnections(out var error))
                {
                    entry.ServerKeyPinLearned    = Pin;
                    entry.ServerKeyPinLearnedAt  = learnedAt;
                    Notice(LogLevel.Warning, $"'{entry.Description.FirstText()}' could not forget the key pin it learned: {error}.");
                    return false;
                }

                Notice(LogLevel.Warning,
                       $"'{entry.Description.FirstText()}' forgot the key pin {Pin} it learned on its first connection: no signed pin set " +
                        "confirmed it in time. The next connection learns again.");

                return true;

            }

        }

        #endregion

        #region TryTakeSignedServerKeyPins(Id, Pins, Version, out Learned, out Confirmed, out Error)

        /// <summary>
        /// Take the key pins of a signed pin set as the pins of a wss://
        /// connection: only with a higher version than the one it holds, so that
        /// an older pin set cannot be brought back ("Key Pins and Raw Public
        /// Keys", sections 5.6 and 5.7).
        /// </summary>
        /// <remarks>
        /// Who signed it is not asked here: that is asked where the pin set
        /// arrives, of the signers this station believes. A pin set that has the
        /// key pin learned on probation confirms it, and the probation ends; one
        /// that has not replaces it - the server that answered first is not the
        /// one the CSMS knows, and the signed pins are what the next connection
        /// is held to.
        /// </remarks>
        /// <param name="Id">The connection.</param>
        /// <param name="Pins">The key pins of the pin set, separated by commas.</param>
        /// <param name="Version">The version of the pin set.</param>
        /// <param name="Learned">The key pin that was learned on probation, among them or not; null where none was learned.</param>
        /// <param name="Confirmed">Whether the key pin learned on probation is among them.</param>
        /// <param name="Error">Why they were not taken.</param>
        public Boolean TryTakeSignedServerKeyPins(String                           Id,
                                                  String?                          Pins,
                                                  UInt64                           Version,
                                                  out KeyPin?                      Learned,
                                                  out Boolean                      Confirmed,
                                                  [NotNullWhen(false)] out String? Error)
        {

            Learned    = null;
            Confirmed  = false;

            lock (updateLock)
            {

                if (!connections.TryGetValue(Id, out var entry))
                {
                    Error = $"There is no connection '{Id}' here.";
                    return false;
                }

                if (!entry.IsSecure)
                {
                    Error = $"'{entry.Description.FirstText()}' makes no TLS handshake, so there is no key of its server to pin.";
                    return false;
                }

                if (entry.Inbound)
                {
                    Error = $"'{entry.Description.FirstText()}' is made by the other end, so this {NodeNoun} is its server and has no server of it to pin. " +
                             "The keys the other end signs in with are written down by hand.";
                    return false;
                }

                if (!ConnectionEntry.ValidateServerKeyPins(entry.URL, Pins, out var pins, out Error))
                    return false;

                if (pins.Count == 0)
                {
                    Error = "A signed pin set without a key pin would leave the connection with nothing to believe its server by.";
                    return false;
                }

                if (Version <= entry.ServerKeyPinsVersion)
                {
                    Error = $"The pin set has version {Version}, and the connection holds version {entry.ServerKeyPinsVersion}: " +
                             "only a higher one is taken, so that an older pin set cannot be brought back.";
                    return false;
                }

                if (!ConnectionEntry.CheckKeyPinned(pins, entry.RawPublicKeys, entry.TrustOnFirstUse, out Error))
                    return false;

                var was      = entry.Copy();

                var learned  = entry.ServerKeyPinLearned;

                Learned      = learned;
                Confirmed    = learned is not null && pins.Contains(learned);

                entry.ServerKeyPins           = pins;
                entry.ServerKeyPinsVersion    = Version;
                entry.ServerKeyPinsConfirmed  = Confirmed;
                entry.ServerKeyPinLearned     = null;
                entry.ServerKeyPinLearnedAt   = null;

                if (!TrySaveConnections(out Error))
                {
                    connections[Id] = was;
                    return false;
                }

                Notice(LogLevel.Notice,
                       $"'{entry.Description.FirstText()}' took the key pins of the signed pin set of version {Version}: {ConnectionEntry.AsText(pins)}" +
                       (Learned is null
                            ? "."
                            : Confirmed
                                  ? $"; they confirm the one learned on its first connection ({Learned}), and its probation ends."
                                  : $"; the one learned on its first connection ({Learned}) is not among them, so that server is not believed any more."));

                Error = null;
                return true;

            }

        }

        #endregion

        #region TryLearnPin(Id, URL, What, Fingerprint)

        /// <summary>
        /// Hold the server of a wss:// connection to the root or to the
        /// certificate it was first believed with: what trust on first use
        /// makes of a connection checked by its CA, written into its entry like
        /// a pin somebody typed.
        /// </summary>
        /// <remarks>
        /// Only where nothing changed meanwhile: the connection is still there,
        /// still goes where it went when it was connected to, still learns that, and
        /// is held to nothing of that kind yet. No probation, unlike a key
        /// learned on first use: the CA vouched for what is learned here.
        /// </remarks>
        /// <param name="Id">The connection.</param>
        /// <param name="URL">Where it went when it was connected to.</param>
        /// <param name="What">What is learned: the root or the certificate.</param>
        /// <param name="Fingerprint">Its fingerprint.</param>
        /// <returns>Whether the server is held to it now.</returns>
        public Boolean TryLearnPin(String           Id,
                                   URL              URL,
                                   protocols.WWCP.Node.Configuration.TrustOnFirstUse  What,
                                   String           Fingerprint)
        {

            lock (updateLock)
            {

                if (!connections.TryGetValue(Id, out var entry) ||
                    entry.URL != URL                            ||
                    !entry.IsSecure                             ||
                    entry.Inbound                               ||
                    entry.IsKeyPinned                           ||
                    entry.Pins is not ServerPins pins           ||
                    pins.TrustOnFirstUse != What)
                {
                    return false;
                }

                // Learned already - by another handshake, or by somebody's hand.
                if (What switch {
                        protocols.WWCP.Node.Configuration.TrustOnFirstUse.Root         => pins.Roots.       Count > 0,
                        protocols.WWCP.Node.Configuration.TrustOnFirstUse.Certificate  => pins.Certificates.Count > 0,
                        _                                                              => true
                    })
                {
                    return pins.Roots.Contains(Fingerprint, StringComparer.OrdinalIgnoreCase) ||
                           pins.Certificates.Contains(Fingerprint, StringComparer.OrdinalIgnoreCase);
                }

                entry.Pins = pins.Learning(What, Fingerprint);

                if (!TrySaveConnections(out _))
                {
                    entry.Pins = pins;
                    return false;
                }

                Notice(LogLevel.Notice,
                       $"'{entry.Description.FirstText()}' is held to the {What.AsText()} {Fingerprint} from now on: the first one its server was believed with, trusted on first use.");

                return true;

            }

        }

        #endregion

        #region TrySetPins(Id, Pins, out Error, out NotSaved)

        /// <summary>
        /// Hold the server of a wss:// connection checked by its CA to the
        /// given pins - certificates, roots, a group of roots, what a mismatch
        /// comes to and what is learned on first use - in place of what it was
        /// held to: what a back end writes for the connection an energy meter
        /// is read over (white paper "Secure Modbus", section 9.1).
        /// </summary>
        /// <remarks>
        /// Counts from the next handshake on, which asks the entry as it is
        /// then. Not for a connection whose server is known by its key, which
        /// asks no CA, nor for one the other end makes.
        /// </remarks>
        /// <param name="Id">The connection.</param>
        /// <param name="Pins">What its server is held to from now on; null for nothing.</param>
        /// <param name="Error">Why it was not.</param>
        /// <param name="NotSaved">True where the file of the connections could not be written.</param>
        /// <param name="Origin">Who made the change - see ChangeOrigin -, or null where nobody said: told with OnServerPinsChanged where it changed anything.</param>
        public Boolean TrySetPins(String                                              Id,
                                  protocols.WWCP.Node.Configuration.ServerPins?       Pins,
                                  [NotNullWhen(false)] out String?                    Error,
                                  out Boolean                                         NotSaved,
                                  String?                                             Origin   = null)
        {

            NotSaved = false;

            ConnectionEntry?                               pinsChanged  = null;
            protocols.WWCP.Node.Configuration.ServerPins?  pinsBefore   = null;

            lock (updateLock)
            {

                if (!connections.TryGetValue(Id, out var entry))
                {
                    Error = "There is no connection here under that identification.";
                    return false;
                }

                if (!entry.IsSecure || entry.Inbound || entry.IsKeyPinned)
                {
                    Error = $"'{entry.Description.FirstText()}' is no wss:// connection to a server checked by its CA, so there is no certificate to hold its server to.";
                    return false;
                }

                var before = entry.Pins;

                entry.Pins = Pins is { SaysAnything: true } ? Pins : null;

                if (!TrySaveConnections(out Error))
                {
                    entry.Pins = before;
                    NotSaved   = true;
                    return false;
                }

                Notice(LogLevel.Notice,
                       $"'{entry.Description.FirstText()}' holds its server to {entry.Pins?.ToString() ?? "nothing"} from now on.");

                if (!(before ?? protocols.WWCP.Node.Configuration.ServerPins.None).SameAs(entry.Pins))
                {
                    pinsChanged  = entry.Copy();
                    pinsBefore   = before;
                }

            }

            if (pinsChanged is not null)
                TellServerPins(pinsChanged, pinsBefore, Origin);

            return true;

        }

        #endregion

        #region TryTakeSignedServerCAKeyPins(Id, Pins, Version, out Error)

        /// <summary>
        /// Take the key pins of a signed pin set as the roots the chain of the
        /// server of a wss:// connection may end at: only with a higher version
        /// than the one it holds, so that an older pin set cannot be brought
        /// back.
        /// </summary>
        /// <remarks>
        /// Who signed it is not asked here: that is asked where the pin set
        /// arrives, of the signers this station believes. The pins are those of
        /// keys - the SHA-256 over the SubjectPublicKeyInfo of a CA, as the key
        /// pins of a server are written - and replace every root the connection
        /// was held to; what else it is held to stays. Not for a connection
        /// whose server is known by its key: that one asks no CA.
        /// </remarks>
        /// <param name="Id">The connection.</param>
        /// <param name="Pins">The key pins of the roots, separated by commas.</param>
        /// <param name="Version">The version of the pin set.</param>
        /// <param name="Error">Why they were not taken.</param>
        public Boolean TryTakeSignedServerCAKeyPins(String                           Id,
                                                    String?                          Pins,
                                                    UInt64                           Version,
                                                    [NotNullWhen(false)] out String? Error)
        {

            lock (updateLock)
            {

                if (!connections.TryGetValue(Id, out var entry))
                {
                    Error = $"There is no connection '{Id}' here.";
                    return false;
                }

                if (!entry.IsSecure)
                {
                    Error = $"'{entry.Description.FirstText()}' makes no TLS handshake, so there is no chain of its server to hold to a root.";
                    return false;
                }

                if (entry.Inbound)
                {
                    Error = $"'{entry.Description.FirstText()}' is made by the other end, so this {NodeNoun} is its server and has no server of it to hold to a root. " +
                             "The roots the other end's certificate is held to are written down by hand.";
                    return false;
                }

                if (entry.IsKeyPinned)
                {
                    Error = $"'{entry.Description.FirstText()}' knows its server by the key of that server and asks no CA: a root it were held to would never be asked.";
                    return false;
                }

                var roots = new List<String>();

                foreach (var text in (Pins ?? "").Split([ ',', ';', '\n' ], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {

                    if (!KeyPin.TryParse(text, out var keyPin))
                    {
                        Error = $"'{text}' is not a key pin: 64 hexadecimal digits, with or without colons between the bytes, or 'sha256//' and the base64 of 32 bytes.";
                        return false;
                    }

                    var root = ServerPins.KeyPinPrefix + keyPin.ToHex().ToLowerInvariant();

                    if (!roots.Contains(root))
                        roots.Add(root);

                }

                if (roots.Count == 0)
                {
                    Error = "A signed pin set without a key pin would leave the connection held to no root.";
                    return false;
                }

                if (roots.Count > ServerPins.MaxPins)
                {
                    Error = $"A connection is held to at most {ServerPins.MaxPins} roots, and the pin set has {roots.Count}.";
                    return false;
                }

                if (Version <= entry.PinsVersion)
                {
                    Error = $"The pin set has version {Version}, and the connection holds version {entry.PinsVersion}: " +
                             "only a higher one is taken, so that an older pin set cannot be brought back.";
                    return false;
                }

                var was         = entry.Copy();
                var revisionWas = BumpConnectionRevision(Id);

                entry.Pins         = (entry.Pins ?? ServerPins.None) with { Roots = roots };
                entry.PinsVersion  = Version;

                if (!TrySaveConnections(out Error))
                {
                    connections[Id]    = was;
                    connectionRevisions[Id]  = revisionWas;
                    return false;
                }

                Notice(LogLevel.Notice,
                       $"'{entry.Description.FirstText()}' took the roots of the signed pin set of version {Version}: its chain may end at {String.Join(" or ", roots)}. " +
                        "It is connected again, held to them.");

                Error = null;
                return true;

            }

        }

        #endregion

        #region TryChangeKeyPinTrust(Id, Settings, out Forgotten, out KeyPinnedChanged, out Error)

        /// <summary>
        /// Change how a wss:// connection believes its server beyond its key
        /// pins - what a signed SetVariables of TLSClientController says of raw
        /// public keys, trust on first use and the probation: what is not said
        /// stays ("Key Pins and Raw Public Keys", section 7.2).
        /// </summary>
        /// <remarks>
        /// <para>
        /// What <see cref="TryChangeSshTrust"/> is for a connection over SSH,
        /// checked as the same change on the page is: raw public keys only where
        /// the connection is key-pinned. A key pin learned on probation goes
        /// where trust on first use is switched off, as on the page - nothing
        /// would learn it any more - and is handed back, so that the station
        /// ends the probation that went with it.
        /// </para>
        /// <para>
        /// Not connected again here, even where the change makes a connection
        /// key-pinned that was checked by its CA, or the other way round - whose
        /// client was made with the validator of the one or the other, and would
        /// go on with it until the next start. That is said in
        /// <paramref name="KeyPinnedChanged"/>, and the caller has it connected
        /// again with <see cref="ConnectAgain"/> once it answered what asked for
        /// the change: at its next connect, where it is up and its server still
        /// believed, and at once where not. Every other
        /// change is read at the next handshake, as the key pins are, and drops
        /// nothing.
        /// </para>
        /// </remarks>
        /// <param name="Id">The connection.</param>
        /// <param name="Settings">What changes: "Off", "Prefer" or "Require"; "None" or "Key"; seconds of probation.</param>
        /// <param name="Forgotten">The key pin learned on probation that went with trust on first use; null where none did.</param>
        /// <param name="KeyPinnedChanged">Whether the connection is key-pinned now where it was not, or the other way round: it has to be connected again.</param>
        /// <param name="Error">Why nothing was changed.</param>
        public Boolean TryChangeKeyPinTrust(String                            Id,
                                            ServerKeyPinSettings              Settings,
                                            out KeyPin?                       Forgotten,
                                            out Boolean                       KeyPinnedChanged,
                                            [NotNullWhen(false)] out String?  Error)
        {

            Forgotten         = null;
            KeyPinnedChanged  = false;

            lock (updateLock)
            {

                if (!connections.TryGetValue(Id, out var entry) || !entry.IsSecure)
                {
                    Error = $"There is no wss:// connection '{Id}' here.";
                    return false;
                }

                if (entry.Inbound)
                {
                    Error = $"'{entry.Description.FirstText()}' is made by the other end: raw public keys and learning a key on first use are for a server this {NodeNoun} connects to.";
                    return false;
                }

                if (!ConnectionEntry.ValidateKeyPinTrust(entry.URL,
                                                         Settings.RawPublicKeys    ?? entry.RawPublicKeys.  ToString(),
                                                         Settings.TrustOnFirstUse  ?? entry.TrustOnFirstUse.ToString(),
                                                         Settings.ProbationSeconds ?? (Int64) entry.ServerKeyPinProbationTime.TotalSeconds,
                                                         out var rawPublicKeys,
                                                         out var trustOnFirstUse,
                                                         out var probationTime,
                                                         out Error))
                    return false;

                if (!ConnectionEntry.CheckKeyPinned(entry.ServerKeyPins, rawPublicKeys, trustOnFirstUse, out Error))
                    return false;

                var was = entry.Copy();

                entry.RawPublicKeys              = rawPublicKeys;
                entry.TrustOnFirstUse            = trustOnFirstUse;
                entry.ServerKeyPinProbationTime  = probationTime;

                if (trustOnFirstUse == KeyTrustOnFirstUse.None && entry.ServerKeyPinLearned is not null)
                {
                    Forgotten                    = entry.ServerKeyPinLearned;
                    entry.ServerKeyPinLearned    = null;
                    entry.ServerKeyPinLearnedAt  = null;
                }

                if (!TrySaveConnections(out Error))
                {
                    connections[Id] = was;
                    Forgotten = null;
                    return false;
                }

                KeyPinnedChanged = was.IsKeyPinned != entry.IsKeyPinned;

                Notice(LogLevel.Notice,
                       $"'{entry.Description.FirstText()}' believes its server as a signed pin set said: raw public keys {rawPublicKeys}, trust on first use " +
                       $"{trustOnFirstUse}, a probation of {probationTime.TotalSeconds:0} s" +
                       (Forgotten is not null
                            ? $"; the key pin {Forgotten} it learned on probation is forgotten with trust on first use."
                            : "."));

                Error = null;
                return true;

            }

        }

        #endregion

        #region (internal) ConnectAgain(Id)

        /// <summary>
        /// Have the given connection connected again, as after a change of how it
        /// is made: the one made before is hung up.
        /// </summary>
        /// <remarks>
        /// For a change written before, whose connecting had to wait - see
        /// <see cref="TryChangeKeyPinTrust"/>. Its revision is raised, and whoever
        /// follows the connections is told, as after a change written down.
        /// </remarks>
        /// <param name="Id">The connection.</param>
        /// <param name="AtTheNextConnect">Whether one that is up stays up, and is connected again only when it is made next - see <see cref="HangsUpFromRevisionOf"/>.</param>
        public void ConnectAgain(String   Id,
                                 Boolean  AtTheNextConnect   = false)
        {

            lock (updateLock)
            {

                if (!connections.ContainsKey(Id))
                    return;

                BumpConnectionRevision(Id, AtTheNextConnect);

            }

            if (OnConnectionsChanged is Action changed)
                Task.Run(changed);

        }

        #endregion

        #region (internal) CopyOf(Id) / (private static) SamePins(Text1, Text2)

        /// <summary>
        /// The connection as it stands now, in an entry of its own that nothing
        /// changes - or null where there is none under that identification.
        /// </summary>
        /// <remarks>
        /// For what asks at every TLS handshake which key pins a connection has:
        /// a copy taken under the lock, so that a change written meanwhile is
        /// read whole or not at all, and without working out the warnings of
        /// every connection, as <see cref="Connections"/> does.
        /// </remarks>
        public ConnectionEntry? CopyOf(String Id)
        {
            lock (updateLock)
                return connections.TryGetValue(Id, out var entry)
                           ? entry.Copy()
                           : null;
        }

        /// <summary>
        /// Whether a page sent back what a certificate is held to as it showed
        /// it: nothing of it changed.
        /// </summary>
        private static Boolean SamePinsAsShown(ServerPinsChange Change)
        {

            static JObject Written(ServerPins? Pins)
            {
                var json = new JObject();
                if (Pins is { SaysAnything: true })
                    Pins.WriteInto(json);
                return json;
            }

            return JToken.DeepEquals(Written(Change.Sent), Written(Change.Shown));

        }

        /// <summary>
        /// Whether two texts of key pins say the same pins in the same order,
        /// however they are written; the texts themselves where one of them
        /// cannot be read.
        /// </summary>
        private static Boolean SamePins(String Text1, String Text2)
        {

            static String[]? Normalized(String Text)
            {
                var pins = new List<String>();
                foreach (var one in ConnectionEntry.SplitServerKeyPins(Text))
                {
                    if (!KeyPin.TryParse(one, out var pin))
                        return null;
                    pins.Add(pin.ToHex());
                }
                return [.. pins.Distinct()];
            }

            return Normalized(Text1) is String[] pins1 && Normalized(Text2) is String[] pins2
                       ? pins1.SequenceEqual(pins2)
                       : ConnectionEntry.Named(Text1) == ConnectionEntry.Named(Text2);

        }

        #endregion

        #region TryRemoveConnection(Id, out Error [, out NotSaved])

        /// <summary>
        /// Take one connection away, for good.
        /// </summary>
        /// <remarks>
        /// Nothing refers to a connection, so nothing stands in the way. The
        /// credentials it used stay: they are frequently the same ones the
        /// replacement will use.
        /// </remarks>
        public Boolean TryRemoveConnection(String?                          Id,
                                           [NotNullWhen(false)] out String? Error)

            => TryRemoveConnection(Id, out Error, out _);

        /// <summary>
        /// Take one connection away - and say whether a refusal was the file's
        /// rather than the request's.
        /// </summary>
        /// <param name="NotSaved">True where the file of the connections could not be written: nothing about the request was wrong, and the connection stays.</param>
        public Boolean TryRemoveConnection(String?                          Id,
                                           [NotNullWhen(false)] out String? Error,
                                           out Boolean                      NotSaved)
        {

            NotSaved = false;

            lock (updateLock)
            {

                if (Id is null || !connections.TryGetValue(Id, out var entry))
                {
                    Error = "There is no connection here under that identification.";
                    return false;
                }

                var peersBefore = SnapshotPeers();

                connections.Remove(Id);
                PeerOfUnlocked(Id)?.RemoveEndpoint(Id);

                var notes = Normalize();

                if (!TrySaveConnections(out Error))
                {
                    connections[Id] = entry;
                    RestorePeers(peersBefore);
                    NotSaved = true;
                    return false;
                }

                Notice(LogLevel.Info, $"Connection removed: {entry}.");
                Tell(notes, LogLevel.Notice);

                Error = null;
                return true;

            }

        }

        #endregion

        #region (private) BumpConnectionRevision(Id) / ChangesHowItIsConnected(Was, Now)

        /// <summary>
        /// The given connection is made differently now. Called under the
        /// lock; says what the revision was, to put it back where the change
        /// could not be written.
        /// </summary>
        /// <param name="Id">The connection.</param>
        /// <param name="AtTheNextConnect">Whether it is a change the system made by itself, which a connection that is up takes at its next connect - see <see cref="HangsUpFromRevisionOf"/>.</param>
        private Int64 BumpConnectionRevision(String   Id,
                                             Boolean  AtTheNextConnect   = false)
        {

            var was = connectionRevisions.GetValueOrDefault(Id);

            connectionRevisions[Id] = was + 1;

            // Never above the revision before: one that was put back, as the
            // change it was raised for could not be written, hangs up nothing.
            if (!AtTheNextConnect)
                hangsUpFromRevisions[Id] = was + 1;

            else if (hangsUpFromRevisions.GetValueOrDefault(Id) > was)
                hangsUpFromRevisions[Id] = was;

            return was;

        }

        /// <summary>
        /// Whether the only change of how a connection is reached is that it
        /// connects by itself no more: a hang-up.
        /// </summary>
        private static Boolean OnlyHangsUp(ConnectionEntry Was, ConnectionEntry Now)
        {

            if (!Was.AutoConnect || Now.AutoConnect)
                return false;

            var same = Now.Copy();
            same.AutoConnect = true;
            same.KeyRejected = Was.KeyRejected;

            return !ChangesHowItIsConnected(Was, same);

        }

        /// <summary>
        /// Whether a connection changed in a way that has to be connected again.
        /// </summary>
        private static Boolean ChangesHowItIsConnected(ConnectionEntry Was, ConnectionEntry Now)

            => Was.URL                 != Now.URL                 ||
               Was.RemoteNodeId        != Now.RemoteNodeId        ||
               Was.OCPPVersion         != Now.OCPPVersion         ||
               Was.OCPIVersion         != Now.OCPIVersion         ||
               Was.OpenADRBinding      != Now.OpenADRBinding      ||
               Was.VEN                 != Now.VEN                 ||
               Was.AutoConnect         != Now.AutoConnect         ||
               Was.KeyRejected         != Now.KeyRejected         ||
               Was.AuthenticationId    != Now.AuthenticationId    ||
               !Was.Identities.SequenceEqual(Now.Identities)      ||
               Was.HTTPVersion         != Now.HTTPVersion         ||
               Was.Encoding            != Now.Encoding            ||
               Was.SignatureFormats    != Now.SignatureFormats    ||
               Was.SshHostKey          != Now.SshHostKey          ||
               Was.SshTrustOnFirstUse  != Now.SshTrustOnFirstUse  ||
               Was.SshOnPinMismatch    != Now.SshOnPinMismatch    ||
               Was.SshProbationTime    != Now.SshProbationTime    ||

               // How SSHFP records are taken, and the host keys adopted from
               // them where somebody edits them: adopting one is no edit, and
               // connects nothing again - see TryAdoptSshFPHostKeyPins.
               Was.SshFPLevel          != Now.SshFPLevel          ||
               Was.SshFPUpdates        != Now.SshFPUpdates        ||
               !Was.SshFPHostKeyPins.SequenceEqual(Now.SshFPHostKeyPins) ||


               // The key pins someone edits. Learning one and taking a signed
               // pin set are no edit and connect nothing again: a rejected pin set
               // drops its connection by itself.
               !Was.ServerKeyPins.SequenceEqual(Now.ServerKeyPins)        ||
               Was.RawPublicKeys              != Now.RawPublicKeys              ||
               Was.TrustOnFirstUse            != Now.TrustOnFirstUse            ||
               Was.ServerKeyPinProbationTime  != Now.ServerKeyPinProbationTime  ||

               // What a connection checked by its CA is held to, where somebody
               // edits it: the server it has now may be one it would not get
               // past any more. Learning on first use is no edit.
               !(Was.Pins ?? ServerPins.None).SameAs(Now.Pins);

        #endregion

        #region Peers: (private) ReadPeers() / Migrate() / Normalize() and their helpers

        /// <summary>
        /// peers.json, read into the peers and their endpoints. Called under the
        /// lock.
        /// </summary>
        /// <remarks>
        /// Once peers.json is there, it is what this station connects to, and
        /// connections.json beside it is not read again. A peers.json that
        /// cannot be read at all is ignored, as connections.json was: the
        /// station connects to nothing rather than something nobody wrote down any
        /// more.
        /// </remarks>
        private void ReadPeers()
        {

            JObject file;

            try
            {
                file = JObject.Parse(File.ReadAllText(System.IO.Path.Combine(Path, PeersFileName)));
            }
            catch (Exception e)
            {
                Notice(LogLevel.Error, $"'{PeersFileName}' could not be read and is being ignored: {e.Message}");
                return;
            }

            Migration = PeerMigration.TryParse(file["migration"]);

            var requestLimits = file["requestLimits"] as JObject;

            CloseConnectionsPerMinute  = requestLimits?.Value<UInt32?>("closeConnectionsPerMinute") ?? DefaultCloseConnectionsPerMinute;
            TestConnectionsPerMinute   = requestLimits?.Value<UInt32?>("testConnectionsPerMinute")  ?? DefaultTestConnectionsPerMinute;

            ReadPeerProfiles(file);

            var droppedRights = false;

            foreach (var json in (file["peers"] as JArray)?.OfType<JObject>() ?? [])
            {

                if (!PeerEntry.TryParse(json, out var peer, out var endpoints, out var problem))
                {
                    Notice(LogLevel.Warning, $"A peer could not be read: {problem}");
                    continue;
                }

                if (peers.ContainsKey(peer.Id))
                {
                    Notice(LogLevel.Warning, $"Peer '{peer.Id}' is written down twice; the second one is ignored.");
                    continue;
                }

                foreach (var endpointJSON in endpoints)
                {

                    if (!ConnectionEntry.TryParse(endpointJSON, out var entry, out problem, NodeNoun))
                    {
                        Notice(LogLevel.Warning, $"An endpoint of peer '{peer.Id}' could not be read: {problem}");
                        continue;
                    }

                    if (connections.ContainsKey(entry.Id))
                    {
                        Notice(LogLevel.Warning, $"Endpoint '{entry.Id}' is written down twice; the one of peer '{peer.Id}' is ignored.");
                        continue;
                    }

                    connections[entry.Id] = entry;
                    peer.AddEndpoint(entry.Id);

                }

                if (peer.EndpointIds.Count == 0)
                {
                    Notice(LogLevel.Warning, $"Peer '{peer.Id}' has no endpoint that could be read and is ignored.");
                    continue;
                }

                // Lists written before rights were enforced keep what a rights
                // profile can say: the rest is dropped - a right only ever gets
                // narrower - and the file written once, below.
                if (peer.DroppedRights.Count > 0)
                {
                    Notice(LogLevel.Warning, $"Of the rights of peer {peer.Id} '{peer.Description.FirstText()}', {String.Join(", ", peer.DroppedRights)} can be no entry of a rights profile, and were dropped.");
                    peer.DroppedRights  = [];
                    droppedRights       = true;
                }

                peers[peer.Id] = peer;

            }

            // What a hand made the file say against the rules is put right here
            // and told, not written back: whoever edited it should see why.
            Tell(Normalize(), LogLevel.Warning);

            if (droppedRights && !TrySaveConnections(out var notWritten))
                Notice(LogLevel.Error, $"The rights of peers, with what could not be read dropped, could not be written, and are dropped again at the next start: {notWritten}");

        }


        /// <summary>
        /// The peers made of connections.json, once, when there is no
        /// peers.json yet (section 11.7.1 of EVQI Transport). Called under the
        /// lock.
        /// </summary>
        /// <remarks>
        /// Nothing is connected differently. Every connection stays an endpoint
        /// under its own id, and keeps whether it connects by itself; the roles are
        /// written down, and what a role may do applies from work package P9
        /// on. Every connection becomes a peer of its own, but a CSMSBackup,
        /// which becomes the next endpoint of the one CSMS of its OCPP version,
        /// where there is exactly one. The oldest connection that connects by
        /// itself, of the protocol the rules give a primary by itself, makes its
        /// peer the primary; the oldest of the other OCPP version makes its peer
        /// a successor, since the model has one back end in charge where there
        /// were two, one per OCPP node; every other peer connected to by itself
        /// is an observer, and one that is not a service.
        ///
        /// connections.json is left as it was, for a station of an older
        /// version; it is not read again. The migration is told, line by line,
        /// and kept in peers.json.
        /// </remarks>
        private void Migrate()
        {

            var notes    = new List<String>();
            var ordered  = connections.Values.
                               OrderBy(entry => entry.CreatedAt).
                               ThenBy (entry => entry.Id, StringComparer.Ordinal).
                               ToArray();

            foreach (var entry in ordered.Where(entry => entry.ConnectionType != ConnectionType.CSMSBackup))
                peers[entry.Id] = NewPeerOf(entry);

            var csms = peers.Values.Where(peer => peer.Kind == PeerKind.CSMS).ToArray();

            foreach (var backup in ordered.Where(entry => entry.ConnectionType == ConnectionType.CSMSBackup))
            {

                var backedUp = csms.Where(peer => peer.OCPPVersion == backup.OCPPVersion).ToArray();

                if (backedUp.Length == 1)
                {
                    backedUp[0].AddEndpoint(backup.Id);
                    notes.Add($"'{backup.Description.FirstText()}' ({backup.Id}), a CSMSBackup, is the next endpoint of peer {backedUp[0].Id} " +
                              $"'{backedUp[0].Description.FirstText()}', the one CSMS of {ConnectionEntry.AsText(backup.OCPPVersion)}.");
                }

                else
                {
                    peers[backup.Id] = NewPeerOf(backup);
                    notes.Add($"'{backup.Description.FirstText()}' ({backup.Id}), a CSMSBackup, is a peer of its own: " +
                              (backedUp.Length == 0
                                   ? $"there is no CSMS of {ConnectionEntry.AsText(backup.OCPPVersion)} it would back up."
                                   : $"{backedUp.Length} CSMS of {ConnectionEntry.AsText(backup.OCPPVersion)} could be the one it backs up."));
                }

            }

            foreach (var peer in peers.Values)
                peer.Role = IsConnectedTo(peer) ? PeerRole.Observer : PeerRole.Service;

            if (Rules.PrimaryByItself is ConnectionUse inCharge &&
                OldestConnected(inCharge) is PeerEntry primary)
            {

                primary.Role = PeerRole.Primary;

                if (OldestConnected(inCharge, Besides: primary.OCPPVersion) is PeerEntry successor)
                {
                    successor.Role = PeerRole.Successor;
                    notes.Add($"Peer {successor.Id} '{successor.Description.FirstText()}' was in charge of the {ConnectionEntry.AsText(successor.OCPPVersion)} node, " +
                              $"as '{primary.Description.FirstText()}' was of the {ConnectionEntry.AsText(primary.OCPPVersion)} one. The {NodeNoun} has one primary now, " +
                              $"so it is a successor: connected to and registered with as before, and held to a successor's rights once they apply.");
                }

            }

            notes.InsertRange(0, OrderedPeers().Select(peer => $"Peer {peer.Id} '{peer.Description.FirstText()}': {peer.Kind}, {peer.Role}, " +
                                                                $"{ConnectionEntry.AsText(peer.OCPPVersion)}, endpoint(s) {String.Join(", ", peer.EndpointIds)}."));

            notes.Insert(0, $"The {connections.Count} connection(s) of {ConnectionsFileName} are {peers.Count} peer(s) in {PeersFileName} now; " +
                            $"nothing is connected differently.");

            notes.AddRange(Normalize());

            Migration = new PeerMigration(TimeProvider.GetUtcNow(), notes);

            Tell(notes, LogLevel.Notice);

            if (!TrySaveConnections(out var error))
                Notice(LogLevel.Error, $"The peers made of {ConnectionsFileName} could not be written, and are made again at the next start: {error}");

        }


        /// <summary>
        /// The rules a peer list keeps, made to hold. Called under the lock;
        /// says what it changed.
        /// </summary>
        /// <remarks>
        /// - Every connection is the endpoint of exactly one peer.
        /// - A peer none of whose endpoints connects by itself is a service, and a
        ///   service one of whose endpoints does is not.
        /// - At most one primary, and one as soon as a peer is connected to by
        ///   itself: the oldest such peer, where none is.
        /// - Rights are a secondary's; a primary has every right.
        /// </remarks>
        private List<String> Normalize()
        {

            var notes = new List<String>();

            foreach (var peer in peers.Values)
                foreach (var id in peer.EndpointIds.Where(id => !connections.ContainsKey(id)).ToArray())
                    peer.RemoveEndpoint(id);

            foreach (var peer in peers.Values.Where(peer => peer.EndpointIds.Count == 0).ToArray())
            {
                peers.Remove(peer.Id);
                notes.Add($"Peer {peer.Id} '{peer.Description.FirstText()}' has no endpoint left and is gone.");
            }

            var owned = peers.Values.SelectMany(peer => peer.EndpointIds).ToHashSet();

            foreach (var entry in connections.Values.Where(entry => !owned.Contains(entry.Id)).OrderBy(entry => entry.CreatedAt).ToArray())
            {
                var peer = NewPeerOf(entry);
                peer.Role = IsConnectedTo(peer) ? PeerRole.Observer : PeerRole.Service;
                peers[peer.Id] = peer;
                notes.Add($"Connection '{entry.Description.FirstText()}' ({entry.Id}) belonged to no peer and is peer {peer.Id} of its own now, {peer.Role.WithArticle()}.");
            }

            foreach (var peer in peers.Values)
            {

                var connectsByItself = IsConnectedTo(peer);

                if (!connectsByItself && peer.Role != PeerRole.Service)
                {
                    notes.Add($"None of the endpoints of peer {peer.Id} '{peer.Description.FirstText()}' connects by itself, so it is no {peer.Role} but a Service now.");
                    peer.Role = PeerRole.Service;
                }

                else if (connectsByItself && peer.Role == PeerRole.Service)
                {
                    peer.Role = PeerRole.Observer;
                    notes.Add($"An endpoint of peer {peer.Id} '{peer.Description.FirstText()}' connects by itself, so it is no Service but an Observer now.");
                }

            }

            // One primary per protocol (round 3 of Node-Connections-Concept.md):
            // the paper's one per station, for OCPP, and one for every other
            // protocol where somebody made one.
            foreach (var primaries in peers.Values.
                                          Where  (peer => peer.Role == PeerRole.Primary).
                                          GroupBy(UseOfUnlocked).
                                          Select (sameUse => sameUse.OrderBy(FirstConnectedAt).ToArray()))
            {
                foreach (var extra in primaries.Skip(1))
                {
                    extra.Role = PeerRole.Successor;
                    notes.Add($"Peer {extra.Id} '{extra.Description.FirstText()}' was a second primary of {UseOfUnlocked(extra)} and is a Successor now: one back end is in charge.");
                }
            }

            // Only the protocol the rules say is given a primary by itself: the
            // back end in charge of the node.
            if (Rules.PrimaryByItself is ConnectionUse inCharge &&
                !peers.Values.Any(peer => peer.Role == PeerRole.Primary && UseOfUnlocked(peer) == inCharge) &&
                OldestConnected(inCharge) is PeerEntry next)
            {
                notes.Add($"Switchover: peer {next.Id} '{next.Description.FirstText()}' is the primary now, as the oldest peer connected to by itself; it was {next.Role.WithArticle()}.");
                next.Role = PeerRole.Primary;
            }

            foreach (var peer in peers.Values.Where(peer => peer.Role == PeerRole.Primary && peer.Rights is not null))
            {
                peer.Rights = null;
                notes.Add($"The rights of peer {peer.Id} '{peer.Description.FirstText()}' are gone: a primary has every right.");
            }

            return notes;

        }


        private PeerEntry NewPeerOf(ConnectionEntry Entry)
        {

            var peer = new PeerEntry(peers.ContainsKey(Entry.Id) ? NewId() : Entry.Id,
                                     Entry.Description,
                                     PeerEntry.KindOf(Entry.ConnectionType),
                                     PeerRole.Service,
                                     Entry.OCPPVersion,
                                     Entry.CreatedAt);

            peer.AddEndpoint(Entry.Id);
            return peer;

        }

        /// <summary>
        /// What the endpoints of the given peer carry: what its first endpoint
        /// does - they are alternatives of one another -, and for a peer without
        /// endpoints what a connection that says nothing does: what the rules
        /// make the first kind of connection. Called under the lock.
        /// </summary>
        private ConnectionUse UseOfUnlocked(PeerEntry Peer)

            => Peer.EndpointIds.
                   Select        (id => connections.GetValueOrDefault(id)).
                   FirstOrDefault(entry => entry is not null)?.Use ?? ConnectionEntry.UseOf(Rules.DefaultType);

        /// <summary>
        /// Whether one of the endpoints of the given peer connects by itself.
        /// </summary>
        private Boolean IsConnectedTo(PeerEntry Peer)

            => Peer.EndpointIds.Any(id => connections.TryGetValue(id, out var entry) && entry.AutoConnect);

        /// <summary>
        /// The protocol and version a connection to what is at the given end
        /// carries: the given version of OCPP or of OCPI, as it says.
        /// </summary>
        private static ProtocolVersion ProtocolOf(ConnectionType  Type,
                                                  OCPPVersion     OCPPVersion,
                                                  String?         OCPIVersion,
                                                  OpenADRBinding  OpenADRBinding)

            => ConnectionEntry.UseOf(Type) switch {
                   ConnectionUse.OCPI     => ProtocolVersion.OCPI(OCPIVersion ?? ""),
                   ConnectionUse.Modbus   => ProtocolVersion.Modbus,
                   ConnectionUse.OpenADR  => ProtocolVersion.OpenADR(OpenADRBinding),
                   ConnectionUse.PKI      => ProtocolVersion.PKI,
                   _                      => OCPPVersion
               };

        /// <summary>
        /// When the oldest of the endpoints of the given peer that connect by
        /// themselves was written down; the end of time for a peer with none.
        /// </summary>
        private DateTimeOffset FirstConnectedAt(PeerEntry Peer)

            => Peer.EndpointIds.
                   Select (id => connections.TryGetValue(id, out var entry) && entry.AutoConnect ? entry.CreatedAt : DateTimeOffset.MaxValue).
                   DefaultIfEmpty(DateTimeOffset.MaxValue).
                   Min();

        /// <summary>
        /// The peer of the given protocol this node has connected to first - of
        /// every version of it, or of all but the given one.
        /// </summary>
        /// <param name="Use">The protocol.</param>
        /// <param name="Besides">The version the peer does not speak.</param>
        private PeerEntry? OldestConnected(ConnectionUse  Use,
                                           OCPPVersion?   Besides   = null)

            => peers.Values.
                   Where  (peer => peer.Enabled && IsConnectedTo(peer) && UseOfUnlocked(peer) == Use && (Besides is null || peer.OCPPVersion != Besides)).
                   OrderBy(FirstConnectedAt).
                   ThenBy (peer => peer.Id, StringComparer.Ordinal).
                   FirstOrDefault();

        private IEnumerable<PeerEntry> OrderedPeers()

            => peers.Values.
                   OrderBy(peer => peer.CreatedAt).
                   ThenBy (peer => peer.Id, StringComparer.Ordinal);

        private PeerEntry? PeerOfUnlocked(String ConnectionId)

            => peers.Values.FirstOrDefault(peer => peer.EndpointIds.Contains(ConnectionId));

        private PeerEntry[] SnapshotPeers()

            => [.. peers.Values.Select(peer => peer.Copy())];

        private void RestorePeers(PeerEntry[] Snapshot)
        {
            peers.Clear();
            foreach (var peer in Snapshot)
                peers[peer.Id] = peer;
        }

        private void Tell(IEnumerable<String> Notes, LogLevel Level)
        {
            foreach (var note in Notes)
                Notice(Level, note);
        }

        #endregion

        #region TryUpdatePeer(Id, Description, Kind, Role, Identity, Rights, out Error [, out NotSaved])

        /// <summary>
        /// Change what a peer is: its description, kind, role, identity or
        /// rights. Whatever is null stays as it is; an empty identity and a JSON
        /// null for the rights take them away.
        /// </summary>
        /// <remarks>
        /// A peer made the primary takes over from the one that was: that one
        /// is a successor then, and the change is told as a switchover. The
        /// primary cannot be made anything else directly - the oldest peer
        /// connected to by itself would be in charge again at once, often the same -
        /// so another one is made the primary instead. Whether a peer is a
        /// service follows from its endpoints: one that connects by itself makes
        /// its peer one that is connected to always.
        /// </remarks>
        public Boolean TryUpdatePeer(String?                          Id,
                                     I18NString?                      Description,
                                     String?                          Kind,
                                     String?                          Role,
                                     String?                          Identity,
                                     JToken?                          Rights,
                                     [NotNullWhen(false)] out String? Error)

            => TryUpdatePeer(Id, Description, Kind, Role, Identity, Rights, out Error, out _);

        public Boolean TryUpdatePeer(String?                          Id,
                                     I18NString?                      Description,
                                     String?                          Kind,
                                     String?                          Role,
                                     String?                          Identity,
                                     JToken?                          Rights,
                                     [NotNullWhen(false)] out String? Error,
                                     out Boolean                      NotSaved)
        {

            NotSaved = false;

            I18NString? description = null;

            if (Description is not null &&
                !Descriptions.TryCheckRequired(Description, PeerEntry.MaxDescriptionLength, "", out description, out _))
            {
                Error = $"A peer is described in 1 to {PeerEntry.MaxDescriptionLength} characters, in each language it is said in.";
                return false;
            }

            var kind = PeerKind.CSMS;

            if (Kind is not null && !PeerEntry.TryParseKind(Kind, out kind))
            {
                Error = $"'{Kind}' is no kind of peer: {String.Join(", ", Enum.GetNames<PeerKind>())}.";
                return false;
            }

            var role = PeerRole.Service;

            if (Role is not null && !PeerEntry.TryParseRole(Role, out role))
            {
                Error = $"'{Role}' is no role of a peer: {String.Join(", ", Enum.GetNames<PeerRole>())}.";
                return false;
            }

            var identity = Identity?.Trim();

            if (identity is not null && (identity.Length > PeerEntry.MaxIdentityLength || identity.Any(Char.IsWhiteSpace)))
            {
                Error = $"The identity towards a peer is at most {PeerEntry.MaxIdentityLength} characters, without spaces.";
                return false;
            }

            PeerRights? rights = null;

            if (Rights is not null && !PeerRights.TryParse(Rights, out rights, out Error))
                return false;

            lock (updateLock)
            {

                if (Id is null || !peers.TryGetValue(Id, out var peer))
                {
                    Error = "There is no peer here under that identification.";
                    return false;
                }

                var newRole    = Role   is not null ? role   : peer.Role;
                var newRights  = Rights is not null ? rights : peer.Rights;

                if (peer.Role == PeerRole.Primary && newRole != PeerRole.Primary)
                {
                    Error = $"'{peer.Description.FirstText()}' is the primary. To hand the {NodeNoun} to another back end, make that one the primary.";
                    return false;
                }

                if (newRole == PeerRole.Service && IsConnectedTo(peer))
                {
                    Error = $"An endpoint of '{peer.Description.FirstText()}' connects by itself, and a service is connected to on demand only. Switch that off first.";
                    return false;
                }

                if (newRole != PeerRole.Service && !IsConnectedTo(peer))
                {
                    Error = $"None of the endpoints of '{peer.Description.FirstText()}' connects by itself, and {newRole.WithArticle()} is connected to always. Switch that on for one of them first.";
                    return false;
                }

                if (newRole == PeerRole.Primary && newRights is not null)
                {
                    Error = "A primary has every right; rights are for a secondary. Take them away first.";
                    return false;
                }

                // What the protocol refuses a secondary, a profile that is not
                // there, a Custom peer without rights (section 3.6.7 of
                // Node-Connections-Concept.md).
                if (WhyRefusedUnlocked(peer, newRole, newRights) is String refused)
                {
                    Error = refused;
                    return false;
                }

                var before  = SnapshotPeers();
                var notes   = new List<String>();

                if (newRole == PeerRole.Primary && peer.Role != PeerRole.Primary)
                {

                    foreach (var previous in peers.Values.Where(other => other.Role == PeerRole.Primary && UseOfUnlocked(other) == UseOfUnlocked(peer)))
                    {
                        previous.Role = PeerRole.Successor;
                        notes.Add($"Switchover: peer {peer.Id} '{peer.Description.FirstText()}' is the primary now, in place of peer {previous.Id} " +
                                  $"'{previous.Description.FirstText()}', which is a successor.");
                    }

                    if (notes.Count == 0)
                        notes.Add($"Switchover: peer {peer.Id} '{peer.Description.FirstText()}' is the primary now.");

                }

                else if (newRole != peer.Role)
                    notes.Add($"Peer {peer.Id} '{peer.Description.FirstText()}' is {newRole.WithArticle()} now; it was {peer.Role.WithArticle()}.");

                if (description is not null)  peer.Description  = description;
                if (Kind        is not null)  peer.Kind         = kind;
                if (identity    is not null)  peer.Identity     = identity.Length > 0 ? identity : null;

                peer.Role    = newRole;
                peer.Rights  = newRights;

                notes.AddRange(Normalize());

                if (!TrySaveConnections(out Error))
                {
                    RestorePeers(before);
                    NotSaved = true;
                    return false;
                }

                Notice(LogLevel.Info, $"Peer changed: {peer}.");
                Tell(notes, LogLevel.Notice);

                Error = null;
                return true;

            }

        }

        #endregion

        #region TryMoveEndpoint(ConnectionId, PeerId, Position, out Error [, out NotSaved])

        /// <summary>
        /// Make a connection an endpoint of the given peer, at the given place
        /// among its endpoints, or the last: a backup, say, put after the CSMS it
        /// backs up. A peer left without endpoints is gone.
        /// </summary>
        public Boolean TryMoveEndpoint(String?                          ConnectionId,
                                       String?                          PeerId,
                                       Int32?                           Position,
                                       [NotNullWhen(false)] out String? Error)

            => TryMoveEndpoint(ConnectionId, PeerId, Position, out Error, out _);

        public Boolean TryMoveEndpoint(String?                          ConnectionId,
                                       String?                          PeerId,
                                       Int32?                           Position,
                                       [NotNullWhen(false)] out String? Error,
                                       out Boolean                      NotSaved)
        {

            NotSaved = false;

            lock (updateLock)
            {

                if (ConnectionId is null || !connections.TryGetValue(ConnectionId, out var entry))
                {
                    Error = "There is no connection here under that identification.";
                    return false;
                }

                if (PeerId is null || !peers.TryGetValue(PeerId, out var peer))
                {
                    Error = "There is no peer here under that identification.";
                    return false;
                }

                if (entry.OCPPVersion != peer.OCPPVersion)
                {
                    Error = $"Every endpoint of a peer speaks one OCPP version: '{peer.Description.FirstText()}' speaks {ConnectionEntry.AsText(peer.OCPPVersion)}, " +
                            $"'{entry.Description.FirstText()}' {ConnectionEntry.AsText(entry.OCPPVersion)}.";
                    return false;
                }

                var before = SnapshotPeers();

                PeerOfUnlocked(entry.Id)?.RemoveEndpoint(entry.Id);
                peer.AddEndpoint(entry.Id, Position);

                var notes = Normalize();

                if (!TrySaveConnections(out Error))
                {
                    RestorePeers(before);
                    NotSaved = true;
                    return false;
                }

                Notice(LogLevel.Info, $"'{entry.Description.FirstText()}' ({entry.Id}) is endpoint {peer.EndpointIds.ToList().IndexOf(entry.Id) + 1} of peer {peer}.");
                Tell(notes, LogLevel.Notice);

                Error = null;
                return true;

            }

        }

        #endregion


        #region (private) CheckReferences(...) / CheckEverything() / CheckEntry(Entry)

        /// <summary>
        /// What a connection says it proves itself with, checked against what
        /// is actually here. Called under the lock.
        /// </summary>
        private Boolean CheckReferences(String?                                AuthenticationId,
                                        String?                                CertificateId,
                                        IEnumerable<ConnectionIdentity>?       Identities,
                                        Boolean                                OverSSH,
                                        out String?                            Authentication,
                                        out IReadOnlyList<ConnectionIdentity>  Named,
                                        [NotNullWhen(false)] out String?       Error)
        {

            Authentication   = ConnectionEntry.Named(AuthenticationId);
            Named            = [];
            Error            = null;

            var certificate  = ConnectionEntry.Named(CertificateId);

            // A list goes before the one certificate a form of before names.
            var identities   = Identities?.ToArray()
                                   ?? (certificate is not null ? [ new ConnectionIdentity(certificate) ] : []);

            if (Authentication is not null && (Identities is null ? certificate is not null : !OverSSH && identities.Length > 0))
            {
                Error = "A connection proves itself one way, not two. Choose credentials or a client certificate.";
                return false;
            }

            if (Authentication is not null && !authentications.ContainsKey(Authentication))
            {
                Error = "Those credentials are not configured here.";
                return false;
            }

            // Over SSH this station signs in with its keys, and a password on
            // top where the server asks for one - one written down, or a
            // one-time password worked out as it is asked for. A TLS client
            // certificate has no handshake to be shown in.
            if (OverSSH && Identities is null && certificate is not null)
            {
                Error = "A client certificate is shown in a TLS handshake, and an ssh:// connection makes none: " +
                        $"it signs in with this {NodeNoun}'s SSH key.";
                return false;
            }

            if (identities.Select(identity => identity.Id).Distinct(StringComparer.Ordinal).Count() != identities.Length)
            {
                Error = "An identity is named twice. Each is shown from one time on.";
                return false;
            }

            if (OverSSH)
            {

                // No key at all is named alone, and by a connection that has
                // something else to sign in with.
                if (identities.Any(identity => identity.Id == SshClientKeys.NoneId))
                {

                    if (identities.Length > 1 || identities[0].From is not null)
                    {
                        Error = "A connection that offers its server no key names nothing beside that, and no time: " +
                                "it offers none, or it offers keys.";
                        return false;
                    }

                    if (Authentication is null)
                    {
                        Error = "A connection that offers its server no key needs a password to sign in with.";
                        return false;
                    }

                }

                else if (KnownSshKeyIds is not null &&
                    identities.FirstOrDefault(identity => !KnownSshKeyIds().Contains(identity.Id)) is ConnectionIdentity noKey)
                {
                    Error = $"There is no SSH key '{noKey.Id}' on this {NodeNoun}.";
                    return false;
                }

            }

            else if (KnownCertificateIds is not null &&
                     identities.Any(identity => !KnownCertificateIds().Contains(identity.Id)))
            {
                Error = $"That client certificate is not on this {NodeNoun}.";
                return false;
            }

            Named = identities;
            return true;

        }

        /// <summary>
        /// Called under the lock.
        /// </summary>
        private void CheckEverything()
        {
            foreach (var entry in connections.Values)
                CheckEntry(entry);
        }

        #region (private) CheckInbound(...) / CheckInboundReferences(...)

        /// <summary>
        /// What a connection the other end makes can not say: what this node
        /// holds a server to that it connects to itself, and what the other end
        /// signs in with, which its WebSocket login says.
        /// </summary>
        /// <remarks>
        /// Nothing of a client certificate either: the other end signs in at
        /// the station port as whoever else does, with the WebSocket login of
        /// the name it comes under - by a key pin of that login, or by a
        /// certificate issued to its name that leads to a chain the station
        /// port accepts.
        /// </remarks>
        private Boolean CheckInbound(URL                               URL,
                                            String?                           HostKey,
                                            IReadOnlyList<KeyPin>             ServerKeyPins,
                                            RawPublicKeyMode                  RawPublicKeys,
                                            KeyTrustOnFirstUse                TrustOnFirstUse,
                                            ServerPins?                       Pins,
                                            WebSocketHTTPVersion?             HTTPVersion,
                                            [NotNullWhen(false)] out String?  Error)
        {

            if (!ConnectionEntry.ValidateInbound(URL, out var name, out Error, NodeNoun))
                return false;

            if (HostKey is not null || RawPublicKeys != RawPublicKeyMode.Off || TrustOnFirstUse != KeyTrustOnFirstUse.None)
            {
                Error = $"Host keys, raw public keys and learning a key on first use are for a server this {NodeNoun} connects to. " +
                        $"Here the other end connects, and this {NodeNoun} is the server: leave them out.";
                return false;
            }

            if (ServerKeyPins.Count > 0 || Pins is { SaysAnything: true })
            {
                Error = $"'{name}' signs in with its WebSocket login: the key pins of its client certificate are said there, and the chains " +
                         "its certificate may lead to under Accepted chains - not on the connection.";
                return false;
            }

            if (HTTPVersion is not null && HTTPVersion != WebSocketHTTPVersion.Auto)
            {
                Error = "Which version of HTTP the WebSocket is opened over is chosen by whoever connects - and here that is the other end.";
                return false;
            }

            return true;

        }

        /// <summary>
        /// What a connection the other end makes needs of the rest of the
        /// store: nothing it would sign in with of this node's - credentials,
        /// a client certificate -, which are what this node proves itself with
        /// where it connects; and its name to itself, among the connections of its
        /// protocol and version. Called under the lock.
        /// </summary>
        /// <remarks>
        /// What the other end signs in with is its WebSocket login's, under
        /// the name it comes under - see ConnectionEntry.Inbound.
        /// </remarks>
        private Boolean CheckInboundReferences(String?                               Id,
                                               URL                                   URL,
                                               ProtocolVersion                       Protocol,
                                               String?                               AuthenticationId,
                                               IReadOnlyList<ConnectionIdentity>     Identities,
                                               [NotNullWhen(false)] out String?      Error)
        {

            var name = ConnectionEntry.InboundNameOf(URL)!;

            if (Identities.Count > 0)
            {
                Error = $"A client certificate of this {NodeNoun}'s store is what it shows where it connects. Here the other end connects: " +
                        $"leave it out - '{name}' signs in with its WebSocket login.";
                return false;
            }

            if (AuthenticationId is not null)
            {
                Error = $"Credentials of this {NodeNoun} are what it proves itself with where it connects. Here the other end connects, and " +
                        $"'{name}' signs in with its WebSocket login: give that login its password, one-time password, key pin or SSH key, " +
                         "and leave the credentials out.";
                return false;
            }

            if (connections.Values.FirstOrDefault(other => other.Inbound &&
                                                           other.Id          != Id &&
                                                           other.Protocol    == Protocol &&
                                                           other.InboundName == name) is ConnectionEntry taken)
            {
                Error = $"'{name}' is the name '{taken.Description.FirstText()}' comes under already, in {Protocol}. " +
                        "Two connections under one name could not be told apart at the door.";
                return false;
            }

            if (WhyInboundNameIsTaken?.Invoke(name) is String whyTaken)
            {
                Error = whyTaken;
                return false;
            }

            Error = null;
            return true;

        }

        #endregion

        /// <summary>
        /// What is worth saying about one connection, worked out again.
        /// </summary>
        /// <remarks>
        /// Rebuilt rather than remembered, because all of it depends on
        /// something other than the connection: which credentials still exist,
        /// whether they have a secret yet, which certificates are still here.
        /// A warning cached at the moment of writing would go on saying
        /// something that stopped being true on the page next door.
        /// </remarks>
        private void CheckEntry(ConnectionEntry Entry)
        {

            // Worked out aside and put in its place at once: the page, a test and the connecting code read
            // the warnings while another thread works them out again.
            var warnings = new List<String>();

            if (Entry.AuthenticationId is not null)
            {

                if (!authentications.TryGetValue(Entry.AuthenticationId, out var credentials))
                    warnings.Add("The credentials this connection names are not configured here any more.");

                else
                {

                    if (!credentials.HasSecret && !Entry.Inbound)
                        warnings.Add($"'{credentials.Description.FirstText()}' has no secret set, so this connection cannot prove itself.");

                    if (credentials.Kind == AuthenticationKind.Basic && !Entry.IsSecure && !Entry.IsSSH)
                        warnings.Add("HTTP Basic over a connection without TLS sends the password in the clear to anybody on the way.");

                    if (credentials.Kind == AuthenticationKind.Token && !Entry.IsSecure && !Entry.IsSSH && !Entry.Inbound)
                        warnings.Add("HTTP Token over a connection without TLS sends the token in the clear to anybody on the way.");

                    if (credentials.Kind == AuthenticationKind.Token && Entry.IsSSH)
                        warnings.Add($"'{credentials.Description.FirstText()}' is a token, and an SSH server takes a password or a one-time password: " +
                                      "it is not connected until it names one of those.");

                    if (credentials.Kind == AuthenticationKind.TOTP && Entry.IsSSH && !credentials.TLSChannelBinding)
                        warnings.Add($"'{credentials.Description.FirstText()}' is not bound to its session, so over SSH its one-time password is " +
                                      "sent as a password, or as the answer to a prompt, where the server asks for one: whoever the " +
                                      "session ends at reads it, and can use it within its validity. Bound, it is sent to a server " +
                                      "that takes 'totp@open.charging.cloud' and to no other.");

                    if (Entry.IsSSH &&
                        Entry.URL.Login is User_Id login && credentials.Login is User_Id credentialsLogin && login != credentialsLogin)
                        warnings.Add($"The URL signs in as '{login}' and '{credentials.Description.FirstText()}' as '{credentials.Login}'. " +
                                      "It is one login, so it is not connected until the two agree.");

                    if (credentials.Kind == AuthenticationKind.TOTP && credentials.TLSChannelBinding && !Entry.IsSSH && !Entry.Inbound &&
                        !Entry.BindsItsPassword)
                        warnings.Add($"'{credentials.Description.FirstText()}' binds its password to the TLS session, and one is bound only on a " +
                                      $"connection that names HTTP/3 and nothing else: over HTTP/1.1 and HTTP/2 this {NodeNoun}'s TLS exports " +
                                      "no keying material to bind one with, so it is not connected. Name HTTP/3 for it, or switch the " +
                                      "binding off to have the password sent unbound - and know that an unbound password can be replayed " +
                                      "within its validity.");

                }

            }

            if (Entry.CertificateId is not null)
            {

                if (KnownCertificateIds is not null && Entry.Identities.Any(identity => !KnownCertificateIds().Contains(identity.Id)))
                    warnings.Add(Entry.Identities.Count == 1
                                     ? $"The client certificate this connection names is not on this {NodeNoun} any more."
                                     : $"One of the client certificates this connection names is not on this {NodeNoun} any more.");

                if (!Entry.IsSecure)
                    warnings.Add("A client certificate is shown during a TLS handshake, and this connection makes none.");

            }

            if (Entry.IsSSH && Entry.Identities.Count > 0)
            {

                if (KnownSshKeyIds is not null && Entry.Identities.Any(identity => identity.Id != SshClientKeys.NoneId && !KnownSshKeyIds().Contains(identity.Id)))
                    warnings.Add($"An SSH key this connection names is not on this {NodeNoun} any more.");

            }

            // Written down to follow, and nothing before it: until its time
            // comes this connection has nothing to show.
            if (Entry.Identities.Count > 0 && !Entry.IdentitiesAt(TimeProvider.GetUtcNow()).Any())
                warnings.Add($"None of the identities this connection names is shown yet: the first from " +
                             $"{Entry.Identities.Min(identity => identity.From)!.Value.UtcDateTime:yyyy-MM-dd HH:mm} UTC. Until then it is not connected.");

            // Over SSH this station always shows its own key; what connects
            // signs in with its WebSocket login.
            if (Entry.AuthenticationId is null && Entry.CertificateId is null && !Entry.IsSSH && !Entry.Inbound)
                warnings.Add("This connection proves nothing about who is connecting. A back end that asks will refuse it.");

            if (Entry.Inbound && !Entry.IsSecure && !Entry.IsSSH)
                warnings.Add("Without TLS the other end sends its password in the clear to anybody on the way, and shows no client certificate.");

            if (Entry.IsSSH)
            {

                if (Entry.PinsMD5)
                    warnings.Add("An MD5 fingerprint is pinned, and MD5 fingerprints are no longer taken: this connection is not connected " +
                                 "until it is replaced by the SHA-256 one - the connection test shows it.");

                if (Entry.SshHostKey is null && Entry.SshLearnedHostKey is not null)
                    warnings.Add($"The host key {Entry.SshLearnedHostKey} was learned on the first connection and is on probation: " +
                                  "until a signed pin set confirms it, nothing but such a pin set is executed.");

                else if (Entry.SshHostKey is null && Entry.SshTrustOnFirstUse == SshTrustOnFirstUse.HostKey)
                    warnings.Add("No host key is pinned, so the first server that answers is believed, on probation for " +
                                 $"{Entry.SshProbationTime.TotalMinutes:0.#} minute(s) until a signed pin set confirms its key. " +
                                  "Pin it now to decide yourself - the connection test shows the key.");

                else if (Entry.SshHostKey is null)
                    warnings.Add("No host key is pinned and trust on first use is off, so this connection is not connected: " +
                                 "pin its server's host key - the connection test shows it - or let it learn the first one, on probation.");

                if (Entry.SshOnPinMismatch != SshOnPinMismatch.Refuse)
                    warnings.Add($"A host key that matches no pin is believed all the same ({Entry.SshOnPinMismatch}): whoever answers on the way " +
                                  "is taken for the server. That is for test benches, and for the move to a server whose key is not pinned yet.");

            }

            if (Entry.IsKeyPinned)
            {

                if (Entry.ServerKeyPinLearned is not null)
                    warnings.Add($"The key pin {Entry.ServerKeyPinLearned} was learned on the first connection and is on probation: " +
                                  "until a signed pin set confirms it, nothing but such a pin set is executed.");

                else if (Entry.ServerKeyPins.Count == 0)
                    warnings.Add("No key is pinned, so the first server that answers is believed, on probation for " +
                                 $"{Entry.ServerKeyPinProbationTime.TotalMinutes:0.#} minute(s) until a signed pin set confirms its key. " +
                                  "Pin it now to decide yourself - the connection test shows its key pin.");

                // Raw public keys (RFC 7250) are offered where a connection
                // prefers or requires them. Preferred, there is nothing to warn
                // of: a server that knows none shows its certificate, and its
                // key is checked by the same pins.
                if (Entry.RawPublicKeys == RawPublicKeyMode.Require)
                    warnings.Add("This connection requires raw public keys: a server that shows a certificate is turned away, whatever " +
                                 "key is in it. Prefer takes the same key in a certificate as well, by the same key pins.");

            }

            Entry.Warnings = warnings;

        }

        #endregion


        #region ToJSON()

        /// <summary>
        /// Everything this store holds, as the web interface sees it - which
        /// is everything except the secrets.
        /// </summary>
        public JObject ToJSON()
        {

            lock (updateLock)
            {

                CheckEverything();

                return new JObject(

                           new JProperty("directory",              Path),

                           new JProperty("authentications",        new JArray(
                               authentications.Values.
                                   OrderByDescending(entry => entry.CreatedAt).
                                   Select(entry => entry.ToJSON()))),

                           new JProperty("connections",            new JArray(
                               connections.Values.
                                   OrderByDescending(entry => entry.CreatedAt).
                                   Select(entry => entry.ToJSON()))),

                           new JProperty("peers",                  new JArray(
                               OrderedPeers().Select(peer => peer.ToAPIJSON(peer.EndpointIds.
                                                                                Where (connections.ContainsKey).
                                                                                Select(id => connections[id]))))),

                           new JProperty("peerKinds",              new JArray(Enum.GetNames<PeerKind>())),
                           new JProperty("peerRoles",              new JArray(Enum.GetNames<PeerRole>())),

                           new JProperty("migration",              Migration?.ToJSON()),

                           new JProperty("requestLimits",          new JObject(
                               new JProperty("closeConnectionsPerMinute", CloseConnectionsPerMinute),
                               new JProperty("testConnectionsPerMinute",  TestConnectionsPerMinute)
                           )),

                           new JProperty("pinSetSigners",          new JArray(
                               pinSetSigners.Select(signer => signer.ToJSON()))),

                           new JProperty("connectionTypes",        new JArray(Rules.Types.Select(type => type.ToString()))),
                           new JProperty("ocppVersions",           new JArray(Enum.GetValues<OCPPVersion>().
                                                                                   Where  (version => Rules.Speaks(version)).
                                                                                   Reverse().                               // the newest first
                                                                                   Select (version => ConnectionEntry.AsText(version)))),

                           // What this kind of node writes down, for the page
                           // that offers it.
                           new JProperty("rules",                  new JObject(
                               new JProperty("inbound",                Rules.Inbound),
                               new JProperty("ssh",                    Rules.SSH),
                               new JProperty("namesTheNodeItLeadsTo",  Rules.NamesTheNodeItLeadsTo),
                               new JProperty("namesWhoIsThereOver",    new JArray(Rules.NamesWhoIsThereOver.Select(use => use.ToString()))))),

                           new JProperty("maxDescriptionLength",   AuthenticationEntry.MaxDescriptionLength),
                           new JProperty("minSharedSecretLength",  AuthenticationEntry.MinSharedSecretLength),

                           // Said out loud rather than left to be discovered:
                           // somebody looking for where the password went
                           // should find the reason instead.
                           new JProperty("secretsAreReadable",     false),

                           new JProperty("totpDefaults",           new JObject(
                               new JProperty("validitySeconds",    AuthenticationEntry.DefaultValidity.TotalSeconds),
                               new JProperty("length",             AuthenticationEntry.DefaultLength),
                               new JProperty("alphabet",           AuthenticationEntry.DefaultAlphabet),
                               new JProperty("hashAlgorithm",      "SHA256")))

                       );

            }

        }

        #endregion

        #region (override) ToString()

        public override String ToString()

            => $"{peers.Count} peer(s) with {connections.Count} connection(s), {authentications.Count} set(s) of credentials in '{Path}'";

        #endregion

    }

}
