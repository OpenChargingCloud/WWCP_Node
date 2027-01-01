/*
 * Copyright (c) 2014-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

using System.Collections.Concurrent;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Client;

using cloud.charging.open.protocols.WWCP.Node.Logging;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.SecureShell;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// The SSH peers the configuration file names under "ssh.peers": hosts the
    /// node keeps one SSH connection to without anything of OCPP - for the time
    /// and the names of a node that speaks OCPP over a WebSocket, or none at
    /// all. SSHPeerController in the OCPP Device Model.
    /// </summary>
    /// <remarks>
    /// The node signs in at them with a key of its own, made at its first need
    /// and kept beside its SSH host key - unless its kind has a key it is known
    /// by already, as a charging station has - and believes them by the host
    /// keys and CAs their entries hold them to.
    /// </remarks>
    public partial class WWCPNode
    {

        #region Data

        /// <summary>
        /// What the file of the key this node signs in with at its SSH peers is
        /// called, beside its SSH host key.
        /// </summary>
        public const String  SSHPeerClientKeyFileName  = "peer_client_ed25519_key";

        /// <summary>
        /// How long the SSH connection to a peer may take to be had.
        /// </summary>
        public static readonly TimeSpan  SSHPeerConnectTimeout  = TimeSpan.FromSeconds(10);

        private readonly Object                                                    configuredSSHPeersLock  = new ();
        private readonly Dictionary<String, (SSHPeerConfiguration Entry, SSHPeer Peer)>  configuredSSHPeers  = new (StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<String, TimeServerHostKeyJudgement>  sshPeerJudgements       = new (StringComparer.OrdinalIgnoreCase);

        private readonly Object       sshPeerClientKeyLock  = new ();
        private          ISshHostKey? sshPeerClientKey;
        private          String?      sshPeerClientKeyProblem;

        #endregion

        #region Properties

        /// <summary>
        /// The SSH peers the configuration file names, as it names them and in
        /// its order - also one that is not used, because its host is a peer
        /// by a connection the node makes already.
        /// </summary>
        public IReadOnlyList<SSHPeerConfiguration> ConfiguredSSHPeers
            => sshFile?.Peers ?? [];

        /// <summary>
        /// Where the key this node signs in with at its SSH peers is kept: beside
        /// its SSH host key.
        /// </summary>
        public String  SSHPeerClientKeyPath
            => Beside(ConfigFile.Path, Path.Combine(DefaultSSHDirectory, SSHPeerClientKeyFileName));

        /// <summary>
        /// The user name this node signs in under at an SSH peer whose entry
        /// names none.
        /// </summary>
        protected virtual User_Id DefaultSSHPeerUser
            => DefaultSSHPeerUserOfItsProtocols ?? User_Id.Parse(Kind.Tag);

        /// <summary>
        /// The key this node signs in with at its SSH peers: its own, read from
        /// its file or made and written there at the first need; null where
        /// neither can be done. A kind that is known by a key already - a
        /// charging station - signs in with that one.
        /// </summary>
        protected virtual ISshHostKey? SSHPeerClientKey
        {
            get
            {

                // A node that connects signs in at its peers with the key of its
                // connections, as a peer it connected to over ssh:// shares it.
                if (SignsInAtSSHPeersWithItsKey)
                {
                    try
                    {
                        return SshKey.MakeIfNeeded().GetAwaiter().GetResult();
                    }
                    catch (Exception e)
                    {
                        Log.Error($"The SSH key of this {NodeNoun} could not be had for its SSH peers: {e.Message}", "connections", "ssh", "security");
                        return null;
                    }
                }

                lock (sshPeerClientKeyLock)
                {

                    if (sshPeerClientKey is not null)
                        return sshPeerClientKey;

                    var path = SSHPeerClientKeyPath;

                    try
                    {

                        // A private key: whoever can read it can sign in as this node.
                        OwnerOnly.Directory(Path.GetDirectoryName(path)!, problem => Log.Warning(problem, Kind.Tag, "ssh", "peers", "security"));

                        if (File.Exists(path))
                            sshPeerClientKey = SshKeyGenerator.LoadPrivateKey(File.ReadAllText(path)).Key;

                        else
                        {

                            var key = SshHostKey.GenerateEd25519();

                            SshKeyGenerator.WriteKeyPairAsync(key, path, Comment: $"{Kind.Tag}@{Environment.MachineName}").GetAwaiter().GetResult();

                            Log.Notice($"A key was made for this {Kind.Name} to sign in with at its SSH peers: " +
                                       $"{key.AlgorithmNames[0]} {SshFingerprint.Sha256(key.PublicKeyBlob)}, kept in '{path}'.",
                                       Kind.Tag, "ssh", "peers", "security");

                            sshPeerClientKey = key;

                        }

                        sshPeerClientKeyProblem = null;

                    }
                    catch (Exception problem)
                    {

                        var said = $"The key this {Kind.Name} signs in with at its SSH peers could not be had from '{path}': {problem.Message}";

                        if (said != sshPeerClientKeyProblem)
                            Log.Error(said, Kind.Tag, "ssh", "peers", "security");

                        sshPeerClientKeyProblem = said;

                    }

                    return sshPeerClientKey;

                }

            }
        }

        /// <summary>
        /// The public key this node signs in with at its SSH peers, as a line of
        /// an authorized_keys file - made now where there is none yet; null
        /// where it can be neither read nor made.
        /// </summary>
        public virtual String? SSHPeerClientPublicKey

            => SignsInAtSSHPeersWithItsKey
                   ? SSHPeerClientKey is not null
                         ? SshKey.PublicKeyLine
                         : null
                   : SSHPeerClientKey is ISshHostKey key
                   ? SshPublicKey.FromHostKey(key, $"{Kind.Tag}@{Environment.MachineName}").ToAuthorizedKeyLine()
                   : null;

        #endregion


        #region Events

        /// <summary>
        /// The SSH peers of the configuration changed: one was added, changed
        /// or taken out. Told once the node let go of its configuration, so
        /// that what is read then is what was saved.
        /// </summary>
        public event Action? OnSSHPeersChanged;

        #endregion

        #region SSHPeerHostKeyJudgementOf(Id)

        /// <summary>
        /// What the host key the given configured SSH peer showed last came to,
        /// or null where it showed none yet.
        /// </summary>
        public TimeServerHostKeyJudgement? SSHPeerHostKeyJudgementOf(String Id)

            => sshPeerJudgements.TryGetValue(Id, out var judgement)
                   ? judgement
                   : null;

        #endregion

        #region (private) ApplyConfiguredSSHPeers(Peers)

        /// <summary>
        /// Make the SSH peers of the node what the configuration says: one that
        /// is new becomes a peer, with a connection that is made when
        /// something first needs it; one that changed or is named no more is a
        /// peer no longer, and its connection is closed - for everything that
        /// shared it, which has the next one made by what the entry says now.
        /// </summary>
        /// <returns>Whether a peer was added, changed or taken out.</returns>
        private Boolean ApplyConfiguredSSHPeers(IReadOnlyList<SSHPeerConfiguration>? Peers)
        {

            var gone     = new List<SSHPeer>();
            var changed  = false;

            lock (configuredSSHPeersLock)
            {

                var said = (Peers ?? []).ToDictionary(peer => peer.Id, StringComparer.OrdinalIgnoreCase);

                foreach (var (name, configured) in configuredSSHPeers.ToArray())
                {

                    if (said.TryGetValue(name, out var now) &&
                        PeerTextOf(now) == PeerTextOf(configured.Entry))
                    {

                        // The pins adopted from SSHFP, which are no new way to the peer.
                        if (now.ToJSON().ToString(Newtonsoft.Json.Formatting.None) != configured.Entry.ToJSON().ToString(Newtonsoft.Json.Formatting.None))
                            configuredSSHPeers[name] = (now, configured.Peer);

                        continue;

                    }

                    changed = true;
                    configuredSSHPeers.Remove(name);
                    sshPeerJudgements.TryRemove(name, out _);
                    RemoveSSHPeer(configured.Peer);
                    gone.Add(configured.Peer);

                }

                foreach (var entry in said.Values)
                {

                    if (configuredSSHPeers.ContainsKey(entry.Id))
                        continue;

                    // Somebody else's peer already: a charging station's, for an
                    // "ssh://" connection of OCPP it makes there.
                    if (SSHPeerTo(entry.Address) is not null)
                    {
                        Log.Warning($"The SSH peer '{entry.Id}' of the configuration is not used: {entry.Address.Trimmed} is an SSH peer of this {Kind.Name} already, " +
                                    "by a connection it makes there.",
                                    Kind.Tag, "ssh", "peers");
                        continue;
                    }

                    var peer = new SSHPeer(
                                   entry.Address,
                                   entry.Port,
                                   new SshSharedConnection(cancellationToken => ConnectToSSHPeer(entry, cancellationToken)),
                                   PublicKey: () => SSHPeerClientPublicKey,
                                   HeldTo:    hostKey => LiveSSHPeerEntry(entry).Trust.IsHeldTo(hostKey, entry.Address.Trimmed, TimeProvider.GetUtcNow())
                               );

                    AddSSHPeer(peer);

                    changed = true;
                    configuredSSHPeers[entry.Id] = (entry, peer);

                }

            }

            foreach (var peer in gone)
                _ = Task.Run(async () => {
                        try   { await peer.Connection.DisposeAsync(); }
                        catch { }
                    });

            return changed;

        }

        #endregion

        #region (private) PeerTextOf(Entry) / LiveSSHPeerEntry(Entry)

        /// <summary>
        /// A peer's entry as text, as it is compared to tell whether its
        /// connection is another one now: without the pins adopted from SSHFP.
        /// </summary>
        private static String PeerTextOf(SSHPeerConfiguration Entry)

            => (Entry with { Trust = WithoutAdoptedPins(Entry.Trust)! }).ToJSON().ToString(Newtonsoft.Json.Formatting.None);

        /// <summary>
        /// The entry of a configured peer as it is now, where it is the same but
        /// for the pins adopted from SSHFP since its connection was put up.
        /// </summary>
        private SSHPeerConfiguration LiveSSHPeerEntry(SSHPeerConfiguration Entry)
        {
            lock (configuredSSHPeersLock)
                return configuredSSHPeers.TryGetValue(Entry.Id, out var configured) &&
                       PeerTextOf(configured.Entry) == PeerTextOf(Entry)
                           ? configured.Entry
                           : Entry;
        }

        #endregion

        #region (private) AdoptSSHPeerSSHFPPins(Id, Used, Judgement, Client)

        /// <summary>
        /// Hold a configured SSH peer - or the file server it is - to the host
        /// key its SSHFP records named, from now on: written into its entry of
        /// the configuration file, as the pins adopted from SSHFP. Where the
        /// entry changed in between, somebody else's word counts, and nothing
        /// is written.
        /// </summary>
        /// <remarks>
        /// Not awaited where a connection is made: the change waits for the
        /// node's configuration, which whoever holds it may hold while waiting
        /// for that very connection.
        /// </remarks>
        private async Task<Boolean> AdoptSSHPeerSSHFPPins(String                Id,
                                                          NTSServerSSH          Used,
                                                          SSHFPJudgement        Judgement,
                                                          SSHFPClient           Client)
        {

            try
            {

                var change = await TryUpdateSSHPeers(peers => {

                                       var list  = peers.ToList();
                                       var index = list.FindIndex(peer => String.Equals(peer.Id, Id, StringComparison.OrdinalIgnoreCase));

                                       if (index < 0                                                                              ||
                                           !SameButForAdoptedPins(list[index].Trust, Used)                                        ||
                                           !list[index].Trust.AdoptedPins.SequenceEqual(Judgement.Before, StringComparer.Ordinal))
                                       {
                                           return null;
                                       }

                                       list[index] = list[index] with { Trust = list[index].Trust.WithAdoptedPins(Judgement.AdoptedPins) };

                                       return new JArray(list.Select(peer => peer.ToJSON()));

                                   }).ConfigureAwait(false);

                if (change.Withdrawn)
                    return false;

                if (change.Error is String error)
                {
                    Log.Error($"The SSH host key the SSH peer '{Id}' is held to from SSHFP could not be written: {error}",
                              Kind.Tag, "ssh", "peers", "sshfp", "security");
                    return false;
                }

                var host = ConfiguredSSHPeers.FirstOrDefault(peer => String.Equals(peer.Id, Id, StringComparison.OrdinalIgnoreCase))?.Address.Trimmed ?? Id;

                SSHFPPinsAdopted(Client, Id, host, Judgement,
                                 Client == SSHFPClient.FileServer
                                     ? $"The file server '{Id}' ({host})"
                                     : $"The SSH peer '{Id}' ({host})",
                                 Kind.Tag, "ssh", Client == SSHFPClient.FileServer ? "sftp" : "peers");

                return true;

            }
            catch (Exception e)
            {
                Log.Error($"The SSH host key the SSH peer '{Id}' is held to from SSHFP could not be written: {e.Message}",
                          Kind.Tag, "ssh", "peers", "sshfp", "security");
                return false;
            }

        }

        #endregion

        #region (private) CloseConfiguredSSHPeers()

        /// <summary>
        /// Close the connections to the configured SSH peers: the node stops.
        /// </summary>
        private async Task CloseConfiguredSSHPeers()
        {

            SSHPeer[] peers;

            lock (configuredSSHPeersLock)
            {

                peers = [.. configuredSSHPeers.Values.Select(configured => configured.Peer)];

                configuredSSHPeers.Clear();

            }

            foreach (var peer in peers)
            {

                RemoveSSHPeer(peer);

                try   { await peer.Connection.DisposeAsync(); }
                catch { }

            }

        }

        #endregion

        #region (private) ConnectToSSHPeer(Entry, CancellationToken)

        /// <summary>
        /// An SSH connection to the given configured peer: its host key judged,
        /// and this node signed in with its key.
        /// </summary>
        private async ValueTask<SSHClient> ConnectToSSHPeer(SSHPeerConfiguration  Entry,
                                                            CancellationToken     CancellationToken)
        {

            var key = SSHPeerClientKey
                          ?? throw new InvalidOperationException(sshPeerClientKeyProblem ?? $"This {Kind.Name} has no key to sign in with at its SSH peers.");

            // As the entry is now: pins adopted from SSHFP are written while
            // the peer stays the one it was.
            Entry = LiveSSHPeerEntry(Entry);

            var entry = Entry;

            // Its SSHFP records, before the key exchange that cannot wait for them.
            var sshfp = await SSHFPAnswerBeforeConnecting(Entry.Address.Trimmed, Entry.Trust, null, CancellationToken).ConfigureAwait(false);

            SSHFPJudgement? judged = null;

            var client = await SSHClient.Connect(
                             Entry.Address.Trimmed,
                             Entry.Port,
                             new SSHClientOptions {
                                 Username          = Entry.User ?? DefaultSSHPeerUser,
                                 DNSClient         = NameResolver,
                                 Credentials       = [ key ],
                                 VerifyHostKey     = blob => JudgeSSHPeerHostKey(entry, blob, sshfp, judgement => judged = judgement),
                                 RequireStrictKex  = true,
                                 ConnectTimeout    = SSHPeerConnectTimeout
                             },
                             CancellationToken
                         ).ConfigureAwait(false);

            // Adopted or followed from SSHFP: written down once the peer let
            // the node in - not awaited, see AdoptSSHPeerSSHFPPins.
            if (judged is { Changed: true } adopted)
                _ = AdoptSSHPeerSSHFPPins(Entry.Id, Entry.Trust, adopted, SSHFPClient.SSHPeer);

            return client;

        }

        #endregion

        #region (private) JudgeSSHPeerHostKey(Entry, HostKeyBlob, SSHFP = null, Judged = null)

        /// <summary>
        /// Whether the connection to a configured SSH peer goes on with the host
        /// key it showed: one it is held to, or a mismatch its entry records or
        /// accepts. A mismatch is said once, when it is new.
        /// </summary>
        private Boolean JudgeSSHPeerHostKey(SSHPeerConfiguration      Entry,
                                            Byte[]                    HostKeyBlob,
                                            SSHFPAnswer?              SSHFP   = null,
                                            Action<SSHFPJudgement?>?  Judged  = null)
        {

            var matched   = BelievesWithSSHFP(Entry.Trust, HostKeyBlob, Entry.Address.Trimmed, TimeProvider.GetUtcNow(), SSHFP, out var shown, out var why, out _, out var sshfp);
            var accepted  = matched || Entry.Trust.OnMismatch != PinMismatch.Refuse;

            Judged?.Invoke(sshfp);
            var judgement = new TimeServerHostKeyJudgement(TimeProvider.GetUtcNow(), shown, matched, accepted, why);

            var before    = SSHPeerHostKeyJudgementOf(Entry.Id);

            sshPeerJudgements[Entry.Id] = judgement;

            if (!matched && (before is null || before.Matched || before.Shown != shown))
            {

                var said = $"The SSH peer '{Entry.Id}' ({Entry.Address.Trimmed}) showed the SSH host key {shown}, but {why}: " +
                           (Entry.Trust.OnMismatch switch {
                                PinMismatch.Record  => "used, and recorded.",
                                PinMismatch.Accept  => "used, as its entry says.",
                                _                   => "refused."
                            });

                if (Entry.Trust.OnMismatch == PinMismatch.Record)
                    Log.Metrological(LogLevel.Warning, said, Kind.Tag, "ssh", "peers", "security");
                else
                    Log.Warning(said, Kind.Tag, "ssh", "peers", "security");

            }

            return accepted;

        }

        #endregion

        #region SSHPeersJSON()

        /// <summary>
        /// The configured SSH peers with what is known of each: its entry, the
        /// key the node signs in with, whether its connection lasts, and what
        /// the host key it showed last came to.
        /// </summary>
        public JArray SSHPeersJSON()
        {

            lock (configuredSSHPeersLock)
                return new JArray(
                           configuredSSHPeers.Values.Select(configured => {

                               var json = configured.Entry.ToJSON();

                               json["connected"]         = configured.Peer.Connection.Current is not null;
                               json["port"]              = configured.Entry.Port.ToUInt16();
                               json["hostKeyJudgement"]  = SSHPeerHostKeyJudgementOf(configured.Entry.Id)?.ToJSON();

                               return json;

                           })
                       );

        }

        #endregion

    }

}
