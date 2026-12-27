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

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.Messaging;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Client;

using cloud.charging.open.protocols.WWCP.SSH;
using cloud.charging.open.protocols.WWCP.NetworkingNode;
using cloud.charging.open.protocols.WWCP.Node.SecureShell;
using cloud.charging.open.protocols.WWCP.Node.Connections;
using cloud.charging.open.protocols.WWCP.Node.Configuration;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// An ssh:// connection that follows a pushed change of its name (white paper "DNS
    /// Push in Operation", sections 3.3, 3.4 and 3.7): what a WebSocket connection does,
    /// for the whole SSH connection its OCPP channel goes over.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The SSH connection a node keeps to the host of its CSMS carries more than OCPP:
    /// the key exchange of a time server, name resolution, a DSO session. A move moves
    /// that connection: a new one is made to the name, beside the old one - to whatever
    /// address the name has then -, OCPP is opened on it as the same identity, and once
    /// it is accepted it is the connection of the SSH peer the host is, on which every
    /// other channel is opened again when it is next needed. Then the old connection
    /// closes, with everything still on it.
    /// </para>
    /// <para>
    /// The new connection is believed as the old one was, by the same rules: its host key
    /// must be one the connection's pins, its CAs or its SSHFP records allow. A host key
    /// that waits for an admin's confirmation, or that is not believed, is no target, and
    /// the connection stays where it is: a push does not change whom a node trusts.
    /// </para>
    /// </remarks>
    public partial class WWCPNode
    {

        #region (private static) AddressOf(Client)

        /// <summary>
        /// The address an SSH client of OCPP is connected to, as the records name it;
        /// null where it is not connected, or runs through a jump host's tunnel.
        /// </summary>
        private static String? AddressOf(WWCPSshClient Client)
            => Normalized(Client.MessageClient.Ssh?.RemoteSocket?.IPAddress.ToString());

        #endregion

        #region (private) MoveLaterOverSSHAsync(Live, Track, Delay, CancellationToken)

        /// <summary>
        /// Wait for the drawn part of the spread, look again whether the change still
        /// stands, then move the SSH connection - or dial again, where its peer says
        /// Reconnect. Where the name is not answered then, the move stays planned, and is
        /// tried again in a while.
        /// </summary>
        private async Task MoveLaterOverSSHAsync(LiveEndpoint       Live,
                                                 DNSChangeTrack     Track,
                                                 TimeSpan           Delay,
                                                 CancellationToken  CancellationToken)
        {

            var connection  = Live.Connection;
            var host        = HostOf(connection)!;
            var wait        = Delay;
            var unanswered  = 0;

            WWCPSshClient?  old;
            String?         oldTarget;
            OnDNSChange     mode;

            while (true)
            {

                try
                {

                    if (wait > TimeSpan.Zero)
                        await Task.Delay(wait, TimeProvider, CancellationToken).ConfigureAwait(false);

                }
                catch (OperationCanceledException)
                {
                    return;
                }

                await Track.Gate.WaitAsync(CancellationToken.None).ConfigureAwait(false);

                try
                {

                    if (CancellationToken.IsCancellationRequested)
                        return;

                    // Still the connection, and still up.
                    if (LiveOf(connection) != Live                                                              ||
                        Live.Client is not WWCPSshClient client || !client.IsConnected || IsLetGo(client)        ||
                        AddressOf(client) is not String connectedTo                                              ||
                        Connections.Peers.FirstOrDefault(peer => peer.Id == Live.PeerId) is not PeerEntry peer)
                    {
                        CancelMove(Track);
                        return;
                    }

                    var asked = await AddressesOfAsync(connection, connectedTo).ConfigureAwait(false);

                    // Nobody said that the change no longer stands: it stays planned.
                    if (asked.NotAnswered is String why)
                    {
                        wait = MoveStaysPlanned(connection, Track, host, connectedTo, ++unanswered, why);
                        continue;
                    }

                    // Its address is back, or none is left to go to.
                    if (asked.Addresses is IReadOnlyList<String> answered &&
                        ItStays(connection, Track, host, connectedTo, answered))
                    {
                        return;
                    }

                    CancelMove(Track);

                    // Not validated, and said so.
                    if (asked.Addresses is not IReadOnlyList<String> addresses)
                        return;

                    mode = peer.DNSChanges.ModeFor(peer.Kind);

                    if (mode == OnDNSChange.Ignore || !WithinBudget(connection, Track, peer.DNSChanges))
                        return;

                    old           = client;
                    oldTarget     = connectedTo;
                    Track.Moving  = true;

                    break;

                }
                catch (Exception e)
                {

                    // Not left planned with nobody waiting for it: no later change would move it.
                    CancelMove(Track);
                    Log.Warning($"DNS Push: '{connection.Description.FirstText()}' could not be moved: {e.Message}", "dns", "push", "connections");
                    return;

                }
                finally
                {
                    Track.Gate.Release();
                }

            }

            // Whether it moved: dialled again counts, as that is within the budget of moves.
            var moved = false;

            try
            {

                if (mode == OnDNSChange.Reconnect)
                {
                    await DialAgainOverSSHAsync(Live, Track, old, host, oldTarget).ConfigureAwait(false);
                    moved = true;
                }

                else
                    moved = await MoveOverSSHAsync(Live, Track, old, host, oldTarget).ConfigureAwait(false);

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

        #region (private) MoveOverSSHAsync(Live, Track, Old, Host, OldTarget)

        /// <summary>
        /// Move an ssh:// connection make-before-break (sections 3.4 and 3.7): a new SSH
        /// connection to the name, OCPP on it as the same identity, checked as any; then it
        /// is the SSH peer's connection, takes the routes and what waits, what was asked
        /// over the old one is answered there, and the old one closes with 1001 Going Away
        /// - and with it every channel still on it, each opened again on the new one when
        /// it is next needed. DNSPushMovedTarget; no BootNotification. A new connection
        /// that is refused, not believed or fails its checks is let go of, the old one
        /// stays, and DNSChangeMoveFailed is said once per target.
        /// </summary>
        private async Task<Boolean> MoveOverSSHAsync(LiveEndpoint    Live,
                                                     DNSChangeTrack  Track,
                                                     WWCPSshClient   Old,
                                                     String          Host,
                                                     String          OldTarget)
        {

            var connection  = Live.Connection;
            var name        = connection.Description.FirstText();

            var dial        = await DialToMoveOverSSHAsync(connection, Old, CancellationToken.None).ConfigureAwait(false);

            if (dial.Client is not WWCPSshClient moved || dial.Trust is not SshHostKeyTrust trust)
            {

                // The old one comes back by itself where it was lost meanwhile.
                var target = dial.Target ??
                             ((await AddressesOfAsync(connection, OldTarget).ConfigureAwait(false)).Addresses is { Count: > 0 } left
                                  ? String.Join(", ", left)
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

            // What the old one says from here on is no loss: it is left.
            lettingGo.AddOrUpdate(Old, $"Moved to {newTarget}");

            RememberClient(connection, moved);

            SetSignatureFormatsOf(connection, moved);

            LearnIfFirst(connection, connection.URL, trust, moved, moved.MessageClient.Connection);

            FollowOverSSH(connection, connection.URL, moved, trust, Connected: true);

            sshTrusts[connection.Id] = trust;

            Note(connection, $"Connected, moved from {OldTarget} to {newTarget} as a pushed change of {Host} said, and will come back by itself if it drops.");

            ItIsUp(connection);

            // What was asked over the old one is answered over it.
            await ConnectingOf(connection).WaitForRequestsInFlightAsync(connection, DNSMoveDrainTime, CancellationToken.None).ConfigureAwait(false);

            await CloseLeftOverSSH(connection, Old, $"Moved to another address of {Host}").ConfigureAwait(false);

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
                           $"DNS Push: '{name}' moved from {OldTarget} to {newTarget}: {OldTarget} was removed from {Host}; its SSH connection moved with every channel on it.");

            return true;

        }

        #endregion

        #region (private) DialAgainOverSSHAsync(Live, Track, Old, Host, OldTarget)

        /// <summary>
        /// Hang up, then dial (section 3.3, Reconnect): the SSH connection and everything
        /// on it closes first, and the connection is dialled as any.
        /// </summary>
        private async Task DialAgainOverSSHAsync(LiveEndpoint    Live,
                                                 DNSChangeTrack  Track,
                                                 WWCPSshClient   Old,
                                                 String          Host,
                                                 String          OldTarget)
        {

            var connection = Live.Connection;

            RecordMove(Track);

            Log.Info($"DNS Push: '{connection.Description.FirstText()}' hangs up at {OldTarget}, which was removed from {Host}, and is dialled again over SSH (onDNSChange Reconnect).",
                     "dns", "push", "connections");

            DNSPushConnectionDown(connection);

            lettingGo.AddOrUpdate(Old, $"Dialled again: {OldTarget} was removed from {Host}");

            await CloseLeftOverSSH(connection, Old, $"Dialled again: {OldTarget} was removed from {Host}").ConfigureAwait(false);

            await ConnectTo(connection, CancellationToken.None).ConfigureAwait(false);

            if (LiveOf(connection)?.Client is WWCPSshClient now && now.IsConnected && AddressOf(now) is String newTarget)
            {

                Track.DialledThrough = $"{Host}, {newTarget}";

                DNSChangeEvent(connection,
                               "DNSPushMovedTarget",
                               $"{Host}: {OldTarget} -> {newTarget}; {OldTarget} was removed (reconnect)",
                               $"DNS Push: '{connection.Description.FirstText()}' was dialled again, from {OldTarget} to {newTarget}: {OldTarget} was removed from {Host}.");

            }

        }

        #endregion

        #region (private) DialToMoveOverSSHAsync(Connection, Old, CancellationToken)

        /// <summary>
        /// What dialling an ssh:// connection anew came to: the client, where it got
        /// through, with the trust it was believed by; otherwise where it was tried, and
        /// why not.
        /// </summary>
        private sealed record SSHMoveDial(WWCPSshClient?    Client,
                                          SshHostKeyTrust?  Trust,
                                          String?           Target,
                                          String?           Why);

        /// <summary>
        /// Dial an ssh:// connection anew beside the client it has: a new SSH connection to
        /// its name, with the same login, believed by the same rules, and OCPP on it as the
        /// same identity (sections 3.4, steps 3 and 4, and 3.7). Where the old one was a
        /// channel of the SSH peer its host is, the new SSH connection becomes that peer's
        /// once OCPP is up on it. What is not up is let go of again, and the routes stay
        /// with the old client.
        /// </summary>
        private async Task<SSHMoveDial> DialToMoveOverSSHAsync(ConnectionEntry    Connection,
                                                               WWCPSshClient      Old,
                                                               CancellationToken  CancellationToken)
        {

            var node = ConnectingNodeOf(Connection);
            var key  = await SshKey.MakeIfNeeded(CancellationToken).ConfigureAwait(false);

            if (!SshLoginOf(Connection, key, out var login, out var trust, out _, out var wrong))
                return new SSHMoveDial(null, null, null, $"was not dialled: {wrong}");

            await SSHFPBeforeConnecting(Connection, trust, CancellationToken).ConfigureAwait(false);

            // A host key that waits for an admin is no target: noticed, and not written down.
            var awaiting = false;
            trust.OnAwaiting += (shown, before, isNew) => awaiting = true;

            // The SSH peer the old one was a channel of, with a new connection: the same
            // host and port, login and rules, and what may go over it.
            SSHPeer? oldPeer = sshPeerOf.TryGetValue(Old, out var itsPeer) ? itsPeer : null;

            var newPeer      = oldPeer is not null
                                   ? oldPeer with {
                                         Connection = new SshSharedConnection(
                                                          Connection.URL.Host.ToString(),
                                                          oldPeer.Port,
                                                          login with { DNSClient = login.DNSClient ?? NameResolver }
                                                      )
                                     }
                                   : null;

            (IWWCPClient? Client, Boolean IsConnected, Exception? Error) result;

            try
            {
                result = await ConnectOverSSH(Connection,
                                              node,
                                              login,
                                              newPeer is not null ? newPeer.Connection.GetAsync : null,
                                              CancellationToken).ConfigureAwait(false);
            }
            catch (Exception e)
            {
                result = (null, false, e);
            }

            var client  = result.Client as WWCPSshClient;
            var target  = client is not null ? AddressOf(client) : null;

            async Task<SSHMoveDial> NotTaken(String Why)
            {

                if (client is not null)
                    await LetGo(client, "Not moved to").ConfigureAwait(false);

                if (newPeer is not null)
                {
                    try
                    {
                        await newPeer.Connection.DisposeAsync().ConfigureAwait(false);
                    }
                    catch (Exception e)
                    {
                        Log.Debug($"The SSH connection not moved to did not close cleanly: {e.Message}", "dns", "push", "ssh");
                    }
                }

                RoutesBackTo(Connection, Old);

                return new SSHMoveDial(null, null, target, Why);

            }

            if (trust.Refused)
                return await NotTaken($"was not believed: {trust.WhyRefused()}").ConfigureAwait(false);

            if (awaiting || trust.IsAwaiting)
                return await NotTaken($"showed the host key {trust.Awaiting}, which is not believed until an admin confirms it").ConfigureAwait(false);

            if (!result.IsConnected || client is null)
                return await NotTaken(WhyNotOverSSH("", trust, result.Error).TrimStart()).ConfigureAwait(false);

            // A connection that says "cbor" speaks nothing else.
            if (Connection.Encoding == cloud.charging.open.protocols.WWCP.WebSockets.MessageEncodings.CBOR &&
                !IsCBORSubprotocol(Connection, client.MessageClient.Connection?.Subprotocol))
            {
                return await NotTaken("took the connection without agreeing on CBOR").ConfigureAwait(false);
            }

            // Dialled by a validated name: only to an address of its Secure answer
            // ("DNS Push in Operation", section 4.3).
            if (!IsValidatedTarget(HostOf(Connection), target))
                return await NotTaken("is not among the addresses of " + HostOf(Connection) + " that validated with DNSSEC").ConfigureAwait(false);

            // The new SSH connection is the peer's from now on: whatever opens a channel to
            // the host next opens it there.
            if (newPeer is not null)
            {
                AddSSHPeer(newPeer);
                sshPeerOf[client] = newPeer;
            }

            return new SSHMoveDial(client, trust, target, null);

        }

        #endregion

        #region (private) RoutesBackTo(Connection, Old) / CloseLeftOverSSH(Connection, Client, Reason)

        /// <summary>
        /// Give the routes back to the old client where a new one that is not taken took
        /// them when it was accepted.
        /// </summary>
        private void RoutesBackTo(ConnectionEntry  Connection,
                                  WWCPSshClient    Old)
        {

            if (ConnectingNodeOrNoneOf(Connection) is not AWWCPNetworkingNode node || !Old.IsConnected)
                return;

            node.Routing.AddOrUpdateStaticRouting(NextHopOf(Connection), Old, 0, 1, Timestamp.Now);

            if (CSMSNamesOf(Connection) is { Length: > 0 } names)
                node.Routing.AddOrUpdateStaticRouting(names, Old, 0, 1, Timestamp.Now);

        }

        /// <summary>
        /// Close the OCPP channel a connection left with 1001 Going Away, let go of its
        /// client for good, and close the SSH connection it went over - with every channel
        /// still on it - where that is no longer the peer's.
        /// </summary>
        private async Task CloseLeftOverSSH(ConnectionEntry  Connection,
                                            WWCPSshClient    Client,
                                            String           Reason)
        {

            try
            {
                await Client.Close(MessageCloseCode.GoingAway, Reason).ConfigureAwait(false);
            }
            catch (Exception e)
            {
                Log.Debug($"Closing the connection left by '{Connection.Description.FirstText()}': {e.Message}", "dns", "push", "connections");
            }

            await LetGo(Client, Reason).ConfigureAwait(false);

        }

        #endregion

    }

}
