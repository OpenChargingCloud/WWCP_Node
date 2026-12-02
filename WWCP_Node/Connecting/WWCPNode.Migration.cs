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

using cloud.charging.open.protocols.WWCP.Node.Connections;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// A connection this node has made to a peer, as it is now: what
    /// GetConnections of the white paper "CSMS Migration with EVQI Transport
    /// Extensions" (section 5.2) reports of it.
    /// </summary>
    /// <param name="ConnectionId">The id of the endpoint it is made to.</param>
    /// <param name="Peer">The peer it belongs to.</param>
    /// <param name="Connection">The endpoint as it was when it was made.</param>
    /// <param name="OnDemand">Whether it was made because somebody asked for it.</param>
    /// <param name="State">What the node says of it now, where it says anything.</param>
    public sealed record LiveConnection(String            ConnectionId,
                                        PeerEntry         Peer,
                                        ConnectionEntry   Connection,
                                        Boolean           OnDemand,
                                        ConnectionState?  State);


    public partial class WWCPNode
    {

        #region LiveConnections()

        /// <summary>
        /// The connections this node has made to its peers now, one per peer at
        /// most: connected, trying, or lost and about to try again.
        /// </summary>
        public IReadOnlyList<LiveConnection> LiveConnections()
        {

            LiveEndpoint[] lives;

            lock (livePeers)
                lives = [.. livePeers.Values.Where(live => !live.LetGo)];

            var peers = Connections.Peers.ToDictionary(peer => peer.Id);

            Dictionary<String, ConnectionState> states;

            lock (connectionStates)
                states = new Dictionary<String, ConnectionState>(connectionStates);

            return [.. lives.Where (live => peers.ContainsKey(live.PeerId)).
                             Select(live => new LiveConnection(live.Connection.Id,
                                                               peers[live.PeerId],
                                                               live.Connection,
                                                               live.OnDemand,
                                                               states.GetValueOrDefault(live.Connection.Id)))];

        }

        #endregion

        #region CloseConnection(ConnectionId, Reason)

        /// <summary>
        /// Close the given connection now (section 5.3 of the white paper). One
        /// that is connected on demand stays closed; one that connects by itself
        /// is connected again at once, as after a change of how it is made:
        /// closing it is a reconnect.
        /// </summary>
        /// <param name="ConnectionId">The id of the endpoint it is made to.</param>
        /// <param name="Reason">Why, said to the far end where the transport can say it.</param>
        /// <returns>Null where it was closed; why not otherwise.</returns>
        public async Task<String?> CloseConnection(String   ConnectionId,
                                                   String?  Reason   = null)
        {

            await liveLock.WaitAsync();

            try
            {

                LiveEndpoint? live;

                lock (livePeers)
                    live = livePeers.Values.FirstOrDefault(one => !one.LetGo && one.Connection.Id == ConnectionId);

                if (live is null)
                    return "There is no connection under that identification up now.";

                var reason = String.IsNullOrWhiteSpace(Reason)
                                 ? "Closed on request."
                                 : Reason.Trim();

                lock (livePeers)
                {
                    live.LetGo = true;
                    live.Pause.Cancel();
                    livePeers.Remove(live.PeerId);
                }

                Log.Notice($"'{live.Connection.Description.FirstText()}' is closed on request: {reason}", TagsOf(live.Connection, "connections"));

                await HangUpEndpoint(live, reason);

                lock (connectionStates)
                    connectionStates.Remove(ConnectionId);

                // Connected by itself, it is connected again, at the same endpoint.
                if (!live.OnDemand &&
                    Connections.Peers.FirstOrDefault(peer => peer.Id == live.PeerId) is PeerEntry peer &&
                    peer.Enabled && peer.Role != PeerRole.Service)
                {
                    await ConnectToPeer(peer, Math.Max(0, peer.EndpointIds.ToList().IndexOf(ConnectionId)), null, default);
                }

                return null;

            }
            finally
            {
                liveLock.Release();
            }

        }

        #endregion

    }

}
