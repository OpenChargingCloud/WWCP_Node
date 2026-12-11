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

using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

using cloud.charging.open.protocols.WWCP.NetworkingNode;
using cloud.charging.open.protocols.WWCP.Node.Connections;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    public partial class WWCPNode
    {

        #region Data

        private          ContinuityTokenStore?                             continuityTokenStore;
        private readonly Lock                                              continuityTokenStoreLock  = new ();
        private readonly ConcurrentDictionary<AWWCPNetworkingNode, Byte>   continuityWatched         = new (ReferenceEqualityComparer.Instance);

        #endregion

        #region ContinuityTokens

        /// <summary>
        /// The continuity tokens of this node's WebSocket connections, per endpoint (white paper "EVQI
        /// Transport", section 12.5): kept beside its connections, or in memory where it keeps none on disk.
        /// </summary>
        public ContinuityTokenStore ContinuityTokens
        {
            get
            {

                var directory = Connections?.Path;

                lock (continuityTokenStoreLock)
                {

                    if (continuityTokenStore is null || continuityTokenStore.Directory != directory)
                        continuityTokenStore = new ContinuityTokenStore(directory,
                                                                        complaint => Log.Warning($"Continuity tokens: {complaint}", "connections"));

                    return continuityTokenStore;

                }

            }
        }

        #endregion

        #region (protected internal) WatchContinuityOf(NetworkingNode)

        /// <summary>
        /// Give every WebSocket client the given networking node dials the token kept for its endpoint, and
        /// keep the one each 101 gives it - once per networking node.
        /// </summary>
        /// <remarks>
        /// A client presents its token on every attempt, its reconnects included; it is only given the one
        /// kept before its first. A client this node dials only to see whether a connection would work (a
        /// connection test) is not dialled through its networking node, and presents nothing: it is not to
        /// replace the connection it tests.
        /// </remarks>
        /// <param name="NetworkingNode">The networking node a connection is dialled through, if any.</param>
        protected internal void WatchContinuityOf(AWWCPNetworkingNode? NetworkingNode)
        {

            if (NetworkingNode is null || !continuityWatched.TryAdd(NetworkingNode, 0))
                return;

            NetworkingNode.OnWebSocketClientConnecting += (timestamp, node, wwcpClient) => {

                if (wwcpClient is not WebSocketClient client)
                    return;

                client.ContinuityToken ??= ContinuityTokens.TokenFor(client.RemoteURL);

                client.OnContinuityToken += (timestamp, sender, token, cancellationToken) => {
                    ContinuityTokens.Remember(sender.RemoteURL, token);
                    return Task.CompletedTask;
                };

            };

        }

        #endregion

    }

}
