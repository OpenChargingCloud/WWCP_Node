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

using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.Messaging;

using cloud.charging.open.protocols.WWCP.Node.Logins;
using cloud.charging.open.protocols.WWCP.Node.Serving;
using cloud.charging.open.protocols.WWCP.Node.Connections;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// What a login may do once it is in (round 2b of Node-Connections-Concept.md,
    /// §3.4): the rights profile it and its group have over each protocol,
    /// asked of every message - what it asks of this node, and what this node
    /// sends to it.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Asked by the protocol, which knows what a message is: OCPP in the gates
    /// of its station port, OCPI where its messages go over a WebSocket or SSH.
    /// A refusal is answered the protocol's way - a CALLERROR SecurityError -,
    /// and said in the log, with the login, the protocol and the action.
    /// </para>
    /// <para>
    /// The login is that of the connection the message goes over - the
    /// immediate hop, also for what it sends on for others; what the original
    /// sender may do is a question of its signature. A connection without a
    /// login is asked of as the endpoint of a peer - one this node dialled, or
    /// one let in as an inbound connection -, by the rights of that peer
    /// (WWCPNode.PeerRights.cs); a connection of neither may do anything.
    /// </para>
    /// </remarks>
    public partial class WWCPNode
    {

        #region LoginKey / LoginOf(Connection)

        /// <summary>
        /// Where the door of a port keeps the login a connection was let in
        /// under, among the custom data of the connection.
        /// </summary>
        public const String LoginKey = WebSocketSignIns.LoginKey;

        /// <summary>
        /// The login the given connection was let in under: by the door of a
        /// WebSocket port, or as whom it signed in over SSH - or null, for a
        /// connection this node made.
        /// </summary>
        /// <param name="Connection">A connection of a networking node of this node.</param>
        public static String? LoginOf(IMessageConnection? Connection)

            => Connection?.TryGetCustomData(LoginKey) as String ??
               (Connection is SshMessageConnection { Role: ConnectionRole.Server } overSSH
                    ? overSSH.Username.ToString()
                    : null);

        #endregion

        #region WhyMayNotHandle(Connection, Protocol, Action, Payload, Direction) / MayHandle(...)

        /// <summary>
        /// Why the login of the given connection may not do the given action -
        /// ask it of this node, or be sent it - over the given protocol, by the
        /// rights profiles of the login and of its group; or, for a connection
        /// without a login, why the peer it is an endpoint of may not, by its
        /// rights; or null where it may. Every refusal is said in the log.
        /// </summary>
        /// <param name="Connection">The connection the message goes over.</param>
        /// <param name="Protocol">The protocol.</param>
        /// <param name="Action">The action, as on the wire: "Reset".</param>
        /// <param name="Payload">What it carries, where it is JSON; null otherwise.</param>
        /// <param name="Direction">Asked of this node, or sent by it.</param>
        public String? WhyMayNotHandle(IMessageConnection?  Connection,
                                       ConnectionUse        Protocol,
                                       String               Action,
                                       JObject?             Payload,
                                       MessageDirection     Direction)
        {

            if (LoginOf(Connection) is not String name)
                return PeerOf(Connection) is PeerEntry peer
                           ? WhyPeerMayNot(peer, EndpointIdOf(Connection), Protocol, Action, Payload, Direction)
                           : null;

            // Of two servers of one protocol - two bindings on one port -, the
            // one that says what its actions need; they share their door.
            if (InboundServers.Where  (server => server.Use == Protocol).
                               OrderBy(server => server.Actions is null).
                               FirstOrDefault() is not InboundServer server)
                return null;

            var why = server.Logins.WhyMayNotHandle(
                          WebSocketLogins.LoginOf(name),
                          Protocol,
                          server.Actions,
                          Action,
                          Payload,
                          Direction
                      );

            if (why is not null)
                Log.Warning(Direction == MessageDirection.In
                                ? $"{Action} over {Protocol} was refused: {why}."
                                : $"{Action} over {Protocol} was not sent: {why}.",
                            [.. server.Setup.LogTags, "auth", "rights"]);

            return why;

        }

        /// <summary>
        /// Whether the login of the given connection may do the given action
        /// over the given protocol - see <see cref="WhyMayNotHandle"/>.
        /// </summary>
        public Boolean MayHandle(IMessageConnection?  Connection,
                                 ConnectionUse        Protocol,
                                 String               Action,
                                 JObject?             Payload,
                                 MessageDirection     Direction)

            => WhyMayNotHandle(Connection, Protocol, Action, Payload, Direction) is null;

        #endregion

    }

}
