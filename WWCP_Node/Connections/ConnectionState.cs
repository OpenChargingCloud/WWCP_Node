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
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Connections
{

    /// <summary>
    /// Where a connection this station made stands.
    /// </summary>
    /// <remarks>
    /// Six and not two, because "not connected" is three different things to
    /// somebody looking at the page: wait, it is coming back by itself; go and
    /// fix the other end, it will not be asked again; or go and fix this end,
    /// it was never asked at all.
    /// </remarks>
    public enum ConnectionStatus
    {

        /// <summary>
        /// Connected.
        /// </summary>
        Connected,

        /// <summary>
        /// It was connected, it is not any more, and it comes back by itself.
        /// </summary>
        Lost,

        /// <summary>
        /// It has not been connected yet, and it is tried again by itself.
        /// </summary>
        Trying,

        /// <summary>
        /// It was answered with something that means no, and it is not tried
        /// again.
        /// </summary>
        Refused,

        /// <summary>
        /// It was not connected - nothing was tried - because something it
        /// needs is missing here, the credentials it names or a certificate it
        /// could show, or because this node will not connect it.
        /// </summary>
        NotConnected,

        /// <summary>
        /// Connecting it went wrong in a way that says nothing about what
        /// happens next.
        /// </summary>
        Failed,

        /// <summary>
        /// An endpoint of a back end that has more than one, in reserve: not
        /// connected to while another endpoint of it is, and connected to when that one
        /// cannot be reached.
        /// </summary>
        Standby,

        /// <summary>
        /// A connection the other end makes, and nothing is in over it: it is
        /// waited for, or nothing can come - switched off, or no server of
        /// this node for it to connect to.
        /// </summary>
        Waiting,

        /// <summary>
        /// A connection that trusts on first use by asking: its server showed a
        /// key, which waits for an admin to confirm it, and nothing goes over
        /// the connection until then (mDNS-Concept.md, B.4).
        /// </summary>
        AwaitingConfirmation

    }


    /// <summary>
    /// What the far end of a connection last said of another connection of
    /// this node's identity (white paper "EVQI Transport", section 12.6): that
    /// one took the place of this one - closed with 4000 -, or this one was
    /// refused again and again while that one is alive - a WebSocket upgrade
    /// answered 409, an SSH HELLO refused with "connection-exists".
    /// </summary>
    /// <remarks>
    /// Either is what a stolen password looks like from here, or a copy of the
    /// node, or one it replaced that is still switched on. The node cannot tell
    /// which; its back end sees the address of the other connection. So it is
    /// not forgotten once the connection is back: it stays beside it until the
    /// node starts again, or the connection is changed or removed.
    /// </remarks>
    /// <param name="Signal">What the far end said: superseded or refused.</param>
    /// <param name="At">When it said so, the last time.</param>
    /// <param name="RefusalsInARow">How many attempts in a row it refused, where it refused.</param>
    /// <param name="Refused">How the transport refuses: "409", "HELLO refused with "connection-exists"".</param>
    public sealed record AnotherConnection(WebSocketDuplicateSignal  Signal,
                                           DateTimeOffset            At,
                                           UInt32                    RefusalsInARow,
                                           String                    Refused)
    {

        #region ToJSON()

        /// <summary>
        /// What the web interface is told about it.
        /// </summary>
        public JObject ToJSON()

            => new (
                   new JProperty("signal",          Signal == WebSocketDuplicateSignal.Superseded ? "superseded" : "refused"),
                   new JProperty("at",              At.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")),
                   new JProperty("refusalsInARow",  RefusalsInARow),
                   new JProperty("refused",         Refused)
               );

        #endregion

    }


    /// <summary>
    /// What became of one connection this station made, and since when.
    /// </summary>
    /// <remarks>
    /// It carries what was connected to as well as what came of it: a connection
    /// changed on the page is still the one that was connected for the moment
    /// it takes the station to hang it up and connect it as it is now. A page
    /// comparing the two can say so; a state that forgot the address it was
    /// about could not.
    /// </remarks>
    /// <param name="Status">Where it stands.</param>
    /// <param name="Since">When it came to stand there.</param>
    /// <param name="Said">The sentence that went into the log when it did.</param>
    /// <param name="Description">What the connection was called when it was made.</param>
    /// <param name="URL">Where it connected to.</param>
    /// <param name="OCPPVersion">Which of the two nodes made it.</param>
    /// <param name="Attempt">While it is tried again: which attempt comes next.</param>
    /// <param name="NextAttemptAt">While it is tried again: when that attempt is made.</param>
    /// <param name="AnotherConnection">What its far end last said of another connection of this node's identity, if it said anything worth a warning.</param>
    public sealed record ConnectionState(ConnectionStatus    Status,
                                         DateTimeOffset      Since,
                                         String              Said,
                                         I18NString          Description,
                                         URL                 URL,
                                         OCPPVersion         OCPPVersion,
                                         UInt32?             Attempt             = null,
                                         DateTimeOffset?     NextAttemptAt       = null,
                                         AnotherConnection?  AnotherConnection   = null)
    {

        #region AsText(Status)

        /// <summary>
        /// The status, as the web interface is told it.
        /// </summary>
        public static String AsText(ConnectionStatus Status)

            => Status switch {
                   ConnectionStatus.Connected   => "connected",
                   ConnectionStatus.Lost        => "lost",
                   ConnectionStatus.Trying      => "trying",
                   ConnectionStatus.Refused     => "refused",
                   ConnectionStatus.NotConnected  => "notConnected",
                   ConnectionStatus.Standby     => "standby",
                   ConnectionStatus.Waiting     => "waiting",
                   _                            => "failed"
               };

        #endregion

        #region ToJSON()

        /// <summary>
        /// What the web interface is told about it.
        /// </summary>
        public JObject ToJSON()
        {

            var json = new JObject(
                           new JProperty("status",       AsText(Status)),
                           new JProperty("since",        Since.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")),
                           new JProperty("said",         Said),
                           new JProperty("description",  Description.ToJSON()),
                           new JProperty("url",          URL.ToString()),
                           new JProperty("ocppVersion",  ConnectionEntry.AsText(OCPPVersion))
                       );

            if (Attempt.HasValue)
                json.Add(new JProperty("attempt",        Attempt.Value));

            if (NextAttemptAt.HasValue)
                json.Add(new JProperty("nextAttemptAt",  NextAttemptAt.Value.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")));

            if (AnotherConnection is not null)
                json.Add(new JProperty("anotherConnection",  AnotherConnection.ToJSON()));

            return json;

        }

        #endregion

    }

}
