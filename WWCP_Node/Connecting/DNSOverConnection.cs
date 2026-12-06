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

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// What came of asking DNS queries over a connection of the node - the
    /// OCPPStatus of the white paper "DNS over OCPP" (section 7.1).
    /// </summary>
    public enum DNSOverConnectionStatus
    {

        /// <summary>
        /// Answered: an answer for every query.
        /// </summary>
        Accepted,

        /// <summary>
        /// The connection is down, or there is no such connection.
        /// </summary>
        NotConnected,

        /// <summary>
        /// The node at the other end does not know the message.
        /// </summary>
        NotImplemented,

        /// <summary>
        /// The node at the other end refused: no right, or its resolver is off.
        /// </summary>
        Refused,

        /// <summary>
        /// No response in time.
        /// </summary>
        TimedOut,

        /// <summary>
        /// The connection's key is on probation, and nothing but what keeps it
        /// up is sent over it.
        /// </summary>
        OnProbation

    }


    /// <summary>
    /// The answers to DNS queries asked over a connection of the node, one for
    /// every query in their order - or why there are none.
    /// </summary>
    /// <param name="Status">What came of it.</param>
    /// <param name="Answers">The answers, where it was answered.</param>
    /// <param name="Description">What the other end, or the node, said about it.</param>
    public sealed record DNSOverConnectionAnswer(DNSOverConnectionStatus  Status,
                                                 IReadOnlyList<Byte[]>?   Answers       = null,
                                                 String?                  Description   = null)
    {

        /// <summary>
        /// Answered.
        /// </summary>
        public static DNSOverConnectionAnswer Answered(IReadOnlyList<Byte[]> Answers)
            => new (DNSOverConnectionStatus.Accepted, Answers);

        /// <summary>
        /// Not answered, and why.
        /// </summary>
        public static DNSOverConnectionAnswer Failed(DNSOverConnectionStatus  Status,
                                                     String?                  Description = null)
            => new (Status, null, Description);

    }


    /// <summary>
    /// What a node that forwards DNS queries upwards hands its DNS client along
    /// with them - see <see cref="org.GraphDefined.Vanaheimr.Hermod.DNS.DNSDelegatedClient.BatchContext"/>:
    /// who asked, over which connection they came in, and how long the asker
    /// waits (white paper "DNS over OCPP", section 5.4).
    /// </summary>
    /// <param name="Via">The nodes the queries came through, the first first, the asker last.</param>
    /// <param name="CameInOver">The id of the connection they came in over, which they never go back over; null where none of this node's.</param>
    /// <param name="Timeout">How long whoever forwards them may wait: one second less than the asker waits.</param>
    public sealed record DNSForwardingContext(IReadOnlyList<String>  Via,
                                              String?                CameInOver,
                                              TimeSpan               Timeout)
    {

        /// <summary>
        /// Equal where the same queries may go together in one request: the same
        /// way so far, the same connection they came in over, and the same time.
        /// </summary>
        public Boolean Equals(DNSForwardingContext? Other)

            => Other is not null &&
               Via.SequenceEqual(Other.Via, StringComparer.Ordinal) &&
               String.Equals(CameInOver, Other.CameInOver, StringComparison.Ordinal) &&
               Timeout == Other.Timeout;

        /// <inheritdoc/>
        public override Int32 GetHashCode()

            => HashCode.Combine(String.Join("\n", Via), CameInOver, Timeout);

    }

}
