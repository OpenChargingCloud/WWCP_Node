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

using org.GraphDefined.Vanaheimr.Hermod.HTTP;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// How long a test's WebSocket client waits for the answer to its opening
    /// handshake.
    /// </summary>
    /// <remarks>
    /// The client waits 5 s by default, and then makes a 408 Request Timeout
    /// itself. On a shared CI runner a test host can stand still for longer
    /// than that while another test project starts: a CSMSCLI nightly on
    /// Windows saw its console stop for 21 s, and a partner that is let in
    /// within half a second here got that 408. A server that never answers
    /// is still caught, only later.
    /// </remarks>
    internal static class Handshakes
    {

        /// <summary>
        /// The time a test's WebSocket client waits for the 101, or for the
        /// refusal.
        /// </summary>
        public static readonly TimeSpan Within = TimeSpan.FromSeconds(30);

        /// <summary>
        /// The opening handshake of a test's WebSocket client, waiting for the
        /// answer for <see cref="Within"/>.
        /// </summary>
        public static void Patiently(HTTPRequest.Builder Request)
            => Request.Timeout = Within;

    }

}
