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

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// Something a node has to say of one of its peers, beside its role and
    /// rights: shown under the peer on the page of the peers. What a station
    /// keeps of the token statuses a back end told copies of the transactions
    /// said otherwise than their owner (Node-Connections-Concept.md, section
    /// 3.6.10, point 9).
    /// </summary>
    /// <param name="Kind">What it is about, for whoever reads the API: "tokenStatusDifferences".</param>
    /// <param name="Text">What the page says, in a sentence.</param>
    /// <param name="Details">The lines below it, the newest first; none where the sentence says it all.</param>
    /// <param name="Link">Where the API says all of it - a path below its version, "/transactions/..." for "v1/transactions/...", as the web interface asks for any; null where nowhere.</param>
    public sealed record PeerNote(String                Kind,
                                  String                Text,
                                  IReadOnlyList<String> Details,
                                  String?               Link   = null)
    {

        /// <summary>
        /// The note as the API says it.
        /// </summary>
        public JObject ToJSON()
        {

            var json = new JObject(
                           new JProperty("kind",     Kind),
                           new JProperty("text",     Text),
                           new JProperty("details",  new JArray(Details))
                       );

            if (Link is not null)
                json.Add(new JProperty("link", Link));

            return json;

        }

    }


    public partial class WWCPNode
    {

        #region PeerNotesOf(PeerId)

        /// <summary>
        /// What this node has to say of the given peer beside its role and
        /// rights: nothing, unless the kind of node says something - a charging
        /// station, where a back end told copies said otherwise of a token than
        /// the owner of the transaction.
        /// </summary>
        /// <param name="PeerId">The peer.</param>
        public virtual IReadOnlyList<PeerNote> PeerNotesOf(String PeerId)

            => [];

        #endregion

    }

}
