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

using org.GraphDefined.Vanaheimr.Hermod.HTTP;

using cloud.charging.open.protocols.WWCP.Node.Logins;
using cloud.charging.open.protocols.WWCP.Node.Connections;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Web
{

    /// <summary>
    /// The part of the HTTP API of a node about its peers (section 3.6 of
    /// Node-Connections-Concept.md): what a peer is - its description, kind,
    /// role, identity and rights -, and the rights profiles of peers.json.
    /// Read with the connections, under "peers" - each with its
    /// "effectiveRights" - and "peerRightsProfiles"; registered with them.
    /// </summary>
    public partial class NodeHTTPAPI
    {

        #region (protected) RegisterPeerRoutes()

        /// <summary>
        /// The routes of the peers of this node, at the resource of its
        /// connections.
        /// </summary>
        protected void RegisterPeerRoutes()
        {
            AddHandler(HTTPPath.Root + "v1/configuration/peers/update",                 PostUpdatePeer,               HTTPMethod.POST);
            AddHandler(HTTPPath.Root + "v1/configuration/peers/rightsProfiles",         PostPeerRightsProfile,        HTTPMethod.POST);
            AddHandler(HTTPPath.Root + "v1/configuration/peers/rightsProfiles/remove",  PostRemovePeerRightsProfile,  HTTPMethod.POST);
        }

        #endregion


        #region PostUpdatePeer(Request)

        /// <summary>
        /// POST /api/v1/configuration/peers/update with {"id", "description",
        /// "kind", "role", "identity", "rights"}: what a peer is. What is not
        /// sent stays as it is. "rights" is null for the preset of its role,
        /// the id of a rights profile of peers, or {"inbound", "outbound"}
        /// lists of its own; an empty "identity" takes it away.
        /// </summary>
        protected Task<HTTPResponse> PostUpdatePeer(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Edit(connectionsResource!), true, out var user, out var refused))
                return Task.FromResult(refused);

            if (!TryParseJSONObject(Request, out var json, out var errorResponse))
                return Task.FromResult(errorResponse);

            if (!ConnectionFields.TryDescriptionOf(json, out var description, out var wrongDescription))
                return Task.FromResult(NotChanged(Request, HTTPStatusCode.BadRequest, wrongDescription, false));

            var id = json.Value<String>("id");

            // How its connections follow DNS changes, where it is sent: checked before
            // anything else is changed.
            DNSChangeSettings? dnsChanges = null;

            if (json.ContainsKey(DNSChangeSettings.Key) &&
                !DNSChangeSettings.TryParse(json[DNSChangeSettings.Key], out dnsChanges, out var wrongDNSChanges))
            {
                return Task.FromResult(NotChanged(Request, HTTPStatusCode.BadRequest, wrongDNSChanges, false));
            }

            if (!Node.Connections.TryUpdatePeer(id,
                                                description,
                                                json.Value<String>("kind"),
                                                json.Value<String>("role"),
                                                json.Value<String>("identity"),
                                                json["rights"],
                                                out var error,
                                                out var notSaved))
            {
                return Task.FromResult(NotChanged(Request, HTTPStatusCode.BadRequest, error, notSaved));
            }

            if (dnsChanges is not null &&
                !Node.Connections.TrySetDNSChanges(id, dnsChanges, out var dnsError))
            {
                return Task.FromResult(NotChanged(Request, HTTPStatusCode.BadRequest, dnsError, true));
            }

            Log.Info($"'{user.Id}' changed the peer '{id}'.", "connections", "peers", "web");

            return Task.FromResult(JSONResponse(Request, HTTPStatusCode.OK, ConnectionsJSON()));

        }

        #endregion

        #region PostPeerRightsProfile(Request) / PostRemovePeerRightsProfile(Request)

        /// <summary>
        /// POST /api/v1/configuration/peers/rightsProfiles with {"id", "name",
        /// "protocol", "inbound", "outbound", "description"}: a rights profile
        /// of peers, made or changed. Refused where it would give a peer of it
        /// what is the primary's alone.
        /// </summary>
        protected Task<HTTPResponse> PostPeerRightsProfile(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Edit(connectionsResource!), true, out var user, out var refused))
                return Task.FromResult(refused);

            if (!TryParseJSONObject(Request, out var json, out var errorResponse))
                return Task.FromResult(errorResponse);

            if (!RightsProfile.TryParse(json, out var profile, out var wrongProfile))
                return Task.FromResult(NotChanged(Request, HTTPStatusCode.BadRequest, wrongProfile, false));

            if (!Node.Connections.TryAddOrUpdatePeerRightsProfile(profile, out var error, out var notSaved))
                return Task.FromResult(NotChanged(Request, HTTPStatusCode.BadRequest, error, notSaved));

            Log.Info($"'{user.Id}' saved the rights profile of peers '{profile.Id}' of {profile.Protocol}.", "connections", "peers", "rights", "web");

            return Task.FromResult(JSONResponse(Request, HTTPStatusCode.OK, ConnectionsJSON()));

        }

        /// <summary>
        /// POST /api/v1/configuration/peers/rightsProfiles/remove with
        /// {"protocol", "id"}: a rights profile of peers no peer has, forgotten.
        /// </summary>
        protected Task<HTTPResponse> PostRemovePeerRightsProfile(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Edit(connectionsResource!), true, out var user, out var refused))
                return Task.FromResult(refused);

            if (!TryParseJSONObject(Request, out var json, out var errorResponse))
                return Task.FromResult(errorResponse);

            if (!LoginProtocols.TryCreate([ json.Value<String>("protocol") ], out var protocols, out _) || protocols.Count != 1)
                return Task.FromResult(NotChanged(Request, HTTPStatusCode.BadRequest, $"Which protocol: {String.Join(", ", LoginProtocols.Names)}.", false));

            var protocol  = protocols.First();
            var id        = json.Value<String>("id") ?? "";

            if (!Node.Connections.TryRemovePeerRightsProfile(protocol, id, out var error, out var notSaved))
                return Task.FromResult(NotChanged(Request, HTTPStatusCode.BadRequest, error, notSaved));

            Log.Info($"'{user.Id}' removed the rights profile of peers '{id}' of {protocol}.", "connections", "peers", "rights", "web");

            return Task.FromResult(JSONResponse(Request, HTTPStatusCode.OK, ConnectionsJSON()));

        }

        #endregion

        #region (protected) AddPeerRights(JSON)

        /// <summary>
        /// What each peer may do, beside its rights as they are written, and
        /// the rights profiles of peers: into what the pages of the
        /// connections are handed.
        /// </summary>
        protected void AddPeerRights(JObject JSON)
        {

            foreach (var peerJSON in JSON["peers"]?.OfType<JObject>() ?? [])
                if (peerJSON.Value<String>("id") is String peerId &&
                    Node.Connections.Peers.FirstOrDefault(peer => peer.Id == peerId) is PeerEntry peer)
                {
                    peerJSON["effectiveRights"] = Node.EffectiveRightsJSON(peer);
                }

            JSON["peerRightsProfiles"] = new JArray(Node.Connections.PeerRightsProfiles.Select(profile => profile.ToJSON()));

        }

        #endregion

    }

}
