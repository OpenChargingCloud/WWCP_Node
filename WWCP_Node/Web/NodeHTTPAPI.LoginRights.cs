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

using cloud.charging.open.protocols.WWCP.Node.Logins;
using cloud.charging.open.protocols.WWCP.Node.Connections;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Web
{

    /// <summary>
    /// The part of the HTTP API of a node about what a login may do once it is
    /// in (round 2b of Node-Connections-Concept.md): the protocols a login and
    /// a group may come in over, the rights profiles of the node, and the one a
    /// login and a group have over each protocol. Registered with the routes of
    /// the logins (<see cref="RegisterWebSocketLoginRoutes"/>), below the same
    /// root, and answered as they are: with all of the logins.
    /// </summary>
    public partial class NodeHTTPAPI
    {

        #region (private) RegisterLoginRightsRoutes(Routes)

        private void RegisterLoginRightsRoutes(WebSocketLoginRoutes Routes)
        {

            var root = Routes.Root;

            AddHandler(root + "rights",                     request => PostRightsProfile    (request, Routes),  HTTPMethod.POST);
            AddHandler(root + "rights/{protocol}/{id}",     request => PutRightsProfile     (request, Routes),  HTTPMethod.PUT);
            AddHandler(root + "rights/{protocol}/{id}",     request => DeleteRightsProfile  (request, Routes),  HTTPMethod.DELETE);

            AddHandler(root + "logins/{login}/protocols",   request => PutLoginProtocols    (request, Routes),  HTTPMethod.PUT);
            AddHandler(root + "logins/{login}/rights",      request => PutLoginRights       (request, Routes),  HTTPMethod.PUT);

            AddHandler(root + "groups/{id}/protocols",      request => PutGroupProtocols    (request, Routes),  HTTPMethod.PUT);
            AddHandler(root + "groups/{id}/rights",         request => PutGroupRights       (request, Routes),  HTTPMethod.PUT);

        }

        #endregion


        #region (private) The rights profiles

        /// <summary>
        /// POST .../rights with {"id", "name", "protocol", "inbound", "outbound",
        /// "description"}: make a rights profile.
        /// </summary>
        private Task<HTTPResponse> PostRightsProfile(HTTPRequest Request, WebSocketLoginRoutes Routes)
        {

            if (!TryAuthorize(Request, Permission.Edit(Routes.Resource), true, out _, out var refused))
                return Task.FromResult(refused);

            if (!TryParseJSONObject(Request, out var json, out var errorResponse))
                return Task.FromResult(errorResponse);

            return Task.FromResult(WriteRightsProfile(Request, Routes, json));

        }

        /// <summary>
        /// PUT .../rights/{protocol}/{id}: change a rights profile - everything
        /// about it, as a form sends all of it.
        /// </summary>
        private Task<HTTPResponse> PutRightsProfile(HTTPRequest Request, WebSocketLoginRoutes Routes)
        {

            if (!TryAuthorize(Request, Permission.Edit(Routes.Resource), true, out _, out var refused))
                return Task.FromResult(refused);

            if (!TryProfileOfPath(Request, out var protocol, out var id, out var badRequest))
                return Task.FromResult(badRequest);

            if (!TryParseJSONObject(Request, out var json, out var errorResponse))
                return Task.FromResult(errorResponse);

            json["protocol"]  = protocol.ToString();
            json["id"]        = id;

            return Task.FromResult(WriteRightsProfile(Request, Routes, json));

        }

        private HTTPResponse WriteRightsProfile(HTTPRequest           Request,
                                                WebSocketLoginRoutes  Routes,
                                                JObject               JSON)
        {

            if (!TryAuthorize(Request, Permission.Edit(Routes.Resource), true, out var user, out var refused))
                return refused;

            if (!RightsProfile.TryParse(JSON, out var profile, out var wrong))
                return ErrorJSON(Request, HTTPStatusCode.BadRequest, wrong);

            if (!Routes.Logins().TryAddOrUpdateRightsProfile(profile, out var error, out var notSaved))
                return NotChanged(Request, HTTPStatusCode.BadRequest, error, notSaved);

            Log.Notice($"'{user.Id}' wrote the rights profile '{profile.Id}' of {profile.Protocol}.", [ .. Routes.LogTags, "auth", "rights", "web" ]);

            return JSONResponse(Request, HTTPStatusCode.OK, Routes.Logins().ToJSON(Routes.Targets));

        }

        /// <summary>
        /// DELETE .../rights/{protocol}/{id}: forget a rights profile no login
        /// and no group names.
        /// </summary>
        private Task<HTTPResponse> DeleteRightsProfile(HTTPRequest Request, WebSocketLoginRoutes Routes)
        {

            if (!TryAuthorize(Request, Permission.Edit(Routes.Resource), true, out var user, out var refused))
                return Task.FromResult(refused);

            if (!TryProfileOfPath(Request, out var protocol, out var id, out var badRequest))
                return Task.FromResult(badRequest);

            if (!Routes.Logins().TryRemoveRightsProfile(protocol, id, out var error, out var notSaved))
                return Task.FromResult(NotChanged(Request, HTTPStatusCode.Conflict, error, notSaved));

            Log.Notice($"'{user.Id}' removed the rights profile '{id}' of {protocol}.", [ .. Routes.LogTags, "auth", "rights", "web" ]);

            return Task.FromResult(JSONResponse(Request, HTTPStatusCode.OK, Routes.Logins().ToJSON(Routes.Targets)));

        }

        #endregion

        #region (private) What a login and a group may come in over, and with what rights

        /// <summary>
        /// PUT .../logins/{login}/protocols with {"protocols": [ "OCPI" ]}, or
        /// null for every protocol of the port: what the login may come in over.
        /// </summary>
        private Task<HTTPResponse> PutLoginProtocols(HTTPRequest Request, WebSocketLoginRoutes Routes)
        {

            if (!TryAuthorize(Request, Permission.Edit(Routes.Resource), true, out var user, out var refused))
                return Task.FromResult(refused);

            if (!TryLoginOfPath(Request, Routes, out var login, out var badRequest))
                return Task.FromResult(badRequest);

            if (!TryParseJSONObject(Request, out var json, out var errorResponse))
                return Task.FromResult(errorResponse);

            if (!TryProtocolsOf(json, out var protocols, out var wrong))
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, wrong));

            if (!Routes.Logins().TrySetProtocols(login, protocols, out var error, out var notSaved))
                return Task.FromResult(NotChanged(Request, HTTPStatusCode.BadRequest, error, notSaved));

            Log.Notice($"'{user.Id}' let the {Routes.LoginNoun} '{login}' come in over {(protocols is null ? "every protocol" : String.Join(", ", protocols))}.", [ .. Routes.LogTags, "auth", "web" ]);

            return Task.FromResult(JSONResponse(Request, HTTPStatusCode.OK, Routes.Logins().ToJSON(Routes.Targets)));

        }

        /// <summary>
        /// PUT .../groups/{id}/protocols with {"protocols": [ "OCPI" ]}, or null
        /// for every protocol of the port: what the members may come in over.
        /// </summary>
        private Task<HTTPResponse> PutGroupProtocols(HTTPRequest Request, WebSocketLoginRoutes Routes)
        {

            if (!TryAuthorize(Request, Permission.Edit(Routes.Resource), true, out var user, out var refused))
                return Task.FromResult(refused);

            if (!TryIdOfPath(Request, out var id, out var badRequest))
                return Task.FromResult(badRequest);

            if (!TryParseJSONObject(Request, out var json, out var errorResponse))
                return Task.FromResult(errorResponse);

            if (!TryProtocolsOf(json, out var protocols, out var wrong))
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, wrong));

            if (!Routes.Logins().TrySetGroupProtocols(id, protocols, out var error, out var notSaved))
                return Task.FromResult(NotChanged(Request, HTTPStatusCode.BadRequest, error, notSaved));

            Log.Notice($"'{user.Id}' let the login group '{id}' come in over {(protocols is null ? "every protocol" : String.Join(", ", protocols))}.", [ .. Routes.LogTags, "auth", "web" ]);

            return Task.FromResult(JSONResponse(Request, HTTPStatusCode.OK, Routes.Logins().ToJSON(Routes.Targets)));

        }

        /// <summary>
        /// PUT .../logins/{login}/rights with {"rights": { "OCPP": "readOnly" }}:
        /// the rights profile the login has over each protocol - "full" over
        /// every protocol not named.
        /// </summary>
        private Task<HTTPResponse> PutLoginRights(HTTPRequest Request, WebSocketLoginRoutes Routes)
        {

            if (!TryAuthorize(Request, Permission.Edit(Routes.Resource), true, out var user, out var refused))
                return Task.FromResult(refused);

            if (!TryLoginOfPath(Request, Routes, out var login, out var badRequest))
                return Task.FromResult(badRequest);

            if (!TryParseJSONObject(Request, out var json, out var errorResponse))
                return Task.FromResult(errorResponse);

            if (!LoginRights.TryParse(json, $"'{login}'", out var rights, out var wrong))
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, wrong));

            if (!Routes.Logins().TrySetRights(login, rights, out var error, out var notSaved))
                return Task.FromResult(NotChanged(Request, HTTPStatusCode.BadRequest, error, notSaved));

            Log.Notice($"'{user.Id}' gave the {Routes.LoginNoun} '{login}' {LoginRights.AsText(rights)}.", [ .. Routes.LogTags, "auth", "rights", "web" ]);

            return Task.FromResult(JSONResponse(Request, HTTPStatusCode.OK, Routes.Logins().ToJSON(Routes.Targets)));

        }

        /// <summary>
        /// PUT .../groups/{id}/rights with {"rights": { "OCPP": "readOnly" }}:
        /// the rights profile the members have over each protocol, beside their own.
        /// </summary>
        private Task<HTTPResponse> PutGroupRights(HTTPRequest Request, WebSocketLoginRoutes Routes)
        {

            if (!TryAuthorize(Request, Permission.Edit(Routes.Resource), true, out var user, out var refused))
                return Task.FromResult(refused);

            if (!TryIdOfPath(Request, out var id, out var badRequest))
                return Task.FromResult(badRequest);

            if (!TryParseJSONObject(Request, out var json, out var errorResponse))
                return Task.FromResult(errorResponse);

            if (!LoginRights.TryParse(json, $"the login group '{id}'", out var rights, out var wrong))
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, wrong));

            if (!Routes.Logins().TrySetGroupRights(id, rights, out var error, out var notSaved))
                return Task.FromResult(NotChanged(Request, HTTPStatusCode.BadRequest, error, notSaved));

            Log.Notice($"'{user.Id}' gave the login group '{id}' {LoginRights.AsText(rights)}.", [ .. Routes.LogTags, "auth", "rights", "web" ]);

            return Task.FromResult(JSONResponse(Request, HTTPStatusCode.OK, Routes.Logins().ToJSON(Routes.Targets)));

        }

        #endregion


        #region (private static) TryProfileOfPath(Request, out Protocol, out Id, out ErrorResponse) / TryProtocolsOf(JSON, out Protocols, out Error)

        /// <summary>
        /// The protocol and the identification of a rights profile out of the
        /// path, or the 400 that says what is wrong.
        /// </summary>
        private static Boolean TryProfileOfPath(HTTPRequest        Request,
                                                out ConnectionUse  Protocol,
                                                out String         Id,
                                                out HTTPResponse   ErrorResponse)
        {

            Protocol       = default;
            Id             = Request.ParsedURLParameters.Skip(1).FirstOrDefault()?.Trim() ?? "";
            ErrorResponse  = default!;

            if (!LoginProtocols.TryCreate([ Request.ParsedURLParameters.FirstOrDefault() ], out var protocols, out var wrong) ||
                protocols.Count != 1)
            {
                ErrorResponse = ErrorJSON(Request, HTTPStatusCode.BadRequest, wrong ?? "A protocol is required.");
                return false;
            }

            if (!RightsProfile.IsId(Id))
            {
                ErrorResponse = ErrorJSON(Request, HTTPStatusCode.BadRequest, $"'{Id}' can be no rights profile.");
                return false;
            }

            Protocol = protocols.First();
            return true;

        }

        /// <summary>
        /// The "protocols" of a request: the names of protocols, or null for
        /// every protocol of the port.
        /// </summary>
        private static Boolean TryProtocolsOf(JObject                   JSON,
                                              out IReadOnlyList<String?>?  Protocols,
                                              out String                Error)
        {

            Protocols  = null;
            Error      = "";

            if (JSON["protocols"] is not JToken said || said.Type == JTokenType.Null)
                return true;

            if (said is not JArray names || names.Any(name => name.Type != JTokenType.String))
            {
                Error = $"'protocols' must be a list of the names of protocols - {String.Join(", ", LoginProtocols.Names)} - or null for every protocol of the port.";
                return false;
            }

            Protocols = [.. names.Select(name => name.Value<String>())];
            return true;

        }

        #endregion

    }

}
