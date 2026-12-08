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

using System.Diagnostics.CodeAnalysis;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

using cloud.charging.open.protocols.WWCP.Node.Certificates;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Web
{

    /// <summary>
    /// The part of the JSON API that is about the server keys of this node's
    /// listeners: keys its clients may pin, each with an optional start and
    /// end, of which the newest one valid now is presented (Achim,
    /// 2026-12-07).
    /// </summary>
    /// <remarks>
    /// <para>
    /// Below /v1/certificates, because a server key is shown in identities of
    /// the store - its carrier, and whatever was issued for it - and whoever
    /// may read the store may read which of them is which. Making a key and
    /// writing its start or end change what the clients of a listener are
    /// shown, which is changing the store: at "certificates:edit".
    /// </para>
    /// <para>
    /// The switch of the model before - "asNext" and /switch - is kept for the
    /// transition: a next key is one without a start yet, and the switch
    /// gives it the start now.
    /// </para>
    /// </remarks>
    public partial class NodeHTTPAPI
    {

        #region (private) RegisterServerKeyRoutes()

        /// <summary>
        /// Everything under /v1/certificates/serverKeys.
        /// </summary>
        private void RegisterServerKeyRoutes()
        {

            var root = HTTPPath.Root + "v1/certificates/serverKeys";

            AddHandler(root,                        GetAllServerKeys,     HTTPMethod.GET);
            AddHandler(root + "/{listener}",        GetServerKeys,        HTTPMethod.GET);
            AddHandler(root + "/{listener}",        PostServerKey,        HTTPMethod.POST);
            AddHandler(root + "/{listener}/switch", PostServerKeySwitch,  HTTPMethod.POST);
            AddHandler(root + "/{listener}/{key}",  PatchServerKey,       HTTPMethod.PATCH);

        }

        #endregion


        #region (private) GetAllServerKeys(Request) / GetServerKeys(Request)

        /// <summary>
        /// GET /api/v1/certificates/serverKeys: the server keys of every
        /// listener that has one, or that keeps serving the last.
        /// </summary>
        private Task<HTTPResponse> GetAllServerKeys(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Read(NodeResources.Certificates), false, out _, out var refused))
                return Task.FromResult(refused);

            var listeners = Node.Certificates.ServerKeyListeners.
                                 Concat  (Node.ListenerCertificates.KeepServingLastOn).
                                 Distinct().
                                 OrderBy (listener => listener.ToString(), StringComparer.Ordinal);

            return Task.FromResult(
                       JSONResponse(Request, HTTPStatusCode.OK,
                                    new JObject(
                                        new JProperty("listeners", new JArray(listeners.Select(ServerKeysJSON)))
                                    ))
                   );

        }

        /// <summary>
        /// GET /api/v1/certificates/serverKeys/{listener}: the server keys of
        /// one listener - each with its key pin, its start and end and what
        /// that makes it now, its carrier and whatever was issued for it - and
        /// what the listener shows now.
        /// </summary>
        /// <remarks>
        /// At the reading permission, as the store is: a key pin is what is
        /// handed to the clients, and no secret.
        /// </remarks>
        private Task<HTTPResponse> GetServerKeys(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Read(NodeResources.Certificates), false, out _, out var refused))
                return Task.FromResult(refused);

            if (!TryListener(Request, out var listener, out var wrong))
                return Task.FromResult(wrong);

            return Task.FromResult(
                       JSONResponse(Request, HTTPStatusCode.OK, ServerKeysJSON(listener))
                   );

        }

        #endregion

        #region (private) PostServerKey(Request) / PostServerKeySwitch(Request)

        /// <summary>
        /// POST /api/v1/certificates/serverKeys/{listener} with {"algorithm",
        /// "validFrom", "validUntil"}: a new server key of the listener, beside
        /// those it has, valid from its start - from now, without one - until
        /// its end, none without one. {"asNext": true} of the transition makes
        /// one without a start yet.
        /// </summary>
        /// <remarks>
        /// See <see cref="CertificateStore.TryCreateServerKey(String, String?, DateTimeOffset?, DateTimeOffset?, out ServerKey?, out String?, out Boolean)"/>.
        /// </remarks>
        private Task<HTTPResponse> PostServerKey(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Edit(NodeResources.Certificates), true, out var user, out var refused))
                return Task.FromResult(refused);

            if (!TryListener(Request, out var listener, out var wrong))
                return Task.FromResult(wrong);

            if (!TryParseJSONObject(Request, out var json, out var errorResponse))
                return Task.FromResult(errorResponse);

            if (json["asNext"] is JToken asNextToken && asNextToken.Type is not (JTokenType.Boolean or JTokenType.Null))
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, "\"asNext\" is true or false."));

            var asNext = json.Value<Boolean?>("asNext") ?? false;

            if (!TryMoment(json, "validFrom",  out _, out var validFrom,  out var wrongFrom))
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, wrongFrom));

            if (!TryMoment(json, "validUntil", out _, out var validUntil, out var wrongUntil))
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, wrongUntil));

            if (asNext && (validFrom.HasValue || validUntil.HasValue))
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, "\"asNext\" makes a key without a start yet, and takes no \"validFrom\" or \"validUntil\"."));

            ServerKey? key;
            String?    error;
            Boolean    notSaved;

            if (!(asNext
                      ? Node.Certificates.TryCreateServerKey(listener.ToString(), json.Value<String>("algorithm"), true,                  out key, out error, out notSaved)
                      : Node.Certificates.TryCreateServerKey(listener.ToString(), json.Value<String>("algorithm"), validFrom, validUntil, out key, out error, out notSaved)))
            {
                return Task.FromResult(NotChanged(Request, HTTPStatusCode.BadRequest, error!, notSaved));
            }

            Log.Notice($"'{user.Id}' made the server key '{key!.Id}' of the listener '{listener}', with the key pin {key.KeyPin.ToHex()}, valid {CertificateStore.WindowText(key)}.",
                       "certificates", "web");

            return Task.FromResult(
                       JSONResponse(Request, HTTPStatusCode.Created,
                                    new JObject(
                                        new JProperty("key",         ServerKeyJSON(key, StateOf(key, listener))),
                                        new JProperty("serverKeys",  ServerKeysJSON(listener))
                                    ))
                   );

        }

        /// <summary>
        /// POST /api/v1/certificates/serverKeys/{listener}/switch with
        /// {"ifNextKeyPinIs"}: show the listener's announced next key from now
        /// on - where it is still the key with that key pin, when one is given.
        /// </summary>
        /// <remarks>
        /// 409 where the announced next key is not the one named: whoever
        /// handed a key pin out gets that key or nothing, and is told which
        /// key is announced instead.
        /// </remarks>
        private Task<HTTPResponse> PostServerKeySwitch(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Edit(NodeResources.Certificates), true, out var user, out var refused))
                return Task.FromResult(refused);

            if (!TryListener(Request, out var listener, out var wrong))
                return Task.FromResult(wrong);

            if (!TryParseJSONObject(Request, out var json, out var errorResponse))
                return Task.FromResult(errorResponse);

            KeyPin? ifNextKeyPinIs = null;

            if (json.Value<String>("ifNextKeyPinIs") is String pinText &&
                !KeyPin.TryParse(pinText, out ifNextKeyPinIs))
            {
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest,
                                                 "\"ifNextKeyPinIs\" is a key pin: 64 hexadecimal digits, or 'sha256//' and the base64 of 32 bytes."));
            }

            var before = Node.Certificates.GetCurrentAndNextKey(listener, out var next);

            if (!Node.Certificates.TrySwitchToNextKey(listener.ToString(),
                                                      ifNextKeyPinIs,
                                                      out var key,
                                                      out var error,
                                                      out var notSaved))
            {
                return Task.FromResult(NotChanged(Request,
                                                  ifNextKeyPinIs is not null && next is not null && next.KeyPin != ifNextKeyPinIs
                                                      ? HTTPStatusCode.Conflict
                                                      : HTTPStatusCode.BadRequest,
                                                  error,
                                                  notSaved));
            }

            Log.Notice($"'{user.Id}' switched the listener '{listener}' to its server key '{key.Id}' with the key pin {key.KeyPin.ToHex()}.",
                       "certificates", "web");

            return Task.FromResult(
                       JSONResponse(Request, HTTPStatusCode.OK,
                                    new JObject(
                                        new JProperty("key",         ServerKeyJSON(key, StateOf(key, listener))),
                                        new JProperty("before",      before?.KeyPin.ToHex()),
                                        new JProperty("serverKeys",  ServerKeysJSON(listener))
                                    ))
                   );

        }

        #endregion


        #region (private) PatchServerKey(Request)

        /// <summary>
        /// PATCH /api/v1/certificates/serverKeys/{listener}/{key} with
        /// {"validFrom", "validUntil"}: another start, another end, or both,
        /// for the server key with that key pin or id. A property left out is
        /// left as it is; null or "" is from when it was made, and no end.
        /// </summary>
        /// <remarks>
        /// 404 for a key the listener does not have; 409 where the listener
        /// has a key valid now and would have none afterwards - see
        /// <see cref="CertificateStore.TrySetServerKeyWindow"/>.
        /// </remarks>
        private Task<HTTPResponse> PatchServerKey(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Edit(NodeResources.Certificates), true, out var user, out var refused))
                return Task.FromResult(refused);

            if (!TryListener(Request, out var listener, out var wrong))
                return Task.FromResult(wrong);

            var name  = Request.ParsedURLParameters.Length > 1 ? Request.ParsedURLParameters[1] : "";
            var keys  = Node.Certificates.ServerKeys(listener);
            var found = KeyPin.TryParse(name, out var keyPin)
                            ? keys.FirstOrDefault(key => key.KeyPin == keyPin)
                            : keys.FirstOrDefault(key => String.Equals(key.Id, name, StringComparison.OrdinalIgnoreCase));

            if (found is null)
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.NotFound,
                                                 $"The listener '{listener}' has no server key '{name}'."));

            if (!TryParseJSONObject(Request, out var json, out var errorResponse))
                return Task.FromResult(errorResponse);

            if (!TryMoment(json, "validFrom",  out var setFrom,  out var validFrom,  out var wrongFrom))
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, wrongFrom));

            if (!TryMoment(json, "validUntil", out var setUntil, out var validUntil, out var wrongUntil))
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, wrongUntil));

            if (!Node.Certificates.TrySetServerKeyWindow(found.KeyPin, setFrom, validFrom, setUntil, validUntil,
                                                         out var key, out var refusal, out var error))
            {
                return Task.FromResult(NotChanged(Request,
                                                  refusal switch {
                                                      ServerKeyRefusal.UnknownKey  => HTTPStatusCode.NotFound,
                                                      ServerKeyRefusal.NoValidKey  => HTTPStatusCode.Conflict,
                                                      _                            => HTTPStatusCode.BadRequest
                                                  },
                                                  error,
                                                  refusal == ServerKeyRefusal.NotSaved));
            }

            Log.Notice($"'{user.Id}' made the server key '{key.Id}' of the listener '{listener}' valid {CertificateStore.WindowText(key)}.",
                       "certificates", "web");

            return Task.FromResult(
                       JSONResponse(Request, HTTPStatusCode.OK,
                                    new JObject(
                                        new JProperty("key",         ServerKeyJSON(key, StateOf(key, listener))),
                                        new JProperty("serverKeys",  ServerKeysJSON(listener))
                                    ))
                   );

        }

        #endregion

        #region (private static) TryMoment(JSON, Name, out IsSet, out Moment, out Error)

        /// <summary>
        /// A start or an end out of a request: left out, null or "" - none - or
        /// a moment in ISO 8601, with its offset or in UTC.
        /// </summary>
        private static Boolean TryMoment(JObject                           JSON,
                                         String                            Name,
                                         out Boolean                       IsSet,
                                         out DateTimeOffset?               Moment,
                                         [NotNullWhen(false)] out String?  Error)
        {

            IsSet   = JSON.TryGetValue(Name, out var token);
            Moment  = null;
            Error   = null;

            if (!IsSet || token!.Type == JTokenType.Null ||
                (token.Type == JTokenType.String && token.Value<String>()!.Trim().Length == 0))
            {
                return true;
            }

            if (token.Type is not (JTokenType.String or JTokenType.Date) ||
                ServerKey.Moment(token) is not DateTimeOffset moment)
            {
                Error = $"\"{Name}\" is a moment in ISO 8601, e.g. \"2027-01-01T00:00:00Z\", or null or \"\" for none.";
                return false;
            }

            Moment = moment.ToUniversalTime();
            return true;

        }

        #endregion

        #region (private) TryListener(Request, out Listener, out Refused)

        /// <summary>
        /// The listener the address names, or a refusal for a name that is none.
        /// </summary>
        private Boolean TryListener(HTTPRequest            Request,
                                    out CertificateUsage   Listener,
                                    out HTTPResponse       Refused)
        {

            var name  = Request.ParsedURLParameters.Length > 0 ? Request.ParsedURLParameters[0] : "";

            Refused   = null!;

            if (CertificateUsage.TryParse(name, out Listener))
                return true;

            Refused   = ErrorJSON(Request, HTTPStatusCode.BadRequest,
                                  $"'{name}' is not a listener name: a letter, then letters, digits, '-' or '_', at most {CertificateUsages.MaxLength} characters.");

            return false;

        }

        #endregion

        #region (private) ServerKeysJSON(Listener) / ServerKeyJSON(Key, State)

        /// <summary>
        /// The server keys of one listener and what it shows now, as the JSON
        /// API answers.
        /// </summary>
        private JObject ServerKeysJSON(CertificateUsage Listener)
        {

            var store     = Node.Certificates;
            var current   = store.GetCurrentAndNextKey(Listener, out var next);
            var pinned    = store.PinnedServerKeys(Listener);
            store.PresentableServerKeys(Listener, out var pastTheirEnd);
            var keeps     = Node.ListenerCertificates.KeepServingLastOn.Contains(Listener);

            // What a listener of the node shows, as it chooses; where nothing
            // asked for one yet, as it would choose - and let go of again.
            ShownCertificate? shown;

            if (Node.ListenerCertificates.Listeners.Contains(Listener))
                shown = Node.ListenerCertificates.For(Listener).Choose();

            else
            {
                using var asIf = new ListenerCertificate(store, Listener, Node.Log, KeepServingLast: keeps);
                shown = asIf.Choose();
            }

            return new JObject(
                       new JProperty("listener",          Listener.ToString()),
                       new JProperty("keepsServingLast",  keeps),
                       new JProperty("presented",         current?.KeyPin.ToHex()),
                       new JProperty("pastTheirEnd",      current is not null && pastTheirEnd),
                       new JProperty("keyPins",           new JArray(pinned.Select(key => key.KeyPin.ToHex()))),
                       new JProperty("current",           current?.KeyPin.ToHex()),
                       new JProperty("next",              next?.   KeyPin.ToHex()),
                       new JProperty("shown",             shown is null
                                                              ? null
                                                              : new JObject(
                                                                    new JProperty("id",           shown.Entry.Id),
                                                                    new JProperty("label",        shown.Entry.Label),
                                                                    new JProperty("presentedAs",  shown.PresentedAs),
                                                                    new JProperty("keptOn",       shown.IsKeptOn)
                                                                )),
                       new JProperty("keys",              new JArray(
                                                              store.ServerKeys(Listener).Select(key => ServerKeyJSON(
                                                                  key,
                                                                  StateOf(key, current)))
                                                          ))
                   );

        }

        /// <summary>
        /// What a server key is now, as the JSON API says it: "presented" - the
        /// newest key valid now, or the one past its end that is presented
        /// because none is - "valid", "ahead" - its start has not come - or
        /// "ended".
        /// </summary>
        private String StateOf(ServerKey         Key,
                               CertificateUsage  Listener)

            => StateOf(Key, Node.Certificates.PresentedServerKey(Listener));

        private String StateOf(ServerKey   Key,
                               ServerKey?  Presented)
        {

            var now = Node.Certificates.Clock.GetUtcNow();

            return Key.KeyPin == Presented?.KeyPin ? "presented"
                       : Key.IsValidAt    (now)    ? "valid"
                       : Key.HasNotBegunAt(now)    ? "ahead"
                       :                             "ended";

        }

        /// <summary>
        /// One server key as the JSON API answers: its key pin and state, its
        /// start and end, its carrier and whatever was issued for it, each as
        /// the store says it.
        /// </summary>
        private JObject ServerKeyJSON(ServerKey  Key,
                                      String     State)
        {

            var store  = Node.Certificates;
            var now    = store.Clock.GetUtcNow();

            return new JObject(
                       new JProperty("id",            Key.Id),
                       new JProperty("keyPin",        Key.KeyPin.ToHex()),
                       new JProperty("keyPinCurl",    Key.KeyPin.ToCurl()),
                       new JProperty("algorithm",     Key.Algorithm),
                       new JProperty("createdAt",     Key.CreatedAt.ToString("o")),
                       new JProperty("state",         State),
                       new JProperty("validFrom",     Key.ValidFrom?. ToString("o")),
                       new JProperty("validUntil",    Key.ValidUntil?.ToString("o")),
                       new JProperty("start",         Key.Start.ToString("o")),
                       new JProperty("noStartYet",    Key.HasNoStartYet),
                       new JProperty("carrier",       store.CarrierOf(Key)?.ToJSON(WithDiagnostics: true, now)),
                       new JProperty("issued",        new JArray(store.IssuedFor(Key).Select(entry => entry.ToJSON(WithDiagnostics: true, now))))
                   );

        }

        #endregion

    }

}
