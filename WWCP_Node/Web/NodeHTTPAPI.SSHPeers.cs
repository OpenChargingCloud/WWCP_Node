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
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.SSH;

using cloud.charging.open.protocols.WWCP.Node.Logging;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.SecureShell;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Web
{

    /// <summary>
    /// The part of the JSON API that is about the SSH peers of a node - the
    /// hosts it keeps one SSH connection to each, "ssh.peers" of its
    /// configuration file - and about those of them that are file servers for
    /// "sftp://": their pages.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A peer is changed one at a time, by its name, while the node holds its
    /// configuration: a page that sends one peer takes back nothing another
    /// page, the CSMS or the node itself changed of the others meanwhile - as
    /// PUT /api/v1/configuration/ssh with all of them would.
    /// </para>
    /// <para>
    /// The host keys a peer adopted from its SSHFP records are the node's to
    /// write: a save that does not say "sshfpHostKeyPins" keeps them, an empty
    /// list forgets them, and so does another address or port - they were the
    /// keys of the host before (white paper "SSH Host Key Fingerprints in the
    /// DNS", section 9). What a peer may be used for as a file server is its
    /// own route's, so that the page of the peers never undoes it.
    /// </para>
    /// <para>
    /// Who may read or change the SSH server may read or change the peers:
    /// both are in the "ssh" section of the configuration file. A change of
    /// the host keys or CAs a peer is held to goes into the metrological log,
    /// by whoever made it.
    /// </para>
    /// </remarks>
    public partial class NodeHTTPAPI
    {

        #region (private) RegisterSSHPeerRoutes()

        private void RegisterSSHPeerRoutes()
        {

            AddHandler(HTTPPath.Root + "v1/configuration/sshPeers",                   GetSSHPeers,              HTTPMethod.GET);
            AddHandler(HTTPPath.Root + "v1/configuration/sshPeers",                   PostSSHPeer,              HTTPMethod.POST);
            AddHandler(HTTPPath.Root + "v1/configuration/sshPeers/remove",            PostRemoveSSHPeer,        HTTPMethod.POST);
            AddHandler(HTTPPath.Root + "v1/configuration/sshPeers/fileTransfers",     PostSSHPeerFileTransfers, HTTPMethod.POST);
            AddHandler(HTTPPath.Root + "v1/configuration/sshPeers/fileTransferKeys",  PostFileTransferKey,      HTTPMethod.POST);

        }

        #endregion


        #region (private) GetSSHPeers(Request)

        /// <summary>
        /// GET /api/v1/configuration/sshPeers: the SSH peers as the file names
        /// them, each with whether its connection lasts and what the host key
        /// it showed last came to; for a file server, its logins with the key
        /// this node signs in with under each and how far it is confirmed; and
        /// the key this node signs in with at its peers.
        /// </summary>
        private Task<HTTPResponse> GetSSHPeers(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Read(NodeResources.SSH), false, out _, out var refused))
                return Task.FromResult(refused);

            return Task.FromResult(JSONResponse(Request, HTTPStatusCode.OK, SSHPeersPageJSON()));

        }

        #endregion

        #region (private) PostSSHPeer(Request)

        /// <summary>
        /// POST /api/v1/configuration/sshPeers with an entry of "ssh.peers" -
        /// {"id", "address", "port", "user", "hostKeyPins", "hostCAs",
        /// "onMismatch", "sshfp", "sshfpUpdates", "sshfpHostKeyPins"} - and
        /// "new": true for a peer that is not there yet: the peer of that name
        /// as it shall be, saved and in effect at once. What it may be used
        /// for as a file server stays as it is.
        /// </summary>
        private async Task<HTTPResponse> PostSSHPeer(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Edit(NodeResources.SSH), true, out var user, out var refused))
                return refused;

            if (!TryParseJSONObject(Request, out var json, out var errorResponse))
                return errorResponse;

            var id     = TextOf(json, "id");
            var isNew  = json["new"] is JValue { Type: JTokenType.Boolean } asked && asked.Value<Boolean>();

            if (id is null)
                return NotChanged(Request, HTTPStatusCode.BadRequest, "A peer has a name: \"id\".", false);

            var entry  = (JObject) json.DeepClone();

            entry.Remove("new");
            entry.Remove("fileTransfers");

            var                    refusal  = default(String);
            var                    status   = HTTPStatusCode.BadRequest;
            SSHPeerConfiguration?  was      = null;

            var change = await Node.TryUpdateSSHPeers(peers => {

                var index = IndexOfPeer(peers, id);

                if (isNew && index >= 0)
                {
                    refusal = $"There is an SSH peer '{peers[index].Id}' already.";
                    status  = HTTPStatusCode.Conflict;
                    return null;
                }

                if (!isNew && index < 0)
                {
                    refusal = $"There is no SSH peer '{id}'.";
                    status  = HTTPStatusCode.NotFound;
                    return null;
                }

                var list = peers.Select(peer => (JToken) peer.ToJSON()).ToList();

                if (index < 0)
                    list.Add(entry);

                else
                {

                    was = peers[index];

                    if (was.FileTransfers is not null)
                        entry["fileTransfers"] = was.FileTransfers.ToJSON();

                    // Another host is another server: the keys it adopted from
                    // SSHFP records were the keys of the one before.
                    if (entry["sshfpHostKeyPins"] is null &&
                        was.Trust.AdoptedPins.Count > 0 &&
                        !SameHostAndPort(was, entry))
                    {
                        entry["sshfpHostKeyPins"] = new JArray();
                    }

                    list[index] = entry;

                }

                return new JArray(list);

            });

            if (!change.IsChanged)
                return NotChanged(Request,
                                  change.Withdrawn ? status : HTTPStatusCode.BadRequest,
                                  refusal ?? change.Error ?? "The SSH peer was not changed.",
                                  change.NotSaved);

            var now = Node.ConfiguredSSHPeers.FirstOrDefault(peer => String.Equals(peer.Id, id, StringComparison.OrdinalIgnoreCase));

            Log.Notice($"'{user.Id}' {(was is null ? "added" : "changed")} the SSH peer '{id}'" +
                       (now is not null ? $" ({now.Address.Trimmed}, port {now.Port})." : "."),
                       "ssh", "peers", "web", "security");

            if (now is not null &&
                WWCPNode.SSHPinsChange(was?.Trust, now.Trust) is String pinsChanged)
            {
                Log.Metrological(LogLevel.Notice,
                                 $"The SSH peer '{now.Id}' ({now.Address.Trimmed}) is {pinsChanged}{ChangeOrigin.By(ChangeOrigin.Web(user.Id.ToString()))}.",
                                 Node.Kind.Tag, "ssh", "peers", "config", "security");
            }

            return Answer(Request, change.Notice);

        }

        #endregion

        #region (private) PostRemoveSSHPeer(Request)

        /// <summary>
        /// POST /api/v1/configuration/sshPeers/remove with {"id"}: the peer
        /// taken out of the file, its connection closed for everything that
        /// shared it - and, where it was a file server, the keys this node
        /// signed in with there deleted.
        /// </summary>
        private async Task<HTTPResponse> PostRemoveSSHPeer(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Edit(NodeResources.SSH), true, out var user, out var refused))
                return refused;

            if (!TryParseJSONObject(Request, out var json, out var errorResponse))
                return errorResponse;

            if (TextOf(json, "id") is not String id)
                return NotChanged(Request, HTTPStatusCode.BadRequest, "Say which peer: \"id\".", false);

            var refusal = default(String);

            var change = await Node.TryUpdateSSHPeers(peers => {

                var index = IndexOfPeer(peers, id);

                if (index < 0)
                {
                    refusal = $"There is no SSH peer '{id}'.";
                    return null;
                }

                return new JArray(peers.Where((peer, at) => at != index).Select(peer => peer.ToJSON()));

            });

            if (!change.IsChanged)
                return NotChanged(Request,
                                  change.Withdrawn ? HTTPStatusCode.NotFound : HTTPStatusCode.BadRequest,
                                  refusal ?? change.Error ?? "The SSH peer was not taken out.",
                                  change.NotSaved);

            Log.Notice($"'{user.Id}' took out the SSH peer '{id}'.", "ssh", "peers", "web", "security");

            return Answer(Request, change.Notice);

        }

        #endregion

        #region (private) PostSSHPeerFileTransfers(Request)

        /// <summary>
        /// POST /api/v1/configuration/sshPeers/fileTransfers with {"id",
        /// "fileTransfers"}: what the peer may be used for as a file server -
        /// {"directions", "users", "uploadPaths", "downloadPaths",
        /// "connection"} - or null, and it is none. Everything else of the
        /// peer stays as it is. A key is made at once for every login there
        /// is none for, to be entered at the file server.
        /// </summary>
        private async Task<HTTPResponse> PostSSHPeerFileTransfers(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Edit(NodeResources.SSH), true, out var user, out var refused))
                return refused;

            if (!TryParseJSONObject(Request, out var json, out var errorResponse))
                return errorResponse;

            if (TextOf(json, "id") is not String id)
                return NotChanged(Request, HTTPStatusCode.BadRequest, "Say which peer: \"id\".", false);

            var said = json["fileTransfers"];

            if (said is not null && said.Type != JTokenType.Null && said is not JObject)
                return NotChanged(Request, HTTPStatusCode.BadRequest, "\"fileTransfers\" is an object, or null for a peer that is no file server.", false);

            var asFileServer = said as JObject;
            var refusal      = default(String);
            var wasOne       = false;

            var change = await Node.TryUpdateSSHPeers(peers => {

                var index = IndexOfPeer(peers, id);

                if (index < 0)
                {
                    refusal = $"There is no SSH peer '{id}'.";
                    return null;
                }

                wasOne = peers[index].FileTransfers is not null;

                var list  = peers.Select(peer => peer.ToJSON()).ToList();
                var entry = list[index];

                if (asFileServer is null)
                    entry.Remove("fileTransfers");
                else
                    entry["fileTransfers"] = asFileServer.DeepClone();

                return new JArray(list);

            });

            if (!change.IsChanged)
                return NotChanged(Request,
                                  change.Withdrawn ? HTTPStatusCode.NotFound : HTTPStatusCode.BadRequest,
                                  refusal ?? change.Error ?? "The file server was not changed.",
                                  change.NotSaved);

            Log.Notice(asFileServer is null
                           ? $"'{user.Id}' said that the SSH peer '{id}' is no file server{(wasOne ? " any more" : "")}."
                           : $"'{user.Id}' {(wasOne ? "changed what the file server" : "made the SSH peer")} '{id}' {(wasOne ? "may be used for" : "a file server")}.",
                       "ssh", "peers", "sftp", "filetransfer", "web", "security");

            // Made now, so that the page can show what to enter there.
            if (asFileServer is not null)
                foreach (var login in Node.FileTransferLogins(id))
                    _ = Node.FileTransferPublicKey(id, login);

            return Answer(Request, change.Notice);

        }

        #endregion

        #region (private) PostFileTransferKey(Request)

        /// <summary>
        /// POST /api/v1/configuration/sshPeers/fileTransferKeys with {"id",
        /// "login", "action", "publicKey"}: for the key this node signs in with
        /// under that login at that file server, "make" it where there is none,
        /// "confirm" that the file server holds the key the page showed - the
        /// key, or the next key of a rotation - or "rotate" it: a next key, used
        /// once it is confirmed in turn, while the one confirmed stays in use.
        /// </summary>
        private Task<HTTPResponse> PostFileTransferKey(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Edit(NodeResources.SSH), true, out var user, out var refused))
                return Task.FromResult(refused);

            if (!TryParseJSONObject(Request, out var json, out var errorResponse))
                return Task.FromResult(errorResponse);

            var id      = TextOf(json, "id");
            var said    = TextOf(json, "login");
            var action  = TextOf(json, "action");

            if (id is null || said is null)
                return Task.FromResult(NotChanged(Request, HTTPStatusCode.BadRequest, "Say which file server and which login: \"id\" and \"login\".", false));

            if (User_Id.TryParse(said) is not User_Id login || !Node.FileTransferLogins(id).Contains(login))
                return Task.FromResult(NotChanged(Request,
                                                  HTTPStatusCode.NotFound,
                                                  Node.FileTransferLogins(id).Count == 0
                                                      ? $"There is no file server '{id}'."
                                                      : $"'{said}' is no login of the file server '{id}'.",
                                                  false));

            switch (action)
            {

                case "make":
                    if (Node.FileTransferPublicKey(id, login) is null)
                        return Task.FromResult(NotChanged(Request, HTTPStatusCode.BadRequest, $"No key could be made for '{login}' at the file server '{id}': the log says why.", true));
                    break;

                case "confirm":
                    if (Node.ConfirmFileTransferKey(id, login, TextOf(json, "publicKey")) is String notConfirmed)
                        return Task.FromResult(NotChanged(Request, HTTPStatusCode.BadRequest, Sentence(notConfirmed), false));
                    Log.Notice($"'{user.Id}' confirmed that the file server '{id}' holds the key for '{login}'.", "ssh", "sftp", "filetransfer", "web", "security");
                    break;

                case "rotate":
                    if (Node.RotateFileTransferKey(id, login, out var notRotated) is null)
                        return Task.FromResult(NotChanged(Request, HTTPStatusCode.BadRequest, Sentence(notRotated ?? "no new key could be made"), false));
                    Log.Notice($"'{user.Id}' asked for a new key for '{login}' at the file server '{id}'.", "ssh", "sftp", "filetransfer", "web", "security");
                    break;

                default:
                    return Task.FromResult(NotChanged(Request, HTTPStatusCode.BadRequest, "\"action\" is \"make\", \"confirm\" or \"rotate\".", false));

            }

            return Task.FromResult(Answer(Request, null));

        }

        #endregion


        #region (private) SSHPeersPageJSON()

        /// <summary>
        /// The peers as their pages show them.
        /// </summary>
        private JObject SSHPeersPageJSON()
        {

            var running = new Dictionary<String, JObject>(StringComparer.OrdinalIgnoreCase);

            foreach (var peer in Node.SSHPeersJSON().OfType<JObject>())
                if (TextOf(peer, "id") is String id)
                    running.TryAdd(id, peer);

            var peers = Node.ConfiguredSSHPeers;

            return new JObject(

                       new JProperty("peers",            new JArray(peers.Select(peer => {

                                                             var json = peer.ToJSON();
                                                             var now  = running.GetValueOrDefault(peer.Id);

                                                             json["port"]              = peer.Port.ToUInt16();
                                                             json["inUse"]             = now is not null;
                                                             json["connected"]         = now?["connected"] is JValue { Type: JTokenType.Boolean } connected && connected.Value<Boolean>();
                                                             json["hostKeyJudgement"]  = now?["hostKeyJudgement"] is JObject judgement ? judgement.DeepClone() : JValue.CreateNull();

                                                             if (peer.FileTransfers is not null)
                                                                 json["fileServer"] = FileServerJSON(peer);

                                                             return json;

                                                         }))),

                       // Shown where there is a peer to enter it at: made at the
                       // first need, which a peer is.
                       new JProperty("clientPublicKey",  peers.Count > 0 ? Node.SSHPeerClientPublicKey : null),
                       new JProperty("defaultUser",      Node.FileTransferIdentity),
                       new JProperty("maxPeers",         SSHPeerConfiguration.MaxPeers),
                       new JProperty("file",             Node.ConfigFile.Path)

                   );

        }

        #endregion

        #region (private) FileServerJSON(Peer)

        /// <summary>
        /// A peer as a file server: why it is none a node may hold, or its
        /// logins, each with the key this node signs in with there - read,
        /// never made - and how far it is confirmed.
        /// </summary>
        private JObject FileServerJSON(SSHPeerConfiguration Peer)
        {

            var problem = new SSHFileServer(Peer.Id, Peer.Address.Trimmed, Peer.User, Peer.Trust, Peer.FileTransfers!).Problem;

            return new JObject(
                       new JProperty("problem",  problem),
                       new JProperty("logins",   new JArray(
                                                     problem is not null
                                                         ? []
                                                         : Node.FileTransferLogins(Peer.Id).Select(login => {

                                                               var key   = Node.FileTransferPublicKeyIfMade(Peer.Id, login);
                                                               var next  = Node.FileTransferPendingPublicKey(Peer.Id, login);

                                                               return new JObject(
                                                                          new JProperty("login",            login.ToString()),
                                                                          new JProperty("publicKey",        key),
                                                                          new JProperty("fingerprint",      FingerprintOf(key)),
                                                                          new JProperty("state",            key is null ? "None" : Node.FileTransferKeyState(Peer.Id, login)),
                                                                          new JProperty("nextPublicKey",    next),
                                                                          new JProperty("nextFingerprint",  FingerprintOf(next))
                                                                      );

                                                           })
                                                 ))
                   );

        }

        #endregion

        #region (private) Answer(Request, Notice)

        /// <summary>
        /// The peers as they are now, with what else there is to say of the change.
        /// </summary>
        private HTTPResponse Answer(HTTPRequest Request, String? Notice)
        {

            var answer = SSHPeersPageJSON();

            if (Notice is not null)
                answer.Add("notice", Notice);

            return JSONResponse(Request, HTTPStatusCode.OK, answer);

        }

        #endregion

        #region (private static) IndexOfPeer / SameHostAndPort / TextOf / FingerprintOf / Sentence

        private static Int32 IndexOfPeer(IReadOnlyList<SSHPeerConfiguration> Peers, String Id)
        {

            for (var index = 0; index < Peers.Count; index++)
                if (String.Equals(Peers[index].Id, Id, StringComparison.OrdinalIgnoreCase))
                    return index;

            return -1;

        }

        /// <summary>
        /// Whether the entry sent names the host and port of the peer it was.
        /// Where it says neither in a way that can be read, it is refused when
        /// it is read anyway.
        /// </summary>
        private static Boolean SameHostAndPort(SSHPeerConfiguration Was, JObject Entry)
        {

            var port = Entry["port"] is JValue { Type: JTokenType.Integer } said
                           ? said.Value<Int32>()
                           : NTSServerSSH.DefaultPort.ToUInt16();

            return TextOf(Entry, "address") is String address    &&
                   DomainName.TryParse(address.Trim(), out var host, out _) &&
                   host is not null                                &&
                   host.Equals(Was.Address)                        &&
                   port == Was.Port.ToUInt16();

        }

        /// <summary>
        /// A text of the JSON that is not empty, or null.
        /// </summary>
        private static String? TextOf(JObject JSON, String Key)

            => JSON[Key] is JValue { Type: JTokenType.String } value &&
               value.Value<String>() is String text &&
               text.Trim().Length > 0
                   ? text.Trim()
                   : null;

        private static String? FingerprintOf(String? PublicKey)

            => PublicKey is not null &&
               SshPublicKey.TryParse(PublicKey, out var parsed) &&
               parsed is not null
                   ? SshFingerprint.Sha256(parsed.Blob)
                   : null;

        /// <summary>
        /// A reason the node gives in lower case, as a sentence of its own.
        /// </summary>
        private static String Sentence(String Reason)

            => Reason.Length == 0
                   ? Reason
                   : Char.ToUpperInvariant(Reason[0]) + Reason[1..] + (Reason.EndsWith('.') ? "" : ".");

        #endregion

    }

}
