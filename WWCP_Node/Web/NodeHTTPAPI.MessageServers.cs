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

using cloud.charging.open.protocols.WWCP.Node.Serving;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.Logins;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Web
{

    /// <summary>
    /// The part of the HTTP API of a node about a message server of it (see
    /// <see cref="MessageServer"/>): the server as the file says it and as it
    /// is, who is connected, and the logins, groups and accepted chains of
    /// whoever connects to it.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Whoever connects is written down twice, as everybody who connects to a
    /// node is: as an inbound connection - which says that it may connect, and
    /// which is switched off to shut it out -, at the routes of the
    /// connections (<see cref="RegisterConnectionRoutes"/>), and as a login,
    /// which says what it signs in with, at the routes of the logins below the
    /// root of the server (<see cref="RegisterWebSocketLoginRoutes"/>).
    /// </para>
    /// <para>
    /// The server itself is changed by PUT at its root: written to its section
    /// of the configuration file, and put into effect where that can be done
    /// while it runs - see <see cref="WWCPNode.TryUpdateMessageServer"/>. What
    /// waits for the next start, GET says (<c>state.waitingForARestart</c>).
    /// </para>
    /// </remarks>
    public partial class NodeHTTPAPI
    {

        #region (protected) RegisterMessageServerRoutes(Server, Root, Resource, LoginNoun, LogTags)

        /// <summary>
        /// The routes of the given message server below the given root - GET and
        /// PUT of the server, and the routes of its logins -, read and changed
        /// with a right to the given resource.
        /// </summary>
        /// <param name="Server">The message server - asked for whenever a request comes, so that it may be made after its routes.</param>
        /// <param name="Root">Where its routes are: "v1/configuration/ocpi-server".</param>
        /// <param name="Resource">The resource a right to the server and its logins is a right to.</param>
        /// <param name="LoginNoun">What a login is: "roaming partner".</param>
        /// <param name="LogTags">What the log says of each change of a login, beside "auth" and "web".</param>
        protected void RegisterMessageServerRoutes(Func<MessageServer>    Server,
                                                   HTTPPath               Root,
                                                   String                 Resource,
                                                   String                 LoginNoun,
                                                   IReadOnlyList<String>  LogTags)
        {

            AddHandler(Root, request => GetMessageServer(request, Server(), Resource),           HTTPMethod.GET);
            AddHandler(Root, request => PutMessageServer(request, Server(), Resource, LogTags),  HTTPMethod.PUT);

            RegisterWebSocketLoginRoutes(
                new WebSocketLoginRoutes(
                    Root,
                    () => Server().Logins,
                    () => Server().ClientTrust,
                    Resource,
                    LoginNoun,
                    LogTags
                )
            );

        }

        #endregion

        #region (protected) GetMessageServer(Request, Server, Resource)

        /// <summary>
        /// GET of a message server: the server - as the file says it, and as it
        /// is -, and who is connected now.
        /// </summary>
        /// <param name="Request">The request.</param>
        /// <param name="Server">The message server.</param>
        /// <param name="Resource">The resource a right to read it is a right to.</param>
        protected Task<HTTPResponse> GetMessageServer(HTTPRequest    Request,
                                                      MessageServer  Server,
                                                      String         Resource)
        {

            if (!TryAuthorize(Request, Permission.Read(Resource), false, out _, out var refused))
                return Task.FromResult(refused);

            return Task.FromResult(
                       JSONResponse(Request, HTTPStatusCode.OK, MessageServerJSONOf(Server))
                   );

        }

        #endregion

        #region (protected) PutMessageServer(Request, Server, Resource, LogTags)

        /// <summary>
        /// PUT of a message server: change the fields of its section given, and
        /// nothing else - answered with the whole server as it now stands,
        /// <c>state.waitingForARestart</c> among it, which is how the page finds
        /// out that the port it just changed is not the port that is listening.
        /// </summary>
        /// <param name="Request">The request.</param>
        /// <param name="Server">The message server.</param>
        /// <param name="Resource">The resource a right to change it is a right to.</param>
        /// <param name="LogTags">What the log says of the change, beside "config" and "web".</param>
        protected async Task<HTTPResponse> PutMessageServer(HTTPRequest            Request,
                                                            MessageServer          Server,
                                                            String                 Resource,
                                                            IReadOnlyList<String>  LogTags)
        {

            if (!TryAuthorize(Request, Permission.Edit(Resource), true, out var user, out var refused))
                return refused;

            if (!TryParseJSONObject(Request, out var json, out var errorResponse))
                return errorResponse;

            var change = await Node.TryUpdateMessageServer(Server, json);

            if (!change.Changed)
                return NotChanged(Request, HTTPStatusCode.BadRequest, change.Error!, change.NotSaved);

            Log.Info($"'{user.Id}' changed {Server.Name}.", [.. LogTags, "config", "web"]);

            return JSONResponse(Request, HTTPStatusCode.OK, MessageServerJSONOf(Server));

        }

        #endregion

        #region (protected virtual) MessageServerJSONOf(Server) / MessageServerStateJSON(Server, State)

        /// <summary>
        /// The given message server as GET and PUT of it answer: what <see cref="MessageServerJSON"/>
        /// says, the configuration file it is written to, and what the kind says
        /// of its state beside.
        /// </summary>
        /// <param name="Server">A message server.</param>
        protected virtual JObject MessageServerJSONOf(MessageServer Server)
        {

            var json = MessageServerJSON(Server);

            json.Add("file", Node.ConfigFile.Path);

            MessageServerStateJSON(Server, (JObject) json["state"]!);

            return json;

        }

        /// <summary>
        /// Add what a kind of node says of the state of a server to what
        /// <see cref="MessageServerJSON"/> says - a CSMS how many of the nodes
        /// below it it connects to. Nothing by default.
        /// </summary>
        /// <param name="Server">The message server.</param>
        /// <param name="State">The "state" object, to add to.</param>
        protected virtual void MessageServerStateJSON(MessageServer  Server,
                                                      JObject        State)
        { }

        #endregion

        #region (static) MessageServerJSON(Server)

        /// <summary>
        /// The given message server as GET of it says it: its section as it is
        /// saved, every field filled in - in the shape the page of OCPP's
        /// charging station server has always read -, its SSH and what is
        /// logged, the state, what may be chosen ("limits"), and who is
        /// connected; and, where it is hosted on the port of another server, the
        /// protocol of that one ("hostedOn"); where others are hosted on its
        /// port, theirs ("hosts").
        /// </summary>
        /// <param name="Server">A message server.</param>
        public static JObject MessageServerJSON(MessageServer Server)
        {

            var saved    = Server.Saved;
            var ssh      = saved.SSH     ?? new MessageServerSSH().Effective(saved.PingEvery);
            var logging  = saved.Logging ?? new MessageServerLogging().Effective();
            var node     = Server.Node;

            var json = new JObject(

                           new JProperty("protocol",                    Server.Protocol.Name),
                           new JProperty("versions",                    new JArray(Server.Protocol.Versions)),
                           new JProperty("sshSubsystem",                Server.Protocol.SshSubsystem),
                           new JProperty("section",                     Server.Setup.SectionName),
                           new JProperty("listener",                    Server.Setup.Listener),

                           new JProperty("enabled",                     saved.IsEnabled),
                           new JProperty("address",                     saved.Address?.ToString()),
                           new JProperty("port",                        (saved.TCPPort ?? Server.Setup.DefaultTCPPort).ToUInt16()),
                           new JProperty("clientAuthentication",        new JArray((saved.ClientAuthentication ?? MessageServerConfiguration.DefaultClientAuthentication).Select(way => way.ToText()))),
                           new JProperty("subprotocols",                new JArray(saved.Subprotocols ?? Server.KnownSubprotocols)),
                           new JProperty("reachableAs",                 new JArray(saved.ReachableAs  ?? [])),
                           new JProperty("minTLSVersion",               MessageServerConfiguration.TLSVersionText(saved.MinimumTLSVersion ?? MessageServerConfiguration.DefaultMinimumTLSVersion)),
                           new JProperty("checkCertificateRevocation",  saved.CheckCertificateRevocation == true),
                           new JProperty("maxConnections",              saved.MaxConnections),
                           new JProperty("pingEverySeconds",            saved.PingEvery?.TotalSeconds),
                           new JProperty("http3",                       saved.TakesHTTP3),

                           new JProperty("ssh",                         new JObject(
                               new JProperty("enabled",                 ssh.IsEnabled),
                               new JProperty("subprotocols",            ssh.Subprotocols is IReadOnlyList<String> sshSubprotocols
                                                                            ? new JArray(sshSubprotocols)
                                                                            : null),
                               new JProperty("maxMessageSize",          ssh.MaxMessageSize ?? MessageServerSSH.DefaultMaxMessageSize),
                               new JProperty("pingEverySeconds",        ssh.PingEvery?.TotalSeconds),
                               new JProperty("subsystem",               Server.Protocol.SshSubsystem),
                               new JProperty("state",                   new JObject(
                                   new JProperty("served",              Server.OverSSHServed),
                                   new JProperty("sshServer",           node.SSHEnabled),
                                   new JProperty("port",                Server.SSHPort?.ToUInt16()),
                                   new JProperty("hostKey",             node.SSHHostKey)
                               ))
                           )),

                           new JProperty("logging",                     new JObject(
                               new JProperty("connections",             logging.Connections    != false),
                               new JProperty("authentication",          logging.Authentication != false),
                               new JProperty("messages",                logging.Messages       == true),
                               new JProperty("payloads",                logging.Payloads       == true),
                               new JProperty("payloadsUntil",           logging.PayloadsUntil?.ToString("o")),
                               new JProperty("payloadsNow",             logging.PayloadsAt(node.TimeProvider.GetUtcNow())),
                               new JProperty("pings",                   logging.Pings          == true)
                           )),

                           new JProperty("state",                       new JObject(
                               new JProperty("running",                 Server.Running),
                               new JProperty("tls",                     Server.TLS),
                               new JProperty("url",                     Server.URL),
                               new JProperty("http3Port",               Server.HTTP3Port?.ToUInt16()),
                               new JProperty("http3Problem",            Server.WhyNoHTTP3),
                               new JProperty("connections",             Server.ConnectedIn.Count),
                               new JProperty("webSocketLogins",         Server.Logins.EnabledCount),
                               new JProperty("trustedChains",           Server.ClientTrust.EnabledCount),
                               new JProperty("hasCertificate",          Server.HasCertificate),
                               new JProperty("keyPin",                  Server.KeyPin?.    ToHex()),
                               new JProperty("keyPins",                 new JArray(Server.KeyPins.Select(keyPin => keyPin.ToHex()))),
                               new JProperty("nextKeyPin",              Server.NextKeyPin?.ToHex()),
                               new JProperty("ssh",                     Server.OverSSHServed),
                               new JProperty("sshPort",                 Server.SSHPort?.ToUInt16()),
                               new JProperty("waitingForARestart",      new JArray(Server.WaitingForARestart))
                           )),

                           new JProperty("limits",                      new JObject(
                               new JProperty("subprotocols",            new JArray(Server.KnownSubprotocols)),
                               new JProperty("clientAuthentication",    new JArray(WebSocketClientAuthentications.Names)),
                               new JProperty("tlsVersions",             new JArray("1.2", "1.3")),
                               new JProperty("maxConnections",          MessageServerConfiguration.MaxMaxConnections),
                               new JProperty("maxReachableAs",          MessageServerConfiguration.MaxReachableAs),
                               new JProperty("minPingEverySeconds",     MessageServerConfiguration.MinPingEverySeconds),
                               new JProperty("maxPingEverySeconds",     MessageServerConfiguration.MaxPingEverySeconds),
                               new JProperty("minMaxMessageSize",       MessageServerSSH.MinMaxMessageSize),
                               new JProperty("maxMaxMessageSize",       MessageServerSSH.MaxMaxMessageSize),
                               new JProperty("suggestedPayloadWindowSeconds", MessageServerLogging.SuggestedPayloadWindow.TotalSeconds)
                           )),

                           new JProperty("connected",                   new JArray(Server.ConnectedIn))

                       );

            if (Server.Host is InboundServer host)
                json.Add("hostedOn", host.Name);

            if (Server.Hosted is { Count: > 0 } hosted)
                json.Add("hosts", new JArray(hosted.Select(hostedServer => hostedServer.Name)));

            return json;

        }

        #endregion

    }

}
