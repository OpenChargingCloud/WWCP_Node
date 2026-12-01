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
    /// The server itself is changed in its section of the configuration
    /// file, and the node started again.
    /// </para>
    /// </remarks>
    public partial class NodeHTTPAPI
    {

        #region (protected) RegisterMessageServerRoutes(Server, Root, Resource, LoginNoun, LogTags)

        /// <summary>
        /// The routes of the given message server below the given root - GET of
        /// the server, and the routes of its logins -, read and changed with a
        /// right to the given resource.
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

            AddHandler(Root, request => GetMessageServer(request, Server(), Resource), HTTPMethod.GET);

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
                       JSONResponse(Request, HTTPStatusCode.OK, MessageServerJSON(Server))
                   );

        }

        #endregion

        #region (static) MessageServerJSON(Server)

        /// <summary>
        /// The given message server as GET of it says it: the section of the file,
        /// the state, and who is connected - and, where it is hosted on the port
        /// of another server, the protocol of that one ("hostedOn"); where
        /// others are hosted on its port, theirs ("hosts").
        /// </summary>
        /// <param name="Server">A message server.</param>
        public static JObject MessageServerJSON(MessageServer Server)
        {

            var json = new JObject(
                           new JProperty("protocol",       Server.Protocol.Name),
                           new JProperty("versions",       new JArray(Server.Protocol.Versions)),
                           new JProperty("sshSubsystem",   Server.Protocol.SshSubsystem),
                           new JProperty("section",        Server.Setup.SectionName),
                           new JProperty("configuration",  Server.Settings.ToJSON()),
                           new JProperty("state",          new JObject(
                               new JProperty("running",    Server.Running),
                               new JProperty("tls",        Server.TLS),
                               new JProperty("ssh",        Server.OverSSHServed),
                               new JProperty("sshPort",    Server.SSHPort?.ToUInt16())
                           )),
                           new JProperty("connected",      new JArray(Server.ConnectedIn))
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
