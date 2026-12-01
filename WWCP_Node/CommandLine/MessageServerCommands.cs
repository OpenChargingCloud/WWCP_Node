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

using org.GraphDefined.Vanaheimr.CLI;
using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

using cloud.charging.open.protocols.WWCP.Node.Web;
using cloud.charging.open.protocols.WWCP.Node.Logins;
using cloud.charging.open.protocols.WWCP.Node.Serving;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.CommandLine
{

    /// <summary>
    /// The command of a message server (see <see cref="MessageServer"/>): where
    /// its WebSocket server is, and everybody who connects to it - the
    /// connection, what they sign in with, and whether they are connected.
    /// </summary>
    /// <param name="CLI">The command line.</param>
    /// <param name="Name">What the command is typed as: "partners".</param>
    /// <param name="Server">The message server - asked for whenever the command is run.</param>
    /// <param name="Resource">The resource a right to read the server is a right to.</param>
    public class MessageServerCommand(NodeCLI              CLI,
                                      String               Name,
                                      Func<MessageServer>  Server,
                                      String               Resource) : ACLICommand<NodeCLI>(CLI),
                                                                       ICLICommand
    {

        #region Properties

        /// <summary>
        /// What the command is typed as.
        /// </summary>
        public String  Name        { get; } = Name;

        /// <summary>
        /// The resource a right to read the server is a right to.
        /// </summary>
        public String  Resource    { get; } = Resource;

        #endregion


        #region Suggest(Arguments)

        /// <inheritdoc/>
        public override IEnumerable<SuggestionResponse> Suggest(String[] Arguments)

            => Arguments.Length == 1 && Name.StartsWith(Arguments[0], StringComparison.OrdinalIgnoreCase)
                   ? [ SuggestionResponse.CommandCompleted(Name) ]
                   : [];

        #endregion

        #region Execute(Arguments, CancellationToken)

        /// <inheritdoc/>
        public override Task<String[]> Execute(String[]           Arguments,
                                               CancellationToken  CancellationToken)
        {

            if (!cli.MayDo(Permission.Read(Resource), Name, out var refused))
                return Task.FromResult<String[]>([ refused ]);

            var server     = Server();
            var node       = cli.Node;
            var protocol   = server.Protocol.Name;
            var settings   = server.Settings;
            var connected  = server.ConnectedIn.ToHashSet(StringComparer.Ordinal);
            var lines      = new List<String>();

            lines.Add(settings.IsEnabled
                          ? server.Running
                                ? $"The WebSocket server of {protocol} listens at port {settings.TCPPort?.ToUInt16()}{(server.TLS ? ", with TLS" : ", without TLS")}."
                                : $"The WebSocket server of {protocol} is switched on at port {settings.TCPPort?.ToUInt16()}, and does not listen."
                          : $"The WebSocket server of {protocol} is switched off.");

            lines.Add(server.OverSSHServed
                          ? $"{protocol} is served over SSH, at port {server.SSHPort?.ToUInt16()}."
                          : $"{protocol} is not served over SSH.");

            var entries = node.Connections.Connections.
                              Where  (entry => entry.Inbound && server.Serves(entry)).
                              OrderBy(entry => entry.InboundName, StringComparer.Ordinal).
                              ToArray();

            var named   = entries.Select(entry => entry.InboundName).OfType<String>().ToHashSet(StringComparer.Ordinal);

            if (entries.Length == 0)
                lines.Add($"No {server.Setup.LoginNoun} that connects is written down: none may connect.");

            foreach (var entry in entries)
            {

                var name = entry.InboundName ?? "?";

                lines.Add($"{name}  {entry.ConnectionType}  {(entry.AutoConnect ? "on" : "off")}  {(connected.Contains(name) ? "connected" : "not connected")}  " +
                          $"{entry.URL}  {entry.Description.FirstText()}");

                if (User_Id.TryParse(name) is User_Id login && server.Logins.TryGet(login, out var signsIn))
                    lines.Add($"  signs in with {String.Join(", ", WaysIn(signsIn))}, in the group '{signsIn.GroupId}'{(signsIn.Enabled ? "" : ", switched off")}" +
                              // What it may do once it is in, where it is not everything.
                              (LoginRights.ProfileOf(signsIn.Rights, server.Use) is var profile && profile != RightsProfile.FullId
                                   ? $", with the rights '{profile}'"
                                   : "") +
                              (signsIn.Protocols is not null
                                   ? $", over {LoginProtocols.AsText(signsIn.Protocols)} only"
                                   : ""));

                else
                    lines.Add("  has no login: it cannot sign in.");

            }

            // A login without a connection signs in and is let go of.
            foreach (var login in server.Logins.Logins.Where(login => !named.Contains(login.Login.ToString())).OrderBy(login => login.Login))
                lines.Add($"{login.Login}  has a login and no connection: it is let go of when it connects.");

            foreach (var entry in node.Connections.Connections.
                                       Where  (entry => !entry.Inbound && server.Serves(entry)).
                                       OrderBy(entry => entry.URL.ToString(), StringComparer.Ordinal))
                lines.Add($"this {node.NodeNoun} connects to {entry.URL}  {entry.ConnectionType}  {(entry.AutoConnect ? "on" : "off")}  {entry.Description.FirstText()}");

            return Task.FromResult<String[]>([ .. lines ]);

        }

        #endregion

        #region Help()

        /// <inheritdoc/>
        public override String Help()
            => $"{Name} - who connects to this {cli.Node.NodeNoun} over {Server().Protocol.Name} over a WebSocket or SSH, what they sign in with, and whether they are connected";

        #endregion


        #region (private static) WaysIn(Login)

        private static IEnumerable<String> WaysIn(WebSocketLogin Login)
        {

            var ways = new List<String>();

            if (Login.HasPassword)
                ways.Add("a password");

            if (Login.HasTOTP)
                ways.Add("TOTP");

            if (Login.HasSSHKey)
                ways.Add($"{Login.Keys.Count} SSH key(s)");

            if (Login.HasKeyPin)
                ways.Add($"{Login.Pins.Count} key pin(s)");

            return ways.Count > 0 ? ways : [ "nothing yet" ];

        }

        #endregion

    }


    /// <summary>
    /// The SSH keys whoever connects to a message server signs in to its
    /// protocol over SSH with.
    /// </summary>
    public class MessageServerKeysCommand : LoginKeysCommand
    {

        #region Data

        private readonly Func<MessageServer>  server;

        #endregion

        #region Constructor(s)

        /// <summary>
        /// The keys of the given message server, typed as the given name, at the given resource.
        /// </summary>
        /// <param name="CLI">The command line.</param>
        /// <param name="Name">What the command is typed as: "partnerKeys".</param>
        /// <param name="Server">The message server - asked for whenever the command is run.</param>
        /// <param name="Resource">The resource a right to the logins is a right to.</param>
        public MessageServerKeysCommand(NodeCLI              CLI,
                                        String               Name,
                                        Func<MessageServer>  Server,
                                        String               Resource)

            : base(CLI, Name, Resource)

        {
            this.server = Server;
        }

        #endregion


        /// <inheritdoc/>
        protected override WebSocketLogins        Logins      => server().Logins;

        /// <inheritdoc/>
        protected override String                 LoginNoun   => server().Setup.LoginNoun;

        /// <inheritdoc/>
        protected override String                 LoginWord   => "login";

        /// <inheritdoc/>
        protected override String                 KeysAreFor  => $"for {server().Protocol.Name} over SSH";

        /// <inheritdoc/>
        protected override IReadOnlyList<String>  LogTags     => server().Setup.LogTags;

        /// <summary>
        /// As the message server gives a login a key: refused for the name of an account.
        /// </summary>
        protected override Boolean TryAddKey(User_Id                               Login,
                                             String                                Line,
                                             String                                CreatedBy,
                                             [NotNullWhen(true)]  out UserSSHKey?  Key,
                                             [NotNullWhen(false)] out String?      Error)

            => server().TryAddSSHKey(Login, Line, null, null, null, CreatedBy, out Key, out Error, out _);

        /// <inheritdoc/>
        protected override IEnumerable<String> WhyNoLoginSignsIn()
        {

            var messageServer = server();

            if (!messageServer.OverSSHServed)
                yield return $"{messageServer.Protocol.Name} is not served over SSH: no {LoginNoun} signs in over SSH.";

            else if (!cli.Node.SSHEnabled)
                yield return $"The SSH server of this {cli.Node.NodeNoun} is off: no {LoginNoun} signs in over SSH.";

        }

    }


    /// <summary>
    /// The key pins whoever connects to a message server signs in to its
    /// WebSocket port with.
    /// </summary>
    public class MessageServerPinsCommand : LoginPinsCommand
    {

        #region Data

        private readonly Func<MessageServer>  server;

        #endregion

        #region Constructor(s)

        /// <summary>
        /// The key pins of the given message server, typed as the given name, at the given resource.
        /// </summary>
        /// <param name="CLI">The command line.</param>
        /// <param name="Name">What the command is typed as: "partnerPins".</param>
        /// <param name="Server">The message server - asked for whenever the command is run.</param>
        /// <param name="Resource">The resource a right to the logins is a right to.</param>
        public MessageServerPinsCommand(NodeCLI              CLI,
                                        String               Name,
                                        Func<MessageServer>  Server,
                                        String               Resource)

            : base(CLI, Name, Resource)

        {
            this.server = Server;
        }

        #endregion


        /// <inheritdoc/>
        protected override WebSocketLogins        Logins      => server().Logins;

        /// <inheritdoc/>
        protected override String                 LoginNoun   => server().Setup.LoginNoun;

        /// <inheritdoc/>
        protected override String                 LoginWord   => "login";

        /// <inheritdoc/>
        protected override String                 PinsAreFor  => $"on the WebSocket port of {server().Protocol.Name}";

        /// <inheritdoc/>
        protected override IReadOnlyList<String>  LogTags     => server().Setup.LogTags;

        /// <inheritdoc/>
        protected override IEnumerable<String> WhyNoLoginSignsIn()
        {

            var messageServer = server();

            if (!messageServer.Settings.IsEnabled)
                yield return $"The WebSocket server of {messageServer.Protocol.Name} is switched off: no {LoginNoun} signs in.";

            else if (messageServer.Running && !messageServer.TLS)
                yield return $"The WebSocket port of {messageServer.Protocol.Name} is not encrypted: no key pin lets a {LoginNoun} in until it is.";

        }

    }

}
