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

using org.GraphDefined.Vanaheimr.CLI;
using org.GraphDefined.Vanaheimr.Illias;

using cloud.charging.open.protocols.WWCP.Node.Web;
using cloud.charging.open.protocols.WWCP.Node.Logins;
using cloud.charging.open.protocols.WWCP.Node.Connections;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.CommandLine
{

    /// <summary>
    /// The peers of a node at its command line, and what each may do (section
    /// 3.6 of Node-Connections-Concept.md).
    /// </summary>
    /// <remarks>
    /// "peers list"; "peers rights csms-02" says what a peer may do;
    /// "peers rights csms-02 readOnly" gives it a rights profile of peers by
    /// its name, "peers rights csms-02 preset" the preset of its role again,
    /// and "peers rights csms-02 own GetVariables,*:read StatusNotification"
    /// lists of its own - what it may ask, then what it is sent, each
    /// separated by commas, "-" for nothing. At the right of the Connections
    /// page: reading the connections to list, changing them to give rights.
    /// </remarks>
    /// <param name="CLI">The command line of the node.</param>
    public class PeersCommand(NodeCLI CLI) : ACLICommand<NodeCLI>(CLI),
                                             ICLICommand
    {

        #region Data

        /// <summary>
        /// The name this is typed as: "peers".
        /// </summary>
        public static readonly String CommandName = nameof(PeersCommand)[..^7].ToLowerFirstChar();

        private static readonly String[] Subcommands  = [ "list", "rights" ];
        private static readonly String[] RightsWords  = [ "preset", "own" ];

        #endregion

        #region Suggest(Arguments)

        public override IEnumerable<SuggestionResponse> Suggest(String[] Arguments)
        {

            if (Arguments.Length == 1)
            {

                if (CommandName.Equals(Arguments[0], StringComparison.CurrentCultureIgnoreCase))
                    return [ SuggestionResponse.CommandHelp(Help()) ];

                if (CommandName.StartsWith(Arguments[0], StringComparison.CurrentCultureIgnoreCase))
                    return [ SuggestionResponse.CommandCompleted(CommandName) ];

                return [];

            }

            if (!CommandName.Equals(Arguments[0], StringComparison.CurrentCultureIgnoreCase) ||
                cli.Node.Connections is null)
                return [];

            var before  = String.Join(" ", Arguments[..^1]);

            var offered = Arguments.Length switch {

                              2 => Subcommands,

                              3 when Arguments[1] == "rights"
                                => cli.Node.Connections.Peers.Select(peer => peer.Id).ToArray(),

                              4 when Arguments[1] == "rights" && cli.Node.Connections.Peers.FirstOrDefault(peer => peer.Id == Arguments[2]) is PeerEntry peer
                                => [ .. RightsWords,
                                     RightsProfile.FullId,
                                     .. cli.Node.Connections.PeerRightsProfiles.Where (profile => profile.Protocol == cli.Node.Connections.UseOf(peer)).
                                                                                Select(profile => profile.Id) ],

                              _ => []

                          };

            return offered.Where (word => word.StartsWith(Arguments[^1], StringComparison.OrdinalIgnoreCase)).
                           Select(word => word.Equals(Arguments[^1], StringComparison.OrdinalIgnoreCase)
                                              ? SuggestionResponse.ParameterCompleted($"{before} {word}")
                                              : SuggestionResponse.ParameterPrefix   ($"{before} {word}"));

        }

        #endregion

        #region Execute(Arguments, CancellationToken)

        public override Task<String[]> Execute(String[]           Arguments,
                                               CancellationToken  CancellationToken)
        {

            if (Arguments.Length < 2)
                return Task.FromResult<String[]>([ $"Usage: {Help()}" ]);

            if (cli.Node.Connections is null)
                return Task.FromResult<String[]>([ $"This {cli.Node.Kind.Name} keeps no connections." ]);

            switch (Arguments[1].ToLowerInvariant())
            {

                case "list":
                    {

                        if (!cli.MayDo(Permission.Read(cli.Node.ConnectionsResource), CommandName, out var refused))
                            return Task.FromResult<String[]>([ refused ]);

                        return Task.FromResult(List());

                    }

                case "rights":
                    {

                        if (Arguments.Length < 3 || Arguments.Length > 6)
                            return Task.FromResult<String[]>([ $"Usage: {Help()}" ]);

                        if (cli.Node.Connections.Peers.FirstOrDefault(peer => peer.Id == Arguments[2]) is not PeerEntry peer)
                            return Task.FromResult<String[]>([ $"There is no peer '{Arguments[2]}' here." ]);

                        if (Arguments.Length == 3)
                        {

                            if (!cli.MayDo(Permission.Read(cli.Node.ConnectionsResource), CommandName, out var mayNotRead))
                                return Task.FromResult<String[]>([ mayNotRead ]);

                            return Task.FromResult(RightsOf(peer));

                        }

                        if (!cli.MayDo(Permission.Edit(cli.Node.ConnectionsResource), CommandName, out var refused))
                            return Task.FromResult<String[]>([ refused ]);

                        JToken rights;

                        switch (Arguments[3])
                        {

                            case "preset":
                                if (Arguments.Length != 4)
                                    return Task.FromResult<String[]>([ $"Usage: {Help()}" ]);
                                rights = JValue.CreateNull();
                                break;

                            case "own":
                                if (Arguments.Length != 6)
                                    return Task.FromResult<String[]>([ $"Usage: {Help()}" ]);
                                rights = new JObject(
                                             new JProperty("inbound",   new JArray(ListOf(Arguments[4]))),
                                             new JProperty("outbound",  new JArray(ListOf(Arguments[5])))
                                         );
                                break;

                            default:
                                if (Arguments.Length != 4)
                                    return Task.FromResult<String[]>([ $"Usage: {Help()}" ]);
                                rights = new JValue(Arguments[3]);
                                break;

                        }

                        if (!cli.Node.Connections.TryUpdatePeer(peer.Id, null, null, null, null, rights, out var error))
                            return Task.FromResult<String[]>([ error ]);

                        cli.Node.Log.Notice($"{cli.Caller.Asker} gave peer '{peer.Id}' the rights {rights.ToString(Newtonsoft.Json.Formatting.None)} at the command line.",
                                            cli.Caller.Tags("connections", "peers", "rights"));

                        return Task.FromResult(RightsOf(cli.Node.Connections.Peers.First(changed => changed.Id == peer.Id)));

                    }

                default:
                    return Task.FromResult<String[]>([ $"'{Arguments[1]}' is no subcommand of {CommandName}; there are {String.Join(", ", Subcommands)}." ]);

            }

        }

        #endregion

        #region Help()

        public override String Help()

            => $"{CommandName} list | rights <id> [<profile> | preset | own <inbound> <outbound>] - the peers, and what each may ask and is sent: " +
                "a rights profile of peers by its name, the preset of its role, or lists of its own, separated by commas, \"-\" for nothing";

        #endregion


        #region (private) List()

        private String[] List()
        {

            var lines = cli.Node.Connections.Peers.
                            Select(peer => $"{peer.Id}  {peer.Role}  {cli.Node.Connections.UseOf(peer)}  rights: {cli.Node.PeerProfileOf(peer).Id}  {peer.Description.FirstText()}").
                            ToArray();

            return lines.Length > 0
                       ? lines
                       : [ $"This {cli.Node.Kind.Name} has no peers." ];

        }

        #endregion

        #region (private) RightsOf(Peer)

        private String[] RightsOf(PeerEntry Peer)
        {

            var effective = cli.Node.EffectiveRightsJSON(Peer);

            static String Said(JToken? List)
                => List is JArray { Count: > 0 } array ? String.Join(", ", array.Values<String>()) : "nothing";

            var lines = new List<String> {
                            $"Peer '{Peer.Id}', {Peer.Role.WithArticle()}: {(Peer.Role == PeerRole.Primary ? "the primary, with every right" : Peer.Rights?.ToString() ?? "the preset of its role")}.",
                            $"    held to:       {effective.Value<String>("profile")}",
                            $"    may ask:       {Said(effective["inbound"])}",
                            $"    is sent:       {Said(effective["outbound"])}"
                        };

            if (effective["primaryOnly"] is JArray { Count: > 0 } primaryOnly)
                lines.Add($"    but not, being no primary: {String.Join(", ", primaryOnly.Values<String>())}");

            return [.. lines];

        }

        #endregion

        #region (private static) ListOf(Text)

        private static IEnumerable<String> ListOf(String Text)

            => Text == "-"
                   ? []
                   : Text.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        #endregion

    }

}
