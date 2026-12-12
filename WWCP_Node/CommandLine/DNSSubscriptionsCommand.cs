/*
 * Copyright (c) 2014-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of WWCP Node <https://github.com/OpenChargingCloud/WWCP_Node>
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

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.CommandLine
{

    /// <summary>
    /// What the node holds at its name servers, which of its connections dialled
    /// through a name, and what it holds upstream for others: the inventory of the
    /// white paper "DNS Push in Operation", section 5.2, as GetDNSSubscriptions of OCPP
    /// and the DNS page have it.
    /// </summary>
    /// <remarks>
    /// "dnsSubscriptions", "dnsSubscriptions @dns-1", "dnsSubscriptions csms.example.org
    /// records": a name server after an "@" - by its id, its place counted from 1 or its
    /// address, as queryDNS takes one -, a name, and "records" for the records held.
    /// </remarks>
    /// <param name="CLI">The command line of the node to ask.</param>
    public class DNSSubscriptionsCommand(NodeCLI CLI) : ACLICommand<NodeCLI>(CLI),
                                                        ICLICommand
    {

        #region Data

        public static readonly String CommandName = nameof(DNSSubscriptionsCommand)[..^7].ToLowerFirstChar();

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

            if (!CommandName.Equals(Arguments[0], StringComparison.CurrentCultureIgnoreCase))
                return [];

            var before = String.Join(" ", Arguments[..^1]);
            var typed  = Arguments[^1];

            return typed.StartsWith('@')
                       ? QueryDNSCommand.Offered(cli.Node.DNSServerIds.Select(id => $"@{id}"), typed, before)
                       : QueryDNSCommand.Offered([ "records" ],                                typed, before);

        }

        #endregion

        #region Execute(Arguments, CancellationToken)

        public override Task<String[]> Execute(String[]           Arguments,
                                               CancellationToken  CancellationToken)
        {

            if (!cli.MayDo(Permission.Read(NodeResources.DNS), CommandName, out var refused))
                return Task.FromResult<String[]>([ refused ]);

            var rest     = Arguments.Skip(1).ToArray();
            var servers  = rest.Where(argument => argument.StartsWith('@')).ToArray();
            var records  = rest.Any  (argument => argument.Equals("records", StringComparison.OrdinalIgnoreCase));
            var names    = rest.Where(argument => !argument.StartsWith('@') && !argument.Equals("records", StringComparison.OrdinalIgnoreCase)).ToArray();

            if (servers.Length > 1)
                return Task.FromResult<String[]>([ $"Name one name server at most, not {String.Join(" and ", servers)}." ]);

            if (names.Length > 1)
                return Task.FromResult<String[]>([ $"Name one name at most, not {String.Join(" and ", names)}." ]);

            Int32? server = null;

            if (servers.Length == 1)
            {

                server = cli.Node.DNSServerIndexOf(servers[0][1..]);

                if (server is null)
                {
                    var ids = cli.Node.DNSServerIds;
                    return Task.FromResult<String[]>([ ids.Count == 0
                                                           ? $"This {cli.Node.Kind.Name} has no name servers."
                                                           : $"'{servers[0][1..]}' is none of this {cli.Node.Kind.Name}'s name servers, which are {String.Join(", ", ids)}." ]);
                }

            }

            return Task.FromResult(Listed(cli.Node.DNSSubscriptions(server, names.FirstOrDefault(), records)));

        }

        #endregion

        #region Help()

        public override String Help()

            => $"{CommandName} [@<name server>] [<name>] [records] - what this node holds at its name servers, which of its " +
                "connections dialled through a name and how they follow its changes, and what it holds upstream for others";

        #endregion

        #region (static) Listed(Result)

        /// <summary>
        /// The inventory as lines for the console.
        /// </summary>
        public static String[] Listed(JObject Result)
        {

            if (Result.Value<String>("refused") is String reasonCode)
                return [ $"{reasonCode}: {Result.Value<String>("error")}" ];

            var lines = new List<String>();

            var subscriptions = (Result["subscriptions"] as JArray ?? []).OfType<JObject>().ToArray();

            lines.Add(subscriptions.Length == 0 ? "Subscriptions: none" : "Subscriptions:");

            foreach (var subscription in subscriptions)
            {

                var details = new[] {
                                  subscription.Value<String>("serverId") is String serverId
                                      ? $"at {serverId}" + (subscription.Value<String>("transport") is String transport ? $" over {transport}" : "")
                                      : null,
                                  subscription.Value<String>("since")    is String since    ? $"since {since}"          : null,
                                  subscription.Value<Int64?>("pushes")   is Int64  pushes   ? $"{pushes} push(es)"      : null,
                                  subscription.Value<String>("lastPush") is String lastPush ? $"last {lastPush}"        : null,
                                  subscription["usedBy"] is JArray usedBy && usedBy.Count > 0
                                      ? $"used by {String.Join(", ", usedBy.Select(id => id.ToString()))}"
                                      : null
                              }.Where(detail => detail is not null);

                lines.Add($"  {subscription.Value<String>("name")} {subscription.Value<String>("type")}: {subscription.Value<String>("state")}" +
                          (details.Any() ? $", {String.Join(", ", details)}" : ""));

                foreach (var record in (subscription["records"] as JArray ?? []).OfType<JObject>())
                    lines.Add($"    {record.Value<String>("name")}  {record.Value<String>("type")}  {record.Value<Int64>("timeToLive")}  {record.Value<String>("value")}");

            }

            if (Result.Value<Int64?>("more") is Int64 more && more > 0)
                lines.Add($"  ... and {more} more, not shown");

            var connections = (Result["connections"] as JArray ?? []).OfType<JObject>().ToArray();

            lines.Add(connections.Length == 0 ? "Connections dialled by name: none" : "Connections dialled by name:");

            foreach (var connection in connections)
                lines.Add($"  {connection.Value<String>("connectionId")} ({connection.Value<String>("onDNSChange")}): " +
                          String.Join(" -> ", (connection["dialledThrough"] as JArray ?? []).Select(link => link.ToString())) +
                          (connection.Value<Boolean>("current") ? "" : ", NOT current") +
                          (connection.Value<String>("pendingMove") is String pendingMove ? $", moves at {pendingMove}" : "") +
                          (connection.Value<String>("lastMove")    is String lastMove    ? $", moved last {lastMove}"  : "") +
                          $", {connection.Value<Int64>("movesThisHour")} move(s) this hour");

            if (Result["proxied"] is JArray proxied)
            {

                lines.Add(proxied.Count == 0 ? "Held upstream for others: none" : "Held upstream for others:");

                foreach (var upstream in proxied.OfType<JObject>())
                    lines.Add($"  {upstream.Value<String>("name")} {upstream.Value<String>("type")}: {upstream.Value<String>("upstream")}, " +
                              $"{upstream.Value<Int64>("subscribers")} subscriber(s)" +
                              (upstream.Value<String>("serverId")   is String serverId   ? $", at {serverId}"           : "") +
                              (upstream.Value<String>("lastChange") is String lastChange ? $", last change {lastChange}" : ""));

            }

            return [.. lines];

        }

        #endregion

    }

}
