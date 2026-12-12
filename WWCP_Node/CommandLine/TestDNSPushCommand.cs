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

using System.Globalization;
using System.Threading.Channels;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.CLI;
using org.GraphDefined.Vanaheimr.Illias;

using cloud.charging.open.protocols.WWCP.Node.Web;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.CommandLine
{

    /// <summary>
    /// Have the node subscribe to a probe name and say when the expected record
    /// arrives: TestDNSPush of the white paper "DNS Push in Operation", section 5.3,
    /// for a test against a zone whoever types it can change.
    /// </summary>
    /// <remarks>
    /// "testDNSPush probe.push-test.example t2", "testDNSPush probe.push-test.example t2
    /// TXT @dns-1 120": the probe name and the record expected, then a record type
    /// (TXT unless named), a name server after an "@" and the timeout in seconds (60
    /// unless named). Says Subscribed once the subscription is taken - the record is
    /// changed then -, and waits for the outcome.
    /// </remarks>
    /// <param name="CLI">The command line of the node to ask.</param>
    public class TestDNSPushCommand(NodeCLI CLI) : ACLICommand<NodeCLI>(CLI),
                                                   ICLICommand
    {

        #region Data

        public static readonly String CommandName = nameof(TestDNSPushCommand)[..^7].ToLowerFirstChar();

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

            return typed.StartsWith('@') && Arguments.Length > 3
                       ? QueryDNSCommand.Offered(cli.Node.DNSServerIds.Select(id => $"@{id}"), typed, before)
                       : [];

        }

        #endregion

        #region Execute(Arguments, CancellationToken)

        public override async Task<String[]> Execute(String[]           Arguments,
                                                     CancellationToken  CancellationToken)
        {

            if (Arguments.Length < 3)
                return [ $"Usage: {Help()}" ];

            if (!cli.MayDo(Permission.Run(NodeResources.DNS), CommandName, out var refused))
                return [ refused ];

            var rest     = Arguments.Skip(3).ToArray();
            var servers  = rest.Where(argument => argument.StartsWith('@')).ToArray();
            var numbers  = rest.Where(argument => !argument.StartsWith('@') &&  argument.All(Char.IsAsciiDigit)).ToArray();
            var types    = rest.Where(argument => !argument.StartsWith('@') && !argument.All(Char.IsAsciiDigit)).ToArray();

            if (servers.Length > 1)
                return [ $"Name one name server at most, not {String.Join(" and ", servers)}." ];

            if (types.  Length > 1)
                return [ $"Name one record type at most, not {String.Join(" and ", types)}." ];

            if (numbers.Length > 1)
                return [ $"Name one timeout at most, not {String.Join(" and ", numbers)}." ];

            TimeSpan? timeout = null;

            if (numbers.Length == 1)
            {

                if (!UInt32.TryParse(numbers[0], NumberStyles.None, CultureInfo.InvariantCulture, out var seconds) || seconds < 1 || seconds > 600)
                    return [ $"The timeout is 1 to 600 seconds, not '{numbers[0]}'." ];

                timeout = TimeSpan.FromSeconds(seconds);

            }

            Int32? server = null;

            if (servers.Length == 1)
            {

                server = cli.Node.DNSServerIndexOf(servers[0][1..]);

                if (server is null)
                {
                    var ids = cli.Node.DNSServerIds;
                    return [ ids.Count == 0
                                 ? $"This {cli.Node.Kind.Name} has no name servers."
                                 : $"'{servers[0][1..]}' is none of this {cli.Node.Kind.Name}'s name servers, which are {String.Join(", ", ids)}." ];
                }

            }

            var told      = Channel.CreateUnbounded<JObject>();
            var requestId = Random.Shared.Next(1, Int32.MaxValue);

            var started   = await cli.Node.StartDNSPushTestAsync(requestId,
                                                                 Arguments[1],
                                                                 Arguments[2],
                                                                 types.FirstOrDefault(),
                                                                 server,
                                                                 timeout,
                                                                 cli.Caller.Asker,
                                                                 notification => {
                                                                     told.Writer.TryWrite(notification);
                                                                     return Task.CompletedTask;
                                                                 });

            if (started.Value<String>("refused") is String reasonCode)
                return [ $"{reasonCode}: {started.Value<String>("error")}" ];

            var lines = new List<String> { $"Test {requestId} of {Arguments[1]} started, expecting {Arguments[2]}." };

            using var waiting = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
            waiting.CancelAfter((timeout ?? WWCPNode.DefaultDNSPushTestTimeout) + cli.Node.DNSPushTestSubscribeTime + TimeSpan.FromSeconds(30));

            try
            {
                while (true)
                {

                    var notification = await told.Reader.ReadAsync(waiting.Token);

                    lines.AddRange(Told(notification));

                    if (notification.Value<String>("stage") == "Completed")
                        break;

                }
            }
            catch (OperationCanceledException)
            {
                lines.Add("No outcome within the timeout; the test goes on - see dnsSubscriptions and the log.");
            }

            return [.. lines];

        }

        #endregion

        #region Help()

        public override String Help()

            => $"{CommandName} <name> <expect> [<record type>] [@<name server>] [<timeout s>] - subscribe to a probe name and say " +
                "when the expected record arrives (TXT and 60 s unless named): change the record once Subscribed is said";

        #endregion

        #region (static) Told(Notification)

        /// <summary>
        /// One notification of a test as lines for the console.
        /// </summary>
        public static IEnumerable<String> Told(JObject Notification)
        {

            var stage    = Notification.Value<String>("stage");
            var outcome  = Notification.Value<String>("outcome");
            var at       = Notification.Value<String>("serverId") is String serverId
                               ? $" at {serverId}" + (Notification.Value<String>("transport") is String transport ? $" over {transport}" : "")
                               : "";

            yield return stage == "Completed"
                             ? $"Completed: {outcome}{at}" +
                               (Notification.Value<String>("receivedAt") is String receivedAt ? $", received {receivedAt}" : "") +
                               (Notification.Value<String>("error")      is String error      ? $" - {error}"              : "")
                             : $"Subscribed{at}" +
                               (Notification.Value<String>("subscribedAt") is String subscribedAt ? $" at {subscribedAt}" : "") +
                               ": change the record now.";

            foreach (var record in (Notification["records"] as JArray ?? []).OfType<JObject>())
                yield return $"  {record.Value<String>("name")}  {record.Value<String>("type")}  {record.Value<Int64>("timeToLive")}  {record.Value<String>("value")}";

        }

        #endregion

    }

}
