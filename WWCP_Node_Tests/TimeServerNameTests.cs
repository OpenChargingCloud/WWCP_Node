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

using System.Net;
using System.Net.Http.Headers;
using System.Text;

using Newtonsoft.Json.Linq;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using cloud.charging.open.protocols.WWCP.Node.SecureShell;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.TestKit;
using cloud.charging.open.protocols.WWCP.Node.Web;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// A change of the time servers of the legal group, asked by the names
    /// of its servers before it is made (white paper "NTS Client
    /// Configuration", section 8): refused where the legal time would find
    /// fewer of its servers by name than its quorum while it finds enough
    /// now, made and said where it loses servers and keeps the quorum.
    /// </summary>
    [TestFixture]
    public class TimeServerNameTests
    {

        #region Data

        private const String A = "time-a.example.test";
        private const String B = "time-b.example.test";
        private const String X = "time-x.example.test";
        private const String Y = "time-y.example.test";
        private const String Z = "time-z.example.test";

        private          String          directory   = "";
        private          String          password    = "";
        private          DNSServer       nameServer  = default!;
        private readonly List<WWCPNode>  nodes       = [];

        /// <summary>
        /// The names the name server fails to find out about, as a resolver
        /// does whose own servers do not answer.
        /// </summary>
        private readonly HashSet<String> unanswered  = new (StringComparer.OrdinalIgnoreCase);

        /// <summary>
        /// Answers of a zone, and a failure for the names given.
        /// </summary>
        private sealed class FailingFor(HashSet<String>     Names,
                                        IDNSRequestHandler  Zone) : IDNSRequestHandler
        {

            public async Task<DNSResponse?> ProcessDNSRequest(DNSPacket          Request,
                                                              CancellationToken  CancellationToken = default)
            {

                var response = await Zone.ProcessDNSRequest(Request, CancellationToken);

                return response is null || !Names.Contains(Request.Questions.First().DomainName.ToString().TrimEnd('.'))
                           ? response
                           : new DNSResponse(
                                 response.Request ?? Request,
                                 response.TransactionId,
                                 response.QueryOrResponse,
                                 response.Opcode,
                                 response.AuthoritativeAnswer,
                                 response.Truncation,
                                 response.RecursionDesired,
                                 response.RecursionAvailable,
                                 DNSResponseCodes.ServerFailure,
                                 response.Questions,
                                 [],
                                 [],
                                 response.AdditionalRRs,
                                 false,
                                 response.CheckingDisabled
                             );

            }

        }

        private sealed class PageAPI(WWCPNode TheNode)
            : NodeHTTPAPI(TheNode.HTTPServer, TheNode, TheNode.ExtAPI, TheNode.Log);

        #endregion

        #region Setup / TearDown

        [SetUp]
        public async Task Setup()
        {

            directory  = Path.Combine(Path.GetTempPath(), "node-timeservernames-" + Guid.NewGuid().ToString("N")[..12]);

            Directory.CreateDirectory(directory);

            unanswered.Clear();

            // Knows A and B, and nothing else.
            nameServer = new DNSServer(
                             new FailingFor(
                                 unanswered,
                                 new AuthoritativeDNSRequestHandler(
                                     new InMemoryDNSZone().
                                         Add(new A(DomainName.Parse(A + "."), DNSQueryClasses.IN, TimeSpan.FromMinutes(5), IPv4Address.Parse("127.0.0.41"))).
                                         Add(new A(DomainName.Parse(B + "."), DNSQueryClasses.IN, TimeSpan.FromMinutes(5), IPv4Address.Parse("127.0.0.42")))
                                 )
                             ),
                             new DNSServerOptions {
                                 EnableUDPUnicast    = false,
                                 EnableUDPMulticast  = false,
                                 EnableTCPUnicast    = true,
                                 TCPUnicastSocket    = new IPSocket(IPv4Address.Localhost, IPPort.Parse(0))
                             }
                         );

            await nameServer.Start();

        }

        [TearDown]
        public async Task TearDown()
        {

            foreach (var node in nodes)
                await node.DisposeAsync();

            nodes.Clear();

            await nameServer.Stop();

            try
            {
                if (Directory.Exists(directory))
                    Directory.Delete(directory, recursive: true);
            }
            catch (Exception)
            { }

        }

        #endregion


        #region AChangeThatLeavesTheLegalTimeBelowItsQuorumByNameIsRefused()

        /// <summary>
        /// Two servers whose names resolve and a quorum of two: a change that
        /// puts one whose name does not resolve in the place of one is
        /// refused, naming it, and nothing is changed.
        /// </summary>
        [Test]
        public async Task AChangeThatLeavesTheLegalTimeBelowItsQuorumByNameIsRefused()
        {

            await using var node = Node($$"""{ "servers": [ "{{A}}", "{{B}}" ], "minServers": 2 }""");

            var loss = await node.LegalTimeServersAfterAsync(JObject.Parse($$"""{ "servers": [ "{{A}}", "{{X}}" ] }"""));

            Assert.Multiple(() => {
                Assert.That(loss.Refusal,  Does.Contain($"'{X}' would not resolve").
                                           And.Contain("1 servers of the legal time would be left whose names resolve, where its quorum is 2"));
                Assert.That(loss.Note,     Is.Null);
                Assert.That(loss.Lost,     Is.EqualTo(new[] { X }));
            });

        }

        #endregion

        #region AChangeThatKeepsTheQuorumIsMadeAndSaysWhatItLoses()

        /// <summary>
        /// A server added whose name does not resolve, beside two that do, is
        /// a note: the quorum of two is kept.
        /// </summary>
        [Test]
        public async Task AChangeThatKeepsTheQuorumIsMadeAndSaysWhatItLoses()
        {

            await using var node = Node($$"""{ "servers": [ "{{A}}", "{{B}}" ], "minServers": 2 }""");

            var loss = await node.LegalTimeServersAfterAsync(JObject.Parse($$"""{ "servers": [ "{{A}}", "{{B}}", "{{X}}" ] }"""));

            Assert.Multiple(() => {
                Assert.That(loss.Refusal,  Is.Null);
                Assert.That(loss.Note,     Does.Contain($"'{X}' of the legal time would not resolve; 2 of its servers still would, and its quorum is 2"));
                Assert.That(loss.Lost,     Is.EqualTo(new[] { X }));
            });

        }

        #endregion

        #region AQuorumRaisedBeyondTheNamesThatResolveIsRefused()

        /// <summary>
        /// The quorum alone counts as well: raised to three, where two names
        /// resolve, the legal time would have none.
        /// </summary>
        [Test]
        public async Task AQuorumRaisedBeyondTheNamesThatResolveIsRefused()
        {

            await using var node = Node($$"""{ "servers": [ "{{A}}", "{{B}}", "{{X}}" ], "minServers": 2 }""");

            var loss = await node.LegalTimeServersAfterAsync(JObject.Parse("""{ "minServers": 3 }"""));

            Assert.That(loss.Refusal, Does.Contain("2 servers of the legal time would be left whose names resolve, where its quorum is 3"));

        }

        #endregion

        #region AnAddressNeedsNoName()

        /// <summary>
        /// A server given by its address is always found: it takes the place
        /// of a name without losing anything.
        /// </summary>
        [Test]
        public async Task AnAddressNeedsNoName()
        {

            await using var node = Node($$"""{ "servers": [ "{{A}}", "{{B}}" ], "minServers": 2 }""");

            var loss = await node.LegalTimeServersAfterAsync(JObject.Parse($$"""{ "servers": [ "{{A}}", "192.0.2.7" ] }"""));

            Assert.That(loss, Is.SameAs(TimeServerNameLoss.None));

        }

        #endregion

        #region ALegalTimeThatIsBrokenNowBlocksNothing()

        /// <summary>
        /// While the legal time does not meet its quorum by name now, a change
        /// is not refused, so that a broken configuration can be repaired.
        /// </summary>
        [Test]
        public async Task ALegalTimeThatIsBrokenNowBlocksNothing()
        {

            await using var node = Node($$"""{ "servers": [ "{{X}}", "{{Y}}" ], "minServers": 2 }""");

            var loss = await node.LegalTimeServersAfterAsync(JObject.Parse($$"""{ "servers": [ "{{X}}", "{{Z}}" ] }"""));

            Assert.Multiple(() => {
                Assert.That(loss.Refusal,  Is.Null);
                Assert.That(loss.Lost,     Is.EqualTo(new[] { Z }), "a server that does not resolve now either is not lost by the change");
            });

        }

        #endregion

        #region ALegalTimeThatHoldsIsNotGivenUpForNamesWithoutAnAnswer(Change, Unanswered)

        /// <summary>
        /// The clock was checked against the two servers a moment ago, and now
        /// no name server answers for their names: they may well resolve, and
        /// a change that could leave fewer of them than the quorum is refused -
        /// also where nobody answers for the name of the new server either, and
        /// where only the quorum is raised beyond what is known.
        /// </summary>
        [TestCase($$"""{ "servers": [ "{{A}}", "{{X}}" ] }""",                      $"{A} {B}")]
        [TestCase($$"""{ "servers": [ "{{A}}", "{{X}}" ] }""",                      $"{A} {B} {X}")]
        [TestCase($$"""{ "servers": [ "{{A}}", "{{B}}", "{{X}}" ], "minServers": 3 }""",  $"{A} {B} {X}")]
        public async Task ALegalTimeThatHoldsIsNotGivenUpForNamesWithoutAnAnswer(String Change, String Unanswered)
        {

            await using var node = Node($$"""{ "servers": [ "{{A}}", "{{B}}" ], "minServers": 2 }""");

            node.LegalTime.Checked(node.TimeProvider.GetUtcNow(), TimeSpan.Zero, 2, 2, null);
            unanswered.UnionWith(Unanswered.Split(' '));

            var loss = await node.LegalTimeServersAfterAsync(JObject.Parse(Change));

            Assert.Multiple(() => {
                Assert.That(loss.Refusal,  Does.Contain("it would have no legal time").
                                           And.Contain($"no name server answers for '{A}', '{B}'"));
                Assert.That(loss.Note,     Is.Null);
            });

        }

        #endregion

        #region AChangeThatTakesNoServerAwayIsMadeWithoutAnAnswer(Change)

        /// <summary>
        /// The same moment, and changes that cannot be what costs the legal
        /// time its quorum, whatever the names resolve to: nothing about the
        /// servers, one more of them, or a lower quorum.
        /// </summary>
        [TestCase("""{ "checkEverySeconds": 600 }""")]
        [TestCase($$"""{ "servers": [ "{{B}}", "{{A}}" ] }""")]
        [TestCase($$"""{ "servers": [ "{{A}}", "{{B}}", "{{X}}" ] }""")]
        [TestCase($$"""{ "servers": [ "{{A}}", "{{B}}" ], "minServers": 1 }""")]
        [TestCase($$"""{ "servers": [ "192.0.2.7", "192.0.2.8" ] }""")]
        public async Task AChangeThatTakesNoServerAwayIsMadeWithoutAnAnswer(String Change)
        {

            await using var node = Node($$"""{ "servers": [ "{{A}}", "{{B}}" ], "minServers": 2 }""");

            node.LegalTime.Checked(node.TimeProvider.GetUtcNow(), TimeSpan.Zero, 2, 2, null);
            unanswered.UnionWith([ A, B, X ]);

            var loss = await node.LegalTimeServersAfterAsync(JObject.Parse(Change));

            Assert.That(loss.Refusal, Is.Null);

        }

        #endregion

        #region WithoutALegalTimeToLoseNamesWithoutAnAnswerBlockNothing(CheckedBefore)

        /// <summary>
        /// A node that never found a time, or whose last check is too old to
        /// count, has no legal time to lose: its time servers can be set while
        /// nobody answers for any name - before it is connected to a network,
        /// say.
        /// </summary>
        [TestCase(false)]
        [TestCase(true)]
        public async Task WithoutALegalTimeToLoseNamesWithoutAnAnswerBlockNothing(Boolean CheckedBefore)
        {

            await using var node = Node($$"""{ "servers": [ "{{A}}", "{{B}}" ], "minServers": 2 }""");

            if (CheckedBefore)
                node.LegalTime.Checked(node.TimeProvider.GetUtcNow() - node.LegalTimeMaxAge - TimeSpan.FromMinutes(1), TimeSpan.Zero, 2, 2, null);

            unanswered.UnionWith([ A, B, X, Y ]);

            var loss = await node.LegalTimeServersAfterAsync(JObject.Parse($$"""{ "servers": [ "{{X}}", "{{Y}}" ] }"""));

            Assert.Multiple(() => {
                Assert.That(loss.Refusal,  Is.Null);
                Assert.That(loss.Note,     Does.Contain($"no name server answers for '{X}', '{Y}'"));
            });

        }

        #endregion

        #region SwitchingTheLegalTimeOffIsNotAsked()

        /// <summary>
        /// A change that switches the legal group off loses nothing by name.
        /// </summary>
        [Test]
        public async Task SwitchingTheLegalTimeOffIsNotAsked()
        {

            await using var node = Node($$"""{ "servers": [ "{{A}}", "{{B}}" ], "minServers": 2 }""");

            var loss = await node.LegalTimeServersAfterAsync(JObject.Parse($$"""{ "enabled": false, "servers": [ "{{X}}", "{{Y}}" ] }"""));

            Assert.That(loss, Is.SameAs(TimeServerNameLoss.None));

        }

        #endregion

        #region ThePageIsRefusedWith409_OrToldWhatIsLost()

        /// <summary>
        /// PUT /api/v1/configuration/nts: 409 where the quorum would be lost by
        /// name, and nothing changed; 200 with "timeServersLost" where servers
        /// are lost and the quorum is kept.
        /// </summary>
        [Test]
        public async Task ThePageIsRefusedWith409_OrToldWhatIsLost()
        {

            var node        = await Started($$"""{ "servers": [ "{{A}}", "{{B}}" ], "minServers": 2 }""");
            using var http  = Client(node);

            var refused     = await Send(http, "PUT", "api/v1/configuration/nts", JObject.Parse($$"""{ "servers": [ "{{A}}", "{{X}}" ] }"""));
            var serversNow  = node.TimeSources.Sources.Select(source => source.Hostname.Trimmed).ToArray();

            var told        = await Send(http, "PUT", "api/v1/configuration/nts", JObject.Parse($$"""{ "servers": [ "{{A}}", "{{B}}", "{{X}}" ] }"""));

            Assert.Multiple(() => {

                Assert.That(refused.Status,                               Is.EqualTo(HttpStatusCode.Conflict), refused.Text);
                Assert.That(refused.JSON?["error"]?.Value<String>(),      Does.Contain($"'{X}' would not resolve"));
                Assert.That(serversNow,                                   Is.EqualTo(new[] { A, B }), "something was changed");

                Assert.That(told.Status,                                  Is.EqualTo(HttpStatusCode.OK), told.Text);
                Assert.That(told.JSON?["timeServersLost"]?.Value<String>(), Does.Contain($"'{X}' of the legal time would not resolve"));
                Assert.That(node.TimeSources.Sources.Select(source => source.Hostname.Trimmed),
                                                                          Is.EqualTo(new[] { A, B, X }));

            });

        }

        #endregion


        #region (helpers) Node(Legal) / Started(Legal) / Client(Node) / Send(...)

        private String ConfigFileWith(String Legal)
        {

            var configFile = Path.Combine(directory, WWCPConfigFile.DefaultFileName);

            File.WriteAllText(configFile, $$"""{ "nts": { "groups": { "legal": {{Legal}} } } }""");

            return configFile;

        }

        private DNSClient OurNameServer()

            => new (ManualDNSServers: [ new DNSServerConfig(IPv4Address.Localhost, nameServer.ActiveTCPUnicastSocket!.Value.Port, DNSTransport.TCP) ]);

        /// <summary>
        /// A node whose legal group is the JSON given, and whose names are
        /// those of the name server of this test.
        /// </summary>
        private WWCPNode Node(String Legal)

            => new (DNSClient:         OurNameServer(),
                    AccountsPath:      Path.Combine(directory, "accounts"),
                    ConfigFile:        new WWCPConfigFile(ConfigFileWith(Legal)),
                    CertificatesPath:  Path.Combine(directory, "certificates"),
                    LogToConsole:      false,
                    BridgeDebugLog:    false);

        private async Task<WWCPNode> Started(String Legal)
        {

            var configFile = ConfigFileWith(Legal);

            var node = await TestPorts.StartedOnFreshPorts(() => {

                           var made = new WWCPNode(HTTPPort:          TestPorts.Free(),
                                                   DNSClient:         OurNameServer(),
                                                   AccountsPath:      Path.Combine(directory, "accounts"),
                                                   ConfigFile:        new WWCPConfigFile(configFile),
                                                   CertificatesPath:  Path.Combine(directory, "certificates"),
                                                   LogToConsole:      false,
                                                   BridgeDebugLog:    false,
                                                   SSH:               new SSHSettings(OnByDefault: false));

                           _ = new PageAPI(made);

                           return made;

                       });

            nodes.Add(node);

            if (node.GeneratedPassword is String generated)
                password = generated;

            return node;

        }

        private HttpClient Client(WWCPNode Node)
        {

            var client = new HttpClient { BaseAddress = new Uri(Node.WebInterfaceURL.ToString()), Timeout = TimeSpan.FromSeconds(30) };

            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue(
                                                             "Basic",
                                                             Convert.ToBase64String(Encoding.UTF8.GetBytes($"{WWCPNode.DefaultAdminUser}:{password}"))
                                                         );

            return client;

        }

        private static async Task<(HttpStatusCode Status, JToken? JSON, String Text)> Send(HttpClient  HTTP,
                                                                                         String      Method,
                                                                                         String      Path,
                                                                                         JToken?     JSON = null)
        {

            using var request = new HttpRequestMessage(new HttpMethod(Method), Path);

            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

            if (JSON is not null)
                request.Content = new StringContent(JSON.ToString(), Encoding.UTF8, "application/json");

            using var response  = await HTTP.SendAsync(request);
            var text            = await response.Content.ReadAsStringAsync();

            JToken? json = null;

            try
            {
                json = text.Length > 0 ? JToken.Parse(text) : null;
            }
            catch (Exception)
            { }

            return (response.StatusCode, json, text);

        }

        #endregion

    }

}
