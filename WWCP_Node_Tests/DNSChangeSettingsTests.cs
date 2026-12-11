/*
 * Copyright (c) 2014-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of WWCP Node <https://github.com/OpenChargingCloud/WWCP_Node>
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#region Usings

using System.Net;
using System.Text;
using System.Net.Http.Headers;

using Newtonsoft.Json.Linq;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

using cloud.charging.open.protocols.WWCP.Node.Web;
using cloud.charging.open.protocols.WWCP.Node.TestKit;
using cloud.charging.open.protocols.WWCP.Node.Connections;
using cloud.charging.open.protocols.WWCP.Node.Configuration;

using ConnectionType = cloud.charging.open.protocols.WWCP.Node.Connections.ConnectionType;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// How a peer follows a pushed change of the name it is dialled by (white paper "DNS
    /// Push in Operation", section 3.1): "dnsChanges" of a peer in peers.json - its
    /// "onDNSChange", "moveSpread", "settle" and "maxMovesPerHour" -, what is refused, and
    /// how the pages of the connections read and write it.
    /// </summary>
    public class DNSChangeSettingsTests
    {

        #region (class) ANode / AnAPI

        private sealed class ANode : WWCPNode
        {

            public ANode(String   Directory,
                         IPPort?  HTTPPort = null)

                : base(HTTPPort:          HTTPPort,
                       AccountsPath:      Path.Combine(Directory, "accounts"),
                       ConfigFile:        new WWCPConfigFile(Path.Combine(Directory, WWCPConfigFile.DefaultFileName)),
                       CertificateKinds:  [],
                       LogToConsole:      false,
                       BridgeDebugLog:    false)

            {

                UseConnections(new ConnectionRules {
                                   Types                  = [ ConnectionType.CPO, ConnectionType.EMSP ],
                                   NamesTheNodeItLeadsTo  = false
                               },
                               "node@tests",
                               "peers");

            }

        }

        private sealed class AnAPI : NodeHTTPAPI
        {
            public AnAPI(WWCPNode TheNode)
                : base(TheNode.HTTPServer, TheNode, TheNode.ExtAPI, TheNode.Log)
            {
                RegisterConnectionRoutes("connections");
            }
        }

        #endregion

        #region Data

        private String  directory  = default!;
        private ANode?  node;

        #endregion

        #region SetUp / TearDown

        [SetUp]
        public void MakeADirectory()
        {
            directory = TestNodes.TemporaryDirectory("dns-changes");
            Directory.CreateDirectory(directory);
        }

        [TearDown]
        public async Task StopAndRemove()
        {

            if (node is not null)
                await node.DisposeAsync();

            node = null;

            TestNodes.Remove(directory);

        }

        #endregion


        #region TheSettings_AreReadAndWrittenAsTheySay()

        /// <summary>
        /// Nothing said is the defaults of the peer's kind, and written as nothing; what is
        /// said is read and written back as it is, a mode in any case; and what is out of
        /// range or unknown is refused, with the reason.
        /// </summary>
        [Test]
        public void TheSettings_AreReadAndWrittenAsTheySay()
        {

            Assert.That(DNSChangeSettings.TryParse(null,                   out var none,  out var error), Is.True, error);
            Assert.That(DNSChangeSettings.TryParse(JValue.CreateNull(),    out var empty, out error),     Is.True, error);
            Assert.That(DNSChangeSettings.TryParse(new JObject(),          out var blank, out error),     Is.True, error);

            var all = JObject.Parse("""{ "onDNSChange": "reconnect", "moveSpread": 0, "settle": 86400, "maxMovesPerHour": 60 }""");

            Assert.That(DNSChangeSettings.TryParse(all, out var said, out error), Is.True, error);

            Assert.Multiple(() => {

                Assert.That(none,                     Is.EqualTo(DNSChangeSettings.Defaults));
                Assert.That(empty,                    Is.EqualTo(DNSChangeSettings.Defaults));
                Assert.That(blank!.SaysAnything,      Is.False);
                Assert.That(blank.ToJSON(),           Is.Null, "nothing said is written as nothing");

                Assert.That(said,                     Is.EqualTo(new DNSChangeSettings(OnDNSChange.Reconnect, 0, 86400, 60)));
                Assert.That(said!.ToJSON()!.ToString(Newtonsoft.Json.Formatting.None),
                            Is.EqualTo("""{"onDNSChange":"Reconnect","moveSpread":0,"settle":86400,"maxMovesPerHour":60}"""));

                Assert.That(DNSChangeSettings.Defaults.ModeFor(PeerKind.CSMS),            Is.EqualTo(OnDNSChange.MoveOnRemoval));
                Assert.That(DNSChangeSettings.Defaults.ModeFor(PeerKind.EnergyManager),   Is.EqualTo(OnDNSChange.Ignore));
                Assert.That(DNSChangeSettings.Defaults.ModeFor(PeerKind.Service),         Is.EqualTo(OnDNSChange.Ignore));
                Assert.That(said.ModeFor(PeerKind.Service),                                Is.EqualTo(OnDNSChange.Reconnect), "what is said wins");
                Assert.That(DNSChangeSettings.Defaults.SettleOrDefault,                    Is.EqualTo(300));
                Assert.That(DNSChangeSettings.Defaults.MaxMovesPerHourOrDefault,           Is.EqualTo(3));

            });

            foreach (var (wrong, says) in new[] {
                         ("""[ "MoveOnRemoval" ]""",               "is an object"),
                         ("""{ "onDNSChange": "Follow" }""",       "is one of Ignore, MoveOnRemoval, MoveToBetter or Reconnect"),
                         ("""{ "onDNSChange": 1 }""",              "is one of Ignore"),
                         ("""{ "moveSpread": 86401 }""",           "from 0 to 86400"),
                         ("""{ "settle": -1 }""",                  "from 0 to 86400"),
                         ("""{ "settle": 1.5 }""",                 "from 0 to 86400"),
                         ("""{ "maxMovesPerHour": 61 }""",         "from 0 to 60"),
                         ("""{ "spread": 10 }""",                  "knows no \"spread\"")
                     })
            {
                Assert.That(DNSChangeSettings.TryParse(JToken.Parse(wrong), out _, out error), Is.False, wrong);
                Assert.That(error, Does.Contain(says), wrong);
            }

        }

        #endregion

        #region APeer_KeepsWhatItWasGiven_InPeersJson()

        /// <summary>
        /// What a peer was given is in peers.json - and only what was said -, is read back
        /// by the next store, and the defaults again take it out of the file.
        /// </summary>
        [Test]
        public void APeer_KeepsWhatItWasGiven_InPeersJson()
        {

            var at     = Path.Combine(directory, ConnectionStore.DefaultDirectoryName);
            var store  = new ConnectionStore(at, Rules: new ConnectionRules { Types = [ ConnectionType.CPO, ConnectionType.EMSP ], NamesTheNodeItLeadsTo = false });

            Assert.That(store.TryAddConnection(I18NString.Create("A partner"), URL.Parse("ws://partner.example.org/ocpi"), "EMSP", false, null, null,
                                               out var connectionId, out var error, OCPIVersion: "2.2.1"),
                        Is.True, error);

            var peer = store.PeerOf(connectionId!)!.Id;

            String DNSChangesInTheFile()
                => JObject.Parse(File.ReadAllText(Path.Combine(at, ConnectionStore.PeersFileName))).
                       Descendants().OfType<JProperty>().
                       FirstOrDefault(property => property.Name == DNSChangeSettings.Key)?.Value.ToString(Newtonsoft.Json.Formatting.None) ?? "";

            var before = DNSChangesInTheFile();

            Assert.That(store.TrySetDNSChanges(peer, new DNSChangeSettings(OnDNSChange.Ignore, 120, null, 0), out error), Is.True, error);

            var written  = DNSChangesInTheFile();
            var read     = new ConnectionStore(at, Rules: new ConnectionRules { Types = [ ConnectionType.CPO, ConnectionType.EMSP ], NamesTheNodeItLeadsTo = false }).
                               Peers.Single(entry => entry.Id == peer).DNSChanges;

            Assert.That(store.TrySetDNSChanges(peer, DNSChangeSettings.Defaults, out error), Is.True, error);

            Assert.Multiple(() => {
                Assert.That(before,                                                       Is.Empty, "nothing said, nothing written");
                Assert.That(written,                                                      Is.EqualTo("""{"onDNSChange":"Ignore","moveSpread":120,"maxMovesPerHour":0}"""));
                Assert.That(read,                                                         Is.EqualTo(new DNSChangeSettings(OnDNSChange.Ignore, 120, null, 0)));
                Assert.That(DNSChangesInTheFile(),                                        Is.Empty, "the defaults again");
                Assert.That(store.TrySetDNSChanges("no-such-peer", DNSChangeSettings.Defaults, out error), Is.False);
            });

        }

        #endregion

        #region TheAPI_ShowsAndChangesHowAPeerFollowsDNSChanges()

        /// <summary>
        /// The pages of the connections are handed each peer's "dnsChanges" and the mode of
        /// its kind; "peers/update" writes them, refuses what is wrong with the reason and
        /// changes nothing then, and null gives the defaults back.
        /// </summary>
        [Test]
        public async Task TheAPI_ShowsAndChangesHowAPeerFollowsDNSChanges()
        {

            // On fresh ports where one was taken under it before it was bound.
            node = await TestPorts.StartedOnFreshPorts(() => {
                       var made = new ANode(directory, TestPorts.Free());
                       _ = new AnAPI(made);
                       return made;
                   });

            Assert.That(node.Connections.TryAddConnection(I18NString.Create("A partner"), URL.Parse("ws://partner.example.org/ocpi"), "EMSP", false, null, null,
                                                          out var connectionId, out var error, OCPIVersion: "2.2.1"),
                        Is.True, error);

            var peer  = node.Connections.PeerOf(connectionId!)!;
            var kind  = DNSChangeSettings.AsText(DNSChangeSettings.DefaultModeOf(peer.Kind));

            using var http = new HttpClient { BaseAddress = new Uri(node.WebInterfaceURL.ToString()), Timeout = TimeSpan.FromSeconds(20) };

            http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue(
                                                           "Basic",
                                                           Convert.ToBase64String(Encoding.UTF8.GetBytes($"root:{node.GeneratedPassword}"))
                                                       );

            async Task<(HttpStatusCode Status, JObject JSON)> Post(JToken DNSChanges)
            {
                var body = new JObject(new JProperty("id", peer.Id), new JProperty(DNSChangeSettings.Key, DNSChanges));
                using var response = await http.PostAsync("api/v1/configuration/peers/update", new StringContent(body.ToString(), Encoding.UTF8, "application/json"));
                var text = await response.Content.ReadAsStringAsync();
                return (response.StatusCode, text.StartsWith('{') ? JObject.Parse(text) : new JObject(new JProperty("text", text)));
            }

            JObject PeerIn(JObject JSON)
                => JSON["peers"]!.OfType<JObject>().Single(json => json.Value<String>("id") == peer.Id);

            var shown    = JObject.Parse(await http.GetStringAsync("api/v1/configuration/connections"));
            var written  = await Post(JObject.Parse("""{ "onDNSChange": "Reconnect", "settle": 60 }"""));
            var refused  = await Post(JObject.Parse("""{ "onDNSChange": "Reconnect", "maxMovesPerHour": 99 }"""));
            var kept     = node.Connections.Peers.Single(entry => entry.Id == peer.Id).DNSChanges;
            var reset    = await Post(JValue.CreateNull());

            Assert.Multiple(() => {

                Assert.That(PeerIn(shown)[DNSChangeSettings.Key]!.ToString(Newtonsoft.Json.Formatting.None),   Is.EqualTo("{}"));
                Assert.That(PeerIn(shown)["onDNSChangeDefault"]!.Value<String>(),                               Is.EqualTo(kind));

                Assert.That(written.Status,                                                                     Is.EqualTo(HttpStatusCode.OK), written.JSON.ToString());
                Assert.That(PeerIn(written.JSON)[DNSChangeSettings.Key]!.ToString(Newtonsoft.Json.Formatting.None),
                            Is.EqualTo("""{"onDNSChange":"Reconnect","settle":60}"""));

                Assert.That(refused.Status,                                                                     Is.EqualTo(HttpStatusCode.BadRequest));
                Assert.That(refused.JSON.ToString(),                                                            Does.Contain("from 0 to 60"));
                Assert.That(kept,                                                                               Is.EqualTo(new DNSChangeSettings(OnDNSChange.Reconnect, null, 60, null)), "a refusal changes nothing");

                Assert.That(reset.Status,                                                                       Is.EqualTo(HttpStatusCode.OK), reset.JSON.ToString());
                Assert.That(PeerIn(reset.JSON)[DNSChangeSettings.Key]!.ToString(Newtonsoft.Json.Formatting.None),  Is.EqualTo("{}"));

                Assert.That(node.DNSChangeStatusOfPeer(peer.Id),                                                Is.Null, "not connected, nothing to say");

            });

        }

        #endregion

    }

}
