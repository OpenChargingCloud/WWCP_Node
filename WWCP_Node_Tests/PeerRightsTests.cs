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
using System.Text;
using System.Net.Http.Headers;
using System.Collections.Concurrent;

using Newtonsoft.Json.Linq;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;
using org.GraphDefined.Vanaheimr.Hermod.Messaging;

using cloud.charging.open.protocols.WWCP.Node.Web;
using cloud.charging.open.protocols.WWCP.Node.Logins;
using cloud.charging.open.protocols.WWCP.Node.Serving;
using cloud.charging.open.protocols.WWCP.Node.CommandLine;
using cloud.charging.open.protocols.WWCP.Node.TestKit;
using cloud.charging.open.protocols.WWCP.Node.Connections;
using cloud.charging.open.protocols.WWCP.Node.Configuration;

using ConnectionType = cloud.charging.open.protocols.WWCP.Node.Connections.ConnectionType;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// What a peer may do (section 3.6 of Node-Connections-Concept.md), with a
    /// protocol of the tests and no OCPP: the three forms of its rights, the
    /// profiles of peers.json, what is refused when saved, and what a
    /// connection of a peer may ask and be sent - a qualified entry and a
    /// condition among it.
    /// </summary>
    public class PeerRightsTests
    {

        #region (class) AProtocol / ANode / AConnection

        /// <summary>
        /// The outbound side of a protocol of the tests: a catalogue with a
        /// qualified entry and a condition, presets for its peers, and Reset,
        /// which only the primary asks.
        /// </summary>
        private sealed class AProtocol(WWCPNode Node) : ConnectingProtocol(Node)
        {

            public ConcurrentQueue<(String? ConnectionId, String? PeerId)> Asked { get; } = new ();

            public override IReadOnlyList<ActionPermission>? Actions { get; } = null;

            public IReadOnlyList<ActionPermission> Catalogue => [
                ActionPermission.Needs("GetThings",  "things:read"),
                ActionPermission.Needs("SetThings",  "things:edit"),
                ActionPermission.Needs("Reset",      "reset:run"),
                ActionPermission.Needs("SetLimit",   "power:edit", FieldCondition.Equal("purpose", "Station")),
                ActionPermission.Needs("SetLimit",   "power:edit", FieldCondition.Equal("purpose", "External")).Qualified("External"),
                ActionPermission.Needs("InstallRoot", "security:edit").If((connectionId, peerId, payload) => {
                    Asked.Enqueue((connectionId, peerId));
                    return payload?["owner"]?.Value<String>() == peerId ? null : "the root is not its own";
                }),
                ActionPermission.Needs("Status",     "state:read")
            ];

            public override IReadOnlyList<RightsProfile> PeerPresets => [
                new ("peer.successor",  "Successor",  ConnectionUse.OCPI, [ "*:read", "InstallRoot" ],  [ "*:read" ]),
                new ("peer.observer",   "Observer",   ConnectionUse.OCPI, [ ],                          [ "Status" ]),
                new ("readOnly",        "Read only",  ConnectionUse.OCPI, [ "*:read" ],                 [ "*:read" ])
            ];

            public override IReadOnlyCollection<String> PrimaryOnlyActions
                => [ "Reset" ];

            public override String? WhyPrimaryOnly(String Action, JObject? Payload)
                => Action == "Reset" ? "Reset is the primary's alone." : null;

        }

        /// <summary>
        /// The protocol of the tests, with its catalogue.
        /// </summary>
        private sealed class AProtocolWithItsCatalogue(WWCPNode Node) : ConnectingProtocol(Node)
        {

            private readonly AProtocol protocol = new (Node);

            public ConcurrentQueue<(String? ConnectionId, String? PeerId)> Asked
                => protocol.Asked;

            public override IReadOnlyList<ActionPermission>? Actions
                => protocol.Catalogue;

            public override IReadOnlyList<RightsProfile> PeerPresets
                => protocol.PeerPresets;

            public override IReadOnlyCollection<String> PrimaryOnlyActions
                => protocol.PrimaryOnlyActions;

            public override String? WhyPrimaryOnly(String Action, JObject? Payload)
                => protocol.WhyPrimaryOnly(Action, Payload);

        }

        private sealed class ANode : WWCPNode
        {

            public AProtocolWithItsCatalogue Protocol { get; }

            /// <summary>What the node has to say of a peer beside, by its id: nothing unless set.</summary>
            public Func<String, IReadOnlyList<PeerNote>>? Notes { get; set; }

            public override IReadOnlyList<PeerNote> PeerNotesOf(String PeerId)
                => Notes?.Invoke(PeerId) ?? base.PeerNotesOf(PeerId);

            /// <param name="BuildsItsOwnStore">As a charging station and a local controller do: its connection store made by itself, and not by UseConnections.</param>
            public ANode(String   Directory,
                         IPPort?  HTTPPort            = null,
                         Boolean  BuildsItsOwnStore   = false)

                : base(HTTPPort:          HTTPPort,
                       AccountsPath:      Path.Combine(Directory, "accounts"),
                       ConfigFile:        new WWCPConfigFile(Path.Combine(Directory, WWCPConfigFile.DefaultFileName)),
                       CertificateKinds:  [],
                       LogToConsole:      false,
                       BridgeDebugLog:    false)

            {

                var rules = new ConnectionRules {
                                Types                  = [ ConnectionType.CPO, ConnectionType.EMSP ],
                                NamesTheNodeItLeadsTo  = false
                            };

                if (BuildsItsOwnStore)
                {

                    // Its protocol first, as a kind of node is given its own
                    // before it builds its store.
                    Protocol = new AProtocolWithItsCatalogue(this);

                    SetConnectingOf(ConnectionUse.OCPI, Protocol);

                    Connections = new ConnectionStore(Path.Combine(Directory, ConnectionStore.DefaultDirectoryName),
                                                      TimeProvider,
                                                      NodeNoun,
                                                      rules);

                    UsePeerRights();

                    return;

                }

                UseConnections(rules,
                               "node@tests",
                               "peers");

                Protocol = new AProtocolWithItsCatalogue(this);

                SetConnectingOf(ConnectionUse.OCPI, Protocol);

            }

        }

        /// <summary>
        /// The routes of the connections, and so of the peers, as a kind of
        /// node registers them.
        /// </summary>
        private sealed class AnAPI : NodeHTTPAPI
        {
            public AnAPI(WWCPNode TheNode)
                : base(TheNode.HTTPServer, TheNode, TheNode.ExtAPI, TheNode.Log)
            {
                RegisterConnectionRoutes("connections");
            }
        }

        /// <summary>
        /// A connection that carries what it is given, and nothing else.
        /// </summary>
        private sealed class AConnection(ConnectionRole Role) : IMessageConnection
        {

            private readonly ConcurrentDictionary<String, Object?> customData = new ();

            public MessageTransport  Transport                => MessageTransport.WebSocket;
            public ConnectionRole    Role                     { get; } = Role;
            public String?           Subprotocol              => "ocpi2.2.1";
            public IPSocket          LocalSocket              => default!;
            public IPSocket          RemoteSocket             => default!;
            public DateTimeOffset    ConnectedSince           { get; } = DateTimeOffset.UtcNow;
            public DateTimeOffset?   LastSentTimestamp        => null;
            public DateTimeOffset?   LastReceivedTimestamp    => null;
            public Boolean           IsAlive                  => true;
            public UInt64            MessagesReceivedCounter  => 0;
            public UInt64            MessagesSentCounter      => 0;

            public Task<SentStatus> SendTextMessage  (String Text,   CancellationToken CancellationToken = default) => Task.FromResult(SentStatus.Success);
            public Task<SentStatus> SendBinaryMessage(Byte[] Bytes,  CancellationToken CancellationToken = default) => Task.FromResult(SentStatus.Success);
            public Task             Close(MessageCloseCode Code, String? Reason = null, CancellationToken CancellationToken = default) => Task.CompletedTask;

            public Boolean TryAddCustomData(String Key, Object? Value)                            => customData.TryAdd(Key, Value);
            public Boolean TryAddCustomData(String Key, Object? NewValue, Object? ComparisonValue) => customData.TryUpdate(Key, NewValue, ComparisonValue);
            public Boolean HasCustomData   (String Key)                                           => customData.ContainsKey(Key);
            public Object? TryGetCustomData(String Key)                                           => customData.GetValueOrDefault(Key);
            public T?      TryGetCustomDataAs<T>(String Key) where T : struct                     => customData.GetValueOrDefault(Key) is T value ? value : null;
            public Boolean TryGetCustomData(String Key, out Object? Value)                        => customData.TryGetValue(Key, out Value);

            public Boolean TryGetCustomDataAs<T>(String Key, out T? Value)
            {
                Value = customData.GetValueOrDefault(Key) is T value ? value : default;
                return Value is not null;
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
            directory = TestNodes.TemporaryDirectory("peer-rights");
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

        #region (private) Peer(Description)

        /// <summary>
        /// A peer of OCPI the node connects to by itself - an observer, as OCPI
        /// is given no primary by itself -, by its id.
        /// </summary>
        private String Peer(String Description)
        {

            Assert.That(node!.Connections.TryAddConnection(I18NString.Create(Description),
                                                           URL.Parse($"ws://127.0.0.1:{TestPorts.Free()}/{Description.Replace(' ', '-')}"),
                                                           "EMSP", true, null, null,
                                                           out var connectionId, out var error,
                                                           OCPIVersion: "2.2.1"),
                        Is.True, error);

            return node.Connections.PeerOf(connectionId!)!.Id;

        }

        private PeerEntry PeerEntryOf(String Id)
            => node!.Connections.Peers.Single(peer => peer.Id == Id);

        private Boolean Update(String Id, String? Role, JToken? Rights, out String? Error)
            => node!.Connections.TryUpdatePeer(Id, null, null, Role, null, Rights, out Error);

        private static JObject Own(String[] Inbound, String[] Outbound)
            => new (new JProperty("inbound",  new JArray(Inbound)),
                    new JProperty("outbound", new JArray(Outbound)));

        #endregion


        #region TheThreeForms_AreWrittenReadAndResolved()

        /// <summary>
        /// Without rights the preset of its role, by a name the profile of
        /// peers.json, as its own lists an unnamed profile "own" - written into
        /// peers.json beside the presets, and read back as they were.
        /// </summary>
        [Test]
        public async Task TheThreeForms_AreWrittenReadAndResolved()
        {

            node = new ANode(directory);

            var observer  = Peer("An observer");
            var named     = Peer("A named one");
            var own       = Peer("One of its own");

            Assert.That(Update(named, null, "readOnly",                                       out var error), Is.True, error);
            Assert.That(Update(own,   null, Own([ "GetThings" ], [ "Status", "things:read" ]), out error),     Is.True, error);

            var file = JObject.Parse(File.ReadAllText(Path.Combine(node.Connections.Path, ConnectionStore.PeersFileName)));

            await node.DisposeAsync();

            node = new ANode(directory);

            Assert.Multiple(() => {

                Assert.That(node.PeerProfileOf(PeerEntryOf(observer)).Id,        Is.EqualTo("peer.observer"));
                Assert.That(node.PeerProfileOf(PeerEntryOf(named)).Id,           Is.EqualTo("readOnly"));
                Assert.That(node.PeerProfileOf(PeerEntryOf(own)).Id,             Is.EqualTo(ConnectionStore.OwnRightsId));
                Assert.That(node.PeerProfileOf(PeerEntryOf(own)).Outbound,       Is.EqualTo(new[] { "Status", "things:read" }));

                Assert.That(PeerEntryOf(observer).Rights,                        Is.Null);
                Assert.That(PeerEntryOf(named).Rights!.ProfileId,                Is.EqualTo("readOnly"));

                Assert.That(file["rightsProfiles"]!.Select(profile => profile.Value<String>("id")),
                                                                                 Is.EquivalentTo(new[] { "peer.successor", "peer.observer", "readOnly" }));
                Assert.That(file["presetsWritten"]!.Values<String>(),            Does.Contain("OCPI/peer.observer"));
                Assert.That(file["peers"]!.Single(peer => peer.Value<String>("id") == named)["rights"]!.Value<String>(),
                                                                                 Is.EqualTo("readOnly"));

            });

        }

        #endregion

        #region APresetRemovedOnce_IsNotWrittenAgain()

        /// <summary>
        /// The presets are the node's once written: one removed stays removed
        /// at the next start.
        /// </summary>
        [Test]
        public async Task APresetRemovedOnce_IsNotWrittenAgain()
        {

            node = new ANode(directory);

            Assert.That(node.Connections.TryRemovePeerRightsProfile(ConnectionUse.OCPI, "peer.successor", out var error), Is.True, error);

            await node.DisposeAsync();

            node = new ANode(directory);

            Assert.That(node.Connections.GetPeerRightsProfile(ConnectionUse.OCPI, "peer.successor"), Is.Null);

        }

        #endregion

        #region APresetAsAnEarlierVersionWroteIt_IsBroughtUpToDate_AChangedOneStays()

        /// <summary>
        /// A preset that a later version of its protocol brings with more in
        /// it: where the node still has it as the earlier version wrote it, it
        /// is given what the protocol brings now, also after the next start,
        /// and its peers are held to that. One the node changed stays as it
        /// was changed, and one it removed stays removed.
        /// </summary>
        [Test]
        public async Task APresetAsAnEarlierVersionWroteIt_IsBroughtUpToDate_AChangedOneStays()
        {

            node = new ANode(directory);

            var successor = Peer("A successor");

            Assert.That(Update(successor, "Successor", null, out var error), Is.True, error);

            Assert.That(node.Connections.TryAddOrUpdatePeerRightsProfile(
                            new RightsProfile("readOnly", "Read only", ConnectionUse.OCPI, [ "GetThings" ], [ "*:read" ]),
                            out error),
                        Is.True, error);

            Assert.That(node.Connections.TryRemovePeerRightsProfile(ConnectionUse.OCPI, "peer.observer", out error), Is.True, error);

            // What a later version of the protocol brings, and what it said before.
            RightsProfile Later(String Id, String Name, String[] Inbound, String[] Outbound, String[] InboundBefore, String[] OutboundBefore)
                => new (Id, Name, ConnectionUse.OCPI, Inbound, Outbound) { Replaces = [ new (InboundBefore, OutboundBefore) ] };

            Assert.That(node.Connections.WritePeerPresets([
                            Later("peer.successor", "Successor", [ "*:read", "InstallRoot", "SetThings" ], [ "*:read" ], [ "InstallRoot", "*:read" ], [ "*:read" ]),
                            Later("peer.observer",  "Observer",  [ "Status" ],                             [ "Status" ], [ ],                         [ "Status" ]),
                            Later("readOnly",       "Read only", [ "*:read", "Status" ],                   [ "*:read" ], [ "*:read" ],                [ "*:read" ])
                        ]),
                        Is.Null);

            void ItIsAsItShouldBe()
            {
                Assert.Multiple(() => {
                    Assert.That(node!.Connections.GetPeerRightsProfile(ConnectionUse.OCPI, "peer.successor")!.Inbound, Is.EqualTo(new[] { "*:read", "InstallRoot", "SetThings" }));
                    Assert.That(node.PeerProfileOf(PeerEntryOf(successor)).Inbound,                                    Does.Contain("SetThings"));
                    Assert.That(node.Connections.GetPeerRightsProfile(ConnectionUse.OCPI, "readOnly")!.Inbound,         Is.EqualTo(new[] { "GetThings" }), "a profile the node changed was overwritten");
                    Assert.That(node.Connections.GetPeerRightsProfile(ConnectionUse.OCPI, "peer.observer"),             Is.Null,                           "a profile the node removed was written again");
                });
            }

            ItIsAsItShouldBe();

            await node.DisposeAsync();

            node = new ANode(directory);

            ItIsAsItShouldBe();

        }

        #endregion

        #region CustomWithoutRights_AndAProfileThatIsNotThere_AreRefused()

        [Test]
        public void CustomWithoutRights_AndAProfileThatIsNotThere_AreRefused()
        {

            node = new ANode(directory);

            var peer = Peer("A custom one");

            Assert.Multiple(() => {

                Assert.That(Update(peer, "Custom", null, out var error),                                Is.False);
                Assert.That(error,                                                                     Does.Contain("Custom"));

                Assert.That(Update(peer, null, "noSuchProfile", out error),                             Is.False);
                Assert.That(error,                                                                     Does.Contain("noSuchProfile"));

                Assert.That(Update(peer, "Custom", Own([ "GetThings" ], [ ]), out error),                Is.True, error);
                Assert.That(node.PeerProfileOf(PeerEntryOf(peer)).Inbound,                             Is.EqualTo(new[] { "GetThings" }));

            });

        }

        #endregion

        #region ListsOfBefore_AreRead_AndWhatTheGrammarRefusesIsDropped()

        /// <summary>
        /// Lists written before rights were enforced are read as they were;
        /// what the grammar of rights profiles refuses is dropped - never
        /// widened - and the file written once without it.
        /// </summary>
        [Test]
        public async Task ListsOfBefore_AreRead_AndWhatTheGrammarRefusesIsDropped()
        {

            node = new ANode(directory);

            var peer = Peer("One of before");

            await node.DisposeAsync();
            node = null;

            var path = Path.Combine(directory, ConnectionStore.DefaultDirectoryName, ConnectionStore.PeersFileName);
            var file = JObject.Parse(File.ReadAllText(path));

            file["peers"]!.Single(json => json.Value<String>("id") == peer)["rights"] = new JObject(
                new JProperty("inbound",   new JArray("GetThings", "Get Things!", "*:read", "SetChargingProfile:ChargingStationExternalConstraints")),
                new JProperty("outbound",  new JArray("$weird", "Status"))
            );

            File.WriteAllText(path, file.ToString());

            node = new ANode(directory);

            var rights   = PeerEntryOf(peer).Rights!;
            var written  = JObject.Parse(File.ReadAllText(path))["peers"]!.Single(json => json.Value<String>("id") == peer)["rights"]!;

            Assert.Multiple(() => {
                Assert.That(rights.Inbound,                         Is.EqualTo(new[] { "GetThings", "*:read", "SetChargingProfile:ChargingStationExternalConstraints" }));
                Assert.That(rights.Outbound,                        Is.EqualTo(new[] { "Status" }));
                Assert.That(written["inbound"]!.Values<String>(),   Is.EqualTo(rights.Inbound),  "the file was not written without what was dropped");
                Assert.That(written["outbound"]!.Values<String>(),  Is.EqualTo(rights.Outbound));
            });

        }

        #endregion

        #region ARole_IsNamedWithTheArticleItTakes()

        /// <summary>
        /// "an" before a role that begins with a vowel - "a Observer" stood on
        /// the Peers tab and in the refusals of the rights -, "a" before the
        /// others.
        /// </summary>
        [Test]
        public void ARole_IsNamedWithTheArticleItTakes()
        {

            Assert.That(Enum.GetValues<PeerRole>().Select(role => role.WithArticle()),
                        Is.EqualTo(new[] { "a Primary", "a Successor", "an Observer", "an EnergyManager", "a Service", "a Custom" }));

        }

        #endregion

        #region APrimaryOnlyAction_IsRefusedForASecondary_WhenSaved()

        /// <summary>
        /// What only the primary asks is refused for a secondary when its
        /// rights are saved - named, or covered by a permission -, and "*" is
        /// read as everything but the primary's. The profile itself may say it,
        /// as long as no secondary has it.
        /// </summary>
        [Test]
        public void APrimaryOnlyAction_IsRefusedForASecondary_WhenSaved()
        {

            node = new ANode(directory);

            var peer = Peer("A secondary");

            Assert.Multiple(() => {

                Assert.That(Update(peer, null, Own([ "Reset" ],     [ ]), out var error),                   Is.False);
                Assert.That(error,                                                                          Does.Contain("Reset is the primary's alone"));
                Assert.That(error,                                                                          Does.Contain("'A secondary', an Observer, may ask"));

                Assert.That(Update(peer, null, Own([ "reset:run" ], [ ]), out error),                       Is.False);
                Assert.That(error,                                                                          Does.Contain("'reset:run'"));

                Assert.That(Update(peer, null, Own([ "*" ],         [ ]), out error),                       Is.True, error);
                Assert.That(node.EffectiveRightsJSON(PeerEntryOf(peer))["primaryOnly"]!.Values<String>(),   Is.EqualTo(new[] { "Reset" }));

            });

            var resetter = new RightsProfile("resetter", "Resetter", ConnectionUse.OCPI, [ "Reset" ], [ ]);

            Assert.That(node.Connections.TryAddOrUpdatePeerRightsProfile(resetter, out var saved), Is.True, saved);
            Assert.That(Update(peer, null, "resetter", out var given), Is.False);
            Assert.That(given, Does.Contain("Reset"));

            // A profile a secondary has may not become one of the primary's.
            Assert.That(Update(peer, null, "readOnly", out given), Is.True, given);

            var readOnlyAndReset = new RightsProfile("readOnly", "Read only", ConnectionUse.OCPI, [ "*:read", "Reset" ], [ "*:read" ]);

            Assert.That(node.Connections.TryAddOrUpdatePeerRightsProfile(readOnlyAndReset, out var changed), Is.False);
            Assert.That(changed,                                                                             Does.Contain(peer));
            Assert.That(node.Connections.GetPeerRightsProfile(ConnectionUse.OCPI, "readOnly")!.Inbound,      Is.EqualTo(new[] { "*:read" }), "the refused change was kept");

        }

        #endregion

        #region AProfileAPeerHas_IsNotRemoved()

        /// <summary>
        /// A profile some peer has - by its name, or as the preset of its role -
        /// is not removed; one no peer has is.
        /// </summary>
        [Test]
        public void AProfileAPeerHas_IsNotRemoved()
        {

            node = new ANode(directory);

            var observer  = Peer("An observer");
            var named     = Peer("A named one");

            Assert.That(Update(named, null, "readOnly", out var error), Is.True, error);

            Assert.Multiple(() => {

                Assert.That(node.Connections.TryRemovePeerRightsProfile(ConnectionUse.OCPI, "readOnly",        out var removed), Is.False);
                Assert.That(removed,                                                                                            Does.Contain(named));

                Assert.That(node.Connections.TryRemovePeerRightsProfile(ConnectionUse.OCPI, "peer.observer",   out removed),     Is.False);
                Assert.That(removed,                                                                                            Does.Contain(observer));

                Assert.That(node.Connections.TryRemovePeerRightsProfile(ConnectionUse.OCPI, "peer.successor",  out removed),     Is.True, removed);

            });

        }

        #endregion

        #region AQualifierTheCatalogueDoesNotKnow_IsRefused()

        [Test]
        public void AQualifierTheCatalogueDoesNotKnow_IsRefused()
        {

            node = new ANode(directory);

            var peer = Peer("A qualified one");

            Assert.Multiple(() => {
                Assert.That(Update(peer, null, Own([ "SetLimit:Nope" ],     [ ]), out var error),  Is.False);
                Assert.That(error,                                                                 Does.Contain("no variant 'Nope'"));
                Assert.That(Update(peer, null, Own([ "SetLimit:External" ], [ ]), out error),      Is.True, error);
            });

        }

        #endregion


        #region AQualifiedEntry_AllowsItsVariantAlone()

        /// <summary>
        /// "Action:Qualifier" allows the entry of that variant alone; the name of
        /// the action allows every variant of it.
        /// </summary>
        [Test]
        public void AQualifiedEntry_AllowsItsVariantAlone()
        {

            var catalogue  = new AProtocol(null!).Catalogue;
            var external   = new JObject(new JProperty("purpose", "External"));
            var station    = new JObject(new JProperty("purpose", "Station"));

            var qualified  = new RightsProfile("q", "q", ConnectionUse.OCPI, [ "SetLimit:External" ], [ ]);
            var bare       = new RightsProfile("b", "b", ConnectionUse.OCPI, [ "SetLimit" ],          [ ]);

            Assert.Multiple(() => {
                Assert.That(qualified.WhyNot(catalogue, "SetLimit", external, MessageDirection.In),  Is.Null);
                Assert.That(qualified.WhyNot(catalogue, "SetLimit", station,  MessageDirection.In),  Does.Contain("power:edit"));
                Assert.That(bare.     WhyNot(catalogue, "SetLimit", external, MessageDirection.In),  Is.Null);
                Assert.That(bare.     WhyNot(catalogue, "SetLimit", station,  MessageDirection.In),  Is.Null);
                Assert.That(RightsProfile.IsEntry("SetLimit:External"),                               Is.True);
                Assert.That(RightsProfile.IsEntry("SetLimit:"),                                       Is.False);
                Assert.That(RightsProfile.IsId("peer.energyManager"),                                 Is.True);
                Assert.That(RightsProfile.IsId("peer..x"),                                            Is.False);
                Assert.That(RightsProfile.IsId("peer."),                                              Is.False);
            });

        }

        #endregion

        #region OfTwoEntriesThatMatch_TheOneWithMoreConditions_ThenTheFirst()

        /// <summary>
        /// Where two entries of an action match one payload, the one with more
        /// conditions decides; of as many, the first.
        /// </summary>
        [Test]
        public void OfTwoEntriesThatMatch_TheOneWithMoreConditions_ThenTheFirst()
        {

            IReadOnlyList<ActionPermission> catalogue = [
                ActionPermission.Needs("SetLimit", "power:edit").Qualified("Any"),
                ActionPermission.Needs("SetLimit", "power:edit").Qualified("Also"),
                ActionPermission.Needs("SetLimit", "power:edit", FieldCondition.Equal("purpose", "External")).Qualified("External")
            ];

            var any       = new RightsProfile("a", "a", ConnectionUse.OCPI, [ "SetLimit:Any" ],      [ ]);
            var also      = new RightsProfile("b", "b", ConnectionUse.OCPI, [ "SetLimit:Also" ],     [ ]);
            var external  = new RightsProfile("c", "c", ConnectionUse.OCPI, [ "SetLimit:External" ], [ ]);
            var payload   = new JObject(new JProperty("purpose", "External"));

            Assert.Multiple(() => {
                Assert.That(any.     WhyNot(catalogue, "SetLimit", null,    MessageDirection.In),  Is.Null,      "the first of as many");
                Assert.That(also.    WhyNot(catalogue, "SetLimit", null,    MessageDirection.In),  Is.Not.Null,  "not the second of as many");
                Assert.That(external.WhyNot(catalogue, "SetLimit", payload, MessageDirection.In),  Is.Null,      "the one with more conditions");
                Assert.That(any.     WhyNot(catalogue, "SetLimit", payload, MessageDirection.In),  Is.Not.Null,  "not one with fewer");
            });

        }

        #endregion

        #region TheConnectionOfAPeer_IsAskedByItsRights()

        /// <summary>
        /// A connection without a login is asked by the rights of the peer it is
        /// an endpoint of - one this node dialled, and one let in as an
        /// inbound connection -: what only the primary asks first, then the
        /// profile, then the condition of the entry, given the ids of both. A
        /// connection of no peer may do anything; the primary everything.
        /// </summary>
        [Test]
        public void TheConnectionOfAPeer_IsAskedByItsRights()
        {

            node = new ANode(directory);

            var successor   = Peer("A successor");
            var endpointId  = PeerEntryOf(successor).EndpointIds.Single();

            Assert.That(Update(successor, "Successor", null, out var error), Is.True, error);

            var dialled     = new AConnection(ConnectionRole.Client);
            var letIn       = new AConnection(ConnectionRole.Server);
            var nobodys     = new AConnection(ConnectionRole.Client);

            dialled.TryAddCustomData(WWCPNode.ConnectionKey,        endpointId);
            letIn.  TryAddCustomData(WWCPNode.InboundConnectionKey, endpointId);

            var itsOwn      = new JObject(new JProperty("owner", successor));
            var another     = new JObject(new JProperty("owner", "somebody else"));

            Assert.Multiple(() => {

                Assert.That(node.PeerOf(dialled)?.Id,                                                                          Is.EqualTo(successor));
                Assert.That(node.PeerOf(letIn)?.Id,                                                                            Is.EqualTo(successor));

                Assert.That(node.MayHandle      (dialled, ConnectionUse.OCPI, "GetThings",   null,    MessageDirection.In),    Is.True);
                Assert.That(node.WhyMayNotHandle(dialled, ConnectionUse.OCPI, "SetThings",   null,    MessageDirection.In),    Does.Contain("things:edit"));
                Assert.That(node.WhyMayNotHandle(letIn,   ConnectionUse.OCPI, "Reset",       null,    MessageDirection.In),    Does.Contain("primary's alone"));
                Assert.That(node.MayHandle      (letIn,   ConnectionUse.OCPI, "InstallRoot", itsOwn,  MessageDirection.In),    Is.True);
                Assert.That(node.WhyMayNotHandle(letIn,   ConnectionUse.OCPI, "InstallRoot", another, MessageDirection.In),    Does.Contain("not its own"));
                Assert.That(node.Protocol.Asked,                                                                               Does.Contain(((String?) endpointId, (String?) successor)));

                Assert.That(node.MayHandle      (dialled, ConnectionUse.OCPI, "Status",      null,    MessageDirection.Out),   Is.True);
                Assert.That(node.WhyMayNotSend  (PeerEntryOf(successor), ConnectionUse.OCPI, "SetThings", null),               Does.Contain("things:edit"));

                Assert.That(node.MayHandle      (nobodys, ConnectionUse.OCPI, "Reset",       null,    MessageDirection.In),    Is.True, "a connection of no peer");

            });

            // The primary has every right.
            Assert.That(Update(successor, "Primary", null, out error), Is.True, error);

            Assert.That(node.MayHandle(dialled, ConnectionUse.OCPI, "Reset", null, MessageDirection.In), Is.True);

        }

        #endregion

        #region ANodeThatBuildsItsOwnStore_HoldsItsPeersToTheirRights()

        /// <summary>
        /// A node that builds its connection store itself - a charging station,
        /// a local controller - and then uses the rights of peers: the presets
        /// of its protocol are written, and the connection of a peer is asked
        /// by its rights, as with a store of UseConnections. Before, the rights
        /// of such a node's peers were never asked: every peer could do anything.
        /// </summary>
        [Test]
        public void ANodeThatBuildsItsOwnStore_HoldsItsPeersToTheirRights()
        {

            node = new ANode(directory, BuildsItsOwnStore: true);

            var successor   = Peer("A successor");
            var endpointId  = PeerEntryOf(successor).EndpointIds.Single();

            Assert.That(Update(successor, "Successor", null, out var error), Is.True, error);

            var dialled = new AConnection(ConnectionRole.Client);

            dialled.TryAddCustomData(WWCPNode.ConnectionKey, endpointId);

            Assert.Multiple(() => {
                Assert.That(node.Connections.PeerRightsProfiles.Select(profile => profile.Id), Does.Contain("peer.observer"));
                Assert.That(node.PeerOf(dialled)?.Id,                                          Is.EqualTo(successor));
                Assert.That(node.MayHandle      (dialled, ConnectionUse.OCPI, "GetThings", null, MessageDirection.In), Is.True);
                Assert.That(node.WhyMayNotHandle(dialled, ConnectionUse.OCPI, "Reset",     null, MessageDirection.In), Does.Contain("primary's alone"));
                Assert.That(node.WhyMayNotHandle(dialled, ConnectionUse.OCPI, "SetThings", null, MessageDirection.In), Does.Contain("things:edit"));
            });

        }

        #endregion

        #region TheAPI_SaysWhatTheNodeSaysOfAPeer_UnderIt()

        /// <summary>
        /// What a kind of node has to say of a peer beside its role and rights
        /// - a station, where a back end told copies of its transactions said
        /// otherwise of a token than their owner (Node-Connections-Concept.md,
        /// 3.6.10) - is handed to the pages under "notes" of that peer, and
        /// of no other: a node that says nothing hands none.
        /// </summary>
        [Test]
        public async Task TheAPI_SaysWhatTheNodeSaysOfAPeer_UnderIt()
        {

            ANode? made = null;

            node = await TestPorts.StartedOnFreshPorts(() => {
                       made = new ANode(directory, TestPorts.Free());
                       _ = new AnAPI(made);
                       return made;
                   });

            var noted   = Peer("A noted one");
            var another = Peer("Another one");

            using var http = new HttpClient { BaseAddress = new Uri(node.WebInterfaceURL.ToString()), Timeout = TimeSpan.FromSeconds(20) };

            http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue(
                                                           "Basic",
                                                           Convert.ToBase64String(Encoding.UTF8.GetBytes($"root:{node.GeneratedPassword}"))
                                                       );

            JObject PeerIn(JObject JSON, String Id)
                => JSON["peers"]!.OfType<JObject>().Single(json => json.Value<String>("id") == Id);

            var silent = JObject.Parse(await http.GetStringAsync("api/v1/configuration/connections"));

            made!.Notes = id => id == noted
                                    ? [ new PeerNote("tokenStatusDifferences", "Once, it said otherwise.", [ "a line" ], "/transactions/tokenStatusDifferences?peer=x"),
                                        new PeerNote("another", "And this.", []) ]
                                    : [];

            var said = JObject.Parse(await http.GetStringAsync("api/v1/configuration/connections"));

            Assert.Multiple(() => {

                Assert.That(PeerIn(silent, noted)["notes"],    Is.Null, "a node that says nothing hands notes");

                Assert.That(PeerIn(said, noted)["notes"]!.ToString(Newtonsoft.Json.Formatting.None),
                            Is.EqualTo("""[{"kind":"tokenStatusDifferences","text":"Once, it said otherwise.","details":["a line"],"link":"/transactions/tokenStatusDifferences?peer=x"},{"kind":"another","text":"And this.","details":[]}]"""));

                Assert.That(PeerIn(said, another)["notes"],    Is.Null, "what is said of one peer is handed for another");

            });

        }

        #endregion

        #region TheAPI_ShowsAndChangesTheRightsOfAPeer()

        /// <summary>
        /// The pages of the connections are handed each peer's effective rights
        /// and the profiles of peers; the rights of a peer are changed in all
        /// three forms, refused with the reason, and a profile is saved and
        /// removed.
        /// </summary>
        [Test]
        public async Task TheAPI_ShowsAndChangesTheRightsOfAPeer()
        {

            // On fresh ports where one was taken under it before it was bound.
            node = await TestPorts.StartedOnFreshPorts(() => {
                       var made = new ANode(directory, TestPorts.Free());
                       _ = new AnAPI(made);
                       return made;
                   });

            var peer = Peer("A partner");

            using var http = new HttpClient { BaseAddress = new Uri(node.WebInterfaceURL.ToString()), Timeout = TimeSpan.FromSeconds(20) };

            http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue(
                                                           "Basic",
                                                           Convert.ToBase64String(Encoding.UTF8.GetBytes($"root:{node.GeneratedPassword}"))
                                                       );

            async Task<(HttpStatusCode Status, JObject JSON)> Post(String Path, JObject Body)
            {
                using var response = await http.PostAsync(Path, new StringContent(Body.ToString(), Encoding.UTF8, "application/json"));
                var text = await response.Content.ReadAsStringAsync();
                return (response.StatusCode, text.StartsWith('{') ? JObject.Parse(text) : new JObject(new JProperty("text", text)));
            }

            JObject PeerIn(JObject JSON)
                => JSON["peers"]!.OfType<JObject>().Single(json => json.Value<String>("id") == peer);

            var shown      = JObject.Parse(await http.GetStringAsync("api/v1/configuration/connections"));

            var named      = await Post("api/v1/configuration/peers/update", new JObject(new JProperty("id", peer), new JProperty("rights", "readOnly")));
            var refused    = await Post("api/v1/configuration/peers/update", new JObject(new JProperty("id", peer), new JProperty("rights", Own([ "Reset" ], [ ]))));
            var profile    = await Post("api/v1/configuration/peers/rightsProfiles", new RightsProfile("partners", "Partners", ConnectionUse.OCPI, [ "GetThings" ], [ "Status" ]).ToJSON());
            var own        = await Post("api/v1/configuration/peers/update", new JObject(new JProperty("id", peer), new JProperty("rights", Own([ "*" ], [ "Status" ]))));
            var preset     = await Post("api/v1/configuration/peers/update", new JObject(new JProperty("id", peer), new JProperty("rights", JValue.CreateNull())));
            var removed    = await Post("api/v1/configuration/peers/rightsProfiles/remove", new JObject(new JProperty("protocol", "OCPI"), new JProperty("id", "partners")));

            Assert.Multiple(() => {

                Assert.That(PeerIn(shown)["effectiveRights"]!.Value<String>("profile"),                         Is.EqualTo("peer.observer"));
                Assert.That(shown["peerRightsProfiles"]!.Select(json => json.Value<String>("id")),              Does.Contain("readOnly"));

                Assert.That(named.Status,                                                                       Is.EqualTo(HttpStatusCode.OK), named.JSON.ToString());
                Assert.That(PeerIn(named.JSON)["rights"]!.Value<String>(),                                      Is.EqualTo("readOnly"));
                Assert.That(PeerIn(named.JSON)["effectiveRights"]!["inbound"]!.Values<String>(),                Is.EqualTo(new[] { "*:read" }));

                Assert.That(refused.Status,                                                                     Is.EqualTo(HttpStatusCode.BadRequest));
                Assert.That(refused.JSON.ToString(),                                                            Does.Contain("Reset is the primary's alone"));

                Assert.That(profile.Status,                                                                     Is.EqualTo(HttpStatusCode.OK), profile.JSON.ToString());

                Assert.That(own.Status,                                                                         Is.EqualTo(HttpStatusCode.OK), own.JSON.ToString());
                Assert.That(PeerIn(own.JSON)["effectiveRights"]!.Value<String>("profile"),                      Is.EqualTo(ConnectionStore.OwnRightsId));
                Assert.That(PeerIn(own.JSON)["effectiveRights"]!["primaryOnly"]!.Values<String>(),              Is.EqualTo(new[] { "Reset" }));

                Assert.That(preset.Status,                                                                      Is.EqualTo(HttpStatusCode.OK), preset.JSON.ToString());
                Assert.That(PeerIn(preset.JSON)["rights"],                                                      Is.Null);
                Assert.That(PeerIn(preset.JSON)["effectiveRights"]!.Value<String>("profile"),                   Is.EqualTo("peer.observer"));

                Assert.That(removed.Status,                                                                     Is.EqualTo(HttpStatusCode.OK), removed.JSON.ToString());
                Assert.That(removed.JSON["peerRightsProfiles"]!.Select(json => json.Value<String>("id")),       Does.Not.Contain("partners"));

            });

        }

        #endregion

        #region TheCommandLine_SaysAndGivesTheRightsOfAPeer()

        /// <summary>
        /// "peers list", "peers rights &lt;id&gt;", and the rights given by a
        /// profile's name, as lists of its own, and back to the preset.
        /// </summary>
        [Test]
        public async Task TheCommandLine_SaysAndGivesTheRightsOfAPeer()
        {

            node = new ANode(directory);

            var peer = Peer("A partner");

            using var cli = new NodeCLI(node);

            var listed   = await cli.Execute("peers list");
            var said     = await cli.Execute($"peers rights {peer}");
            var named    = await cli.Execute($"peers rights {peer} readOnly");
            var own      = await cli.Execute($"peers rights {peer} own GetThings,*:read Status");
            var refused  = await cli.Execute($"peers rights {peer} own Reset -");
            var preset   = await cli.Execute($"peers rights {peer} preset");

            Assert.Multiple(() => {

                Assert.That(listed,                                            Has.Some.Contains(peer).And.Contains("rights: peer.observer"));
                Assert.That(said,                                              Has.Some.Contains("held to:       peer.observer"));
                Assert.That(named,                                             Has.Some.Contains("held to:       readOnly"));
                Assert.That(own,                                               Has.Some.Contains("may ask:       GetThings, *:read"));
                Assert.That(own,                                               Has.Some.Contains("is sent:       Status"));
                Assert.That(refused,                                           Has.Some.Contains("Reset is the primary's alone"));
                Assert.That(preset,                                            Has.Some.Contains("held to:       peer.observer"));
                Assert.That(PeerEntryOf(peer).Rights,                          Is.Null);

            });

        }

        #endregion

        #region AChangeOfRights_IsTold()

        /// <summary>
        /// A change of a peer's rights that was saved is told, with what it had
        /// and what it has now; one that changes nothing is not.
        /// </summary>
        [Test]
        public async Task AChangeOfRights_IsTold()
        {

            node = new ANode(directory);

            var peer  = Peer("An observer");
            var told  = new ConcurrentQueue<(String Peer, String Before, String After)>();

            node.OnPeerRightsChanged += (changed, before, after) => told.Enqueue((changed.Id, before.Id, after.Id));

            Assert.That(Update(peer, null, "readOnly", out var error), Is.True, error);
            Assert.That(Update(peer, null, "readOnly", out error),     Is.True, error);

            for (var i = 0; i < 50 && told.IsEmpty; i++)
                await Task.Delay(20);

            await Task.Delay(100);

            Assert.That(told, Is.EqualTo(new[] { (peer, "peer.observer", "readOnly") }));

        }

        #endregion

    }

}
