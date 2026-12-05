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

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

using cloud.charging.open.protocols.WWCP.NetworkingNode;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.Connections;
using cloud.charging.open.protocols.WWCP.Node.TestKit;

using ConnectionType = cloud.charging.open.protocols.WWCP.Node.Connections.ConnectionType;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// The outbound side of a node, neutral of OCPP (round 3 of
    /// Node-Connections-Concept.md): the directory the connections are in, what
    /// a connection and a peer carry as "protocol", one primary per protocol,
    /// and the hooks a protocol says its own by - Probe, ReadyOnceConnected,
    /// ReadyToSend, AfterSwitch, ReportSecurityEvent, who is in charge without
    /// a role and the names beside a connection's own.
    /// </summary>
    public class ProtocolNeutralConnectionsTests
    {

        #region (class) ANode

        /// <summary>
        /// A node that counts what its hooks are asked, and lets a test take
        /// the steps a started node takes.
        /// </summary>
        private sealed class ANode(String Directory)

            : WWCPNode(AccountsPath:      Path.Combine(Directory, "accounts"),
                       ConfigFile:        new WWCPConfigFile(Path.Combine(Directory, WWCPConfigFile.DefaultFileName)),
                       CertificateKinds:  [],
                       LogToConsole:      false,
                       BridgeDebugLog:    false)

        {

            public List<(ConnectionUse Use, String? From, String To)>         Switches   { get; } = [];

            public void Keeps(ConnectionStore Store)
                => Connections = Store;

            public Task Ready(ConnectionEntry Connection)
                => ReadyToSend(Connection);

            public void Report(ConnectionEntry? Connection, String Type)
                => ReportSecurityEvent(Connection, Type, "what else");

            public NetworkingNode_Id[] AliasesOf(ConnectionEntry Connection)
                => CSMSNamesOf(Connection);

            public async Task StartConnecting()
            {
                started = true;
                await ConnectConfiguredConnections();
            }

            public Task TakeTheChanges()
                => ApplyConnectionChanges();

            public void Gives(ConnectionUse Use, ConnectingProtocol Protocol)
                => SetConnectingOf(Use, Protocol);

            protected internal override Task AfterSwitch(ConnectionUse Use, PeerEntry? From, PeerEntry To)
            {
                lock (Switches)
                    Switches.Add((Use, From?.Id, To.Id));
                return Task.CompletedTask;
            }

        }

        #endregion

        #region (class) ARecordingProtocol

        /// <summary>
        /// A protocol that writes down what the node asks of it: ReadyToSend
        /// and the security events it is told of.
        /// </summary>
        private sealed class ARecordingProtocol(WWCPNode Node) : ConnectingProtocol(Node)
        {

            public List<String>                             Ready     { get; } = [];
            public List<(String? Connection, String Type)>  Reported  { get; } = [];

            public override Task ReadyToSend(ConnectionEntry Connection)
            {
                lock (Ready)
                    Ready.Add(Connection.Id);
                return Task.CompletedTask;
            }

            public override void ReportSecurityEvent(ConnectionEntry? Connection, String Type, String TechInfo)
            {
                lock (Reported)
                    Reported.Add((Connection?.Id, Type));
            }

        }

        #endregion

        #region Data

        private String directory = "";

        #endregion

        #region Setup / TearDown

        [SetUp]
        public void Setup()
        {
            directory = Path.Combine(Path.GetTempPath(), "node-protocol-neutral-" + Guid.NewGuid().ToString("N")[..12]);
            Directory.CreateDirectory(directory);
        }

        [TearDown]
        public void TearDown()
        {
            try
            {
                if (Directory.Exists(directory))
                    Directory.Delete(directory, recursive: true);
            }
            catch
            { }
        }

        #endregion

        #region (private) AStore(Name = null) / Add(Store, Description, Type, ...)

        /// <summary>
        /// A store in the directory named as a node names it, unless told otherwise,
        /// that takes connections to an EMSP as well, held to what OCPP says of its
        /// connections, as a CSMS is.
        /// </summary>
        private ConnectionStore AStore(String? Name = null)

            => new (Path.Combine(directory, Name ?? ConnectionStore.DefaultDirectoryName),
                    Rules: new ConnectionRules {
                               Types            = [ .. ConnectionRules.Every, ConnectionType.EMSP ],
                               PrimaryByItself  = ConnectionUse.OCPP,
                               RoutesOver       = new HashSet<ConnectionUse> { ConnectionUse.OCPP }
                           });

        private static String Add(ConnectionStore  Store,
                                  String           Description,
                                  String           Type,
                                  String?          OCPPVersion   = null,
                                  String?          OCPIVersion   = null,
                                  Boolean          AutoConnect   = true)
        {

            Assert.That(Store.TryAddConnection(I18NString.Create(Description), URL.Parse($"ws://127.0.0.1:{TestPorts.Free()}/node01"), Type, AutoConnect, null, null,
                                               out var id, out var error,
                                               OCPPVersion:  OCPPVersion,
                                               OCPIVersion:  OCPIVersion),
                        Is.True, error);

            return id!;

        }

        private static String PeerIdOf(ConnectionStore Store, String ConnectionId)
            => Store.PeerOf(ConnectionId)!.Id;

        private static ConnectionEntry Of(ConnectionStore Store, String ConnectionId)
            => Store.Connections.Single(connection => connection.Id == ConnectionId);

        #endregion


        #region TheOldDirectory_IsMovedOnce_WithEverythingInIt()

        /// <summary>
        /// A store made where "connections" is not yet and "ocpp-connections" is
        /// moves the old one there, as a whole - a directory in it as well, the
        /// keys of the SSH client - and reads what is in it; the old one is gone.
        /// </summary>
        [Test]
        public void TheOldDirectory_IsMovedOnce_WithEverythingInIt()
        {

            var old    = AStore(ConnectionStore.OldDirectoryName);
            var id     = Add(old, "The CSMS", "CSMS");
            var keys   = Path.Combine(old.Path, "ssh-keys");

            Directory.CreateDirectory(keys);
            File.WriteAllText(Path.Combine(keys, "key.json"), "{}");

            var notices = new List<String>();
            var store   = AStore();

            store.OnNotice += (level, message) => notices.Add(message);

            Assert.Multiple(() => {
                Assert.That(store.Path,                                                      Is.EqualTo(Path.Combine(directory, "connections")));
                Assert.That(Directory.Exists(Path.Combine(directory, "ocpp-connections")),   Is.False, "the old directory is still there");
                Assert.That(store.Connections.Select(connection => connection.Id),           Is.EqualTo(new[] { id }));
                Assert.That(File.Exists(Path.Combine(store.Path, "ssh-keys", "key.json")),   Is.True, "what was in a directory of it did not come along");
                Assert.That(notices,                                                         Has.Some.Contains("was moved there"));
            });

        }

        #endregion

        #region BothDirectories_TheNewOneIsTaken_AndTheOldOneLeftAlone()

        /// <summary>
        /// Where both are there - a version of before started again after the
        /// move, say - the new one is read and the old one is not touched.
        /// </summary>
        [Test]
        public void BothDirectories_TheNewOneIsTaken_AndTheOldOneLeftAlone()
        {

            var newId  = Add(AStore(),                                  "Of now",    "CSMS");
            var oldId  = Add(AStore(ConnectionStore.OldDirectoryName), "Of before", "CSMS");
            var store  = AStore();

            Assert.Multiple(() => {
                Assert.That(store.Connections.Select(connection => connection.Id),           Is.EqualTo(new[] { newId }));
                Assert.That(new ConnectionStore(Path.Combine(directory, ConnectionStore.OldDirectoryName)).Connections.Select(connection => connection.Id),
                            Is.EqualTo(new[] { oldId }));
            });

        }

        #endregion

        #region AStoreNamedOtherwise_IsLeftWhereItIsPut()

        /// <summary>
        /// A store somebody put in a directory of another name is made there,
        /// whatever stands beside it.
        /// </summary>
        [Test]
        public void AStoreNamedOtherwise_IsLeftWhereItIsPut()
        {

            Add(AStore(ConnectionStore.OldDirectoryName), "Of before", "CSMS");

            var store = AStore("elsewhere");

            Assert.Multiple(() => {
                Assert.That(store.Path,                                                         Is.EqualTo(Path.Combine(directory, "elsewhere")));
                Assert.That(store.Connections,                                                  Is.Empty);
                Assert.That(Directory.Exists(Path.Combine(directory, "ocpp-connections")),      Is.True);
            });

        }

        #endregion


        #region AProtocol_IsReadAsItIsWritten(Text, Use, Version, Written)

        [TestCase("OCPP 2.1",          ConnectionUse.OCPP,     "2.1",       "OCPP 2.1")]
        [TestCase("OCPP2.1",           ConnectionUse.OCPP,     "2.1",       "OCPP 2.1")]
        [TestCase("ocpp 1.6",          ConnectionUse.OCPP,     "1.6",       "OCPP 1.6")]
        [TestCase("OCPI 2.2.1",        ConnectionUse.OCPI,     "2.2.1",     "OCPI 2.2.1")]
        [TestCase("Modbus",            ConnectionUse.Modbus,   "",          "Modbus")]
        [TestCase("PKI",               ConnectionUse.PKI,      "",          "PKI")]
        [TestCase("OpenADR rest",      ConnectionUse.OpenADR,  "rest",      "OpenADR rest")]
        [TestCase("OpenADR messages",  ConnectionUse.OpenADR,  "messages",  "OpenADR messages")]
        public void AProtocol_IsReadAsItIsWritten(String         Text,
                                                  ConnectionUse  Use,
                                                  String         Version,
                                                  String         Written)
        {

            Assert.That(ProtocolVersion.TryParse(Text, out var protocol), Is.True);

            Assert.Multiple(() => {
                Assert.That(protocol.Use,       Is.EqualTo(Use));
                Assert.That(protocol.Version,   Is.EqualTo(Version));
                Assert.That(protocol.AsText(),  Is.EqualTo(Written));
            });

        }

        [TestCase("")]
        [TestCase("OCPP")]
        [TestCase("OCPP 3.0")]
        [TestCase("OCPI 9.9")]
        [TestCase("Modbus 1")]
        [TestCase("OpenADR soap")]
        [TestCase("SMTP")]
        [TestCase("1")]
        public void WhatIsNoProtocol_IsNotRead(String Text)

            => Assert.That(ProtocolVersion.TryParse(Text, out _), Is.False);

        #endregion

        #region AConnection_SaysWhatItCarries_BesideTheFieldsOfBefore()

        /// <summary>
        /// A connection says what it carries under "protocol", and its version
        /// where the fields of before say it as well - which a node of before
        /// reads.
        /// </summary>
        [Test]
        public void AConnection_SaysWhatItCarries_BesideTheFieldsOfBefore()
        {

            var store  = AStore();
            var csms   = Of(store, Add(store, "The CSMS", "CSMS", OCPPVersion: "1.6")).ToJSON();
            var emsp   = Of(store, Add(store, "The EMSP", "EMSP", OCPIVersion: "2.3.0")).ToJSON();

            Assert.Multiple(() => {
                Assert.That(csms.Value<String>("protocol"),     Is.EqualTo("OCPP 1.6"));
                Assert.That(csms.Value<String>("ocppVersion"),  Is.EqualTo("OCPP1.6"));
                Assert.That(emsp.Value<String>("protocol"),     Is.EqualTo("OCPI 2.3.0"));
                Assert.That(emsp.Value<String>("ocpiVersion"),  Is.EqualTo("2.3.0"));
            });

        }

        #endregion

        #region AConnectionWithoutTheFieldsOfBefore_IsReadByItsProtocol()

        /// <summary>
        /// A connection written by a node that writes no "ocpiVersion" or
        /// "ocppVersion" any more is read by what "protocol" says.
        /// </summary>
        [Test]
        public void AConnectionWithoutTheFieldsOfBefore_IsReadByItsProtocol()
        {

            var store  = AStore();
            var emsp   = Of(store, Add(store, "The EMSP", "EMSP", OCPIVersion: "2.2.1")).ToJSON();
            var csms   = Of(store, Add(store, "The CSMS", "CSMS", OCPPVersion: "1.6")).ToJSON();

            emsp.Remove("ocpiVersion");
            csms.Remove("ocppVersion");

            Assert.Multiple(() => {

                Assert.That(ConnectionEntry.TryParse(emsp, out var readEMSP, out var error), Is.True, error);
                Assert.That(readEMSP!.Protocol, Is.EqualTo(ProtocolVersion.OCPI("2.2.1")));

                Assert.That(ConnectionEntry.TryParse(csms, out var readCSMS, out error), Is.True, error);
                Assert.That(readCSMS!.OCPPVersion, Is.EqualTo(OCPPVersion.OCPP1_6));

            });

        }

        #endregion

        #region AConnectionWhoseProtocolDisagrees_IsRefused(Protocol)

        /// <summary>
        /// "protocol" has to say what the type and the version say: a
        /// connection to a CSMS of OCPP 2.1 that says it carries anything else
        /// is not read - nor one that says something no protocol is.
        /// </summary>
        [TestCase("OCPP 1.6")]
        [TestCase("OCPI 2.2.1")]
        [TestCase("SMTP")]
        public void AConnectionWhoseProtocolDisagrees_IsRefused(String Protocol)
        {

            var store = AStore();
            var csms  = Of(store, Add(store, "The CSMS", "CSMS", OCPPVersion: "2.1")).ToJSON();

            csms["protocol"] = Protocol;

            Assert.Multiple(() => {
                Assert.That(ConnectionEntry.TryParse(csms, out _, out var error),  Is.False);
                Assert.That(error,                                                 Does.Contain("protocol"));
            });

        }

        #endregion

        #region APeer_SaysWhatItCarries_AndItsEndpointsLeaveItToIt()

        /// <summary>
        /// peers.json says what a peer carries beside its OCPP version, which a
        /// node of before needs; an endpoint leaves both to its peer - and a peer
        /// written without its OCPP version is read by its protocol.
        /// </summary>
        [Test]
        public void APeer_SaysWhatItCarries_AndItsEndpointsLeaveItToIt()
        {

            var store  = AStore();
            var csms   = Add(store, "The CSMS", "CSMS", OCPPVersion: "1.6");
            var emsp   = Add(store, "The EMSP", "EMSP", OCPIVersion: "2.2.1");

            var file   = JObject.Parse(File.ReadAllText(Path.Combine(store.Path, ConnectionStore.PeersFileName)));
            var peers  = file["peers"]!.Children<JObject>().ToDictionary(peer => peer.Value<String>("id")!);

            var ofCSMS = peers[PeerIdOf(store, csms)];
            var ofEMSP = peers[PeerIdOf(store, emsp)];

            Assert.Multiple(() => {
                Assert.That(ofCSMS.Value<String>("protocol"),                         Is.EqualTo("OCPP 1.6"));
                Assert.That(ofCSMS.Value<String>("ocppVersion"),                      Is.EqualTo("OCPP1.6"));
                Assert.That(ofEMSP.Value<String>("protocol"),                         Is.EqualTo("OCPI 2.2.1"));
                Assert.That(ofCSMS["endpoints"]![0]!.Value<String>("protocol"),       Is.Null);
                Assert.That(ofEMSP["endpoints"]![0]!.Value<String>("protocol"),       Is.Null);
            });

            ofCSMS.Remove("ocppVersion");

            Assert.That(PeerEntry.TryParse(ofCSMS, out var read, out var endpoints, out var error), Is.True, error);
            Assert.That(read!.OCPPVersion, Is.EqualTo(OCPPVersion.OCPP1_6));

            ofCSMS["protocol"] = "OCPP 2.1";
            ofCSMS["ocppVersion"] = "OCPP1.6";

            Assert.That(PeerEntry.TryParse(ofCSMS, out _, out _, out error), Is.False, "a peer of two versions was read");

        }

        #endregion


        #region EveryProtocol_HasAPrimaryOfItsOwn()

        /// <summary>
        /// A peer of OCPI made the primary is the primary of OCPI, and the one of
        /// OCPP stays what it is; a second one of OCPI made the primary takes over
        /// from the first, which is a successor, and OCPP still keeps its own.
        /// </summary>
        [Test]
        public void EveryProtocol_HasAPrimaryOfItsOwn()
        {

            var store   = AStore();
            var csms    = PeerIdOf(store, Add(store, "The CSMS",         "CSMS"));
            var emsp1   = PeerIdOf(store, Add(store, "The EMSP",         "EMSP", OCPIVersion: "2.2.1"));
            var emsp2   = PeerIdOf(store, Add(store, "The other EMSP",   "EMSP", OCPIVersion: "2.3.0"));

            var before  = store.Primaries;

            Assert.That(store.TryUpdatePeer(emsp1, null, null, "Primary", null, null, out var error), Is.True, error);

            var afterOne = store.Primaries.ToDictionary(primary => primary.Key, primary => primary.Value.Id);

            Assert.That(store.TryUpdatePeer(emsp2, null, null, "Primary", null, null, out error), Is.True, error);

            var afterTwo = store.Primaries.ToDictionary(primary => primary.Key, primary => primary.Value.Id);

            Assert.Multiple(() => {

                Assert.That(before.Keys,   Is.EqualTo(new[] { ConnectionUse.OCPP }), "a peer of OCPI was made the primary by itself");

                Assert.That(afterOne,      Is.EquivalentTo(new Dictionary<ConnectionUse, String> { [ConnectionUse.OCPP] = csms, [ConnectionUse.OCPI] = emsp1 }));
                Assert.That(afterTwo,      Is.EquivalentTo(new Dictionary<ConnectionUse, String> { [ConnectionUse.OCPP] = csms, [ConnectionUse.OCPI] = emsp2 }));

                Assert.That(store.Peers.Single(peer => peer.Id == emsp1).Role,  Is.EqualTo(PeerRole.Successor));
                Assert.That(store.Peers.Single(peer => peer.Id == csms). Role,  Is.EqualTo(PeerRole.Primary), "the primary of OCPP was handed over to OCPI");

            });

        }

        #endregion

        #region ThePrimary_IsWhomTheRoleSays_AndNoNameOfOCPPsGoesWithIt()

        /// <summary>
        /// Two back ends of OCPP 2.1 and one of 1.6, and a node that was given no
        /// protocol of OCPP: the primary is whom the role says - the older one,
        /// made it by the store, until the newer is made it. Nothing is in charge
        /// by being the oldest, and nobody is reached as the CSMS: both are
        /// OCPP's to say, by its connecting (Node-Connections-Concept.md 3.3;
        /// WWCP_OCPP_Node's OCPPConnectingTests).
        /// </summary>
        [Test]
        public async Task ThePrimary_IsWhomTheRoleSays_AndNoNameOfOCPPsGoesWithIt()
        {

            await using var node   = new ANode(directory);
            var             store  = AStore();

            node.Keeps(store);

            var older  = Add(store, "The older CSMS", "CSMS", OCPPVersion: "2.1");
            var newer  = Add(store, "The newer CSMS", "CSMS", OCPPVersion: "2.1");
            var of16   = Add(store, "The CSMS of 1.6", "CSMS", OCPPVersion: "1.6");

            ConnectionEntry Of(String Id) => store.Connections.Single(connection => connection.Id == Id);

            var before = (Older: node.IsPrimary(Of(older)), Newer: node.IsPrimary(Of(newer)), Of16: node.IsPrimary(Of(of16)));

            Assert.That(store.TryUpdatePeer(PeerIdOf(store, newer), null, null, "Primary", null, null, out var error), Is.True, error);

            Assert.Multiple(() => {

                Assert.That(before,                        Is.EqualTo((true, false, false)), "the node of 1.6 is in charge of by its oldest");

                Assert.That(node.IsPrimary(Of(older)),     Is.False, "the oldest is still in charge after the switch");
                Assert.That(node.IsPrimary(Of(newer)),     Is.True);
                Assert.That(node.IsPrimary(Of(of16)),      Is.False, "the node of 1.6 is in charge of by its oldest");

                Assert.That(node.AliasesOf(Of(newer)),     Is.Empty, "the node names the CSMS of its own");
                Assert.That(node.AliasesOf(Of(older)),     Is.Empty);
                Assert.That(node.AliasesOf(Of(of16)),      Is.Empty, "the node names the CentralSystem of its own");

            });

        }

        #endregion

        #region APrimaryOfOCPI_IsNoCSMS()

        /// <summary>
        /// A peer of OCPI made the primary leads to the primary of OCPI, and is
        /// reached by no name of OCPP's.
        /// </summary>
        [Test]
        public async Task APrimaryOfOCPI_IsNoCSMS()
        {

            await using var node   = new ANode(directory);
            var             store  = AStore();

            node.Keeps(store);

            var emsp = Add(store, "The EMSP", "EMSP", OCPIVersion: "2.2.1");

            Assert.That(store.TryUpdatePeer(PeerIdOf(store, emsp), null, null, "Primary", null, null, out var error), Is.True, error);

            var connection = store.Connections.Single(one => one.Id == emsp);

            Assert.Multiple(() => {
                Assert.That(node.IsPrimary(connection),  Is.True);
                Assert.That(node.AliasesOf(connection),  Is.Empty);
            });

        }

        #endregion

        #region APrimaryByItself_IsOnlyOfTheProtocolTheRulesSay()

        /// <summary>
        /// The store gives a primary by itself only to the protocol its rules
        /// say: to none, where they say none - a CSMS that connects by itself is
        /// an observer then -, and to OCPI where they say OCPI, whose EMSP is the
        /// primary then and the CSMS an observer.
        /// </summary>
        [Test]
        public void APrimaryByItself_IsOnlyOfTheProtocolTheRulesSay()
        {

            var ofNone       = new ConnectionStore(Path.Combine(directory, "none"),
                                                   Rules: new ConnectionRules { Types = [ .. ConnectionRules.Every, ConnectionType.EMSP ] });

            var ofOCPI       = new ConnectionStore(Path.Combine(directory, "ocpi"),
                                                   Rules: new ConnectionRules { Types = [ .. ConnectionRules.Every, ConnectionType.EMSP ], PrimaryByItself = ConnectionUse.OCPI });

            var csmsOfNone   = Add(ofNone, "The CSMS", "CSMS");
            var emspOfNone   = Add(ofNone, "The EMSP", "EMSP", OCPIVersion: "2.2.1");
            var csmsOfOCPI   = Add(ofOCPI, "The CSMS", "CSMS");
            var emspOfOCPI   = Add(ofOCPI, "The EMSP", "EMSP", OCPIVersion: "2.2.1");

            Assert.Multiple(() => {

                Assert.That(ofNone.Primaries,                         Is.Empty, "no protocol's back end is in charge");
                Assert.That(ofNone.PeerOf(csmsOfNone)!.Role,          Is.EqualTo(PeerRole.Observer));
                Assert.That(ofNone.PeerOf(emspOfNone)!.Role,          Is.EqualTo(PeerRole.Observer));

                Assert.That(ofOCPI.Primaries.Keys,                    Is.EqualTo(new[] { ConnectionUse.OCPI }));
                Assert.That(ofOCPI.PeerOf(emspOfOCPI)!.Role,          Is.EqualTo(PeerRole.Primary));
                Assert.That(ofOCPI.PeerOf(csmsOfOCPI)!.Role,          Is.EqualTo(PeerRole.Observer));

            });

        }

        #endregion

        #region ANodeBeyond_IsNamedOnlyOverWhatTheRulesRouteOver()

        /// <summary>
        /// A connection names the node it leads to only where its protocol is one
        /// the rules route over: a store whose rules route over nothing does not
        /// write down a local controller below it by its name, one that routes
        /// over OCPP does.
        /// </summary>
        [Test]
        public void ANodeBeyond_IsNamedOnlyOverWhatTheRulesRouteOver()
        {

            var overNothing  = new ConnectionStore(Path.Combine(directory, "nothing"));
            var overOCPP     = new ConnectionStore(Path.Combine(directory, "ocpp"),
                                                   Rules: new ConnectionRules { RoutesOver = new HashSet<ConnectionUse> { ConnectionUse.OCPP } });

            Boolean AddTheControllerBelow(ConnectionStore Store, out String? Error)

                => Store.TryAddConnection(I18NString.Create("The controller below"), URL.Parse($"ws://127.0.0.1:{TestPorts.Free()}/node01"), "LocalController", true, null, null,
                                          out _, out Error,
                                          RemoteNodeId: "lc01");

            var notWritten  = AddTheControllerBelow(overNothing, out var whyNot);
            var written     = AddTheControllerBelow(overOCPP,    out var error);

            Assert.Multiple(() => {
                Assert.That(notWritten,  Is.False);
                Assert.That(whyNot,      Does.Contain("carries OCPP, and names no node there"));
                Assert.That(written,     Is.True, error);
                Assert.That(overOCPP.Connections.Single().RemoteNodeId, Is.EqualTo("lc01"));
            });

        }

        #endregion

        #region TheVersionsOfTheRules_AreTheOnesSpoken_AndOffered()

        /// <summary>
        /// Rules that name a version of OCPP narrow OCPP to it: a connection of
        /// OCPP 1.6 is not written down, and the page offers OCPP 2.1 alone. A
        /// protocol none of whose versions they name is spoken in every version:
        /// OCPI here, and OCPP where they name none.
        /// </summary>
        [Test]
        public void TheVersionsOfTheRules_AreTheOnesSpoken_AndOffered()
        {

            var of21       = new ConnectionStore(Path.Combine(directory, "of21"),
                                                 Rules: new ConnectionRules { Types = [ .. ConnectionRules.Every, ConnectionType.EMSP ], Versions = [ OCPPVersion.OCPP2_1 ] });
            var ofEvery    = new ConnectionStore(Path.Combine(directory, "every"));

            var notWritten = of21.TryAddConnection(I18NString.Create("The CSMS of 1.6"), URL.Parse($"ws://127.0.0.1:{TestPorts.Free()}/node01"), "CSMS", true, null, null,
                                                   out _, out var whyNot,
                                                   OCPPVersion: "1.6");

            Add(of21,    "The CSMS of 2.1", "CSMS",  OCPPVersion: "2.1");
            Add(of21,    "The EMSP",        "EMSP",  OCPIVersion: "2.3.0");
            Add(ofEvery, "The CSMS of 1.6", "CSMS",  OCPPVersion: "1.6");

            Assert.Multiple(() => {

                Assert.That(notWritten,                                                           Is.False);
                Assert.That(whyNot,                                                               Does.Contain("speaks OCPP2.1 on its connections, and no OCPP1.6"));

                Assert.That(of21.   ToJSON()["ocppVersions"]!.Select(version => version.Value<String>()), Is.EqualTo(new[] { "OCPP2.1" }));
                Assert.That(ofEvery.ToJSON()["ocppVersions"]!.Select(version => version.Value<String>()), Is.EqualTo(new[] { "OCPP2.1", "OCPP1.6" }));

            });

        }

        #endregion

        #region ASwitch_IsToldToTheProtocol_Once()

        /// <summary>
        /// A switch to another primary, taken by a node that is connecting, is
        /// told by AfterSwitch: of the protocol, from whom and to whom - once,
        /// and nothing where nothing switched.
        /// </summary>
        [Test]
        public async Task ASwitch_IsToldToTheProtocol_Once()
        {

            await using var node   = new ANode(directory);
            var             store  = AStore();

            node.Keeps(store);

            var older  = PeerIdOf(store, Add(store, "The older CSMS", "CSMS"));
            var newer  = PeerIdOf(store, Add(store, "The newer CSMS", "CSMS"));

            await node.StartConnecting();
            await node.TakeTheChanges();

            var nothingSwitched = node.Switches.ToArray();

            Assert.That(store.TryUpdatePeer(newer, null, null, "Primary", null, null, out var error), Is.True, error);

            await node.TakeTheChanges();
            await node.TakeTheChanges();

            Assert.Multiple(() => {
                Assert.That(nothingSwitched,  Is.Empty);
                Assert.That(node.Switches,    Is.EqualTo(new[] { (ConnectionUse.OCPP, (String?) older, newer) }));
            });

        }

        #endregion


        #region AConnectionTest_AsksWhatItsProtocolAsks_AndTheNodeNothingOfItsOwn()

        /// <summary>
        /// The protocol says what a connection test asks, and whether its peer
        /// is ready once connected; the node asks nothing of its own over any
        /// connection, nor waits for anything, OCPP's no more than OCPI's.
        /// OCPP's Heartbeat and its registration are its connecting's
        /// (WWCP_OCPP_Node), no longer special cases of the node
        /// (Node-Connections-Concept.md 3.3).
        /// </summary>
        [Test]
        public async Task AConnectionTest_AsksWhatItsProtocolAsks_AndTheNodeNothingOfItsOwn()
        {

            await using var node   = new ANode(directory);
            var             store  = AStore();

            var csms  = Of(store, Add(store, "The CSMS", "CSMS"));
            var emsp  = Of(store, Add(store, "The EMSP", "EMSP", OCPIVersion: "2.2.1"));

            Assert.Multiple(() => {
                Assert.That(node.ConnectingOf(csms).Probe(csms),               Is.Null, "the node asks a Heartbeat of its own over OCPP");
                Assert.That(node.ConnectingOf(emsp).Probe(emsp),               Is.Null);
                Assert.That(node.ConnectingOf(csms).ReadyOnceConnected(csms),  Is.True,  "the node waits for a registration of OCPP's of its own");
                Assert.That(node.ConnectingOf(emsp).ReadyOnceConnected(emsp),  Is.True);
            });

        }

        #endregion

        #region ReadyToSend_AndASecurityEvent_AreAskedOfTheProtocolOfTheConnection()

        /// <summary>
        /// ReadyToSend and a security event are the protocol's to say, and
        /// the node has nothing of its own to say of them: each is asked of the
        /// protocol of its connection alone, and a security event of the node
        /// itself of every protocol it has. What OCPP sends then is OCPP's
        /// connecting's (WWCP_OCPP_Node's OCPPConnectingTests).
        /// </summary>
        [Test]
        public async Task ReadyToSend_AndASecurityEvent_AreAskedOfTheProtocolOfTheConnection()
        {

            await using var node   = new ANode(directory);
            var             store  = AStore();
            var             ocpp   = new ARecordingProtocol(node);
            var             ocpi   = new ARecordingProtocol(node);

            node.Gives(ConnectionUse.OCPP, ocpp);
            node.Gives(ConnectionUse.OCPI, ocpi);

            var of16  = Of(store, Add(store, "The CSMS of 1.6", "CSMS", OCPPVersion: "1.6"));
            var emsp  = Of(store, Add(store, "The EMSP",        "EMSP", OCPIVersion: "2.2.1"));

            await node.Ready(of16);
            await node.Ready(emsp);

            node.Report(of16, "InvalidCsmsCertificate");
            node.Report(emsp, "InvalidCsmsCertificate");
            node.Report(null, "StartupOfTheDevice");

            Assert.Multiple(() => {
                Assert.That(ocpp.Ready,     Is.EqualTo(new[] { of16.Id }));
                Assert.That(ocpi.Ready,     Is.EqualTo(new[] { emsp.Id }));
                Assert.That(ocpp.Reported,  Is.EqualTo(new (String?, String)[] { (of16.Id, "InvalidCsmsCertificate"), (null, "StartupOfTheDevice") }));
                Assert.That(ocpi.Reported,  Is.EqualTo(new (String?, String)[] { (emsp.Id, "InvalidCsmsCertificate"), (null, "StartupOfTheDevice") }));
            });

        }

        #endregion

    }

}
