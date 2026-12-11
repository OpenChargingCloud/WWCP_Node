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
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

using cloud.charging.open.protocols.WWCP.SSH;
using cloud.charging.open.protocols.WWCP.WebSockets;
using cloud.charging.open.protocols.WWCP.NetworkingNode;
using cloud.charging.open.protocols.WWCP.Node.Logins;
using cloud.charging.open.protocols.WWCP.Node.Serving;
using cloud.charging.open.protocols.WWCP.Node.TestKit;
using cloud.charging.open.protocols.WWCP.Node.Connections;
using cloud.charging.open.protocols.WWCP.Node.Configuration;

using ConnectionType = cloud.charging.open.protocols.WWCP.Node.Connections.ConnectionType;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// What a login may do once it is in (round 2b of Node-Connections-Concept.md):
    /// the rights profiles of a node, the one a login and its group have over a
    /// protocol, and the check of every message by the catalogue of the
    /// protocol, read as the signature policy reads it.
    /// </summary>
    public class LoginRightsTests
    {

        #region Catalogue and presets

        private static readonly IReadOnlyList<ActionPermission> Catalogue = [

            ActionPermission.Needs  ("GetThings", "things:read"),
            ActionPermission.Needs  ("SetThings", "things:edit"),
            ActionPermission.Needs  ("Reset",     "reset:run",            FieldCondition.Equal("type", "OnIdle")),
            ActionPermission.Needs  ("Reset",     "reset-immediate:run"),
            ActionPermission.Needs  ("Push",      "things:read"),
            ActionPermission.Refuses("Forbidden", "nobody may")

        ];

        private static readonly IReadOnlyList<RightsProfile> Presets = [

            new ("readOnly", "Read only", ConnectionUse.OCPI, [ "*:read" ],                [ "*:read" ]),
            new ("support",  "Support",   ConnectionUse.OCPI, [ "*:read", "reset:run" ],   [ "*:read" ])

        ];

        private static readonly IReadOnlyList<RightsProfile> PeerPresets = [

            new ("peer.observer", "Observer", ConnectionUse.OCPI, [ "*:read" ],                [ "*:read" ]),
            new ("peer.service",  "Service",  ConnectionUse.OCPI, [ "*" ],                     [ "*" ])

        ];

        #endregion

        #region (class) TestNetworkingNode / TestNode

        private sealed class TestNetworkingNode() : AWWCPNetworkingNode(NetworkingNode_Id.Parse("hub"))
        {

            public WWCPWebSocketServer AttachWebSocketServer(MessageWebSocketServerSettings Settings)
            {

                var server = new WWCPWebSocketServer(
                                 this,
                                 Settings.Address,
                                 Settings.TCPPort,
                                 Settings.HTTPServiceName,
                                 Settings.Description,
                                 RequireAuthentication:       false,
                                 SecWebSocketProtocols:       Settings.SecWebSocketProtocols,
                                 ClientCertificateValidator:  Settings.ClientCertificateValidator,
                                 ClientCertificateRequired:   Settings.ClientCertificateRequired,
                                 CheckCertificateRevocation:  Settings.CheckCertificateRevocation,
                                 AutoStart:                   false
                             );

                WireWebSocketServer(server);

                return server;

            }

            public WWCPSshServer AttachSshServer(String Version)
                => AttachSshServer(new WWCPSshServer(this, Subsystem, [ $"ocpi{Version}" ]));

        }

        private sealed class TestNode : WWCPNode
        {

            public TestNetworkingNode  Networking    { get; } = new ();

            public MessageServer       OCPIServer    { get; }

            public TestNode(String                      Directory,
                            MessageServerConfiguration  Configuration)

                : base(HTTPPort:              TestPorts.Free(),
                       AccountsPath:          Path.Combine(Directory, "accounts"),
                       ConfigFile:            new WWCPConfigFile(Path.Combine(Directory, WWCPConfigFile.DefaultFileName)),
                       CertificatesPath:      Path.Combine(Directory, "certificates"),
                       CertificateListeners:  [ "ocpi" ],
                       LogToConsole:          false,
                       BridgeDebugLog:        false)

            {

                UseConnections(new ConnectionRules {
                                   Types                  = [ ConnectionType.CPO, ConnectionType.EMSP ],
                                   NamesTheNodeItLeadsTo  = false
                               },
                               "hub@tests",
                               "ocpi");

                OCPIServer = AddMessageServer(
                                 new MessageServerProtocol(
                                     "OCPI",
                                     ConnectionUse.OCPI,
                                     [ "2.2.1" ],
                                     version    => [ $"ocpi{version}" ],
                                     connection => [ $"ocpi{connection.OCPIVersion}" ],
                                     Subsystem,
                                     () => Networking,
                                     (version, settings) => Networking.AttachWebSocketServer(settings),
                                     Networking.AttachSshServer,
                                     Actions:      Catalogue,
                                     Presets:      Presets,
                                     PeerPresets:  PeerPresets
                                 ),
                                 new MessageServerSetup(
                                     Configuration,
                                     IPPort.Parse(2357),
                                     "ocpi",
                                     "roaming partner",
                                     new WebSocketSignInWords(),
                                     [ "ocpi" ]
                                 )
                             );

            }

        }

        #endregion

        #region Data

        private const String Subsystem = "ocpi@tests.open.charging.cloud";

        private String     directory  = default!;
        private TestNode?  node;

        #endregion

        #region SetUp / TearDown

        [SetUp]
        public void MakeADirectory()
        {
            directory = TestNodes.TemporaryDirectory("login-rights");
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


        #region AProfile_ReadsTheCatalogueAsTheSignaturePolicy(Profile, Action, Type, Allowed)

        /// <summary>
        /// A profile allows an action by "*", by its name, or by permissions that
        /// hold everything its most specific entry of the catalogue needs;
        /// what the catalogue refuses whoever asks only "*" allows.
        /// </summary>
        [TestCase("readOnly",  "GetThings",  null,         true)]
        [TestCase("readOnly",  "SetThings",  null,         false)]
        [TestCase("readOnly",  "Reset",      "OnIdle",     false)]
        [TestCase("support",   "Reset",      "OnIdle",     true)]
        [TestCase("support",   "Reset",      "Immediate",  false)]
        [TestCase("support",   "Reset",      null,         false)]
        [TestCase("support",   "Unknown",    null,         false)]
        [TestCase("named",     "Unknown",    null,         true)]
        [TestCase("named",     "Reset",      "Immediate",  true)]
        [TestCase("named",     "Forbidden",  null,         false)]
        [TestCase("full",      "Forbidden",  null,         true)]
        [TestCase("full",      "Unknown",    null,         true)]
        public void AProfile_ReadsTheCatalogueAsTheSignaturePolicy(String   Profile,
                                                                   String   Action,
                                                                   String?  Type,
                                                                   Boolean  Allowed)
        {

            var profile = Profile switch {
                              "full"   => RightsProfile.Full(ConnectionUse.OCPI),
                              "named"  => new RightsProfile("named", "Named", ConnectionUse.OCPI, [ "Unknown", "Reset", "Forbidden" ], []),
                              _        => Presets.Single(preset => preset.Id == Profile)
                          };

            var payload = Type is null ? null : new JObject(new JProperty("type", Type));
            var why     = profile.WhyNot(Catalogue, Action, payload, MessageDirection.In);

            Assert.That(why is null, Is.EqualTo(Allowed), why ?? $"{Action} was allowed by '{Profile}'.");

        }

        #endregion

        #region TheDirections_AreReadEachByItself()

        /// <summary>
        /// What a login may ask and what it is sent are two lists.
        /// </summary>
        [Test]
        public void TheDirections_AreReadEachByItself()
        {

            var profile = new RightsProfile("asksOnly", "Asks only", ConnectionUse.OCPI, [ "*" ], [ ]);

            Assert.Multiple(() => {
                Assert.That(profile.WhyNot(Catalogue, "Push", null, MessageDirection.In),   Is.Null);
                Assert.That(profile.WhyNot(Catalogue, "Push", null, MessageDirection.Out),  Does.Contain("things:read"));
            });

        }

        #endregion

        #region AProfile_IsRefused_WhereItIsWrong(Id, Entry, Says)

        /// <summary>
        /// A profile is checked when it is made: its identification, and each
        /// entry "*", a permission or the name of an action; "full" is the
        /// node's and is not made.
        /// </summary>
        [TestCase("full",       "*",           "is not changed")]
        [TestCase("1st",        "*",           "can be no rights profile")]
        [TestCase("readOnly",   "things:look", "neither")]
        [TestCase("readOnly",   "a b",         "neither")]
        public void AProfile_IsRefused_WhereItIsWrong(String  Id,
                                                      String  Entry,
                                                      String  Says)
        {

            Assert.That(RightsProfile.TryCreate(Id, null, ConnectionUse.OCPI, [ Entry ], [], null, out _, out var error), Is.False);
            Assert.That(error, Does.Contain(Says));

        }

        #endregion

        #region ThePresets_AreWrittenOnce_AndTheNodesFromThen()

        /// <summary>
        /// What a protocol brings is in the file after the first start, is
        /// changed there as the node sees fit, and a preset that was removed is
        /// not brought back at the next start.
        /// </summary>
        [Test]
        public async Task ThePresets_AreWrittenOnce_AndTheNodesFromThen()
        {

            node = new TestNode(directory, new MessageServerConfiguration());

            var logins = node.OCPIServer.Logins;

            Assert.That(logins.RightsProfiles.Select(profile => profile.Id), Is.EquivalentTo(new[] { "readOnly", "support" }));

            Assert.That(logins.TryRemoveRightsProfile(ConnectionUse.OCPI, "support", out var error, out _), Is.True, error);
            Assert.That(RightsProfile.TryCreate("readOnly", "Look only", ConnectionUse.OCPI, [ "GetThings" ], [], null, out var changed, out error), Is.True, error);
            Assert.That(logins.TryAddOrUpdateRightsProfile(changed!, out error, out _), Is.True, error);

            await node.DisposeAsync();

            node = new TestNode(directory, new MessageServerConfiguration());

            Assert.Multiple(() => {
                Assert.That(node.OCPIServer.Logins.RightsProfiles.Select(profile => profile.Id),  Is.EqualTo(new[] { "readOnly" }));
                Assert.That(node.OCPIServer.Logins.GetRightsProfile(ConnectionUse.OCPI, "readOnly")!.Name,  Is.EqualTo("Look only"));
                Assert.That(node.OCPIServer.Logins.GetRightsProfile(ConnectionUse.OCPI, "full")!.Inbound,   Is.EqualTo(new[] { "*" }));
                Assert.That(node.OCPIServer.Logins.ToJSON()["protocols"]?.ToObject<String[]>(),           Is.EqualTo(new[] { "OCPI" }));
            });

        }

        #endregion

        #region TheRights_OfALoginAndAGroup_AreBothAsked_AndKept()

        /// <summary>
        /// A login is held to its own profile and to its group's; a profile
        /// named that the node does not have is refused when it is set, and one
        /// that is named is not removed. Both are kept in the file.
        /// </summary>
        [Test]
        public async Task TheRights_OfALoginAndAGroup_AreBothAsked_AndKept()
        {

            node = new TestNode(directory, new MessageServerConfiguration());

            var logins = node.OCPIServer.Logins;
            var login  = User_Id.Parse("cpo01");

            Assert.That(logins.TrySetPasswordAuthentication(login, RandomExtensions.RandomString(32), null, I18NString.Create("tests"), out var error), Is.True, error);

            Assert.Multiple(() => {
                Assert.That(logins.WhyMayNotHandle(login, ConnectionUse.OCPI, Catalogue, "SetThings", null, MessageDirection.In), Is.Null, "No profile is full.");
                Assert.That(logins.TrySetRights(login, ConnectionUse.OCPI, "nothing", out var unknown, out _), Is.False);
            });

            Assert.That(logins.TrySetRights(login, ConnectionUse.OCPI, "support", out error, out _), Is.True, error);
            Assert.That(logins.TrySetGroupRights(WebSocketLoginGroup.DefaultId, ConnectionUse.OCPI, "readOnly", out error, out _), Is.True, error);

            var reset = new JObject(new JProperty("type", "OnIdle"));

            Assert.Multiple(() => {
                Assert.That(logins.WhyMayNotHandle(login, ConnectionUse.OCPI, Catalogue, "GetThings", null,  MessageDirection.In), Is.Null);
                Assert.That(logins.WhyMayNotHandle(login, ConnectionUse.OCPI, Catalogue, "Reset",     reset, MessageDirection.In), Does.Contain("login group 'default'"));
                Assert.That(logins.TryRemoveRightsProfile(ConnectionUse.OCPI, "support", out var named, out _), Is.False);
            });

            await node.DisposeAsync();

            node = new TestNode(directory, new MessageServerConfiguration());

            Assert.That(node.OCPIServer.Logins.TryGet(login, out var again), Is.True);

            Assert.Multiple(() => {
                Assert.That(again!.Rights,                                                                   Is.EquivalentTo(new Dictionary<ConnectionUse, String> { [ConnectionUse.OCPI] = "support" }));
                Assert.That(node.OCPIServer.Logins.GetGroup(WebSocketLoginGroup.DefaultId)!.Rights,          Is.EquivalentTo(new Dictionary<ConnectionUse, String> { [ConnectionUse.OCPI] = "readOnly" }));
                Assert.That(again.ToJSON()["rights"]?["OCPI"]?.Value<String>(),                              Is.EqualTo("support"));
            });

        }

        #endregion

        #region AConnection_IsAskedByTheLoginItCameInUnder()

        /// <summary>
        /// The door keeps the login a connection was let in under, and the node
        /// asks the rights of that login of every message that goes over it -
        /// asked of it, and sent by it - and says each refusal.
        /// </summary>
        [Test]
        public async Task AConnection_IsAskedByTheLoginItCameInUnder()
        {

            // On fresh ports where one was taken under it before it was bound.
            node = await TestPorts.StartedOnFreshPorts(() => new TestNode(
                                                                 directory,
                                                                 new MessageServerConfiguration(
                                                                     Enabled:               true,
                                                                     Address:               IPv4Address.Parse("127.0.0.1"),
                                                                     TCPPort:               TestPorts.Free(),
                                                                     ClientAuthentication:  [ WebSocketClientAuthentication.HTTPAuthWithoutTLS ]
                                                                 )
                                                             ));

            var password = RandomExtensions.RandomString(32);
            var login    = User_Id.Parse("cpo02");

            Assert.That(node.OCPIServer.Logins.TrySetPasswordAuthentication(login, password, null, I18NString.Create("tests"), out var error), Is.True, error);
            Assert.That(node.Connections.TryAddConnection(I18NString.Create("A roaming partner"),
                                                          URL.Parse($"ws://127.0.0.1:{node.OCPIServer.Settings.TCPPort}/cpo02"),
                                                          "CPO", true, null, null,
                                                          out _, out error,
                                                          Inbound:      true,
                                                          OCPIVersion:  "2.2.1"),
                        Is.True, error);

            Assert.That(node.OCPIServer.Logins.TrySetRights(login, ConnectionUse.OCPI, "readOnly", out error, out _), Is.True, error);

            var client = new WebSocketClient(
                             URL.Parse($"ws://127.0.0.1:{node.OCPIServer.Settings.TCPPort}/cpo02"),
                             HTTPAuthentication:     HTTPBasicAuthentication.Create("cpo02", password),
                             SecWebSocketProtocols:  [ "ocpi2.2.1" ]
                         );

            var (_, response) = await client.Connect(MaxNumberOfRetries: 0, HTTPRequestBuilder: Handshakes.Patiently);

            try
            {

                Assert.That(response.HTTPStatusCode, Is.EqualTo(HTTPStatusCode.SwitchingProtocols));

                var connection = node.OCPIServer.Servers.First().WebSocketConnections.Single();

                Assert.Multiple(() => {
                    Assert.That(WWCPNode.LoginOf(connection),                                                                          Is.EqualTo("cpo02"));
                    Assert.That(node.MayHandle      (connection, ConnectionUse.OCPI, "GetThings", null, MessageDirection.In),          Is.True);
                    Assert.That(node.WhyMayNotHandle(connection, ConnectionUse.OCPI, "SetThings", null, MessageDirection.In),          Does.Contain("things:edit"));
                    Assert.That(node.MayHandle      (connection, ConnectionUse.OCPI, "Push",      null, MessageDirection.Out),         Is.True);
                    Assert.That(node.MayHandle      (null,       ConnectionUse.OCPI, "SetThings", null, MessageDirection.In),          Is.True, "A connection without a login is a peer's.");
                });

                // From the next message on: no reconnection needed.
                Assert.That(node.OCPIServer.Logins.TrySetRights(login, ConnectionUse.OCPI, null, out error, out _), Is.True, error);

                Assert.That(node.MayHandle(connection, ConnectionUse.OCPI, "SetThings", null, MessageDirection.In), Is.True);

            }
            finally
            {
                await client.Close();
            }

        }

        #endregion

        #region ThePeersOfAMessageServer_AreHeldToRights_ReadWithItsCatalogue_FromItsPresets()

        /// <summary>
        /// The peers of a protocol of a message server, which connects by the
        /// server's networking node, start from the presets the protocol brings
        /// for them - written into peers.json once - and their rights are read
        /// with its catalogue, as those of its logins: a permission of a peer's
        /// own lists allows what it allows a login.
        /// </summary>
        [Test]
        public void ThePeersOfAMessageServer_AreHeldToRights_ReadWithItsCatalogue_FromItsPresets()
        {

            node = new TestNode(directory, new MessageServerConfiguration());

            Assert.That(node.Connections.TryAddConnection(I18NString.Create("A CPO"),
                                                          URL.Parse($"ws://127.0.0.1:{TestPorts.Free()}/cpo"),
                                                          "CPO", true, null, null,
                                                          out var connectionId, out var error,
                                                          OCPIVersion: "2.2.1"),
                        Is.True, error);

            var peer = node.Connections.PeerOf(connectionId!)!;

            Assert.Multiple(() => {
                Assert.That(node.ConnectingOf(ConnectionUse.OCPI).Actions,                                Is.SameAs(Catalogue));
                Assert.That(node.Connections.GetPeerRightsProfile(ConnectionUse.OCPI, "peer.observer"),   Is.Not.Null);
                Assert.That(node.Connections.GetPeerRightsProfile(ConnectionUse.OCPI, "peer.service"),    Is.Not.Null);
                Assert.That(node.PeerProfileOf(peer).Id,                                                  Is.EqualTo("peer.observer"));
                Assert.That(node.WhyMayNotSend(peer, ConnectionUse.OCPI, "Push",      null),              Is.Null);
                Assert.That(node.WhyMayNotSend(peer, ConnectionUse.OCPI, "SetThings", null),              Does.Contain("things:edit"));
            });

            Assert.That(node.Connections.TryUpdatePeer(peer.Id, null, null, null, null,
                                                       new JObject(new JProperty("inbound",  new JArray()),
                                                                   new JProperty("outbound", new JArray("things:edit"))),
                                                       out error),
                        Is.True, error);

            peer = node.Connections.PeerOf(connectionId!)!;

            Assert.Multiple(() => {
                Assert.That(node.PeerProfileOf(peer).Id,                                                  Is.EqualTo(ConnectionStore.OwnRightsId));
                Assert.That(node.WhyMayNotSend(peer, ConnectionUse.OCPI, "SetThings", null),              Is.Null);
                Assert.That(node.WhyMayNotSend(peer, ConnectionUse.OCPI, "Push",      null),              Does.Contain("things:read"));
            });

        }

        #endregion

    }

}
