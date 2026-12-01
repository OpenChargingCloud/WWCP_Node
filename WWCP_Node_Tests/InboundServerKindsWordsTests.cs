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

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;

using cloud.charging.open.protocols.WWCP.SSH;
using cloud.charging.open.protocols.WWCP.WebSockets;
using cloud.charging.open.protocols.WWCP.NetworkingNode;
using cloud.charging.open.protocols.WWCP.Node.Logins;
using cloud.charging.open.protocols.WWCP.Node.Serving;
using cloud.charging.open.protocols.WWCP.Node.TestKit;
using cloud.charging.open.protocols.WWCP.Node.Connections;
using cloud.charging.open.protocols.WWCP.Node.SecureShell;
using cloud.charging.open.protocols.WWCP.Node.Configuration;

using ConnectionType = cloud.charging.open.protocols.WWCP.Node.Connections.ConnectionType;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// What a kind of node says of its port and does with its SSH subsystem
    /// itself - as the station port of a node of OCPP does: the port named as
    /// the kind names it, what is said when it listens and stops, a subsystem
    /// the kind shares with something else put on and taken off by the kind,
    /// and the servers found by their version (round 1b of
    /// Node-Connections-Concept.md).
    /// </summary>
    [TestFixture]
    public class InboundServerKindsWordsTests
    {

        #region (class) TestNetworkingNode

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

        #endregion

        #region (class) KindsServer

        /// <summary>
        /// A message server whose kind names its port, says what it does itself,
        /// and shares its subsystem with something else.
        /// </summary>
        private sealed class KindsServer(WWCPNode               Node,
                                         MessageServerProtocol  Protocol,
                                         MessageServerSetup     Setup) : MessageServer(Node, Protocol, Setup)
        {

            public readonly List<String>  Said      = [];
            public          Int32         PutOn;
            public          Int32         TakenOff;

            protected override String PortText
                => "the port of the tests";

            protected override void SayListening()
                => Said.Add("listening");

            protected override void SayStopped()
                => Said.Add("stopped");

            protected override void SayServedOverSSH()
                => Said.Add("served over SSH");

            protected override void SayNoLongerServedOverSSH(String Why)
                => Said.Add("no longer served over SSH");

            public readonly List<Boolean>  HTTP3Taken  = [];

            protected override void TakeHTTP3(Boolean Accept)
            {
                base.TakeHTTP3(Accept);
                HTTP3Taken.Add(Accept);
            }

            protected override String? PutOnSSH(SSHSubsystem Subsystem)
            {
                PutOn++;
                return null;
            }

            protected override void TakeOffSSH()
                => TakenOff++;

        }

        #endregion

        #region (class) TestNode

        private sealed class TestNode : WWCPNode
        {

            public TestNetworkingNode  Networking    { get; } = new ();

            public KindsServer         OCPIServer    { get; }

            public TestNode(String                      Directory,
                            MessageServerConfiguration  Configuration,
                            Boolean                     StoreAfterwards  = false,
                            Boolean                     NoStore          = false)

                : base(HTTPPort:              TestPorts.Free(),
                       AccountsPath:          Path.Combine(Directory, "accounts"),
                       ConfigFile:            new WWCPConfigFile(Path.Combine(Directory, WWCPConfigFile.DefaultFileName)),
                       CertificatesPath:      Path.Combine(Directory, "certificates"),
                       CertificateListeners:  [ Listener ],
                       LogToConsole:          false,
                       BridgeDebugLog:        false)

            {

                if (!StoreAfterwards && !NoStore)
                    UseTheStore();

                OCPIServer = AddInboundServer(
                                 new KindsServer(
                                     this,
                                     new MessageServerProtocol(
                                         "OCPI",
                                         ConnectionUse.OCPI,
                                         [ "2.2.1", "2.3.0" ],
                                         version    => [ $"ocpi{version}" ],
                                         connection => [ $"ocpi{connection.OCPIVersion}" ],
                                         Subsystem,
                                         () => Networking,
                                         (version, settings) => Networking.AttachWebSocketServer(settings),
                                         Networking.AttachSshServer
                                     ),
                                     new MessageServerSetup(
                                         Configuration,
                                         IPPort.Parse(2357),
                                         Listener,
                                         "roaming partner",
                                         new WebSocketSignInWords {
                                             Port         = "the port of the tests",
                                             Who          = "A roaming partner",
                                             PinnedLogin  = "the roaming partner",
                                             Realm        = "OCPI",
                                             Tags         = [ "ocpi", "partner" ],
                                             InboundTags  = [ "ocpi", "partner" ]
                                         },
                                         [ "ocpi", "partner" ],
                                         Port: ThePort
                                     )
                                 )
                             );

                if (StoreAfterwards)
                    UseTheStore();

            }

            private void UseTheStore()

                => UseConnections(new ConnectionRules {
                                      Types                  = [ ConnectionType.CPO, ConnectionType.EMSP ],
                                      OCPP1_6                = false,
                                      NamesTheNodeItLeadsTo  = false
                                  },
                                  "hub@tests",
                                  "ocpi");

        }

        #endregion

        #region Data

        private const           String    Listener   = "ocpi";
        private const           String    Subsystem  = "ocpi@tests.open.charging.cloud";
        private static readonly NodePort  ThePort    = new ("The port of the tests");

        private String     directory  = default!;
        private TestNode?  node;

        #endregion

        #region SetUp / TearDown

        [SetUp]
        public void MakeADirectory()
        {
            directory = TestNodes.TemporaryDirectory("inbound-words");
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


        #region (private static) Section(SSH)

        private static MessageServerConfiguration Section(Boolean SSH = false)

            => new (
                   Enabled:               true,
                   Address:               IPv4Address.Parse("127.0.0.1"),
                   TCPPort:               TestPorts.Free(),
                   ClientAuthentication:  [ WebSocketClientAuthentication.HTTPAuthWithoutTLS ],
                   SSH:                   new MessageServerSSH(Enabled: SSH)
               );

        #endregion

        #region (private) Start(SSH)

        private async Task<TestNode> Start(Boolean SSH = false)
        {

            // On fresh ports where one was taken under it before it was bound.
            node = await TestPorts.StartedOnFreshPorts(() => new TestNode(directory, Section(SSH)));

            return node;

        }

        #endregion


        #region WhatIsSaid_IsTheKinds()

        /// <summary>
        /// What is said when the port listens and stops is the kind's, and the
        /// port is the one of the kind's setup.
        /// </summary>
        [Test]
        public async Task WhatIsSaid_IsTheKinds()
        {

            var node = await Start();

            Assert.Multiple(() => {
                Assert.That(node.OCPIServer.Running,  Is.True);
                Assert.That(node.OCPIServer.Port,     Is.SameAs(ThePort));
                Assert.That(node.OCPIServer.Said,     Is.EqualTo(new[] { "listening" }));
            });

            node.OCPIServer.UpdateSettings(new MessageServerConfiguration(Enabled: false));
            await node.OCPIServer.ApplySettings();

            Assert.That(node.OCPIServer.Said, Is.EqualTo(new[] { "listening", "stopped" }));

        }

        #endregion

        #region ASubsystemTheKindShares_IsPutOnAndTakenOffByTheKind()

        /// <summary>
        /// A subsystem the kind shares is put on and taken off by the kind: the
        /// node's SSH server is not given it by the server.
        /// </summary>
        [Test]
        public async Task ASubsystemTheKindShares_IsPutOnAndTakenOffByTheKind()
        {

            var node = await Start(SSH: true);

            Assert.Multiple(() => {
                Assert.That(node.OCPIServer.OverSSHServed,                                       Is.True);
                Assert.That(node.OCPIServer.PutOn,                                               Is.EqualTo(1));
                Assert.That(node.OCPIServer.Said,                                                Does.Contain("served over SSH"));
                Assert.That(node.SSHSubsystems.Any(subsystem => subsystem.Name == Subsystem),    Is.False);
            });

            node.OCPIServer.UpdateSettings(new MessageServerConfiguration(SSH: new MessageServerSSH(Enabled: false)));
            await node.OCPIServer.ApplySettings();

            Assert.Multiple(() => {
                Assert.That(node.OCPIServer.OverSSHServed,  Is.False);
                Assert.That(node.OCPIServer.TakenOff,       Is.EqualTo(1));
                Assert.That(node.OCPIServer.Said,           Does.Contain("no longer served over SSH"));
            });

        }

        #endregion

        #region ARefusalOverSSH_IsSaid_AsTheSectionSays(Says)

        /// <summary>
        /// Why a login was turned away over SSH is said as why it was turned
        /// away over a WebSocket: where the section does not switch the logging
        /// of the sign-ins off.
        /// </summary>
        [TestCase(true)]
        [TestCase(false)]
        public async Task ARefusalOverSSH_IsSaid_AsTheSectionSays(Boolean Says)
        {

            var node   = await Start(SSH: true);
            var login  = User_Id.Parse("partner-without-passwords");
            var secret = RandomExtensions.RandomString(32);

            // Its password is right, and its group takes no passwords.
            Assert.That(node.OCPIServer.Logins.TrySetPasswordAuthentication(login, secret, null, null, out var error),                         Is.True, error);
            Assert.That(node.OCPIServer.Logins.TryAddOrUpdateGroup("noPasswords", "No passwords", true, [ AuthMethod.TOTP ], null, null, out error),  Is.True, error);
            Assert.That(node.OCPIServer.Logins.TrySetGroup(login, "noPasswords", out error),                                                       Is.True, error);

            node.OCPIServer.UpdateSettings(new MessageServerConfiguration(Logging: new MessageServerLogging(Authentication: Says)));

            var said = new List<String>();
            node.Log.OnLogged += entry => { lock (said) said.Add(entry.Message); };

            var signIns = node.SSHLoginOf(login).SignIns;

            Assert.That(signIns, Is.Not.Null);
            Assert.That(await signIns!.AuthorizePasswordAsync(login, secret, System.Net.IPAddress.Loopback), Is.False);

            lock (said)
                Assert.That(said.Any(message => message.Contains("signing in over SSH was turned away")), Is.EqualTo(Says));

        }

        #endregion

        #region HTTP3_IsAskedAgain_OnlyWhereTheSectionAsksOtherwise()

        /// <summary>
        /// A change of something else while the port runs is no reason to take
        /// HTTP/3 or not anew - and to say again that it is not taken.
        /// </summary>
        [Test]
        public async Task HTTP3_IsAskedAgain_OnlyWhereTheSectionAsksOtherwise()
        {

            var node = await Start();

            Assert.That(node.OCPIServer.HTTP3Taken, Is.EqualTo(new[] { false }));

            node.OCPIServer.UpdateSettings(new MessageServerConfiguration(Logging: new MessageServerLogging(Pings: true)));
            await node.OCPIServer.ApplySettings();

            Assert.That(node.OCPIServer.HTTP3Taken, Is.EqualTo(new[] { false }), "Nothing of HTTP/3 was changed.");

            node.OCPIServer.UpdateSettings(new MessageServerConfiguration(HTTP3: true));
            await node.OCPIServer.ApplySettings();

            Assert.That(node.OCPIServer.HTTP3Taken, Is.EqualTo(new[] { false, false }), "Asked for, and not taken without TLS.");

        }

        #endregion

        #region AServerTheKindMade_MayComeBeforeTheConnectionStore()

        /// <summary>
        /// A server the kind made may be kept by the node before the kind built
        /// its connection store - as a CSMS builds its station port first -,
        /// and is started once there is one; with none, it is not.
        /// </summary>
        [Test]
        public async Task AServerTheKindMade_MayComeBeforeTheConnectionStore()
        {

            node = await TestPorts.StartedOnFreshPorts(() => new TestNode(directory, Section(), StoreAfterwards: true));

            Assert.That(node.OCPIServer.Running, Is.True);

            await node.DisposeAsync();

            node = new TestNode(directory, Section(), NoStore: true);

            Assert.That(async () => await node.Start(), Throws.InvalidOperationException.With.Message.Contains("connection store"));

        }

        #endregion

        #region TheServers_AreFoundByTheirVersion()

        /// <summary>
        /// The server of a version, over a WebSocket and over SSH, is found by
        /// it - and none of a version it does not serve.
        /// </summary>
        [Test]
        public async Task TheServers_AreFoundByTheirVersion()
        {

            var node = await Start();

            Assert.Multiple(() => {
                Assert.That(node.OCPIServer.ServerOf   ("2.2.1"),  Is.SameAs(node.OCPIServer.Servers.   First()));
                Assert.That(node.OCPIServer.ServerOf   ("2.3.0"),  Is.SameAs(node.OCPIServer.Servers.   Last()));
                Assert.That(node.OCPIServer.SshServerOf("2.3.0"),  Is.SameAs(node.OCPIServer.SshServers.Last()));
                Assert.That(node.OCPIServer.ServerOf   ("2.1.1"),  Is.Null);
            });

        }

        #endregion

    }

}
