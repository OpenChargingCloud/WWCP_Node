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

using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

using cloud.charging.open.protocols.WWCP.NetworkingNode;
using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.Connections;
using cloud.charging.open.protocols.WWCP.Node.OpenADR;
using cloud.charging.open.protocols.WWCP.Node.PKI;
using cloud.charging.open.protocols.WWCP.Node.Streams;
using cloud.charging.open.protocols.WWCP.Node.TestKit;

using ConnectionType = cloud.charging.open.protocols.WWCP.Node.Connections.ConnectionType;
using IPAddress      = System.Net.IPAddress;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// A wss:// connection that was believed through a root of this node's
    /// store is let go of once that root no longer vouches for its server -
    /// deleted, switched off, or kept for something else -, and one that was
    /// changed or switched off is hung up, whatever it carries.
    /// </summary>
    /// <remarks>
    /// Against a WebSocket server on this machine, whose root the machine does
    /// not know: only a root of the node's own store can anchor it.
    /// </remarks>
    [TestFixture]
    public class ConnectionRootsTests
    {

        #region (class) ANode

        private const String AProtocolsSubprotocol = "tests.connectionroots";

        private sealed class ANetworkingNode() : AWWCPNetworkingNode(NetworkingNode_Id.Parse("tests"));

        /// <summary>
        /// A protocol whose connections are WebSockets of a networking node, as
        /// OCPP's are.
        /// </summary>
        private sealed class AProtocol(WWCPNode Node) : ConnectingProtocol(Node)
        {

            private readonly ANetworkingNode networkingNode = new ();

            public override IEnumerable<AWWCPNetworkingNode> ConnectingNodes
                => [ networkingNode ];

            public override AWWCPNetworkingNode? ConnectingNodeOrNoneOf(ConnectionEntry Connection)
                => networkingNode;

            public override String[] SubProtocolsOf(ConnectionEntry Connection)
                => [ AProtocolsSubprotocol ];

        }

        private sealed class ANode : WWCPNode
        {

            public ANode(String Directory)

                : base(HTTPPort:          TestPorts.Free(),
                       AccountsPath:      Path.Combine(Directory, "accounts"),
                       ConfigFile:        new WWCPConfigFile(Path.Combine(Directory, WWCPConfigFile.DefaultFileName)),
                       CertificatesPath:  Path.Combine(Directory, "certificates"),
                       LogToConsole:      false,
                       BridgeDebugLog:    false)

            {

                UseConnections(new ConnectionRules {
                                   Types = [ ConnectionType.CSMS, ConnectionType.PKI, ConnectionType.GridOperator ]
                               },
                               "node@tests");

                SetConnectingOf(ConnectionUse.OCPP, new AProtocol(this));

            }

        }

        #endregion

        #region Data

        private const String              CSMS        = "CSMS";
        private const String              PKI         = "PKI";
        private const String              GridREST    = "GridOperator, REST";
        private const String              GridMessage = "GridOperator, messages";

        private String                    directory   = "";
        private X509Certificate2          root        = default!;
        private X509Certificate2          leaf        = default!;
        private StreamWebSocketServer     server      = default!;
        private ANode                     node        = default!;

        /// <summary>
        /// The connections that came in, and whether each is open still.
        /// </summary>
        private readonly ConcurrentDictionary<WebSocketServerConnection, Boolean> arrived = new ();

        #endregion

        #region Setup / TearDown

        [SetUp]
        public async Task Setup()
        {

            arrived.Clear();

            directory  = Path.Combine(Path.GetTempPath(), "node-connectionroots-" + Guid.NewGuid().ToString("N")[..12]);
            Directory.CreateDirectory(directory);

            File.WriteAllText(Path.Combine(directory, WWCPConfigFile.DefaultFileName),
                              """{ "nts": { "groups": { "legal": { "enabled": false } } }, "dns": { "servers": [ "192.0.2.1" ], "maxRetries": 0 } }""");

            root       = Root("Back End Root");
            leaf       = Leaf(root);

            server     = new StreamWebSocketServer(
                             IPv4Address.Localhost,
                             IPPort.Zero,
                             [ PKIWireNames.Subprotocol,
                               OpenADRWireNames.SubprotocolOf(OpenADRBinding.REST),
                               OpenADRWireNames.SubprotocolOf(OpenADRBinding.Messages),
                               AProtocolsSubprotocol ],
                             "tests",
                             I18NString.Create("A server whose root only the node's store knows"),
                             (_, _) => leaf,
                             ClientCertificateValidator:  null,
                             ClientCertificateRequired:   false,
                             CheckCertificateRevocation:  false
                         );

            server.OnNewWebSocketConnection += (timestamp, itself, connection, shared, selected, eventTrackingId, cancellationToken) => {
                arrived[connection] = true;
                return Task.CompletedTask;
            };

            server.OnCloseMessageReceived   += (timestamp, itself, connection, frame, eventTrackingId, statusCode, reason, cancellationToken) => {
                arrived[connection] = false;
                return Task.CompletedTask;
            };

            server.OnTCPConnectionClosed    += (timestamp, itself, connection, eventTrackingId, reason, cancellationToken) => {
                arrived[connection] = false;
                return Task.CompletedTask;
            };

            await server.Start();

            node       = await TestPorts.StartedOnFreshPorts(() => new ANode(directory));

        }

        [TearDown]
        public async Task TearDown()
        {

            if (node is not null)
                await node.DisposeAsync();

            await server.Shutdown(Wait: false);
            server.Dispose();

            leaf.Dispose();
            root.Dispose();

            try
            {
                if (Directory.Exists(directory))
                    Directory.Delete(directory, recursive: true);
            }
            catch (Exception)
            { }

        }

        #endregion


        #region (helpers)

        private static X509Certificate2 Root(String Name)
        {

            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

            var request = new CertificateRequest($"CN={Name}", key, HashAlgorithmName.SHA256);

            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

            return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(365));

        }

        private static X509Certificate2 Leaf(X509Certificate2 Issuer)
        {

            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

            var request = new CertificateRequest("CN=127.0.0.1", key, HashAlgorithmName.SHA256);
            var names   = new SubjectAlternativeNameBuilder();

            names.AddIpAddress(IPAddress.Loopback);

            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([ new Oid("1.3.6.1.5.5.7.3.1") ], false));
            request.CertificateExtensions.Add(names.Build());
            request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(Issuer, true, false));

            using var issued  = request.Create(Issuer, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(90), Guid.NewGuid().ToByteArray());
            using var withKey = issued.CopyWithPrivateKey(key);

            // As Windows wants a key it is to use in a handshake.
            return X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pfx), null);

        }

        /// <summary>
        /// Put the root into the node's store, kept for the given usages alone.
        /// </summary>
        private String Keep(X509Certificate2 Root, params String[] Usages)
        {

            Assert.That(node.Certificates.Import(Encoding.ASCII.GetBytes(Root.ExportCertificatePem()), CertificateKind.TLSRoot, null, null, out var entry, out var error),
                        Is.True, error);

            Assert.That(node.Certificates.SetUsages(entry!.Id, Usages, out _, out error),
                        Is.True, error);

            return entry.Id;

        }

        /// <summary>
        /// A connection to the server that connects by itself, carrying what is
        /// asked for.
        /// </summary>
        private String Connect(String What)
        {

            Assert.That(node.Connections.TryAddConnection(I18NString.Create(What),
                                                          URL.Parse($"wss://127.0.0.1:{server.IPPort}/node001"),
                                                          What.Split(',')[0],
                                                          true,
                                                          null,
                                                          null,
                                                          out var id,
                                                          out var error,
                                                          OpenADRBinding:  What == GridREST ? "rest" : What == GridMessage ? "messages" : null),
                        Is.True, error);

            return id!;

        }

        private Int32 Open
            => arrived.Values.Count(open => open);

        private static async Task<Boolean> Until(Func<Boolean> Condition, Int32 Seconds = 20)
        {

            for (var tries = 0; tries < Seconds * 20; tries++)
            {

                if (Condition())
                    return true;

                await Task.Delay(50);

            }

            return Condition();

        }

        private String Said()
            => String.Join(Environment.NewLine, node.Log.Recent(200, 0, null).Select(entry => entry.Message));

        #endregion


        #region AConnectionIsLetGoOf_OnceItsRootNoLongerVouches(What, How)

        /// <summary>
        /// A connection believed through a root of the store is closed once that
        /// root is deleted, switched off, or kept for something else - and is
        /// not made again, as nobody vouches for its server then.
        /// </summary>
        [Test]
        public async Task AConnectionIsLetGoOf_OnceItsRootNoLongerVouches([Values(CSMS, PKI, GridREST, GridMessage)]  String  What,
                                                                          [Values("deleted", "keptForSomethingElse")]  String  How)
        {

            var rootId     = Keep(root, WWCPNode.OCPPCertificateUsage);
            var id         = Connect(What);

            Assert.That(await Until(() => Open == 1),  Is.True,  "never connected: " + Said());

            String? error;

            Assert.That(How == "deleted"
                            ? node.Certificates.Remove   (rootId, out error)
                            : node.Certificates.SetUsages(rootId, [ CertificateUsages.DNS ], out _, out error),
                        Is.True, error);

            var closed     = await Until(() => Open == 0);

            // Time enough to be made again, were its server still believed.
            await Task.Delay(TimeSpan.FromSeconds(2));

            using (Assert.EnterMultipleScope())
            {
                Assert.That(closed,                                              Is.True,           "still open: " + Said());
                Assert.That(Open,                                                Is.Zero,           "made again, though nobody vouches for its server");
                Assert.That(Said(),                                              Does.Contain("no longer vouches for it"));
                Assert.That(node.ConnectionStates.GetValueOrDefault(id)?.Status, Is.Not.EqualTo(ConnectionStatus.Connected));
            }

        }

        #endregion

        #region AConnectionIsMadeAnew_WhereAnotherRootVouches(What)

        /// <summary>
        /// Where the root was issued anew and the old one is deleted, the
        /// connection is let go of and made again through the new one.
        /// </summary>
        [Test]
        public async Task AConnectionIsMadeAnew_WhereAnotherRootVouches([Values(CSMS, PKI, GridREST, GridMessage)] String What)
        {

            var rootId     = Keep(root, WWCPNode.OCPPCertificateUsage);
            var id         = Connect(What);

            Assert.That(await Until(() => Open == 1),  Is.True,  "never connected: " + Said());

            using var key  = root.GetECDsaPrivateKey()!;
            var request    = new CertificateRequest(root.SubjectName, key, HashAlgorithmName.SHA256);

            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

            using var anew = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(700));

            Keep(anew, WWCPNode.OCPPCertificateUsage);

            Assert.That(node.Certificates.Remove(rootId, out var error),  Is.True,  error);

            Assert.That(await Until(() => arrived.Count >= 2 && Open == 1),  Is.True,  "not made anew: " + Said());

            Assert.That(await Until(() => node.ConnectionStates.GetValueOrDefault(id)?.Status == ConnectionStatus.Connected),  Is.True,  Said());

        }

        #endregion

        #region AConnectionStays_WhereItsRootStillVouches(What)

        /// <summary>
        /// A change of the store that leaves its root alone leaves the
        /// connection alone: another root deleted, the root itself told it is
        /// for something else as well.
        /// </summary>
        [Test]
        public async Task AConnectionStays_WhereItsRootStillVouches([Values(CSMS, PKI, GridREST, GridMessage)] String What)
        {

            using var other = Root("Another Root");

            var rootId      = Keep(root,  WWCPNode.OCPPCertificateUsage);
            var otherId     = Keep(other, WWCPNode.OCPPCertificateUsage);

            Connect(What);

            Assert.That(await Until(() => Open == 1),  Is.True,  "never connected: " + Said());

            Assert.That(node.Certificates.Remove   (otherId, out var error),                                                                  Is.True,  error);
            Assert.That(node.Certificates.SetUsages(rootId, [ WWCPNode.OCPPCertificateUsage, CertificateUsages.DNS ], out _, out error),       Is.True,  error);

            await Task.Delay(TimeSpan.FromSeconds(4));

            using (Assert.EnterMultipleScope())
            {
                Assert.That(Open,           Is.EqualTo(1),  Said());
                Assert.That(arrived.Count,  Is.EqualTo(1),  "made anew for nothing: " + Said());
            }

        }

        #endregion

        #region ConnectionsLostWithout_NamesThoseARootWouldTakeAlong(What)

        /// <summary>
        /// Before a root is deleted, the node says which connections it would
        /// take along: the one believed through it, for the service it was
        /// believed for - and none once another root vouches for its server.
        /// </summary>
        [Test]
        public async Task ConnectionsLostWithout_NamesThoseARootWouldTakeAlong([Values(CSMS, PKI, GridREST, GridMessage)] String What)
        {

            using var other  = Root("Another Root");

            var rootId       = Keep(root,  WWCPNode.OCPPCertificateUsage);
            var otherId      = Keep(other, WWCPNode.OCPPCertificateUsage);

            CertificateEntry TLSRoot(String Id)
                => node.Certificates.ByKind(CertificateKind.TLSRoot).Single(entry => entry.Id == Id);

            var before       = node.ConnectionsLostWithout(WWCPNode.OCPPCertificateUsage, TLSRoot(rootId));
            var id           = Connect(What);

            Assert.That(await Until(() => Open == 1),  Is.True,  "never connected: " + Said());

            var without      = node.ConnectionsLostWithout(WWCPNode.OCPPCertificateUsage, TLSRoot(rootId));
            var ofAnother    = node.ConnectionsLostWithout(WWCPNode.OCPPCertificateUsage, TLSRoot(otherId));
            var forAnother   = node.ConnectionsLostWithout(CertificateUsages.DNS,         TLSRoot(rootId));

            using var key    = root.GetECDsaPrivateKey()!;
            var request      = new CertificateRequest(root.SubjectName, key, HashAlgorithmName.SHA256);

            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

            using var anew   = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(700));

            Keep(anew, WWCPNode.OCPPCertificateUsage);

            var withAnother  = node.ConnectionsLostWithout(WWCPNode.OCPPCertificateUsage, TLSRoot(rootId));

            using (Assert.EnterMultipleScope())
            {
                Assert.That(before,                                     Is.Empty,                  "nothing was connected yet");
                Assert.That(without.Select(connection => connection.Id),  Is.EqualTo(new[] { id }),  Said());
                Assert.That(ofAnother,                                  Is.Empty,                  "the root of another server");
                Assert.That(forAnother,                                 Is.Empty,                  "believed for another service");
                Assert.That(withAnother,                                Is.Empty,                  "another root vouches");
                Assert.That(Open,                                       Is.EqualTo(1),             "asking cost the connection");
            }

        }

        #endregion

        #region AConnectionIsHungUp_OnceItIsTakenAway(What)

        /// <summary>
        /// A connection taken away while it is up is hung up, whatever it
        /// carries.
        /// </summary>
        [Test]
        public async Task AConnectionIsHungUp_OnceItIsTakenAway([Values(CSMS, PKI, GridREST, GridMessage)] String What)
        {

            Keep(root, WWCPNode.OCPPCertificateUsage);

            var id = Connect(What);

            Assert.That(await Until(() => Open == 1),                               Is.True,  "never connected: " + Said());
            Assert.That(node.Connections.TryRemoveConnection(id, out var error),    Is.True,  error);
            Assert.That(await Until(() => Open == 0),                               Is.True,  "still open: " + Said());

        }

        #endregion

    }

}
