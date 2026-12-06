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

using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.Connections;

using ConnectionType = cloud.charging.open.protocols.WWCP.Node.Connections.ConnectionType;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// A connection to an energy meter over wss:// believes its meter as a
    /// meter read over Modbus/TLS is believed: by the roots kept for "meter"
    /// and the groups of roots "meterca-&lt;group&gt;", and not by the roots
    /// kept for the back ends - which still vouch for every other connection.
    /// See the white paper "Secure Modbus", section 9.5.
    /// </summary>
    /// <remarks>
    /// Asked of the judgement of a connection directly, with the chain a
    /// handshake hands over for a root the machine does not know: only a root
    /// of the node's own store can anchor it.
    /// </remarks>
    public class MeterConnectionRootsTests
    {

        #region Data

        private const String  Server  = "meter.example.org";

        private String  directory  = "";

        #endregion

        #region Setup / TearDown

        [SetUp]
        public void Setup()
        {
            directory = Path.Combine(Path.GetTempPath(), "node-meterroots-" + Guid.NewGuid().ToString("N")[..12]);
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
            catch (Exception)
            { }
        }

        #endregion


        #region (helpers)

        /// <summary>
        /// A node with a store of connections of its own, as a kind of node
        /// builds one.
        /// </summary>
        private sealed class ANode : WWCPNode
        {

            public ANode(String Directory, String Configuration)

                : base(AccountsPath:      Path.Combine(Directory, "accounts"),
                       ConfigFile:        new WWCPConfigFile(Configuration),
                       CertificatesPath:  Path.Combine(Directory, "certificates"),
                       LogToConsole:      false,
                       BridgeDebugLog:    false)

            {

                Connections = new ConnectionStore(Path.Combine(Directory, ConnectionStore.DefaultDirectoryName),
                                                  TimeProvider,
                                                  NodeNoun,
                                                  new ConnectionRules {
                                                      Types = [ ConnectionType.CSMS, ConnectionType.EnergyMeter ]
                                                  });

            }

        }

        private WWCPNode Node()
        {

            var configuration = Path.Combine(directory, WWCPConfigFile.DefaultFileName);

            File.WriteAllText(configuration, "{ }");

            return new ANode(directory, configuration);

        }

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

            var request = new CertificateRequest($"CN={Server}", key, HashAlgorithmName.SHA256);
            var names   = new SubjectAlternativeNameBuilder();

            names.AddDnsName(Server);

            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([ new Oid("1.3.6.1.5.5.7.3.1") ], false));
            request.CertificateExtensions.Add(names.Build());
            request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(Issuer, true, false));

            return request.Create(Issuer, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(90), Guid.NewGuid().ToByteArray());

        }

        /// <summary>
        /// Put the root into the node's store, kept for the given usages alone.
        /// </summary>
        private static void Keep(WWCPNode Node, X509Certificate2 Root, params String[] Usages)
        {

            Assert.That(Node.Certificates.Import(Encoding.ASCII.GetBytes(Root.ExportCertificatePem()), CertificateKind.TLSRoot, null, null, out var entry, out var error),
                        Is.True, error);

            Assert.That(Node.Certificates.SetUsages(entry!.Id, Usages, out _, out error),
                        Is.True, error);

        }

        /// <summary>
        /// A connection over wss:// to the server, of the given type, held to
        /// the given group of roots where one is given.
        /// </summary>
        private static String Connection(WWCPNode Node, String Type, String? RootGroup = null)
        {

            Assert.That(Node.Connections.TryAddConnection(I18NString.Create("The server"),
                                                          URL.Parse($"wss://{Server}:8443/cs001"),
                                                          Type,
                                                          false,
                                                          null,
                                                          null,
                                                          out var id,
                                                          out var error,
                                                          Pins: RootGroup is null
                                                                    ? null
                                                                    : new ServerPinsChange(ServerPins.None with { RootGroup = RootGroup })),
                        Is.True, error);

            return id!;

        }

        /// <summary>
        /// The node's judgement of the leaf, shown by the server of the
        /// connection, with the chain a handshake hands over for a root the
        /// machine does not know.
        /// </summary>
        private static ServerJudgement Judge(WWCPNode Node, String ConnectionId, X509Certificate2 Leaf)
        {

            using var chain = new X509Chain();

            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;

            var errors = chain.Build(Leaf) ? SslPolicyErrors.None : SslPolicyErrors.RemoteCertificateChainErrors;

            return Node.JudgeConnection(ConnectionId,
                                        Node.Connections.CopyOf(ConnectionId)!.URL,
                                        Leaf,
                                        chain,
                                        errors);

        }

        #endregion


        #region AnEnergyMeter_IsBelievedByARootKeptForMeters()

        /// <summary>
        /// A root kept for "meter" vouches for a meter read over wss://, and the
        /// judgement is remembered as a meter's.
        /// </summary>
        [Test]
        public async Task AnEnergyMeter_IsBelievedByARootKeptForMeters()
        {

            using var root = Root("Meter Root");
            using var leaf = Leaf(root);

            await using var node = Node();

            Keep(node, root, CertificateUsages.Meter);

            var id        = Connection(node, "EnergyMeter");
            var judgement = Judge(node, id, leaf);

            Assert.Multiple(() => {
                Assert.That(judgement.Accepted,                                          Is.True,     String.Join(" | ", judgement.Steps.Select(step => step.Text)));
                Assert.That(node.CertificateUsageOf(node.Connections.CopyOf(id)),        Is.EqualTo(CertificateUsages.Meter));
                Assert.That(node.LastJudgementOf(CertificateUsages.Meter, Server),       Is.Not.Null);
                Assert.That(node.LastJudgementOf(WWCPNode.OCPPCertificateUsage, Server), Is.Null);
            });

        }

        #endregion

        #region AnEnergyMeter_IsNotBelievedByARootKeptForBackEnds()

        /// <summary>
        /// A root kept for the back ends ("ocpp") does not vouch for a meter.
        /// </summary>
        [Test]
        public async Task AnEnergyMeter_IsNotBelievedByARootKeptForBackEnds()
        {

            using var root = Root("Back End Root");
            using var leaf = Leaf(root);

            await using var node = Node();

            Keep(node, root, WWCPNode.OCPPCertificateUsage);

            var judgement = Judge(node, Connection(node, "EnergyMeter"), leaf);

            Assert.Multiple(() => {
                Assert.That(judgement.Accepted,  Is.False);
                Assert.That(judgement.Outcome,   Is.EqualTo("untrusted"));
            });

        }

        #endregion

        #region ABackEnd_IsStillBelievedByARootKeptForBackEnds_AndNotByOneKeptForMeters()

        /// <summary>
        /// Every other connection is judged as before: by the roots kept for
        /// the back ends, and not by those kept for meters.
        /// </summary>
        [Test]
        public async Task ABackEnd_IsStillBelievedByARootKeptForBackEnds_AndNotByOneKeptForMeters()
        {

            using var backEndRoot = Root("Back End Root");
            using var meterRoot   = Root("Meter Root");
            using var backEnd     = Leaf(backEndRoot);
            using var meter       = Leaf(meterRoot);

            await using var node = Node();

            Keep(node, backEndRoot, WWCPNode.OCPPCertificateUsage);
            Keep(node, meterRoot,   CertificateUsages.Meter);

            var id = Connection(node, "CSMS");

            Assert.Multiple(() => {
                Assert.That(node.CertificateUsageOf(node.Connections.CopyOf(id)),  Is.EqualTo(WWCPNode.OCPPCertificateUsage));
                Assert.That(Judge(node, id, backEnd).Accepted,                     Is.True);
                Assert.That(Judge(node, id, meter).Accepted,                       Is.False);
            });

        }

        #endregion

        #region AnEnergyMeter_HeldToAGroup_IsAnchoredAtTheMetersGroupOfThatName()

        /// <summary>
        /// A meter held to the group "vendor-a" is anchored at the roots marked
        /// "meterca-vendor-a" - and not at those marked "ocppca-vendor-a".
        /// </summary>
        [Test]
        public async Task AnEnergyMeter_HeldToAGroup_IsAnchoredAtTheMetersGroupOfThatName()
        {

            using var meterGroupRoot   = Root("Vendor A Meter Root");
            using var backEndGroupRoot = Root("Vendor A Back End Root");
            using var byMeterGroup     = Leaf(meterGroupRoot);
            using var byBackEndGroup   = Leaf(backEndGroupRoot);

            await using var node = Node();

            Keep(node, meterGroupRoot,   CertificateUsages.Meter,        ServerPins.MarkOf(CertificateUsages.Meter,        "vendor-a"));
            Keep(node, backEndGroupRoot, WWCPNode.OCPPCertificateUsage,  ServerPins.MarkOf(WWCPNode.OCPPCertificateUsage,  "vendor-a"));

            var id = Connection(node, "EnergyMeter", RootGroup: "vendor-a");

            var refused = Judge(node, id, byBackEndGroup);

            Assert.Multiple(() => {
                Assert.That(Judge(node, id, byMeterGroup).Accepted,                   Is.True);
                Assert.That(refused.Accepted,                                         Is.False);
                Assert.That(refused.Steps.Select(step => step.Text),                  Has.Some.Contains("'meterca-vendor-a'"));
            });

        }

        #endregion

    }

}
