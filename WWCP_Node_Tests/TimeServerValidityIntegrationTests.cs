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
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using Newtonsoft.Json.Linq;

using NUnit.Framework;

using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.X509;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Norn.NTS;

// Not WWCP's KeyPair, which the enclosing namespace would find first.
using NTSKeyPair = org.GraphDefined.Vanaheimr.Norn.NTS.KeyPair;

using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.Configuration;

using BCBigInteger = Org.BouncyCastle.Math.BigInteger;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// A node started with a clock 200 days behind, as one without a real-time
    /// clock may be: its legal time asks a time server whose certificate is
    /// valid only in the time the server knows, over a real key exchange.
    /// </summary>
    /// <remarks>
    /// Two of Norn's NTS servers on the loopback interface, both 200 days
    /// ahead of this machine: one with a certificate valid from 100 to 300
    /// days on, one with a certificate valid from 250 days on - which is not
    /// valid at the time it gives either.
    /// </remarks>
    [TestFixture]
    [Category("LocalIntegration")]
    public class TimeServerValidityIntegrationTests
    {

        #region Data

        private static readonly DomainName  hostname   = DomainName.Parse("ntske.test");
        private static readonly TimeSpan    ahead      = TimeSpan.FromDays(200);

        private static readonly IPPort      ntsKEPort  = FindFreeTCPPort();
        private static readonly IPPort      ntpPort    = FindFreeUDPPort();
        private static readonly IPPort      lateKEPort = FindFreeTCPPort();
        private static readonly IPPort      lateNTP    = FindFreeUDPPort();

        private X509Certificate2  ca        = default!;
        private X509Certificate2  served    = default!;
        private X509Certificate2  late      = default!;
        private NTSServer?        server;
        private NTSServer?        lateServer;

        private String            directory = "";

        #endregion

        #region (class) Ahead

        /// <summary>
        /// A clock the given time ahead of this machine's.
        /// </summary>
        private sealed class Ahead(TimeSpan By) : TimeProvider
        {
            public override DateTimeOffset GetUtcNow()
                => TimeProvider.System.GetUtcNow() + By;
        }

        #endregion

        #region OneTimeSetUp / OneTimeTearDown / Setup / TearDown

        [OneTimeSetUp]
        public async Task StartTheTimeServers()
        {

            ca           = TimeServerPinningTests.CA("NTS Test CA");

            using var key      = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var lateKey  = ECDsa.Create(ECCurve.NamedCurves.nistP256);

            served       = Leaf(key,     100, 300);
            late         = Leaf(lateKey, 250, 300);

            server       = Server(ntsKEPort,  ntpPort, served, key);
            lateServer   = Server(lateKEPort, lateNTP, late,   lateKey);

            await server.    Start();
            await lateServer.Start();

        }

        [OneTimeTearDown]
        public void StopTheTimeServers()
        {

            server?.    Dispose();
            lateServer?.Dispose();

            ca.    Dispose();
            served.Dispose();
            late.  Dispose();

        }

        [SetUp]
        public void Setup()
        {

            directory = Path.Combine(Path.GetTempPath(), "node-validity-live-" + Guid.NewGuid().ToString("N")[..12]);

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


        #region (helpers) Leaf(Key, From, To) / Server(...) / Node(KEPort, NTPPort, Flagged) / Metrological(Node, Since)

        /// <summary>
        /// A certificate for the test's host name, valid from and to the given
        /// number of days from now.
        /// </summary>
        private X509Certificate2 Leaf(ECDsa  Key,
                                      Int32  From,
                                      Int32  To)
        {

            var request = new CertificateRequest($"CN={hostname.Trimmed}", Key, HashAlgorithmName.SHA256);
            var names   = new SubjectAlternativeNameBuilder();

            names.AddDnsName(hostname.Trimmed);

            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([ new Oid("1.3.6.1.5.5.7.3.1") ], false));
            request.CertificateExtensions.Add(names.Build());

            return request.Create(ca, DateTimeOffset.UtcNow.AddDays(From), DateTimeOffset.UtcNow.AddDays(To), Guid.NewGuid().ToByteArray());

        }

        /// <summary>
        /// An NTS server 200 days ahead, showing the given certificate.
        /// </summary>
        private static NTSServer Server(IPPort            KEPort,
                                        IPPort            NTPPort,
                                        X509Certificate2  Certificate,
                                        ECDsa             Key)
        {

            var parameters = Key.ExportParameters(includePrivateParameters: true);
            var clock      = new Ahead(ahead);

            return new NTSServer(
                       NTSKEPort:           KEPort,
                       NTSPort:             NTPPort,
                       MasterKeysFilePath:  null,
                       TLSCertificate:      new X509CertificateParser().ReadCertificate(Certificate.RawData),
                       TLSPrivateKey:       new ECPrivateKeyParameters("ECDSA", new BCBigInteger(1, parameters.D), SecObjectIdentifiers.SecP256r1),
                       KeyPair:             new NTSKeyPair(
                                                Id:                  1,
                                                PrivateKey:          "2bs8BuOqUr5I9b8ksVdW3xTu8KmDr1fHLvusDxI34J4=".FromBASE64(),
                                                PublicKey:           "BNJ9BLZTcAeuPMHDDDXA0RiVNse8WH4b+/r/bA9HhDsDtTSBsrvmjbnA3w3JlC7ipvhHEkdGbFEIH+ZT0ZEekTA=".FromBASE64(),
                                                Description:         I18NString.Create(Languages.en, "Test public key"),
                                                EllipticCurve:       "secp256r1",
                                                SignatureAlgorithm:  "SHA256withECDSA",
                                                NotBefore:           clock.GetUtcNow().UtcDateTime,
                                                NotAfter:            clock.GetUtcNow().UtcDateTime.AddMonths(1)
                                            ),
                       TimeProvider:        clock
                   );

        }

        /// <summary>
        /// A node whose one time server is one of the test's, which trusts the
        /// test's CA as a TLS root.
        /// </summary>
        private WWCPNode Node(IPPort   KEPort,
                              IPPort   NTPPort,
                              Boolean  Flagged)
        {

            var configuration = Path.Combine(directory, WWCPConfigFile.DefaultFileName);

            File.WriteAllText(configuration, $$"""
                                              { "nts": { "groups": { "legal": { "servers": [ { "hostname": "{{hostname.Trimmed}}", "ntsKEPort": {{KEPort}}, "ntpPort": {{NTPPort}}{{(Flagged ? ", \"noCertTimeCheckAfterReboot\": true" : "")}} } ], "minServers": 1 } } } }
                                              """);

            // As in TimeServerPinningIntegrationTests: the name from the cache,
            // with no AAAA record.
            var dns  = new DNSClient(IPv4Address.Localhost, IPPort.Parse(9), QueryTimeout: TimeSpan.FromSeconds(1));

            dns.DNSCache.Add(
                DNSServiceName.Parse(hostname.ToString()),
                new A(hostname, DNSQueryClasses.IN, TimeSpan.FromHours(1), IPv4Address.Localhost)
            );

            dns.DNSCache.AddNoData(
                DNSServiceName.Parse(hostname.ToString()),
                DNSResourceRecordTypes.AAAA,
                TimeSpan.FromHours(1)
            );

            var node = new WWCPNode(
                           AccountsPath:      Path.Combine(directory, "accounts"),
                           ConfigFile:        new WWCPConfigFile(configuration),
                           CertificatesPath:  Path.Combine(directory, "certificates"),
                           DNSClient:         dns,
                           LogToConsole:      false,
                           BridgeDebugLog:    false
                       );

            Assert.That(node.Certificates.Import(System.Text.Encoding.ASCII.GetBytes(ca.ExportCertificatePem()),
                                                 CertificateKind.TLSRoot, null, "NTS Test CA", out _, out var error),
                        Is.True,
                        error);

            return node;

        }

        private static String[] Metrological(WWCPNode Node, UInt64 Since)

            => [.. Node.Log.Recent(200, Since, null).Where(entry => entry.Metrological).Select(entry => entry.Message)];

        private static String Said(ServerJudgement? Judgement)

            => String.Join(" | ", Judgement?.Steps.Select(step => step.Text) ?? []);

        #endregion


        #region AClockFarBehindFindsTheTimeWhereTheEntrySaysSo()

        /// <summary>
        /// The certificate is not valid by this machine's clock: believed before
        /// a time is found, the round finds the clock 200 days behind, and the
        /// next round believes it at the time found.
        /// </summary>
        [Test]
        public async Task AClockFarBehindFindsTheTimeWhereTheEntrySaysSo()
        {

            await using var node = Node(ntsKEPort, ntpPort, Flagged: true);

            var first      = await node.SyncTimeAsync();
            var unasked    = node.LastJudgementOf(hostname);

            // A new key exchange, judged at the time found: the first time
            // found forgot the one believed without its validity asked.
            var second     = await node.SyncTimeAsync();
            var atFound    = node.LastJudgementOf(hostname);

            Assert.Multiple(() => {
                Assert.That(first. Value<Boolean>("ok"),  Is.True,  first. ToString());
                Assert.That(unasked?.Outcome,            Is.EqualTo("accepted"),  Said(unasked));
                Assert.That(Said(unasked),               Does.Contain("noCertTimeCheckAfterReboot"));
                Assert.That(node.TimeFoundOffset,        Is.Not.Null);
                Assert.That((node.TimeFoundOffset!.Value - ahead).Duration(),  Is.LessThan(TimeSpan.FromMinutes(1)),  $"found {node.TimeFoundOffset}");
                Assert.That(second.Value<Boolean>("ok"),  Is.True,  second.ToString());
                Assert.That(atFound?.Outcome,            Is.EqualTo("accepted"),  Said(atFound));
                Assert.That(Said(atFound),               Does.Contain("at the time found"));
            });

        }

        #endregion

        #region WithoutTheEntrySayingSoAClockFarBehindFindsNoTime()

        /// <summary>
        /// The same server for an entry that says nothing: refused by this
        /// machine's clock, and no time.
        /// </summary>
        [Test]
        public async Task WithoutTheEntrySayingSoAClockFarBehindFindsNoTime()
        {

            await using var node = Node(ntsKEPort, ntpPort, Flagged: false);

            var result = await node.SyncTimeAsync();

            Assert.Multiple(() => {
                Assert.That(result.Value<Boolean>("ok"),              Is.False,  result.ToString());
                Assert.That(node.LastJudgementOf(hostname)?.Outcome,  Is.EqualTo("untrusted"));
                Assert.That(node.TimeFoundOffset,                     Is.Null);
                Assert.That(node.ClockIsSynchronised,                 Is.False);
            });

        }

        #endregion

        #region ACertificateNotValidAtTheTimeFoundDoesNotCount()

        /// <summary>
        /// The server's certificate is valid from 250 days on, and its time is
        /// 200 days on: believed at the handshake, its time does not count, and
        /// the round finds none - which the metrological log says.
        /// </summary>
        [Test]
        public async Task ACertificateNotValidAtTheTimeFoundDoesNotCount()
        {

            await using var node = Node(lateKEPort, lateNTP, Flagged: true);

            var before = node.Log.LastId;
            var result = await node.SyncTimeAsync();
            var said   = Metrological(node, before);

            Assert.Multiple(() => {
                Assert.That(result.Value<Boolean>("ok"),              Is.False,  result.ToString());
                Assert.That(node.LastJudgementOf(hostname)?.Outcome,  Is.EqualTo("accepted"));
                Assert.That(said,  Has.Some.Contains("is not valid at the time found"),  String.Join(" | ", said));
                Assert.That(node.TimeFoundOffset,                     Is.Null);
                Assert.That(node.ClockIsSynchronised,                 Is.False);
            });

        }

        #endregion


        #region (static) FindFreeTCPPort() / FindFreeUDPPort()

        private static IPPort FindFreeTCPPort()
        {

            var listener = new TcpListener(System.Net.IPAddress.Loopback, 0);

            listener.Start();

            var port = ((IPEndPoint) listener.LocalEndpoint).Port;

            listener.Stop();

            return IPPort.Parse((UInt16) port);

        }

        private static IPPort FindFreeUDPPort()
        {

            using var socket = new UdpClient(new IPEndPoint(System.Net.IPAddress.Loopback, 0));

            return IPPort.Parse((UInt16) ((IPEndPoint) socket.Client.LocalEndPoint!).Port);

        }

        #endregion

    }

}
