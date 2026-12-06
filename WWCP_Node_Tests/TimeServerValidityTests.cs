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

using Newtonsoft.Json.Linq;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.Configuration;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// A time server whose entry says noCertTimeCheckAfterReboot: the validity
    /// of its certificate is not asked until the legal time has found a time
    /// since the node started, and is asked at the time found from then on
    /// (white papers "Secure Time Synchronization", section 3.2.4, and "NTS
    /// Client Configuration", section 4.8). Judged here as a handshake would,
    /// with certificates valid only in a time this machine's clock has not
    /// reached.
    /// </summary>
    [TestFixture]
    public class TimeServerValidityTests
    {

        #region Data

        private static readonly DomainName  Server  = DomainName.Parse("time.example.org");

        private String            directory  = "";
        private X509Certificate2  ca         = default!;

        #endregion

        #region Setup / TearDown

        [SetUp]
        public void Setup()
        {

            directory  = Path.Combine(Path.GetTempPath(), "node-validity-" + Guid.NewGuid().ToString("N")[..12]);
            ca         = TimeServerPinningTests.CA("Time Server CA");

            Directory.CreateDirectory(directory);

        }

        [TearDown]
        public void TearDown()
        {

            ca.Dispose();

            try
            {
                if (Directory.Exists(directory))
                    Directory.Delete(directory, recursive: true);
            }
            catch (Exception)
            { }

        }

        #endregion


        #region (helpers) Node(Entry, Legal) / Leaf(From, To) / Judged(Node, Leaf)

        /// <summary>
        /// A node whose legal time asks the one server of the entry given, and
        /// which trusts the test's CA as a TLS root for the time servers.
        /// </summary>
        private WWCPNode Node(String Entry,
                              String Legal = "")
        {

            var configuration = Path.Combine(directory, WWCPConfigFile.DefaultFileName);

            File.WriteAllText(configuration, $$"""{ "nts": { "groups": { "legal": { "servers": [ {{Entry}} ], "minServers": 1{{Legal}} } } } }""");

            var node = new WWCPNode(
                           AccountsPath:      Path.Combine(directory, "accounts"),
                           ConfigFile:        new WWCPConfigFile(configuration),
                           CertificatesPath:  Path.Combine(directory, "certificates"),
                           LogToConsole:      false,
                           BridgeDebugLog:    false
                       );

            Assert.That(node.Certificates.Import(System.Text.Encoding.ASCII.GetBytes(ca.ExportCertificatePem()),
                                                 CertificateKind.TLSRoot, null, "Time Server CA", [ CertificateUsages.NTS ], out _, out var error),
                        Is.True,
                        error);

            return node;

        }

        private static String Flagged
            => $$"""{ "hostname": "{{Server.Trimmed}}", "noCertTimeCheckAfterReboot": true }""";

        private static String Plain
            => $$"""{ "hostname": "{{Server.Trimmed}}" }""";

        /// <summary>
        /// A certificate for the server, issued by the test's CA, valid from and
        /// to the given number of days from now.
        /// </summary>
        private X509Certificate2 Leaf(Int32 From,
                                      Int32 To)
        {

            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

            var request = new CertificateRequest($"CN={Server.Trimmed}", key, HashAlgorithmName.SHA256);
            var names   = new SubjectAlternativeNameBuilder();

            names.AddDnsName(Server.Trimmed);

            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([ new Oid("1.3.6.1.5.5.7.3.1") ], false));
            request.CertificateExtensions.Add(names.Build());

            return request.Create(ca, DateTimeOffset.UtcNow.AddDays(From), DateTimeOffset.UtcNow.AddDays(To), Guid.NewGuid().ToByteArray());

        }

        /// <summary>
        /// A key exchange with the server, showing the leaf, with the chain the
        /// machine built for it by its own clock.
        /// </summary>
        private static ServerJudgement Judged(WWCPNode          Node,
                                              X509Certificate2  Leaf)
        {

            using var chain = new X509Chain();

            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;

            var errors = chain.Build(Leaf) ? SslPolicyErrors.None : SslPolicyErrors.RemoteCertificateChainErrors;

            return Node.JudgeTimeServer(Server, Leaf, chain, errors);

        }

        private static String Said(ServerJudgement Judgement)

            => String.Join(" | ", Judgement.Steps.Select(step => step.Text));

        #endregion


        #region BeforeATimeIsFoundTheValidityIsNotAskedWhereTheEntrySaysSo()

        /// <summary>
        /// A certificate valid only from 100 days on: believed, with a warning
        /// saying why, before the legal time found a time.
        /// </summary>
        [Test]
        public async Task BeforeATimeIsFoundTheValidityIsNotAskedWhereTheEntrySaysSo()
        {

            await using var node = Node(Flagged);

            using var leaf = Leaf(100, 300);

            var judgement = Judged(node, leaf);

            Assert.Multiple(() => {
                Assert.That(judgement.Accepted,       Is.True,  Said(judgement));
                Assert.That(judgement.AnchoredBy,     Is.EqualTo("Time Server CA"));
                Assert.That(judgement.Steps,          Has.Some.Matches<(String Level, String Text)>(step => step.Level == "warning" && step.Text.Contains("noCertTimeCheckAfterReboot")),  Said(judgement));
                Assert.That(node.TimeFoundOffset,     Is.Null);
            });

        }

        #endregion

        #region WithoutTheEntrySayingSoTheClockOfTheMachineDecides()

        /// <summary>
        /// The same certificate for a server whose entry says nothing: refused,
        /// as its chain ends at no root valid by this machine's clock.
        /// </summary>
        [Test]
        public async Task WithoutTheEntrySayingSoTheClockOfTheMachineDecides()
        {

            await using var node = Node(Plain);

            using var leaf = Leaf(100, 300);

            var judgement = Judged(node, leaf);

            Assert.Multiple(() => {
                Assert.That(judgement.Accepted,  Is.False,  Said(judgement));
                Assert.That(judgement.Outcome,   Is.EqualTo("untrusted"));
            });

        }

        #endregion

        #region WithoutALegalTimeTheClockOfTheMachineDecides()

        /// <summary>
        /// With the legal time switched off there is no time to be found, and
        /// the entry's word does not hold.
        /// </summary>
        [Test]
        public async Task WithoutALegalTimeTheClockOfTheMachineDecides()
        {

            await using var node = Node(Flagged, ", \"enabled\": false");

            using var leaf = Leaf(100, 300);

            var judgement = Judged(node, leaf);

            Assert.That(judgement.Accepted, Is.False, Said(judgement));

        }

        #endregion

        #region OnceATimeIsFoundTheValidityIsAskedAtIt()

        /// <summary>
        /// The legal time found this machine's clock 200 days behind: the
        /// certificate valid from 100 to 300 days on is believed, and one valid
        /// now and for 90 days is not - it ran out at the time found.
        /// </summary>
        [Test]
        public async Task OnceATimeIsFoundTheValidityIsAskedAtIt()
        {

            await using var node = Node(Flagged);

            node.TimeFound(TimeSpan.FromDays(200));

            using var later = Leaf(100, 300);
            using var now   = Leaf(-1, 90);

            var believed  = Judged(node, later);
            var refused   = Judged(node, now);

            Assert.Multiple(() => {
                Assert.That(believed.Accepted,  Is.True,   Said(believed));
                Assert.That(believed.Steps,     Has.Some.Matches<(String Level, String Text)>(step => step.Text.Contains("at the time found")),  Said(believed));
                Assert.That(refused.Accepted,   Is.False,  Said(refused));
                Assert.That(node.TimeFoundOffset, Is.EqualTo(TimeSpan.FromDays(200)));
            });

        }

        #endregion

        #region AServerWithoutTheEntryKeepsTheClockOfTheMachineAfterATimeIsFound()

        /// <summary>
        /// A time found changes nothing for a server whose entry says nothing:
        /// its certificate valid now is believed by this machine's clock.
        /// </summary>
        [Test]
        public async Task AServerWithoutTheEntryKeepsTheClockOfTheMachineAfterATimeIsFound()
        {

            await using var node = Node(Plain);

            node.TimeFound(TimeSpan.FromDays(200));

            using var now = Leaf(-1, 90);

            var judgement = Judged(node, now);

            Assert.That(judgement.Accepted, Is.True, Said(judgement));

        }

        #endregion

        #region ARootOfTheStoreNotYetValidAnchorsBeforeATimeIsFound()

        /// <summary>
        /// The root of the node's store is judged as the chain is: one valid
        /// only from ten days on anchors the server before a time is found.
        /// </summary>
        [Test]
        public async Task ARootOfTheStoreNotYetValidAnchorsBeforeATimeIsFound()
        {

            using var key     = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var       request = new CertificateRequest("CN=Later CA", key, HashAlgorithmName.SHA256);

            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));

            ca.Dispose();
            ca = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(10), DateTimeOffset.UtcNow.AddDays(365));

            await using var node = Node(Flagged);

            using var leaf = Leaf(100, 300);

            var judgement = Judged(node, leaf);

            Assert.That(judgement.Accepted, Is.True, Said(judgement));

        }

        #endregion

        #region TheEntryIsWrittenAndReadForTLSAlone()

        /// <summary>
        /// The entry says it in mode NTS and NTPTLS, and writes it back; over
        /// SSH and without protection there is no certificate, and it is
        /// refused.
        /// </summary>
        [Test]
        public void TheEntryIsWrittenAndReadForTLSAlone()
        {

            Assert.That(NTSServerConfiguration.TryParse(JObject.Parse(Flagged), 0, out var nts, out var error), Is.True, error);
            Assert.That(NTSServerConfiguration.TryParse(JObject.Parse("""{ "hostname": "a.example", "mode": "NTPTLS", "noCertTimeCheckAfterReboot": true }"""), 0, out var overTLS, out error), Is.True, error);

            var overSSH  = NTSServerConfiguration.TryParse(JObject.Parse("""{ "hostname": "a.example", "ssh": { "connection": "shared" }, "noCertTimeCheckAfterReboot": true }"""), 0, out _, out var sshError);
            var plain    = NTSServerConfiguration.TryParse(JObject.Parse("""{ "hostname": "a.example", "mode": "NTP", "noCertTimeCheckAfterReboot": true }"""), 0, out _, out var plainError);

            Assert.Multiple(() => {
                Assert.That(nts!.NoCertTimeCheckAfterReboot,                                   Is.True);
                Assert.That(overTLS!.NoCertTimeCheckAfterReboot,                               Is.True);
                Assert.That(nts.ToJSON()["noCertTimeCheckAfterReboot"]?.Value<Boolean>(),      Is.True);
                Assert.That(new NTSServerConfiguration(Server).ToJSON().Type,                  Is.EqualTo(JTokenType.String));
                Assert.That(overSSH,                                                           Is.False);
                Assert.That(sshError,                                                          Does.Contain("noCertTimeCheckAfterReboot"));
                Assert.That(plain,                                                             Is.False);
                Assert.That(plainError,                                                        Does.Contain("noCertTimeCheckAfterReboot"));
            });

        }

        #endregion

    }

}
