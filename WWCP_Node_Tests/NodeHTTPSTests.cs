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
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.Logging;
using cloud.charging.open.protocols.WWCP.Node.TestKit;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// A node that serves its web interface over TLS: what it shows, what it
    /// calls itself, and what its session cookie is.
    /// </summary>
    /// <remarks>
    /// The secure cookie is the part that matters most and shows least: a
    /// browser drops a secure cookie over plain HTTP, so a node that set one
    /// without TLS would be a node nobody can stay signed in to - and one that
    /// did not set one with TLS would send its session in the clear the moment
    /// somebody typed http:// by mistake.
    /// </remarks>
    public class NodeHTTPSTests
    {

        #region Data

        private String            directory    = "";
        private X509Certificate2  certificate  = default!;

        #endregion

        #region Setup / TearDown

        [SetUp]
        public void Setup()
        {

            directory    = Path.Combine(Path.GetTempPath(), "node-https-" + Guid.NewGuid().ToString("N")[..12]);
            certificate  = SelfSigned();

            Directory.CreateDirectory(directory);

            File.WriteAllText(Path.Combine(directory, WWCPConfigFile.DefaultFileName), """{ "nts": { "groups": { "legal": { "enabled": false } } } }""");

        }

        [TearDown]
        public void TearDown()
        {

            certificate.Dispose();

            try
            {
                if (Directory.Exists(directory))
                    Directory.Delete(directory, recursive: true);
            }
            catch (Exception)
            { }

        }

        #endregion


        #region (helpers) SelfSigned() / Node(...)

        /// <summary>
        /// A certificate for 127.0.0.1 with its key, as a server can use it on
        /// every platform: through a PKCS#12, because a key that only ever
        /// lived in memory is one Windows' TLS will not sign with.
        /// </summary>
        private static X509Certificate2 SelfSigned()
        {

            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

            var request   = new CertificateRequest("CN=node web interface", key, HashAlgorithmName.SHA256);
            var names     = new SubjectAlternativeNameBuilder();

            names.AddIpAddress(System.Net.IPAddress.Loopback);
            names.AddDnsName("localhost");

            request.CertificateExtensions.Add(names.Build());
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([ new Oid("1.3.6.1.5.5.7.3.1") ], false));

            using var ephemeral = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));

            return X509CertificateLoader.LoadPkcs12(ephemeral.Export(X509ContentType.Pkcs12), null);

        }

        private WWCPNode Node(IPPort?                            Port                        = null,
                              HTTPServer?                        Server                      = null,
                              ServerCertificateSelectorDelegate?  ServerCertificateSelector   = null)

            => new (
                   HTTPPort:                   Port,
                   HTTPServer:                 Server,
                   ServerCertificateSelector:  ServerCertificateSelector,
                   AccountsPath:               Path.Combine(directory, "accounts"),
                   ConfigFile:                 new WWCPConfigFile(Path.Combine(directory, WWCPConfigFile.DefaultFileName)),
                   CertificatesPath:           Path.Combine(directory, "certificates"),
                   LogToConsole:               false,
                   BridgeDebugLog:             false
               );

        #endregion


        #region ANodeGivenACertificateSpeaksTLSAndSaysSo()

        /// <summary>
        /// A node given a certificate shows it at every handshake, names itself
        /// by https URLs, and sets a secure session cookie.
        /// </summary>
        [Test]
        public async Task ANodeGivenACertificateSpeaksTLSAndSaysSo()
        {

            await using var node = await TestPorts.StartedOnFreshPorts(() => Node(TestPorts.Free(), ServerCertificateSelector: (server, client) => certificate));

            String? shown = null;

            using var handler = new HttpClientHandler {
                                    ServerCertificateCustomValidationCallback = (message, served, chain, errors) => {
                                        shown = served is null ? null : CertificateEntry.ThumbprintOf(served);
                                        return true;
                                    }
                                };

            using var client   = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(10) };
            using var response = await client.GetAsync($"https://127.0.0.1:{node.HTTPPort}/");

            Assert.Multiple(() => {
                Assert.That(shown,                                                   Is.EqualTo(CertificateEntry.ThumbprintOf(certificate)),  "another certificate was shown, or none");
                Assert.That(node.HTTPS,                                              Is.True);
                Assert.That(node.WebInterfaceURL.ToString(),                         Does.StartWith("https://"));
                Assert.That(node.APIURL.ToString(),                                  Does.StartWith("https://"));
                Assert.That(node.ExtAPI.UseSecureCookies,                            Is.True,  "a session over TLS would be sent in the clear over plain HTTP");
                Assert.That(node.ConfigurationJSON()["http"]?.Value<Boolean>("https"),  Is.True);
            });

        }

        #endregion

        #region AConnectionThatFailsOnThisSideIsSaidOnce()

        /// <summary>
        /// A connection to the web interface that fails on the server's side
        /// - under systemd every handshake did, where .NET found no home to
        /// build a certificate's chain in - is a warning in the node's log,
        /// once for its reason, and debug after that; what any client could
        /// cause is debug from the first. The client only saw the connection
        /// closed after its ClientHello, and the log used to say nothing.
        /// </summary>
        [Test]
        public async Task AConnectionThatFailsOnThisSideIsSaidOnce()
        {

            await using var node = await TestPorts.StartedOnFreshPorts(() => Node(TestPorts.Free(), ServerCertificateSelector: (server, client) => certificate));

            var client   = IPSocket.LocalhostV4(IPPort.Parse(50000));
            var noHome   = new InvalidOperationException("The chain of 'CN=node web interface' cannot be built on this machine: The home directory of the current user could not be determined.");

            var first    = node.SayAConnectionFailed(client, noHome);
            var again    = node.SayAConnectionFailed(client, new AuthenticationException("A call to SSPI failed.", noHome));
            var other    = node.SayAConnectionFailed(client, new CryptographicException("Another reason."));
            var gaveUp   = node.SayAConnectionFailed(client, new AuthenticationException("The client gave up.", new IOException("Received an unexpected end of stream.")));
            var timeout  = node.SayAConnectionFailed(client, new TimeoutException("TLS server authentication timed out."));

            Assert.Multiple(() => {
                Assert.That(first.Level,    Is.EqualTo(LogLevel.Warning),  "the first time, for its reason");
                Assert.That(first.Message,  Does.Contain("127.0.0.1:50000").And.Contain("The home directory of the current user could not be determined"));
                Assert.That(again.Level,    Is.EqualTo(LogLevel.Debug),    "the same reason again, unwrapped from the handshake's exception");
                Assert.That(other.Level,    Is.EqualTo(LogLevel.Warning),  "another reason is said once as well");
                Assert.That(gaveUp.Level,   Is.EqualTo(LogLevel.Debug),    "what a client could cause is no warning");
                Assert.That(timeout.Level,  Is.EqualTo(LogLevel.Debug),    "what a client could cause is no warning");
                Assert.That(first.Tags,     Does.Contain("tls"));
            });

        }

        #endregion

        #region ANodeWithoutOneSpeaksPlainHTTPAndItsCookieIsNotSecure()

        /// <summary>
        /// A node given no certificate is what a node always was: plain HTTP,
        /// http URLs, and a cookie a browser keeps over plain HTTP.
        /// </summary>
        [Test]
        public async Task ANodeWithoutOneSpeaksPlainHTTPAndItsCookieIsNotSecure()
        {

            await using var node = Node();

            Assert.Multiple(() => {
                Assert.That(node.HTTPS,                        Is.False);
                Assert.That(node.WebInterfaceURL.ToString(),   Does.StartWith("http://"));
                Assert.That(node.APIURL.ToString(),            Does.StartWith("http://"));
                Assert.That(node.ExtAPI.UseSecureCookies,      Is.False,  "nobody could stay signed in to a node reached over plain HTTP");
            });

        }

        #endregion

        #region AServerThatIsHandedInKeepsItsOwnTLS()

        /// <summary>
        /// A server handed in speaks whatever it was made to speak, and the node
        /// goes by that - and a certificate given for it here is refused, since
        /// it would never be shown.
        /// </summary>
        [Test]
        public async Task AServerThatIsHandedInKeepsItsOwnTLS()
        {

            var withTLS    = new HTTPServer(IPAddress: IPv4Address.Localhost, TCPPort: TestPorts.Free(), ServerCertificateSelector: (server, client) => certificate);
            var withoutTLS = new HTTPServer(IPAddress: IPv4Address.Localhost, TCPPort: TestPorts.Free());

            await using (var node = Node(Server: withTLS))
                Assert.Multiple(() => {
                    Assert.That(node.HTTPS,                    Is.True);
                    Assert.That(node.ExtAPI.UseSecureCookies,  Is.True);
                });

            await using (var node = Node(Server: withoutTLS))
                Assert.Multiple(() => {
                    Assert.That(node.HTTPS,                    Is.False);
                    Assert.That(node.ExtAPI.UseSecureCookies,  Is.False);
                });

            Assert.Throws<ArgumentException>(() => Node(Server: withoutTLS, ServerCertificateSelector: (server, client) => certificate));

        }

        #endregion

        #region AServerThatIsHandedInIsLetGoOfByWhoeverMadeIt()

        /// <summary>
        /// A node let go of leaves a server it was handed alone: whoever made it
        /// starts it, stops it and lets go of it, and other programs may still
        /// be registered within it.
        /// </summary>
        [Test]
        public async Task AServerThatIsHandedInIsLetGoOfByWhoeverMadeIt()
        {

            var shared = new HTTPServer(IPAddress: IPv4Address.Localhost, TCPPort: TestPorts.Free());

            try
            {

                await using (var node = Node(Server: shared))
                    Assert.That(node.OwnsHTTPServer, Is.False);

                Assert.That(NodeConformanceTests.TicksStill(shared), Is.True, "A node let go of a server it was handed.");

            }
            finally
            {
                await shared.DisposeAsync();
            }

        }

        #endregion

        #region CertificatesBesideItNeedACertificate()

        /// <summary>
        /// The certificates sent beside a server's own are refused without one:
        /// they would be sent beside nothing.
        /// </summary>
        [Test]
        public void CertificatesBesideItNeedACertificate()
        {

            Assert.Throws<ArgumentException>(() => new WWCPNode(
                                                       AccountsPath:                    Path.Combine(directory, "accounts"),
                                                       ConfigFile:                      new WWCPConfigFile(Path.Combine(directory, WWCPConfigFile.DefaultFileName)),
                                                       ServerCertificateChainSelector:  (server, client) => null,
                                                       LogToConsole:                    false,
                                                       BridgeDebugLog:                  false
                                                   ));

        }

        #endregion

    }

}
