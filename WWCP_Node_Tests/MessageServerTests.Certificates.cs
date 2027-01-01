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

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

using cloud.charging.open.protocols.WWCP.Node.Logins;
using cloud.charging.open.protocols.WWCP.Node.TestKit;
using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.Configuration;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// Who is in at a message server over TLS, and may no longer be: let in by
    /// a client certificate of an accepted chain, by the pin of its key or by
    /// a password, and then the chain, the pin or the login is taken away.
    /// </summary>
    public partial class MessageServerTests
    {

        #region (enum) Withdrawn

        /// <summary>
        /// What is taken away from a partner that is in.
        /// </summary>
        public enum Withdrawn
        {

            /// <summary>The accepted chain its certificate leads to is removed.</summary>
            ItsChain,

            /// <summary>The accepted chain its certificate leads to is switched off.</summary>
            ItsChain_SwitchedOff,

            /// <summary>The chain of a partner that has a login as well is removed.</summary>
            ItsChain_WhereItHasALogin,

            /// <summary>The pin of the key it signed in with is removed.</summary>
            ItsKeyPin,

            /// <summary>The login it signed in with, by the pin of its key, is removed.</summary>
            ItsLogin_WithAKeyPin,

            /// <summary>The login it signed in with, by a password, is removed.</summary>
            ItsLogin_WithAPassword,

            /// <summary>The group of its login is switched off.</summary>
            ItsGroup,

            /// <summary>A chain its certificate does not lead to is removed.</summary>
            AnotherChain,

            /// <summary>The login of another partner is removed.</summary>
            AnotherLogin

        }

        #endregion

        #region (private) Certificate(CommonName, Issuer, Server) / CA(CommonName, Issuer)

        private static X509Certificate2 CA(String             CommonName,
                                           X509Certificate2?  Issuer  = null)
        {

            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

            var request   = new CertificateRequest($"CN={CommonName}", key, HashAlgorithmName.SHA256);

            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));

            if (Issuer is null)
                return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(365));

            using var issued = request.Create(Issuer, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(180), Guid.NewGuid().ToByteArray());

            return issued.CopyWithPrivateKey(key);

        }

        private static X509Certificate2 Certificate(String             CommonName,
                                                    X509Certificate2?  Issuer  = null,
                                                    Boolean            Server  = false)
        {

            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

            var request   = new CertificateRequest($"CN={CommonName}", key, HashAlgorithmName.SHA256);

            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([ new Oid(Server ? "1.3.6.1.5.5.7.3.1" : "1.3.6.1.5.5.7.3.2") ], false));

            if (Server)
            {
                var names = new SubjectAlternativeNameBuilder();
                names.AddIpAddress(System.Net.IPAddress.Loopback);
                names.AddDnsName("localhost");
                request.CertificateExtensions.Add(names.Build());
            }

            X509Certificate2 made;

            if (Issuer is null)
                made = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));

            else
            {
                using var issued = request.Create(Issuer, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30), Guid.NewGuid().ToByteArray());
                made = issued.CopyWithPrivateKey(key);
            }

            // One an SslStream can show on Windows.
            using (made)
                return X509CertificateLoader.LoadPkcs12(made.Export(X509ContentType.Pkcs12), null, X509KeyStorageFlags.Exportable);

        }

        #endregion

        #region (private) StartANodeOverTLS() / ConnectOverTLS(Node, Login, Certificate, Password)

        private async Task<TestNode> StartANodeOverTLS()
        {

            using var identity = Certificate("hub", Server: true);

            node = await TestPorts.StartedOnFreshPorts(() => {

                var made = new TestNode(
                               directory,
                               new MessageServerConfiguration(
                                   Enabled:               true,
                                   Address:               IPv4Address.Parse("127.0.0.1"),
                                   TCPPort:               TestPorts.Free(),
                                   ClientAuthentication:  [ WebSocketClientAuthentication.HTTPAuthOverTLS,
                                                            WebSocketClientAuthentication.TLSClientCertificate ]
                               )
                           );

                // Once only: a second start is of the same store.
                if (!made.Certificates.ByKind(CertificateKind.TLSServerIdentity).Any())
                    Assert.That(made.Certificates.Import(identity.Export(X509ContentType.Pkcs12), CertificateKind.TLSServerIdentity, null, Listener, out _, out var refused),
                                Is.True, refused);

                return made;

            });

            Assert.That(node.OCPIServer.Running, Is.True, "The WebSocket server of OCPI is switched on, and not running.");

            return node;

        }

        /// <summary>
        /// The client, and the status it was answered with - none where the
        /// handshake of TLS was refused.
        /// </summary>
        private static async Task<(WebSocketClient Client, HTTPStatusCode? Status)> ConnectOverTLS(TestNode           Node,
                                                                                                   String             Login,
                                                                                                   X509Certificate2?  Certificate,
                                                                                                   String?            Password)
        {

            var client = new WebSocketClient(
                             URL.Parse($"wss://127.0.0.1:{Node.OCPIServer.Settings.TCPPort}/{Login}"),
                             HTTPAuthentication:          Password is null ? null : HTTPBasicAuthentication.Create(Login, Password),
                             SecWebSocketProtocols:       [ SubprotocolOf("2.2.1") ],
                             RemoteCertificateValidator:  (sender, certificate, chain, tlsClient, errors) => TLSValidationResult.Success(),
                             ClientCertificates:          Certificate is null ? null : [ Certificate ]
                         );

            try
            {
                var (_, response) = await client.Connect(MaxNumberOfRetries: 0, HTTPRequestBuilder: Handshakes.Patiently);
                return (client, response.HTTPStatusCode);
            }
            catch (Exception)
            {
                return (client, null);
            }

        }

        #endregion


        #region (private static) AGroup(Node, Enabled, out Error) / WrittenDown(Node, Partner)

        private static Boolean AGroup(TestNode     Node,
                                      Boolean      Enabled,
                                      out String?  Error)

            => Node.OCPIServer.Logins.TryAddOrUpdateGroup("partners", "Partners", Enabled,
                                                          [ AuthMethod.Basic, AuthMethod.Certificate, AuthMethod.KeyPin ],
                                                          [ WebSocketClientAuthentication.HTTPAuthOverTLS, WebSocketClientAuthentication.TLSClientCertificate ],
                                                          null,
                                                          out Error);

        private static void WrittenDown(TestNode  Node,
                                        String    Partner)
        {
            Assert.That(Node.Connections.TryAddConnection(I18NString.Create("A roaming partner, connecting"),
                                                          URL.Parse($"wss://127.0.0.1:{Node.OCPIServer.Settings.TCPPort}/{Partner}"),
                                                          "CPO", true, null, null,
                                                          out _, out var error,
                                                          Inbound:      true,
                                                          OCPIVersion:  "2.2.1"),
                        Is.True, error);
        }

        #endregion


        #region WhoeverIsIn_IsLetGoOf_OnceItWouldNotBeLetInAgain(What)

        /// <summary>
        /// A partner that is in is let go of once what let it in is taken away,
        /// and keeps its connection where something else is: whoever is let go
        /// of would not be let in again, and whoever stays would be.
        /// </summary>
        [Test]
        public async Task WhoeverIsIn_IsLetGoOf_OnceItWouldNotBeLetInAgain([Values] Withdrawn What)
        {

            const String partner    = "partner20";

            var node                = await StartANodeOverTLS();
            var logins              = node.OCPIServer.Logins;
            var trust               = node.OCPIServer.ClientTrust;
            var login               = User_Id.Parse(partner);
            var another             = User_Id.Parse("partner21");

            var byPassword          = What is Withdrawn.ItsLogin_WithAPassword or Withdrawn.ItsGroup or Withdrawn.AnotherLogin;
            var byKeyPin            = What is Withdrawn.ItsKeyPin              or Withdrawn.ItsLogin_WithAKeyPin;
            var password            = byPassword ? RandomExtensions.RandomString(32) : null;

            using var root          = CA("Partner CA");
            using var anotherRoot   = CA("Another Partner CA");
            using var certificate   = Certificate(partner, byKeyPin ? null : root);

            String Accepted(X509Certificate2 Root)
            {
                Assert.That(trust.TryAdd(Root.ExportCertificatePem(), Root.Subject, out var id, out _, out var refused), Is.True, refused);
                return id!;
            }

            var chain               = Accepted(root);
            var anotherChain        = Accepted(anotherRoot);
            var pin                 = KeyPin.FromCertificate(certificate).ToCurl();

            if (byKeyPin)
                Assert.That(logins.TryAddKeyPin(login, pin, null, null, I18NString.Create("tests"), null, out _, out var notPinned), Is.True, notPinned);

            if (byPassword || What == Withdrawn.ItsChain_WhereItHasALogin)
                Assert.That(logins.TrySetPasswordAuthentication(login, password ?? RandomExtensions.RandomString(32), null, I18NString.Create("tests"), out var notSet), Is.True, notSet);

            if (What == Withdrawn.ItsGroup)
            {
                Assert.That(AGroup(node, Enabled: true, out var noGroup),        Is.True, noGroup);
                Assert.That(logins.TrySetGroup(login, "partners", out var notIn), Is.True, notIn);
            }

            Assert.That(logins.TrySetPasswordAuthentication(another, RandomExtensions.RandomString(32), null, I18NString.Create("tests"), out var notAdded), Is.True, notAdded);

            WrittenDown(node, partner);

            var (client, status)    = await ConnectOverTLS(node, partner, byPassword ? null : certificate, password);

            try
            {

                Assert.That(status, Is.EqualTo(HTTPStatusCode.SwitchingProtocols), "The partner did not get in at all.");
                Assert.That(await Until(() => node.OCPIServer.ConnectedIn.Contains(partner)), Is.True, "The partner got in, and is not said to be connected.");

                String? error = null;

                Assert.That(What switch {
                                Withdrawn.ItsChain_SwitchedOff    => trust. TrySetEnabled  (chain, false, out error),
                                Withdrawn.ItsKeyPin               => logins.TryRemoveKeyPin(login, pin,   out error),
                                Withdrawn.ItsLogin_WithAKeyPin    => logins.TryRemove      (login,        out error),
                                Withdrawn.ItsLogin_WithAPassword  => logins.TryRemove      (login,        out error),
                                Withdrawn.ItsGroup                => AGroup(node, Enabled: false,         out error),
                                Withdrawn.AnotherChain            => trust. TryRemove      (anotherChain, out error),
                                Withdrawn.AnotherLogin            => logins.TryRemove      (another,      out error),
                                _                                 => trust. TryRemove      (chain,        out error)
                            },
                            Is.True, error);

                var stays           = What is Withdrawn.AnotherChain or Withdrawn.AnotherLogin;
                var letGo           = await Until(() => node.OCPIServer.ConnectedIn.Count == 0, stays ? TimeSpan.FromSeconds(3) : TimeSpan.FromSeconds(10));

                // What the door says of it now: once it is gone, as a second
                // connection beside the first is a conflict.
                await client.Close();

                Assert.That(await Until(() => node.OCPIServer.ConnectedIn.Count == 0), Is.True, "The partner hung up, and is still said to be connected.");

                var (next, again)   = await ConnectOverTLS(node, partner, byPassword ? null : certificate, password);

                await next.Close();

                using (Assert.EnterMultipleScope())
                {
                    Assert.That(again == HTTPStatusCode.SwitchingProtocols,  Is.EqualTo(stays),   $"Connecting again was answered with {again?.ToString() ?? "a refused handshake"}.");
                    Assert.That(letGo,                                       Is.EqualTo(!stays),  letGo ? "It was let go of." : "It is still in.");
                }

            }
            finally
            {
                await client.Close();
            }

        }

        #endregion

        #region AClient_ThatSendsItsIntermediateItself_StaysUntilItsOwnChainIsGone()

        /// <summary>
        /// A client whose intermediate certificate only it has - sent in its
        /// handshake, and not listed with the accepted chain - stays in when
        /// another chain changes, and is let go of once its own is removed.
        /// </summary>
        [Test]
        public async Task AClient_ThatSendsItsIntermediateItself_StaysUntilItsOwnChainIsGone()
        {

            const String partner    = "partner30";

            var node                = await StartANodeOverTLS();
            var trust               = node.OCPIServer.ClientTrust;

            using var root          = CA("Partner Root CA");
            using var intermediate  = CA("Partner Issuing CA", root);
            using var anotherRoot   = CA("Another Partner CA");
            using var certificate   = Certificate(partner, intermediate);

            Assert.That(trust.TryAdd(root.       ExportCertificatePem(), "Partners", out var chain,        out _, out var error), Is.True, error);
            Assert.That(trust.TryAdd(anotherRoot.ExportCertificatePem(), "Another",  out var anotherChain, out _, out error),     Is.True, error);

            WrittenDown(node, partner);

            using var onlyItself    = X509CertificateLoader.LoadCertificate(intermediate.RawData);
            using var tcp           = new System.Net.Sockets.TcpClient();

            await tcp.ConnectAsync(System.Net.IPAddress.Loopback, node.OCPIServer.Settings.TCPPort!.Value.ToUInt16());

            await using var tls     = new System.Net.Security.SslStream(tcp.GetStream(), false, (sender, shown, chained, errors) => true);

            await tls.AuthenticateAsClientAsync(new System.Net.Security.SslClientAuthenticationOptions {
                                                    TargetHost                = "127.0.0.1",
                                                    ClientCertificateContext  = System.Net.Security.SslStreamCertificateContext.Create(certificate, [ onlyItself ], offline: true)
                                                });

            await tls.WriteAsync(System.Text.Encoding.ASCII.GetBytes($"GET /{partner} HTTP/1.1\r\n" +
                                                                     $"Host: 127.0.0.1:{node.OCPIServer.Settings.TCPPort}\r\n" +
                                                                      "Connection: Upgrade\r\n" +
                                                                      "Upgrade: websocket\r\n" +
                                                                      "Sec-WebSocket-Version: 13\r\n" +
                                                                     $"Sec-WebSocket-Key: {Convert.ToBase64String(RandomNumberGenerator.GetBytes(16))}\r\n" +
                                                                     $"Sec-WebSocket-Protocol: {SubprotocolOf("2.2.1")}\r\n\r\n"));

            Assert.That(await Until(() => node.OCPIServer.ConnectedIn.Contains(partner), TimeSpan.FromSeconds(10)), Is.True, "The partner did not get in at all.");

            Assert.That(trust.TrySetEnabled(anotherChain!, false, out error), Is.True, error);

            Assert.That(await Until(() => node.OCPIServer.ConnectedIn.Count == 0, TimeSpan.FromSeconds(3)),  Is.False, "It was let go of, and only another chain changed.");

            Assert.That(trust.TryRemove(chain!, out error), Is.True, error);

            Assert.That(await Until(() => node.OCPIServer.ConnectedIn.Count == 0, TimeSpan.FromSeconds(10)), Is.True,  "It is still in.");

        }

        #endregion

    }

}
