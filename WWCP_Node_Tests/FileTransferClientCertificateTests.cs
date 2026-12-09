/*
 * Copyright (c) 2014-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of WWCP Node <https://github.com/OpenChargingCloud/WWCP_Node>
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
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using NUnit.Framework;

using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.SecureShell;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// The client certificate an https file server that asks for one is shown
    /// (white paper "Certificate Enrollment over OCPP", section 6.3): the one
    /// set for the direction; where a new one is refused, the one it replaced,
    /// once more, until a transfer has worked with the new one; and to the
    /// hosts named only, where some are.
    /// </summary>
    public class FileTransferClientCertificateTests
    {

        #region Data

        private String                               directory  = "";
        private TcpListener?                         listener;
        private CancellationTokenSource?             stop;
        private X509Certificate2?                    serverCertificate;

        /// <summary>
        /// The thumbprints of the client certificates the server takes.
        /// </summary>
        private readonly ConcurrentDictionary<String, Boolean>  taken     = new ();

        /// <summary>
        /// The client certificate each upload that got through was signed in with.
        /// </summary>
        private readonly ConcurrentQueue<String>                uploaded  = new ();

        #endregion

        #region Setup / TearDown

        [SetUp]
        public void Setup()
        {
            directory = Path.Combine(Path.GetTempPath(), "node-ftclientcert-" + Guid.NewGuid().ToString("N")[..12]);
            Directory.CreateDirectory(directory);
            taken.Clear();
            while (uploaded.TryDequeue(out _)) { }
        }

        [TearDown]
        public void TearDown()
        {

            stop?.Cancel();
            listener?.Stop();
            serverCertificate?.Dispose();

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

        private static X509Certificate2 CA(String Name)
        {

            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

            var request = new CertificateRequest($"CN={Name}", key, HashAlgorithmName.SHA256);

            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

            return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(365));

        }

        /// <summary>
        /// A certificate with its key, issued by the given CA: a server's for
        /// 127.0.0.1, or a client's.
        /// </summary>
        private static X509Certificate2 Issued(X509Certificate2 Issuer, String Name, Boolean Server)
        {

            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

            var request = new CertificateRequest($"CN={Name}", key, HashAlgorithmName.SHA256);

            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([ new Oid(Server ? "1.3.6.1.5.5.7.3.1" : "1.3.6.1.5.5.7.3.2") ], false));
            request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(Issuer, true, false));

            if (Server)
            {
                var names = new SubjectAlternativeNameBuilder();
                names.AddIpAddress(IPAddress.Loopback);
                request.CertificateExtensions.Add(names.Build());
            }

            using var issued = request.Create(Issuer, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(90), Guid.NewGuid().ToByteArray());

            return issued.CopyWithPrivateKey(key);

        }

        private static String Imported(WWCPNode Node, X509Certificate2 Certificate, CertificateKind Kind, params String[] Usages)
        {

            var content = Kind == CertificateKind.TLSRoot
                              ? Encoding.ASCII.GetBytes(Certificate.ExportCertificatePem())
                              : Certificate.Export(X509ContentType.Pkcs12)!;

            Assert.That(Node.Certificates.Import(content, Kind, null, null, Usages.Length > 0 ? Usages : null, out var entry, out var error, out _),
                        Is.True, error);

            return entry!.Id;

        }

        /// <summary>
        /// An https server on 127.0.0.1 that asks every client for a
        /// certificate, takes those of <see cref="taken"/> only, and answers a
        /// PUT with 201.
        /// </summary>
        private Int32 Serve(WWCPNode Node, String ServerIdentity)
        {

            Assert.That(Node.Certificates.TryLoadForHandshake(Node.Certificates.Get(ServerIdentity)!, out var shown, out _, out var error), Is.True, error);

            serverCertificate = shown;
            listener          = new TcpListener(IPAddress.Loopback, 0);
            stop              = new CancellationTokenSource();

            listener.Start();

            var server = listener;
            var token  = stop.Token;

            _ = Task.Run(async () => {
                    while (!token.IsCancellationRequested)
                    {

                        TcpClient accepted;

                        try { accepted = await server.AcceptTcpClientAsync(token); }
                        catch (Exception) { return; }

                        _ = Task.Run(async () => {
                                using var connection = accepted;
                                try
                                {

                                    String? signedInAs = null;

                                    using var tls = new SslStream(connection.GetStream(), false);

                                    await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions {
                                                                            ServerCertificate                    = serverCertificate,
                                                                            ClientCertificateRequired            = true,
                                                                            RemoteCertificateValidationCallback  = (sender, certificate, chain, errors) => {
                                                                                if (certificate is null)
                                                                                    return false;
                                                                                using var shownByClient = X509CertificateLoader.LoadCertificate(certificate.GetRawCertData());
                                                                                signedInAs = shownByClient.Thumbprint;
                                                                                return taken.ContainsKey(shownByClient.Thumbprint);
                                                                            }
                                                                        }, token);

                                    // The request's head, then its body by its length.
                                    var head   = new StringBuilder();
                                    var buffer = new Byte[1];

                                    while (!head.ToString().EndsWith("\r\n\r\n", StringComparison.Ordinal) &&
                                           await tls.ReadAsync(buffer, token) == 1)
                                    {
                                        head.Append((Char) buffer[0]);
                                    }

                                    var length = head.ToString().Split("\r\n").
                                                     Where (line => line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase)).
                                                     Select(line => Int32.Parse(line["Content-Length:".Length..].Trim())).
                                                     FirstOrDefault();

                                    var body   = new Byte[length];
                                    var read   = 0;

                                    while (read < length)
                                        read += await tls.ReadAsync(body.AsMemory(read), token);

                                    uploaded.Enqueue(signedInAs!);

                                    await tls.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"), token);
                                    await tls.FlushAsync(token);

                                }
                                catch (Exception)
                                { }
                            }, token);

                    }
                }, token);

            return ((IPEndPoint) listener.LocalEndpoint).Port;

        }

        #endregion


        #region ANewClientCertificateIsShown_TheOneBeforeWhereItIsRefused_UntilTheNewOneWorked()

        [Test]
        public async Task ANewClientCertificateIsShown_TheOneBeforeWhereItIsRefused_UntilTheNewOneWorked()
        {

            var configuration = Path.Combine(directory, WWCPConfigFile.DefaultFileName);
            File.WriteAllText(configuration, "{ }");

            var node = new WWCPNode(AccountsPath:      Path.Combine(directory, "accounts"),
                                    ConfigFile:        new WWCPConfigFile(configuration),
                                    CertificatesPath:  Path.Combine(directory, "certificates"),
                                    LogToConsole:      false,
                                    BridgeDebugLog:    false);

            using var serverCA  = CA("Test file server CA");
            using var clientCA  = CA("Test station CA");
            using var server    = Issued(serverCA, "files.example.org", Server: true);
            using var old       = Issued(clientCA, "cs001 old",         Server: false);
            using var next      = Issued(clientCA, "cs001 new",         Server: false);

            Imported(node, serverCA, CertificateKind.TLSRoot, node.ConnectionsCertificateUsage);

            var port   = Serve(node, Imported(node, server, CertificateKind.TLSServerIdentity));
            var oldId  = Imported(node, old,  CertificateKind.TLSIdentity);
            var nextId = Imported(node, next, CertificateKind.TLSIdentity);

            Assert.That(new WWCPConfigFile(configuration).TryReplaceSection(HTTPFileServer.SectionName,
                                                                           Newtonsoft.Json.Linq.JArray.Parse($$"""[ { "id": "logs", "url": "https://127.0.0.1:{{port}}/upload/", "directions": [ "upload" ] } ]"""),
                                                                           out var error),
                        Is.True, error);

            async Task<FileTransferResult> Upload(String Name)
                => await node.UploadFileOverHTTPAsync($"https://127.0.0.1:{port}/upload/", new MemoryStream([ 1, 2, 3 ]), Name);

            // None set: the server, which asks for one, is shown none.
            var none = await Upload("none.log");
            Assert.That(none.Outcome, Is.Not.EqualTo(FileTransferOutcome.Done), none.Why);

            taken[old.Thumbprint] = true;

            Assert.That(node.TrySetFileTransferClientCertificate(FileTransferDirections.Upload, oldId, null, out error), Is.True, error);

            var first = await Upload("first.log");

            Assert.That(first.Outcome,  Is.EqualTo(FileTransferOutcome.Done), first.Why);
            Assert.That(uploaded.Last(), Is.EqualTo(old.Thumbprint));

            // A new one the server does not take yet: the one before gets through.
            Assert.That(node.TrySetFileTransferClientCertificate(FileTransferDirections.Upload, nextId, null, out error), Is.True, error);
            Assert.That(node.FileTransferClientCertificateOf(FileTransferDirections.Upload)?.Previous, Is.EqualTo(oldId));

            var meanwhile = await Upload("meanwhile.log");

            Assert.Multiple(() => {
                Assert.That(meanwhile.Outcome,                                                              Is.EqualTo(FileTransferOutcome.Done), meanwhile.Why);
                Assert.That(uploaded.Last(),                                                                Is.EqualTo(old.Thumbprint));
                Assert.That(node.FileTransferClientCertificateOf(FileTransferDirections.Upload)?.Previous,  Is.EqualTo(oldId), "the one before went although the new one did not get through");
            });

            // The server takes the new one: the one before goes.
            taken[next.Thumbprint] = true;

            var withNew = await Upload("new.log");

            Assert.Multiple(() => {
                Assert.That(withNew.Outcome,                                                                Is.EqualTo(FileTransferOutcome.Done), withNew.Why);
                Assert.That(uploaded.Last(),                                                                Is.EqualTo(next.Thumbprint));
                Assert.That(node.FileTransferClientCertificateOf(FileTransferDirections.Upload)?.Previous,  Is.Null);
            });

            // Shown to the hosts named only: not to this one.
            Assert.That(node.TrySetFileTransferClientCertificate(FileTransferDirections.Upload, nextId, [ "files.example.org" ], out error), Is.True, error);

            var elsewhere = await Upload("elsewhere.log");
            Assert.That(elsewhere.Outcome, Is.Not.EqualTo(FileTransferOutcome.Done), "the certificate was shown to a host it is not for");

            Assert.That(node.TrySetFileTransferClientCertificate(FileTransferDirections.Upload, nextId, [ "127.0.0.1" ], out error), Is.True, error);

            var here = await Upload("here.log");
            Assert.That(here.Outcome, Is.EqualTo(FileTransferOutcome.Done), here.Why);

            Assert.That(node.TrySetFileTransferClientCertificate(FileTransferDirections.Upload, "nothing", null, out error), Is.False);

            await node.DisposeAsync();

        }

        #endregion

    }

}
