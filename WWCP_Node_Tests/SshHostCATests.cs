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

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Server;

using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.Connections;

using URL = org.GraphDefined.Vanaheimr.Hermod.HTTP.URL;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// SSH CAs of an ssh:// connection (Achim, 2026-12-09): written among its
    /// host keys as "@cert-authority SHA256:...", as OpenSSH writes one in
    /// known_hosts, so that a signed pin set carries them; a host certificate
    /// of one of them for the connection's host believes its server as a
    /// pinned key does; nothing is learned on first use where one is set; a
    /// host certificate is written into the metrological log the first time
    /// and after every change, and another one than before is told to the
    /// CSMS; a change of the host keys and CAs goes into the metrological log
    /// by whoever made it.
    /// </summary>
    public class SshHostCATests
    {

        #region (class) AReader

        /// <summary>
        /// A node with connections to meters, dialled by hand, keeping the
        /// security events it would tell.
        /// </summary>
        private sealed class AReader : WWCPNode
        {

            public readonly List<(String Type, String TechInfo)> Told = [];

            public AReader(String Directory)

                : base(AccountsPath:      Path.Combine(Directory, "accounts"),
                       ConfigFile:        new WWCPConfigFile(Path.Combine(Directory, WWCPConfigFile.DefaultFileName)),
                       CertificatesPath:  Path.Combine(Directory, "certificates"),
                       LogToConsole:      false,
                       BridgeDebugLog:    false)

            {
                UseConnections(new ConnectionRules { Types = [ ConnectionType.EnergyMeter ] }, "meters@tests", "meters");
            }

            public Task Dial(ConnectionEntry Connection)

                => ConnectTo(Connection, CancellationToken.None);

            protected internal override void ReportSecurityEvent(ConnectionEntry?  Connection,
                                                                 String            Type,
                                                                 String            TechInfo)
            {
                lock (Told)
                    Told.Add((Type, TechInfo));
            }

            public (String Type, String TechInfo)[] AllTold()
            {
                lock (Told)
                    return [.. Told];
            }

        }

        #endregion

        #region Data

        private const String       KeyA     = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

        private static readonly ISshHostKey  caA      = SshHostKey.GenerateEd25519();
        private static readonly ISshHostKey  caB      = SshHostKey.GenerateEd25519();
        private static readonly ISshHostKey  subject  = SshHostKey.GenerateEd25519();
        private static readonly String       fpA      = SshFingerprint.Sha256(caA.PublicKeyBlob);
        private static readonly String       fpB      = SshFingerprint.Sha256(caB.PublicKeyBlob);

        private String             directory  = "";
        private AReader?           reader;
        private SshServer?         server;

        #endregion

        #region Setup / TearDown

        [SetUp]
        public void Setup()
        {
            directory = Path.Combine(Path.GetTempPath(), "node-ssh-cas-" + Guid.NewGuid().ToString("N")[..12]);
            Directory.CreateDirectory(directory);
        }

        [TearDown]
        public async Task TearDown()
        {

            try { if (reader is not null) await reader.DisposeAsync(); } catch { }
            try { if (server is not null) await server.DisposeAsync(); } catch { }

            try
            {
                if (Directory.Exists(directory))
                    Directory.Delete(directory, recursive: true);
            }
            catch
            { }

        }

        #endregion

        #region (helpers) Certificate(...) / Trust(...) / Store()

        /// <summary>
        /// The host key of the subject with a host certificate of the given CA
        /// for the given host.
        /// </summary>
        private static CertifiedKey Certified(ISshHostKey  CA,
                                              String       Host,
                                              UInt64       Serial  = 1)

            => new (subject,
                    new OpenSshCertificateBuilder {
                        Serial       = Serial,
                        Type         = SshCertType.Host,
                        KeyId        = "meter",
                        Principals   = [ Host ],
                        ValidAfter   = DateTimeOffset.UtcNow.AddHours(-1),
                        ValidBefore  = DateTimeOffset.UtcNow.AddDays(30)
                    }.Sign(subject.PublicKeyBlob, CA));

        private static SshHostKeyTrust Trust(IReadOnlyList<String>  Pins,
                                             IReadOnlyList<String>  CAs,
                                             SshTrustOnFirstUse     TrustOnFirstUse  = SshTrustOnFirstUse.None)

            => new (Pins, null, TrustOnFirstUse, SshOnPinMismatch.Refuse, false, "meter.example.org", IPPort.Parse(22), CAs: CAs);

        private ConnectionStore Store()

            => new (Path.Combine(directory, "conn"));

        #endregion


        #region AHostCertificateOfItsCAForItsHost_IsBelieved()

        /// <summary>
        /// A host certificate of one of its CAs for the host is believed, and
        /// said once per handshake; one for another host, and one of another
        /// CA, are not, and say why; a plain key it is not held to is not; a
        /// pinned key believes a server that shows it certified.
        /// </summary>
        [Test]
        public void AHostCertificateOfItsCAForItsHost_IsBelieved()
        {

            var trust     = Trust([], [ fpA ]);
            var certified = new List<Byte[]>();

            trust.OnCertified += blob => certified.Add(blob);

            var forIt     = Certified(caA, "meter.example.org").PublicKeyBlob;
            var believed  = trust.Verify(forIt);
            var shown     = trust.Shown;

            var forOther  = trust.Verify(Certified(caA, "other.example.org").PublicKeyBlob);
            var whyOther  = trust.WhyRefused();

            var ofOther   = trust.Verify(Certified(caB, "meter.example.org").PublicKeyBlob);
            var whyCA     = trust.WhyRefused();

            var plain     = trust.Verify(subject.PublicKeyBlob);

            var pinned    = Trust([ SshFingerprint.Sha256(subject.PublicKeyBlob) ], []).Verify(forIt);

            Assert.Multiple(() => {
                Assert.That(believed,                Is.True);
                Assert.That(certified,               Has.Count.EqualTo(1));
                Assert.That(certified[0],            Is.EqualTo(forIt), "the certificate as it was shown");
                Assert.That(shown,                   Is.EqualTo(SshFingerprint.Sha256(subject.PublicKeyBlob)), "the certified key's fingerprint");
                Assert.That(forOther,                Is.False);
                Assert.That(whyOther,                Does.Contain("not valid for meter.example.org"));
                Assert.That(ofOther,                 Is.False);
                Assert.That(whyCA,                   Does.Contain($"signed by {fpB}, which is none of its CAs"));
                Assert.That(plain,                   Is.False);
                Assert.That(pinned,                  Is.True, "a pinned key shown with a certificate");
            });

        }

        #endregion

        #region ACAIsNoFirstUse()

        /// <summary>
        /// A connection held to a CA learns nothing on first use: a key no CA
        /// of its vouches for is refused, whatever it says of trust on first use.
        /// </summary>
        [Test]
        public void ACAIsNoFirstUse()
        {

            var trust  = Trust([], [ fpA ], SshTrustOnFirstUse.HostKey);

            Assert.Multiple(() => {
                Assert.That(trust.Verify(subject.PublicKeyBlob),  Is.False);
                Assert.That(trust.Learned,                         Is.Null);
                Assert.That(trust.OnProbation,                     Is.False);
                Assert.That(trust.Pinned,                          Is.EqualTo($"the CA {fpA}"));
            });

        }

        #endregion

        #region TheCAsAreWrittenAmongTheHostKeys()

        /// <summary>
        /// The CAs of a connection are written among its host keys, a public-key
        /// line as its fingerprint; something that names no CA is refused, and
        /// so is a CA on a WebSocket.
        /// </summary>
        [Test]
        public void TheCAsAreWrittenAmongTheHostKeys()
        {

            var store  = Store();
            var line   = new SshPublicKey(caB.PublicKeyBlob).ToAuthorizedKeyLine();

            Assert.That(store.TryAddConnection(I18NString.Create("The meter"), URL.Parse("ssh://station@meter.example.org:22"), nameof(ConnectionType.EnergyMeter), false, null, null,
                                               out var id, out var error,
                                               SshHostKey: $"{KeyA}, @cert-authority {fpA}, @cert-authority {line}"),
                        Is.True, error);

            var entry   = store.Connections.Single(one => one.Id == id);

            var garbage = store.TryAddConnection(I18NString.Create("Another"), URL.Parse("ssh://station@meter.example.org:22"), nameof(ConnectionType.EnergyMeter), false, null, null,
                                                 out _, out var whyGarbage, SshHostKey: "@cert-authority nonsense");

            var overWS  = store.TryAddConnection(I18NString.Create("Another"), URL.Parse("wss://meter.example.org/ocpp"), nameof(ConnectionType.EnergyMeter), false, null, null,
                                                 out _, out var whyWS, SshHostKey: $"@cert-authority {fpA}");

            Assert.Multiple(() => {
                Assert.That(entry.SshHostKey,    Is.EqualTo($"{KeyA}, @cert-authority {fpA}, @cert-authority {fpB}"));
                Assert.That(entry.SshHostKeys,   Is.EqualTo(new[] { KeyA }));
                Assert.That(entry.SshHostCAs,    Is.EqualTo(new[] { fpA, fpB }));
                Assert.That(garbage,             Is.False);
                Assert.That(whyGarbage,          Does.Contain("names no CA"));
                Assert.That(overWS,              Is.False);
                Assert.That(whyWS,               Does.Contain("WebSocket"));
            });

        }

        #endregion

        #region AChangeOfTheHostKeysAndCAsIsTold()

        /// <summary>
        /// A change of the host keys and CAs is told with what they were and
        /// who changed them: by a save, a signed pin set and the file; a save
        /// that changes something else tells nothing.
        /// </summary>
        [Test]
        public void AChangeOfTheHostKeysAndCAsIsTold()
        {

            var store  = Store();
            var told   = new List<(String Now, String? Before, String? Origin)>();
            var url    = URL.Parse("ssh://station@meter.example.org:22");

            store.OnSshHostKeysChanged += (connection, before, origin) => told.Add((connection.SshHostKey!, before, origin));

            Assert.That(store.TryAddConnection(I18NString.Create("The meter"), url, nameof(ConnectionType.EnergyMeter), false, null, null,
                                               out var id, out var error, SshHostKey: KeyA),
                        Is.True, error);

            Assert.That(store.TryUpdateConnection(id, I18NString.Create("The meter"), url, nameof(ConnectionType.EnergyMeter), false, null, null,
                                                  out error, out _,
                                                  SshHostKey:         $"{KeyA}, @cert-authority {fpA}",
                                                  SshHostKeyAsShown:  KeyA,
                                                  Origin:             ChangeOrigin.Web("alice")),
                        Is.True, error);

            Assert.That(store.TryUpdateConnection(id, I18NString.Create("The meter, renamed"), url, nameof(ConnectionType.EnergyMeter), false, null, null,
                                                  out error, out _,
                                                  Origin:             ChangeOrigin.Web("alice")),
                        Is.True, error);

            Assert.That(store.TryTakeSignedHostKeys(id!, $"@cert-authority {fpB}", 1, out _, out _, out error, ChangeOrigin.OCPP("CSMS")), Is.True, error);

            Assert.That(told, Is.EqualTo(new[] {
                                  ($"{KeyA}, @cert-authority {fpA}",  (String?) KeyA,                          (String?) "web:alice"),
                                  ($"@cert-authority {fpB}",          (String?) $"{KeyA}, @cert-authority {fpA}", (String?) "ocpp:CSMS")
                              }));

        }

        #endregion

        #region AHostCertificateIsWrittenDown_AndAnotherOneIsTold()

        /// <summary>
        /// Over a connection: the host certificate a server is believed by goes
        /// into the metrological log the first time, and is no news to the
        /// CSMS; another one than before is written down again and told as
        /// CsmsHostCertificateChanged.
        /// </summary>
        [Test]
        public async Task AHostCertificateIsWrittenDown_AndAnotherOneIsTold()
        {

            server = new SshServer(new SshServerOptions {
                         HostKeys       = [ Certified(caA, "127.0.0.1", 5) ],
                         Authenticator  = SshUserAuthenticator.ForAuthorizedKeys([ SshHostKey.GenerateEd25519().PublicKeyBlob ])
                     });

            await server.StartAsync(new IPSocket(IPv4Address.Localhost, IPPort.Auto));

            var port   = server.LocalEndPoint.Port;

            reader     = new AReader(directory);

            Assert.That(reader.Connections.TryAddConnection(I18NString.Create("The meter"),
                                                            URL.Parse($"ssh://station@127.0.0.1:{port}"),
                                                            nameof(ConnectionType.EnergyMeter),
                                                            false,
                                                            null,
                                                            null,
                                                            out var id,
                                                            out var error,
                                                            SshHostKey: $"@cert-authority {fpA}"),
                        Is.True, error);

            var before = reader.Log.LastId;

            await reader.Dial(reader.Connections.CopyOf(id!)!);

            var first  = reader.Log.Recent(100, before, "security").Where(entry => entry.Message.Contains("SSH host certificate")).ToArray();
            var toldBefore = reader.AllTold();

            // As though it was believed by an earlier certificate of the same CA.
            reader.KnownServers.Observe("ssh", $"ssh://127.0.0.1:{port}#certificate", KeyA, fpA, DateTimeOffset.UtcNow.AddDays(-30));

            var again  = reader.Log.LastId;

            await reader.Dial(reader.Connections.CopyOf(id!)!);

            var second = reader.Log.Recent(100, again, "security").Where(entry => entry.Message.Contains("SSH host certificate")).ToArray();
            var told   = reader.AllTold().Where(one => one.Type == "CsmsHostCertificateChanged").ToArray();

            Assert.Multiple(() => {
                Assert.That(first,                    Has.Length.EqualTo(1), String.Join(" | ", reader.Log.Recent(100, before).Select(entry => entry.Message)));
                Assert.That(first[0].Metrological,    Is.True);
                Assert.That(first[0].Message,         Does.Contain("The server of 'The meter'").And.Contain("the first one it is known by").And.Contain(fpA));
                Assert.That(toldBefore.Where(one => one.Type == "CsmsHostCertificateChanged"), Is.Empty, "the first certificate is no news");
                Assert.That(second,                   Has.Length.EqualTo(1));
                Assert.That(second[0].Message,        Does.Contain("of the same CA before"));
                Assert.That(told,                     Has.Length.EqualTo(1));
                Assert.That(told[0].TechInfo,         Does.Contain($"'{id}': host certificate").And.Contain($"of the CA {fpA}, renewed; before {KeyA}"));
            });

        }

        #endregion

        #region AChangeOfThePinsIsWrittenDown_AndToldToTheCSMS()

        /// <summary>
        /// A change of the host keys and CAs of a connection goes into the
        /// metrological log by whoever made it, and is told to the CSMS as
        /// ReconfigurationOfSecurityParameters - but not where the CSMS made it.
        /// </summary>
        [Test]
        public void AChangeOfThePinsIsWrittenDown_AndToldToTheCSMS()
        {

            reader     = new AReader(directory);

            var url    = URL.Parse("ssh://station@meter.example.org:22");

            Assert.That(reader.Connections.TryAddConnection(I18NString.Create("The meter"), url, nameof(ConnectionType.EnergyMeter), false, null, null,
                                                            out var id, out var error, SshHostKey: KeyA),
                        Is.True, error);

            var before = reader.Log.LastId;

            Assert.That(reader.Connections.TryUpdateConnection(id, I18NString.Create("The meter"), url, nameof(ConnectionType.EnergyMeter), false, null, null,
                                                               out error, out _,
                                                               SshHostKey:         $"{KeyA}, @cert-authority {fpA}",
                                                               SshHostKeyAsShown:  KeyA,
                                                               Origin:             ChangeOrigin.Web("alice")),
                        Is.True, error);

            var said   = reader.Log.Recent(100, before, "security").Where(entry => entry.Message.Contains("is held to")).ToArray();
            var after  = reader.Log.LastId;

            Assert.That(reader.Connections.TryTakeSignedHostKeys(id!, $"@cert-authority {fpB}", 1, out _, out _, out error, ChangeOrigin.OCPP("CSMS")), Is.True, error);

            var signed = reader.Log.Recent(100, after, "security").Where(entry => entry.Message.Contains("is held to")).ToArray();
            var told   = reader.AllTold().Where(one => one.Type == "ReconfigurationOfSecurityParameters").ToArray();

            Assert.Multiple(() => {
                Assert.That(said,                   Has.Length.EqualTo(1));
                Assert.That(said[0].Metrological,   Is.True);
                Assert.That(said[0].Message,        Does.Contain($"is held to {KeyA} and the CA {fpA} from now on, and was to {KeyA} before over SSH (by web:alice)"));
                Assert.That(signed,                 Has.Length.EqualTo(1));
                Assert.That(signed[0].Message,      Does.Contain($"is held to the CA {fpB} from now on").And.Contain("(by ocpp:CSMS)"));
                Assert.That(told,                   Has.Length.EqualTo(1), "told once: the CSMS knows what it signed");
                Assert.That(told[0].TechInfo,       Does.Contain("(by web:alice)"));
            });

        }

        #endregion

    }

}
