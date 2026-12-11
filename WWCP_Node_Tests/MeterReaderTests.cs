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

using System.Security.Cryptography.X509Certificates;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.SunSpecModbusTLS.Common;
using org.GraphDefined.Vanaheimr.Hermod.SunSpecModbusTLS.PKI;

using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.Modbus;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// The meter reader every kind of node shares (white paper "Secure
    /// Modbus", section 9.7): a node that is no charging station reads a
    /// SunSpec meter over Modbus/TLS, shows it the identity of its store with
    /// the least role that may read, writes with none it was not given, and
    /// believes the meter only as the node believes a server for "meter".
    /// </summary>
    public class MeterReaderTests
    {

        #region Data

        private String                    pki        = "";
        private String                    directory  = "";
        private ModbusTlsFrontend?        frontend;
        private SunSpecMeterDevice?       device;
        private CancellationTokenSource?  stopping;
        private Task?                     running;
        private IPPort                    port;

        #endregion

        #region Setup / TearDown

        [OneTimeSetUp]
        public async Task StartTheMeter()
        {

            pki       = Path.Combine(Path.GetTempPath(), "node-meter-pki-" + Guid.NewGuid().ToString("N")[..12]);

            await new ModbusPKI().BuildPKI(pki, "GridMeter01");

            device    = new SunSpecMeterDevice("GridMeter01", SunSpecMeterMode.ImportOnly, runSimulation: false);

            var server = ServerCertificateChain.Load(Path.Combine(pki, "server.chain.crt"), Path.Combine(pki, "server.key"));
            var root   = X509CertificateLoader.LoadCertificateFromFile(Path.Combine(pki, "ca.crt"));

            frontend  = new ModbusTlsFrontend(
                            new ModbusTlsFrontendOptions(
                                System.Net.IPAddress.Loopback, IPPort.Zero,
                                ServerPfxPath:              null,
                                ServerPfxPassword:          null,
                                CaCertPath:                 null,
                                HandshakeTimeout:           TimeSpan.FromSeconds(5),
                                IdleTimeout:                TimeSpan.FromMinutes(1),
                                WriteTimeout:               TimeSpan.FromSeconds(5),
                                ServerCertificateSelector:  _ => server,
                                ClientTrustAnchors:         () => [ root ]
                            ),
                            new SunSpecBackendFactory(device),
                            new AuthorizationPolicy(device)
                        );

            stopping  = new CancellationTokenSource();
            running   = Task.Run(() => frontend.RunAsync(stopping.Token));
            port      = IPPort.Parse((UInt16) (await frontend.BoundEndPoint).Port);

        }

        [OneTimeTearDown]
        public async Task StopTheMeter()
        {

            stopping?.Cancel();

            try { if (running is not null) await running; } catch { }

            frontend?.Dispose();
            device?.  Dispose();
            stopping?.Dispose();

            // The meter's TLS context put the CAs of its PKI into the user's
            // intermediate store, as Windows does for a chain it cannot build.
            if (OperatingSystem.IsWindows())
            {
                try
                {

                    var theirs = new[] { "ca.crt", "issuing-device-ca.crt", "issuing-clients-ca.crt" }.
                                     Select (name => Path.Combine(pki, name)).
                                     Where  (File.Exists).
                                     Select (path => { using var authority = X509CertificateLoader.LoadCertificateFromFile(path); return authority.Thumbprint; }).
                                     ToHashSet(StringComparer.OrdinalIgnoreCase);

                    using var store = new X509Store(StoreName.CertificateAuthority, StoreLocation.CurrentUser);
                    store.Open(OpenFlags.ReadWrite);

                    foreach (var kept in store.Certificates)
                        if (theirs.Contains(kept.Thumbprint))
                            store.Remove(kept);

                }
                catch (Exception)
                { }
            }

            try { Directory.Delete(pki, recursive: true); } catch { }

        }

        [SetUp]
        public void Setup()
        {
            directory = Path.Combine(Path.GetTempPath(), "node-meterreader-" + Guid.NewGuid().ToString("N")[..12]);
            Directory.CreateDirectory(directory);
        }

        [TearDown]
        public void TearDown()
        {
            try { Directory.Delete(directory, recursive: true); } catch { }
        }

        #endregion

        #region (helpers)

        private WWCPNode Node()
        {

            var configuration = Path.Combine(directory, WWCPConfigFile.DefaultFileName);

            File.WriteAllText(configuration, "{ }");

            return new WWCPNode(AccountsPath:      Path.Combine(directory, "accounts"),
                                ConfigFile:        new WWCPConfigFile(configuration),
                                CertificatesPath:  Path.Combine(directory, "certificates"),
                                LogToConsole:      false,
                                BridgeDebugLog:    false);

        }

        private String ImportIdentity(WWCPNode Node, String Role)
        {

            using var leaf  = X509Certificate2.CreateFromPemFile(Path.Combine(pki, $"client-{Role}.crt"),
                                                                 Path.Combine(pki, $"client-{Role}.key"));

            var chain = new X509Certificate2Collection();
            chain.ImportFromPemFile(Path.Combine(pki, $"client-{Role}.chain.crt"));

            var bag = new X509Certificate2Collection { leaf };

            foreach (var certificate in chain)
                if (certificate.Thumbprint != leaf.Thumbprint)
                    bag.Add(certificate);

            Assert.That(Node.Certificates.Import(bag.Export(X509ContentType.Pkcs12)!, CertificateKind.TLSIdentity, null, $"meter {Role}", out var entry, out var error),
                        Is.True, error);

            return entry!.Id;

        }

        private void ImportRoot(WWCPNode Node)

            => Assert.That(Node.Certificates.Import(File.ReadAllBytes(Path.Combine(pki, "ca.crt")), CertificateKind.TLSRoot, null, "meters' root",
                                                    [ CertificateUsages.Meter ], out _, out var error, out _),
                           Is.True, error);

        private MeterReader Reader(WWCPNode Node, MeterEndpoint Endpoint, ServerPins? Pins = null, TimeSpan? ReadInterval = null, TimeSpan? StaleAfter = null)

            => new ("grid-1",
                    Endpoint,
                    "Meter grid-1",
                    operation => Node.MeterIdentityFor(null, operation, "the meter grid-1"),
                    (certificate, chain, errors) => Node.JudgeMeter(Endpoint, Pins, certificate, chain, errors),
                    Node.Log,
                    Node.TimeProvider,
                    ReadInterval:   ReadInterval ?? TimeSpan.FromMilliseconds(100),
                    RetryInterval:  TimeSpan.FromMilliseconds(200),
                    StaleAfter:     StaleAfter);

        private static async Task<String?> StateWithin(MeterReader Reader, String State, TimeSpan Within)
        {

            var until = DateTime.UtcNow + Within;

            while (DateTime.UtcNow < until)
            {

                if (Reader.StatusJSON()["state"]?.ToString() == State)
                    return State;

                await Task.Delay(50);

            }

            return Reader.StatusJSON().ToString();

        }

        #endregion


        #region TheSettingsOfAMeter_AreReadAsAnEntrySaysThem()

        /// <summary>
        /// How a meter is read, from an entry of a "meters" section, whatever
        /// else the entry is about - here a Local Controller's, named by an id.
        /// </summary>
        [Test]
        public void TheSettingsOfAMeter_AreReadAsAnEntrySaysThem()
        {

            var entry = Newtonsoft.Json.Linq.JObject.Parse("""{ "id": "grid-1", "host": "meter.example.org", "unit": 3, "identities": { "read": "AbC", "write": "w1" }, "certificateFingerprint": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }""");

            Assert.That(MeterSettings.TryParse(entry, "meters[0]", out var settings, out var error), Is.True, error);

            Assert.Multiple(() => {
                Assert.That(settings!.Endpoint.Host,             Is.EqualTo("meter.example.org"));
                Assert.That(settings.Endpoint.Port,              Is.EqualTo(MeterEndpoint.DefaultPort));
                Assert.That(settings.Endpoint.Unit,              Is.EqualTo(3));
                Assert.That(settings.ReadIdentity,               Is.EqualTo("abc"));
                Assert.That(settings.WriteIdentity,              Is.EqualTo("w1"));
                Assert.That(settings.Pins?.Certificates.Count,   Is.EqualTo(1));
            });

            var written = new Newtonsoft.Json.Linq.JObject(new Newtonsoft.Json.Linq.JProperty("id", "grid-1"));
            settings!.WriteInto(written);

            Assert.That(MeterSettings.TryParse(written, "meters[0]", out var again, out error), Is.True, error);
            Assert.That(again,                               Is.EqualTo(settings).Using<MeterSettings>((a, b) => a.SameReadingAs(b) && a.WriteIdentity == b.WriteIdentity));
            Assert.That(settings.SameReadingAs(settings with { WriteIdentity = null }),  Is.True,  "a change of the identity it is written with alone changes how it is read");
            Assert.That(settings.SameReadingAs(settings with { ReadIdentity  = "x" }),   Is.False);

            Assert.That(MeterSettings.TryParse(Newtonsoft.Json.Linq.JObject.Parse("""{ "id": "grid-1" }"""), "meters[0]", out var none, out error), Is.True, error);
            Assert.That(none, Is.Null, "an entry without a host is a meter to read");

            Assert.That(MeterSettings.TryParse(Newtonsoft.Json.Linq.JObject.Parse("""{ "host": "10.0.0.5", "identities": "abc" }"""), "meters[1]", out _, out error), Is.False);
            Assert.That(error, Does.Contain("meters[1].identities"));

        }

        #endregion

        #region APurposeAndAReadingTimeout_AreReadAndWritten()

        /// <summary>
        /// What a meter is read for and how long a reading of it counts (white
        /// paper "Secure Modbus", section 9.7.3): read in any case, written
        /// only where they are not the default, and refused where they are
        /// none.
        /// </summary>
        [Test]
        public void APurposeAndAReadingTimeout_AreReadAndWritten()
        {

            var entry = Newtonsoft.Json.Linq.JObject.Parse("""{ "id": "grid-1", "host": "10.0.0.5", "purpose": "GRIDconnection", "readingTimeout": 30 }""");

            Assert.That(MeterSettings.TryParse(entry, "meters[0]", out var settings, out var error), Is.True, error);

            Assert.Multiple(() => {
                Assert.That(settings!.Purpose,       Is.EqualTo(MeterPurpose.GridConnection));
                Assert.That(settings.ReadingTimeout, Is.EqualTo(TimeSpan.FromSeconds(30)));
            });

            var written = new Newtonsoft.Json.Linq.JObject();
            settings!.WriteInto(written);

            Assert.Multiple(() => {
                Assert.That(written["purpose"]?.ToString(),         Is.EqualTo("gridConnection"));
                Assert.That(written["readingTimeout"]?.ToString(),  Is.EqualTo("30"));
                Assert.That(settings.SameReadingAs(settings with { Purpose = MeterPurpose.Generation }),       Is.True,  "a change of the purpose alone changes how it is read");
                Assert.That(settings.SameReadingAs(settings with { ReadingTimeout = TimeSpan.FromSeconds(5) }), Is.False, "a reader keeps how long a reading counts");
            });

            var plain = new Newtonsoft.Json.Linq.JObject();
            (settings with { Purpose = MeterPurpose.Other, ReadingTimeout = null }).WriteInto(plain);

            Assert.That(plain.ContainsKey("purpose") || plain.ContainsKey("readingTimeout"), Is.False, "the defaults were written");

            foreach (var (wrong, key) in new[] { ("""{ "host": "10.0.0.5", "purpose": "load" }""",        "meters[2].purpose"),
                                                 ("""{ "host": "10.0.0.5", "purpose": 1 }""",             "meters[2].purpose"),
                                                 ("""{ "host": "10.0.0.5", "readingTimeout": 0 }""",      "meters[2].readingTimeout"),
                                                 ("""{ "host": "10.0.0.5", "readingTimeout": 3601 }""",   "meters[2].readingTimeout"),
                                                 ("""{ "host": "10.0.0.5", "readingTimeout": "30" }""",   "meters[2].readingTimeout") })
            {
                Assert.That(MeterSettings.TryParse(Newtonsoft.Json.Linq.JObject.Parse(wrong), "meters[2]", out _, out error), Is.False, wrong);
                Assert.That(error, Does.Contain(key));
            }

        }

        #endregion

        #region AReadingThatNoLongerCounts_MakesTheMeterUnreachable()

        /// <summary>
        /// A meter whose last reading is older than it counts is unreachable,
        /// with no reading - whatever its reading loop is waiting for (section
        /// 9.7.3) - and reading again once it is read again.
        /// </summary>
        [Test]
        public async Task AReadingThatNoLongerCounts_MakesTheMeterUnreachable()
        {

            var node = Node();

            ImportRoot(node);
            ImportIdentity(node, SunSpecRoles.ReadOnly);

            // Read every 3 seconds, a reading counting for 400 ms: between two
            // readings the meter is unreachable.
            await using var reader = Reader(node, new MeterEndpoint("127.0.0.1", port), ReadInterval: TimeSpan.FromSeconds(3), StaleAfter: TimeSpan.FromMilliseconds(400));

            Assert.That(reader.StaleAfter, Is.EqualTo(TimeSpan.FromMilliseconds(400)));

            reader.Start();

            Assert.That(await StateWithin(reader, "reading",     TimeSpan.FromSeconds(15)), Is.EqualTo("reading"));
            Assert.That(await StateWithin(reader, "unreachable", TimeSpan.FromSeconds(2)),  Is.EqualTo("unreachable"));

            Assert.Multiple(() => {
                Assert.That(reader.State,    Is.EqualTo("unreachable"));
                Assert.That(reader.Reading,  Is.Null, "a reading that no longer counts was given");
            });

            Assert.That(await StateWithin(reader, "reading",     TimeSpan.FromSeconds(6)),  Is.EqualTo("reading"), "read again, it did not count again");

            await node.DisposeAsync();

        }

        #endregion

        #region AMeterIsRead_WithTheLeastRoleThatMayRead()

        [Test]
        public async Task AMeterIsRead_WithTheLeastRoleThatMayRead()
        {

            var node = Node();

            ImportRoot(node);
            ImportIdentity(node, SunSpecRoles.GridService);
            var readOnly = ImportIdentity(node, SunSpecRoles.ReadOnly);

            await using var reader = Reader(node, new MeterEndpoint("127.0.0.1", port));

            reader.Start();

            Assert.That(await StateWithin(reader, "reading", TimeSpan.FromSeconds(15)), Is.EqualTo("reading"));

            var status = reader.StatusJSON();

            Assert.Multiple(() => {
                Assert.That(reader.Id,                                                Is.EqualTo("grid-1"));
                Assert.That(reader.Reading?.SerialNumber,                             Is.EqualTo("GridMeter01"));
                Assert.That(status["connection"]?["identity"]?["id"]?.ToString(),     Is.EqualTo(readOnly), "the meter was shown more than the least role that may read");
                Assert.That(status["connection"]?["meter"]?["sha256"]?.ToString(),    Is.Not.Null.And.Not.Empty);
            });

            using var write = node.MeterIdentityFor(null, ModbusOperation.Write, "the meter grid-1").Identity;
            Assert.That(write, Is.Null, "an identity to write with was guessed");

            await node.DisposeAsync();

        }

        #endregion

        #region AMeterWhoseRootIsNotKeptForMeters_IsNotBelieved()

        [Test]
        public async Task AMeterWhoseRootIsNotKeptForMeters_IsNotBelieved()
        {

            var node = Node();

            ImportIdentity(node, SunSpecRoles.ReadOnly);

            await using var reader = Reader(node, new MeterEndpoint("127.0.0.1", port));

            reader.Start();

            Assert.That(await StateWithin(reader, "untrusted", TimeSpan.FromSeconds(15)), Is.EqualTo("untrusted"));
            Assert.That(reader.Reading, Is.Null);

            await node.DisposeAsync();

        }

        #endregion

        #region AMeterHeldToAnotherCertificate_IsNotBelieved()

        [Test]
        public async Task AMeterHeldToAnotherCertificate_IsNotBelieved()
        {

            var node = Node();

            ImportRoot(node);
            ImportIdentity(node, SunSpecRoles.ReadOnly);

            await using var reader = Reader(node, new MeterEndpoint("127.0.0.1", port), new ServerPins([ new String('a', 64) ], []));

            reader.Start();

            Assert.That(await StateWithin(reader, "untrusted", TimeSpan.FromSeconds(15)), Is.EqualTo("untrusted"));

            await node.DisposeAsync();

        }

        #endregion

    }

}
