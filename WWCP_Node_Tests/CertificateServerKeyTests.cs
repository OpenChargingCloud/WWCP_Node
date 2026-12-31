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

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.PKI;

using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.Logging;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// The server keys of a node's listeners, in its certificate store: a key
    /// its clients may pin, shown in a carrier certificate made from it, one
    /// current and perhaps one announced as the next - and the store's clock,
    /// which decides what has run out.
    /// </summary>
    /// <remarks>
    /// What the station port's own store promised, asked of the node's store
    /// it moves into: the carrier's dates, a next key that never takes over
    /// by itself, a switch only to the key that was handed out, the current
    /// key kept from being deleted, and all of it there again after a restart.
    /// </remarks>
    [TestFixture]
    public class CertificateServerKeyTests
    {

        #region Data

        private const String      Listener   = "ocpp";

        private String            directory  = "";
        private EventLog          log        = new ();
        private TestClock         clock      = TestClock.At(2026, 11, 18);
        private CertificateStore  store      = default!;

        #endregion

        #region SetUp / TearDown

        private CertificateStore AStore()
        {

            var made = new CertificateStore(directory,
                                            log,
                                            [ CertificateKind.TLSRoot, CertificateKind.TLSIdentity, CertificateKind.TLSServerIdentity ],
                                            "gateway",
                                            Listeners:     [ "web" ],
                                            RequestKinds:  [ CertificateKind.TLSIdentity, CertificateKind.TLSServerIdentity ],
                                            Clock:         clock);

            made.Reload();

            return made;

        }

        /// <summary>
        /// The answer to whether this machine can present a certificate, where a test is about
        /// something else. The machine itself is asked by a handshake, and a busy one does not
        /// finish that in time: the certificate is passed over this once, and another one shown.
        /// </summary>
        private static Boolean? EveryCertificateCan(String Algorithm, X509Certificate2 Certificate)
            => true;

        /// <summary>
        /// The machine's own answer, where the test is about the machine: asked again while it is
        /// too busy to give one.
        /// </summary>
        private static Boolean? TheMachineItself(String Algorithm, X509Certificate2 Certificate)
        {

            for (var attempt = 1; attempt < 12; attempt++)
                if (ListenerCertificate.AskTheMachine(Algorithm, Certificate) is Boolean answer)
                    return answer;

            return ListenerCertificate.AskTheMachine(Algorithm, Certificate);

        }

        [SetUp]
        public void MakeAStore()
        {
            directory  = Path.Combine(Path.GetTempPath(), "node-server-keys-" + Guid.NewGuid().ToString("N")[..12]);
            log        = new EventLog();
            clock      = TestClock.At(2026, 11, 18);
            store      = AStore();
        }

        [TearDown]
        public void TakeItAwayAgain()
        {
            try
            {
                if (Directory.Exists(directory))
                    Directory.Delete(directory, recursive: true);
            }
            catch (Exception)
            {
                // A temporary directory that outlives one test run is not worth
                // failing the run over.
            }
        }

        #endregion

        #region (private) Helpers

        private ServerKey AServerKey(Boolean AsNext = false)
        {

            Assert.That(store.TryCreateServerKey(Listener, null, AsNext, out var key, out var error),
                        Is.True, error);

            return key!;

        }

        /// <summary>
        /// What a certificate authority would issue for a key it was shown the
        /// public half of, and its own certificate after it - as PEM, the way
        /// it is uploaded.
        /// </summary>
        private String ACertificateFor(CertificateEntry  Carrier,
                                       DateTimeOffset?   NotBefore  = null,
                                       DateTimeOffset?   NotAfter   = null)
        {

            Assert.That(store.TryLoad(Carrier, out var carrier, out var error), Is.True, error);

            using (carrier)
            {

                using var caKey  = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                var caRequest    = new CertificateRequest("CN=Test CSMS CA", caKey, HashAlgorithmName.SHA256);
                caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));

                using var ca     = caRequest.CreateSelfSigned(clock.Now.AddDays(-2), clock.Now.AddYears(10));

                var request      = new CertificateRequest(new X500DistinguishedName("CN=gateway.example.org"), carrier!.PublicKey, HashAlgorithmName.SHA256);
                request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
                request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([ new Oid("1.3.6.1.5.5.7.3.1") ], false));

                using var issued = request.Create(ca.SubjectName,
                                                  X509SignatureGenerator.CreateForECDsa(caKey),
                                                  NotBefore ?? clock.Now.AddDays(-1),
                                                  NotAfter  ?? clock.Now.AddDays(365),
                                                  Guid.NewGuid().ToByteArray());

                return issued.ExportCertificatePem() + "\n" + ca.ExportCertificatePem() + "\n";

            }

        }

        private JObject Index()
            => JObject.Parse(File.ReadAllText(Path.Combine(directory, CertificateStore.IndexFileName)));

        /// <summary>
        /// A TLS server identity with its key, valid from yesterday for the
        /// given number of days by the test's clock, told the given listeners.
        /// </summary>
        private CertificateEntry AnIdentity(String     Name,
                                            Int32      Days,
                                            String[]?  Listeners  = null,
                                            Int32      Since      = -1,
                                            ECCurve?   Curve      = null)
        {

            using var key      = ECDsa.Create(Curve ?? ECCurve.NamedCurves.nistP256);
            var request        = new CertificateRequest($"CN={Name}", key, HashAlgorithmName.SHA256);
            using var identity = request.CreateSelfSigned(clock.Now.AddDays(Since), clock.Now.AddDays(Days));

            Assert.That(store.Import(identity.Export(X509ContentType.Pkcs12)!, CertificateKind.TLSServerIdentity, null, Name, Listeners, out var entry, out var error),
                        Is.True, error);

            return entry!;

        }

        /// <summary>
        /// A clock a test moves, whose timers fire when the test says so.
        /// </summary>
        private sealed class ClockWithTimersByHand(DateTimeOffset Start) : TimeProvider
        {

            public DateTimeOffset        Now     { get; set; } = Start;
            public List<TimerCallback>   Timers  { get; }      = [];

            public override DateTimeOffset GetUtcNow()
                => Now;

            public override ITimer CreateTimer(TimerCallback Callback, Object? State, TimeSpan DueTime, TimeSpan Period)
            {
                Timers.Add(Callback);
                return new ByHand(() => Timers.Remove(Callback));
            }

            public void Fire()
            {
                foreach (var timer in Timers.ToList())
                    timer(null);
            }

            private sealed class ByHand(Action Gone) : ITimer
            {
                public Boolean    Change(TimeSpan DueTime, TimeSpan Period)  => true;
                public void       Dispose()                                    => Gone();
                public ValueTask  DisposeAsync()                               { Gone(); return ValueTask.CompletedTask; }
            }

        }

        #endregion


        #region TheCarrier_IsDatedFrom1970To9999_AndToldItsListener()

        /// <summary>
        /// A carrier is valid from 1970 to the last second of 9999, to the
        /// second - not an hour short, as .NET reads that end east of
        /// Greenwich - carries its key, is told the listener, and the index
        /// carries the key under its key pin.
        /// </summary>
        [Test]
        public void TheCarrier_IsDatedFrom1970To9999_AndToldItsListener()
        {

            var key      = AServerKey();
            var carrier  = store.CarrierOf(key);

            Assert.That(carrier, Is.Not.Null);

            Assert.Multiple(() => {

                Assert.That(carrier!.NotBefore,                                Is.EqualTo(CertificateStore.CarrierNotBefore));
                Assert.That(carrier. NotAfter,                                 Is.EqualTo(CertificateStore.CarrierNotAfter));
                Assert.That(carrier. HasPrivateKey,                            Is.True);
                Assert.That(carrier. KeyPin,                                   Is.EqualTo(key.KeyPin));
                Assert.That(carrier. Subject,                                  Does.Contain(CertificateStore.CarrierMark));
                Assert.That(carrier. Usages?.Select(usage => usage.ToString()), Is.EqualTo(new[] { Listener }));
                Assert.That(carrier. IsFor("web"),                             Is.False, "A carrier of the station port was offered to the web interface.");

                Assert.That(key.Id,            Is.EqualTo(key.KeyPin.ToHex()[..16]));
                Assert.That(key.ValidFrom,                          Is.Null);
                Assert.That(key.ValidUntil,                         Is.Null);
                Assert.That(key.Start,                              Is.EqualTo(clock.Now));
                Assert.That(store.PresentedServerKey((CertificateUsage) Listener)?.KeyPin, Is.EqualTo(key.KeyPin));

                var index = Index();

                Assert.That(index["serverKeys"]?[key.KeyPin.ToHex()]?["carrier"]?.Value<String>(),  Is.EqualTo(carrier.Id));
                Assert.That(index["serverKeys"]?[key.KeyPin.ToHex()]?["listener"]?.Value<String>(), Is.EqualTo(Listener));
                Assert.That((index["certificates"] as JArray)?.Any(entry => entry["keyPin"]?.Value<String>() == key.KeyPin.ToHex()),
                            Is.True, "The index does not say the carrier's key pin.");

            });

        }

        #endregion

        #region SeveralKeys_TheNewestValidOneIsPresented()

        /// <summary>
        /// Two, three keys beside each other (Achim, 2026-12-07): a key without
        /// a start is valid from when it was made, and the newest valid one is
        /// presented - the keys before stay, valid, and are not presented. A
        /// key whose start lies ahead is presented once it has come, by itself
        /// and without anybody switching; nothing is said to whoever follows
        /// then, because nobody changed anything.
        /// </summary>
        [Test]
        public void SeveralKeys_TheNewestValidOneIsPresented()
        {

            var listener  = (CertificateUsage) Listener;
            var told      = new List<(KeyPin? Before, KeyPin After)>();

            store.OnServerKeySwitched += (_, before, after) => told.Add((before, after));

            var first     = AServerKey();

            clock.Advance(TimeSpan.FromHours(1));

            var second    = AServerKey();

            Assert.That(store.TryCreateServerKey(Listener, null, clock.Now.AddDays(7), clock.Now.AddDays(400), out var third, out var error),
                        Is.True, error);

            Assert.Multiple(() => {
                Assert.That(store.ServerKeys(listener),                                   Has.Count.EqualTo(3));
                Assert.That(store.PresentedServerKey(listener)?.KeyPin,                   Is.EqualTo(second.KeyPin));
                Assert.That(store.PresentableServerKeys(listener, out var past).Select(key => key.KeyPin),
                            Is.EqualTo(new[] { second.KeyPin, first.KeyPin }));
                Assert.That(past,                                                         Is.False);
                Assert.That(store.PinnedServerKeys(listener).Select(key => key.KeyPin),
                            Is.EqualTo(new[] { second.KeyPin, third!.KeyPin, first.KeyPin }));
                Assert.That(told,                                                         Is.EqualTo(new[] { ((KeyPin?) null, first.KeyPin), (first.KeyPin, second.KeyPin) }));
            });

            clock.Advance(TimeSpan.FromDays(7));

            Assert.Multiple(() => {
                Assert.That(store.PresentedServerKey(listener)?.KeyPin,                   Is.EqualTo(third!.KeyPin));
                Assert.That(told,                                                         Has.Count.EqualTo(2));
                Assert.That(store.CarrierOf(first),                                       Is.Not.Null, "an older key was thrown away");
            });

        }

        #endregion

        #region AStartOrAnEnd_IsWritten_AndNeverLeavesAListenerWithoutAValidKey()

        /// <summary>
        /// A start and an end are written and survive a restart; an end not
        /// after the start, and a window that would leave the listener no key
        /// valid now, are refused and change nothing; an unknown key is said
        /// to be unknown. Writing what a key has already writes nothing.
        /// </summary>
        [Test]
        public void AStartOrAnEnd_IsWritten_AndNeverLeavesAListenerWithoutAValidKey()
        {

            var listener  = (CertificateUsage) Listener;
            var first     = AServerKey();

            clock.Advance(TimeSpan.FromHours(1));

            var second    = AServerKey();
            var end       = clock.Now.AddDays(30);

            Assert.That(store.TrySetServerKeyWindow(second.KeyPin, false, null, true, end, out var changed, out var refusal, out var error),
                        Is.True, error);
            Assert.That(changed!.ValidUntil, Is.EqualTo(end));

            Assert.That(store.TrySetServerKeyWindow(second.KeyPin, true, end.AddDays(1), false, null, out _, out refusal, out error), Is.False);
            Assert.That(refusal, Is.EqualTo(ServerKeyRefusal.InvalidValue));

            clock.Advance(TimeSpan.FromMinutes(1));

            // Ending the first is fine: the second is valid.
            Assert.That(store.TrySetServerKeyWindow(first.KeyPin, false, null, true, clock.Now, out _, out refusal, out error), Is.True, error);

            // Ending the second now too would leave none.
            Assert.That(store.TrySetServerKeyWindow(second.KeyPin, false, null, true, clock.Now, out _, out refusal, out error), Is.False);
            Assert.Multiple(() => {
                Assert.That(refusal,                                        Is.EqualTo(ServerKeyRefusal.NoValidKey));
                Assert.That(store.ServerKeyOf(second.KeyPin)?.ValidUntil,   Is.EqualTo(end), "a refused window was kept");
            });

            var unknown = KeyPin.FromSHA256(SHA256.HashData("somebody else's key"u8));

            Assert.That(store.TrySetServerKeyWindow(unknown, true, null, false, null, out _, out refusal, out _), Is.False);
            Assert.That(refusal, Is.EqualTo(ServerKeyRefusal.UnknownKey));

            var again = AStore();

            Assert.Multiple(() => {
                Assert.That(again.ServerKeyOf(second.KeyPin)?.ValidUntil,   Is.EqualTo(end));
                Assert.That(again.ServerKeyOf(first.KeyPin)?.ValidUntil,    Is.EqualTo(clock.Now));
                Assert.That(again.PresentedServerKey(listener)?.KeyPin,     Is.EqualTo(second.KeyPin));
                Assert.That(again.PinnedServerKeys(listener).Select(key => key.KeyPin), Is.EqualTo(new[] { second.KeyPin }));
            });

        }

        #endregion

        #region WithNoKeyValid_TheOneThatEndedLast_IsPresented_AndSaidEachHour()

        /// <summary>
        /// Where every key's end has passed, the one whose end passed last is
        /// presented rather than nothing - a date passing is no reason to stop
        /// speaking TLS - and an error is said in the log once an hour.
        /// </summary>
        [Test]
        public void WithNoKeyValid_TheOneThatEndedLast_IsPresented_AndSaidEachHour()
        {

            var listener  = (CertificateUsage) Listener;

            Assert.That(store.TryCreateServerKey(Listener, null, null, clock.Now.AddDays(10), out var older, out var error), Is.True, error);

            clock.Advance(TimeSpan.FromHours(1));

            Assert.That(store.TryCreateServerKey(Listener, null, null, clock.Now.AddDays(5),  out var newer, out error), Is.True, error);

            using var chooser = new ListenerCertificate(store, listener, log) { CanBePresented = EveryCertificateCan };

            Assert.That(chooser.Choose()?.Key?.KeyPin, Is.EqualTo(newer!.KeyPin));

            clock.Advance(TimeSpan.FromDays(6));

            Assert.That(chooser.Choose()?.Key?.KeyPin, Is.EqualTo(older!.KeyPin), "the newer key is presented past its end while the older one is valid");

            clock.Advance(TimeSpan.FromDays(6));

            var shown = chooser.Choose();
            chooser.Choose();

            Assert.Multiple(() => {
                Assert.That(shown?.Key?.KeyPin,                         Is.EqualTo(older!.KeyPin), "not the key whose end passed last");
                Assert.That(shown?.IsPastItsEnd,                        Is.True);
                Assert.That(shown?.IsCarrier,                           Is.True);
                Assert.That(log.Recent(200).Count(entry => entry.Message.Contains("No server key of")), Is.EqualTo(1));
            });

            clock.Advance(TimeSpan.FromMinutes(61));
            chooser.Choose();

            Assert.That(log.Recent(200).Count(entry => entry.Message.Contains("No server key of")), Is.EqualTo(2));

        }

        #endregion

        #region AnOldIndex_IsReadAsStartsAndEnds()

        /// <summary>
        /// An index written by a node that knew a current and a next key is
        /// read into starts and ends that present the same key: the current one
        /// valid from when it became current, the next one without a start yet,
        /// one that was current before ended when the current one began.
        /// </summary>
        [Test]
        public void AnOldIndex_IsReadAsStartsAndEnds()
        {

            var listener  = (CertificateUsage) Listener;
            var former    = AServerKey();

            clock.Advance(TimeSpan.FromHours(1));

            var current   = AServerKey();
            var next      = AServerKey(AsNext: true);

            var formerSince   = former. CreatedAt;
            var currentSince  = current.CreatedAt;

            // As the node before wrote it.
            var index = Index();

            foreach (var (key, wasNext, since) in new[] { (former, false, (DateTimeOffset?) formerSince), (current, false, currentSince), (next, true, null) })
            {
                var json = (JObject) index["serverKeys"]![key.KeyPin.ToHex()]!;
                json.Remove("validFrom");
                json.Remove("validUntil");
                json.Remove("announced");
                json["next"]         = wasNext;
                json["currentSince"] = since?.ToString("o");
            }

            File.WriteAllText(Path.Combine(directory, CertificateStore.IndexFileName), index.ToString());

            var again = AStore();

            Assert.Multiple(() => {
                Assert.That(again.PresentedServerKey(listener)?.KeyPin,            Is.EqualTo(current.KeyPin));
                Assert.That(again.ServerKeyOf(current.KeyPin)?.ValidFrom,          Is.EqualTo(currentSince));
                Assert.That(again.ServerKeyOf(current.KeyPin)?.ValidUntil,         Is.Null);
                Assert.That(again.ServerKeyOf(former. KeyPin)?.ValidUntil,         Is.EqualTo(currentSince));
                Assert.That(again.ServerKeyOf(next.   KeyPin)?.HasNoStartYet,      Is.True);
                Assert.That(again.ServerKeyOf(next.   KeyPin)?.Announced,          Is.True, "the next key of an old index is not announced");
                Assert.That(again.GetCurrentAndNextKey(listener, out var soonest)?.KeyPin, Is.EqualTo(current.KeyPin));
                Assert.That(soonest?.KeyPin,                                       Is.EqualTo(next.KeyPin));
            });

        }

        #endregion

        #region TheTransitionsNextKey_HasNoStartYet_AndOneAtATime()

        /// <summary>
        /// The calls of the model before still work: a key made "as the next"
        /// has no start yet and is not presented, a second one is refused while
        /// it waits, and the switch gives it the start now.
        /// </summary>
        [Test]
        public void TheTransitionsNextKey_HasNoStartYet_AndOneAtATime()
        {

            var current = AServerKey();
            var next    = AServerKey(AsNext: true);

            Assert.That(store.TryCreateServerKey(Listener, null, AsNext: true, out _, out var error), Is.False);
            Assert.That(error, Does.Contain("already"));

            Assert.Multiple(() => {
                Assert.That(next.HasNoStartYet,                                              Is.True);
                Assert.That(store.GetCurrentAndNextKey(Listener, out var announced)?.KeyPin, Is.EqualTo(current.KeyPin));
                Assert.That(announced?.KeyPin,                                                Is.EqualTo(next.KeyPin));
            });

        }

        #endregion

        #region AServerKey_IsPresentedBeforeAnIdentityForEveryListener()

        /// <summary>
        /// An identity told nothing may be shown on every listener, the station
        /// port among them; a server key made for the port is presented there
        /// in its place, from its start.
        /// </summary>
        [Test]
        public void AServerKey_IsPresentedBeforeAnIdentityForEveryListener()
        {

            using var key      = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var request        = new CertificateRequest("CN=gateway.example.org", key, HashAlgorithmName.SHA256);
            using var identity = request.CreateSelfSigned(clock.Now.AddDays(-1), clock.Now.AddDays(90));

            Assert.That(store.Import(identity.Export(X509ContentType.Pkcs12)!, CertificateKind.TLSServerIdentity, null, null, out var generic, out var error),
                        Is.True, error);

            using var chooser = new ListenerCertificate(store, (CertificateUsage) Listener, log) { CanBePresented = EveryCertificateCan };

            Assert.That(chooser.Choose()?.Entry.Id, Is.EqualTo(generic!.Id));

            Assert.That(store.TryCreateServerKey(Listener, null, clock.Now.AddDays(1), null, out var serverKey, out error), Is.True, error);
            Assert.That(chooser.Choose()?.Entry.Id, Is.EqualTo(generic.Id), "a key was presented before its start");

            clock.Advance(TimeSpan.FromDays(1));

            Assert.That(chooser.Choose()?.Entry.Id, Is.EqualTo(serverKey!.CarrierId));

        }

        #endregion

        #region TheSwitch_MakesTheNextKeyCurrent_AndSaysWhoWasBefore()

        /// <summary>
        /// The next key is current from the switch on, the one before is
        /// current no more, and whoever follows is told both key pins.
        /// </summary>
        [Test]
        public void TheSwitch_MakesTheNextKeyCurrent_AndSaysWhoWasBefore()
        {

            var current  = AServerKey();
            var next     = AServerKey(AsNext: true);

            (CertificateUsage Listener, KeyPin? Before, KeyPin After)? told = null;

            store.OnServerKeySwitched += (listener, before, after) => told = (listener, before, after);

            clock.Advance(TimeSpan.FromHours(1));

            Assert.That(store.TrySwitchToNextKey(Listener, next.KeyPin, out var switched, out var error), Is.True, error);

            Assert.Multiple(() => {
                Assert.That(switched?.KeyPin,                                        Is.EqualTo(next.KeyPin));
                Assert.That(switched?.ValidFrom,                                     Is.EqualTo(clock.Now));
                Assert.That(store.GetCurrentAndNextKey(Listener, out var announced)?.KeyPin, Is.EqualTo(next.KeyPin));
                Assert.That(announced,                                               Is.Null);
                Assert.That(told?.Listener.ToString(),                               Is.EqualTo(Listener));
                Assert.That(told?.Before,                                            Is.EqualTo(current.KeyPin));
                Assert.That(told?.After,                                             Is.EqualTo(next.KeyPin));
                Assert.That(store.CarrierOf(current),                                Is.Not.Null, "The key before was thrown away by the switch.");
            });

            Assert.That(store.TrySwitchToNextKey(Listener, null, out _, out error), Is.False);
            Assert.That(error, Does.Contain("nothing to switch to"));

        }

        #endregion

        #region ASwitch_ToAKeyNobodyHandedOut_IsRefused()

        /// <summary>
        /// Whoever names the key pin it handed out gets that key or nothing.
        /// </summary>
        [Test]
        public void ASwitch_ToAKeyNobodyHandedOut_IsRefused()
        {

            var current  = AServerKey();
            var next     = AServerKey(AsNext: true);

            var other    = KeyPin.FromSHA256(SHA256.HashData("somebody else's key"u8));

            Assert.That(store.TrySwitchToNextKey(Listener, other, out _, out var error), Is.False);
            Assert.That(error, Does.Contain(next.KeyPin.ToHex()));

            Assert.That(store.GetCurrentAndNextKey(Listener, out var announced)?.KeyPin, Is.EqualTo(current.KeyPin));
            Assert.That(announced?.KeyPin,                                                Is.EqualTo(next.KeyPin));

        }

        #endregion

        #region TheSwitch_TakesTheAnnouncedKey_AndLeavesAPlannedStartAlone()

        /// <summary>
        /// Where a key has a start planned and another one is announced as the
        /// next, the switch without a key pin gives the announced one the start
        /// now; the planned start stays as it was, and that key is the next one
        /// afterwards. The key switched to is not announced any more.
        /// </summary>
        [Test]
        public void TheSwitch_TakesTheAnnouncedKey_AndLeavesAPlannedStartAlone()
        {

            var current  = AServerKey();
            var planned  = clock.Now.AddYears(70);

            Assert.That(store.TryCreateServerKey(Listener, null, planned, null, out var later, out var error), Is.True, error);

            var next     = AServerKey(AsNext: true);

            Assert.That(store.GetCurrentAndNextKey(Listener, out var announced)?.KeyPin, Is.EqualTo(current.KeyPin));
            Assert.That(announced?.KeyPin,                                                Is.EqualTo(next.KeyPin), "the key with a start planned was taken for the announced one");

            clock.Advance(TimeSpan.FromHours(1));

            Assert.That(store.TrySwitchToNextKey(Listener, null, out var switched, out error), Is.True, error);

            Assert.Multiple(() => {
                Assert.That(switched?.KeyPin,                                           Is.EqualTo(next.KeyPin), "another key than the announced one was switched to");
                Assert.That(switched?.ValidFrom,                                        Is.EqualTo(clock.Now));
                Assert.That(store.ServerKeyOf(later!.KeyPin)?.ValidFrom,                Is.EqualTo(planned), "the planned start was lost");
                Assert.That(store.GetCurrentAndNextKey(Listener, out var afterwards)?.KeyPin, Is.EqualTo(next.KeyPin));
                Assert.That(afterwards?.KeyPin,                                         Is.EqualTo(later.KeyPin));
                Assert.That(Index()["serverKeys"]?[next.KeyPin.ToHex()]?["announced"],  Is.Null, "the key switched to is announced still");
            });

        }

        #endregion

        #region AKeyWithNoStartNobodyAnnounced_IsNoNextKey_AndIsNotSwitchedTo()

        /// <summary>
        /// A key with no start yet that was not made as the next one - one that
        /// waits for the certificate an enrollment asked for - is no next key:
        /// the switch does not give it the start, not even by its key pin, and
        /// it does not stand in the way of a key announced as the next. The
        /// difference is kept over a restart, and so is "no start yet" - read
        /// back east of UTC, where it is past the year 9999 in local time.
        /// </summary>
        [Test]
        public void AKeyWithNoStartNobodyAnnounced_IsNoNextKey_AndIsNotSwitchedTo()
        {

            var current  = AServerKey();

            Assert.That(store.TryCreateServerKey(Listener, null, ServerKey.NoStartYet, null, out var made, out var error), Is.True, error);

            var waiting   = made!;

            Assert.Multiple(() => {
                Assert.That(store.GetCurrentAndNextKey(Listener, out var next)?.KeyPin,     Is.EqualTo(current.KeyPin));
                Assert.That(next,                                                           Is.Null, "a key nobody announced is the next one");
                Assert.That(store.TrySwitchToNextKey(Listener, null,            out _, out _), Is.False, "a key nobody announced was switched to");
                Assert.That(store.TrySwitchToNextKey(Listener, waiting.KeyPin,  out _, out _), Is.False, "a key nobody announced was switched to by its key pin");
                Assert.That(store.ServerKeyOf(waiting.KeyPin)?.HasNoStartYet,               Is.True);
            });

            var announced = AServerKey(AsNext: true);

            Assert.That(Index()["serverKeys"]?[announced.KeyPin.ToHex()]?["announced"]?.Value<Boolean>(), Is.True);

            foreach (var one in new[] { store, AStore() })
            {
                Assert.That(one.GetCurrentAndNextKey(Listener, out var next)?.KeyPin, Is.EqualTo(current.KeyPin));
                Assert.That(next?.KeyPin,                                             Is.EqualTo(announced.KeyPin), "the announced key is not the next one");
                Assert.That(one.ServerKeyOf(waiting.KeyPin)?.Announced,               Is.False);
                Assert.That(one.ServerKeyOf(waiting.KeyPin)?.ValidFrom,               Is.EqualTo(ServerKey.NoStartYet), "no start yet was read back as a start");
                Assert.That(one.ServerKeyOf(announced.KeyPin)?.ValidFrom,             Is.EqualTo(ServerKey.NoStartYet), "no start yet was read back as a start");
            }

        }

        #endregion

        #region TheCurrentKey_AndWhatIsShown_CannotBeDeleted()

        /// <summary>
        /// The carrier of the current key stays; the next key may go, and with
        /// its carrier goes the announcement. What a listener is showing stays
        /// whatever it is.
        /// </summary>
        [Test]
        public void TheCurrentKey_AndWhatIsShown_CannotBeDeleted()
        {

            var current  = AServerKey();
            var next     = AServerKey(AsNext: true);

            Assert.That(store.Remove(current.CarrierId, out var error), Is.False);
            Assert.That(error, Does.Contain("presents now"));
            Assert.That(store.CarrierOf(current), Is.Not.Null);

            Assert.That(store.Remove(next.CarrierId, out error), Is.True, error);
            Assert.That(store.GetCurrentAndNextKey(Listener, out var announced), Is.Not.Null);
            Assert.That(announced,                                                Is.Null);
            Assert.That(Index()["serverKeys"]?[next.KeyPin.ToHex()],              Is.Null);

            Assert.That(store.TryAnswerRequest(ACertificateFor(store.CarrierOf(current)!), out var issued, out _, out _, out error, out _),
                        Is.True, error);

            store.Serving(Listener, issued!.Id);

            Assert.That(store.Remove(issued.Id, out error), Is.False);
            Assert.That(error, Does.Contain("showing right now"));

            store.Serving(Listener, current.CarrierId);

            Assert.That(store.Remove(issued.Id, out error), Is.True, error);

        }

        #endregion

        #region ACertificateIssuedForAServerKey_IsThatKeys_AndTheCarrierIsKept()

        /// <summary>
        /// A certificate issued for a server key is taken in as a renewal that
        /// kept its key: beside the carrier, told the same listener, and found
        /// as the key's by its key pin.
        /// </summary>
        [Test]
        public void ACertificateIssuedForAServerKey_IsThatKeys_AndTheCarrierIsKept()
        {

            var key      = AServerKey();
            var carrier  = store.CarrierOf(key)!;

            Assert.That(store.TryAnswerRequest(ACertificateFor(carrier), out var issued, out var answered, out _, out var error, out _),
                        Is.True, error);

            Assert.Multiple(() => {
                Assert.That(answered,                                                 Is.Null);
                Assert.That(issued!.KeyPin,                                           Is.EqualTo(key.KeyPin));
                Assert.That(issued. HasPrivateKey,                                    Is.True);
                Assert.That(issued. Usages?.Select(usage => usage.ToString()),       Is.EqualTo(new[] { Listener }));
                Assert.That(store.IssuedFor(key).Select(entry => entry.Id),           Is.EqualTo(new[] { issued.Id }));
                Assert.That(store.ServerKeyOf(issued)?.KeyPin,                        Is.EqualTo(key.KeyPin));
                Assert.That(store.CarrierOf(key)?.Id,                                 Is.EqualTo(carrier.Id));
                Assert.That(store.GetCurrentAndNextKey(Listener, out _)?.KeyPin,      Is.EqualTo(key.KeyPin));
            });

        }

        #endregion

        #region ASigningRequestForAServerKey_IsSignedWithIt_AndItsCertificateIsThatKeys()

        /// <summary>
        /// A signing request for a server key (EnrollCertificate's
        /// ServerCertificate) is signed with the key itself and names what the
        /// server is reachable as; it is handed out, not kept, and the
        /// certificate issued for it comes back as the key's - while the key,
        /// made without a start yet, is not presented before somebody gives it
        /// one.
        /// </summary>
        [Test]
        public void ASigningRequestForAServerKey_IsSignedWithIt_AndItsCertificateIsThatKeys()
        {

            var first  = AServerKey();

            // Made later: a key whose start is when it was made is the newer one
            // only where it was made after the other.
            clock.Advance(TimeSpan.FromMinutes(1));

            var key    = AServerKey(AsNext: true);

            Assert.That(store.TryCreateServerKeyRequest(key.KeyPin, "csms.example.org",
                                                        new CertificateRequestAsks(ReachableAs: [ "csms.example.org", "192.0.2.7" ]),
                                                        out var request, out var error),
                        Is.True, error);

            var csr = CertificateRequest.LoadSigningRequestPem(request!.CSR, HashAlgorithmName.SHA256, CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);

            using var caKey  = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var caRequest    = new CertificateRequest("CN=Test CSMS CA", caKey, HashAlgorithmName.SHA256);
            caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            using var ca     = caRequest.CreateSelfSigned(clock.Now.AddDays(-2), clock.Now.AddYears(10));

            foreach (var extension in csr.CertificateExtensions.ToArray())
                if (extension.Oid?.Value is not ("2.5.29.17" or "2.5.29.37" or "2.5.29.15"))
                    csr.CertificateExtensions.Remove(extension);

            using var issued = csr.Create(ca.SubjectName, X509SignatureGenerator.CreateForECDsa(caKey),
                                          clock.Now.AddDays(-1), clock.Now.AddDays(365), Guid.NewGuid().ToByteArray());

            var names = issued.Extensions.OfType<X509SubjectAlternativeNameExtension>().SingleOrDefault();
            var eku   = issued.Extensions.OfType<X509EnhancedKeyUsageExtension>().SingleOrDefault();

            Assert.That(store.TryAnswerRequest(issued.ExportCertificatePem() + "\n" + ca.ExportCertificatePem() + "\n",
                                               out var entry, out var answered, out _, out error, out _),
                        Is.True, error);

            Assert.Multiple(() => {

                Assert.That(request.Id,                                                    Is.EqualTo(key.Id), "the request is called as the key is");
                Assert.That(KeyPin.FromSubjectPublicKeyInfo(csr.PublicKey.ExportSubjectPublicKeyInfo()),
                                                                                           Is.EqualTo(key.KeyPin));
                Assert.That(store.Request(key.Id),                                         Is.Null, "a second copy of the key waits among the signing requests");
                Assert.That(names?.EnumerateDnsNames(),                                    Is.EqualTo(new[] { "csms.example.org" }));
                Assert.That(names?.EnumerateIPAddresses().Select(address => address.ToString()),
                                                                                           Is.EqualTo(new[] { "192.0.2.7" }));
                Assert.That(eku?.EnhancedKeyUsages.Cast<Oid>().Select(oid => oid.Value),  Does.Contain("1.3.6.1.5.5.7.3.1"));

                Assert.That(answered,                                                      Is.Null, "it renews the key's carrier");
                Assert.That(entry!.KeyPin,                                                 Is.EqualTo(key.KeyPin));
                Assert.That(store.IssuedFor(key).Select(one => one.Id),                    Is.EqualTo(new[] { entry.Id }));
                Assert.That(store.PresentedServerKey(Listener)?.KeyPin,                    Is.EqualTo(first.KeyPin), "a key without a start yet was presented");

            });

            Assert.That(store.TrySetServerKeyWindow(key.KeyPin, true, null, false, null, out _, out _, out error), Is.True, error);
            Assert.That(store.PresentedServerKey(Listener)?.KeyPin, Is.EqualTo(key.KeyPin));

            Assert.That(store.TryCreateServerKeyRequest(KeyPin.Parse(new String('a', 64)), "x", null, out _, out error), Is.False);
            Assert.That(error, Does.Contain("no server key"));

        }

        #endregion

        #region ServerKeys_SurviveARestart()

        /// <summary>
        /// A store made again over the same directory knows the same keys as
        /// current and next, and switches to the same one.
        /// </summary>
        [Test]
        public void ServerKeys_SurviveARestart()
        {

            var current  = AServerKey();
            var next     = AServerKey(AsNext: true);

            var again    = AStore();

            Assert.That(again.GetCurrentAndNextKey(Listener, out var announced)?.KeyPin, Is.EqualTo(current.KeyPin));
            Assert.That(announced?.KeyPin,                                                Is.EqualTo(next.KeyPin));
            Assert.That(again.ServerKeys(Listener),                                       Has.Count.EqualTo(2));

            clock.Advance(TimeSpan.FromMinutes(5));

            Assert.That(again.TrySwitchToNextKey(Listener, next.KeyPin, out _, out var error), Is.True, error);

            var thrice = AStore();

            Assert.That(thrice.GetCurrentAndNextKey(Listener, out announced)?.KeyPin, Is.EqualTo(next.KeyPin));
            Assert.That(announced,                                                     Is.Null);

        }

        #endregion

        #region ALostIndex_CostsWhichKeyWasCurrent_AndNoMore()

        /// <summary>
        /// Without its index, a store takes its carriers back as server keys of
        /// the listener their subjects name, told that listener again - the one
        /// key of a listener as presented, several with no start yet.
        /// </summary>
        [Test]
        public void ALostIndex_CostsWhichKeyWasCurrent_AndNoMore()
        {

            var current = AServerKey();

            File.Delete(Path.Combine(directory, CertificateStore.IndexFileName));

            var again   = AStore();
            var carrier = again.CarrierOf(again.GetCurrentAndNextKey(Listener, out _)!);

            Assert.That(again.GetCurrentAndNextKey(Listener, out _)?.KeyPin,     Is.EqualTo(current.KeyPin));
            Assert.That(carrier?.Usages?.Select(usage => usage.ToString()),      Is.EqualTo(new[] { Listener }));
            Assert.That(carrier?.IsFor("web"),                                   Is.False);

            Assert.That(again.TryCreateServerKey(Listener, null, AsNext: true, out _, out var error), Is.True, error);

            File.Delete(Path.Combine(directory, CertificateStore.IndexFileName));

            var thrice  = AStore();

            Assert.That(thrice.ServerKeys(Listener),                             Has.Count.EqualTo(2));
            Assert.That(thrice.ServerKeys(Listener).All(key => key.HasNoStartYet), Is.True);
            Assert.That(thrice.GetCurrentAndNextKey(Listener, out _),            Is.Null);

        }

        #endregion

        #region TheStoresClock_DecidesWhatHasRunOut()

        /// <summary>
        /// Whether a certificate is usable is the store's clock's to say, not
        /// the system's: moved past a certificate's end, it is not usable any
        /// more - while the carrier, valid until 9999, still is.
        /// </summary>
        [Test]
        public void TheStoresClock_DecidesWhatHasRunOut()
        {

            var key      = AServerKey();

            Assert.That(store.TryAnswerRequest(ACertificateFor(store.CarrierOf(key)!), out var issued, out _, out _, out var error, out _),
                        Is.True, error);

            Assert.That(store.UsableFor(CertificateKind.TLSServerIdentity, Listener).Select(entry => entry.Id),
                        Is.EquivalentTo(new[] { key.CarrierId, issued!.Id }));

            clock.Advance(TimeSpan.FromDays(400));

            Assert.Multiple(() => {
                Assert.That(store.UsableFor(CertificateKind.TLSServerIdentity, Listener).Select(entry => entry.Id),
                            Is.EquivalentTo(new[] { key.CarrierId }));
                Assert.That(issued.IsExpiredAt(clock.Now),                          Is.True);
                Assert.That(issued.IsUsableAt (clock.Now),                          Is.False);
                Assert.That(issued.ToJSON(WithDiagnostics: true, clock.Now)["expired"]?.Value<Boolean>(), Is.True);
                Assert.That(store.CarrierOf(key)!.IsUsableAt(clock.Now),            Is.True);
            });

        }

        #endregion


        #region AGenericChoice_ShowsNoNextOrFormerKey()

        /// <summary>
        /// What chooses by the store's usable identities - the web interface,
        /// a kind of node's own listener - is never handed the carrier of an
        /// announced next key, or of one that was current once: it would switch
        /// the clients over before anybody asked for it. The carriers stay
        /// switched on all the same.
        /// </summary>
        [Test]
        public void AGenericChoice_ShowsNoNextOrFormerKey()
        {

            var current  = AServerKey();
            var next     = AServerKey(AsNext: true);

            Assert.That(store.UsableFor   (CertificateKind.TLSServerIdentity, Listener).Select(entry => entry.Id), Is.EqualTo(new[] { current.CarrierId }));
            Assert.That(store.UsableByKind(CertificateKind.TLSServerIdentity).          Select(entry => entry.Id), Is.EqualTo(new[] { current.CarrierId }));
            Assert.That(store.CarrierOf(next)!.IsActive, Is.True);

            clock.Advance(TimeSpan.FromMinutes(1));

            Assert.That(store.TrySwitchToNextKey(Listener, next.KeyPin, out _, out var error), Is.True, error);

            Assert.That(store.UsableFor(CertificateKind.TLSServerIdentity, Listener).Select(entry => entry.Id), Is.EqualTo(new[] { next.CarrierId }));

        }

        #endregion

        #region TheCurrentCarrier_IsNotSwitchedOff_ToldAway_OrMoved()

        /// <summary>
        /// Switching the carrier of the current key off, telling it another
        /// listener or every one, or moving it to another kind would take the
        /// current key from its listener as removing it would: refused, or left
        /// where it is. The next key's carrier may go.
        /// </summary>
        [Test]
        public void TheCurrentCarrier_IsNotSwitchedOff_ToldAway_OrMoved()
        {

            var current  = AServerKey();
            var next     = AServerKey(AsNext: true);

            Assert.That(store.SetActive(current.CarrierId, false, out _, out var error), Is.False);
            Assert.That(error, Does.Contain("not switched off"));

            Assert.That(store.SetUsages(current.CarrierId, [ "web" ], out _, out error), Is.False);
            Assert.That(error, Does.Contain("carries the server key"));

            Assert.That(store.SetUsages(current.CarrierId, null, out _, out error), Is.False);
            Assert.That(error, Does.Contain("every listener"));

            Assert.That(store.SetUsages(next.CarrierId, [ "web" ], out _, out error), Is.False, "the next key's carrier was told another listener");

            Assert.That(store.MoveKind(CertificateKind.TLSServerIdentity, CertificateKind.TLSIdentity, out var moved, out error), Is.True, error);

            Assert.Multiple(() => {
                Assert.That(moved,                                                                   Is.EqualTo(1), "the next key's carrier was not moved");
                Assert.That(store.Get(current.CarrierId, CertificateKind.TLSServerIdentity),        Is.Not.Null, "the current key's carrier was moved");
                Assert.That(store.GetCurrentAndNextKey(Listener, out var announced)?.KeyPin,         Is.EqualTo(current.KeyPin));
                Assert.That(announced,                                                               Is.Null, "the next key is announced without its carrier");
                Assert.That(log.Recent(200).Any(entry => entry.Message.Contains("left where it is") && entry.Message.Contains("not moved")),
                            Is.True, "it is not said why the carrier stayed");
            });

            Assert.That(store.SetActive(current.CarrierId, true, out _, out error), Is.True, error);

        }

        #endregion

        #region WhatAListenerShows_IsNotSwitchedOffOrToldAway()

        /// <summary>
        /// What a listener is showing right now is not switched off, nor told a
        /// list of listeners without that one; told one more, it may be.
        /// </summary>
        [Test]
        public void WhatAListenerShows_IsNotSwitchedOffOrToldAway()
        {

            var shown = AnIdentity("gateway.example.org", 90, [ Listener ]);

            store.Serving(Listener, shown.Id);

            Assert.That(store.SetActive(shown.Id, false, out _, out var error), Is.False);
            Assert.That(error, Does.Contain("showing right now"));

            Assert.That(store.SetUsages(shown.Id, [ "web" ], out _, out error), Is.False);
            Assert.That(error, Does.Contain("showing right now"));

            Assert.That(store.SetUsages(shown.Id, [ Listener, "web" ], out _, out error), Is.True, error);
            Assert.That(store.SetUsages(shown.Id, null,                out _, out error), Is.True, error);

            store.Serving(Listener, null);

            Assert.That(store.SetActive(shown.Id, false, out _, out error), Is.True, error);

        }

        #endregion

        #region TheChooser_ShowsTheIssuedCertificate_ThenTheCarrier()

        /// <summary>
        /// A listener with a current key shows the newest certificate issued for
        /// it while that is valid, and the key's carrier once it has run out -
        /// never an identity of no key, however valid.
        /// </summary>
        [Test]
        public void TheChooser_ShowsTheIssuedCertificate_ThenTheCarrier()
        {

            var key     = AServerKey();

            AnIdentity("somebody-else.example.org", 900, [ Listener ]);

            Assert.That(store.TryAnswerRequest(ACertificateFor(store.CarrierOf(key)!), out var issued, out _, out _, out var error, out _),
                        Is.True, error);

            using var chooser = new ListenerCertificate(store, Listener, log) { CanBePresented = EveryCertificateCan };

            var shown = chooser.Choose();

            Assert.That(shown?.Entry.Id,    Is.EqualTo(issued!.Id));
            Assert.That(shown?.IsCarrier,   Is.False);
            Assert.That(shown?.PresentedAs, Is.EqualTo("certificate"));

            clock.Advance(TimeSpan.FromDays(400));

            shown = chooser.Choose();

            Assert.That(shown?.Entry.Id,    Is.EqualTo(key.CarrierId));
            Assert.That(shown?.IsCarrier,   Is.True);
            Assert.That(shown?.PresentedAs, Is.EqualTo("carrier"));
            Assert.That(shown?.Chain.Certificate.HasPrivateKey, Is.True);

        }

        #endregion

        #region TheChooser_ReadsACertificateOnce_AndKeepsItWhileItIsInTheStore()

        /// <summary>
        /// The certificate a listener shows is read once and handed out at every
        /// handshake - a new key in the user's key store at each would be one
        /// more left there on Windows - and kept as it is while it is in the
        /// store, also when something else in the store changes.
        /// </summary>
        [Test]
        public void TheChooser_ReadsACertificateOnce_AndKeepsItWhileItIsInTheStore()
        {

            AServerKey();

            using var chooser = new ListenerCertificate(store, Listener, log) { CanBePresented = EveryCertificateCan };

            var first   = chooser.Current;
            var again   = chooser.Current;

            Assert.That(first,  Is.Not.Null);
            Assert.That(again,  Is.SameAs(first));

            AnIdentity("unrelated.example.org", 30, [ "web" ]);

            Assert.That(chooser.Current, Is.SameAs(first), "the store changed elsewhere and the certificate was read again");

        }

        #endregion

        #region AChainTakenBeforeTwoQuickChanges_IsStillUsable()

        /// <summary>
        /// A server that keeps what it was handed - one that builds a TLS
        /// context per certificate when it starts - still has a certificate it
        /// can use after two quick changes of the store that leave it in there:
        /// the usages of another identity told, and told back.
        /// </summary>
        [Test]
        public void AChainTakenBeforeTwoQuickChanges_IsStillUsable()
        {

            var shown   = AnIdentity("shown.example.org", 30, [ Listener ]);
            var other   = AnIdentity("other.example.org", 30, [ "web" ], Since: -5);

            using var chooser = new ListenerCertificate(store, Listener, log) { CanBePresented = EveryCertificateCan };

            var taken   = chooser.Current;

            Assert.That(chooser.Entry?.Id, Is.EqualTo(shown.Id));

            Assert.That(store.SetUsages(other.Id, [ Listener ], out _, out var error), Is.True, error);
            Assert.That(store.SetUsages(other.Id, [ "web"    ], out _, out error),     Is.True, error);

            Assert.Multiple(() => {
                Assert.That(() => taken!.Certificate.Subject, Is.EqualTo("CN=shown.example.org"), "the certificate was let go of underneath its holder");
                Assert.That(() => SslStreamCertificateContext.Create(taken!.Certificate, null), Throws.Nothing);
                Assert.That(chooser.Current, Is.SameAs(taken));
            });

        }

        #endregion

        #region ACertificateTakenOut_IsNoLongerOffered_AndLetGoOfAfterTheNextChange()

        /// <summary>
        /// A certificate taken out of the store is not shown any more, and what
        /// was read of it is let go of at the change after - a handshake that
        /// took it just before it was taken out is not cut off.
        /// </summary>
        [Test]
        public void ACertificateTakenOut_IsNoLongerOffered_AndLetGoOfAfterTheNextChange()
        {

            var newer   = AnIdentity("newer.example.org", 30, [ Listener ], Since: -1);
            var older   = AnIdentity("older.example.org", 30, [ Listener ], Since: -5);
            var other   = AnIdentity("other.example.org", 30, [ "web" ],    Since: -5);

            using var chooser = new ListenerCertificate(store, Listener, log) { CanBePresented = EveryCertificateCan };

            var taken   = chooser.Current;

            Assert.That(chooser.Entry?.Id, Is.EqualTo(newer.Id));

            Assert.That(store.Remove(newer.Id, out var error), Is.True, error);

            Assert.Multiple(() => {
                Assert.That(chooser.Entry?.Id,                   Is.EqualTo(older.Id), "what was taken out is still shown");
                Assert.That(() => taken!.Certificate.Subject,    Is.EqualTo("CN=newer.example.org"), "let go of at the change that took it out");
            });

            Assert.That(store.SetUsages(other.Id, [ Listener ], out _, out error), Is.True, error);

            Assert.That(() => taken!.Certificate.Subject, Throws.InstanceOf<CryptographicException>(), "what was taken out is never let go of");

        }

        #endregion

        #region Disposing_LetsGoOfEverythingRead()

        /// <summary>
        /// A listener's certificates are let go of when it is disposed of.
        /// </summary>
        [Test]
        public void Disposing_LetsGoOfEverythingRead()
        {

            AnIdentity("shown.example.org", 30, [ Listener ]);

            var chooser = new ListenerCertificate(store, Listener, log) { CanBePresented = EveryCertificateCan };
            var taken   = chooser.Current;

            Assert.That(taken, Is.Not.Null);

            chooser.Dispose();

            Assert.That(() => taken!.Certificate.Subject, Throws.InstanceOf<CryptographicException>());

        }

        #endregion

        #region NoAnswerInTimeAboutANewServerKey_KeepsIt_AndSaysSo()

        /// <summary>
        /// Where the machine was too busy to say in time whether it can present
        /// a key it just made, the key is kept - its carrier in the store, the
        /// key the listener's current one - and the log says that the listener
        /// asks again: a busy machine is not a no (Achim 2026-12-07).
        /// </summary>
        [Test]
        public void NoAnswerInTimeAboutANewServerKey_KeepsIt_AndSaysSo()
        {

            store.CanBePresented = (algorithm, certificate) => null;

            Assert.That(store.TryCreateServerKey(Listener, null, false, out var key, out var error),
                        Is.True, error);

            Assert.Multiple(() => {
                Assert.That(store.ServerKeys(Listener).Select(one => one.Id),       Is.EqualTo(new[] { key!.Id }));
                Assert.That(store.Entries.Select(entry => entry.Id),                Has.Member(key!.CarrierId), "the carrier was taken out again");
                Assert.That(log.Recent(200).Count(entry => entry.Level == LogLevel.Warning &&
                                                           entry.Message.Contains($"the new key '{key!.Id}'") &&
                                                           entry.Message.Contains("could not be found out in time") &&
                                                           entry.Message.Contains("asks again")),
                            Is.EqualTo(1), "not said");
            });

        }

        #endregion

        #region AKeyThisMachineCannotPresent_IsTakenOutAgain()

        /// <summary>
        /// Where the machine says no - it cannot present keys of the algorithm
        /// asked for - the new key and its carrier are taken out again, and the
        /// refusal says why.
        /// </summary>
        [Test]
        public void AKeyThisMachineCannotPresent_IsTakenOutAgain()
        {

            store.CanBePresented = (algorithm, certificate) => false;

            Assert.That(store.TryCreateServerKey(Listener, null, false, out var key, out var error),
                        Is.False);

            Assert.Multiple(() => {
                Assert.That(error,                                                            Does.Contain("cannot be presented over TLS by this machine"));
                Assert.That(store.ServerKeys(Listener),                                       Is.Empty);
                Assert.That(store.Entries,                                                    Is.Empty, "the carrier was left in the store");
            });

        }

        #endregion

        #region AnIdentityThisMachineCannotPresent_IsPassedOver_AndSaidOnce()

        /// <summary>
        /// An identity this machine can read and cannot present over TLS - a
        /// P-521 one where the TLS stack has that curve switched off - is not
        /// shown and not offered: the listener shows the next one, says why
        /// once, and asks about that certificate once, also after the store
        /// changed.
        /// </summary>
        [Test]
        public void AnIdentityThisMachineCannotPresent_IsPassedOver_AndSaidOnce()
        {

            var older   = AnIdentity("older.example.org", 30, [ Listener ], Since: -5);
            var newer   = AnIdentity("newer.example.org", 30, [ Listener ], Since: -1);

            var asked   = new List<String>();

            using var chooser = new ListenerCertificate(store, Listener, log) {
                                    CanBePresented = (algorithm, certificate) => {
                                        asked.Add(CertificateEntry.ThumbprintOf(certificate));
                                        return CertificateEntry.ThumbprintOf(certificate) != newer.Thumbprint;
                                    }
                                };

            Assert.That(chooser.Choose()?.Entry.Id, Is.EqualTo(older.Id));

            AnIdentity("unrelated.example.org", 30, [ "web" ]);

            Assert.Multiple(() => {
                Assert.That(chooser.Choose()?.Entry.Id,                  Is.EqualTo(older.Id));
                Assert.That(chooser.Candidates.Select(entry => entry.Id), Is.EqualTo(new[] { older.Id }), "offered all the same");
                Assert.That(asked.Count(thumbprint => thumbprint == newer.Thumbprint), Is.EqualTo(1),     "asked more than once");
                Assert.That(log.Recent(200).Count(entry => entry.Level == LogLevel.Warning &&
                                                           entry.Message.Contains("newer.example.org") &&
                                                           entry.Message.Contains("cannot be presented over TLS by this machine")),
                            Is.EqualTo(1), "not said once");
            });

        }

        #endregion

        #region NoAnswerInTime_PassesAnIdentityOverThisOnce_AndItIsAskedAgain()

        /// <summary>
        /// Where the machine was too busy to say in time whether it can present
        /// an identity, the listener shows the next one, says nothing and keeps
        /// nothing: the next time it asks again, without the store having
        /// changed, and shows the identity once the answer is yes.
        /// </summary>
        [Test]
        public void NoAnswerInTime_PassesAnIdentityOverThisOnce_AndItIsAskedAgain()
        {

            var older    = AnIdentity("older.example.org", 30, [ Listener ], Since: -5);
            var newer    = AnIdentity("newer.example.org", 30, [ Listener ], Since: -1);

            var askedNewer = 0;

            using var chooser = new ListenerCertificate(store, Listener, log) {
                                    CanBePresented = (algorithm, certificate) =>
                                        CertificateEntry.ThumbprintOf(certificate) != newer.Thumbprint
                                            ? true
                                            : ++askedNewer == 1 ? (Boolean?) null : true
                                };

            Assert.That(chooser.Choose()?.Entry.Id,                  Is.EqualTo(older.Id), "shown without an answer");
            Assert.That(chooser.Candidates.Select(entry => entry.Id), Is.EqualTo(new[] { newer.Id, older.Id }), "not offered for want of an answer");

            Assert.Multiple(() => {
                Assert.That(chooser.Choose()?.Entry.Id,  Is.EqualTo(newer.Id), "kept as a no");
                Assert.That(chooser.Choose()?.Entry.Id,  Is.EqualTo(newer.Id));
                Assert.That(askedNewer,                  Is.EqualTo(2),        "not asked again, or asked once more after the answer");
                Assert.That(log.Recent(200).Count(entry => entry.Level == LogLevel.Warning &&
                                                           entry.Message.Contains("newer.example.org") &&
                                                           entry.Message.Contains("cannot be shown")),
                            Is.Zero, "said as if it could not be presented");
            });

        }

        #endregion

        #region KeepingOnServingTheLast_NeverFallsBackToWhatCannotBePresented()

        /// <summary>
        /// With nothing valid, a listener that keeps serving the last does not
        /// keep on showing a certificate this machine cannot present - not the
        /// one that lasted longest on a fresh start, and nothing at all where
        /// nothing else is left.
        /// </summary>
        [Test]
        public void KeepingOnServingTheLast_NeverFallsBackToWhatCannotBePresented()
        {

            var lasting = AnIdentity("lasting.example.org", 20, [ Listener ]);
            var shorter = AnIdentity("shorter.example.org", 10, [ Listener ]);

            Boolean? NotTheLasting(String Algorithm, X509Certificate2 Certificate)
                => CertificateEntry.ThumbprintOf(Certificate) != lasting.Thumbprint;

            clock.Advance(TimeSpan.FromDays(30));

            using (var station = new ListenerCertificate(store, Listener, log, KeepServingLast: true) { CanBePresented = NotTheLasting })
            {

                var kept = station.Choose();

                Assert.That(kept?.Entry.Id,  Is.EqualTo(shorter.Id), "fell back to what cannot be presented");
                Assert.That(kept?.IsKeptOn,  Is.True);

            }

            Assert.That(store.Remove(shorter.Id, out var error), Is.True, error);

            using var alone = new ListenerCertificate(store, Listener, log, KeepServingLast: true) { CanBePresented = NotTheLasting };

            Assert.That(alone.Choose(), Is.Null, "fell back to what cannot be presented where nothing else was left");

        }

        #endregion

        #region AP521Identity_IsShownExactlyWhereThisMachineCanPresentIt()

        /// <summary>
        /// Asked of the machine itself rather than of a stand-in: a P-521
        /// identity is shown where this machine's TLS stack can present it,
        /// and passed over for a P-256 one where it cannot. On Windows, whose
        /// SChannel has NistP521 switched off unless somebody switched it on,
        /// it is passed over.
        /// </summary>
        [Test]
        public void AP521Identity_IsShownExactlyWhereThisMachineCanPresentIt()
        {

            var p256    = AnIdentity("p256.example.org", 30, [ Listener ], Since: -5);
            var p521    = AnIdentity("p521.example.org", 30, [ Listener ], Since: -1, Curve: ECCurve.NamedCurves.nistP521);

            // As a handshake reads it: on Windows a key held in memory alone
            // is presented by no algorithm at all.
            Assert.That(store.TryLoadForHandshake(p521, out var loaded, out var chain, out var error), Is.True, error);

            Boolean canBe;

            using (loaded)
            {

                foreach (var certificate in chain)
                    certificate.Dispose();

                Assert.That(ListenerCertificate.AlgorithmIdOf(loaded!), Is.EqualTo("ecdsa-p521"));
                canBe = TheMachineItself("ecdsa-p521", loaded!) ?? throw new AssertionException("The machine did not say in time whether it presents P-521.");

            }

            if (OperatingSystem.IsWindows())
                Assert.That(canBe, Is.False, "this Windows presents P-521 - somebody switched NistP521 on in SChannel");

            using var chooser = new ListenerCertificate(store, Listener, log) { CanBePresented = TheMachineItself };

            Assert.That(chooser.Choose()?.Entry.Id, Is.EqualTo(canBe ? p521.Id : p256.Id));

        }

        #endregion

        #region WithoutAKey_OnlyAListenerThatKeepsServingTheLast_ShowsWhatRanOut()

        /// <summary>
        /// Without a server key a listener chooses as the web interface always
        /// has: the newest valid identity for it. Once that has run out, a web
        /// interface shows nothing - and a listener that keeps serving the last
        /// shows it all the same, and says so.
        /// </summary>
        [Test]
        public void WithoutAKey_OnlyAListenerThatKeepsServingTheLast_ShowsWhatRanOut()
        {

            var older   = AnIdentity("older.example.org", 20, [ Listener ], Since: -10);
            var newer   = AnIdentity("newer.example.org", 10, [ Listener ], Since: -1);

            using var web     = new ListenerCertificate(store, Listener, log) { CanBePresented = EveryCertificateCan };
            using var station = new ListenerCertificate(store, Listener, log, KeepServingLast: true) { CanBePresented = EveryCertificateCan };

            Assert.That(web.    Choose()?.Entry.Id, Is.EqualTo(newer.Id), "not the identity whose validity began last");
            Assert.That(station.Choose()?.Entry.Id, Is.EqualTo(newer.Id));

            clock.Advance(TimeSpan.FromDays(30));

            var kept = station.Choose();

            Assert.Multiple(() => {
                Assert.That(web.Choose(),     Is.Null, "a listener that does not keep serving the last shows what ran out");
                Assert.That(kept?.Entry.Id,   Is.EqualTo(newer.Id), "not the one shown last");
                Assert.That(kept?.IsKeptOn,   Is.True);
            });

            using var fresh   = new ListenerCertificate(store, Listener, log, KeepServingLast: true) { CanBePresented = EveryCertificateCan };

            Assert.That(fresh.Choose()?.Entry.Id, Is.EqualTo(older.Id), "a fresh start does not take the one that lasted longest");

        }

        #endregion

        #region TheClock_NoticesWhatRunsOut_AndTellsWhoFollows()

        /// <summary>
        /// The node's clock looks at the store: a certificate issued for the
        /// current key that runs out is said in the log, and whoever follows
        /// what the listener shows - an HTTP/3 listener, which takes its
        /// certificate when it starts - is told that it shows the carrier now.
        /// </summary>
        [Test]
        public void TheClock_NoticesWhatRunsOut_AndTellsWhoFollows()
        {

            var byHand  = new ClockWithTimersByHand(clock.Now);

            store       = new CertificateStore(directory,
                                               log,
                                               [ CertificateKind.TLSRoot, CertificateKind.TLSIdentity, CertificateKind.TLSServerIdentity ],
                                               "gateway",
                                               Listeners:     [ "web" ],
                                               RequestKinds:  [ CertificateKind.TLSIdentity, CertificateKind.TLSServerIdentity ],
                                               Clock:         byHand);
            store.Reload();

            var key     = AServerKey();

            Assert.That(store.TryAnswerRequest(ACertificateFor(store.CarrierOf(key)!, byHand.Now.AddDays(-1), byHand.Now.AddDays(30)), out var issued, out _, out _, out var error, out _),
                        Is.True, error);

            using var listeners = new ListenerCertificates(store, byHand, log, TimeSpan.FromMinutes(1));

            var told    = new List<(String Listener, String? Before, String? After)>();

            listeners.OnShownChanged += (listener, before, after) => told.Add((listener.ToString(), before?.Id, after?.Id));

            Assert.That(listeners.For(Listener).Entry?.Id, Is.EqualTo(issued!.Id));

            listeners.StartChecking();

            Assert.That(byHand.Timers, Has.Count.EqualTo(1), "nothing looks at the store by the clock");

            byHand.Fire();

            Assert.That(told, Is.Empty, "a change was told where nothing changed");

            byHand.Now = byHand.Now.AddDays(31);
            byHand.Fire();

            Assert.Multiple(() => {
                Assert.That(told, Is.EqualTo(new[] { (Listener, (String?) issued.Id, (String?) key.CarrierId) }));
                Assert.That(log.Recent(200).Any(entry => entry.Message.Contains(issued.Id) && entry.Message.Contains("ran out")), Is.True, "that it ran out is not said");
                Assert.That(log.Recent(200).Any(entry => entry.Message.Contains($"the listener '{Listener}' shows") && entry.Message.Contains("carrier")), Is.True);
            });

            listeners.StopChecking();

            Assert.That(byHand.Timers, Is.Empty, "the clock goes on looking after it was stopped");

        }

        #endregion

        #region AnAnswer_IsJudgedByTheStoresClock()

        /// <summary>
        /// Whether a certificate brought for a key has run out is the store's
        /// clock's to say: valid by the system's clock, and two years past its
        /// end by the node's, it is refused.
        /// </summary>
        [Test]
        public void AnAnswer_IsJudgedByTheStoresClock()
        {

            clock       = new TestClock(DateTimeOffset.UtcNow.AddYears(2));
            store       = AStore();

            var key     = AServerKey();
            var real    = DateTimeOffset.UtcNow;

            Assert.That(store.TryAnswerRequest(ACertificateFor(store.CarrierOf(key)!, real.AddDays(-1), real.AddDays(365)), out _, out _, out _, out var error, out _),
                        Is.False, "a certificate that ran out by the node's clock was taken in");

            Assert.That(error, Does.Contain("expired"));

        }

        #endregion

    }

}
