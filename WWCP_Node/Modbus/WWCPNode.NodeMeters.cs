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
using System.Globalization;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;

using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod.SunSpecModbusTLS.Common;

using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.Connections;
using cloud.charging.open.protocols.WWCP.Node.Modbus;

using URL = org.GraphDefined.Vanaheimr.Hermod.HTTP.URL;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// The meters a node reads, by their ids: begun, followed when they are
    /// configured anew, connected anew where the root they were believed
    /// through is gone, and ended - the same for the meter of an EVSE at a
    /// charging station, whose id is the EVSE's number, as for a meter of a
    /// Local Controller, whose id is a name (white paper "Secure Modbus",
    /// section 9.7).
    /// </summary>
    /// <remarks>
    /// <para>
    /// What the meters are and where they are configured is the kind of
    /// node's: it says them by <see cref="ConfiguredMeters"/>, and keeps a
    /// pin learned on first use by <see cref="TryKeepMeterPins"/>. A node that
    /// says no meter reads none, and nothing of this does anything.
    /// </para>
    /// <para>
    /// Whom the node believes a meter to be is judged as every server the
    /// node connects to is judged: issued for the host it is reached at, and
    /// chained to a root this machine trusts or a TLS root of the store for
    /// "meter" - see <see cref="MeterCertificateUsage"/>; and, where its entry
    /// says so, held to a certificate or a root, or learning one the first
    /// time it is believed.
    /// </para>
    /// </remarks>
    public partial class WWCPNode
    {

        #region Data

        /// <summary>
        /// What a TLS root of the store may be told it is for, where it vouches
        /// for the node's meters and nothing else - read over Modbus/TLS, or
        /// over a connection of the type EnergyMeter over wss://, which the
        /// node judges for the same (see <see cref="CertificateUsageOf"/>).
        /// </summary>
        public const String  MeterCertificateUsage  = CertificateUsages.Meter;

        /// <summary>
        /// How long a lesson of trust on first use waits for a reconfiguration
        /// somebody else is in the middle of, before it is left to the next
        /// connection.
        /// </summary>
        private static readonly TimeSpan  MeterLearningWait = TimeSpan.FromSeconds(5);

        private readonly ConcurrentDictionary<String, MeterReader>    meterReaders   = new (StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<String, MeterSettings>  meterReadAs    = new (StringComparer.OrdinalIgnoreCase);
        private readonly SemaphoreSlim                                 meterChanges   = new (1, 1);
        private readonly Object                                        meterWatchLock = new ();
        private volatile Boolean                                       metersStarted;
        private          String?                                       lastMeters;

        #endregion

        #region Properties

        /// <summary>
        /// The meters read now, by their ids.
        /// </summary>
        public IReadOnlyDictionary<String, MeterReader> MeterReaders
            => meterReaders;

        /// <summary>
        /// How often a meter that is connected is read; for a test that cannot
        /// wait a second.
        /// </summary>
        public TimeSpan  MeterReadInterval   { get; set; } = MeterReader.DefaultReadInterval;

        /// <summary>
        /// How long after a failure a meter is tried again; for a test that
        /// cannot wait five seconds.
        /// </summary>
        public TimeSpan  MeterRetryInterval  { get; set; } = MeterReader.DefaultRetryInterval;

        #endregion

        #region Events

        /// <summary>
        /// The meters of this node, as <see cref="MetersStatusJSON"/> says them
        /// without its timestamp, whenever what it says changed - which, for a
        /// meter that is read, is every second.
        /// </summary>
        public event Action<JObject>?  MetersChanged;

        #endregion


        #region What the kind of node says of its meters

        /// <summary>
        /// The meters that are to be read, by their ids, in the order they are
        /// shown: none, unless the kind of node reads meters.
        /// </summary>
        protected virtual IReadOnlyList<(String Id, MeterSettings Settings)> ConfiguredMeters()
            => [];

        /// <summary>
        /// The ids a meter may be configured at over OCPP: an instance of
        /// ModbusTLSClientController each. A charging station's are its EVSEs,
        /// whether a meter is read at each or not; elsewhere, the meters there
        /// are.
        /// </summary>
        public virtual IReadOnlyList<String> MeterSlots()
            => [.. ConfiguredMeters().Select(meter => meter.Id)];

        /// <summary>
        /// The meter as the log names it: "Meter grid-1"; "EVSE A" at a
        /// charging station.
        /// </summary>
        protected virtual String AboutMeter(String Id)
            => $"Meter {Id}";

        /// <summary>
        /// The meter in a sentence: "the meter grid-1"; "the meter of EVSE A"
        /// at a charging station.
        /// </summary>
        protected virtual String TheMeter(String Id)
            => $"the meter {Id}";

        /// <summary>
        /// The meters a server is, as a security event names them, and where
        /// they are: "Meter grid-1 (10.0.0.5:802)"; "EVSE 1 (10.0.0.5:802)" at
        /// a charging station (white paper "Secure Modbus", section 9.3).
        /// </summary>
        protected virtual String DescribeMeterServer(IReadOnlyList<String>  Ids,
                                                     String                 Server)

            => Ids.Count switch {
                   0  => Server,
                   1  => $"Meter {Ids[0]} ({Server})",
                   _  => $"Meters {String.Join(", ", Ids)} ({Server})"
               };

        /// <summary>
        /// A reader of the given meter, not begun yet: a <see cref="MeterReader"/>,
        /// or what the kind of node makes of one - a charging station's reader
        /// signs sessions as well.
        /// </summary>
        protected virtual MeterReader NewMeterReader(String                                                                Id,
                                                     MeterEndpoint                                                         Endpoint,
                                                     String                                                                About,
                                                     Func<ModbusOperation, IdentityChoice>                                 IdentityFor,
                                                     Func<X509Certificate2?, X509Chain?, SslPolicyErrors, MeterJudgement>  Judge,
                                                     TimeSpan?                                                             StaleAfter)

            => new (Id,
                    Endpoint,
                    About,
                    IdentityFor,
                    Judge,
                    Log,
                    TimeProvider,
                    MeterReadInterval,
                    MeterRetryInterval,
                    NameResolver,
                    ExchangeOverTheMeterConnection,
                    StaleAfter);

        /// <summary>
        /// Hold a meter to what it was first believed with, from now on: written
        /// into its entry where its configuration is kept, as a pin somebody
        /// typed would be, and taken over at once. Asked with the
        /// reconfiguration of the node held, and with <see cref="heldLock"/>.
        /// </summary>
        /// <returns>Whether it is kept.</returns>
        protected virtual Boolean TryKeepMeterPins(String       Id,
                                                   ServerPins   Pins,
                                                   out String?  Error)
        {
            Error = "This node keeps no meters.";
            return false;
        }

        /// <summary>
        /// What the kind of node adds to how one of its meters stands: a
        /// charging station its EVSE and what it signed.
        /// </summary>
        protected virtual void DecorateMeterStatus(String   Id,
                                                   JObject  Status)
        { }

        #endregion


        #region MeterSettingsOf(Id) / MeterReaderOf(Id)

        /// <summary>
        /// How the meter of the given id is configured to be read, where it is.
        /// </summary>
        public MeterSettings? MeterSettingsOf(String Id)

            => ConfiguredMeters().FirstOrDefault(meter => String.Equals(meter.Id, Id, StringComparison.OrdinalIgnoreCase)).Settings;

        /// <summary>
        /// The reader of the meter of the given id, where it is read.
        /// </summary>
        public MeterReader? MeterReaderOf(String Id)

            => meterReaders.TryGetValue(Id, out var meter)
                   ? meter
                   : null;

        #endregion

        #region MeterIdentityOf(Id, Operation)

        /// <summary>
        /// Whom this node is to a meter for a read or a write, right now - or
        /// why it is nobody (see <see cref="MeterIdentityFor"/>).
        /// </summary>
        public IdentityChoice MeterIdentityOf(String           Id,
                                              ModbusOperation  Operation)
        {

            var meter = MeterSettingsOf(Id);

            return MeterIdentityFor(Operation == ModbusOperation.Read
                                        ? meter?.ReadIdentity
                                        : meter?.WriteIdentity,
                                    Operation,
                                    TheMeter(Id));

        }

        #endregion

        #region (protected) MeterRoleOf(Id, Operation)

        /// <summary>
        /// The SunSpec role of the identity a meter is shown for a read or a
        /// write right now; empty where it is shown none.
        /// </summary>
        protected String MeterRoleOf(String           Id,
                                     ModbusOperation  Operation)
        {

            var choice = MeterIdentityOf(Id, Operation);

            using (choice.Identity)
                return choice.Identity?.Role ?? "";

        }

        #endregion

        #region (private) ExchangeOverTheMeterConnection(URL, Unit, Request, CancellationToken)

        /// <summary>
        /// One request to a meter read over a connection of this node: over the
        /// connection of the type "EnergyMeter" of its URL.
        /// </summary>
        /// <exception cref="InvalidOperationException">No such connection is written down, or it is not up.</exception>
        protected Task<Byte[]> ExchangeOverTheMeterConnection(URL                URL,
                                                              Byte               Unit,
                                                              Byte[]             Request,
                                                              CancellationToken  CancellationToken)
        {

            var connection  = MeterConnectionOf(URL)
                                  ?? throw new InvalidOperationException($"No connection to an energy meter at {URL} is written down: add one of the type 'EnergyMeter', with what this node signs in with there.");

            return ExchangeWithMeter(connection.Id, Unit, Request, CancellationToken);

        }

        #endregion

        #region (protected static) MeterJudgedAs(Meter)

        /// <summary>
        /// The meter as the node's judgements of servers name it: its host and
        /// port over Modbus/TLS, the host of its connection over wss:// - or
        /// null where it is read without TLS of its own, over ws:// or ssh://.
        /// </summary>
        protected static String? MeterJudgedAs(MeterSettings? Meter)

            => Meter?.Endpoint.Over is not URL over
                   ? Meter?.Endpoint.Server
                   : over.ToString().StartsWith("wss://", StringComparison.OrdinalIgnoreCase)
                         ? over.Host.ToString()
                         : null;

        #endregion

        #region (protected) MeterPinsOf(Meter)

        /// <summary>
        /// What the certificate of a meter read over TLS is held to: what its
        /// entry says over Modbus/TLS, what its connection says over wss:// -
        /// null for nothing, and where no such connection is written down.
        /// </summary>
        protected ServerPins? MeterPinsOf(MeterSettings Meter)

            => Meter.Endpoint.Over is URL over
                   ? MeterConnectionOf(over) is { IsKeyPinned: false } connection ? connection.Pins : null
                   : Meter.Pins;

        #endregion

        #region (protected static) MeterURLOf(Endpoint) / ShownURL(URL)

        /// <summary>
        /// Where a meter is read, as a URL: mbaps:// for Modbus/TLS, or the
        /// connection it is read over - without a password somebody wrote into it.
        /// </summary>
        protected static String MeterURLOf(MeterEndpoint Endpoint)

            => Endpoint.Over is URL over
                   ? ShownURL(over)
                   : $"mbaps://{Endpoint.Server}";

        /// <summary>
        /// A URL as it is shown: without a password somebody wrote into it.
        /// </summary>
        protected static String ShownURL(URL URL)

            => Regex.Replace(URL.ToString(), "^([A-Za-z][A-Za-z0-9+.-]*://[^/@:]*):[^/@]*@", "$1@");

        #endregion

        #region (protected) MeterSecurityEvent(Type, TechInfo)

        /// <summary>
        /// Tell the back end of a security event of a meter this node reads,
        /// now or once it is in reach.
        /// </summary>
        protected void MeterSecurityEvent(String  Type,
                                          String  TechInfo)
        {

            Log.Notice($"Security event {Type} for the back end: {TechInfo}", "meter", "ocpp", "security");

            try
            {
                ReportSecurityEvent(null, Type, TechInfo.Length > 255 ? TechInfo[..255] : TechInfo);
            }
            catch (Exception e)
            {
                Log.Warning($"The security event '{Type}' could not be queued: {e.Message}", "meter", "ocpp", "security");
            }

        }

        #endregion

        #region (protected) MeterConnectionOf(URL)

        /// <summary>
        /// The connection of the type "EnergyMeter" a meter of the given URL is
        /// read over, or null where none is written down.
        /// </summary>
        protected ConnectionEntry? MeterConnectionOf(URL URL)
        {

            var url = URL.ToString();

            return Connections?.Connections.FirstOrDefault(entry => entry.ConnectionType == ConnectionType.EnergyMeter &&
                                                                    entry.URL.ToString() == url);

        }

        #endregion

        #region (private) JudgeMeterOf(Id, Endpoint, Certificate, Chain, PolicyErrors)

        /// <summary>
        /// Whether to go ahead with the certificate a meter showed, as the node
        /// judges every meter (see <see cref="JudgeMeter"/>) - with what its
        /// entry holds it to, and learns.
        /// </summary>
        private MeterJudgement JudgeMeterOf(String             Id,
                                            MeterEndpoint      Endpoint,
                                            X509Certificate2?  Certificate,
                                            X509Chain?         Chain,
                                            SslPolicyErrors    PolicyErrors)

            => JudgeMeter(Endpoint,
                          MeterSettingsOf(Id)?.Pins,
                          Certificate,
                          Chain,
                          PolicyErrors,
                          (what, fingerprint) => LearnMeterPin(Id, Endpoint, what, fingerprint));

        #endregion

        #region (private) LearnMeterPin(Id, Endpoint, What, Fingerprint)

        /// <summary>
        /// Hold a meter to the fingerprint it was first believed with, from now
        /// on: written into its entry, as a pin somebody typed would be.
        /// </summary>
        /// <remarks>
        /// Asked from inside the handshake that believed it. Waits a moment for a
        /// reconfiguration somebody else is in the middle of, and leaves the
        /// lesson to the next connection where that takes longer.
        /// </remarks>
        /// <returns>Whether the meter is held to it now.</returns>
        private Boolean LearnMeterPin(String           Id,
                                      MeterEndpoint    Endpoint,
                                      TrustOnFirstUse  What,
                                      String           Fingerprint)
        {

            if (!reconfigureLock.Wait(MeterLearningWait))
                return false;

            try
            {

                // Not where the meter is read any more - moved while it was
                // being judged: what it showed says nothing about where it is.
                if (MeterSettingsOf(Id) is not MeterSettings meter || meter.Endpoint != Endpoint)
                    return false;

                var pins = meter.Pins ?? ServerPins.None;

                // Learned already - by another connection, or by somebody's hand
                // in between: the pin that is there is the one that counts.
                if ((What == TrustOnFirstUse.Root ? pins.Roots : pins.Certificates).Count > 0)
                    return true;

                // Told as learned, by the news of the handshake: only kept as
                // what the meter is held to.
                lock (heldLock)
                {

                    if (!TryKeepMeterPins(Id, pins.Learning(What, Fingerprint), out var error))
                    {
                        Log.Error($"{AboutMeter(Id)}: what its meter is held to from now on could not be written into '{ConfigFile.Path}': {error}",
                                  "meter", "certificates", "security");
                        return false;
                    }

                    TellWhatTheMetersAreHeldTo(null);

                }

                return true;

            }
            finally
            {
                reconfigureLock.Release();
            }

        }

        #endregion

        #region (protected) MetersConfigured(Apply, OriginOf)

        /// <summary>
        /// The meters were configured anew: what <paramref name="Apply"/> takes
        /// over is what they are held to from now on, and every one held to
        /// something else than before is told, with who changed it - see
        /// <see cref="TellWhatTheMetersAreHeldTo"/>. Then read them as they are
        /// configured now, by <see cref="FollowTheMeters"/>.
        /// </summary>
        /// <param name="Apply">Takes over the meters as they are configured now.</param>
        /// <param name="OriginOf">Who changed what a meter is held to, by its id.</param>
        protected void MetersConfigured(Action                 Apply,
                                        Func<String, String?>  OriginOf)
        {
            lock (heldLock)
            {
                Apply();
                TellWhatTheMetersAreHeldTo(OriginOf);
            }
        }

        #endregion


        #region (protected) StartMeters()

        /// <summary>
        /// Begin reading every meter that is to be read.
        /// </summary>
        protected void StartMeters()
        {

            Certificates.OnChanged += TryTheMetersAgain;

            lock (meterWatchLock)
                lastMeters = MetersJSON().ToString(Formatting.None);

            // Before the first handshake, which may learn a pin.
            StartFollowingWhatTheMetersAreHeldTo();

            metersStarted = true;

            foreach (var (id, settings) in ConfiguredMeters())
                StartMeter(id, settings);

        }

        #endregion

        #region (private) StartMeter(Id, Settings)

        private void StartMeter(String         Id,
                                MeterSettings  Settings)
        {

            var endpoint = Settings.Endpoint;

            var reader   = NewMeterReader(
                               Id,
                               endpoint,
                               AboutMeter(Id),
                               operation => MeterIdentityOf(Id, operation),
                               (certificate, chain, errors) => JudgeMeterOf(Id, endpoint, certificate, chain, errors),
                               Settings.ReadingTimeout
                           );

            meterReaders[Id] = reader;
            meterReadAs [Id] = Settings;

            reader.Start();

        }

        #endregion

        #region (private) TryTheMetersAgain()

        /// <summary>
        /// The store changed: a meter that had no identity to be shown, or whose
        /// certificate chained to no root, may now have one - and one that was
        /// believed through a root that no longer vouches for it is connected
        /// anew.
        /// </summary>
        private void TryTheMetersAgain()
        {

            foreach (var meter in meterReaders.Values)
                meter.TryAgainNow();

            _ = ConnectAnewWhereTheRootIsGone();

        }

        #endregion

        #region (private) ConnectAnewWhereTheRootIsGone()

        /// <summary>
        /// Connect anew to every meter read over Modbus/TLS that was believed
        /// through a root of the store which no longer vouches for it: deleted,
        /// switched off, or no longer for "meter" or the meter's group of roots
        /// (white paper "Secure Modbus", section 9.2).
        /// </summary>
        /// <remarks>
        /// A connection to a meter is kept, and its certificate is looked at
        /// only when it is made: without this, a meter would go on being read
        /// on the strength of a root that was taken away. A meter read over a
        /// WebSocket is the node's to connect anew, as every connection of the
        /// type "EnergyMeter" is.
        /// </remarks>
        private async Task ConnectAnewWhereTheRootIsGone()
        {

            if (!metersStarted)
                return;

            await meterChanges.WaitAsync();

            try
            {
                foreach (var (id, meter) in meterReaders.ToArray())
                {

                    if (meterReadAs.GetValueOrDefault(id) is not MeterSettings settings  ||
                        settings.Endpoint.Over is not null                              ||
                        MeterJudgedAs(settings) is not String server                    ||
                        MetersNotBelieved([ server ]) is not [ ServerJudgement judgement ])
                    {
                        continue;
                    }

                    Log.Notice($"{meter.About}: its meter at {meter.Endpoint} is connected anew, because the root '{judgement.AnchoredBy ?? judgement.RootFingerprint}' it was believed through no longer vouches for it.",
                               "meter", "certificates", "security");

                    await EndMeter(id);
                    StartMeter(id, settings);

                }
            }
            catch (Exception e)
            {
                Log.Warning($"The meters could not be connected anew after a change of the roots: {e.Message}", "meter", "certificates");
            }
            finally
            {
                meterChanges.Release();
            }

        }

        #endregion

        #region (protected) FollowTheMeters()

        /// <summary>
        /// After the meters were configured anew: stop reading those that are
        /// gone, or that are read another way now, and begin reading the ones
        /// that are new or changed. A meter read as it was is left alone - and
        /// so is every other one.
        /// </summary>
        protected async Task FollowTheMeters()
        {

            if (!metersStarted)
                return;

            await meterChanges.WaitAsync();

            try
            {

                var reading = ConfiguredMeters();

                foreach (var (id, meter) in meterReaders.ToArray())
                {

                    var now = reading.FirstOrDefault(entry => String.Equals(entry.Id, id, StringComparison.OrdinalIgnoreCase)).Settings;

                    if (now is not null && now.SameReadingAs(meterReadAs.GetValueOrDefault(id)))
                        continue;

                    Log.Notice(now is null
                                   ? $"{meter.About}: its meter at {meter.Endpoint} is no longer read."
                                   : $"{meter.About}: its meter is read as {now} now.",
                               "meter", "config");

                    await EndMeter(id);

                }

                foreach (var (id, settings) in reading)
                    if (!meterReaders.ContainsKey(id))
                        StartMeter(id, settings);

            }
            finally
            {
                meterChanges.Release();
            }

        }

        #endregion

        #region (private) EndMeter(Id) / (protected virtual) EndTheMeters()

        private async Task EndMeter(String Id)
        {

            meterReadAs.TryRemove(Id, out _);

            if (meterReaders.TryRemove(Id, out var meter))
                await meter.DisposeAsync();

        }

        /// <summary>
        /// Stop reading every meter - what a node does when it stops.
        /// </summary>
        protected virtual async Task EndTheMeters()
        {

            metersStarted = false;

            Certificates.OnChanged -= TryTheMetersAgain;

            StopFollowingWhatTheMetersAreHeldTo();

            foreach (var id in meterReaders.Keys.ToArray())
                await EndMeter(id);

        }

        #endregion


        #region AskMeter(Id, Request, CancellationToken)

        /// <summary>
        /// Ask a meter one Modbus request, as the identity this node is to it
        /// for what the request does - see <see cref="MeterReader.Ask"/>.
        /// </summary>
        /// <returns>What came back; null where no meter of that id is read.</returns>
        public Task<JObject>? AskMeter(String             Id,
                                       ModbusRequest      Request,
                                       CancellationToken  CancellationToken = default)

            => MeterReaderOf(Id)?.Ask(Request, CancellationToken);

        #endregion


        #region MetersStatusJSON()

        /// <summary>
        /// How each meter that is to be read stands right now - whether it is
        /// read, over what, and what it measures - and what time it is here.
        /// </summary>
        public JObject MetersStatusJSON()
        {

            var json = MetersJSON();

            json.AddFirst(new JProperty("timestamp", TimeProvider.GetUtcNow().UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture)));

            return json;

        }

        #endregion

        #region (private) MetersJSON()

        private JObject MetersJSON()

            => new (
                   new JProperty("meters", new JArray(
                       ConfiguredMeters().Select(meter => {

                           var json = MeterReaderOf(meter.Id)?.StatusJSON() ?? new JObject(
                                          new JProperty("endpoint",  meter.Settings.Endpoint.ToJSON()),
                                          new JProperty("state",     "notStarted")
                                      );

                           json.AddFirst(new JProperty("id", meter.Id));

                           DecorateMeterStatus(meter.Id, json);

                           return json;

                       })
                   ))
               );

        #endregion

        #region ReportMeterChanges()

        /// <summary>
        /// Look at the meters, and tell <see cref="MetersChanged"/> when they are
        /// not as they were the last time - what the node does once a second
        /// while it runs.
        /// </summary>
        /// <returns>Whether they changed.</returns>
        public Boolean ReportMeterChanges()
        {

            JObject json;

            lock (meterWatchLock)
            {

                json = MetersJSON();

                var said = json.ToString(Formatting.None);

                if (said == lastMeters)
                    return false;

                lastMeters = said;

            }

            try
            {
                MetersChanged?.Invoke(json);
            }
            catch (Exception e)
            {
                Log.Warning($"Telling who follows the meters that they changed failed: {e.Message}", "meter");
            }

            return true;

        }

        #endregion

    }

}
