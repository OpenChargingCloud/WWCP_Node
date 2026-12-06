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

using Newtonsoft.Json.Linq;
using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;

using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.Connections;

using URL = org.GraphDefined.Vanaheimr.Hermod.HTTP.URL;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// What the server of a wss:// connection is held to is told when it
    /// changes, with who changed it: whoever saved the connection, a back end
    /// that set its pins, or a hand that changed the file before a reload -
    /// so that a node can tell its back end of a change it did not make (white
    /// paper "Secure Modbus", section 9.1).
    /// </summary>
    public class ServerPinsChangedTests
    {

        #region Data

        private const String  MeterURL  = "wss://meter.example.org:8443/modbus";

        private static readonly String  PinA  = new ('a', 64);
        private static readonly String  PinB  = new ('b', 64);

        private String  directory  = "";

        #endregion

        #region Setup / TearDown

        [SetUp]
        public void Setup()
        {
            directory = Path.Combine(Path.GetTempPath(), "node-pinschanged-" + Guid.NewGuid().ToString("N")[..12]);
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
            catch
            { }
        }

        #endregion

        #region (helpers) AStoreWithAMeter(out Id) / Told(Store)

        private ConnectionStore AStoreWithAMeter(out String Id, ServerPins? Pins = null)
        {

            var store = new ConnectionStore(Path.Combine(directory, "conn"));

            Assert.That(store.TryAddConnection(I18NString.Create("The meter of EVSE 1"), URL.Parse(MeterURL), "EnergyMeter", false, null, null,
                                               out var id, out var error, Pins: Pins is null ? null : new ServerPinsChange(Pins)),
                        Is.True, error);

            Id = id!;

            return store;

        }

        private static List<(String Id, ServerPins? Before, ServerPins? After, String? Origin)> Told(ConnectionStore Store)
        {

            var told = new List<(String, ServerPins?, ServerPins?, String?)>();

            Store.OnServerPinsChanged += (connection, before, origin) => told.Add((connection.Id, before, connection.Pins, origin));

            return told;

        }

        #endregion


        #region ASavedChangeOfThePins_IsToldWithWhoMadeIt()

        /// <summary>
        /// A connection saved with other pins tells what it was held to, what
        /// it is held to now and who saved it; saved with the same pins, or
        /// with only something else changed, it tells nothing.
        /// </summary>
        [Test]
        public void ASavedChangeOfThePins_IsToldWithWhoMadeIt()
        {

            var store = AStoreWithAMeter(out var id, new ServerPins([ PinA ], []));
            var told  = Told(store);

            Assert.That(store.TryUpdateConnection(id, I18NString.Create("The meter of EVSE 1"), URL.Parse(MeterURL), "EnergyMeter", false, null, null,
                                                  out var error, Pins: new ServerPinsChange(new ServerPins([ PinB ], [])), Origin: ChangeOrigin.Web("root")),
                        Is.True, error);

            Assert.That(store.TryUpdateConnection(id, I18NString.Create("Still the meter of EVSE 1"), URL.Parse(MeterURL), "EnergyMeter", false, null, null,
                                                  out error, Origin: ChangeOrigin.Web("root")),
                        Is.True, error);

            Assert.That(store.TryUpdateConnection(id, I18NString.Create("Still the meter of EVSE 1"), URL.Parse(MeterURL), "EnergyMeter", false, null, null,
                                                  out error, Pins: new ServerPinsChange(new ServerPins([ PinB ], [])), Origin: ChangeOrigin.Web("root")),
                        Is.True, error);

            Assert.Multiple(() => {
                Assert.That(told,                          Has.Count.EqualTo(1), "a save that changed nothing of the pins was told");
                Assert.That(told[0].Id,                    Is.EqualTo(id));
                Assert.That(told[0].Before?.Certificates,  Is.EqualTo(new[] { PinA }));
                Assert.That(told[0].After?.Certificates,   Is.EqualTo(new[] { PinB }));
                Assert.That(told[0].Origin,                Is.EqualTo("web:root"));
            });

        }

        #endregion

        #region PinsSetByABackEnd_AreToldWithItsName()

        /// <summary>
        /// Pins a back end sets are told with the back end as who set them, so
        /// that it is not told back of its own change.
        /// </summary>
        [Test]
        public void PinsSetByABackEnd_AreToldWithItsName()
        {

            var store = AStoreWithAMeter(out var id);
            var told  = Told(store);

            Assert.That(store.TrySetPins(id, new ServerPins([], [ PinA ]), out var error, out _, ChangeOrigin.OCPP("CSMS")), Is.True, error);
            Assert.That(store.TrySetPins(id, new ServerPins([], [ PinA ]), out error,     out _, ChangeOrigin.OCPP("CSMS")), Is.True, error);

            Assert.Multiple(() => {
                Assert.That(told,                   Has.Count.EqualTo(1), "pins set to what they were were told");
                Assert.That(told[0].Before,         Is.Null);
                Assert.That(told[0].After?.Roots,   Is.EqualTo(new[] { PinA }));
                Assert.That(told[0].Origin,         Is.EqualTo("ocpp:CSMS"));
            });

        }

        #endregion

        #region PinsChangedInTheFile_AreToldOnAReload_AsTheFiles()

        /// <summary>
        /// Pins somebody changed in the file by hand are told when the store
        /// reads it again, as the file's; a connection whose file entry is as
        /// it was, or that goes somewhere else now, is not told.
        /// </summary>
        [Test]
        public void PinsChangedInTheFile_AreToldOnAReload_AsTheFiles()
        {

            var store = AStoreWithAMeter(out var id, new ServerPins([ PinA ], []));

            Assert.That(store.TryAddConnection(I18NString.Create("The meter of EVSE 2"), URL.Parse("wss://meter2.example.org:8443/modbus"), "EnergyMeter", false, null, null,
                                               out var other, out var error, Pins: new ServerPinsChange(new ServerPins([ PinA ], []))),
                        Is.True, error);

            Assert.That(store.TryAddConnection(I18NString.Create("The meter of EVSE 3"), URL.Parse("wss://meter3.example.org:8443/modbus"), "EnergyMeter", false, null, null,
                                               out var moved, out error, Pins: new ServerPinsChange(new ServerPins([ PinA ], []))),
                        Is.True, error);

            var told  = Told(store);

            var file  = Path.Combine(directory, "conn", File.Exists(Path.Combine(directory, "conn", ConnectionStore.PeersFileName))
                                                            ? ConnectionStore.PeersFileName
                                                            : ConnectionStore.ConnectionsFileName);
            var json  = JToken.Parse(File.ReadAllText(file));

            JObject EntryOf(String Id)
                => json.SelectTokens("$..*").OfType<JObject>().Single(entry => entry.Value<String>("id") == Id && entry["url"] is not null);

            EntryOf(id)    [ConnectionEntry.PinsKey] = new JObject(new JProperty("certificateFingerprint", PinB));
            EntryOf(moved!)[ConnectionEntry.PinsKey] = new JObject(new JProperty("certificateFingerprint", PinB));
            EntryOf(moved!)["url"]                   = "wss://elsewhere.example.org:8443/modbus";

            File.WriteAllText(file, json.ToString());

            store.Reload();

            Assert.Multiple(() => {
                Assert.That(told.Select(one => one.Id),     Is.EqualTo(new[] { id }), $"not told as the file changed it ({other} is as it was, {moved} goes elsewhere)");
                Assert.That(told[0].Before?.Certificates,   Is.EqualTo(new[] { PinA }));
                Assert.That(told[0].After?.Certificates,    Is.EqualTo(new[] { PinB }));
                Assert.That(told[0].Origin,                 Is.EqualTo(ChangeOrigin.File));
            });

        }

        #endregion

        #region AListenerThatThrows_KeepsTheChangeAndTheOthers()

        /// <summary>
        /// A listener that throws neither undoes the change nor keeps the next
        /// listener from hearing of it.
        /// </summary>
        [Test]
        public void AListenerThatThrows_KeepsTheChangeAndTheOthers()
        {

            var store = AStoreWithAMeter(out var id);

            store.OnServerPinsChanged += (_, _, _) => throw new InvalidOperationException("a listener that fails");

            var told = Told(store);

            Assert.That(store.TrySetPins(id, new ServerPins([ PinA ], []), out var error, out _, ChangeOrigin.Web("root")), Is.True, error);

            Assert.Multiple(() => {
                Assert.That(told,                                     Has.Count.EqualTo(1));
                Assert.That(store.CopyOf(id)!.Pins?.Certificates,     Is.EqualTo(new[] { PinA }));
            });

        }

        #endregion

    }

}
