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

using System.Globalization;

using Newtonsoft.Json.Linq;

using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.Connections;
using cloud.charging.open.protocols.WWCP.Node.Modbus;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// What a meter's certificate is held to, changed by somebody else than the
    /// back end, is told to it (white paper "Secure Modbus", section 9.3):
    /// ReconfigurationOfSecurityParameters, naming the meter and who changed
    /// it - "web:root", "cli:root", "file".
    /// </summary>
    /// <remarks>
    /// <para>
    /// The configuration file and the file of the connections are read at a
    /// start; the configuration file is taken over again by a save of a meter
    /// on the page or over OCPP. What a hand changed in them is found by what
    /// the node last held each meter to, kept between starts beside the
    /// configuration file: a meter held to something else than that is told
    /// as the file's, unless the change was made by somebody who said so. A
    /// connection store that reads its file again tells what it found changed
    /// itself, as the file's (ConnectionStore.OnServerPinsChanged).
    /// </para>
    /// <para>
    /// Only a meter that is still the same server - its host and port over
    /// Modbus/TLS, the host of its connection over wss:// - is told: one read
    /// somewhere else now is another meter, not held to less. A pin learned on
    /// first use is told as learned (DeviceModelBridge.Events.cs), and a signed
    /// pin set by the node; both are only kept here.
    /// </para>
    /// </remarks>
    public partial class WWCPNode
    {

        #region Data

        /// <summary>
        /// What the node last held each meter to, beside the configuration file.
        /// </summary>
        public const String HeldMetersFileName = "meters-held-to.json";

        /// <summary>
        /// Taken while what the meters are held to is taken over, and told.
        /// </summary>
        protected readonly Object                                                heldLock  = new ();

        /// <summary>
        /// What each meter read over TLS was last held to, by its id; null
        /// until the meters were started, and nothing is told before.
        /// </summary>
        private            Dictionary<String, (String Server, ServerPins? Pins)>?  heldMeters;

        #endregion


        #region (private) HeldMetersPath

        private String HeldMetersPath

            => System.IO.Path.Combine(System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(ConfigFile.Path)) ?? ".",
                                      HeldMetersFileName);

        #endregion

        #region (private) MetersHeldNow()

        /// <summary>
        /// What each meter read over TLS is held to now.
        /// </summary>
        private Dictionary<String, (String Server, ServerPins? Pins)> MetersHeldNow()
        {

            var now = new Dictionary<String, (String Server, ServerPins? Pins)>(StringComparer.OrdinalIgnoreCase);

            foreach (var (id, meter) in ConfiguredMeters())
                if (MeterJudgedAs(meter) is String server)
                    now[id] = (server, MeterPinsOf(meter));

            return now;

        }

        #endregion

        #region (private) ReadHeldMeters() / SaveHeldMeters(Held)

        /// <summary>
        /// What the node held its meters to when it last wrote it down; null
        /// where it never did. A file that cannot be read costs the memory, and
        /// nothing is told from it.
        /// </summary>
        /// <remarks>
        /// An entry names its meter by "meter"; one a charging station wrote
        /// before its meters had ids names it by "evse", whose number is the id.
        /// </remarks>
        private Dictionary<String, (String Server, ServerPins? Pins)>? ReadHeldMeters()
        {

            var path = HeldMetersPath;

            if (!System.IO.File.Exists(path))
                return null;

            try
            {

                var held = new Dictionary<String, (String Server, ServerPins? Pins)>(StringComparer.OrdinalIgnoreCase);

                foreach (var entry in JArray.Parse(System.IO.File.ReadAllText(path)).OfType<JObject>())
                {

                    var id = entry["meter"] is JValue { Type: JTokenType.String } meter
                                 ? meter.Value<String>()
                                 : entry["evse"]  is JValue { Type: JTokenType.Integer } evse
                                       ? evse.Value<Int64>().ToString(CultureInfo.InvariantCulture)
                                       : null;

                    if (id is null || entry.Value<String>("server") is not String server)
                        continue;

                    if (!ServerPins.TryParse(entry, $"{HeldMetersFileName}[meter {id}]", out var pins, out var error))
                    {
                        Log.Warning($"'{path}': {error}", "meter", "security");
                        continue;
                    }

                    held[id] = (server, pins);

                }

                return held;

            }
            catch (Exception e)
            {
                Log.Warning($"What the meters were held to could not be read from '{path}', so no change of it made in a file can be told: {e.Message}", "meter", "security");
                return null;
            }

        }

        private void SaveHeldMeters(Dictionary<String, (String Server, ServerPins? Pins)> Held)
        {

            var json = new JArray();

            foreach (var (id, (server, pins)) in Held.OrderBy(entry => entry.Key, StringComparer.Ordinal))
            {

                var entry = new JObject(new JProperty("meter",   id),
                                        new JProperty("server",  server));

                pins?.WriteInto(entry);

                json.Add(entry);

            }

            // Written beside it and put in its place, so that a node stopped
            // halfway leaves the file it had, and not half of one.
            var path       = HeldMetersPath;
            var writing    = path + ".writing";

            try
            {
                System.IO.File.WriteAllText(writing, json.ToString());
                System.IO.File.Move(writing, path, overwrite: true);
            }
            catch (Exception e)
            {
                Log.Warning($"What the meters are held to could not be written to '{path}': {e.Message}", "meter", "security");
            }

        }

        #endregion

        #region (private) StartFollowingWhatTheMetersAreHeldTo()

        /// <summary>
        /// At a start: what the file holds a meter to now that it did not hold
        /// it to when the node last ran was changed in the file.
        /// </summary>
        private void StartFollowingWhatTheMetersAreHeldTo()
        {

            Connections.OnServerPinsChanged  += WhenAConnectionsPinsChanged;
            Connections.OnConnectionsChanged += TellWhatTheMetersAreHeldToNow;

            lock (heldLock)
            {
                heldMeters = ReadHeldMeters() ?? MetersHeldNow();
                TellWhatTheMetersAreHeldTo(_ => ChangeOrigin.File, Starting: true);
            }

        }

        private void TellWhatTheMetersAreHeldToNow()
            => TellWhatTheMetersAreHeldTo(null);

        private void StopFollowingWhatTheMetersAreHeldTo()
        {
            Connections.OnServerPinsChanged  -= WhenAConnectionsPinsChanged;
            Connections.OnConnectionsChanged -= TellWhatTheMetersAreHeldToNow;
        }

        #endregion

        #region (protected) TellWhatTheMetersAreHeldTo(OriginOf, Starting = false)

        /// <summary>
        /// Tell the back end of every meter held to something else than it was
        /// last held to, with who changed it, and keep what they are held to now.
        /// </summary>
        /// <param name="OriginOf">Who changed what a meter is held to, by its id, or null to keep it and tell nothing: a change somebody already told.</param>
        /// <param name="Starting">Whether the meters are just being started: nothing is told before.</param>
        protected void TellWhatTheMetersAreHeldTo(Func<String, String?>?  OriginOf,
                                                  Boolean                 Starting   = false)
        {

            var told = new List<(String Server, ServerPins? Pins, String? Origin)>();

            lock (heldLock)
            {

                if (heldMeters is null)
                    return;

                var now = MetersHeldNow();

                if (OriginOf is not null)
                    foreach (var (id, (server, pins)) in now)
                        if (heldMeters.TryGetValue(id, out var was) &&
                            was.Server == server &&
                            !(was.Pins ?? ServerPins.None).SameAs(pins) &&
                            OriginOf(id) is var origin &&
                            IsToBeTold(origin) &&
                            !told.Any(one => one.Server == server && one.Origin == origin))
                        {
                            told.Add((server, pins, origin));
                        }

                var changed = Starting ||
                              now.Count != heldMeters.Count ||
                              now.Any(entry => !heldMeters.TryGetValue(entry.Key, out var was) ||
                                               was.Server != entry.Value.Server ||
                                               !(was.Pins ?? ServerPins.None).SameAs(entry.Value.Pins));

                heldMeters = now;

                if (changed)
                    SaveHeldMeters(now);

            }

            foreach (var (server, pins, origin) in told)
                MeterSecurityEvent("ReconfigurationOfSecurityParameters",
                                   $"{DescribeServer(MeterCertificateUsage, server)}: held to {pins?.ToString() ?? "nothing"} (by {origin ?? "nobody said"})");

        }

        #endregion

        #region (private static) IsToBeTold(Origin)

        /// <summary>
        /// Whether a change is told to the back end: not one it made, and not a
        /// pin learned on first use, which is told as learned.
        /// </summary>
        private static Boolean IsToBeTold(String? Origin)

            => !ChangeOrigin.IsOCPP(Origin) && Origin != ChangeOrigin.TOFU;

        #endregion

        #region (private) WhenAConnectionsPinsChanged(Connection, Before, Origin)

        /// <summary>
        /// The pins of a connection were changed, with who changed them: told
        /// for the meters read over it, from what the connection says, before
        /// anything else of the node has kept the change.
        /// </summary>
        private void WhenAConnectionsPinsChanged(ConnectionEntry  Connection,
                                                 ServerPins?      Before,
                                                 String?          Origin)
        {

            if (Connection.ConnectionType != ConnectionType.EnergyMeter ||
                Connection.Inbound ||
                Connection.IsKeyPinned)
                return;

            var url    = Connection.URL.ToString();

            var server = ConfiguredMeters().Select(meter => meter.Settings).
                                            Where (meter => meter.Endpoint.Over?.ToString() == url).
                                            Select(MeterJudgedAs).
                                            FirstOrDefault(server => server is not null);

            if (server is not null && IsToBeTold(Origin) && heldMeters is not null)
                MeterSecurityEvent("ReconfigurationOfSecurityParameters",
                                   $"{DescribeServer(MeterCertificateUsage, server)}: held to {Connection.Pins?.ToString() ?? "nothing"} (by {Origin ?? "nobody said"})");

            TellWhatTheMetersAreHeldTo(null);

        }

        #endregion

        #region (private) MeterIdsAt(Server)

        /// <summary>
        /// The ids of the meters the given server is, as the node's judgements
        /// of servers name it.
        /// </summary>
        private IReadOnlyList<String> MeterIdsAt(String Server)

            => [.. ConfiguredMeters().Where (meter => MeterJudgedAs(meter.Settings) == Server).
                                      Select(meter => meter.Id)];

        #endregion

    }

}
