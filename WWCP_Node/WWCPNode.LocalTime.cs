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

using System.Diagnostics.CodeAnalysis;

using Newtonsoft.Json.Linq;

using cloud.charging.open.protocols.WWCP.Node.Configuration;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// The local time the node shows its people: on the display of a charging
    /// station and on its web pages - see <see cref="LocalTimeConfiguration"/>.
    /// </summary>
    public partial class WWCPNode
    {

        #region Data

        /// <summary>
        /// The longest a timer waits for a transition set by hand: longer ones
        /// are cut into days, and the clock asked again after each.
        /// </summary>
        private static readonly TimeSpan  LocalTimeRecheck  = TimeSpan.FromDays(1);

        private          LocalTimeConfiguration  localTime  = new ();
        private          ITimer?                 localTimeTimer;
        private readonly Lock                    localTimeTimerLock  = new ();

        #endregion

        #region Properties

        /// <summary>
        /// The local time as it is configured - the section "localTime".
        /// </summary>
        public LocalTimeConfiguration  LocalTime
            => localTime;

        /// <summary>
        /// The local time in effect now: the time zone, the offset, and the next
        /// offset with when it comes.
        /// </summary>
        public LocalTimeState          LocalTimeNow
            => localTime.At(TimeProvider.GetUtcNow());

        #endregion

        #region Events

        /// <summary>
        /// The local time was changed, at the start excepted - by a page, over
        /// OCPP, or by a transition set by hand that passed: the local time as it
        /// is now configured, and who or what changed it - see
        /// <see cref="ChangeOrigin"/> - or null for a transition.
        /// </summary>
        /// <remarks>
        /// Told after the change is in effect and the reconfiguration lock is
        /// let go: a listener may read the local time, and change it in turn.
        /// </remarks>
        public event Action<LocalTimeConfiguration, String?>?  OnLocalTimeChanged;

        #endregion


        #region TryUpdateLocalTime(Change, out Error, out NotSaved, Origin = null)

        /// <summary>
        /// Change the local time: the change is given the section as it is now
        /// and says what it is to be - null for no change at all.
        /// </summary>
        /// <remarks>
        /// The change is asked under the reconfiguration lock, so that one made
        /// from what was read cannot lose one made elsewhere in between; it must
        /// neither take long nor change this node itself.
        /// </remarks>
        /// <param name="Change">The change, in the shape of the "localTime" section.</param>
        /// <param name="Error">Why nothing was changed.</param>
        /// <param name="NotSaved">True where the configuration file could not be read or written: nothing about the change was wrong, and nothing was changed.</param>
        /// <param name="Origin">Who or what makes the change - see <see cref="ChangeOrigin"/> - for the log line and <see cref="OnLocalTimeChanged"/>; null where nobody says.</param>
        public Boolean TryUpdateLocalTime(Func<JObject, JObject?>           Change,
                                          [NotNullWhen(false)] out String?  Error,
                                          out Boolean                       NotSaved,
                                          String?                           Origin = null)
        {

            Error     = null;
            NotSaved  = false;

            LocalTimeConfiguration changed;

            reconfigureLock.Wait();

            try
            {

                var json = Change(localTime.ToJSON());

                if (json is null)
                    return true;

                if (!LocalTimeConfiguration.TryParse(json, out var configuration, out Error))
                    return false;

                if (configuration == localTime)
                    return true;

                if (!ConfigFile.TryReplaceSection(LocalTimeConfiguration.SectionName, configuration.ToJSON(), out Error))
                {
                    NotSaved = true;
                    return false;
                }

                localTime = changed = configuration;

                Log.Notice($"Local time changed: {configuration}{ChangeOrigin.By(Origin)}.", "config");

                ScheduleLocalTimeTransition();

            }
            finally
            {
                reconfigureLock.Release();
            }

            Tell(OnLocalTimeChanged, listener => listener(changed, Origin), "the local time changed", "config");

            return true;

        }

        #endregion


        #region InLocalTime(At)

        /// <summary>
        /// The given moment in the local time the node shows: at the offset of
        /// its time zone, or the one set by hand - and the machine's own where
        /// nothing is set.
        /// </summary>
        /// <param name="At">The moment.</param>
        public DateTimeOffset InLocalTime(DateTimeOffset At)

            => localTime.At(At).Offset is TimeSpan offset
                   ? At.ToOffset(offset)
                   : At.ToLocalTime();

        #endregion

        #region LocalTimeJSON()

        /// <summary>
        /// The local time for its page: what is set - the time zone, or the
        /// offsets by hand - and what is in effect now, with the time zone of
        /// the machine, which is what is in effect where nothing is set.
        /// </summary>
        public JObject LocalTimeJSON()
        {

            var now      = TimeProvider.GetUtcNow();
            var machine  = MachineTimeZone;
            var json     = localTime.ToJSON();

            var inEffect = (localTime.IsEmpty && machine is not null
                                ? new LocalTimeConfiguration(TimeZone: machine)
                                : localTime).At(now);

            var effect   = new JObject();

            if (inEffect.TimeZone is not null)
                effect.Add("timeZone",        inEffect.TimeZone);

            if (inEffect.Offset.HasValue)
                effect.Add("offset",          LocalTimeConfiguration.OffsetText(inEffect.Offset.Value));

            if (inEffect.NextOffset.HasValue)
                effect.Add("nextOffset",      LocalTimeConfiguration.OffsetText(inEffect.NextOffset.Value));

            if (inEffect.NextTransition.HasValue)
                effect.Add("nextTransition",  LocalTimeConfiguration.TimestampText(inEffect.NextTransition.Value));

            json.Add("inEffect", effect);

            if (machine is not null)
                json.Add("machineTimeZone", machine);

            return json;

        }

        #endregion

        #region MachineTimeZone

        /// <summary>
        /// The IANA name of the machine's own time zone, or null where it has
        /// none.
        /// </summary>
        public static String? MachineTimeZone
        {
            get
            {

                var local = TimeZoneInfo.Local;

                if (local.HasIanaId)
                    return LocalTimeConfiguration.TryFindZone(local.Id, out _, out _) ? local.Id : null;

                return TimeZoneInfo.TryConvertWindowsIdToIanaId(local.Id, out var iana) &&
                       LocalTimeConfiguration.TryFindZone(iana, out _, out _)
                           ? iana
                           : null;

            }
        }

        #endregion


        #region (private) StartLocalTime(Configuration)

        /// <summary>
        /// Take the local time the file says, and wait for its transition.
        /// </summary>
        private void StartLocalTime(LocalTimeConfiguration? Configuration)
        {

            localTime = Configuration ?? new LocalTimeConfiguration();

            if (!localTime.IsEmpty)
                Log.Info($"Shown: the {localTime}.", "config");

            ScheduleLocalTimeTransition();

        }

        #endregion

        #region (private) ScheduleLocalTimeTransition()

        /// <summary>
        /// Wait for the transition set by hand, where there is one - at once
        /// where it has passed already, as after a start of the node beyond it.
        /// </summary>
        private void ScheduleLocalTimeTransition()
        {

            lock (localTimeTimerLock)
            {

                localTimeTimer?.Dispose();
                localTimeTimer = null;

                if (localTime.TimeZone is not null || !localTime.NextTransition.HasValue)
                    return;

                var due = localTime.NextTransition.Value - TimeProvider.GetUtcNow();

                localTimeTimer = TimeProvider.CreateTimer(_ => LocalTimeTransitionDue(),
                                                          null,
                                                          due < TimeSpan.Zero      ? TimeSpan.Zero
                                                              : due > LocalTimeRecheck ? LocalTimeRecheck
                                                              : due,
                                                          Timeout.InfiniteTimeSpan);

            }

        }

        #endregion

        #region (private) LocalTimeTransitionDue()

        /// <summary>
        /// The next offset set by hand becomes the offset, and the transition
        /// is gone - or, where it is not yet time, wait again.
        /// </summary>
        private void LocalTimeTransitionDue()
        {

            try
            {

                var settled = localTime.Settled(TimeProvider.GetUtcNow());

                if (settled is null)
                {
                    ScheduleLocalTimeTransition();
                    return;
                }

                if (!TryUpdateLocalTime(now => LocalTimeConfiguration.TryParse(now, out var current, out _)
                                                   ? current.Settled(TimeProvider.GetUtcNow())?.ToJSON()
                                                   : null,
                                        out var error,
                                        out _))
                {

                    Log.Warning($"The transition of the local time could not be saved, and is tried again in a day: {error}", "config", "errors");

                    lock (localTimeTimerLock)
                    {
                        localTimeTimer?.Dispose();
                        localTimeTimer = TimeProvider.CreateTimer(_ => LocalTimeTransitionDue(), null, LocalTimeRecheck, Timeout.InfiniteTimeSpan);
                    }

                }

            }
            catch (ObjectDisposedException)
            {
                // The node is gone.
            }

        }

        #endregion

        #region (private) StopLocalTime()

        private void StopLocalTime()
        {
            lock (localTimeTimerLock)
            {
                localTimeTimer?.Dispose();
                localTimeTimer = null;
            }
        }

        #endregion

    }

}
