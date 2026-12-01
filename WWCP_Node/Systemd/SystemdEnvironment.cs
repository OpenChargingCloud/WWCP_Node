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

namespace cloud.charging.open.protocols.WWCP.Node.Systemd
{

    /// <summary>
    /// What systemd told this process about itself, in its environment: that
    /// it started it as a service, where to tell it that the node is ready,
    /// whether the console goes into the journal, and the directories it made
    /// for the service - or nothing of the kind, anywhere else.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A service is recognised by INVOCATION_ID, which systemd sets for every
    /// unit it starts (since v232) and nothing else does. Not by stdin alone:
    /// a unit's input is /dev/null unless it says StandardInput=tty, and with
    /// that a node would draw a prompt on a console nobody looks at.
    /// </para>
    /// <para>
    /// Read through a function rather than from the environment directly, so
    /// that the tests can be a service on Windows - see <see cref="Current"/>
    /// for what the program reads.
    /// </para>
    /// </remarks>
    public sealed class SystemdEnvironment
    {

        #region Data

        private readonly Func<String, String?>  variables;

        #endregion

        #region Properties

        /// <summary>
        /// What the environment of this process says: the one every program reads.
        /// </summary>
        public static SystemdEnvironment  Current { get; }

            = new (Environment.GetEnvironmentVariable,
                   OperatingSystem.IsLinux(),
                   Environment.ProcessId);

        /// <summary>
        /// Nothing of systemd: what a node's tests start with.
        /// </summary>
        public static SystemdEnvironment  None    { get; }

            = new (_ => null, OnLinux: false, ProcessId: 0);


        /// <summary>
        /// Whether this runs on Linux, where systemd is.
        /// </summary>
        public Boolean    OnLinux        { get; }

        /// <summary>
        /// The id of this process, which WATCHDOG_PID is held against.
        /// </summary>
        public Int32      ProcessId      { get; }


        /// <summary>
        /// Whether systemd started this process as (part of) a unit.
        /// </summary>
        public Boolean    IsService
            => OnLinux && !String.IsNullOrEmpty(variables("INVOCATION_ID"));

        /// <summary>
        /// The socket the service tells systemd that it is ready, stopping or
        /// alive on (NOTIFY_SOCKET), where a unit of Type=notify gave it one.
        /// </summary>
        public String?    NotifySocket
            => IsService ? NonEmpty(variables("NOTIFY_SOCKET")) : null;

        /// <summary>
        /// Whether the console goes into the journal (JOURNAL_STREAM), which
        /// stamps every line with the time and keeps a priority of each: then
        /// the console log says the priority, and no time of its own.
        /// </summary>
        public Boolean    LogsToJournal
            => IsService && NonEmpty(variables("JOURNAL_STREAM")) is not null;

        /// <summary>
        /// The directory systemd made for what the service keeps between its
        /// starts (StateDirectory=, /var/lib/&lt;name&gt;): the first, where a unit
        /// names several.
        /// </summary>
        public String?    StateDirectory
            => First("STATE_DIRECTORY");

        /// <summary>
        /// The directory systemd made for the log files of the service
        /// (LogsDirectory=, /var/log/&lt;name&gt;).
        /// </summary>
        public String?    LogsDirectory
            => First("LOGS_DIRECTORY");

        /// <summary>
        /// The directory systemd made for what the operator gives the service
        /// to read (ConfigurationDirectory=, /etc/&lt;name&gt;) - which the service
        /// may not write to.
        /// </summary>
        public String?    ConfigurationDirectory
            => First("CONFIGURATION_DIRECTORY");

        /// <summary>
        /// How often systemd wants to hear that the service is alive
        /// (WatchdogSec=, as WATCHDOG_USEC), where it does - and where the
        /// watchdog is this process's, which WATCHDOG_PID says.
        /// </summary>
        public TimeSpan?  WatchdogInterval
        {
            get
            {

                if (!IsService ||
                    !Int64.TryParse(variables("WATCHDOG_USEC"), out var microseconds) ||
                    microseconds <= 0)
                {
                    return null;
                }

                if (NonEmpty(variables("WATCHDOG_PID")) is String pid &&
                    (!Int32.TryParse(pid, out var forProcess) || forProcess != ProcessId))
                {
                    return null;
                }

                return TimeSpan.FromMicroseconds(microseconds);

            }
        }

        /// <summary>
        /// The descriptors systemd handed over to this process, where a .socket
        /// unit started it (LISTEN_FDS, from descriptor 3 on), with what each is
        /// called (LISTEN_FDNAMES, "unknown" where it says nothing) - none where
        /// LISTEN_PID names another process, which inherited them.
        /// </summary>
        public IReadOnlyList<(Int32 Descriptor, String Name)> ListenDescriptors
        {
            get
            {

                if (!OnLinux ||
                    !Int32.TryParse(variables("LISTEN_PID"), out var forProcess) ||
                    forProcess != ProcessId ||
                    !Int32.TryParse(variables("LISTEN_FDS"), out var count) ||
                    count <= 0)
                {
                    return [];
                }

                var names = NonEmpty(variables("LISTEN_FDNAMES"))?.Split(':') ?? [];

                if (names.Length != count)
                    names = [.. Enumerable.Repeat("unknown", count)];

                return [.. Enumerable.Range(0, count).
                               Select(index => (SystemdSockets.FirstDescriptor + index,
                                                String.IsNullOrEmpty(names[index]) ? "unknown" : names[index]))];

            }
        }

        #endregion

        #region Constructor(s)

        /// <summary>
        /// What the given environment says of systemd.
        /// </summary>
        /// <param name="Variables">Reads one environment variable; null where it is not set.</param>
        /// <param name="OnLinux">Whether this runs on Linux.</param>
        /// <param name="ProcessId">The id of this process.</param>
        public SystemdEnvironment(Func<String, String?>  Variables,
                                  Boolean                OnLinux,
                                  Int32                  ProcessId)
        {

            this.variables  = Variables;
            this.OnLinux    = OnLinux;
            this.ProcessId  = ProcessId;

        }

        #endregion


        #region (static) Of(Variables, ProcessId = 4711)

        /// <summary>
        /// A service on Linux with the given environment, for the tests.
        /// </summary>
        /// <param name="Variables">The environment.</param>
        /// <param name="ProcessId">The id of the process.</param>
        public static SystemdEnvironment Of(IReadOnlyDictionary<String, String>  Variables,
                                            Int32                                ProcessId  = 4711)

            => new (name => Variables.TryGetValue(name, out var value) ? value : null,
                    OnLinux:    true,
                    ProcessId:  ProcessId);

        #endregion


        #region (private) First(Name)

        /// <summary>
        /// The first of the directories a variable names, colon-separated as
        /// systemd hands them over (the path separator, which is a colon where
        /// systemd is); null where it names none, and anywhere but
        /// in a service.
        /// </summary>
        private String? First(String Name)
        {

            if (!IsService || NonEmpty(variables(Name)) is not String value)
                return null;

            return NonEmpty(value.Split(Path.PathSeparator)[0]);

        }

        #endregion

        #region (private static) NonEmpty(Value)

        private static String? NonEmpty(String? Value)

            => String.IsNullOrWhiteSpace(Value)
                   ? null
                   : Value;

        #endregion

    }

}
