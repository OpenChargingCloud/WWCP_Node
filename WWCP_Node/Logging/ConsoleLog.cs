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

using cloud.charging.open.protocols.WWCP.Node.Systemd;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Logging
{

    /// <summary>
    /// The event log on the console, for whoever started the process.
    /// </summary>
    /// <remarks>
    /// The same entries the web interface shows, so that a node without a
    /// browser in front of it is not silent - and so that the two never
    /// disagree about what happened.
    /// </remarks>
    public sealed class ConsoleLog : IDisposable
    {

        #region Data

        private readonly EventLog            log;
        private readonly Action<LogEntry>    handler;
        private readonly Lock                padlock = new();

        #endregion

        #region Properties

        /// <summary>
        /// Entries below this level are not written to the console. They are
        /// still kept in the log and still reach the web interface, where there
        /// is room for them.
        /// </summary>
        public LogLevel  MinimumLevel   { get; }

        /// <summary>
        /// Whether the level and the tags are coloured.
        /// </summary>
        public Boolean   Colours        { get; }

        /// <summary>
        /// Whether the console goes into systemd's journal: then every line
        /// begins with its priority, as sd-daemon(3) spells it - "&lt;4&gt;" for a
        /// warning - and has no time of its own, which the journal stamps on
        /// it anyway. Never in colour.
        /// </summary>
        public Boolean   Journal        { get; }

        /// <summary>
        /// What puts one entry on the console as one piece.
        /// </summary>
        /// <remarks>
        /// Settable, because who owns the console changes while the process
        /// runs: at a start the log has it to itself and a lock of its own is
        /// enough, and once a command line is being typed on the same console
        /// that line has to be taken off the screen before an entry is written
        /// and put back afterwards. Whoever takes the console over says so by
        /// putting their own here.
        /// </remarks>
        public Action<Action>  WriteBlock   { get; set; }

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Write the entries of the given log to the console.
        /// </summary>
        /// <param name="Log">The event log to follow.</param>
        /// <param name="MinimumLevel">Entries below this level stay off the console.</param>
        /// <param name="Colours">Whether to colour the level; off when the output is redirected.</param>
        /// <param name="Journal">Whether the console goes into systemd's journal; what systemd says by default.</param>
        public ConsoleLog(EventLog   Log,
                          LogLevel   MinimumLevel   = LogLevel.Info,
                          Boolean?   Colours        = null,
                          Boolean?   Journal        = null)
        {

            this.log           = Log;
            this.MinimumLevel  = MinimumLevel;
            this.Journal       = Journal ?? SystemdEnvironment.Current.LogsToJournal;
            this.Colours       = !this.Journal && (Colours ?? !Console.IsOutputRedirected);

            // The console is one device and the log is written from every thread
            // the node has; without this the colour of one entry would end up
            // on the text of another.
            this.WriteBlock    = write => { lock (padlock) { write(); } };

            this.handler       = Write;

            log.OnLogged      += handler;

        }

        #endregion


        #region (private) Write(Entry)

        private void Write(LogEntry Entry)
        {

            if (Entry.Level < MinimumLevel)
                return;

            WriteBlock(() => WriteEntry(Entry));

        }

        #endregion

        #region (private) WriteEntry(Entry)

        /// <summary>
        /// One entry, on one line, in several pieces because of the colours.
        /// Only ever called from inside a block, which is what keeps those
        /// pieces together.
        /// </summary>
        private void WriteEntry(LogEntry Entry)
        {

            if (Journal)
            {
                Console.Out.WriteLine(JournalLines(Entry));
                return;
            }

            if (!Colours)
            {
                (Entry.Level >= LogLevel.Error ? Console.Error : Console.Out).WriteLine(Entry.ToString());
                return;
            }

            var previous = Console.ForegroundColor;

            try
            {

                Console.ForegroundColor = ConsoleColor.DarkGray;
                Console.Write(Entry.Timestamp.ToLocalTime().ToString("HH:mm:ss.fff"));
                Console.Write(' ');

                Console.ForegroundColor = ColourOf(Entry.Level);
                Console.Write(Entry.LevelName.PadRight(8));

                if (Entry.Tags.Count > 0)
                {
                    Console.ForegroundColor = ConsoleColor.DarkCyan;
                    Console.Write(String.Join(" ", Entry.Tags));
                    Console.Write(' ');
                }

                Console.ForegroundColor = previous;
                Console.WriteLine(Entry.Message);

            }
            finally
            {
                Console.ForegroundColor = previous;
            }

        }

        #endregion

        #region (static) JournalLines(Entry)

        /// <summary>
        /// An entry as the journal is to keep it: its priority, its level and
        /// tags, and its message - each line of a message that has several with
        /// the priority again, as the journal takes every line for an entry of
        /// its own, and one without a priority for an informational one. No
        /// time: the journal has the time it was written, to the microsecond.
        /// </summary>
        /// <remarks>
        /// Everything on stdout, errors as well: stdout and stderr are two
        /// streams into the journal, and an error written to the one could be
        /// kept before the warning written to the other just ahead of it.
        /// The priority is what says that it is an error.
        /// </remarks>
        /// <param name="Entry">The entry.</param>
        public static String JournalLines(LogEntry Entry)
        {

            var priority  = $"<{PriorityOf(Entry.Level)}>";
            var lines     = Entry.Message.ReplaceLineEndings("\n").Split('\n');
            var head      = String.Concat(priority,
                                          "[", Entry.LevelName, Entry.Tags.Count > 0 ? " " + String.Join(" ", Entry.Tags) : "", "] ",
                                          lines[0]);

            return lines.Length == 1
                       ? head
                       : String.Join("\n", [ head, .. lines.Skip(1).Select(line => priority + "  " + line) ]);

        }

        #endregion

        #region (static) PriorityOf(Level)

        /// <summary>
        /// The syslog priority of a level, which the journal keeps and
        /// 'journalctl -p' filters by: 7 for debug down to 2 for critical.
        /// </summary>
        /// <param name="Level">The level of an entry.</param>
        public static Int32 PriorityOf(LogLevel Level)

            => Level switch {
                   LogLevel.Debug     => 7,
                   LogLevel.Info      => 6,
                   LogLevel.Notice    => 5,
                   LogLevel.Warning   => 4,
                   LogLevel.Error     => 3,
                   LogLevel.Critical  => 2,
                   _                  => 6
               };

        #endregion

        #region (internal static) ColourOf(Level)

        /// <summary>
        /// The colour of a level, wherever the log is shown in colour: on the
        /// console, and in a session over SSH.
        /// </summary>
        internal static ConsoleColor ColourOf(LogLevel Level)

            => Level switch {
                   LogLevel.Debug     => ConsoleColor.DarkGray,
                   LogLevel.Info      => ConsoleColor.Gray,
                   LogLevel.Notice    => ConsoleColor.Cyan,
                   LogLevel.Warning   => ConsoleColor.Yellow,
                   LogLevel.Error     => ConsoleColor.Red,
                   LogLevel.Critical  => ConsoleColor.Magenta,
                   _                  => ConsoleColor.Gray
               };

        #endregion

        #region Dispose()

        /// <summary>
        /// Stop writing to the console.
        /// </summary>
        public void Dispose()
        {
            log.OnLogged -= handler;
            GC.SuppressFinalize(this);
        }

        #endregion

    }

}
