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

namespace cloud.charging.open.protocols.WWCP.Node.Logging
{

    /// <summary>
    /// The event log on disk, for after the fact.
    /// </summary>
    /// <remarks>
    /// The console shows what is happening to whoever is watching, and the web
    /// interface keeps the last two thousand entries for whoever asks. Both are
    /// gone when the process is: a console that was not being read kept
    /// nothing, and the ring buffer empties with the node. Everything that
    /// wants answering afterwards - what a station replied at four in the
    /// morning, what the clock did last week, which discovery preceded the
    /// session that failed - needs a third place, and this is it.
    ///
    /// One file per day, named for the date, appended to and flushed after
    /// every entry. Flushing every time costs a system call per entry and buys
    /// the property that matters here: a node that is killed, or that
    /// crashes, has its last lines on disk rather than in a buffer. The volume
    /// this writes - a busy charging session is a few thousand lines - makes
    /// that trade an easy one.
    ///
    /// Nothing is ever deleted. A simulator that quietly threw away the
    /// evidence of the run somebody is asking about would be worse than one
    /// that needs a directory emptied now and then.
    ///
    /// A file that cannot be written does not take the node down, and does
    /// not bury the console under one complaint per entry either. It is said
    /// once on stderr, every following entry is tried again, and the first one
    /// that makes it is preceded in the file by a line saying how many are
    /// missing and since when. A disk that was full for an hour must not cost
    /// the rest of the run - and a gap the file admits to is one somebody can
    /// reason about, where a silent one is only found by the person who needed
    /// what was in it.
    /// </remarks>
    public sealed class FileLog : IDisposable
    {

        #region Data

        private readonly EventLog          log;
        private readonly Action<LogEntry>  handler;
        private readonly Lock              padlock = new();

        /// <summary>
        /// The day the open file belongs to, so that midnight is noticed
        /// without asking the file system anything.
        /// </summary>
        private DateOnly         openFor;
        private StreamWriter?    writer;

        /// <summary>
        /// Since when entries have not made it into a file, and how many, while
        /// writing fails; null and zero while it works.
        /// </summary>
        private DateTimeOffset?  failingSince;
        private UInt64           missed;

        #endregion

        #region Properties

        /// <summary>
        /// The directory the files are written to.
        /// </summary>
        public String    Directory      { get; }

        /// <summary>
        /// What each file is called before its date: "ev", for
        /// "ev-2026-09-24.log".
        /// </summary>
        public String    FilePrefix     { get; }

        /// <summary>
        /// Entries below this level are not written. Debug by default, which is
        /// everything: the console is where a level is chosen for readability,
        /// and a file nobody is reading has no such problem.
        /// </summary>
        public LogLevel  MinimumLevel   { get; }

        /// <summary>
        /// The file being written at the moment, or null before the first entry.
        /// </summary>
        public String?   CurrentFile    { get; private set; }

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Write the entries of the given log to a file per day below the given
        /// directory.
        /// </summary>
        /// <param name="Log">The event log to follow.</param>
        /// <param name="Directory">Where the files go. Made if it is not there.</param>
        /// <param name="FilePrefix">What each file is called before its date; "node" unless the node says otherwise.</param>
        /// <param name="MinimumLevel">Entries below this level are not written.</param>
        public FileLog(EventLog  Log,
                       String    Directory,
                       String    FilePrefix     = "node",
                       LogLevel  MinimumLevel   = LogLevel.Debug)
        {

            if (String.IsNullOrWhiteSpace(FilePrefix))
                throw new ArgumentException("A log file has to be called something before its date!", nameof(FilePrefix));

            this.log           = Log;
            this.Directory     = Path.GetFullPath(Directory);
            this.FilePrefix    = FilePrefix;
            this.MinimumLevel  = MinimumLevel;

            // The log says who signed in from where, and what went wrong with
            // whom: for the account the node runs under, and nobody else.
            OwnerOnly.Directory(this.Directory, problem => log.Warning(problem, "log", "security"));

            this.handler       = Write;

            log.OnLogged      += handler;

        }

        #endregion


        #region (private) Write(Entry)

        private void Write(LogEntry Entry)
        {

            if (Entry.Level < MinimumLevel)
                return;

            lock (padlock)
            {

                try
                {

                    var day = DateOnly.FromDateTime(Entry.Timestamp.UtcDateTime);

                    if (writer is null || day != openFor)
                    {

                        Close();

                        openFor      = day;
                        CurrentFile  = Path.Combine(Directory, $"{FilePrefix}-{day:yyyy-MM-dd}.log");
                        writer       = new StreamWriter(CurrentFile, append: true);

                    }

                    // The gap first, where it happened, and as an entry of its
                    // own - so that somebody reading from the top meets it
                    // exactly where the entries stop making sense, and a tool
                    // reading the file meets nothing it cannot parse.
                    if (failingSince is DateTimeOffset since)
                        WriteEntry(writer, new LogEntry(
                                               0,
                                               Entry.Timestamp,
                                               LogLevel.Warning,
                                               [ "log" ],
                                               $"{missed} entr{(missed == 1 ? "y" : "ies")} since {Stamp(since)} could not be written here."
                                           ));

                    WriteEntry(writer, Entry);

                    // Every entry, not every buffer: see the remarks above.
                    writer.Flush();

                    if (failingSince is not null)
                    {

                        log.Complain($"The log file in '{Directory}' is being written again; " +
                                     $"{missed} entr{(missed == 1 ? "y is" : "ies are")} missing from it.");

                        failingSince  = null;
                        missed        = 0;

                    }

                }
                catch (Exception e)
                {

                    // Once, and on stderr rather than through the log - going
                    // through the log would come back here and fail again. By
                    // way of its Complain, which keeps it off a command line
                    // somebody is typing.
                    if (failingSince is null)
                    {

                        log.Complain($"The log file in '{Directory}' could not be written: {e.Message} " +
                                     "Every following entry is tried again, and the file will say what it missed.");

                        failingSince = Entry.Timestamp;

                    }

                    missed++;

                    Close();

                }

            }

        }

        #endregion

        #region (private static) WriteEntry(Writer, Entry)

        /// <summary>
        /// One entry, on one line: its time, its level, its tags in brackets,
        /// its message - and, behind a tab, what else belongs to it as JSON,
        /// where there is anything.
        /// </summary>
        /// <remarks>
        /// A message without tags that begins with a bracket of its own is
        /// written behind empty brackets, so that it is never read back as
        /// tags. A message holds no tab - the log writes one as "\t" - so that
        /// the data behind one is never read as a part of it.
        /// </remarks>
        private static void WriteEntry(StreamWriter  Writer,
                                       LogEntry      Entry)
        {

            Writer.Write    (Stamp(Entry.Timestamp));
            Writer.Write    (' ');
            Writer.Write    (Entry.LevelName.PadRight(8));

            if (Entry.Tags.Count > 0)
            {
                Writer.Write('[');
                Writer.Write(String.Join(" ", Entry.Tags));
                Writer.Write("] ");
            }

            else if (Entry.Message.StartsWith('['))
                Writer.Write("[] ");

            Writer.Write    (Entry.Message);

            if (Entry.Data is not null)
            {
                Writer.Write('\t');
                Writer.Write(Entry.Data.ToString(Newtonsoft.Json.Formatting.None));
            }

            Writer.WriteLine();

        }

        #endregion

        #region (private static) Stamp(Timestamp)

        /// <summary>
        /// The timestamp in full and in UTC, unlike the console's local time of
        /// day: a file outlives the session that wrote it, and is read in
        /// another time zone often enough.
        /// </summary>
        private static String Stamp(DateTimeOffset Timestamp)

            => Timestamp.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ");

        #endregion

        #region (private) Close()

        /// <summary>
        /// Let go of the open file, whatever state it is in.
        /// </summary>
        /// <remarks>
        /// Disposing a writer flushes it first, and on a full disk that throws
        /// the very error that brought us here a second time. What is lost by
        /// swallowing it is the same buffer that was lost already.
        /// </remarks>
        private void Close()
        {

            try
            {
                writer?.Dispose();
            }
            catch
            { }

            writer = null;

        }

        #endregion

        #region Reopen()

        /// <summary>
        /// Close the file, and open it anew by its name with the next entry -
        /// for logrotate, which renames a file this would otherwise go on
        /// writing into under its new name.
        /// </summary>
        public void Reopen()
        {
            lock (padlock)
                Close();
        }

        #endregion

        #region Dispose()

        /// <summary>
        /// Stop writing and close the file.
        /// </summary>
        public void Dispose()
        {

            log.OnLogged -= handler;

            lock (padlock)
            {
                Close();
            }

            GC.SuppressFinalize(this);

        }

        #endregion


        #region (static) FilesIn(Directory, FilePrefix, From = null, To = null)

        /// <summary>
        /// The files a log of the given prefix wrote to the given directory, by
        /// their day, the oldest first - of the days from From to To, both
        /// included, where they are given. Nothing else that lies there.
        /// </summary>
        public static IReadOnlyList<(DateOnly Day, String Path)> FilesIn(String     Directory,
                                                                          String     FilePrefix,
                                                                          DateOnly?  From  = null,
                                                                          DateOnly?  To    = null)
        {

            if (!System.IO.Directory.Exists(Directory))
                return [];

            var files = new List<(DateOnly Day, String Path)>();

            foreach (var path in System.IO.Directory.EnumerateFiles(Directory, $"{FilePrefix}-*.log"))
            {

                var name = Path.GetFileNameWithoutExtension(path);

                if (name.Length != FilePrefix.Length + 11 ||
                    !DateOnly.TryParseExact(name[(FilePrefix.Length + 1)..], "yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out var day))
                {
                    continue;
                }

                if ((From is DateOnly from && day < from) ||
                    (To   is DateOnly to   && day > to))
                {
                    continue;
                }

                files.Add((day, path));

            }

            files.Sort((a, b) => a.Day.CompareTo(b.Day));

            return files;

        }

        #endregion

        #region (static) TryParseLine(Line, out Entry)

        /// <summary>
        /// One line of a file read back into the entry it was written of: its
        /// time, its level, its tags, its message and its data. The number the
        /// entry had in the log the file never had: its number is 0.
        /// </summary>
        public static Boolean TryParseLine(String?                                                         Line,
                                           [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out LogEntry?  Entry)
        {

            Entry = null;

            // "2026-09-23T13:45:01.123Z info    [ocpp http] message": the time
            // in 24 characters, a space, the level in 8, and the rest.
            if (Line is null || Line.Length < 33 || Line[24] != ' ')
                return false;

            if (!DateTimeOffset.TryParseExact(Line[..24], "yyyy-MM-ddTHH:mm:ss.fffZ", System.Globalization.CultureInfo.InvariantCulture,
                                              System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal, out var timestamp) ||
                !Enum.TryParse<LogLevel>(Line[25..33].Trim(), ignoreCase: true, out var level))
            {
                return false;
            }

            var rest  = Line[33..];
            var tags  = Array.Empty<String>();

            // Empty brackets: no tags, and a message that begins with a bracket.
            if (rest.StartsWith("[] ", StringComparison.Ordinal))
                rest = rest[3..];

            // Tags are lower case - and a file written before the empty brackets
            // were may hold a message without any that begins with a bracket.
            else if (rest.StartsWith('[') && rest.IndexOf("] ", StringComparison.Ordinal) is var end && end > 1 &&
                     rest[1..end].All(character => character is (>= 'a' and <= 'z') or (>= '0' and <= '9') or ' ' or '-' or '_' or '.' or ':' or '/'))
            {
                tags  = rest[1..end].Split(' ', StringSplitOptions.RemoveEmptyEntries);
                rest  = rest[(end + 2)..];
            }

            // What else belongs to it, behind a tab.
            Newtonsoft.Json.Linq.JObject? data = null;

            if (rest.IndexOf('\t') is var tab && tab >= 0)
            {

                try
                {
                    data = Newtonsoft.Json.Linq.JObject.Parse(rest[(tab + 1)..]);
                }
                catch (Newtonsoft.Json.JsonException)
                { }

                rest = rest[..tab];

            }

            Entry = new LogEntry(0, timestamp, level, tags, rest, data);
            return true;

        }

        #endregion

        #region (static) Read(Path)

        /// <summary>
        /// The entries of one file, in the order they were written; a line that
        /// is none is passed over.
        /// </summary>
        public static IEnumerable<LogEntry> Read(String Path)
        {

            using var reader = new StreamReader(new FileStream(Path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete));

            while (reader.ReadLine() is String line)
                if (TryParseLine(line, out var entry))
                    yield return entry;

        }

        #endregion

    }

}
