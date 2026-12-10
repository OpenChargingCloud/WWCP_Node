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

using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Configuration
{

    /// <summary>
    /// The configuration of a node, in a file beside it.
    /// </summary>
    /// <remarks>
    /// What a node is - where it resolves names and reads the time, which
    /// certificates it is known by, and whatever the kind of node it is adds
    /// to that - does not change between starts and should not have to be
    /// repeated at every one. So it is written down, and the web interface
    /// edits the file rather than a copy of it in memory.
    ///
    /// One file for the node and for the kind of node it is, and this class
    /// knows neither: it reads and writes sections, and what a section means
    /// is the business of whoever asked for it. That is what lets a node
    /// keep its battery in the same file its name servers are in.
    ///
    /// Nothing in here is secret, so it is an ordinary file that anybody who
    /// can read the directory may read. The one secret a node has, the
    /// password of its account, stays where the HTTPExt API keeps it.
    /// </remarks>
    public sealed class WWCPConfigFile
    {

        #region Data

        /// <summary>
        /// The default file name, beside the process.
        /// </summary>
        public const String DefaultFileName = "configuration.json";

        #endregion

        #region Properties

        /// <summary>
        /// The full path of the file.
        /// </summary>
        public String   Path      { get; }

        /// <summary>
        /// Whether the file exists.
        /// </summary>
        public Boolean  Exists
            => File.Exists(Path);

        #endregion

        #region Constructor(s)

        /// <summary>
        /// The configuration file at the given path; it need not exist yet.
        /// </summary>
        public WWCPConfigFile(String Path)
        {

            if (String.IsNullOrWhiteSpace(Path))
                throw new ArgumentException("The path of the configuration file must not be empty!", nameof(Path));

            this.Path = System.IO.Path.GetFullPath(Path);

        }

        #endregion


        #region TryLoad(out Configuration, out Error)

        /// <summary>
        /// What the file says. False without an error when there is no file -
        /// which is a legitimate state and means "nothing is configured" - and
        /// false with one when the file is there but cannot be read.
        /// </summary>
        public Boolean TryLoad([NotNullWhen(true)] out WWCPConfiguration?  Configuration,
                                                   out String?             Error)
        {

            Configuration = null;

            if (!TryLoadDocument(out var document, out Error))
                return false;

            if (!WWCPConfiguration.TryParse(document, out Configuration, out var problem))
            {
                Error = $"'{Path}': {problem}";
                return false;
            }

            return true;

        }

        #endregion

        #region TryLoadDocument(out Document, out Error)

        /// <summary>
        /// The file as it stands, section by section, without asking what any
        /// of it means.
        /// </summary>
        /// <remarks>
        /// This is what makes a partial save safe: a node that only
        /// understands three sections still writes back the fourth one it found
        /// there, instead of quietly deleting the configuration of something it
        /// has not heard of yet.
        /// </remarks>
        public Boolean TryLoadDocument([NotNullWhen(true)]  out JObject?  Document,
                                       [NotNullWhen(false)] out String?   Error)
        {

            Document  = null;
            Error     = null;

            if (!File.Exists(Path))
            {
                // No file is not a failure, it is a node nobody has
                // configured yet - so an empty document, and no error.
                Document = [];
                return true;
            }

            try
            {

                var text = File.ReadAllText(Path);

                if (String.IsNullOrWhiteSpace(text))
                {
                    Document = [];
                    return true;
                }

                Document = JObject.Parse(text);
                return true;

            }
            catch (Exception e)
            {
                Error = $"'{Path}' could not be read: {e.Message}";
                return false;
            }

        }

        #endregion

        #region TryReplaceSection(Name, Value, out Error)

        /// <summary>
        /// Write one section, leaving every other one exactly as it was.
        /// </summary>
        /// <remarks>
        /// Read, change, write - and the read is deliberately done here rather
        /// than from something kept in memory: the file may have been edited by
        /// hand since this process started, and a save that wrote out a stale
        /// copy of the whole document would undo that edit without anybody
        /// asking for it.
        ///
        /// Written through a temporary file and then moved into place, so that
        /// a process which dies mid-write leaves the old configuration behind
        /// rather than half of the new one. A node that cannot read
        /// its own configuration does not start.
        /// </remarks>
        /// <param name="Name">The section, e.g. "dns".</param>
        /// <param name="Value">What it should now say.</param>
        /// <param name="Error">What went wrong, when something did.</param>
        public Boolean TryReplaceSection(String                            Name,
                                         JToken                            Value,
                                         [NotNullWhen(false)] out String?  Error)
        {

            if (!TryLoadDocument(out var document, out Error))
                return false;

            document[Name] = Value;

            return TryWrite(document, out Error);

        }

        #endregion

        #region TryMergeSection(Name, Values, out Error)

        /// <summary>
        /// Write the given fields into one section, leaving the fields of that
        /// section it does not mention - and every other section - alone.
        /// </summary>
        /// <remarks>
        /// What a page does not offer, it must not be able to delete. A form
        /// with six checkboxes on it sends six checkboxes, and a save that
        /// replaced the whole section would take the name servers with it
        /// because the form had nothing to say about them.
        ///
        /// Arrays are replaced rather than merged: a list of name servers is
        /// one value, and merging the old one into the new by position would
        /// produce a list nobody wrote.
        /// </remarks>
        /// <param name="Name">The section, e.g. "dns".</param>
        /// <param name="Values">The fields to write into it.</param>
        /// <param name="Error">What went wrong, when something did.</param>
        public Boolean TryMergeSection(String                            Name,
                                       JObject                           Values,
                                       [NotNullWhen(false)] out String?  Error)

            => TryMergeSection(Name, Values, [], out Error);

        #endregion

        #region TryMergeSection(Name, Values, Removed, out Error)

        /// <summary>
        /// Write the given fields into one section and take the given keys out
        /// of it, leaving everything else alone.
        /// </summary>
        /// <remarks>
        /// Taking a key out is not the same as writing a null into it: a null is
        /// what a merge leaves alone, and what a section reads as "the file does
        /// not say".
        /// </remarks>
        /// <param name="Name">The section, e.g. "nts".</param>
        /// <param name="Values">The fields to write into it.</param>
        /// <param name="Removed">The keys to take out of it - "key", or "object.key" for a key of an object within it.</param>
        /// <param name="Error">What went wrong, when something did.</param>
        public Boolean TryMergeSection(String                            Name,
                                       JObject                           Values,
                                       IEnumerable<String>               Removed,
                                       [NotNullWhen(false)] out String?  Error)
        {

            if (!TryLoadDocument(out var document, out Error))
                return false;

            return TryWrite(Merged(document, Name, Values, Removed), out Error);

        }

        #endregion

        #region TryPreviewSection(Name, Values, out Section, out Error)

        /// <summary>
        /// The section as <see cref="TryMergeSection(String, JObject, out String)"/>
        /// would leave it, without writing anything.
        /// </summary>
        /// <remarks>
        /// For finding out what a save would do to the next start before doing
        /// it. A merge can put two halves that are each fine together into a
        /// section that is not - a quorum from before and a shorter list from
        /// now - and a file that stops the node is worse than a save that
        /// is refused.
        /// </remarks>
        /// <param name="Name">The section, e.g. "nts".</param>
        /// <param name="Values">The fields that would be written into it.</param>
        /// <param name="Section">The section as it would then read.</param>
        /// <param name="Error">What went wrong, when something did.</param>
        public Boolean TryPreviewSection(String                            Name,
                                         JObject                           Values,
                                         [NotNullWhen(true)]  out JObject?  Section,
                                         [NotNullWhen(false)] out String?   Error)

            => TryPreviewSection(Name, Values, [], out Section, out Error);

        #endregion

        #region TryPreviewSection(Name, Values, Removed, out Section, out Error)

        /// <summary>
        /// The section as <see cref="TryMergeSection(String, JObject, IEnumerable{String}, out String)"/>
        /// would leave it, without writing anything.
        /// </summary>
        /// <param name="Name">The section, e.g. "nts".</param>
        /// <param name="Values">The fields that would be written into it.</param>
        /// <param name="Removed">The keys that would be taken out of it.</param>
        /// <param name="Section">The section as it would then read.</param>
        /// <param name="Error">What went wrong, when something did.</param>
        public Boolean TryPreviewSection(String                            Name,
                                         JObject                           Values,
                                         IEnumerable<String>               Removed,
                                         [NotNullWhen(true)]  out JObject?  Section,
                                         [NotNullWhen(false)] out String?   Error)
        {

            Section = null;

            if (!TryLoadDocument(out var document, out Error))
                return false;

            Section = Merged(document, Name, Values, Removed)[Name] as JObject ?? [];

            return true;

        }

        #endregion

        #region (private static) Merged(Document, Name, Values, Removed)

        /// <summary>
        /// The document with the given fields merged into one of its sections
        /// and the given keys taken out of it, by the rules
        /// <see cref="TryMergeSection(String, JObject, IEnumerable{String}, out String)"/>
        /// describes.
        /// </summary>
        private static JObject Merged(JObject              Document,
                                      String               Name,
                                      JObject              Values,
                                      IEnumerable<String>  Removed)
        {

            if (Document[Name] is JObject section)
            {

                section.Merge(
                    Values,
                    new JsonMergeSettings {
                        MergeArrayHandling = MergeArrayHandling.Replace
                    }
                );

            }

            else
                Document[Name] = Values.DeepClone();

            if (Document[Name] is JObject merged)
                foreach (var key in Removed)
                {

                    // A key of the section by that name, as ever - or else, where it has dots,
                    // a key of an object within it: "nts.ntpHost", which a merge cannot take out.
                    if (merged.Remove(key) || !key.Contains('.'))
                        continue;

                    var path   = key.Split('.');
                    var parent = merged;

                    for (var i = 0; i < path.Length - 1 && parent is not null; i++)
                        parent = parent[path[i]] as JObject;

                    parent?.Remove(path[^1]);

                }

            return Document;

        }

        #endregion

        #region TryWrite(Document, out Error)

        /// <summary>
        /// Write the whole document.
        /// </summary>
        public Boolean TryWrite(JObject                           Document,
                                [NotNullWhen(false)] out String?  Error)
        {

            Error = null;

            try
            {

                var directory = System.IO.Path.GetDirectoryName(Path);

                if (!String.IsNullOrEmpty(directory))
                    Directory.CreateDirectory(directory);

                var temporary = Path + ".tmp";

                File.WriteAllText(
                    temporary,
                    Document.ToString(Formatting.Indented) + Environment.NewLine
                );

                // Move, not copy: on every file system this node runs on
                // this replaces the old file in one step, so there is never a
                // moment at which the configuration is half of each.
                Replace(temporary, Path);

                return true;

            }
            catch (Exception e)
            {
                Error = $"'{Path}' could not be written: {e.Message}";
                return false;
            }

        }

        #endregion

        #region (private static) Replace(Temporary, Path)

        /// <summary>
        /// How long a file somebody else has open is waited for, before
        /// replacing it counts as failed.
        /// </summary>
        private static readonly TimeSpan OpenElsewhereFor = TimeSpan.FromMilliseconds(500);

        /// <summary>
        /// Put the temporary file in the place of the file. On Windows a file
        /// that is open anywhere else - a virus scanner, a backup, an editor,
        /// a test reading it - cannot be replaced, whatever that one shares it
        /// for: the move is refused with "access denied". Such a reader holds
        /// it for moments, so the move is tried again for a while; a file that
        /// cannot be written at all is told after that while as before.
        /// </summary>
        private static void Replace(String Temporary, String Path)
        {

            var until = DateTime.UtcNow + OpenElsewhereFor;

            while (true)
            {
                try
                {
                    File.Move(Temporary, Path, overwrite: true);
                    return;
                }
                catch (Exception e) when (e is UnauthorizedAccessException or IOException &&
                                          e is not FileNotFoundException and not DirectoryNotFoundException &&
                                          DateTime.UtcNow < until)
                {
                    Thread.Sleep(25);
                }
            }

        }

        #endregion

        #region (override) ToString()

        public override String ToString()
            => Path;

        #endregion

    }

}
