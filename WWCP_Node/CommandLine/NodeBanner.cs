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

using System.Globalization;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

using cloud.charging.open.protocols.WWCP.Node.Web;
using cloud.charging.open.protocols.WWCP.Node.SecureShell;
using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.Systemd;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.CommandLine
{

    /// <summary>
    /// What somebody who just started a node needs to know, as the console
    /// says it once the node is up: where it answers, what it was built from,
    /// where its files are, whom it asks for names and the time - and the
    /// kind's own lines where they belong among them.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Every kind of node wrote these lines itself, and they had come apart:
    /// one had no line for its log files, one printed its only time server
    /// untrimmed and not the one its group asks, one had its accounts a column
    /// to the left of everything else.
    /// </para>
    /// <para>
    /// The values begin where the longest label leaves room for two spaces,
    /// at <see cref="Column"/> or further in - the roaming hub's "traffic
    /// stream" put all of its at 18 - and the lines of what the node was
    /// built from begin there too.
    /// </para>
    /// </remarks>
    public static class NodeBanner
    {

        #region Data

        /// <summary>
        /// Where the values begin, unless a label is longer.
        /// </summary>
        public const Int32 Column = 17;

        #endregion


        #region Banner(this Node, BesideTheInterfaces = null, OfTheKind = null, AfterTheTimeServers = null)

        /// <summary>
        /// The banner, line by line, beginning and ending with an empty one.
        /// </summary>
        /// <param name="Node">The node, started.</param>
        /// <param name="BesideTheInterfaces">The kind's own lines after the node's interfaces: its other listeners.</param>
        /// <param name="OfTheKind">The kind's own lines after the node's files: what it is and whom it talks to.</param>
        /// <param name="AfterTheTimeServers">The kind's own lines after the time servers.</param>
        public static IReadOnlyList<String> Banner(this WWCPNode                                Node,
                                                   IEnumerable<(String Label, String Value)>?  BesideTheInterfaces  = null,
                                                   IEnumerable<(String Label, String Value)>?  OfTheKind            = null,
                                                   IEnumerable<(String Label, String Value)>?  AfterTheTimeServers  = null)
        {

            var beside  = BesideTheInterfaces?.ToArray() ?? [];
            var ofKind  = OfTheKind?.          ToArray() ?? [];
            var after   = AfterTheTimeServers?.ToArray() ?? [];

            #region The node's lines, in their places

            var interfaces = new List<(String Label, String Value)> {
                ("web interface",  Node.WebInterfaceURL.ToString()),
                ("JSON API",       $"{Node.APIURL}v1/status"),
                ("event stream",   $"{Node.APIURL}v1/events"),
                ("HTTPExt API",    Node.ExtAPIURL.ToString())
            };

            // How it is reached safely: the certificate it shows and where from,
            // the port that redirects to it, HSTS - and the proxies in front
            // whose word is believed.
            if (Node.WebCertificate is WebServerCertificate certificate)
            {

                var shown = certificate.Current;

                interfaces.Add(("TLS",      (shown is not null
                                                 ? $"{shown.Certificate.Subject}, until {shown.Certificate.NotAfter.ToUniversalTime():yyyy-MM-dd}\n"
                                                 : "nothing to show yet: every connection is refused\n") +
                                            (certificate.StoreEntry is CertificateEntry entry
                                                 ? $"from the store's '{entry.Label}'"
                                                 : $"from {certificate.Source}") +
                                            (Node.RedirectPort is IPPort redirect ? $"\nport {redirect} redirects to it" : "") +
                                            (Node.StrictTransportSecurity is String hsts ? $"\nHSTS {hsts}" : "")));

            }

            if (Node.WebSettings.HasTrustedProxies)
                interfaces.Add(("behind",   $"{String.Join(", ", Node.WebSettings.TrustedProxies!.Select(WebConfiguration.TextOf))}, " +
                                            $"believed in {WebConfiguration.TextOf(Node.WebSettings.Header ?? ClientAddressHeader.XForwardedFor)}"));

            // The command line over SSH, with what PuTTY shows the first time to
            // compare it with - and, while no account has a key, how one gets one.
            if (Node.SSHURL is String sshURL)
            {

                var accounts = Node.AccountsWithSSHKeys();

                interfaces.Add(("SSH",  $"{sshURL}\n{Node.SSHHostKey}\n" +
                                        (accounts.Count == 0
                                             ? $"no account has a key yet: --authorize-ssh-key {WWCPNode.DefaultAdminUser}=<file.pub>"
                                             : $"accounts with a key: {String.Join(", ", accounts)}")));

            }

            (String Label, String Value) frontend = ("frontend from", Node.WebInterface is not null
                                                 ? Node.Frontend.Description
                                                 : "nothing - a browser asking for '/' gets nothing to render");

            var files = new List<(String Label, String Value)> {
                ("configuration",  Node.ConfigFile.Path),
                ("accounts",       $"{Node.ExtAPI.Users.Count()} user(s) in {Path.TrimEndingDirectorySeparator(Path.GetFullPath(Node.AccountsPath))}"),
                ("sign in at",     $"{Node.ExtAPIURL}login"),
                ("log files",      Node.LogPath ?? "none (--no-log-file)")
            };

            if (Node.Certificates.Kinds.Count > 0)
                files.Add(("certificates", $"{Node.Certificates.Entries.Count} in {Node.Certificates.Directory}"));

            (String Label, String Value) nameServers = ("name servers", Node.DNSEnabled
                                                   ? String.Join("\n", Node.DNSClient.DNSServers.Select(NameServer))
                                                   : "switched off");

            var timeServers = TimeServers(Node);

            #endregion

            var column = Math.Max(Column,
                                  2 + interfaces.Concat(beside).
                                                 Append(frontend).
                                                 Concat(files).
                                                 Concat(ofKind).
                                                 Append(nameServers).
                                                 Concat(timeServers).
                                                 Concat(after).
                                                 Max(line => line.Label.Length) + 2);

            var lines = new List<String> { "" };

            void Add(IEnumerable<(String Label, String Value)> Lines)
            {
                foreach (var (label, value) in Lines)
                {

                    var said = value.Split('\n');

                    lines.Add($"  {label}".PadRight(column) + said[0].TrimEnd('\r'));

                    foreach (var more in said.Skip(1))
                        lines.Add(new String(' ', column) + more.TrimEnd('\r'));

                }
            }

            Add(interfaces);
            Add(beside);
            Add([ (frontend.Label, Broken(frontend.Value, column)) ]);

            lines.AddRange(Node.BuiltFrom.BannerLines(column));

            Add(files);
            Add(ofKind);
            Add([ nameServers ]);
            Add(TimeServers(Node, NodeUsage.Width - column));
            Add(after);

            lines.AddRange(PlainHTTPBox(Node));

            lines.AddRange(FirstStartBox(Node));

            lines.Add("");

            return lines;

        }

        #endregion

        #region PlainHTTPBox(this Node)

        /// <summary>
        /// The warning about plain HTTP beyond this machine, in a box below the
        /// banner where it cannot be read past; nothing where the node speaks
        /// TLS, stands behind trusted proxies, or listens on the loopback alone.
        /// </summary>
        /// <remarks>
        /// Before the box of a first start, which is the other thing nobody may
        /// miss: a password shown once, on a node that sends it over the network
        /// in the clear, is a password to be told about together with that.
        /// </remarks>
        /// <param name="Node">The node.</param>
        public static IEnumerable<String> PlainHTTPBox(this WWCPNode Node)
        {

            if (Node.PlainHTTPWarning is not String warning)
                yield break;

            yield return "";
            yield return "  ┌─ Warning: plain HTTP beyond this machine ─────────────────────────────────";

            foreach (var line in NodeUsage.Wrap(warning, "  │  ", "  │  "))
                yield return line;

            yield return "  └───────────────────────────────────────────────────────────────────────────";

        }

        #endregion

        #region FirstStartBox(this Node)

        /// <summary>
        /// The account a node made up at its first start and the password it
        /// shows this once, in a box; nothing where there were accounts already.
        /// Where it made up an SSH key for the account as well, its fingerprint
        /// is in the box, and its private key below it, shown this once too -
        /// outside the box, so that it can be copied as it stands - and then
        /// the way recommended instead: the command line bringing one's own key.
        /// </summary>
        /// <remarks>
        /// The scheme is named rather than called "a hash", and read from the
        /// implementation rather than typed here, so the box cannot end up
        /// describing a scheme no longer used; "i=600000" is also how the
        /// accounts file writes it down, which is where somebody checking this
        /// will look.
        /// </remarks>
        /// <param name="Node">The node.</param>
        public static IEnumerable<String> FirstStartBox(this WWCPNode Node)

            => Node.FirstStartBox(SystemdEnvironment.Current);


        /// <summary>
        /// The box of a first start - or, where systemd started the node, where
        /// to read it: the console goes into the journal, which every member of
        /// the groups adm and systemd-journal may read, and keeps it for months.
        /// A password, and above all a private key, do not belong there. So the
        /// box goes into first-start.txt in the state directory, readable by the
        /// service alone - and by root, who reads it once and deletes it.
        /// </summary>
        /// <remarks>
        /// Where the file cannot be written, the box is not shown either: the
        /// account is then one nobody can sign in with, and the journal says how
        /// to have a new one made, rather than holding its password.
        /// </remarks>
        /// <param name="Node">The node.</param>
        /// <param name="Systemd">What systemd told this process.</param>
        public static IEnumerable<String> FirstStartBox(this WWCPNode       Node,
                                                        SystemdEnvironment  Systemd)
        {

            if (Node.GeneratedPassword is null)
                return [];

            if (!Systemd.IsService)
                return FirstStartBoxLines(Node);

            var directory  = Systemd.StateDirectory
                                 ?? Path.GetDirectoryName(Path.GetFullPath(Node.ConfigFile.Path))
                                 ?? ".";
            var file       = Path.Combine(directory, FirstStartFileName);

            try
            {

                // Made empty and restricted first, so that the secrets are
                // never in a file somebody else could read.
                File.WriteAllText(file, "");
                OwnerOnly.File(file);
                File.WriteAllLines(file, FirstStartBoxLines(Node));

                return [
                    "",
                    "  ┌─ First start: there were no accounts, so one was made up for you ─────────",
                   $"  │  user      {WWCPNode.DefaultAdminUser}",
                    Node.GeneratedSSHKey is not null
                        ? "  │  Its password and the private key of its SSH key are not in the journal."
                        : "  │  Its password is not in the journal.",
                    Node.GeneratedSSHKey is not null
                        ? "  │  Read them once, then delete the file:"
                        : "  │  Read it once, then delete the file:",
                   $"  │    sudo cat {file}",
                    "  └───────────────────────────────────────────────────────────────────────────"
                ];

            }
            catch (Exception problem)
            {
                return [
                    "",
                   $"  The account {WWCPNode.DefaultAdminUser} was made up at this first start, and its password could not be",
                   $"  written to {file}: {problem.Message}",
                   $"  It is not written to the journal either. Delete {Node.AccountsPath} and start again",
                    "  for a new one - with --authorize-ssh-key, to bring a key of your own."
                ];
            }

        }

        /// <summary>
        /// What a first start of a node under systemd writes its box to, in its
        /// state directory.
        /// </summary>
        public const String FirstStartFileName = "first-start.txt";


        private static IEnumerable<String> FirstStartBoxLines(WWCPNode Node)
        {

            if (Node.GeneratedPassword is null)
                yield break;

            yield return "";
            yield return  "  ┌─ First start: there were no accounts, so one was made up for you ─────────";
            yield return $"  │  user      {WWCPNode.DefaultAdminUser}";
            yield return $"  │  password  {Node.GeneratedPassword}";
            yield return $"  │  It is shown here once and kept only as a {SecurePassword.PBKDF2SHA256} hash";
            yield return $"  │  over {SecurePassword.DefaultIterations} iterations. Write it down.";

            if (Node.GeneratedSSHKey is GeneratedSSHKey key)
            {

                var signIn = Node.SSHURL is String url && url.StartsWith("ssh://", StringComparison.Ordinal)
                                 ? $"ssh -i <file> ssh://{key.Account}@{url["ssh://".Length..]}"
                                 : $"ssh -i <file> {key.Account}@<this machine>";

                yield return  "  │";
                yield return $"  │  SSH key   {key.Fingerprint}";
                yield return $"  │  It was made up for {key.Account}, as the command line brought no key for it.";
                yield return  "  │  Its private key is below, shown here once and kept nowhere. Save the";
                yield return  "  │  lines from BEGIN to END as a file only you can read, then sign in with";
                yield return $"  │  {signIn}";
                yield return  "  │  - or import the file in PuTTYgen and save it for PuTTY.";
                yield return  "  └───────────────────────────────────────────────────────────────────────────";

                foreach (var line in key.PrivateKey.ReplaceLineEndings("\n").TrimEnd('\n').Split('\n'))
                    yield return line;

                yield return  "";
                yield return  "  Recommended for a first start: bring your own key instead -";
                yield return $"  --authorize-ssh-key {key.Account}=<your key.pub> - and none is made up.";

                yield break;

            }

            yield return  "  └───────────────────────────────────────────────────────────────────────────";

        }

        #endregion


        #region (static) NameServer(Server)

        /// <summary>
        /// One name server, for a line of its own, as people write it: an IPv6
        /// address in the short form of RFC 5952, as the page shows it -
        /// "tls://[2001:db8::53]:853" - a name without the root's dot, and the
        /// server's own timeout, if it has one, as the file says it: 0.5
        /// seconds, not 0.
        /// </summary>
        /// <remarks>
        /// Not Hermod's ToString(), which spells every group of an IPv6 address
        /// out and keeps doing so: the log says a server that way, and the name
        /// under which a node keeps what it knows of a server is spelled out
        /// alike (see WWCPNode.NameOf). A machine's own name servers, IPv6 among
        /// them, made one line of 247 characters with it, and a timeout after a
        /// comma among the servers read as one more of them. Public for a kind
        /// that says its name servers in a banner of its own, as the energy
        /// meter does (asked for by the meter).
        /// </remarks>
        /// <param name="Server">A name server the node asks.</param>
        public static String NameServer(DNSServerConfig Server)
        {

            var host = Server.DomainName?.Trimmed
                           ?? Server.IPAddress switch {
                                  null                   => "<unknown>",
                                  { IsIPv6: true } ipv6  => $"[{ipv6.ToString(IPv6Format.Short)}]",
                                  var ipv4               => ipv4.ToString()
                              };

            return $"{Server.Transport.ToString().ToLowerInvariant()}://{host}:{Server.Port}" +
                   (Server.QueryTimeout is TimeSpan timeout
                        ? $", timeout: {timeout.TotalSeconds.ToString(CultureInfo.InvariantCulture)} sec."
                        : "");

        }

        #endregion

        #region (private static) TimeServers(Node, Room = Int32.MaxValue)

        /// <summary>
        /// The time servers, one line per band - a band is what is asked at
        /// once, so two bands on one line would read as six equal servers when
        /// it is two and then four - and how many of them must answer.
        /// </summary>
        /// <remarks>
        /// Without the root's dot, which a domain name prints itself with: four
        /// names in a row, each ending in a dot, read as four typing mistakes.
        /// And the one server the group asks rather than the single client's: a
        /// list of one in the file leaves that client where it was.
        /// </remarks>
        /// <param name="Node">The node.</param>
        /// <param name="Room">How wide a band's line may be beside the column: one that is wider goes on below it.</param>
        private static List<(String Label, String Value)> TimeServers(WWCPNode  Node,
                                                                      Int32     Room = Int32.MaxValue)
        {

            List<(String Label, String Value)> lines = Node.NTSGroupOf(NTSGroup.LegalId) is null
                                                           ? [ ("time servers", "none for legal time") ]
                                                           : LegalTimeServers(Node, Room);

            // Every other group a line of its own, or as many as its servers
            // need, under one label short enough to leave the column where it
            // is: a group's name can be 32 characters long, and the column is
            // what the station's CI reads the banner by.
            var others = Node.NTSGroups.Where(group => !group.IsLegal).ToArray();

            for (var i = 0; i < others.Length; i++)
            {

                var group    = others[i];
                var servers  = group.Sources.Sources.Select(source => source.Hostname.Trimmed).ToArray();
                var after    = (servers.Length > 1 ? $" - at least {group.Sources.MinServers} must answer" : "") +
                               (group.Enabled      ? "" : " (switched off)");

                lines.Add((i == 0 ? "NTS groups" : "",
                           servers.Length == 0
                               ? $"{group.Id}: no time server yet{after}"
                               : Fitted([ $"{group.Id}: {servers[0]}", .. servers.Skip(1) ], after, Room)));

            }

            return lines;

        }

        /// <summary>
        /// The time servers of the legal group, as the banner said them before
        /// there were others.
        /// </summary>
        private static List<(String Label, String Value)> LegalTimeServers(WWCPNode  Node,
                                                                           Int32     Room)
        {

            var bands  = Node.TimeSources.Bands();
            var asked  = bands.SelectMany(band => band).ToArray();
            var lines  = new List<(String Label, String Value)>();

            if (asked.Length <= 1)
            {
                lines.Add(("time server", $"{(asked.Length == 1 ? asked[0].Hostname : Node.NTSClient.Hostname).Trimmed}" +
                                          (Node.NTSEnabled ? "" : " (switched off)")));
                return lines;
            }

            for (var i = 0; i < bands.Count; i++)
                lines.Add((i == 0 ? "time servers" : "",
                           Fitted(bands[i].Select(source => source.Hostname.Trimmed).ToArray(),
                                  bands.Count > 1 ? $"   (priority {bands[i][0].Priority})" : "",
                                  Room)));

            lines.Add(("", $"at least {Node.TimeSources.MinServers} of them must answer" +
                           (Node.NTSEnabled ? "" : " - and NTS is switched off")));

            return lines;

        }

        #endregion

        #region (private static) Fitted(Names, After, Room)

        /// <summary>
        /// A band's servers, as many to a line as fit in the room beside the
        /// column and the rest on the lines below it - broken after a server's
        /// comma, never in its name - and what is said after them on the last,
        /// or on a line of its own where the last and it would not fit on one.
        /// </summary>
        /// <remarks>
        /// The PTB's four, which every node asks where its file names none, made
        /// one line of 83 columns (found by the CSMS). A name of 51 characters,
        /// last of its band, and its priority made one of 83 still (found by
        /// the EMSP).
        /// </remarks>
        /// <param name="Names">The servers of the band.</param>
        /// <param name="After">What is said after the last of them.</param>
        /// <param name="Room">How wide a line may be.</param>
        private static String Fitted(IReadOnlyList<String>  Names,
                                     String                 After,
                                     Int32                  Room)
        {

            var items = Names.Select((name, i) => i < Names.Count - 1 ? $"{name}," : name).ToArray();

            if (After.Length > 0 && (items[^1] + After).Length > Room)
                return String.Join("\n", Lines(items, Room).Append(After.TrimStart()));

            items[^1] += After;

            return String.Join("\n", Lines(items, Room));

        }

        #endregion

        #region (private static) Broken(Value, Column)

        /// <summary>
        /// A value broken between its words at <see cref="NodeUsage.Width"/>,
        /// beside the column and below it, as everything the command line says
        /// is: a word wider than a line has one of its own, and a dash or a
        /// number stays with the word before it.
        /// </summary>
        /// <remarks>
        /// Where the web interface comes from was one line of 100 columns at
        /// the gateway and of 90 at the electric vehicle, the resources and
        /// the assembly they are embedded in named in full (found by the
        /// gateway and the EV).
        /// </remarks>
        /// <param name="Value">What is said.</param>
        /// <param name="Column">Where the value begins.</param>
        private static String Broken(String  Value,
                                     Int32   Column)

            => String.Join("\n", NodeUsage.Wrap(Value, new String(' ', Column), new String(' ', Column)).
                                           Select(line => line[Column..]));

        #endregion

        #region (private static) Lines(Items, Room)

        /// <summary>
        /// Items, a space between two of them, as many to a line as fit in the
        /// room; an item wider than that has a line of its own.
        /// </summary>
        /// <param name="Items">What is said, in the pieces it may be broken between.</param>
        /// <param name="Room">How wide a line may be.</param>
        private static List<String> Lines(IEnumerable<String>  Items,
                                          Int32                Room)
        {

            var lines  = new List<String>();
            var line   = "";

            foreach (var item in Items)
            {

                if (line.Length > 0 && line.Length + 1 + item.Length > Room)
                {
                    lines.Add(line);
                    line = item;
                }

                else
                    line = line.Length > 0 ? $"{line} {item}" : item;

            }

            lines.Add(line);

            return lines;

        }

        #endregion

    }

}
