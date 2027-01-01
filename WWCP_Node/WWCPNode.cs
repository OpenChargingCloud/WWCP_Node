/*
 * Copyright (c) 2014-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

using System.Net.Sockets;
using System.Security.Cryptography;
using System.Diagnostics.CodeAnalysis;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.Mail;
using NullMailer = org.GraphDefined.Vanaheimr.Hermod.SMTP.NullMailer;
using org.GraphDefined.Vanaheimr.Norn.Monitoring;
using org.GraphDefined.Vanaheimr.Norn.NTS;
using org.GraphDefined.Vanaheimr.Norn.TimeSync;

using cloud.charging.open.protocols.WWCP.Node.Logging;
using cloud.charging.open.protocols.WWCP.Node.Web;
using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.SecureShell;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// What every one of these programs is before it is anything in
    /// particular: a log, a configuration file, name resolution and the time,
    /// a certificate store, an HTTP server with accounts in front of it and a
    /// web interface behind it. A vehicle, a station or a meter is one of
    /// these with its own sections in the same file, its own JSON API below
    /// <see cref="HTTPRootPath"/> and its own bundle to serve - and on its
    /// own, with none of that, it is what the tests construct.
    /// </summary>
    public partial class WWCPNode : IAsyncDisposable
    {

        #region Data

        /// <summary>
        /// The record types the DNS test offers, of the several hundred that
        /// exist. Anything else may still be typed - this is the list of what
        /// somebody is likely to want, not of what is allowed.
        /// </summary>
        private static readonly DNSResourceRecordTypes[] commonRecordTypes = [
            DNSResourceRecordTypes.A,
            DNSResourceRecordTypes.AAAA,
            DNSResourceRecordTypes.CNAME,
            DNSResourceRecordTypes.MX,
            DNSResourceRecordTypes.NS,
            DNSResourceRecordTypes.TXT,
            DNSResourceRecordTypes.SOA,
            DNSResourceRecordTypes.SRV,
            DNSResourceRecordTypes.PTR,
            DNSResourceRecordTypes.CAA,
            DNSResourceRecordTypes.TLSA,
            DNSResourceRecordTypes.DNSKEY,
            DNSResourceRecordTypes.DS,
            DNSResourceRecordTypes.HTTPS,
            DNSResourceRecordTypes.SVCB
        ];

        /// <summary>
        /// Whether <see cref="Start"/> has run and <see cref="Stop"/> has not.
        /// </summary>
        protected           Boolean                         started;

        /// <summary>
        /// Serialises changes to what this node is, so that two browsers
        /// saving at the same moment do not build half a node each.
        /// </summary>
        protected readonly  SemaphoreSlim                   reconfigureLock = new (1, 1);


        /// <summary>
        /// Where the accounts live, unless another directory is given.
        /// </summary>
        public const            String          DefaultAccountsPath           = "accounts";

        /// <summary>
        /// Where the log files go, unless another directory is given.
        /// </summary>
        public const            String          DefaultLogPath                = "logs";

        /// <summary>
        /// Where the metrological log is kept below the directory of the log
        /// files, unless another directory is given.
        /// </summary>
        public const            String          DefaultMetrologicalLogDirectory  = "metrological";

        /// <summary>
        /// The accounts themselves, inside that directory.
        /// </summary>
        public const            String          DefaultAccountsDatabaseFile   = "users.db";


        /// <summary>
        /// Where the HTTPExt API answers: accounts, groups and API keys.
        /// </summary>
        /// <remarks>
        /// Beside "/api" rather than under it, because it is not this
        /// node's API: it is Hermod's, with its own routes and its own
        /// vocabulary, and putting it under /api/v1 would promise that this
        /// node versions it.
        /// </remarks>
        public static readonly  HTTPPath        ExtAPIPath                    = HTTPPath.Parse("/ext");

        /// <summary>
        /// Where the JSON API of a node answers below its base path, unless
        /// another path is given: "/api", beside the "/ext" above.
        /// </summary>
        public static readonly  HTTPPath        DefaultAPIPath                = HTTPPath.Parse("/api");

        /// <summary>
        /// The account made at a first start.
        /// </summary>
        public static readonly  User_Id         DefaultAdminUser              = User_Id.Parse("root");

        /// <summary>
        /// What the password of that account is made of: letters and digits,
        /// without those that read as each other on a console - I and l, O
        /// and 0.
        /// </summary>
        /// <remarks>
        /// 57 characters, and 24 of them: about 140 bits, drawn from
        /// <see cref="RandomNumberGenerator"/>. It used to be drawn from
        /// <c>Random.Shared</c>, which is fast and not secret - whoever sees
        /// enough of what it hands out can tell what it will hand out next,
        /// and what it handed out before.
        /// </remarks>
        private const           String          PasswordCharacters            = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz123456789";

        /// <summary>
        /// The role that account is put in, and which every kind of node knows.
        /// </summary>
        /// <remarks>
        /// The one role that is not the kind's to name: every one of these
        /// programs names its administrators alike, which is what lets one set
        /// of accounts shared between several of them have one kind of
        /// administrator - an account in "systemadmin" is an administrator of
        /// every one of them.
        /// </remarks>
        public static readonly  UserGroup_Id    AdminRole                     = UserGroup_Id.Parse("systemadmin");


        /// <summary>
        /// The TCP port a node of no particular kind listens on. A kind of
        /// node has a port of its own, and passes it.
        /// </summary>
        public static readonly  IPPort          DefaultHTTPPort               = IPPort.Parse(2593);

        /// <summary>
        /// The file of the bundle that is the web interface; its presence is
        /// what says there is one to serve at all.
        /// </summary>
        public const String  IndexFile           = "index.html";

        /// <summary>
        /// The icon of the bundle, which /favicon.ico is pointed at.
        /// </summary>
        public const String  FaviconSVG          = "favicon.svg";

        /// <summary>
        /// How long one exchange with a time server may take, when nobody says
        /// otherwise.
        /// </summary>
        public static readonly TimeSpan  DefaultNTSTimeout  = TimeSpan.FromSeconds(10);

        private readonly  DNSClient                       dnsClient;

        /// <summary>
        /// The log on the console, in a file, and what the libraries below
        /// write with DebugX - each where it was asked for.
        /// </summary>
        protected readonly  ConsoleLog?                   consoleLog;
        protected readonly  FileLog?                      fileLog;
        protected readonly  TraceBridge?                  traceBridge;

        /// <summary>
        /// The groups of time servers this node checks its clock against,
        /// each with its servers, its client, its timer and what its last
        /// check found - see <see cref="NTSGroup"/>.
        /// </summary>
        /// <remarks>
        /// Replaced whole, under the reconfiguration lock, and never changed in
        /// place: a key exchange reads it from wherever it runs, to find what
        /// its server is held to, and a list being added to under it would be
        /// a list it cannot read.
        /// </remarks>
        private volatile  NTSGroup[]                      ntsGroups = [];


        #endregion

        #region Properties

        /// <summary>
        /// What kind of node this is: how it names itself in its own log, and
        /// what it calls the things it makes for itself.
        /// </summary>
        public NodeKind               Kind                         { get; }

        /// <summary>
        /// What this node calls itself where it says "this ...": "station",
        /// "local controller" - the word of its own kind, whatever other nodes
        /// share its process.
        /// </summary>
        public String                 NodeNoun
            => Kind.Noun;

        /// <summary>
        /// The version of the assembly this node is.
        /// </summary>
        public String                 Version                      { get; }

        /// <summary>
        /// What this node was built from: every assembly of ours it runs, and
        /// the commit each was built from - the kind of node's own among them,
        /// whoever started it.
        /// </summary>
        public BuiltFrom              BuiltFrom                    { get; }

        /// <summary>
        /// Where everything this node can be told in writing lives between
        /// starts: its name resolution, its time source, its certificates -
        /// and, in the same file, whatever a node of a particular kind adds.
        /// </summary>
        public WWCPConfigFile         ConfigFile                   { get; }

        /// <summary>
        /// The file as it was read when this node was made, every section of
        /// it.
        /// </summary>
        /// <remarks>
        /// For the sections this class does not know: a vehicle takes its
        /// battery and its link from here rather than reading the file a second
        /// time, and what one reader passes over is what the other one is for.
        /// A snapshot, and only that - what is written later goes through
        /// <see cref="ConfigFile"/>, which reads the file again.
        /// </remarks>
        protected JObject             ConfigurationDocument        { get; }

        /// <summary>
        /// Everything this node believes and everything it presents: the
        /// certificates, in one store beside the configuration file.
        /// </summary>
        public CertificateStore       Certificates                 { get; }

        /// <summary>
        /// What every listener of this node shows out of its certificate
        /// store - the web interface's among them, where it shows one of the
        /// store's - and the clock that notices when that changes by itself.
        /// </summary>
        public ListenerCertificates   ListenerCertificates         { get; }

        /// <summary>
        /// The clock this node reads. Its own, not the one NTS reports.
        /// </summary>
        public TimeProvider           TimeProvider                 { get; }

        /// <summary>
        /// How often one address may sign in wrong within a minute, at every
        /// door of this node - the station port as its SSH server - before it
        /// is told to wait: as the section "signIns" of the file says, and
        /// <see cref="SignInBrake.DefaultMaxFailedPerMinute"/> otherwise.
        /// </summary>
        public SignInBrake            SignInBrake                  { get; }

        /// <summary>
        /// When this node was made.
        /// </summary>
        public DateTimeOffset         CreatedAt                    { get; }



        /// <summary>
        /// Everything that happens inside this node.
        /// </summary>
        public EventLog               Log                          { get; }

        /// <summary>
        /// The directory the log files are written to, one per day, or null
        /// when this node writes none.
        /// </summary>
        public String?                LogPath
            => fileLog?.Directory;

        /// <summary>
        /// The metrological log: what bears on this node's time and on what it
        /// trusts, signed and chained line by line, or null where it keeps none.
        /// </summary>
        /// <remarks>
        /// Written by <see cref="EventLog.Metrological(LogLevel, String, String[])"/>
        /// and nothing else - see there for what goes into it and why. Kept
        /// beside the log files, which are for reading, and never thinned out:
        /// it is evidence, and evidence that threw itself away would be asked
        /// why by the first person who needed it. <see cref="SignedLog.Verify"/>
        /// says whether it still is what was written.
        /// </remarks>
        public SignedLog?             MetrologicalLog              { get; }

        /// <summary>
        /// The HTTP server everything of this node is registered within: its
        /// own, or one it was handed and shares.
        /// </summary>
        public HTTPServer             HTTPServer                   { get; }

        /// <summary>
        /// Where the JSON API of this node sits: "/api" below the base path,
        /// unless it was told otherwise. The node puts nothing there itself;
        /// the kind of node it is does.
        /// </summary>
        public HTTPPath               HTTPRootPath                 { get; }

        /// <summary>
        /// Who may open the web interface: the accounts, the groups they are
        /// in, and the sessions and API keys they hold.
        /// </summary>
        public HTTPExtAPI             ExtAPI                       { get; }

        /// <summary>
        /// Whether those accounts are this node's own, or somebody else's
        /// that it was handed.
        /// </summary>
        /// <remarks>
        /// It decides two things. What is shut down when this node is: an
        /// HTTPExt API handed in outlives it, and disposing of somebody else's
        /// would take the sign-in away from whoever else is using it. And what
        /// this node may say about the accounts on its Configuration page -
        /// shared accounts are not its to describe as "the accounts of this
        /// node".
        /// </remarks>
        public Boolean                OwnsExtAPI                   { get; }

        /// <summary>
        /// Whether the HTTP server is this node's own, or one it was handed
        /// and shares with somebody else.
        /// </summary>
        /// <remarks>
        /// A shared server is started and stopped by whoever made it. A node
        /// that started one it did not make would take the same socket twice
        /// where several of these programs are on it, and a node that
        /// stopped one would close the web interface of every other program
        /// registered within it.
        /// </remarks>
        public Boolean                OwnsHTTPServer               { get; }

        /// <summary>
        /// Whether the web interface, the JSON API and the sign-in are served
        /// over TLS.
        /// </summary>
        /// <remarks>
        /// Whether the server has a certificate to show: the one this node was
        /// given for a server of its own, or the one the server it was handed
        /// was given. It decides the scheme of the URLs this node names, and
        /// whether its session cookie is a secure one - which a browser sends
        /// over TLS only, and which would therefore be a sign-in that never
        /// sticks on a node reached over plain HTTP.
        /// </remarks>
        public Boolean                HTTPS                        { get; }

        /// <summary>
        /// Everything of this node - its web interface, its JSON API and,
        /// where the accounts are its own, those too - sits below this.
        /// </summary>
        /// <remarks>
        /// The root, which is what a node on a port of its own wants and
        /// what it always used to be. It is something else only where several
        /// of these programs share one HTTP server and are told apart by the
        /// first path segment rather than by the port.
        /// </remarks>
        public HTTPPath               BasePath                     { get; }

        /// <summary>
        /// The base path as it is written into a URL: the empty string at the
        /// root, and "/EV" or the like below one.
        /// </summary>
        /// <remarks>
        /// Its own property because the two forms are not interchangeable and
        /// the difference is exactly one character: <c>HTTPPath.Root</c> writes
        /// itself as "/", and "/" + "/index.html" is a URL nothing serves.
        /// </remarks>
        public String                 BasePathText
            => BasePath == HTTPPath.Root
                   ? ""
                   : BasePath.ToString().TrimEnd('/');

        /// <summary>
        /// The directory the accounts live in between starts.
        /// </summary>
        public String                 AccountsPath                 { get; }

        /// <summary>
        /// The roles this node knows, by the names of the user groups that
        /// carry them: <see cref="AdminRole"/> and the viewer, the roles of its
        /// kind, and the ones its configuration file adds.
        /// </summary>
        /// <remarks>
        /// The group of each of them is made at every start. What each of
        /// them may do is in <see cref="Access"/>.
        /// </remarks>
        public IReadOnlyList<String>  Roles                        { get; }

        /// <summary>
        /// Who may do what on this node: the resources it has - its own and its
        /// kind's - and the roles that may read, edit or run them.
        /// </summary>
        /// <remarks>
        /// What a route asks before it answers: a kind of node puts its API
        /// behind a permission, "dns:edit", and whoever holds a role that
        /// carries it is let in. See <see cref="IsAllowed(IUser, IEnumerable{Permission})"/>.
        /// </remarks>
        public AccessControl          Access                       { get; }

        /// <summary>
        /// The password made up at a first start and shown once, or null when
        /// accounts were already there.
        /// </summary>
        /// <remarks>
        /// Set by <see cref="Start"/> rather than by the constructor, because
        /// creating the account is asynchronous and a constructor that waited
        /// on it would be a constructor that can deadlock.
        /// </remarks>
        public String?                GeneratedPassword            { get; private set; }

        /// <summary>
        /// Where the web interface comes from: the bundle embedded in this
        /// assembly, or a directory somebody pointed this node at.
        /// </summary>
        public IStaticContentSource   Frontend                     { get; }

        /// <summary>
        /// The web interface at "/", or null when there is no bundle to serve.
        /// </summary>
        public HTTPAPI?               WebInterface                 { get; }

        /// <summary>
        /// What answers the web interface's requests with the files of the
        /// bundle and the application stub; null without a web interface.
        /// </summary>
        public SinglePageAppHandler?  WebInterfaceHandler          { get; }

        /// <summary>
        /// The JSON API below "/api" that a kind of node derived from
        /// <see cref="NodeHTTPAPI"/>, once it has made it; null before.
        /// </summary>
        /// <remarks>
        /// Made by the kind of node and not here, because it is the kind's
        /// routes on top of every node's - but known here, so that what every
        /// node does with it is done once: its event streams are ended by
        /// <see cref="Stop"/>, as all eight kinds of node used to end them
        /// each in its own OnStopping.
        /// </remarks>
        public NodeHTTPAPI?           JSONAPI                      { get; internal set; }

        /// <summary>
        /// The TCP port the web interface listens on.
        /// </summary>
        public IPPort                 HTTPPort                     { get; }

        /// <summary>
        /// Where to point a browser.
        /// </summary>
        public URL                    WebInterfaceURL              { get; }

        /// <summary>
        /// The JSON API as a browser would type it: the server and the API's
        /// root path, which already carries the base path, with a slash at the end.
        /// </summary>
        public URL                    APIURL                       { get; }

        /// <summary>
        /// The HTTPExt API as a browser would type it: the server and the root
        /// path that API was mounted at, with a slash at the end.
        /// </summary>
        /// <remarks>
        /// Asked of the API rather than put together from the base path and
        /// "/ext": one that was handed in was mounted by whoever made it, and
        /// below their base path rather than below this node's. The sign-in is
        /// "login" below it.
        /// </remarks>
        public URL                    ExtAPIURL

            => URL.Parse($"{(HTTPS ? "https" : "http")}://{listenAddress}:{HTTPPort}/{ExtAPI.RootPath.ToString().Trim('/')}/");


        /// <summary>
        /// How this node resolves names.
        /// </summary>
        public DNSClient              DNSClient                    => dnsClient;

        /// <summary>
        /// Whether the DNS client is one this node made itself, or one it was
        /// handed.
        /// </summary>
        /// <remarks>
        /// One it made is let go of with the node: its cache tidies itself up
        /// on a timer, which ticks until the client is let go of, and a node
        /// let go of used to leave it ticking. One handed in is let go of by
        /// whoever made it, who may still be using it.
        /// </remarks>
        public Boolean                OwnsDNSClient                { get; }

        /// <summary>
        /// The groups of time servers this node checks its clock against: the
        /// ones its configuration names, in its order - or the legal one alone,
        /// where it names none.
        /// </summary>
        public IReadOnlyList<NTSGroup>  NTSGroups                  => Array.AsReadOnly(ntsGroups);

        /// <summary>
        /// The group legal time rests on.
        /// </summary>
        /// <remarks>
        /// There even where the configuration names no legal group - a country
        /// without legal time for charging stations - and then switched off and
        /// not among <see cref="NTSGroups"/>: what asks about legal time is told
        /// "switched off", which is the truth, rather than having nothing to ask.
        /// Replaced by such a one when the legal group is taken away - see
        /// <see cref="TryRemoveNTSGroupAsync"/>.
        /// </remarks>
        public NTSGroup               LegalTime                    { get; private set; }

        /// <summary>
        /// Where this node reads the time: the client of the legal group, which
        /// the legal group always has.
        /// </summary>
        public NTSClient              NTSClient                    => LegalTime.Client!;

        /// <summary>
        /// The time servers of the legal group.
        /// </summary>
        public TimeSourceGroup        TimeSources                  => LegalTime.Sources;

        /// <summary>
        /// Whether this node resolves names at all.
        /// </summary>
        public Boolean                DNSEnabled                   { get; private set; } = true;

        /// <summary>
        /// Whether this node asks only the name servers reached over TLS or
        /// HTTPS, and none in clear text - see DNSConfiguration.InClearText.
        /// </summary>
        public Boolean                DNSEncryptedOnly             { get; private set; }

        /// <summary>
        /// The id of every name server this node would ask, by its place in the
        /// list: what a CSMS knows it by - see DNSConfiguration.Ids.
        /// </summary>
        public IReadOnlyList<String>  DNSServerIds
            => DNSConfiguration.IdsOf(configuredDNSServers.Select((_, index) => dnsServerIdsGiven.ElementAtOrDefault(index)));

        /// <summary>
        /// Every name server this node would ask, in the order of its list - switched
        /// off, or asking only encrypted ones, as well.
        /// </summary>
        public IReadOnlyList<DNSServerConfig>  DNSServers
            => configuredDNSServers;

        /// <summary>
        /// Whether this node asks the servers of the legal group at all.
        /// </summary>
        public Boolean                NTSEnabled                   => LegalTime.Enabled;

        /// <summary>
        /// What actually asks the servers of a group.
        /// </summary>
        /// <remarks>
        /// One engine for the life of this node, and that is not tidiness: it
        /// holds the key exchange of each server between rounds, and a new
        /// engine per synchronisation would pay a TLS handshake to every server
        /// every time and throw the cookies away unspent. It refreshes an
        /// exchange when it is older than half an hour or down to its last
        /// cookie, which is the same discipline the single client follows.
        /// </remarks>
        private readonly  MeasurementEngine               timeEngine;

        /// <summary>
        /// The name servers this node would ask, whether or not name
        /// resolution is switched on at the moment.
        /// </summary>
        /// <remarks>
        /// Kept beside the DNS client because switching name resolution off is
        /// done by taking its servers away - which is what being switched off
        /// actually means, for everything holding that client and not only for
        /// the parts of this node that remember to ask first. Switching it
        /// back on needs the list back, and this is where it waited.
        /// </remarks>
        private           IReadOnlyList<DNSServerConfig>  configuredDNSServers;

        /// <summary>
        /// The name servers the DNS client held when this node was made - the
        /// operating system's, for a client that looked for them - which a save
        /// of "servers": null gives back.
        /// </summary>
        private readonly  IReadOnlyList<DNSServerConfig>  startDNSServers;

        /// <summary>
        /// Whether the servers asked are the file's, rather than the ones this
        /// node was started with.
        /// </summary>
        private           Boolean                         dnsServersFromTheFile;

        /// <summary>
        /// The id the file gives each of the configured name servers, by its
        /// place in the list, or null where it gives none - see
        /// DNSConfiguration.Ids. The servers this node was started with have
        /// none.
        /// </summary>
        private           IReadOnlyList<String?>          dnsServerIdsGiven = [];


        #endregion

        #region Constructor(s)

        /// <summary>
        /// One node: its log, its configuration, its clients, its certificates
        /// and its web interface. Everything a kind of node is before it is
        /// that kind - and, told nothing, a node of no particular kind.
        /// </summary>
        /// <param name="Kind">What kind of node this is; one of no particular kind by default.</param>
        /// <param name="Version">The version of the assembly the node is; this assembly's by default.</param>
        /// <param name="HTTPPort">The TCP port the web interface listens on; <see cref="DefaultHTTPPort"/> by default. A kind of node has a default of its own, and passes it.</param>
        /// <param name="HTTPHostname">The address the web interface listens on; 127.0.0.1 by default.</param>
        /// <param name="HTTPServer">An HTTP server to register within, or null to make one.</param>
        /// <param name="ServerCertificateSelector">The certificate a server of this node's own shows, asked at every handshake; none for plain HTTP. Not for a server that is handed in, which brings its own.</param>
        /// <param name="ServerCertificateChainSelector">The certificates sent beside it, so that a browser can build a chain to a root it trusts; none to send the certificate on its own.</param>
        /// <param name="BasePath">What everything of this node sits below; the root by default. Something else only where several of these programs share one HTTP server.</param>
        /// <param name="HTTPRootPath">Where the JSON API sits; "/api" below <paramref name="BasePath"/> by default.</param>
        /// <param name="ExtAPI">An HTTPExt API to sign in against, or null for one of this node's own. Handing one in is what makes one sign-in open several of these programs at once.</param>
        /// <param name="AccountsPath">The directory the accounts live in between starts.</param>
        /// <param name="Roles">The roles of a kind of node that enforces them itself, by the names of the user groups that carry them. The node makes their groups and knows nothing of what they may do.</param>
        /// <param name="Resources">The resources this kind of node adds to the node's own, by the names its roles write them under.</param>
        /// <param name="RoleDefinitions">The roles of this kind of node, each with what it may do. <see cref="AdminRole"/> and the viewer are the node's, and a kind that brings a viewer of its own replaces the node's.</param>
        /// <param name="ConfigFile">Where the configuration lives between starts.</param>
        /// <param name="DNSClient">How to resolve names, or null to make a client, which the node then lets go of with itself.</param>
        /// <param name="NTSClient">Where to read the time, or null to make a client.</param>
        /// <param name="Frontend">Where the web interface comes from, or null for a node that has none.</param>
        /// <param name="CertificatesPath">The directory the certificate store lives in between starts; what the file says, or "certificates" beside it, by default.</param>
        /// <param name="CertificateKinds">The kinds of certificate the store of this kind of node keeps; all of them by default. None, and there is no store directory at all.</param>
        /// <param name="CertificateUsages">What a TLS root or a server certificate of the store may be told it is for, beside the node's own "dns" and "nts": a backend this kind of node connects to, say.</param>
        /// <param name="CertificateListeners">The listeners of this kind of node a TLS server identity of the store may be told it is shown on - a meter's "modbus" and "web"; none by default, which leaves every identity for every listener.</param>
        /// <param name="CertificateRequestKinds">The kinds of certificate this kind of node makes keys and signing requests for - who it is to a server it connects to, say; none by default.</param>
        /// <param name="Log">Where everything that happens is written, or null to make a log.</param>
        /// <param name="LogToConsole">Whether the log is also written to the console.</param>
        /// <param name="ConsoleLogLevel">How much of it reaches the console.</param>
        /// <param name="LogPath">The directory the log files are written to, or null to write none.</param>
        /// <param name="MetrologicalLogPath">The directory the metrological log is kept in; "metrological" below <paramref name="LogPath"/> by default, and none where there are no log files. Only for a log this node makes.</param>
        /// <param name="BridgeDebugLog">Whether what the libraries below write with DebugX is picked up.</param>
        /// <param name="TraceTags">What a line picked up that way has to contain to be tagged, needle and tag: the kind of node's own table, or null for <see cref="TraceBridge.DefaultTags"/>.</param>
        /// <param name="TimeProvider">The clock, or null for the system one.</param>
        /// <param name="SSH">What the program says about serving the command line over SSH: nothing by default, and then only the configuration file can switch it on - see <see cref="SSHSettings"/>.</param>
        /// <param name="FrontendSecurityHeaders">The security headers the web interface's pages are served with, or null for Hermod's defaults - which allow nothing from elsewhere: a kind of node whose pages need more, the tiles of a map from a tile server, says so here, and says only that.</param>
        /// <param name="Web">What the program says of TLS and of the reverse proxies in front - NodeArguments.Web, from --https, --https-cert, --redirect-port and --trusted-proxy - over the "web" section of the configuration file; nothing by default, and then only the file says it. Not for a server that is handed in, or a certificate selector: those bring their own TLS.</param>
        public WWCPNode(NodeKind?                                  Kind                             = null,
                        String?                                    Version                          = null,
                        IPPort?                                    HTTPPort                         = null,
                        IPAddress?                                HTTPHostname                     = null,
                        HTTPServer?                                HTTPServer                       = null,
                        ServerCertificateSelectorDelegate?         ServerCertificateSelector        = null,
                        ServerCertificateChainSelectorDelegate?    ServerCertificateChainSelector   = null,
                        HTTPPath?                                  BasePath                         = null,
                        HTTPPath?                                  HTTPRootPath                     = null,
                        HTTPExtAPI?                                ExtAPI                           = null,
                        String?                                    AccountsPath                     = null,
                        IEnumerable<String>?                       Roles                            = null,
                        IEnumerable<String>?                       Resources                        = null,
                        IEnumerable<Role>?                         RoleDefinitions                  = null,
                        WWCPConfigFile?                            ConfigFile                       = null,
                        DNSClient?                                 DNSClient                        = null,
                        NTSClient?                                 NTSClient                        = null,
                        IStaticContentSource?                      Frontend                         = null,
                        String?                                    CertificatesPath                 = null,
                        IEnumerable<CertificateKind>?              CertificateKinds                 = null,
                        IEnumerable<String>?                       CertificateUsages                = null,
                        IEnumerable<String>?                       CertificateListeners             = null,
                        EventLog?                                  Log                              = null,
                        Boolean                                    LogToConsole                     = true,
                        LogLevel                                   ConsoleLogLevel                  = LogLevel.Info,
                        String?                                    LogPath                          = null,
                        String?                                    MetrologicalLogPath              = null,
                        Boolean                                    BridgeDebugLog                   = true,
                        IEnumerable<(String Needle, String Tag)>?  TraceTags                        = null,
                        TimeProvider?                              TimeProvider                     = null,
                        SSHSettings?                               SSH                              = null,
                        SecurityHeaderOptions?                     FrontendSecurityHeaders          = null,
                        WebConfiguration?                          Web                              = null,
                        IEnumerable<CertificateKind>?              CertificateRequestKinds          = null)

        {

            this.Kind       = Kind    ?? NodeKind.Default;
            this.Version    = Version ?? typeof(WWCPNode).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";
            this.BuiltFrom  = new BuiltFrom(GetType().Assembly);

            #region The clock, before anything that wants to know the time

            // First of all, and not for tidiness: the event log below stamps
            // every entry with this, so a clock set afterwards would leave the
            // log reading the system one - and a log on a different clock than
            // the node it belongs to cannot be held against anything.
            this.TimeProvider  = TimeProvider ?? TimeProvider.System;
            this.CreatedAt     = this.TimeProvider.GetUtcNow();

            #endregion

            #region The log, next - everything below it may want to say something

            // The metrological log, beside the log files where there are log
            // files: a node that writes down everything for after the fact
            // writes down what bears on its time and its trust as evidence as
            // well, in a chain of its own. Made before the log, which reads its
            // numbering back from it. Only for a log of the node's own: a log
            // handed in carries whatever stores its maker gave it.
            if (Log is not null && MetrologicalLogPath is not null)
                throw new ArgumentException("A metrological log is kept by the log a node makes, and a log was handed in: give that log its metrological store instead.",
                                            nameof(MetrologicalLogPath));

            var metrologicalPath  = Log is null
                                        ? MetrologicalLogPath ?? (LogPath is not null
                                                                      ? System.IO.Path.Combine(LogPath, DefaultMetrologicalLogDirectory)
                                                                      : null)
                                        : null;

            this.MetrologicalLog  = metrologicalPath is not null
                                        ? new SignedLog(
                                              metrologicalPath,
                                              this.Kind.LogFilePrefix,
                                              Tags: [ this.Kind.Tag, "log" ]
                                          )
                                        : null;

            this.Log          = Log ?? new EventLog(
                                           TimeProvider:       this.TimeProvider,
                                           MetrologicalStore:  this.MetrologicalLog
                                       );

            this.consoleLog   = LogToConsole
                                    ? new ConsoleLog(this.Log, ConsoleLogLevel)
                                    : null;

            // Everything, and not what the console was told to show: a level
            // is chosen to keep a console readable, and a file nobody is
            // reading has no such problem. What is left out here cannot be
            // asked for afterwards.
            this.fileLog      = LogPath is not null
                                    ? new FileLog(this.Log, LogPath, this.Kind.LogFilePrefix)
                                    : null;

            // What the log says about itself - a listener that failed, a file
            // that cannot be written - goes to stderr, and through the same
            // block as the entries, so that it cannot land in the middle of
            // one. ShareConsoleWith moves both along together.
            if (consoleLog is not null)
                this.Log.ComplaintBlock = consoleLog.WriteBlock;

            // Attached before anything else is built, so that what the DNS
            // client and the HTTP server say while they are being made is
            // already in the log a browser will see later - and tagged by the
            // kind's own table where it brought one, because which protocols
            // are worth a tag depends on what the node overhears.
            this.traceBridge  = BridgeDebugLog
                                    ? TraceBridge.Attach(this.Log, TraceTags)
                                    : null;

            // The first entry, before anything below has had a word: what is
            // starting, and which build of it.
            this.Log.Metrological(LogLevel.Notice, $"{this.Kind.CapitalisedName} v{this.Version} starting up.", this.Kind.Tag);

            #endregion

            #region What the configuration file says

            this.ConfigFile = ConfigFile ?? new WWCPConfigFile(WWCPConfigFile.DefaultFileName);

            // A file that is there but cannot be read is not something to
            // paper over with defaults: somebody wrote down what their node
            // is and got it wrong, and quietly running as something else
            // instead would be worse than stopping.
            if (!this.ConfigFile.TryLoadDocument(out var document, out var readError))
                throw new InvalidOperationException($"{readError} Repair or remove '{this.ConfigFile.Path}' and start again.");

            this.ConfigurationDocument = document;

            // The sections every node has. The document is kept for the ones
            // it does not, which a node of a particular kind reads itself.
            if (!WWCPConfiguration.TryParse(document, out var configuration, out var problem))
                throw new InvalidOperationException($"'{this.ConfigFile.Path}': {problem} Repair or remove '{this.ConfigFile.Path}' and start again.");

            if (!configuration.IsEmpty)
                this.Log.Info($"Configuration from '{this.ConfigFile.Path}': {configuration}.", "config");

            // What every server was last believed with, beside the file - before
            // the clients are made, whose first connections are remembered in it.
            this.KnownServers = new KnownServers(
                                    Beside(this.ConfigFile.Path, KnownServers.DefaultFileName),
                                    this.Log
                                );

            #endregion

            #region Where the accounts live

            // Ending in a separator, because the HTTPExt API builds the paths
            // of its files by putting strings together rather than with
            // Path.Combine: a directory that does not end in one would give it
            // "...accountsUsersAPI" and not "...accounts/UsersAPI".
            this.AccountsPath = AccountsPath ?? DefaultAccountsPath;

            if (!this.AccountsPath.EndsWith(Path.DirectorySeparatorChar))
                this.AccountsPath += Path.DirectorySeparatorChar;

            // The node's roles, its kind's and the file's, in that order - and
            // the administrators' among them whatever the kind or the file
            // said: the first account goes into that group, and a group that
            // was never made would leave it able to do nothing at all. Told
            // apart regardless of case, as the accounts tell groups apart.
            //
            // A role in the file that names a resource this node does not have
            // stops the start, like every other mistake in the file: a typo in
            // "dns" would otherwise be a role that quietly grants nothing.
            if (!AccessControl.TryCombine(Resources,
                                          RoleDefinitions,
                                          Roles,
                                          configuration.Roles,
                                          this.Kind.Name,
                                          out var access,
                                          out var accessNotes,
                                          out var accessError))
            {
                throw new InvalidOperationException($"'{this.ConfigFile.Path}': {accessError} Repair or remove '{this.ConfigFile.Path}' and start again.");
            }

            this.Access  = access;
            this.Roles   = [.. access.Roles.Select(role => role.Name)];

            // Who may do what is a decision about trust, and one the file made
            // rather than the program: said at every start, where somebody
            // reading the log afterwards will look for it.
            foreach (var note in accessNotes)
                this.Log.Notice(note, "web", "auth", "security");

            #endregion

            #region The clients everything below shares

            this.OwnsDNSClient         = DNSClient is null;
            this.dnsClient             = DNSClient ?? new DNSClient();

            // Answers kept for a day beyond their time to live, for when no
            // name server answers (RFC 8767; white paper "DNS over OCPP",
            // section 7.4): "dns.serveStaleSeconds" says otherwise.
            this.dnsClient.ServeStale  = TimeSpan.FromSeconds(DNSConfiguration.DefaultServeStaleSeconds);
            this.configuredDNSServers  = [.. dnsClient.DNSServers];
            this.startDNSServers       = configuredDNSServers;

            // Every name server reached over TLS or HTTPS asks this node about
            // its certificate at its handshakes - see
            // WWCPNode.NameServerCertificates.cs. Where whoever handed the
            // client in gave it a check of its own, that one stays.
            this.dnsClient.RemoteCertificateValidator ??= NameServerValidator;

            // The clock goes to the time client too: a node that reads one
            // clock itself and disciplines another would have two, which is one
            // more than a node may have.
            var ntsClient      = NTSClient ?? new NTSClient(
                                                  DomainName.Parse(NTSConfiguration.DefaultHostname),
                                                  RemoteCertificateValidator:  TimeServerValidator(DomainName.Parse(NTSConfiguration.DefaultHostname)),
                                                  Timeout:                     DefaultNTSTimeout,
                                                  DNSClient:                   dnsClient,
                                                  TimeProvider:                this.TimeProvider
                                              );

            this.timeEngine    = new MeasurementEngine(
                                     new MonitoringConfig {
                                         DroneId       = this.Kind.Tag,
                                         NTPTimeout    = TimeSpan.FromSeconds(5),
                                         NTSKETimeout  = TimeSpan.FromSeconds(10)
                                     },
                                     this.TimeProvider
                                 );

            // The four this node asks when nobody says otherwise - but only
            // when nobody handed it a client either. A caller that named its
            // own server means that server, and a group naming four others
            // beside it would be a report about somebody else's clock.
            this.LegalTime     = new NTSGroup(
                                     NTSGroup.LegalId,
                                     NTSClient is null
                                         ? NTSConfiguration.DefaultGroup()
                                         : new TimeSourceGroup(
                                               NTSGroup.LegalId,
                                               [ new NTSServerEndpoint(
                                                     ntsClient.Hostname,
                                                     ntsClient.NTSKE_Port,
                                                     ntsClient.NTP_Port
                                                 ) ]
                                           ),
                                     ntsClient
                                 );

            this.ntsGroups = [ this.LegalTime ];

            // Every server asks this node about its certificate at its key
            // exchanges - see WWCPNode.TimeServerCertificates.cs.
            AttachValidators(this.LegalTime.Sources);

            // And makes its key exchange again after 12 to 24 hours, until an
            // entry says otherwise - see WWCPNode.TimeServerRefresh.cs.
            PutRefreshes();
            PutCorrections();
            PutKeyExchangeHosts();
            PutSignedResponses();
            PutNTPVersions();
            PutSSH();

            // Last, and that is the whole precedence rule: what this
            // constructor was handed holds until the file says otherwise, and
            // what the file does not mention is left exactly as it was.
            if (configuration.DNS is not null)
                ApplyDNSConfiguration(configuration.DNS);

            if (configuration.NTS is not null)
            {

                // In the order the file names them, which is the order a page
                // shows them in.
                this.ntsGroups = [];

                foreach (var (id, section) in configuration.NTS.Groups)
                {

                    var group = id == NTSGroup.LegalId
                                    ? this.LegalTime
                                    : NewNTSGroup(id, section);

                    // Checked here rather than when the file was read: a quorum
                    // on its own is about the servers in effect, and which those
                    // are is only known now.
                    if (!TryCheckNTSQuorum(group, section, out var quorumError))
                        throw new InvalidOperationException($"{quorumError} Repair or remove '{this.ConfigFile.Path}' and start again.");

                    // Listed before its section is put into effect, so that
                    // what its servers are held to is among what is compared.
                    this.ntsGroups = [ .. this.ntsGroups, group ];

                    ApplyNTSConfiguration(group, section);

                    group.Settings = section;

                }

                // No legal group in the file: a node without legal time, whose
                // legal group is switched off and is nobody's to list.
                if (configuration.NTS[NTSGroup.LegalId] is null)
                    this.LegalTime.Enabled = false;

            }

            #endregion

            #region The certificate store, before anything that chooses from it

            // What was handed in wins over what the file says, which is the
            // precedence a command line expects. Made here, before a node of a
            // particular kind reads its own sections, because those may name
            // certificates in it.
            //
            // A relative path is measured from the configuration file rather
            // than from wherever the process happens to have been started, and
            // that is not tidiness. The default is the bare name "certificates",
            // so measuring it from the current directory would put this node's
            // private keys wherever somebody typed "dotnet run" from - which,
            // for a published binary, is beside the executable in bin/, where
            // the next "dotnet clean" takes them with it. Accounts avoid that
            // by being resolved against the repository root before they are
            // handed over; certificates cannot be told to, because a store that
            // moved when the working directory changed would be a different
            // store. So the file that names it is what it is measured from, and
            // a caller that means somewhere else says so absolutely.
            //
            // What the program said of TLS and of the proxies in front, over
            // what the file said - see WWCPNode.HTTPS.cs - is settled first:
            // where the web interface is to show the store's TLS server
            // identity, the store keeps that kind, whatever kinds this kind of
            // node keeps otherwise. Asked for in the file, it has to be there to
            // be put in - on the Server identities page, or with
            // --import-certificate tlsServerIdentity=<file>.
            this.WebSwitches  = Web;
            this.WebSettings  = WebSettingsOf(Web, configuration.Web);

            this.SignInBrake  = new SignInBrake(this.TimeProvider) {
                                    MaxFailedPerMinute = configuration.SignIns?.MaxFailedPerMinute ?? SignInBrake.DefaultMaxFailedPerMinute
                                };

            StartLocalTime(configuration.LocalTime);

            var storeKinds    = CertificateKinds;

            if (this.WebSettings.TLS?.Certificate?.IsStore != false &&
                this.WebSettings.TLS is not null                     &&
                HTTPServer is null && ServerCertificateSelector is null &&
                CertificateKinds is not null                         &&
                !CertificateKinds.Contains(CertificateKind.TLSServerIdentity))
            {
                storeKinds = [ .. CertificateKinds, CertificateKind.TLSServerIdentity ];
            }

            this.Certificates = new CertificateStore(
                                    Beside(
                                        this.ConfigFile.Path,
                                        CertificatesPath
                                            ?? configuration.Certificates?.Directory
                                            ?? CertificatesConfiguration.DefaultDirectory
                                    ),
                                    this.Log,
                                    storeKinds,
                                    this.Kind.Name,
                                    CertificateUsages,
                                    // DNS over TLS is every node's ("dns.tls"): a kind that names its
                                    // listeners names its listener, "dns-tls", as well.
                                    CertificateListeners is null || CertificateListeners.Contains(DNSOverTLSListener, StringComparer.OrdinalIgnoreCase)
                                        ? CertificateListeners
                                        : [ .. CertificateListeners, DNSOverTLSListener ],
                                    CertificateRequestKinds,
                                    this.TimeProvider
                                );

            this.Certificates.Reload();
            this.Certificates.WarnAboutStoredKeys();

            // What every listener shows out of the store, looked at by the
            // node's clock once it is started.
            this.ListenerCertificates = new ListenerCertificates(this.Certificates, this.TimeProvider, this.Log);

            // A root that goes takes the connections that were believed
            // through it along - see WWCPNode.NameServerCertificates.cs.
            this.Certificates.OnChanged += NameServerRootsChanged;

            // An identity switched off is shown to no name server any more - and
            // those the file names are shown from here on, where the store is
            // read: see WWCPNode.NameServerClientCertificates.cs.
            this.Certificates.OnChanged += NameServerIdentitiesChanged;
            NameServerIdentitiesChanged();
            _ = ReconcileDNSSubscriptionsAsync();

            // And the meters read over a WebSocket - see WWCPNode.MeterRoots.cs.
            this.Certificates.OnChanged += MeterRootsChanged;

            // And every other connection over wss:// - see
            // WWCPNode.ConnectionRoots.cs.
            this.Certificates.OnChanged += ConnectionRootsChanged;

            #endregion

            #region The HTTP server, the accounts and the web interface

            var address          = HTTPHostname ?? IPv4Address.Localhost;
            var port             = HTTPPort     ?? DefaultHTTPPort;
            var product          = $"OpenChargingCloud {this.Kind.Product} v{this.Version}";

            this.OwnsHTTPServer  = HTTPServer is null;

            // A server that was handed in is somebody else's, and so is its TLS:
            // a certificate for it given here would be one it never shows.
            if (HTTPServer is not null && (ServerCertificateSelector is not null || ServerCertificateChainSelector is not null))
                throw new ArgumentException("A server that is handed in brings its own certificate, or none: give it to that server.",
                                            nameof(ServerCertificateSelector));

            if (ServerCertificateChainSelector is not null && ServerCertificateSelector is null)
                throw new ArgumentException("The certificates sent beside a server's own are sent beside it: there has to be one.",
                                            nameof(ServerCertificateChainSelector));

            var selector         = ServerCertificateSelector;
            var chainSelector    = ServerCertificateChainSelector;

            // How long a request's body may take to arrive is the server's to
            // know from its start, and one handed in was started by its owner.
            if (HTTPServer is not null && this.WebSettings.RequestBodyTimeout is not null)
                this.Log.Warning($"'{WebConfiguration.SectionName}.{WebConfiguration.RequestBodyTimeoutName}' is not used: the HTTP server was handed in, and how long a request's body may take to arrive is its owner's to say.",
                                 "config", "web");

            // TLS of this node's own making, where the file or a switch asks for
            // it - and only where nobody else brings TLS: a server handed in is
            // its owner's, and a kind of node that hands in a certificate of its
            // own - the meter's, from its own listener rules - meant that one.
            // Said rather than refused, as the trusted proxies are on accounts
            // that were handed in: the file is shared by programs that differ.
            if (this.WebSettings.TLS is not null)
            {

                if (HTTPServer is not null)
                    this.Log.Warning($"'{WebConfiguration.SectionName}.{WebTLSConfiguration.Name}' is not used: the HTTP server was handed in, and whether it speaks TLS, and with which certificate, is its owner's to say.",
                                     "config", "web", "tls");

                else if (ServerCertificateSelector is not null)
                    this.Log.Warning($"'{WebConfiguration.SectionName}.{WebTLSConfiguration.Name}' is not used: this {this.Kind.Name} shows a certificate of its own on its web interface.",
                                     "config", "web", "tls");

                else
                {

                    var webCertificate   = new WebServerCertificate(
                                               this.WebSettings.TLS.Certificate ?? WebCertificateSource.Store,
                                               this.Certificates,
                                               this.Log,
                                               this.Kind.Name,
                                               this.ListenerCertificates.For(WebServerCertificate.Listener, "the web interface")
                                           );

                    this.WebCertificate  = webCertificate;

                    // Both asked at every handshake, the chain first; with
                    // nothing to show they throw, which ends the connection -
                    // Hermod would go on without TLS where it is handed none.
                    chainSelector        = webCertificate.ChainFor;
                    selector             = (server, client) => webCertificate.ChainFor(server, client).Certificate;

                }

            }

            this.HTTPServer      = HTTPServer   ?? new HTTPServer(
                                                       IPAddress:                  address,
                                                       TCPPort:                    port,
                                                       HTTPServerName:             product,
                                                       ServerCertificateSelector:  selector,
                                                       DNSClient:                  dnsClient,
                                                       BodyReadTimeout:            this.WebSettings.RequestBodyTimeout ?? WebConfiguration.DefaultRequestBodyTimeout
                                                   );

            // Hermod asks this one first and falls back to the certificate on
            // its own, so a chain is sent whenever there is one to send.
            if (HTTPServer is null && chainSelector is not null)
                this.HTTPServer.ServerCertificateChainSelector = chainSelector;

            this.HTTPS           = this.HTTPServer.ServerCertificateSelector is not null;

            // A handshake that fails on this side said nothing anywhere.
            if (this.HTTPS && this.OwnsHTTPServer)
                SayWhyHandshakesFail(this.HTTPServer);

            // Who the client is, and whether its leg was HTTPS, where the file
            // or the command line names proxies whose word is believed.
            this.clientBehindProxies      = this.WebSettings.HasTrustedProxies
                                                ? new ClientBehindProxies(
                                                      this.WebSettings.TrustedProxies!,
                                                      this.WebSettings.Header ?? ClientAddressHeader.XForwardedFor
                                                  )
                                                : null;

            // HSTS wherever a browser may be reached over HTTPS: sent on the
            // answers that were, and on no others - see ReachedOverHTTPS().
            this.StrictTransportSecurity  = this.HTTPS || this.clientBehindProxies is not null
                                                ? (this.WebSettings.HSTS ?? HSTSConfiguration.Default).HeaderValue
                                                : null;

            var customHSTS                = FrontendSecurityHeaders?.StrictTransportSecurity;

            this.CommonSecurityHeaders    = customHSTS is { Length: > 0 }
                                                ? new SecurityHeaderOptions {
                                                      StrictTransportSecurity     = customHSTS,
                                                      StrictTransportSecurityFor  = FrontendSecurityHeaders!.StrictTransportSecurityFor
                                                  }
                                                : this.StrictTransportSecurity is String hstsHeader
                                                    ? new SecurityHeaderOptions {
                                                          StrictTransportSecurity     = hstsHeader,
                                                          StrictTransportSecurityFor  = ReachedOverHTTPS
                                                      }
                                                    : SecurityHeaderOptions.Default;

            this.ListensBeyondLoopback    = IsBeyondLoopback(this.HTTPServer.IPAddress);
            this.PlainHTTPWarning         = PlainHTTPWarningFor(this.HTTPServer.IPAddress, this.HTTPServer.TCPPort);

            // The port of plain HTTP that sends browsers to HTTPS, beside the
            // node's own and on the same address - where the node speaks TLS of
            // its own; where somebody else brings TLS, the warning above said
            // that the whole of "tls" is not used.
            if (this.WebCertificate is not null && this.WebSettings.TLS?.RedirectPort is IPPort redirectPort)
            {

                if (redirectPort == port)
                    throw new InvalidOperationException($"The redirect to HTTPS is to be on port {redirectPort}, which HTTPS is served on itself " +
                                                        $"('{WebConfiguration.SectionName}.{WebTLSConfiguration.Name}.redirectPort' in '{this.ConfigFile.Path}', or --redirect-port). " +
                                                         "Give the redirect a port of its own, or leave it out.");

                this.RedirectPort    = redirectPort;
                this.RedirectServer  = NewRedirectServer(address, redirectPort, port, product);

            }

            // The root unless somebody is putting several of these programs on
            // one server, where the first path segment is what tells them
            // apart. Everything below is relative to it, which is the whole
            // reason it is settled here and read rather than repeated.
            this.BasePath      = BasePath     ?? HTTPPath.Root;

            // "/api" below the base path, which is where the JSON API of every
            // one of these programs answers unless a caller puts it elsewhere.
            // The API itself is a node of a particular kind's to add there.
            this.HTTPRootPath  = HTTPRootPath ?? this.BasePath + DefaultAPIPath;

            RegisterCommonSecurityHeaders();

            this.HTTPPort        = port;

            // The SSH server listens where the web interface does: on the
            // loopback unless --any says every address, which is one decision
            // about who may reach this node and not two.
            this.listenAddress   = address;

            this.sshSettings     = SSH;

            ResolveSSH(SSH, configuration.SSH, port);

            this.WebInterfaceURL = URL.Parse($"{(this.HTTPS ? "https" : "http")}://{address}:{port}{this.BasePath.ToString().TrimEnd('/')}/");

            // From the server rather than from the web interface's URL: the API's
            // root path already carries the base path, and behind a URL that ends
            // in the base path it would be named twice.
            this.APIURL          = URL.Parse($"{(this.HTTPS ? "https" : "http")}://{address}:{port}/{this.HTTPRootPath.ToString().Trim('/')}/");

            // 1) The HTTPExt API at "/ext". First of the three, because it is
            //    the one with a database behind it: whatever it finds wrong
            //    with its files, it should say so before a port is opened and
            //    before anybody is let in against accounts that were not read.
            //
            //    Or the one that was handed in, which is how several of these
            //    programs come to have one sign-in between them: the groups
            //    each of them makes as it starts land in one set of accounts,
            //    and the names overlap on purpose - an account in
            //    "systemadmin" is an administrator of every one of them.
            this.OwnsExtAPI    = ExtAPI is null;

            // The accounts' file holds their password hashes, sessions and API
            // keys: made here rather than left to the HTTPExt API, so that it
            // is its owner's alone before the first line is written into it -
            // and taken back from everybody else where an older version left
            // it open. One handed in is its maker's business.
            if (this.OwnsExtAPI)
                OwnerOnly.Directory(this.AccountsPath, problem => this.Log.Warning(problem, this.Kind.Tag, "accounts", "security"));

            this.ExtAPI        = ExtAPI ?? new HTTPExtAPI(
                                     HTTPServer:             this.HTTPServer,
                                     RootPath:               this.BasePath + ExtAPIPath,
                                     HTTPServerName:         product,
                                     HTTPServiceName:        product,
                                     APIRobotEMailAddress:   EMailAddress.Parse($"OpenChargingCloud {this.Kind.Product} Robot <robot@charging.cloud>"),
                                     APIRobotGPGPassphrase:  "",

                                     // Nothing here sends mail. A node that
                                     // notifies by e-mail is told so by whoever
                                     // runs it, with a submission client of
                                     // their own; until then a mailer that
                                     // swallows what it is given is better than
                                     // one that quietly retries against a host
                                     // nobody configured.
                                     SMTPSubmissionClient:   new NullMailer(),
                                     DisableNotifications:   true,

                                     // The cookie has to reach "/api", and its
                                     // path would otherwise be the root path of
                                     // this API - "/ext" - so a browser signed
                                     // in at /ext/login would send nothing to
                                     // the API and look signed out everywhere
                                     // else.
                                     HTTPCookiePath:         "/",

                                     // A secure cookie is dropped by a browser
                                     // over plain HTTP, and a node on a
                                     // bench is reached over plain HTTP. Tied
                                     // to the TLS the server is actually using
                                     // rather than switched off: on a node
                                     // with a certificate it is on, and on one
                                     // without it stays off.
                                     UseSecureCookies:       this.HTTPS,

                                     // The shortest name a role of this node has,
                                     // because that is what a group identification has
                                     // to be allowed to be. Hermod's own floor is four
                                     // characters, and a charging station's "cpo" is
                                     // three - so the group is refused, by a returned
                                     // result rather than an exception, which is a
                                     // refusal nobody is obliged to notice, and the
                                     // role it carries can never be held by anybody.
                                     MinUserGroupIdLength:   (Byte) this.Roles.Min(role => role.Length),

                                     // The same for the one organization the
                                     // accounts are in: what a kind of node
                                     // calls it is what has to be allowed - a
                                     // PKI's "PKI" was refused at its first
                                     // start by a floor of four, and nobody
                                     // could sign in. Never above Hermod's own
                                     // floor, only below it where a kind needs.
                                     MinOrganizationIdLength:  (Byte) Math.Min(this.Kind.Organization.Length, HTTPExtAPI.DefaultMinOrganizationIdLength),

                                     LoggingPath:            AccountsPath,
                                     DatabaseFileName:       DefaultAccountsDatabaseFile,

                                     // Left on, and that is what makes the
                                     // directory above: switching it off skips
                                     // the CreateDirectory that the accounts
                                     // file is written into, and the first
                                     // account created would fail on a path
                                     // that was never made.
                                     DisableLogging:         false
                                 );

            //    Who the client of a request is, where the configuration file
            //    or the command line names reverse proxies in front of this
            //    node: the one header it names, believed from those proxies and
            //    nobody else. Asked by an API key bound to addresses and by the
            //    count of password guesses; without it, and on an API that was
            //    handed in - whose owner says it - the client is the TCP peer.
            //
            //    And whether the session cookie is a secure one, asked per
            //    request behind them: a browser's leg of HTTPS, as they say it,
            //    gets one, and a leg of plain HTTP one it keeps - see
            //    ReachedOverHTTPS().
            if (this.clientBehindProxies is not null)
            {
                if (this.OwnsExtAPI)
                {
                    this.ExtAPI.ClientAddressOf   = this.clientBehindProxies.AddressOf;
                    this.ExtAPI.SecureCookiesFor  = ReachedOverHTTPS;
                }
                else
                    this.Log.Warning($"'{WebConfiguration.SectionName}.trustedProxies' is not used for the accounts: their API was handed in, and who the client is, and whether its cookie is a secure one, is its owner's to say.", "config", "web");
            }

            //    And whatever at "/ext" is not a read, another site may not make
            //    a browser send: the HTTPExt API's routes read their bodies as
            //    JSON whatever they are said to be, so a form of "text/plain" on
            //    another site's page would reach them - see CrossSitePipeline.
            //    The same rule as the JSON API's; on an API that was handed in,
            //    its owner's to set.
            //    Nor may a read-only API key change anything there, whatever
            //    else is sent beside it - see ReadOnlyAPIKeyPipeline. The JSON
            //    API's rule as well.
            if (this.OwnsExtAPI)
            {

                this.HTTPServer.AddPipeline(
                    new CrossSitePipeline(
                        this.ExtAPI.RootPath,
                        ProxyHostOf,
                        this.CommonSecurityHeaders
                    )
                );

                this.HTTPServer.AddPipeline(
                    new ReadOnlyAPIKeyPipeline(
                        this.ExtAPI.RootPath,
                        this.ExtAPI,
                        request => this.Log.Warning(
                                       $"{request.HTTPMethod} {request.Path} was refused: the API key used is read-only.",
                                       "web", "auth"
                                   ),
                        this.CommonSecurityHeaders
                    )
                );

            }

            //    An account's command line history goes with the account, and
            //    one made starts without any - see WWCPNode.History.cs. On an
            //    API that was handed in as well: the histories are this node's.
            this.ExtAPI.OnUserAdded    += AnAccountWasAdded;
            this.ExtAPI.OnUserDeleted  += AnAccountWasDeleted;

            // 2) The web interface at "/": the files of the bundle, and the
            //    single-page-application stub for every other page URL, so
            //    that a reload on /logs and a bookmark to it both work. The
            //    JSON API between the two - below HTTPRootPath, and the more
            //    specific of the two - is added by the kind of node this is,
            //    before anybody starts it.
            this.Frontend      = Frontend ?? new NoWebInterface();

            if (this.Frontend.TryGet(IndexFile, out _))
            {

                this.WebInterface = AddHTTPAPIOf(this.HTTPServer, this.BasePath);

                this.WebInterfaceHandler = this.WebInterface.MapSinglePageApplication(
                    this.Frontend,
                    new SinglePageAppOptions {

                        // Hermod's strict defaults unless the kind says what
                        // its pages need on top - a map's tiles, say. With HSTS
                        // on every page and file that reached a browser over
                        // HTTPS, unless the kind says one of its own; the JSON
                        // API and pipeline refusals send the same policy via
                        // CommonSecurityHeaders.
                        SecurityHeaders = this.StrictTransportSecurity is String hsts &&
                                          (FrontendSecurityHeaders ?? SecurityHeaderOptions.Default).StrictTransportSecurity is null
                                              ? (FrontendSecurityHeaders ?? SecurityHeaderOptions.Default) with {
                                                    StrictTransportSecurity     = hsts,
                                                    StrictTransportSecurityFor  = ReachedOverHTTPS
                                                }
                                              : FrontendSecurityHeaders ?? SecurityHeaderOptions.Default,

                        // Three placeholders for where things are, and not
                        // one. The bundle reads
                        // where it is and where its API is out of <meta> tags
                        // rather than assuming "/" and "/api/v1", because
                        // under a base path both of those are wrong - and a
                        // single-page application that guesses its own base
                        // path is one that works until somebody mounts it
                        // somewhere. The node's version and not the
                        // constructor's argument of that name, which is null
                        // where a node was made without one: its stub said
                        // "v" and nothing after it. And the name the node goes
                        // by in everything it says, for the pages every kind
                        // shares to say it too - "the local controller has not
                        // been told about" - rather than one kind's name in all
                        // of them, or none.
                        IndexTransform = html => html.
                                                     Replace("{{ServerVersion}}", $"v{this.Version}",    StringComparison.Ordinal).
                                                     Replace("{{NodeName}}",      System.Net.WebUtility.HtmlEncode(this.Kind.Name), StringComparison.Ordinal).
                                                     Replace("{{BasePath}}",      BasePathText,          StringComparison.Ordinal).
                                                     Replace("{{APIBase}}",       $"{this.HTTPRootPath.ToString().TrimEnd('/')}/v1", StringComparison.Ordinal).
                                                     Replace("{{ExtBase}}",       this.ExtAPI.RootPath.ToString().TrimEnd('/'), StringComparison.Ordinal)

                    }
                );

                // Browsers ask for /favicon.ico whatever the page says, and a
                // bundle built by webpack carries an SVG. A literal route wins
                // over the catch-all, so this answers before the stub would -
                // and beats a 404 on every visit, which is a line in the log
                // and a broken icon in the tab. That it has no body, Hermod
                // says of every response without one.
                if (this.Frontend.TryGet(FaviconSVG, out _))
                    this.WebInterface.AddHandler(
                        HTTPPath.Parse("/favicon.ico"),
                        request => Task.FromResult(
                                       new HTTPResponse.Builder(request) {
                                           HTTPStatusCode  = HTTPStatusCode.TemporaryRedirect,
                                           Location        = Location.From(HTTPPath.Parse($"{BasePathText}/{FaviconSVG}")),
                                           CacheControl    = "public, max-age=3600"
                                       }.WithCommonSecurityHeaders(this.CommonSecurityHeaders).AsImmutable
                                   ),
                        HTTPMethod.GET
                    );

            }

            // A node that was handed nothing has no web interface, and that
            // is what it is; one that was handed a source with no bundle in
            // it was meant to have one, and that is a fault to say so about.
            else if (Frontend is null)
                this.Log.Info("No web interface: nothing was handed in to serve, so a browser gets nothing here.", "web");

            else
                this.Log.Error(
                    $"No web interface to serve ({this.Frontend.Description}): the JSON API answers, the browser gets nothing. " +
                    $"Build the bundle, or point the {this.Kind.Name} at a directory that has one.",
                    "web"
                );

            #region Every request, into the log

            this.HTTPServer.OnHTTPRequest  += (server, request, cancellationToken) => {

                // The event stream is one request that stays open for as long
                // as a browser has the page open; logging it would say nothing
                // and logging its response would say it at the wrong moment.
                // Who sent it as the trusted proxies in front say it, and the
                // proxy beside it - see ClientOf().
                if (!IsEventStream(request))
                    this.Log.Debug($"{request.HTTPMethod} {PathForTheLog(request.Path.ToString())} from {ClientOf(request)}", "http");

                SayWhatWasForwardedInVain(request);

                try
                {
                    BeforeAccountChange(request);
                }
                catch (Exception e)
                {
                    this.Log.Warning($"What a request was to change of an account could not be kept for the log: {e.Message}", "auth", "web");
                }

                return Task.CompletedTask;

            };

            // Only OnHTTPResponse, and not OnHTTPError beside it: Hermod raises
            // both for the same response, and one line per request is what a
            // log is for.
            this.HTTPServer.OnHTTPResponse += (server, request, response, cancellationToken) => {

                if (IsEventStream(request))
                    return Task.CompletedTask;

                var code = response.HTTPStatusCode.Code;

                this.Log.Log(
                    code >= 500 ? LogLevel.Error
                        // A 401 is how the web interface asks whether anybody
                        // is signed in, and the answer "nobody" is not a fault.
                        : code == 401 ? LogLevel.Debug
                        : code >= 400 ? LogLevel.Warning
                        : LogLevel.Debug,
                    $"{code} {response.HTTPStatusCode.Name} for {request.HTTPMethod} {PathForTheLog(request.Path.ToString())}",
                    "http"
                );

                // What was changed of an account on the web interface, as the
                // command line says what it changes - see WWCPNode.AccountLog.cs.
                try
                {
                    AfterAccountChange(request, response);
                }
                catch (Exception e)
                {
                    this.Log.Warning($"What a request changed of an account could not be said in the log: {e.Message}", "auth", "web");
                }

                return Task.CompletedTask;

            };

            #endregion

            #endregion

        }

        #endregion


        #region WebInterfacePage(Request)

        /// <summary>
        /// The application stub of the web interface, for a request a browser
        /// sends to the URL of an API of this node that has a page of its own:
        /// the page reads where it is from the URL, and asks the very same URL
        /// for its data, as JSON. 404 where there is no web interface.
        /// </summary>
        /// <param name="Request">An HTTP request preferring text/html.</param>
        public Task<HTTPResponse> WebInterfacePage(HTTPRequest Request)

            => WebInterfaceHandler?.HandleAsync(Request)

               ?? Task.FromResult(
                      new HTTPResponse.Builder(Request) {
                          HTTPStatusCode  = HTTPStatusCode.NotFound,
                          ContentType     = HTTPContentType.Text.PLAIN,
                          Content         = "This node has no web interface.".ToUTF8Bytes()
                      }.AsImmutable
                  );

        #endregion

        #region (private static) IsEventStream(Request)

        /// <summary>
        /// Whether this request is a browser hanging on the event stream.
        /// </summary>
        private static Boolean IsEventStream(HTTPRequest Request)
            => Request.Path.ToString().EndsWith("/events", StringComparison.Ordinal);

        #endregion


        #region (private) EnsureAccounts()

        /// <summary>
        /// Make the group of every role this node knows and, at a first start,
        /// the one account, which is put in <see cref="AdminRole"/>.
        /// </summary>
        /// <remarks>
        /// <para>
        /// The groups are made every start rather than only the first, because
        /// they are this node's vocabulary and not somebody's data: a group
        /// deleted by hand would otherwise leave a role that can never be held
        /// again, and the routes asking for it would refuse everybody with no
        /// way to put it right.
        /// </para>
        /// <para>
        /// The account is made only when there is none at all. Nobody can sign
        /// in to a web interface whose accounts are empty, and an
        /// unauthenticated setup page would be a door of its own - so the
        /// password is made up here and shown once, on the console, to whoever
        /// started the process. It is never written down: what the accounts
        /// hold is the hash the HTTPExt API makes of it.
        /// </para>
        /// <para>
        /// The membership edge is put on the group <em>before</em> the group is
        /// stored, so that both go to disk in one write. Adding it afterwards
        /// would leave a group that is right in memory and wrong in the file,
        /// and the next start would read the file.
        /// </para>
        /// </remarks>
        private async Task EnsureAccounts()
        {

            // Read what is on disk first. The HTTPExt API writes its accounts
            // as it goes but does not read them back when it is built, so a
            // node that skipped this would find no accounts at every start,
            // make a second root beside the first, and refuse the password its
            // owner already has.
            await ExtAPI.LoadDatabase();

            var firstStart  = !ExtAPI.Users.Any();

            IUser?  admin   = null;

            #region The one account, when there is none

            if (firstStart)
            {

                var password  = RandomNumberGenerator.GetString(PasswordCharacters, 24);
                var login     = DefaultAdminUser;

                // CreateUser rather than AddUser: the password is set from
                // inside the OnAdded callback, where the user already has its
                // API back-reference, and that is the only place the password
                // store can be reached. AddUser followed by ChangePassword
                // looks equivalent and writes the account without one - which
                // is an account nobody can sign in to, and nothing says so.
                var organization  = await ExtAPI.CreateOrganizationIfNotExists(
                                              Organization_Id.Parse(Kind.Organization),
                                              I18NString.Create(Languages.en, Kind.Organization)
                                          );

                if (organization is not Organization nodeOrganization)
                    throw new InvalidOperationException($"The organization of this {Kind.Name} could not be created, and an account outside one cannot sign in.");

                admin         = await ExtAPI.CreateUser(
                                          login,
                                          I18NString.Create(Languages.en, DefaultAdminUser.ToString()),
                                          SimpleEMailAddress.Parse($"{DefaultAdminUser}@localhost"),
                                          User2OrganizationEdgeLabel.IsAdmin,
                                          nodeOrganization,
                                          Password:                  password,

                                          // Nothing is sent and nobody is told:
                                          // a node has no mail server, no
                                          // second user to notify, and the one
                                          // account it makes is announced on the
                                          // console it was started from.
                                          SkipDefaultNotifications:  true,
                                          SkipNewUserEMail:          true,
                                          SkipNewUserNotifications:  true,

                                          // Without this nobody can sign in, and
                                          // nothing says why: the sign-in paths
                                          // require an accepted EULA and refuse a
                                          // correct password without one. There is
                                          // no agreement to show here - whoever
                                          // started the process owns the node -
                                          // so it is accepted at the moment the
                                          // account is made.
                                          AcceptedEULA:              TimeProvider.GetUtcNow().AddSeconds(-1),

                                          IsAuthenticated:           true
                                      );

                if (admin is null)
                    throw new InvalidOperationException($"The account of this {Kind.Name} could not be created, so nobody could sign in to it.");

                GeneratedPassword = password;

                Log.Notice($"No accounts were found, so '{DefaultAdminUser}' was made up and put in the {AdminRole} group.",
                           "web", "auth");

            }

            #endregion

            #region The group of every role

            foreach (var role in Roles)
            {

                var groupId = UserGroup_Id.Parse(role);

                if (ExtAPI.TryGetUserGroup(groupId, out _))
                    continue;

                var added = await ExtAPI.AddUserGroup(
                                      new UserGroup(
                                          groupId,
                                          I18NString.Create(Languages.en, role)
                                      )
                                  );

                // Looked at, and that is the point: this answers with a result
                // rather than throwing, so a group it declined to make would
                // otherwise leave a role nobody can ever hold - and every route
                // asking for it refusing everybody, with nothing anywhere to
                // say why. Better to stop before the port opens.
                if (added.Result != CommandResult.Success)
                    throw new InvalidOperationException(
                              $"The user group '{groupId}' of this {Kind.Name} could not be made: " +
                              $"{added.Description.FirstText()} A role without its group is a role nobody can hold."
                          );

            }

            #endregion

            #region The one account joins the one group that can fix the rest

            // Through AddUserToUserGroup, which writes a command of its own.
            // Putting the edge on the group object before storing it looks
            // equivalent and is not: what AddUserGroup writes is the group,
            // and a group's stored form does not carry its members - so the
            // membership was there until the next start and gone after it,
            // which is the worst shape a permission can have.
            if (admin is not null)
            {

                if (!ExtAPI.TryGetUser     (admin.Id,  out var storedAdmin) ||
                    !ExtAPI.TryGetUserGroup(AdminRole, out var adminGroup)  ||
                     storedAdmin is not User      user ||
                     adminGroup  is not UserGroup group)
                {
                    throw new InvalidOperationException(
                              $"The account of this {Kind.Name} could not be put in the {AdminRole} group, " +
                               "so the one account it has would be allowed to do nothing at all."
                          );
                }

                var joined = await ExtAPI.AddUserToUserGroup(
                                       user,
                                       User2UserGroupEdgeLabel.IsAdmin,
                                       group
                                   );

                // Looked at for the same reason as the group above: this
                // answers with a result too, and a membership it declined to
                // write leaves the one account able to do nothing at all -
                // with a password about to be printed that opens nothing.
                // A different result type from AddUserGroup's, and so a
                // different question: IsSuccess rather than Result.
                if (!joined.IsSuccess)
                    throw new InvalidOperationException(
                              $"The account '{DefaultAdminUser}' could not be put in the {AdminRole} group: " +
                              $"{joined.ErrorDescription?.FirstText()} It would be able to do nothing at all."
                          );

            }

            #endregion

            await OnAccountsReady();

        }

        #endregion

        #region (protected virtual) OnAccountsReady()

        /// <summary>
        /// What a node of a particular kind does with its accounts once they
        /// are read and the group of every role is made, before anybody can
        /// sign in: nothing, unless it overrides this.
        /// </summary>
        /// <remarks>
        /// For what a kind of node keeps about its accounts beyond the node's
        /// own - a role given another way before it was a node, say, which has
        /// to become a membership of that role's group before its owner signs in
        /// and finds every page refusing them. Asked at every start, after the
        /// first account is made where there was none, and before the port
        /// opens; a start it throws out of ends there.
        /// </remarks>
        protected virtual Task OnAccountsReady()
            => Task.CompletedTask;

        #endregion


        #region DNS

        #region OnDNSConfigurationChanged

        /// <summary>
        /// The name resolution of this node was changed, at the start excepted:
        /// what changed as the log line says it, and who or what changed it -
        /// see <see cref="ChangeOrigin"/> - or null where nobody said.
        /// </summary>
        /// <remarks>
        /// Told once per save, after the change is in effect and the
        /// reconfiguration lock is let go: a listener may read the
        /// configuration, and change it in turn. A save that changes nothing
        /// tells nothing. A pin learned on trust on first use is a change as
        /// well, by "tofu" - told from inside the handshake that learned it, so
        /// a listener that takes long holds up a name server's answer.
        /// </remarks>
        public event Action<IReadOnlyList<String>, String?>?  OnDNSConfigurationChanged;

        #endregion

        #region DNSConfigurationJSON()

        /// <summary>
        /// How this node resolves names, and the network interfaces of its
        /// machine Multicast DNS could use.
        /// </summary>
        public JObject DNSConfigurationJSON()

            => DNSConfigurationJSON(WithAvailableInterfaces: true);

        #endregion

        #region DNSConfigurationJSON(WithAvailableInterfaces)

        /// <summary>
        /// How this node resolves names.
        /// </summary>
        /// <param name="WithAvailableInterfaces">Whether to list the network interfaces of this machine Multicast DNS could use ("available" within "multicast"). The operating system is asked for them each time, which takes a tenth of a second and more on Windows: whoever reads this often and does not show them leaves them out.</param>
        public JObject DNSConfigurationJSON(Boolean WithAvailableInterfaces)

            => new (

                   new JProperty("enabled",           DNSEnabled),

                   // The servers this node would ask, which is not the same
                   // as the ones the client holds: switched off, it holds none.
                   //
                   // Each with its id and what it is held to in the keys the
                   // file writes them under, so that a page sending the list
                   // back sends both back with it - and, for reading, the same
                   // again as the NTS answer has it, what the node made of its
                   // certificate last, and what it was last believed with.
                   new JProperty("servers",           new JArray(
                       configuredDNSServers.Select((server, index) => {

                           var pins  = PinsOf(server);
                           var ssh   = NameServerSSHOf(server);
                           var ocpp  = NameServerOCPPOf(server);
                           var json  = DNSConfiguration.ServerJSON(server, pins, ssh, ocpp, DNSPushOf(server), DNSServerIds.ElementAtOrDefault(index), NameServerClientCertificateOf(server));

                           // Why it is not shown the client certificate it names.
                           if (NameServerClientCertificateProblemOf(server) is String notShown)
                               json.Add("certificateProblem", notShown);

                           // DNS Push for the names this node dials: what its last
                           // attempt came to, and how many subscriptions it holds
                           // there (DNSServerController.PushStatus and
                           // PushSubscriptions).
                           json.Add("pushStatus",         DNSPushStatusOf(server).ToString());
                           json.Add("pushSubscriptions",  DNSPushSubscriptionsAt(server));

                           // Over a connection of this node, what its last
                           // request came to - its OCPPStatus - and the
                           // connection it is asked over now.
                           if (ocpp is not null)
                           {
                               json.Add("ocppStatus",      NameServerOCPPStatusOf(server)?.ToString());
                               json.Add("ocppConnection",  ConnectionOfNameServer(ocpp)?.Id);
                           }

                           // Over SSH, what its last attempt came to, the host
                           // key it showed then, and the key the node signs in
                           // with there - which is made at this first need.
                           if (ssh is not null)
                           {

                               var state = NameServerSSHStateOf(server);

                               json.Add("sshStatus",           state?.Status.ToString());
                               json.Add("sshHostKey",          state?.HostKey);
                               json.Add("sshJudgement",        state?.ToJSON());
                               json.Add("sshClientPublicKey",  NameServerSSHClientPublicKeyOf(server));

                           }

                           json.Add("heldTo",     pins is { SaysAnything: true } ? pins.ToJSON() : null);
                           json.Add("judgement",  LastJudgementOf(server)?.ToJSON());
                           json.Add("known",      KnownServers.Get(CertificateUsages.DNS, NameOf(server)) is KnownServer known
                                                      ? new JObject(
                                                            new JProperty("certificate",  known.Certificate),
                                                            new JProperty("root",         known.Root),
                                                            new JProperty("since",        known.Since.ToString("o"))
                                                        )
                                                      : null);

                           return json;

                       })
                   )),

                   // Where they are from: the file, or whoever made this node -
                   // the operating system, for a client that looked for them -
                   // which a save of "servers": null goes back to.
                   new JProperty("serversFrom",       dnsServersFromTheFile ? "file" : "start"),

                   // The hosts this node keeps an SSH connection to, which a
                   // name server may share - and no other: what decides whether
                   // one can be given "connection": "shared".
                   new JProperty("sshPeers",          new JArray(NameServerSSHPeerHosts)),

                   // The OCPP connections this node dials, which a name server
                   // over OCPP may name - and no other.
                   new JProperty("ocppConnections",   new JArray(OCPPConnectionIds)),

                   new JProperty("settings",          new JObject(
                       new JProperty("queryTimeoutSeconds",  dnsClient.QueryTimeout.TotalSeconds),
                       new JProperty("recursionDesired",     dnsClient.RecursionDesired),
                       new JProperty("useCache",             dnsClient.UseCache),
                       new JProperty("dnssecOK",             dnsClient.DnssecOK),
                       new JProperty("followCNAMEs",         dnsClient.FollowCNAMEs),
                       new JProperty("maxCNAMEFollows",      dnsClient.MaxCNAMEFollows),
                       new JProperty("maxRetries",           dnsClient.MaxRetries),
                       new JProperty("encryptedOnly",        DNSEncryptedOnly),
                       new JProperty("serveStaleSeconds",    (UInt32) dnsClient.ServeStale.TotalSeconds),

                       // DNS Push for the names this node dials: those subscribed to
                       // besides, and within how long a target whose records were
                       // removed is left (white paper "DNS Push for OCPP", section 7.2).
                       new JProperty(DNSPushName.NamesKey,       new JArray(dnsPushNames.Select(name => name.ToString()))),
                       new JProperty(DNSPushName.MoveSpreadKey,  (UInt32) DNSPushMoveSpread.TotalSeconds)
                   )),

                   // The zones whose pushed changes are validated before a connection
                   // moves, the trust anchors of its own, and whether it can validate
                   // ("DNS Push in Operation", sections 4.7 and 6.2).
                   new JProperty(DNSSECConfiguration.Key, DNSSECJSON()),
                   new JProperty("dnssecStatus",      DNSSECStatus),

                   // Names under ".local", asked for by Multicast DNS.
                   new JProperty("multicast",         MulticastDNSJSON(WithAvailableInterfaces)),

                   // Whether it answers the DNS queries of the nodes below it
                   // over their OCPP connection, and from which zone.
                   new JProperty("ocppResolver",      dnsOCPPResolver.ToJSON()),

                   // Whether the logins it serves names to over SSH may subscribe to them.
                   new JProperty("push",              dnsPush.ToJSON()),

                   // Whether it serves DNS over TLS to the nodes below it, as the file
                   // says, and what is served now ("DNS Push for OCPP", section 7.5).
                   new JProperty(DNSOverTLSConfiguration.Key, dnsOverTLS.ToJSON()),
                   new JProperty("tlsStatus",         DNSOverTLSJSON()),

                   // The names this node holds subscriptions for now (DNS Push), its
                   // own and "pushNames" of "settings" together.
                   new JProperty("pushSubscribed",    new JArray(DNSSubscribedNames.Select(name => name.ToString()))),

                   // What was decided when the client was made and is not on
                   // offer here; shown so that the page does not read as if
                   // these were the only settings there are.
                   new JProperty("fixed",             new JObject(
                       new JProperty("udpPayloadSize",       dnsClient.UDPPayloadSize),
                       new JProperty("ednsOptions",          dnsClient.EDNSOptions.Count),
                       new JProperty("clientSubnet",         dnsClient.ClientSubnet is null
                                                                 ? null
                                                                 : $"{dnsClient.ClientSubnet.Address}/{dnsClient.ClientSubnet.SourcePrefixLength}"),
                       new JProperty("cacheCleanUpEvery",    dnsClient.DNSCache.CleanUpEvery.    ToString()),
                       new JProperty("negativeCacheTTL",     dnsClient.DNSCache.NegativeCacheTTL.ToString())
                   )),

                   new JProperty("limits",            new JObject(
                       new JProperty("maxServers",           DNSConfiguration.MaxServers),
                       new JProperty("maxQueryTimeout",      DNSConfiguration.MaxQueryTimeoutSeconds),
                       new JProperty("transports",           new JArray(DNSConfiguration.TransportNames)),
                       new JProperty("maxServeStale",        DNSConfiguration.MaxServeStaleSeconds),
                       new JProperty("recordTypes",          new JArray(commonRecordTypes.Select(recordType => recordType.ToString())))
                   )),

                   new JProperty("file",              ConfigFile.Path)

               );

        #endregion

        #region TryUpdateDNSConfiguration(JSON, out Error [, out NotSaved, Origin = null])

        /// <summary>
        /// Change how this node resolves names, at once and for everything
        /// that was handed its DNS client.
        /// </summary>
        /// <remarks>
        /// The request has the same shape as the "dns" section of the
        /// configuration file, on purpose: one vocabulary for the file and for
        /// the web interface means one parser, and nothing that is expressible
        /// in one and not in the other.
        ///
        /// What the request does not mention is not changed and not erased from
        /// the file - a page that only offers the checkboxes may send only the
        /// checkboxes without taking the name servers with it.
        /// </remarks>
        public Boolean TryUpdateDNSConfiguration(JObject                           JSON,
                                                 [NotNullWhen(false)] out String?  Error)

            => TryUpdateDNSConfiguration(JSON, out Error, out _);

        /// <summary>
        /// Change how this node resolves names - and say whether a refusal was
        /// the file's rather than the change's.
        /// </summary>
        /// <param name="JSON">What the page sent, in the shape of the "dns" section.</param>
        /// <param name="Error">Why nothing was changed.</param>
        /// <param name="NotSaved">True where the configuration file could not be read or written: nothing about the change was wrong, and nothing was changed.</param>
        /// <param name="Origin">Who or what makes the change - see <see cref="ChangeOrigin"/> - for the log line and <see cref="OnDNSConfigurationChanged"/>; null where nobody says.</param>
        public Boolean TryUpdateDNSConfiguration(JObject                           JSON,
                                                 [NotNullWhen(false)] out String?  Error,
                                                 out Boolean                       NotSaved,
                                                 String?                           Origin = null)

            => TryUpdateDNSConfiguration(_ => JSON, out Error, out NotSaved, Origin);

        #endregion

        #region TryUpdateDNSConfiguration(Change, out Error, out NotSaved, Origin = null)

        /// <summary>
        /// Change how this node resolves names, by a change made from the
        /// configuration as it is when nothing else can change it: reading it,
        /// changing it and writing it are one step.
        /// </summary>
        /// <remarks>
        /// <para>
        /// For whoever sends the whole list of name servers back, as a bridge to
        /// OCPP does: a list read first and written later loses a server added
        /// on the page in between, and what each server is held to protects the
        /// pins only. Given the configuration under the reconfiguration lock,
        /// the change can see whether it is still the one it was made for.
        /// </para>
        /// <para>
        /// The change is asked under that lock, so it must neither take long
        /// nor change this node itself; a change that would rather not be made
        /// after all says null, and nothing is changed.
        /// </para>
        /// </remarks>
        /// <param name="Change">The change, in the shape of the "dns" section, from the configuration as <see cref="DNSConfigurationJSON"/> says it; null for none.</param>
        /// <param name="Error">Why nothing was changed.</param>
        /// <param name="NotSaved">True where the configuration file could not be read or written: nothing about the change was wrong, and nothing was changed.</param>
        /// <param name="Origin">Who or what makes the change - see <see cref="ChangeOrigin"/> - for the log line and <see cref="OnDNSConfigurationChanged"/>; null where nobody says.</param>
        public Boolean TryUpdateDNSConfiguration(Func<JObject, JObject?>           Change,
                                                 [NotNullWhen(false)] out String?  Error,
                                                 out Boolean                       NotSaved,
                                                 String?                           Origin = null)
        {

            Error     = null;
            NotSaved  = false;

            IReadOnlyList<String> changed;

            // Under the same lock as every other change to this node:
            // writing a section is a read, a change and a write of one file,
            // and two browsers saving different sections at the same moment
            // would otherwise leave one of the two changes in neither.
            reconfigureLock.Wait();

            try
            {

                var json = Change(DNSConfigurationJSON());

                if (json is null)
                    return true;

                if (!DNSConfiguration.TryParse(json, out var sent, out Error))
                    return false;

                if (sent.Servers is { Count: 0 })
                {
                    Error = $"Without a name server this {Kind.Name} cannot reach anything. Switch name resolution off instead of emptying the list.";
                    return false;
                }

                if (!TryKeepEncryptedOnly(sent, out Error))
                    return false;

                // A server sent without "sshfpHostKeyPins" keeps those adopted
                // from SSHFP: a page or a tool that knows nothing of them does
                // not take them away.
                if (sent.Servers is not null && sent.SSH is not null && json["servers"] is JArray sentServers)
                    sent = sent with { SSH = KeepingAdoptedPins(dnsSSH, sent.Servers, sent.SSH, sentServers) };

                // And one sent without "push" and "pushPort" keeps whether this node
                // subscribes there.
                if (sent.Servers is not null && json["servers"] is JArray sentEntries)
                {

                    sent = sent with { PushAt = KeepingDNSPush(sent.Servers, sent.PushAt, sentEntries) };

                    // And without "certificateId", the client certificate it is shown.
                    if (!TryKeepClientCertificates(sent, sentEntries, out var clientCertificates, out Error))
                        return false;

                    sent = sent with { ClientCertificates = clientCertificates };

                }

                // What the page showed each server held to, where it says - see
                // ServerPins.TryAfterAPageSaved.
                if (!ServerPins.TryParseAsShown(json, DNSConfiguration.SectionName, out var asShown, out Error))
                    return false;

                // The one that trust on first use writes under, too: what a
                // server is held to now cannot change before the file is written.
                if (!TryPinsAfterAPageSaved(sent, asShown, out var configuration, out Error))
                    return false;

                // "dns.push" as the file will have it after the merge: a page that sends one of
                // its keys changes that key, and the others stay as they are - in the file and
                // in effect alike.
                if (configuration.Push is not null)
                {

                    if (!ConfigFile.TryPreviewSection(DNSConfiguration.SectionName, configuration.ToJSON(), configuration.RemovedKeys, out var section, out Error))
                    {
                        NotSaved = true;
                        return false;
                    }

                    if (section[DNSPushConfiguration.Key] is not JToken mergedPush ||
                        !DNSPushConfiguration.TryParse(mergedPush, out var push, out Error))
                    {
                        Error ??= "'dns.push' is lost on the way into the file.";
                        return false;
                    }

                    configuration = configuration with { Push = push };

                }

                // "dns.dnssec" alike: a page that sends the zones keeps the trust anchors.
                if (configuration.DNSSEC is not null)
                {

                    if (!ConfigFile.TryPreviewSection(DNSConfiguration.SectionName, configuration.ToJSON(), configuration.RemovedKeys, out var section, out Error))
                    {
                        NotSaved = true;
                        return false;
                    }

                    if (section[DNSSECConfiguration.Key] is not JToken mergedDNSSEC ||
                        !DNSSECConfiguration.TryParse(mergedDNSSEC, out var dnssec, out Error))
                    {
                        Error ??= "'dns.dnssec' is lost on the way into the file.";
                        return false;
                    }

                    configuration = configuration with { DNSSEC = dnssec };

                }

                // "dns.tls" alike: a page that sends whether a certificate is required keeps the
                // service on, and on its port.
                if (configuration.TLS is not null)
                {

                    if (!ConfigFile.TryPreviewSection(DNSConfiguration.SectionName, configuration.ToJSON(), configuration.RemovedKeys, out var section, out Error))
                    {
                        NotSaved = true;
                        return false;
                    }

                    if (section[DNSOverTLSConfiguration.Key] is not JToken mergedTLS ||
                        !DNSOverTLSConfiguration.TryParse(mergedTLS, out var tls, out Error))
                    {
                        Error ??= "'dns.tls' is lost on the way into the file.";
                        return false;
                    }

                    configuration = configuration with { TLS = tls };

                }

                // Everything this refuses is the file's: read, merged, written.
                if (!ConfigFile.TryMergeSection(DNSConfiguration.SectionName, configuration.ToJSON(), configuration.RemovedKeys, out Error))
                {
                    NotSaved = true;
                    return false;
                }

                changed = ApplyDNSConfiguration(configuration, Origin);

            }
            finally
            {
                reconfigureLock.Release();
            }

            if (changed.Count > 0)
                DNSConfigurationChanged(changed, Origin);

            return true;

        }

        #endregion

        #region (private) AskedDNSServers, WarnAboutClearText()

        /// <summary>
        /// The name servers the DNS client is given while name resolution is
        /// switched on: the configured ones, without those in clear text where
        /// only encrypted ones are asked.
        /// </summary>
        private IReadOnlyList<DNSServerConfig> AskedDNSServers

            => DNSEncryptedOnly
                   ? [.. configuredDNSServers.Where(server => DNSConfiguration.IsEncrypted(server.Transport))]
                   : configuredDNSServers;

        /// <summary>
        /// Warn where name servers in clear text are asked beside encrypted
        /// ones - all at once, so that whoever answers first on the path
        /// answers for all of them (Secure DNS paper, section 2.4) - and where
        /// only encrypted ones are asked and none is.
        /// </summary>
        private void WarnAboutClearText()
        {

            var inClearText = DNSConfiguration.InClearText(configuredDNSServers);

            if (DNSEncryptedOnly)
            {
                if (DNSEnabled && inClearText.Count > 0 && inClearText.Count == configuredDNSServers.Count)
                    Log.Warning($"DNS: only name servers reached over TLS or HTTPS are asked, and none of the {inClearText.Count} configured is, so this {Kind.Name} resolves no name.",
                                "dns", "config", "security");
            }

            else if (inClearText.Count > 0 && inClearText.Count < configuredDNSServers.Count)
                Log.Warning($"DNS: {String.Join(", ", inClearText)} {(inClearText.Count == 1 ? "is" : "are")} asked in clear text beside name servers reached over TLS or HTTPS, all at once, " +
                            "so whoever answers first on the path answers for all of them. 'encryptedOnly' asks the encrypted ones alone.",
                            "dns", "config", "security");

        }

        #endregion

        #region (private) TryKeepEncryptedOnly(Section, out Error)

        /// <summary>
        /// Whether a change of the "dns" section keeps to asking only encrypted
        /// name servers, where that is what this node does after it: no server
        /// in clear text comes that this node does not have already, and one
        /// server at least is asked.
        /// </summary>
        /// <remarks>
        /// <para>
        /// A server in clear text this node has already stays where it is, and
        /// is not asked: switching to encrypted servers alone is not refused
        /// for the servers it leaves behind. Its address, port or transport
        /// changed, it is a server this node does not have, as one removed and
        /// added again is. What it is waited for is not part of it.
        /// </para>
        /// <para>
        /// None asked is refused as an empty list is: the servers it was
        /// started with - the operating system's, asked over UDP - included.
        /// </para>
        /// </remarks>
        /// <param name="Section">The change.</param>
        /// <param name="Error">Why it cannot be made.</param>
        private Boolean TryKeepEncryptedOnly(DNSConfiguration                  Section,
                                             [NotNullWhen(false)] out String?  Error)
        {

            Error = null;

            if (!(Section.EncryptedOnly ?? DNSEncryptedOnly))
                return true;

            var servers = Section.RemovesServers
                              ? startDNSServers
                              : Section.Servers ?? configuredDNSServers;

            var come    = servers.Select((server, index) => (server, index)).
                                  Where (server => !DNSConfiguration.IsEncrypted(server.server.Transport) &&
                                                   !configuredDNSServers.Contains(server.server)).
                                  ToArray();

            if (come.Length > 0)
            {

                var (server, index) = come[0];

                Error = Section.RemovesServers
                            ? $"'dns.servers': the name servers this {Kind.Name} was started with are asked in clear text ({String.Join(", ", come.Select(clear => clear.server))}), and only encrypted ones are asked: switch 'dns.encryptedOnly' off in the same change."
                            : $"'dns.servers[{index}]' would be asked over {server.Transport}, in clear text, and only name servers reached over TLS or HTTPS are asked: give it one of those, or switch 'dns.encryptedOnly' off in the same change.";

                return false;

            }

            if (servers.Count > 0 && DNSConfiguration.InClearText(servers).Count == servers.Count)
            {
                Error = $"'dns.encryptedOnly': only name servers reached over TLS or HTTPS would be asked, and none of these is, so this {Kind.Name} could not resolve anything: give it one in the same change.";
                return false;
            }

            return true;

        }

        #endregion

        #region (private) DNSConfigurationChanged(Changes, Origin)

        /// <summary>
        /// Tell whatever listens that the name resolution was changed.
        /// </summary>
        /// <param name="Changes">What changed, as the log line says it.</param>
        /// <param name="Origin">Who or what changed it, or null.</param>
        private void DNSConfigurationChanged(IReadOnlyList<String>  Changes,
                                             String?                Origin)

            => Tell(OnDNSConfigurationChanged, listener => listener(Changes, Origin), "the name resolution changed", CertificateUsages.DNS);

        #endregion

        #region (private) ApplyDNSConfiguration(Configuration, Origin = null)

        /// <summary>
        /// Put a DNS section into effect. What it does not mention is left as
        /// it is.
        /// </summary>
        /// <param name="Configuration">The section.</param>
        /// <param name="Origin">Who or what made the change, for the log line; null at the start, and where nobody says.</param>
        /// <returns>What changed, as the log line says it - nothing where the section only repeated what was in effect.</returns>
        private IReadOnlyList<String> ApplyDNSConfiguration(DNSConfiguration  Configuration,
                                                            String?           Origin = null)
        {

            var changed = new List<String>();

            // "servers": null gives the servers back to whoever made this node,
            // held to nothing, as they were: a section without a list has no
            // pins.
            var servers         = Configuration.RemovesServers ? startDNSServers : Configuration.Servers;
            var wasIds          = DNSServerIds;
            var serversChanged  = false;

            // Compared with their timeouts. Two configurations of one server are
            // the same server without them, so that it is one key of a set
            // whatever it is waited for - and a timeout changed on a page was
            // written into the file and kept out of effect until the next start,
            // the page showing the old one in the answer to its own save.
            // And the same servers from another place are a change as well:
            // the file's taken away, or the ones it was started with written
            // into the file.
            if (servers is not null &&
               (!configuredDNSServers.Select(server => (server, server.QueryTimeout)).
                                      SequenceEqual(servers.Select(server => (server, server.QueryTimeout))) ||
                Configuration.RemovesServers == dnsServersFromTheFile))
            {
                configuredDNSServers = servers;
                serversChanged       = true;
                changed.Add(Configuration.RemovesServers
                                ? $"servers = {String.Join(", ", configuredDNSServers)}, the ones it was started with"
                                : $"servers = {String.Join(", ", configuredDNSServers)}");
            }

            if (servers is not null)
            {

                dnsServersFromTheFile = !Configuration.RemovesServers;

                // Their ids with them. Said where they differ, and only then,
                // as for a time server: an id is what a server is to a CSMS,
                // and one given anew is a server it loses and one it gains,
                // whatever the addresses say. A page writing down the ids it
                // was shown changes nothing about them.
                dnsServerIdsGiven  = Configuration.RemovesServers
                                         ? []
                                         : [.. servers.Select((_, index) => Configuration.ServerIds?.ElementAtOrDefault(index))];

                if (!wasIds.SequenceEqual(DNSServerIds))
                    changed.Add($"server ids = {String.Join(", ", DNSServerIds)}");

            }

            if (Configuration.Enabled.HasValue && DNSEnabled != Configuration.Enabled.Value)
            {
                DNSEnabled = Configuration.Enabled.Value;
                changed.Add(DNSEnabled ? "switched on" : "switched off");
            }

            // Before the client is given its servers: asking only encrypted
            // ones leaves those in clear text in the file, where switching it
            // off finds them again, and out of the client.
            var encryptedOnlyChanged = Configuration.EncryptedOnly.HasValue && DNSEncryptedOnly != Configuration.EncryptedOnly.Value;

            if (encryptedOnlyChanged)
            {

                DNSEncryptedOnly = Configuration.EncryptedOnly!.Value;

                var notAsked = DNSConfiguration.InClearText(configuredDNSServers);

                changed.Add(DNSEncryptedOnly && notAsked.Count > 0
                                ? $"encrypted only = True, not asking {String.Join(", ", notAsked)}"
                                : $"encrypted only = {DNSEncryptedOnly}");

            }

            // How those over SSH are asked comes with the list, and only with
            // it, as what a server is held to does - and before the client is
            // given its servers, which it asks by it.
            if (servers is not null)
                changed.AddRange(ApplyNameServersOverSSH(Configuration.RemovesServers ? null : Configuration.SSH, Origin));

            // And those over a connection of this node, by the connection they
            // name - as their list says it, and only with it.
            if (servers is not null)
                dnsOCPP = Configuration.RemovesServers
                              ? new Dictionary<DNSServerConfig, DNSOverOCPP>()
                              : Configuration.OCPP ?? new Dictionary<DNSServerConfig, DNSOverOCPP>();

            // And the client certificate those over TLS are shown.
            if (servers is not null)
                changed.AddRange(ApplyNameServerClientCertificates(Configuration.RemovesServers ? null : Configuration.ClientCertificates));

            // Always, not only when one of the three above changed: the client
            // must end up holding exactly the servers this node means it to
            // hold, and working that out from which halves changed is how the
            // two drift apart.
            GiveTheDNSClientItsServers();

            // What each server is held to comes with the list, and only with it.
            // A server whose pins changed lets go of its connection: the
            // certificate is only looked at when one is made, and a server held
            // to a fingerprint from now on must not go on being asked over a
            // connection nobody held it to anything in.
            if (servers is not null)
            {

                var wasPins  = dnsPins;
                var nowPins  = Configuration.Pins ?? new Dictionary<DNSServerConfig, ServerPins>();

                dnsPins      = nowPins;

                foreach (var server in wasPins.Keys.Union(nowPins.Keys).ToArray())
                {

                    var now = nowPins.GetValueOrDefault(server);

                    if ((wasPins.GetValueOrDefault(server) ?? ServerPins.None).SameAs(now))
                        continue;

                    dnsClient.CloseConnection(server);
                    judgements.TryRemove((CertificateUsages.DNS, NameOf(server).ToLowerInvariant()), out _);

                    changed.Add(now is { SaysAnything: true }
                                    ? $"{NameOf(server)} held to {now}"
                                    : $"{NameOf(server)} held to no fingerprint");

                }

            }

            if (Configuration.QueryTimeout.HasValue && dnsClient.QueryTimeout != Configuration.QueryTimeout.Value)
            {
                dnsClient.QueryTimeout = Configuration.QueryTimeout.Value;
                changed.Add($"query timeout = {dnsClient.QueryTimeout}");
            }

            if (Configuration.RecursionDesired.HasValue && dnsClient.RecursionDesired != Configuration.RecursionDesired)
            {
                dnsClient.RecursionDesired = Configuration.RecursionDesired;
                changed.Add($"recursion desired = {Configuration.RecursionDesired}");
            }

            // "Leave it to the server" is one of the three answers, and said
            // with the null that means "not said" everywhere else.
            if (Configuration.RemovesRecursionDesired && dnsClient.RecursionDesired is not null)
            {
                dnsClient.RecursionDesired = null;
                changed.Add("recursion desired left to the server");
            }

            if (Configuration.UseCache.HasValue && dnsClient.UseCache != Configuration.UseCache.Value)
            {
                dnsClient.UseCache = Configuration.UseCache.Value;
                changed.Add($"use cache = {dnsClient.UseCache}");
            }

            if (Configuration.DnssecOK.HasValue && dnsClient.DnssecOK != Configuration.DnssecOK.Value)
            {
                dnsClient.DnssecOK = Configuration.DnssecOK.Value;
                changed.Add($"DNSSEC OK = {dnsClient.DnssecOK}");
            }

            if (Configuration.FollowCNAMEs.HasValue && dnsClient.FollowCNAMEs != Configuration.FollowCNAMEs.Value)
            {
                dnsClient.FollowCNAMEs = Configuration.FollowCNAMEs.Value;
                changed.Add($"follow CNAMEs = {dnsClient.FollowCNAMEs}");
            }

            if (Configuration.MaxCNAMEFollows.HasValue && dnsClient.MaxCNAMEFollows != Configuration.MaxCNAMEFollows.Value)
            {
                dnsClient.MaxCNAMEFollows = Configuration.MaxCNAMEFollows.Value;
                changed.Add($"max CNAME follows = {dnsClient.MaxCNAMEFollows}");
            }

            if (Configuration.MaxRetries.HasValue && dnsClient.MaxRetries != Configuration.MaxRetries.Value)
            {
                dnsClient.MaxRetries = Configuration.MaxRetries.Value;
                changed.Add($"max retries = {dnsClient.MaxRetries}");
            }

            if (Configuration.ServeStale.HasValue && dnsClient.ServeStale != Configuration.ServeStale.Value)
            {
                dnsClient.ServeStale = Configuration.ServeStale.Value;
                changed.Add($"serve stale = {dnsClient.ServeStale.TotalSeconds} s");
            }

            // Names under ".local", which never go to the servers above.
            changed.AddRange(ApplyMulticastDNSConfiguration(Configuration.Multicast));

            // The resolver for the nodes below, over their OCPP connections.
            changed.AddRange(ApplyDNSOCPPResolver(Configuration.OCPPResolver));

            // DNS Push for the logins it serves names to over SSH.
            changed.AddRange(ApplyDNSPush(Configuration.Push));
            changed.AddRange(ApplyDNSOverTLS(Configuration.TLS));

            // And for the names this node dials itself.
            changed.AddRange(ApplyDNSSubscriptions(Configuration));

            // The zones whose pushed changes are validated before a connection moves.
            changed.AddRange(ApplyDNSSEC(Configuration.DNSSEC));

            if (changed.Count > 0)
                Log.Notice($"DNS configuration changed: {String.Join(", ", changed)}{ChangeOrigin.By(Origin)}.", "dns", "config");

            // Said where what is asked changed, at the start as well: a file
            // can say what a change is refused for.
            if (serversChanged || encryptedOnlyChanged)
                WarnAboutClearText();

            return changed;

        }

        #endregion

        #endregion

        #region NTS

        #region NTSConfigurationJSON([Group])

        /// <summary>
        /// Where this node gets its legal time from, and how the key exchange
        /// behind it is doing.
        /// </summary>
        public JObject NTSConfigurationJSON()

            => NTSConfigurationJSON(LegalTime);

        /// <summary>
        /// Where this node gets the time of a group from, and how the key
        /// exchange behind it is doing.
        /// </summary>
        /// <remarks>
        /// The group, and nothing about the single client the detailed test
        /// starts from. This answer used to carry that client's host, its
        /// cookie pool and its last key exchange as "server", "cookies" and
        /// "keyExchange" - which read as the node's time server and the
        /// cookies it synchronises with, and were neither: the group asks its
        /// servers with key exchanges of its own, one per server, and those
        /// are what each server's entry below reports.
        /// </remarks>
        /// <param name="Group">The group of time servers.</param>
        public JObject NTSConfigurationJSON(NTSGroup Group)
        {

            return new JObject(

                       // Which group, as the list of groups names it.
                       new JProperty("id",           Group.Id),
                       new JProperty("displayName",  Group.DisplayName is { } displayName ? NTSConfiguration.DisplayNameJSON(displayName) : null),
                       new JProperty("legal",        Group.IsLegal),

                       new JProperty("enabled",      Group.Enabled),

                       // What may be changed about the group and the test, as
                       // it is in effect. The quorum is the one this node
                       // was told; the group's own, below, can be lower when it
                       // has fewer servers switched on.
                       new JProperty("settings",     new JObject(
                           new JProperty("timeoutSeconds",             Group.Client?.Timeout?.TotalSeconds),
                           new JProperty("checkEverySeconds",          Group.CheckEvery.TotalSeconds),
                           new JProperty("minServers",                 Group.Quorum),
                           new JProperty("maxDeviationSeconds",        Group.Sources.MaxDeviation.TotalSeconds),
                           // What legal time rests on, which a page edits
                           // beside the servers: who the operator says stands
                           // behind them, and how close and how recent a check
                           // has to be.
                           new JProperty("legalTimeAuthority",         Group.Authority),
                           new JProperty("legalTimeToleranceSeconds",  Group.Tolerance.TotalSeconds),
                           new JProperty("legalTimeMaxAgeSeconds",     Group.MaxAge.TotalSeconds),
                           // How far off a check may find the clock before
                           // that is reported, or false where it is not.
                           new JProperty(NTSConfiguration.OffsetReportingThresholdKey,
                                         Group.OffsetReportingThreshold is { } threshold
                                             ? new JValue((Int64) threshold.TotalSeconds)
                                             : new JValue(false)),
                           // How many checks in a row may produce no time
                           // before that is written down, and before what
                           // rests on the group is limited.
                           new JProperty("errorLogging",               Group.ErrorLogging),
                           new JProperty("maxErrors",                  Group.MaxErrors),
                           // After how long without a round its servers are
                           // first sent a query whose answer is ignored, or
                           // false for never.
                           new JProperty(NTSConfiguration.PreflightKey,
                                         Group.Preflight is { } preflight
                                             ? new JValue((Int64) preflight.TotalSeconds)
                                             : new JValue(false))
                       )),

                       // How the count of those stands.
                       new JProperty("errors",       new JObject(
                           new JProperty("inARow",                     Group.ErrorsInARow),
                           new JProperty("limited",                    Group.IsLimited)
                       )),

                       // What any new client starts with, the group's and the
                       // test's alike.
                       new JProperty("policy",       new JObject(
                           new JProperty("targetCookieCount",             Group.Client?.CookiePoolPolicy.TargetCookieCount),
                           new JProperty("maxPlaceholders",               Group.Client?.CookiePoolPolicy.MaxPlaceholders),
                           new JProperty("renegotiateWhenExhausted",      Group.Client?.CookiePoolPolicy.RenegotiateWhenExhausted),
                           new JProperty("minimumRenegotiationInterval",  Group.Client?.CookiePoolPolicy.MinimumRenegotiationInterval.ToString())
                       )),

                       // What the group is actually doing, which is what
                       // synchronises this node's clock: each server's key
                       // exchange and the cookies left from it are what a
                       // synchronisation spends.
                       //
                       // Every server, in the order they were configured, the
                       // switched-off ones included: this is the list the page
                       // edits and sends back whole, and a server missing from it
                       // because it was switched off would be deleted by the next
                       // save of anything else.
                       new JProperty("timeSources",  new JArray(
                           Group.Sources.Sources.Select((source, index) => {

                               var held = timeEngine.KeyExchanges.TryGetValue(source.Hostname, out var state) ? state : null;

                               return new JObject(
                                          // What names it beside its host name,
                                          // which the page sends back with it so
                                          // that it stays the same; see
                                          // NTSServerConfiguration.IdsOf.
                                          new JProperty("id",             Group.ServerIds.ElementAtOrDefault(index)),
                                          new JProperty("hostname",       source.Hostname.ToString()),
                                          new JProperty("priority",       source.Priority),
                                          new JProperty("ntsKEPort",      source.NTSKEPort.ToUInt16()),
                                          new JProperty("ntpPort",        source.NTPPort.  ToUInt16()),
                                          new JProperty("enabled",        source.Enabled),
                                          // The one AEAD algorithm its own entry
                                          // offers, or null where the server
                                          // chooses - what the page sends back;
                                          // what was agreed on is aeadAlgorithm.
                                          new JProperty("aead",           Group.Settings?.Servers?.ElementAtOrDefault(index)?.AEAD is { } aead
                                                                              ? NTSServerConfiguration.AEADNameOf(aead)
                                                                              : null),
                                          // When its key exchange is made again,
                                          // as its own entry sets it, or null
                                          // where it leaves it to the defaults -
                                          // what the page sends back; when the
                                          // next one is due is nextExchange.
                                          new JProperty("minRefreshSeconds", Group.Settings?.Servers?.ElementAtOrDefault(index)?.MinRefresh?.TotalSeconds),
                                          new JProperty("maxRefreshSeconds", Group.Settings?.Servers?.ElementAtOrDefault(index)?.MaxRefresh?.TotalSeconds),
                                          // How the offsets measured with it are
                                          // corrected, as its own entry says, or
                                          // null where it says nothing.
                                          new JProperty("delayAsymmetryMs",  Group.Settings?.Servers?.ElementAtOrDefault(index)?.DelayAsymmetry?.TotalMilliseconds),
                                          new JProperty("delayVarAsymmetry", Group.Settings?.Servers?.ElementAtOrDefault(index)?.DelayVarAsymmetry),
                                          // The key exchange server its own entry
                                          // names, or null where it is the server.
                                          new JProperty("ntsKEHostname",  Group.Settings?.Servers?.ElementAtOrDefault(index)?.NTSKEHostname?.ToString()),
                                          // Whether its own entry asks for signed responses.
                                          new JProperty("signedResponses", Group.Settings?.Servers?.ElementAtOrDefault(index)?.SignedResponses ?? false),
                                          // Whether its own entry has the validity of its
                                          // certificate wait for a time found.
                                          new JProperty("noCertTimeCheckAfterReboot", Group.Settings?.Servers?.ElementAtOrDefault(index)?.NoCertTimeCheckAfterReboot ?? false),
                                          // The versions of NTP its own entry asks it in,
                                          // or null for NTPv4 alone - what the page sends
                                          // back; what it is asked in now is ntpVersion.
                                          new JProperty("versions",       Group.Settings?.Servers?.ElementAtOrDefault(index)?.Versions is { } versions
                                                                              ? new JArray(versions.Select(NTSServerConfiguration.VersionNameOf))
                                                                              : null),
                                          // How its own entry has its key exchange go
                                          // over SSH, or null for TLS; and the host key
                                          // the server showed last, and what it came to.
                                          new JProperty("ssh",            Group.Settings?.Servers?.ElementAtOrDefault(index)?.SSH?.ToJSON()),
                                          // Its mode, as the first entry naming it says:
                                          // NTS, NTSSSH, NTPTLS, NTPSSH or NTP - see
                                          // TimeServerModes.
                                          new JProperty("mode",           TimeServerModes.NameOf(source.Protection, source.ConnectOverSSH is not null || Group.Settings?.Servers?.ElementAtOrDefault(index)?.SSH is not null)),
                                          new JProperty("sshHostKey",     HostKeyJudgementOf(source.Hostname)?.Shown ?? held?.SSHHostKey),
                                          new JProperty("hostKeyJudgement", HostKeyJudgementOf(source.Hostname)?.ToJSON()),
                                          new JProperty("cookies",        held?.RemainingCookies),
                                          new JProperty("lastExchange",   held?.LastRefreshed.ToString("o")),
                                          new JProperty("nextExchange",   held?.RefreshAt?.ToString("o")),
                                          new JProperty("aeadAlgorithm",  held?.NTSKEResponse?.AEADAlgorithm.ToString()),
                                          // The version of NTP it is asked in: with NTS
                                          // after its last key exchange, the first of its
                                          // versions the server agreed to, "v5" or "v4" -
                                          // or null before a key exchange; without NTS the
                                          // version of its last answer, or null before one.
                                          new JProperty("ntpVersion",     source.Protection != NTPProtection.NTS
                                                                              ? timeEngine.AnsweredNTPVersionOf(source.Hostname) is Byte answered
                                                                                    ? NTSServerConfiguration.VersionNameOf(answered)
                                                                                    : null
                                                                              : held?.NTSKEResponse is not null ? NTSServerConfiguration.VersionNameOf(held.NTPVersion) : null),
                                          new JProperty("rootCA",         RootCAJSON(held?.NTSKEResponse?.TLSInfo)),
                                          // The certificate the last key exchange
                                          // showed, which is what a pin is written
                                          // down from; what the server is held to;
                                          // and what this node made of it.
                                          new JProperty("certificate",    held?.NTSKEResponse?.TLSInfo?.ServerCertificate is System.Security.Cryptography.X509Certificates.X509Certificate2 shown
                                                                              ? CertificateEntry.ThumbprintOf(shown)
                                                                              : null),
                                          new JProperty("heldTo",         PinsOf(source.Hostname)?.Pins is { SaysAnything: true } pins
                                                                              ? pins.ToJSON()
                                                                              : null),
                                          new JProperty("judgement",      LastJudgementOf(source.Hostname)?.ToJSON()),
                                          // What it was last believed with, which
                                          // is what a change is noticed against,
                                          // pinned or not.
                                          new JProperty("known",          KnownServers.Get(CertificateUsages.NTS, source.Hostname.Trimmed) is KnownServer known
                                                                              ? new JObject(
                                                                                    new JProperty("certificate",  known.Certificate),
                                                                                    new JProperty("root",         known.Root),
                                                                                    new JProperty("since",        known.Since.ToString("o"))
                                                                                )
                                                                              : null),
                                          // Over SSH on a connection of its own,
                                          // the host key it was last believed with,
                                          // remembered as "ssh://host:port", and
                                          // since when - beside "known", which stays
                                          // the certificate of TLS a page offers as a
                                          // pin; null over TLS, and on the connection
                                          // to an SSH peer, whose host key is the
                                          // peer's.
                                          new JProperty("sshKnown",       Group.Settings?.Servers?.ElementAtOrDefault(index)?.SSH is { IsShared: false } ownSSH &&
                                                                          KnownServers.Get(CertificateUsages.NTS, SSHNameOf(source.Hostname, ownSSH)) is KnownServer knownHostKey
                                                                              ? new JObject(
                                                                                    new JProperty("hostKey",      knownHostKey.Certificate),
                                                                                    new JProperty("since",        knownHostKey.Since.ToString("o"))
                                                                                )
                                                                              : null)
                                      );

                           })
                       )),
                       new JProperty("group",        new JObject(
                           new JProperty("name",                 Group.Sources.Name),
                           new JProperty("minServers",           Group.Sources.MinServers),
                           new JProperty("maxDeviationSeconds",  Group.Sources.MaxDeviation.TotalSeconds)
                       )),
                       new JProperty("lastSync",     Group.LastSync),

                       new JProperty("limits",       new JObject(
                           new JProperty("maxTimeout",         NTSConfiguration.MaxTimeoutSeconds),
                           new JProperty("minCheckEvery",      NTSConfiguration.MinCheckEverySeconds),
                           new JProperty("maxCheckEvery",      NTSConfiguration.MaxCheckEverySeconds),
                           new JProperty("minDeviation",       NTSConfiguration.MinDeviationSeconds),
                           new JProperty("maxDeviation",       NTSConfiguration.MaxDeviationSeconds),
                           new JProperty("minTolerance",       NTSConfiguration.MinToleranceSeconds),
                           new JProperty("maxTolerance",       NTSConfiguration.MaxToleranceSeconds),
                           new JProperty("minMaxAge",          NTSConfiguration.MinMaxAgeSeconds),
                           new JProperty("maxMaxAge",          NTSConfiguration.MaxMaxAgeSeconds),
                           new JProperty("maxAuthorityLength", NTSConfiguration.MaxAuthorityLength),
                           new JProperty("minOffsetReportingThreshold", NTSConfiguration.MinOffsetReportingThresholdSeconds),
                           new JProperty("maxOffsetReportingThreshold", NTSConfiguration.MaxOffsetReportingThresholdSeconds),
                           new JProperty("minErrorCount",      NTSConfiguration.MinErrorCount),
                           new JProperty("maxErrorCount",      NTSConfiguration.MaxErrorCount),
                           new JProperty("defaultNTSKEPort",   NTSClient.DefaultNTSKE_Port.ToUInt16()),
                           new JProperty("defaultNTPPort",     NTSClient.DefaultNTP_Port.  ToUInt16()),
                           // What a server may be held to offer, and what it
                           // is offered where its entry names none, in order.
                           new JProperty("aeadAlgorithms",     new JArray(NTSServerConfiguration.AEADAlgorithmsOffered.Select(NTSServerConfiguration.AEADNameOf))),
                           // When a server's key exchange may be made again, and
                           // when it is where its entry says nothing.
                           new JProperty("minRefresh",         NTSServerConfiguration.MinRefreshSeconds),
                           new JProperty("maxRefresh",         NTSServerConfiguration.MaxRefreshSeconds),
                           new JProperty("defaultMinRefresh",  NTSServerConfiguration.DefaultMinRefresh.TotalSeconds),
                           new JProperty("defaultMaxRefresh",  NTSServerConfiguration.DefaultMaxRefresh.TotalSeconds),
                           // How far either way the offsets of a server may be
                           // corrected, and its hold-ups put on one way.
                           new JProperty("maxDelayAsymmetryMs",   NTSServerConfiguration.MaxDelayAsymmetryMs),
                           new JProperty("maxDelayVarAsymmetry",  NTSServerConfiguration.MaxDelayVarAsymmetry)
                       )),

                       new JProperty("file",         ConfigFile.Path)

                   );

        }

        #endregion

        #region TryUpdateNTSConfiguration([Group,] JSON, out Error [, out NotSaved])

        /// <summary>
        /// Change where this node reads its legal time.
        /// </summary>
        /// <remarks>
        /// Pointing the node at another server replaces the client rather
        /// than reconfiguring it: the cookies and the keys an NTS client holds
        /// were issued by the host it was made for, and carrying them to a
        /// different one would at best fail and at worst send one server the
        /// key material of another.
        /// </remarks>
        public Boolean TryUpdateNTSConfiguration(JObject                           JSON,
                                                 [NotNullWhen(false)] out String?  Error)

            => TryUpdateNTSConfiguration(LegalTime, JSON, out Error, out _);

        /// <summary>
        /// Change where this node reads its legal time - and say whether a
        /// refusal was the file's rather than the change's.
        /// </summary>
        /// <param name="JSON">What the page sent, in the shape of a group of the "nts" section.</param>
        /// <param name="Error">Why nothing was changed.</param>
        /// <param name="NotSaved">True where the configuration file could not be read or written: nothing about the change was wrong, and nothing was changed.</param>
        public Boolean TryUpdateNTSConfiguration(JObject                           JSON,
                                                 [NotNullWhen(false)] out String?  Error,
                                                 out Boolean                       NotSaved)

            => TryUpdateNTSConfiguration(LegalTime, JSON, out Error, out NotSaved);

        /// <summary>
        /// Change where this node reads the time of a group - and say whether a
        /// refusal was the file's rather than the change's.
        /// </summary>
        /// <remarks>
        /// Written into the group's place in the file, "nts.groups.&lt;id&gt;" - see
        /// <see cref="NTSSection.WithGroup"/>.
        /// </remarks>
        /// <param name="Group">The group.</param>
        /// <param name="JSON">What the page sent, in the shape of a group of the "nts" section.</param>
        /// <param name="Error">Why nothing was changed.</param>
        /// <param name="NotSaved">True where the configuration file could not be read or written: nothing about the change was wrong, and nothing was changed.</param>
        /// <param name="Origin">Who or what makes the change - see <see cref="ChangeOrigin"/> - for the log line and <see cref="OnNTSGroupChanged"/>; null where nobody says.</param>
        public Boolean TryUpdateNTSConfiguration(NTSGroup                          Group,
                                                 JObject                           JSON,
                                                 [NotNullWhen(false)] out String?  Error,
                                                 out Boolean                       NotSaved,
                                                 String?                           Origin = null)

            => TryUpdateNTSConfigurations([ (Group, JSON) ], out Error, out _, out NotSaved, Origin);

        #endregion

        #region TryUpdateNTSConfigurations(Changes | Change, out Error, out Refused, out NotSaved, Origin = null)

        /// <summary>
        /// Change several groups at once, all or none of them: one read of the
        /// file, one check of the section as the next start will read it, one
        /// write - and only then put into effect, group by group.
        /// </summary>
        /// <remarks>
        /// <para>
        /// What a CSMS setting variables of several groups in one request
        /// needs, where a change of one group that is taken and of another
        /// that is refused would leave the station in a state nobody asked for.
        /// Each group's part is what a page sends for that group, and is
        /// checked as a page's save is; one refused refuses all of them, and
        /// says which group was the reason.
        /// </para>
        /// <para>
        /// A group named twice is refused rather than merged: which of the two
        /// would win is not for this node to guess.
        /// </para>
        /// <para>
        /// Each group changed is written down in a log line of its own, and
        /// told through <see cref="OnNTSGroupChanged"/> - after the
        /// reconfiguration lock is let go, so that whatever listens may ask
        /// the node, and change it, in turn.
        /// </para>
        /// </remarks>
        /// <param name="Changes">Every group to change, with what to change in it, in the shape of a group of the "nts" section.</param>
        /// <param name="Error">Why nothing was changed.</param>
        /// <param name="Refused">The group whose part was the reason, or null where it was the file, or the groups together.</param>
        /// <param name="NotSaved">True where the configuration file could not be read or written: nothing about the change was wrong, and nothing was changed.</param>
        /// <param name="Origin">Who or what makes the change - see <see cref="ChangeOrigin"/> - for the log lines and <see cref="OnNTSGroupChanged"/>; null where nobody says.</param>
        public Boolean TryUpdateNTSConfigurations(IEnumerable<(NTSGroup Group, JObject JSON)>  Changes,
                                                  [NotNullWhen(false)] out String?             Error,
                                                  out NTSGroup?                                Refused,
                                                  out Boolean                                  NotSaved,
                                                  String?                                      Origin = null)

            => TryUpdateNTSConfigurations(_ => Changes, out Error, out Refused, out NotSaved, Origin);

        /// <summary>
        /// Change several groups at once, all or none of them, by a change made
        /// from the groups as they are while nothing else can change them.
        /// </summary>
        /// <remarks>
        /// What a change needs that sends a list of servers back whole: made
        /// from a list read before, it would write away a server a page added
        /// in between. The change is asked for its parts under the
        /// reconfiguration lock, where it can read each group - its
        /// <see cref="NTSConfigurationJSON(NTSGroup)"/>, its server ids - as
        /// it will be changed, and say no change by returning null. Everything
        /// else is as above.
        /// </remarks>
        /// <param name="Change">The change: from the groups as they are, every group to change with what to change in it, in the shape of a group of the "nts" section; null for none.</param>
        /// <param name="Error">Why nothing was changed.</param>
        /// <param name="Refused">The group whose part was the reason, or null where it was the file, or the groups together.</param>
        /// <param name="NotSaved">True where the configuration file could not be read or written: nothing about the change was wrong, and nothing was changed.</param>
        /// <param name="Origin">Who or what makes the change - see <see cref="ChangeOrigin"/> - for the log lines and <see cref="OnNTSGroupChanged"/>; null where nobody says.</param>
        public Boolean TryUpdateNTSConfigurations(Func<IReadOnlyList<NTSGroup>, IEnumerable<(NTSGroup Group, JObject JSON)>?>  Change,
                                                  [NotNullWhen(false)] out String?                                             Error,
                                                  out NTSGroup?                                                                Refused,
                                                  out Boolean                                                                  NotSaved,
                                                  String?                                                                      Origin = null)
        {

            Error     = null;
            Refused   = null;
            NotSaved  = false;

            var applied = new List<(NTSGroup Group, IReadOnlyList<String> Changes)>();

            reconfigureLock.Wait();

            try
            {

                var sent  = new List<(NTSGroup Group, NTSConfiguration Configuration, IReadOnlyDictionary<Int32, ServerPins?> AsShown, String Path)>();

                foreach (var (group, json) in Change(ntsGroups) ?? [])
                {

                    var path = NTSSection.PathOf(group.Id);

                    if (sent.Any(other => other.Group == group))
                    {
                        Error    = $"'{path}' is changed twice at once: say everything about a group in one part.";
                        Refused  = group;
                        return false;
                    }

                    if (!NTSConfiguration.TryParse(json, out var configuration, out Error, path))
                    {
                        Refused = group;
                        return false;
                    }

                    // A server sent without "sshfpHostKeyPins" keeps those adopted
                    // from SSHFP: a page or a tool that knows nothing of them does
                    // not take them away.
                    if (configuration.Servers is not null && json["servers"] is JArray sentServers)
                        configuration = configuration with {
                                            Servers = [ .. configuration.Servers.Select((server, index) =>
                                                            server.SSH is NTSServerSSH ssh
                                                                ? server with {
                                                                      SSH = KeepingAdoptedPins(group.Settings?.Servers?.FirstOrDefault(was => was.Hostname.Equals(server.Hostname))?.SSH,
                                                                                               ssh,
                                                                                               (sentServers.ElementAtOrDefault(index) as JObject)?["ssh"] as JObject)
                                                                  }
                                                                : server) ]
                                        };

                    // What the page showed each server held to, where it says - see
                    // ServerPins.TryAfterAPageSaved.
                    if (!ServerPins.TryParseAsShown(json, path, out var asShown, out Error))
                    {
                        Refused = group;
                        return false;
                    }

                    sent.Add((group, configuration, asShown, path));

                }

                // Nothing to change is nothing to write: not even the section a
                // file without one would be given.
                if (sent.Count == 0)
                    return true;

                var saved = new List<(NTSGroup Group, NTSConfiguration Configuration)>();

                foreach (var (group, configuration, asShown, path) in sent)
                {

                    Refused = group;

                    // Inside the lock, where a removal cannot come in between: a
                    // group taken away while this save waited for the lock would
                    // otherwise be written back into the file, switched on at the
                    // next start.
                    if (!ntsGroups.Contains(group))
                    {
                        Error = $"This {Kind.Name} has no NTS group '{group.Id}'.";
                        return false;
                    }

                    // First, and inside the lock: what a server is held to now is
                    // what trust on first use writes under it.
                    if (!TryPinsAfterAPageSaved(configuration, asShown, path, out var pinned, out Error))
                        return false;

                    // Before the file, so that what is refused is not written
                    // down either - and inside the lock, because the servers a
                    // quorum on its own is checked against are the ones in effect.
                    if (!TryCheckNTSQuorum(group, pinned, out Error))
                        return false;

                    saved.Add((group, pinned));

                }

                // The file's refusals are about the section as a whole: one
                // group's only where there is one.
                Refused = saved.Count == 1 ? saved[0].Group : null;

                if (!TryWriteNTSSection(section => saved.Aggregate(NTSSection.Grouped(section),
                                                                   (written, part) => NTSSection.WithGroup(written,
                                                                                                           part.Group.Id,
                                                                                                           part.Configuration.ToJSON(),
                                                                                                           part.Configuration.RemovedKeys)),
                                        out Error,
                                        out NotSaved))
                {
                    return false;
                }

                Refused = null;

                foreach (var (group, configuration) in saved)
                    applied.Add((group, ApplyNTSConfiguration(group, configuration, Origin)));

            }
            finally
            {
                reconfigureLock.Release();
            }

            foreach (var (group, changes) in applied.Where(group => group.Changes.Count > 0))
                NTSGroupChanged(group, changes, Origin);

            return true;

        }

        #endregion

        #region (private) TryWriteNTSGroup(Id, Update, out Error, out NotSaved)

        /// <summary>
        /// Write a part of a group into the configuration file, as the next
        /// start will read it - or say why not.
        /// </summary>
        /// <remarks>
        /// The whole section as the next start will read it is checked before
        /// anything is written. Each half can be fine and the two together not:
        /// the quorum the file holds and a list saved now that is shorter than
        /// it would be a section the next start refuses, and a node that does
        /// not start because of a save that was accepted.
        /// </remarks>
        /// <param name="Id">The group.</param>
        /// <param name="Update">What to write into it.</param>
        /// <param name="Error">Why nothing was written.</param>
        /// <param name="NotSaved">True where the file could not be read or written.</param>
        private Boolean TryWriteNTSGroup(String                            Id,
                                         NTSConfiguration                  Update,
                                         [NotNullWhen(false)] out String?  Error,
                                         out Boolean                       NotSaved)

            => TryWriteNTSSection(section => NTSSection.WithGroup(section, Id, Update.ToJSON(), Update.RemovedKeys),
                                  out Error,
                                  out NotSaved);

        #endregion

        #region (private) TryWriteNTSSection(Change, out Error, out NotSaved)

        /// <summary>
        /// Write the "nts" section as a change makes it of what the file says
        /// now, checked as the next start will read it - or say why not.
        /// </summary>
        /// <param name="Change">What the section becomes, from what it is - null where the file has none.</param>
        /// <param name="Error">Why nothing was written.</param>
        /// <param name="NotSaved">True where the file could not be read or written.</param>
        private Boolean TryWriteNTSSection(Func<JObject?, JObject>           Change,
                                           [NotNullWhen(false)] out String?  Error,
                                           out Boolean                       NotSaved)
        {

            NotSaved = true;

            if (!ConfigFile.TryLoadDocument(out var document, out Error))
                return false;

            var section = document[NTSConfiguration.SectionName];

            if (section is not null && section.Type != JTokenType.Null && section is not JObject)
            {
                Error = $"'{NTSConfiguration.SectionName}' in '{ConfigFile.Path}' must be a JSON object.";
                return false;
            }

            var written = Change(section as JObject);

            if (!NTSSection.TryParse(written, out _, out var problem))
            {
                NotSaved  = false;
                Error     = $"{problem} Nothing was changed.";
                return false;
            }

            // Into the document it was made from, and not through
            // TryReplaceSection, which reads the file again: the section was
            // made from this read, and laid into a later one it would write
            // back what this one said, over whatever was saved into it by hand
            // in between. One read, one write.
            document[NTSConfiguration.SectionName] = written;

            if (!ConfigFile.TryWrite(document, out Error))
                return false;

            NotSaved = false;
            return true;

        }

        #endregion

        #region (static) RootCAJSON(TLS)

        /// <summary>
        /// The root CA a key exchange's certificate chain ended at, for the NTS
        /// page's list: a name to call it by, its whole subject, and its SHA-256
        /// fingerprint - or null where there was no key exchange yet.
        /// </summary>
        /// <remarks>
        /// The end of the chain this machine built, not of the one the server
        /// sent, because that is the root the certificate was judged by - and
        /// the one a pinned root would be compared with, by this fingerprint.
        /// The name is the root's common name: "ISRG Root X1" says which root
        /// it is, where its whole subject is mostly the organisation again.
        /// </remarks>
        /// <param name="TLS">What a key exchange kept of its TLS session.</param>
        public static JObject? RootCAJSON(NTSKE_TLSInfo? TLS)
        {

            var root = TLS?.ValidatedChain.LastOrDefault();

            return root is null
                       ? null
                       : new JObject(
                             new JProperty("name",         CertificateEntry.CommonNameOf(root)),
                             new JProperty("subject",      root.Subject),
                             new JProperty("fingerprint",  CertificateEntry.ThumbprintOf(root))
                         );

        }

        #endregion

        #region (static) LastSyncSaid(Sync)

        /// <summary>
        /// How the last synchronisation went, in a few words: that it
        /// succeeded and how far off the clock was, or why it did not.
        /// </summary>
        /// <remarks>
        /// Said beside when it happened, because the moment alone reads as a
        /// success: a synchronisation that found no server has a time just as
        /// much as one that set the record straight.
        /// </remarks>
        /// <param name="Sync">The last synchronisation, or null while there has been none.</param>
        public static String? LastSyncSaid(JObject? Sync)
        {

            if (Sync is null)
                return null;

            if (Sync.Value<Boolean>("ok"))
                return Sync.Value<Double?>("offset_ms") is Double offset
                           ? String.Format(System.Globalization.CultureInfo.InvariantCulture,
                                           "succeeded, the clock is {0:+0.0;-0.0;0.0} ms off", offset)
                           : "succeeded";

            return $"failed: {Sync.Value<String>("error") ?? "no reason was given"}";

        }

        #endregion

        #region (private) NewNTSGroup(Id, Configuration)

        /// <summary>
        /// A group other than the legal one, as its section is about to be put
        /// into effect: no servers and no client yet, and switched on where the
        /// section says so - or, saying nothing, where it names a server.
        /// </summary>
        /// <remarks>
        /// The legal group has the PTB's four when it names none and is on
        /// unless told otherwise. No other group has a default worth asking, so
        /// one that names nobody is off rather than a group failing every check.
        /// </remarks>
        /// <param name="Id">The group's name.</param>
        /// <param name="Configuration">Its section.</param>
        private static NTSGroup NewNTSGroup(String            Id,
                                            NTSConfiguration  Configuration)

            => new (Id, new TimeSourceGroup(Id, []), null) {
                   Enabled = Configuration.Enabled ?? (Configuration.Servers is not null || Configuration.Hostname is not null)
               };

        #endregion

        #region (private) TryCheckNTSQuorum(Group, Configuration, out Error)

        /// <summary>
        /// Whether a quorum named on its own can be met by the servers this
        /// node asks in a group.
        /// </summary>
        /// <remarks>
        /// A section naming its servers as well had its quorum checked against
        /// them when it was read. One naming only the quorum is about the
        /// servers in effect, which the section cannot know and this node
        /// does.
        /// </remarks>
        /// <param name="Group">The group the section is about.</param>
        /// <param name="Configuration">The section.</param>
        private Boolean TryCheckNTSQuorum(NTSGroup                          Group,
                                          NTSConfiguration                  Configuration,
                                          [NotNullWhen(false)] out String?  Error)
        {

            Error = null;

            if (Configuration.MinServers is Byte quorum &&
                Configuration.Servers    is null        &&
                Configuration.Hostname   is null)
            {

                var asked = Group.Sources.Sources.Count(source => source.Enabled);

                if (quorum > asked)
                {
                    Error = $"'{NTSSection.PathOf(Group.Id)}.minServers' is {quorum}, which is more servers than the {asked} this {Kind.Name} asks in it.";
                    return false;
                }

            }

            return true;

        }

        #endregion

        #region (private) ApplyNTSConfiguration(Group, Configuration, Origin = null)

        /// <summary>
        /// Put an NTS section into effect for a group. What it does not mention
        /// is left as it is.
        /// </summary>
        /// <param name="Group">The group the section is about.</param>
        /// <param name="Configuration">The section.</param>
        /// <param name="Origin">Who or what made the change, for the log line; null at the start, and where nobody says.</param>
        /// <returns>What changed, as the log line says it - nothing where the section only repeated what was in effect.</returns>
        private IReadOnlyList<String> ApplyNTSConfiguration(NTSGroup          Group,
                                                            NTSConfiguration  Configuration,
                                                            String?           Origin = null)
        {

            // Kept whole: what this method does with the client is only half of
            // it, and the other half - how often to check, and what the
            // operator claims about the server - is read from elsewhere and
            // much later. See WWCPNode.Clock.cs.
            //
            // Laid over what was kept rather than put in its place. A save sends
            // part of the section - the switch on the page sends "enabled" and
            // nothing else - and replaced by that, how often to check and who
            // stands behind the time went back to their defaults until the
            // next start read them from the file again.
            var wasCheckingEvery  = Group.CheckEvery;
            var wasEnabled        = Group.Enabled;
            var wasPins           = Pins();
            var wasAEADs          = AEADs();
            var wasRefreshes      = Refreshes();
            var wasCorrections    = Corrections();
            var wasKeyExchanges   = KeyExchangeHosts();
            var wasOverSSH        = TimeServersOverSSH();
            var wasSigned         = SignedResponseServers();
            var wasVersions       = NTPVersionsOfServers();
            var wasAuthority      = Group.Authority;
            var wasTolerance      = Group.Tolerance;
            var wasMaxAge         = Group.MaxAge;
            var wasThreshold      = Group.OffsetReportingThreshold;
            var wasErrorLogging   = Group.ErrorLogging;
            var wasMaxErrors      = Group.MaxErrors;
            var wasPreflight      = Group.Preflight;

            Group.Settings = Group.Settings?.OverriddenBy(Configuration) ?? Configuration;

            var changed  = new List<String>();

            #region The group of time servers

            var wasServers    = Group.Sources.Describe();
            var wasQuorum     = Group.Sources.MinServers;
            var wasDeviation  = Group.Sources.MaxDeviation;

            if (Configuration.MinServers.HasValue)
                Group.Quorum = Configuration.MinServers.Value;

            // The servers only when the section says something about them. That
            // is this method's rule everywhere else, and it earns its place here
            // now that the servers have a default worth keeping: a section
            // mentioning nothing but "enabled" would otherwise quietly reduce
            // four servers to one.
            //
            // Rebuilt from the section rather than patched when it does: it is a
            // list, and working out which entry changed in order to report it
            // would say less than naming the servers, which is what happens
            // below.
            var sources       = Configuration.Servers  is not null ||
                                Configuration.Hostname is not null
                                    ? Configuration.ToGroup(Configuration.Hostname ?? Group.Client?.Hostname ?? DomainName.Parse(NTSConfiguration.DefaultHostname), Group.Id).Sources
                                    : Group.Sources.Sources;

            // The quorum and the deviation by the same rule, and on their own as
            // well. They used to count only beside a list or a hostname, so a
            // section saying nothing but "minServers": 3 was read, reported as
            // NTS configuration, and changed nothing; and a list without a
            // quorum was held to one, whatever had been agreed before.
            Group.Sources     = new TimeSourceGroup(
                                    Group.Sources.Name,
                                    sources,
                                    NTSConfiguration.QuorumFor(Group.Quorum, sources),
                                    Configuration.MaxDeviation ?? Group.Sources.MaxDeviation,
                                    Group.Sources.Agreement
                                );

            AttachValidators(Group.Sources);

            var nowServers    = Group.Sources.Describe();

            if (wasServers != nowServers)
                changed.Add($"time servers = {nowServers}");

            // Their ids with them, where the section names its servers. Said
            // where they differ, and only then: an id is what a server is to a
            // CSMS, and one given anew is a server it loses and one it gains,
            // whatever the host names say. A page writing down the ids it was
            // shown changes nothing about them.
            var wasIds        = Group.ServerIds;

            if (Configuration.ServerIdsIn(Group.Id) is { } ids)
                Group.ServerIds = ids;

            if (!wasIds.SequenceEqual(Group.ServerIds))
                changed.Add($"server ids = {String.Join(", ", Group.ServerIds)}");

            // What a server is held to is not in its description, which is
            // Norn's and knows no pins - so it is compared here. A server whose
            // pins changed lets go of its key exchange: the certificate is only
            // looked at when one is made, and a server held to a fingerprint
            // from now on must not go on being asked for up to half an hour on
            // the strength of a handshake nobody held it to anything in.
            var nowPins       = Pins();

            foreach (var server in wasPins.Keys.Union(nowPins.Keys).ToArray())
            {

                var was = wasPins.GetValueOrDefault(server);
                var now = nowPins.GetValueOrDefault(server);

                if ((was ?? ServerPins.None).SameAs(now))
                    continue;

                timeEngine.ForgetKeyExchange(server);
                judgements.TryRemove((CertificateUsages.NTS, server.Trimmed.ToLowerInvariant()), out _);

                changed.Add(now is { SaysAnything: true }
                                ? $"{server.Trimmed} held to {now}"
                                : $"{server.Trimmed} held to no fingerprint");

            }

            // What a server's key exchange offers is not in its description
            // either, and by the same rule: by its name across every group, and
            // a server whose offer changed lets go of its key exchange - see
            // WWCPNode.TimeServerAEAD.cs.
            changed.AddRange(AEADChanges(wasAEADs));

            // And when its key exchange is made again - see
            // WWCPNode.TimeServerRefresh.cs.
            changed.AddRange(RefreshChanges(wasRefreshes));

            // And how its offsets are corrected - see
            // WWCPNode.TimeServerCorrections.cs.
            changed.AddRange(CorrectionChanges(wasCorrections));

            // And where its keys come from - see
            // WWCPNode.TimeServerKeyExchange.cs.
            changed.AddRange(KeyExchangeHostChanges(wasKeyExchanges));

            // And whether its key exchange goes over SSH, and how - see
            // WWCPNode.TimeServerSSH.cs.
            changed.AddRange(SSHChanges(wasOverSSH, Origin));

            // And whether its responses are to be signed - see
            // WWCPNode.TimeServerSignedResponses.cs.
            changed.AddRange(SignedResponseChanges(wasSigned));

            // And which versions of NTP it is asked in - see
            // WWCPNode.TimeServerVersions.cs.
            changed.AddRange(NTPVersionChanges(wasVersions));

            if (wasQuorum != Group.Sources.MinServers)
                changed.Add($"quorum = {Group.Sources.MinServers}");

            if (wasDeviation != Group.Sources.MaxDeviation)
                changed.Add($"agreed deviation = {Group.Sources.MaxDeviation.TotalSeconds.ToString("0.###", System.Globalization.CultureInfo.InvariantCulture)} s");

            #endregion

            // A group that had no client yet - a new one, naming no server until
            // now - is given one for the first server it names, which is what
            // the detailed test then starts from. The legal group has had one
            // from the start.
            var first    = Group.Client is null ? Group.Sources.Sources.FirstOrDefault() : null;
            var hostname = Configuration.Hostname  ?? Group.Client?.Hostname   ?? first?.Hostname;
            var ntsKE    = Configuration.NTSKEPort ?? Group.Client?.NTSKE_Port ?? first?.NTSKEPort ?? NTSClient.DefaultNTSKE_Port;
            var ntp      = Configuration.NTPPort   ?? Group.Client?.NTP_Port   ?? first?.NTPPort   ?? NTSClient.DefaultNTP_Port;

            if (hostname is not null &&
               (Group.Client is null                 ||
                hostname != Group.Client.Hostname    ||
                ntsKE    != Group.Client.NTSKE_Port  ||
                ntp      != Group.Client.NTP_Port))
            {

                Group.Client = new NTSClient(
                                   hostname,
                                   NTSKE_Port:                  ntsKE,
                                   NTP_Port:                    ntp,
                                   RemoteCertificateValidator:  TimeServerValidator(hostname),
                                   Timeout:                     Configuration.Timeout ?? Group.Client?.Timeout ?? DefaultNTSTimeout,
                                   DNSClient:                   dnsClient,
                                   OfferedAEADAlgorithms:       AEADOffer(hostname),
                                   TimeProvider:                TimeProvider
                               );

                // The old client's cookies went with it, so what the page shows
                // about the last exchange belongs to a server this node no
                // longer asks - and so does what the last check found, which
                // legal time would otherwise go on resting on, as the meter's
                // did before it was a node.
                Group.ForgetChecks();

                // Without the root's dot, as every other sentence names a
                // server; what goes into the file keeps it.
                changed.Add($"server = {hostname.Trimmed}:{ntsKE} (NTS-KE), :{ntp} (NTP)");

            }

            else if (Configuration.Timeout.HasValue && Group.Client is not null && Group.Client.Timeout != Configuration.Timeout.Value)
            {
                Group.Client.Timeout = Configuration.Timeout.Value;
                changed.Add($"timeout = {Configuration.Timeout.Value}");
            }

            // What each server's key exchange offers, on the servers of every
            // group and on their clients: this group's entries may have changed
            // what a server of another one is offered. And when it is made again,
            // by the same rule.
            OfferAEAD();
            PutRefreshes();
            PutCorrections();
            PutKeyExchangeHosts();
            PutSignedResponses();
            PutNTPVersions();
            PutSSH();

            if (Configuration.Enabled.HasValue && Group.Enabled != Configuration.Enabled.Value)
            {
                Group.Enabled = Configuration.Enabled.Value;
                changed.Add(Group.Enabled ? "switched on" : "switched off");
            }

            if (Group.CheckEvery != wasCheckingEvery)
                changed.Add($"clock checked every {Group.CheckEvery.TotalSeconds.ToString("0.###", System.Globalization.CultureInfo.InvariantCulture)} s");

            // What legal time rests on - who stands behind it, and how close and
            // how recent a check has to be for it to hold - is written down like
            // a change of the servers.
            if (Group.Authority != wasAuthority)
                changed.Add(Group.Authority is null
                                ? "no legal time authority"
                                : $"legal time authority = {Group.Authority}");

            if (Group.Tolerance != wasTolerance)
                changed.Add($"legal time tolerance = {Group.Tolerance.TotalSeconds.ToString("0.###", System.Globalization.CultureInfo.InvariantCulture)} s");

            if (Group.MaxAge != wasMaxAge)
                changed.Add($"legal time max age = {Group.MaxAge.TotalSeconds.ToString("0.###", System.Globalization.CultureInfo.InvariantCulture)} s");

            if (Group.OffsetReportingThreshold != wasThreshold)
                changed.Add(Group.OffsetReportingThreshold is { } threshold
                                ? $"offsets reported from {threshold.TotalSeconds.ToString("0", System.Globalization.CultureInfo.InvariantCulture)} s"
                                : "offsets not reported");

            if (Group.ErrorLogging != wasErrorLogging)
                changed.Add($"errors written down after {Group.ErrorLogging} in a row");

            if (Group.MaxErrors != wasMaxErrors)
                changed.Add($"limited after {Group.MaxErrors} errors in a row");

            if (Group.Preflight != wasPreflight)
                changed.Add(Group.Preflight is { } preflight
                                ? $"preflight after {preflight.TotalSeconds.ToString("0", System.Globalization.CultureInfo.InvariantCulture)} s without a round"
                                : "no preflight");

            if (changed.Count > 0)
                LogTime(Group,
                        LogLevel.Notice,
                        Group.IsLegal
                            ? $"NTS configuration changed: {String.Join(", ", changed)}{ChangeOrigin.By(Origin)}."
                            : $"NTS group '{Group.Id}' changed: {String.Join(", ", changed)}{ChangeOrigin.By(Origin)}.",
                        "nts", "config");

            // A run of failed checks is about the servers that failed, and
            // about a group that was asked: neither holds once the servers are
            // changed or the group is switched off. Counting on would limit
            // new servers for what old ones did - see WWCPNode.NTSErrors.cs.
            if (wasServers != nowServers)
                CountAgain(Group, "its time servers changed");

            else if (wasEnabled && !Group.Enabled)
                CountAgain(Group, "it was switched off");

            else if (Group.MaxErrors != wasMaxErrors)
                ReconsiderTheLimit(Group);

            // The clock is checked on a timer set when the node started, so
            // whether and how often it is checked has to be put into that timer
            // here - otherwise the page says "in effect" about something that
            // waits for the next start. Before the start there is no timer yet,
            // and the start sets one from what this left behind.
            if (started &&
               (Group.CheckEvery != wasCheckingEvery || Group.Enabled != wasEnabled))
            {
                StartCheckingTheClock(Group);
            }

            // Its key exchange servers are names this node dials (DNS Push).
            _ = ReconcileDNSSubscriptionsAsync();

            return changed;

        }

        #endregion

        #endregion


        #region (class) NoWebInterface

        /// <summary>
        /// The web interface of a node that has none: nothing to serve, and
        /// a description that says so.
        /// </summary>
        private sealed class NoWebInterface : IStaticContentSource
        {

            public String   Description
                => "no web interface";

            public Boolean  IsImmutable
                => true;

            public Boolean  TryGet(String                               RelativePath,
                                   [NotNullWhen(true)] out StaticFile?  File)
            {
                File = null;
                return false;
            }

        }

        #endregion


        #region ConfigurationJSON()

        /// <summary>
        /// What this node is, as the Configuration page of the web interface
        /// reads it: its web server and its accounts, its log, and its time.
        /// A kind of node adds what it is on top.
        /// </summary>
        /// <remarks>
        /// Read-only: it answers "what am I running", not "change it". Nothing
        /// here is a secret - the accounts appear as the path they live at and
        /// the route to sign in, and never as anything about a password.
        /// </remarks>
        public virtual JObject ConfigurationJSON()

            => new (

                   new JProperty("http",       new JObject(
                       new JProperty("serverName",     HTTPServer.HTTPServerName),
                       new JProperty("url",            WebInterfaceURL.ToString()),
                       new JProperty("basePath",       BasePath.ToString()),
                       new JProperty("apiPath",        HTTPRootPath.ToString()),
                       new JProperty("sharedServer",   !OwnsHTTPServer),
                       new JProperty("https",          HTTPS),
                       new JProperty("running",        started),
                       new JProperty("frontend",       Frontend.Description),
                       new JProperty("webInterface",   WebInterface is not null),

                       // How it is reached: the certificate it shows, HSTS, the
                       // proxies in front - or the warning about plain HTTP.
                       WebJSON()
                   )),

                   new JProperty("web",        new JObject(
                       new JProperty("accountsPath",   AccountsPath),
                       new JProperty("sharedAccounts", !OwnsExtAPI),
                       new JProperty("signInAt",       $"{ExtAPI.RootPath.ToString().TrimEnd('/')}/login"),
                       new JProperty("users",          ExtAPI.Users.     Count()),
                       new JProperty("groups",         ExtAPI.UserGroups.Count()),
                       new JProperty("cookie",         ExtAPI.SessionCookieName.ToString()),
                       new JProperty("maxLifetime",    ExtAPI.MaxSignInSessionLifetime.ToString()),
                       new JProperty("roles",          Access.ToJSON())
                   )),

                   new JProperty("log",        new JObject(
                       new JProperty("capacity",       Log.Capacity),
                       new JProperty("entries",        Log.Count),
                       new JProperty("lastId",         Log.LastId),
                       new JProperty("debugBridge",    traceBridge is not null),
                       new JProperty("console",        consoleLog  is not null),
                       new JProperty("files",          LogPath),
                       new JProperty("metrological",   MetrologicalLog is null
                                                           ? null
                                                           : new JObject(
                                                                 new JProperty("path",   MetrologicalLog.Path),
                                                                 new JProperty("keyId",  MetrologicalLog.Signer.KeyId),
                                                                 new JProperty("head",   MetrologicalLog.Head)
                                                             )),
                       new JProperty("tags",           new JArray(Log.KnownTags))
                   )),

                   // The group, which is what sets the clock: every server,
                   // named the way the log names them when they change and the
                   // switched-off ones included - and the last synchronisation,
                   // the button's, the prompt's or the clock check's, when it
                   // happened and how it went, or nothing while there has been
                   // none.
                   new JProperty("time",       new JObject(
                       new JProperty("ntsEnabled",      NTSEnabled),
                       new JProperty("timeServers",     LegalTime.Sources.Describe()),
                       new JProperty("minServers",      LegalTime.Sources.MinServers),
                       new JProperty("checkedEvery",    LegalTime.CheckEvery.ToString()),
                       new JProperty("lastSync",        LegalTime.LastSync?.Value<String>("at")),
                       new JProperty("lastSyncResult",  LastSyncSaid(LegalTime.LastSync)),
                       new JProperty("now",             TimeProvider.GetUtcNow().ToString("o"))
                   )),

                   // One line per repository, each with the commit it was built
                   // from, as the banner says it: what somebody reading a bug
                   // report can check out. Five kinds of node wrote theirs by
                   // hand - Hermod, Norn, the node, the protocol, the kind - and
                   // two listed every assembly, the ISO 15118 repository's
                   // dozens among them; what a library that joins or leaves
                   // does to either list is nothing. An assembly only where two
                   // repositories share a name (BuiltFrom.ConfigurationLinesOf).
                   new JProperty("assemblies", BuiltFrom.ConfigurationLinesOf(BuiltFrom.Repositories))

               );

        #endregion


        #region Start()

        /// <summary>
        /// Start listening.
        /// </summary>
        /// <remarks>
        /// The accounts first, then the port - the node's own, and then those
        /// a kind of node takes in its <see cref="OnListening"/> - then the
        /// clock. What a kind of node has to say once it is up comes from its
        /// <see cref="OnStarted"/>, after the line saying that it is.
        /// </remarks>
        public async Task Start()
        {

            if (started)
                return;

            // Before the port opens, and that order is the point: a web
            // interface reachable before its accounts exist is a door with
            // nobody behind it.
            await EnsureAccounts();

            // The keys the command line brought, now that the accounts are
            // known and before anybody can connect: the SSH server's first
            // word about who can sign in is then already true.
            await AuthorizeSSHKeys(sshSettings?.Authorize);

            // At a first start, the made-up account gets a key as well, where the
            // command line brought it none: shown once, as its password is.
            await GiveTheFirstAccountAKey();

            if (OwnsHTTPServer)
            {

                // The socket of its port, where systemd handed one over.
                if (HandedOverSocketFor(HTTPPort, "The web interface") is Socket handedOver)
                    HTTPServer.ListenOn(handedOver);

                try
                {
                    await HTTPServer.Start();
                }
                catch (SocketException problem)
                {
                    throw new PortUnavailableException(HTTPPort, problem);
                }
            }

            // The SFTP tree as it is from now on: the node's areas and the kind's.
            PrepareSftpAreas();

            try
            {
                await StartRedirectServer();
                await StartSSH();
                // Names and time for the SSH logins, where the file says so: a port of the
                // time server that is taken is said in the log and on the SSH page, and does
                // not keep the node from starting.
                await ApplySSHNamesAndTime(sshFile);

                // DNS over TLS for the nodes below it, where "dns.tls" says so: a port
                // that is taken, or a certificate that is missing, is said in the log and on
                // the DNS page, and does not keep the node from starting either.
                await StartDNSOverTLS();

                // The message servers once the web interface listens, and before
                // the node calls itself started: a port that can not be had ends
                // the start, as the node's own does.
                await StartMessageServers();

                await OnListening();
            }
            catch
            {

                await StopMessageServers();
                await StopDNSOverTLS();
                await StopSSHNamesAndTime();
                await StopSSH();
                await StopRedirectServer();

                // The node's own port is had by now. Nothing is left behind by
                // a process that is about to end anyway, but a caller that
                // catches this and carries on - a test, or a node that tries
                // another port - should not be holding a socket it never got
                // to use.
                //
                // Only where it is this node's, though: a shared server carries
                // other programs' web interfaces too, and closing it because a
                // port of this one could not be had would take all of them down
                // with it.
                if (OwnsHTTPServer)
                    await HTTPServer.Stop();

                throw;

            }

            // Every port is had: a socket systemd handed over that none of
            // them took is said now.
            SayWhatSystemdHandedOver();

            foreach (var group in ntsGroups)
                StartCheckingTheClock(group);

            ListenerCertificates.StartChecking();

            started = true;

            // Its own name answered by Multicast DNS, where the "dns" section
            // says so: probed for and announced in the background, and what
            // goes wrong said, never thrown.
            WatchTheAddresses();
            _ = StartMulticastDNSResponderAsync();

            Log.Notice(WebInterface is not null
                           ? $"The web interface is listening on {WebInterfaceURL}"
                           : $"Listening on {WebInterfaceURL}, with no web interface to serve.",
                       "web", "http");

            // The certificate it shows, the proxies it believes - or, beyond
            // this machine with neither, the warning about plain HTTP.
            SayHowItIsReached();

            await OnStarted();

            // What it connects to by itself, where it has a connection store of
            // its own: connected once it is up, and not waited for.
            await ConnectByItself();

        }

        #endregion

        #region (protected virtual) OnListening()

        /// <summary>
        /// What a node of a particular kind listens on beside the node's own
        /// port: nothing, unless it overrides this.
        /// </summary>
        /// <remarks>
        /// Asked once the node's own port is had and before the node calls
        /// itself started - so that all of its ports are had before its log
        /// says that it is listening, and before its clock is checked. A port
        /// that cannot be had is said as a <see cref="PortUnavailableException"/>
        /// naming what it was for, which is what the start then ends with; the
        /// node lets go of its own port again on the way out.
        /// </remarks>
        protected virtual Task OnListening()
            => Task.CompletedTask;

        #endregion

        #region (protected virtual) OnStarted()

        /// <summary>
        /// What a node of a particular kind does, or says, once it is up:
        /// nothing, unless it overrides this.
        /// </summary>
        protected virtual Task OnStarted()
            => Task.CompletedTask;

        #endregion

        #region Stop()

        /// <summary>
        /// Stop listening.
        /// </summary>
        /// <remarks>
        /// The server waits for every request it started, and a request
        /// waiting for something other than its socket is not woken by closing
        /// the sockets. So what is held open beyond the server is ended first:
        /// the event streams of the JSON API here, whose every reader is
        /// waiting for the next log entry - a node with one browser on its Logs
        /// page never finished stopping otherwise - and whatever else a node of
        /// a particular kind holds open by its <see cref="OnStopping"/>.
        ///
        /// A stop that fails has stopped all the same. What failed is thrown
        /// to whoever stopped the node, its port is closed nevertheless, and
        /// the node counts as stopped from the first step on: it used to be
        /// marked stopped after the last, so a stop whose kind failed to end
        /// what it holds left the port open, and the next stop - the one that
        /// letting go of the node does - began again and failed again.
        /// </remarks>
        public async Task Stop()
        {

            if (!started)
                return;

            started = false;

            Log.Metrological(LogLevel.Notice, $"The {Kind.Name} is shutting down.", Kind.Tag);

            foreach (var group in ntsGroups)
                group.StopChecking();

            ListenerCertificates.StopChecking();

            // Goodbye for its own name, where it answered for it: whoever
            // cached it forgets it within a second (RFC 6762 section 10.1).
            await LetGoOfMulticastDNSAsync();

            try
            {

                // Before everything else: a session is somebody at a terminal,
                // and the moment to tell them is while the node is still there.
                // DNS over TLS before the names of the SSH logins: its logins share
                // their push proxy, and let go of it first.
                await StopSSH();
                await StopDNSOverTLS();
                await StopSSHNamesAndTime();

                JSONAPI?.CloseEventStreams();

                try
                {
                    await HangUpByItself();
                    await OnStopping();
                }
                finally
                {
                    await StopMessageServers();
                }

            }
            finally
            {

                // The socket is closed only where it is this node's own: a shared
                // server is stopped by whoever made it. The redirect to HTTPS is
                // this node's wherever there is one.
                try
                {
                    await StopRedirectServer();
                }
                finally
                {
                    if (OwnsHTTPServer)
                        await HTTPServer.Stop();
                }

            }

        }

        #endregion

        #region (protected virtual) OnStopping()

        /// <summary>
        /// What a node of a particular kind ends before the server stops:
        /// nothing, unless it overrides this.
        /// </summary>
        protected virtual Task OnStopping()
            => Task.CompletedTask;

        #endregion


        #region ShareConsoleWith(WriteBlock)

        /// <summary>
        /// Let somebody else decide when this node's log may write on the
        /// console, because they are writing on it too.
        /// </summary>
        /// <remarks>
        /// A node at a console assumes the console is its own and writes an
        /// entry whenever one happens, from whichever thread it happened on.
        /// That assumption stops holding the moment somebody is typing a command
        /// on the same screen: an entry arriving mid-word puts half a log line
        /// into the middle of a half-typed command and ruins both.
        ///
        /// So the writing is handed over rather than suppressed. Whoever owns
        /// the line takes the entry, clears what is being typed, writes the
        /// entry as one piece and puts the line back. Nothing is lost and
        /// nothing is delayed, which is what makes this better than the obvious
        /// alternative of going quiet while a command line is open.
        ///
        /// The same goes for the few things the log says on stderr about
        /// itself - a listener that failed, a log file that cannot be written.
        /// They are rare, which is how they came to be written past the command
        /// line for a while without anybody noticing, and they are handed over
        /// too - even by a node whose entries do not reach the console.
        /// </remarks>
        /// <param name="WriteBlock">Runs what it is given with the console to itself.</param>
        public void ShareConsoleWith(Action<Action> WriteBlock)
        {

            if (consoleLog is not null)
                consoleLog.WriteBlock = WriteBlock;

            Log.ComplaintBlock = WriteBlock;

        }

        #endregion


        #region DisposeAsync()

        /// <summary>
        /// Stop listening and let go of the HTTP servers and the DNS client that
        /// are this node's own, the console, the log file and the debug bridge.
        /// </summary>
        /// <remarks>
        /// A node of a particular kind that has something of its own to let go
        /// of does so and then calls this. Stopping is done here, and doing it
        /// there as well, first, does no harm.
        ///
        /// Let go of even where stopping fails, which is thrown on afterwards:
        /// a node whose stop threw used to keep its log file open, and went on
        /// writing it.
        /// </remarks>
        public virtual async ValueTask DisposeAsync()
        {

            try
            {
                await Stop();
                await CloseNameServerSSHConnections();
                await CloseConfiguredSSHPeers();
            }
            finally
            {

                // An API that was handed in outlives this node, and would go
                // on taking histories from its directory.
                ExtAPI.OnUserAdded    -= AnAccountWasAdded;
                ExtAPI.OnUserDeleted  -= AnAccountWasDeleted;

                ListenerCertificates.Dispose();

                StopLocalTime();

                try
                {
                    await LetGoOfTheServers();
                }
                finally
                {

                    // Before the lock, which a check on its way out may still be
                    // waiting for to learn a server's pin.
                    foreach (var group in ntsGroups.Append(LegalTime).Distinct())
                        await group.DisposeAsync();

                    // Its own subscriptions, before the client they are made on - and
                    // before them who would have them made anew.
                    await StopFollowingReplacedIdentities();
                    await StopDNSSubscriptionsAsync();

                    // After the servers and the groups, which resolve names
                    // with it - and only where this node made it.
                    await LetGoOfMulticastDNSAsync();

                    if (OwnsDNSClient)
                        await dnsClient.DisposeAsync();

                    traceBridge?.   Dispose();
                    consoleLog?.    Dispose();
                    fileLog?.       Dispose();
                    MetrologicalLog?.Dispose();

                    reconfigureLock.Dispose();

                    GC.SuppressFinalize(this);

                }

            }

        }

        #endregion

        #region (private) LetGoOfTheServers()

        /// <summary>
        /// Let go of the port of plain HTTP that redirects to HTTPS, and of the
        /// HTTP server where it is this node's own.
        /// </summary>
        /// <remarks>
        /// Stopping a server closes its port and no more: its maintenance timer
        /// and its Warden go on ticking until it is let go of, and a node let
        /// go of used to stop its servers only. A process that makes nodes and
        /// lets them go - a test run makes one for nearly every test - had
        /// hundreds of them ticking by its end. A shared server is let go of by
        /// whoever made it, as it is started and stopped by them; the redirect
        /// is this node's wherever there is one. Each is let go of even where
        /// the one before failed.
        /// </remarks>
        private async Task LetGoOfTheServers()
        {
            UnregisterCommonSecurityHeaders();

            try
            {
                if (RedirectServer is not null)
                    await RedirectServer.DisposeAsync();
            }
            finally
            {
                if (OwnsHTTPServer)
                    await HTTPServer.DisposeAsync();
            }
        }

        #endregion

        #region (private static) Beside(File, Path)

        /// <summary>
        /// A path as given where it is absolute, and otherwise measured from the
        /// directory the given file is in.
        /// </summary>
        /// <remarks>
        /// So that "certificates" means "beside the configuration file" rather
        /// than "beside whatever the working directory happened to be". An
        /// absolute path is left alone, because somebody who wrote one meant it.
        /// </remarks>
        private static String Beside(String  File,
                                     String  Path)

            => System.IO.Path.IsPathRooted(Path)
                   ? Path
                   : System.IO.Path.Combine(
                         System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(File)) ?? ".",
                         Path
                     );

        #endregion

    }

}
