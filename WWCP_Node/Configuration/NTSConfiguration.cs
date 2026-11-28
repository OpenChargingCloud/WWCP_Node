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

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Norn.Monitoring;
using org.GraphDefined.Vanaheimr.Norn.TimeSync;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Configuration
{

    /// <summary>
    /// The "nts" section of the configuration file: where this node
    /// reads the time, and how it proves that the answer came from there.
    /// </summary>
    /// <remarks>
    /// As in the DNS section, null means "the file does not say": what is
    /// missing keeps whatever the node was given at construction.
    /// </remarks>
    /// <param name="Enabled">Whether this node asks a time server at all.</param>
    /// <param name="Hostname">The NTS server.</param>
    /// <param name="NTSKEPort">Where its key exchange listens; 4460 unless said otherwise.</param>
    /// <param name="NTPPort">Where its NTP service listens; 123 unless said otherwise.</param>
    /// <param name="Timeout">How long one exchange may take.</param>
    /// <param name="CheckEvery">How often this node checks its clock against that server.</param>
    /// <param name="LegalTimeAuthority">Who stands behind that server's time, e.g. "PTB" - the operator saying so, because this node cannot find out by itself.</param>
    /// <param name="LegalTimeTolerance">How far this node's own clock may be from it and still count.</param>
    /// <param name="LegalTimeMaxAge">How old the last check may be and still count.</param>
    /// <param name="Servers">Every time server of this node, or none to ask only the one named by Hostname.</param>
    /// <param name="MinServers">How many of them must answer before their time counts.</param>
    /// <param name="MaxDeviation">How far their answers may be apart before the disagreement is written down.</param>
    /// <param name="DisplayName">What the group is called on a page, by language - "*" for every language - or nothing, for "&lt;id&gt; time".</param>
    /// <param name="ErrorLogging">How many checks in a row may produce no time before that is written down, and written down again once one does.</param>
    /// <param name="MaxErrors">How many checks in a row may produce no time before what rests on the group's time is limited, until one does.</param>
    /// <param name="OffsetReportingThreshold">How far off this node's clock may be found against the legal group before that is reported, or TimeSpan.Zero for never - false in the file.</param>
    /// <param name="Preflight">After how long without a round the group's servers are first sent a query whose answer is ignored, or TimeSpan.Zero for never - false in the file.</param>
    public sealed record NTSConfiguration(Boolean?                                 Enabled               = null,
                                          DomainName?                              Hostname              = null,
                                          IPPort?                                  NTSKEPort             = null,
                                          IPPort?                                  NTPPort               = null,
                                          TimeSpan?                                Timeout               = null,
                                          TimeSpan?                                CheckEvery            = null,
                                          String?                                  LegalTimeAuthority    = null,
                                          TimeSpan?                                LegalTimeTolerance    = null,
                                          TimeSpan?                                LegalTimeMaxAge       = null,
                                          IEnumerable<NTSServerConfiguration>?     Servers               = null,
                                          Byte?                                    MinServers            = null,
                                          TimeSpan?                                MaxDeviation          = null,
                                          IReadOnlyDictionary<String, String>?     DisplayName           = null,
                                          UInt16?                                  ErrorLogging          = null,
                                          UInt16?                                  MaxErrors             = null,
                                          TimeSpan?                                OffsetReportingThreshold = null,
                                          TimeSpan?                                Preflight             = null)
    {

        #region Data

        /// <summary>
        /// How often this node checks its clock against its time server,
        /// when nobody says otherwise.
        /// </summary>
        /// <remarks>
        /// Often enough that a clock drifting at the rate a cheap oscillator
        /// drifts is caught long before it matters, and rarely enough that a
        /// public time server does not notice this node at all.
        /// </remarks>
        public static readonly TimeSpan  DefaultCheckEvery        = TimeSpan.FromMinutes(15);

        /// <summary>
        /// How far this node's clock may be from the time it was checked
        /// against and still be called legal time, when nobody says otherwise.
        /// </summary>
        public static readonly TimeSpan  DefaultLegalTolerance    = TimeSpan.FromSeconds(1);

        /// <summary>
        /// How old the last check may be and still count, when nobody says
        /// otherwise.
        /// </summary>
        public static readonly TimeSpan  DefaultLegalMaxAge       = TimeSpan.FromHours(1);

        /// <summary>
        /// The longest the name of a time authority may be written.
        /// </summary>
        public const           Int32     MaxAuthorityLength       = 80;

        /// <summary>
        /// How far off this node's clock may be found against the legal group
        /// before that is reported, when nobody says otherwise: the five
        /// seconds of the white paper (Secure Time Synchronization, section
        /// 2.2), which a CSMS knows as ClockCtrlr.TimeAdjustmentReportingThreshold.
        /// </summary>
        public static readonly TimeSpan  DefaultOffsetReportingThreshold = TimeSpan.FromSeconds(5);

        /// <summary>
        /// The threshold of an offset a file may name, in whole seconds, as
        /// OCPP has it: a second at the least - every check would report
        /// below it - and a day at the most.
        /// </summary>
        public const           UInt32    MinOffsetReportingThresholdSeconds = 1;
        public const           UInt32    MaxOffsetReportingThresholdSeconds = 86400;

        /// <summary>
        /// The key of that threshold, in a group and on the page.
        /// </summary>
        public const           String    OffsetReportingThresholdKey = "offsetReportingThresholdSeconds";

        /// <summary>
        /// The key of the Preflight of a group in the file: not the pre-flight
        /// check of the name resolution before a server is taken on, but the
        /// query sent ahead of a round's, whose answer is ignored.
        /// </summary>
        public const           String    PreflightKey                = "preflightSeconds";

        /// <summary>
        /// After how long without a round a group's servers may be sent a query
        /// ahead of the round's: from a second to a day, as the white paper says.
        /// </summary>
        public const           UInt32    MinPreflightSeconds         = 1;
        public const           UInt32    MaxPreflightSeconds         = 86400;

        /// <summary>
        /// The name of this section in the configuration file.
        /// </summary>
        public const String  SectionName          = "nts";

        /// <summary>
        /// The longest a display name of a group may be written, in any one
        /// language.
        /// </summary>
        public const Int32   MaxDisplayNameLength = 80;

        /// <summary>
        /// The language a display name is written under when it is meant for
        /// every language: a plain string in the file.
        /// </summary>
        public const String  AnyLanguage          = "*";

        /// <summary>
        /// The time server this node asks when nothing says otherwise.
        /// </summary>
        /// <remarks>
        /// The Physikalisch-Technische Bundesanstalt, which is one of the few
        /// public NTS servers that is also a legal time source somewhere.
        /// </remarks>
        public const String  DefaultHostname      = "ptbtime1.ptb.de";

        /// <summary>
        /// The time servers this node asks when its configuration names none.
        /// </summary>
        /// <remarks>
        /// All four of the PTB's, as one band: they are peers, not a first
        /// choice and a fallback, and putting them in separate bands would say
        /// something about them that is not true.
        ///
        /// Four rather than one because one host being rebooted should not
        /// leave this node without a clock, and because two servers that agree
        /// catch what one server cannot: a server that is wrong rather than
        /// absent.
        ///
        /// <see cref="DefaultHostname"/> is the first of them, and is what a
        /// single-server client still uses.
        /// </remarks>
        public static readonly IReadOnlyList<String>  DefaultHostnames = [
                                                          "ptbtime1.ptb.de",
                                                          "ptbtime2.ptb.de",
                                                          "ptbtime3.ptb.de",
                                                          "ptbtime4.ptb.de"
                                                      ];

        /// <summary>
        /// How many of them have to answer, when the configuration says
        /// nothing: two, so that one host being away is survivable and one
        /// host being wrong is visible.
        /// </summary>
        public const Byte  DefaultMinServers = 2;

        /// <summary>
        /// The longest an exchange may be allowed to take, in seconds. An hour
        /// is not a timeout any more, and zero is not one either.
        /// </summary>
        public const Double  MaxTimeoutSeconds    = 3600;

        /// <summary>
        /// How often the clock may be checked at most and at least, in seconds:
        /// ten seconds, which is already more than a time server asks to be
        /// bothered, and once a day.
        /// </summary>
        public const Double  MinCheckEverySeconds = 10;
        public const Double  MaxCheckEverySeconds = 86400;

        /// <summary>
        /// The disagreement between time servers that may be agreed on before
        /// it is written down, in seconds: a millisecond at the least, an hour
        /// at the most.
        /// </summary>
        public const Double  MinDeviationSeconds  = 0.001;
        public const Double  MaxDeviationSeconds  = 3600;

        /// <summary>
        /// How far off this node's clock may be and still keep legal time, in
        /// seconds, and how old the check behind it may be.
        /// </summary>
        public const Double  MinToleranceSeconds  = 0.001;
        public const Double  MaxToleranceSeconds  = 60;
        public const Double  MinMaxAgeSeconds     = 10;
        public const Double  MaxMaxAgeSeconds     = 86400;

        /// <summary>
        /// How many checks in a row may produce no time before that is written
        /// down, when nobody says otherwise: the white paper's five, for every
        /// group.
        /// </summary>
        public const UInt16  DefaultErrorLogging  = 5;

        /// <summary>
        /// How many checks in a row may produce no time before what rests on a
        /// group's time is limited, when nobody says otherwise: the white
        /// paper's ten - for the legal group, whose time a dynamic tariff
        /// rests on, and for every group it names no number for.
        /// </summary>
        public const UInt16  DefaultMaxErrors     = 10;

        /// <summary>
        /// The same for the "local" group, by the white paper: fifty, because
        /// what rests on it is load management, which a station can do without
        /// for a while, and which stopping costs more than a tariff.
        /// </summary>
        public const UInt16  DefaultLocalMaxErrors = 50;

        /// <summary>
        /// The id of the group the white paper names for load management.
        /// </summary>
        public const String  LocalId              = "local";

        /// <summary>
        /// The fewest and the most checks in a row a group may be told to
        /// count to: one, and as many as the white paper's UInt16 holds.
        /// </summary>
        public const UInt16  MinErrorCount        = 1;
        public const UInt16  MaxErrorCount        = UInt16.MaxValue;

        #endregion

        #region Properties

        /// <summary>
        /// Whether this section takes the legal time authority away, rather
        /// than not mentioning it.
        /// </summary>
        /// <remarks>
        /// Said with "legalTimeAuthority": null, or with nothing between the
        /// quotes - which is what a page sends for an emptied field. Anywhere
        /// else in a section a null means "the file does not say", and here it
        /// meant that too: the authority was gone until the next start and back
        /// after it, the file never having been told. The Modbus/TLS energy
        /// meter found it, and had this before it was a node.
        /// </remarks>
        public Boolean  RemovesLegalTimeAuthority  { get; init; }

        /// <summary>
        /// Whether this section takes the display name away, rather than not
        /// mentioning it - by the same rule as the authority.
        /// </summary>
        public Boolean  RemovesDisplayName         { get; init; }

        /// <summary>
        /// The keys a save of this section takes out of the file rather than
        /// leaving them as they are.
        /// </summary>
        /// <remarks>
        /// The authority, when it is taken away. And the list of servers when a
        /// lone hostname replaces it: this node makes a group of one of that
        /// hostname at once, and a file keeping its list beside the hostname
        /// would make the list again at the next start, which is not what was
        /// saved.
        /// </remarks>
        public IEnumerable<String> RemovedKeys
        {
            get
            {

                if (RemovesLegalTimeAuthority)
                    yield return "legalTimeAuthority";

                if (RemovesDisplayName)
                    yield return "displayName";

                if (Hostname is not null && Servers is null)
                    yield return "servers";

            }
        }

        #endregion


        #region (static) TryParse(JSON, out Configuration, out Error, Path = "nts")

        /// <summary>
        /// The "nts" section, or one group of it, or the one sentence that says
        /// what is wrong with it.
        /// </summary>
        /// <param name="Path">Where it is in the file, for the sentence: "nts.groups.local".</param>
        public static Boolean TryParse(JObject                                    JSON,
                                       [NotNullWhen(true)]  out NTSConfiguration?  Configuration,
                                       [NotNullWhen(false)] out String?            Error,
                                       String                                     Path = SectionName)
        {

            Configuration  = null;
            Error          = null;

            if (!ConfigurationReader.TryReadBoolean(JSON, "enabled",         Path,      out var enabled,   out Error) ||
                !ConfigurationReader.TryReadString (JSON, "hostname",        Path, 253, out var hostname,  out Error) ||
                !ConfigurationReader.TryReadPort   (JSON, "ntsKEPort",       Path,      out var ntsKEPort, out Error) ||
                !ConfigurationReader.TryReadPort   (JSON, "ntpPort",         Path,      out var ntpPort,   out Error) ||
                !ConfigurationReader.TryReadSeconds(JSON, "timeoutSeconds",  Path, 0.1, MaxTimeoutSeconds, out var timeout, out Error) ||
                !ConfigurationReader.TryReadSeconds(JSON, "checkEverySeconds", Path, MinCheckEverySeconds, MaxCheckEverySeconds, out var checkEvery, out Error) ||
                !ConfigurationReader.TryReadSeconds(JSON, "legalTimeToleranceSeconds", Path, MinToleranceSeconds, MaxToleranceSeconds, out var tolerance, out Error) ||
                !ConfigurationReader.TryReadSeconds(JSON, "legalTimeMaxAgeSeconds", Path, MinMaxAgeSeconds, MaxMaxAgeSeconds, out var maxAge, out Error) ||
                !ConfigurationReader.TryReadString (JSON, "legalTimeAuthority", Path, MaxAuthorityLength, out var authority, out Error) ||
                !ConfigurationReader.TryReadByte   (JSON, "minServers",         Path,                     out var minServers, out Error) ||
                !ConfigurationReader.TryReadSeconds(JSON, "maxDeviationSeconds", Path, MinDeviationSeconds, MaxDeviationSeconds, out var maxDeviation, out Error) ||
                !ConfigurationReader.TryReadUInt32 (JSON, "errorLogging",        Path, MinErrorCount, MaxErrorCount, out var errorLogging, out Error) ||
                !ConfigurationReader.TryReadUInt32 (JSON, "maxErrors",           Path, MinErrorCount, MaxErrorCount, out var maxErrors,    out Error) ||
                !TryReadDisplayName                (JSON,                        Path,                     out var displayName, out Error) ||
                !TryReadOffsetReportingThreshold   (JSON,                        Path,                     out var threshold,   out Error) ||
                !TryReadPreflight                  (JSON,                        Path,                     out var preflight,   out Error))
            {
                return false;
            }

            // Named, and nothing in it: taken away. See RemovesLegalTimeAuthority.
            var removesAuthority = authority is null &&
                                   JSON.TryGetValue("legalTimeAuthority", out var authorityToken) &&
                                   authorityToken.Type is JTokenType.Null or JTokenType.String;

            var removesName      = displayName is null &&
                                   JSON.TryGetValue("displayName", out var nameToken) &&
                                   nameToken.Type is JTokenType.Null or JTokenType.String;

            #region The servers, when there is a list of them

            List<NTSServerConfiguration>? servers = null;

            if (JSON.TryGetValue("servers", out var serversToken))
            {

                if (serversToken is not JArray serverArray)
                {
                    Error = $"'{Path}.servers' must be a list!";
                    return false;
                }

                servers = [];

                for (var i = 0; i < serverArray.Count; i++)
                {

                    if (!NTSServerConfiguration.TryParse(serverArray[i], i, out var server, out Error, Path))
                        return false;

                    // An id names one server: two of the same would be one
                    // instance to a CSMS for two servers.
                    var first = server.Id is null ? -1 : servers.FindIndex(other => other.Id == server.Id);

                    if (first >= 0)
                    {
                        Error = $"'{Path}.servers[{i}].id': '{server.Id}' is the id of '{Path}.servers[{first}]' already.";
                        return false;
                    }

                    // Legal time is what calibration law rests on: never the
                    // word of a server nobody authenticated (the white paper
                    // "Secure Time Synchronization", section 3.2.4).
                    if (server.Protection == org.GraphDefined.Vanaheimr.Norn.Monitoring.NTPProtection.None &&
                        Path == NTSSection.PathOf(NTSGroup.LegalId))
                    {
                        Error = $"'{Path}.servers[{i}].mode': the group '{NTSGroup.LegalId}' never asks a server in mode {TimeServerModes.NTP}, without any authentication.";
                        return false;
                    }

                    servers.Add(server);

                }

                // An empty list is not the same as no list: it says "ask nobody",
                // which is what switching NTS off is for and is almost certainly
                // a mistake here.
                if (servers.Count == 0)
                {
                    Error = $"'{Path}.servers' is empty: name a server, or set '{Path}.enabled' to false.";
                    return false;
                }

                if (minServers > servers.Count(server => server.Enabled))
                {
                    Error = $"'{Path}.minServers' is {minServers}, which is more servers than '{Path}.servers' has switched on.";
                    return false;
                }

            }

            // A lone hostname is a group of one (see ToGroup), and the same holds
            // for it as for a list: a quorum it can never reach is worth saying
            // while somebody is reading the file, not at the first
            // synchronisation, which could only ever report one server short.
            else if (hostname is not null && minServers > 1)
            {
                Error = $"'{Path}.minServers' is {minServers}, which is more servers than a lone '{Path}.hostname' is.";
                return false;
            }

            #endregion

            DomainName? domainName = null;

            if (hostname is not null && !DomainName.TryParse(hostname, out domainName, out var problem))
            {
                Error = $"'{Path}.hostname': {problem}";
                return false;
            }

            Configuration = new NTSConfiguration(
                                enabled,
                                domainName,
                                ntsKEPort,
                                ntpPort,
                                timeout,
                                checkEvery,
                                authority,
                                tolerance,
                                maxAge,
                                servers,
                                minServers,
                                maxDeviation,
                                displayName,
                                (UInt16?) errorLogging,
                                (UInt16?) maxErrors,
                                threshold,
                                preflight
                            ) {
                                RemovesLegalTimeAuthority = removesAuthority,
                                RemovesDisplayName        = removesName
                            };

            return true;

        }

        #endregion

        #region (static) DefaultGroup()

        /// <summary>
        /// The group a node asks when nothing has said otherwise.
        /// </summary>
        public static TimeSourceGroup DefaultGroup()

            => new ("legal",
                    DefaultHostnames.Select(hostname => new NTSServerEndpoint(DomainName.Parse(hostname))),
                    DefaultMinServers);

        #endregion

        #region ToGroup(FallbackHostname, Id = "legal")

        /// <summary>
        /// The time servers of this section as a group that can be asked.
        /// </summary>
        /// <remarks>
        /// Called "legal" unless said otherwise, after the white paper's
        /// well-known group, because that is the clock billing and certificate
        /// validity hang off. A group for load balancing is "local", by the
        /// same white paper.
        ///
        /// A section that names a single hostname and no list becomes a group of
        /// one. That is a worse arrangement than four servers and it is the one
        /// every existing configuration file already has, so it keeps working
        /// rather than becoming an error at the next start.
        ///
        /// A section that names no quorum is held to two, as the default group
        /// is - or to all of its servers, when it has fewer switched on. It used
        /// to be held to one, so that writing out the PTB's four, which are the
        /// default, made a group that believed whichever of them answered.
        /// </remarks>
        /// <param name="FallbackHostname">The server to use when the section names none at all.</param>
        /// <param name="Id">The group's name.</param>
        public TimeSourceGroup ToGroup(DomainName  FallbackHostname,
                                       String      Id = "legal")
        {

            NTSServerEndpoint[] sources = Servers is not null
                                              ? [.. Servers.Select(server => server.ToEndpoint())]
                                              : [ new NTSServerEndpoint(
                                                      Hostname ?? FallbackHostname,
                                                      NTSKEPort,
                                                      NTPPort
                                                  ) ];

            return new (Id,
                        sources,
                        MinServers ?? QuorumFor(DefaultMinServers, sources),
                        MaxDeviation);

        }

        #endregion

        #region ServerIdsIn(Group)

        /// <summary>
        /// The id of every server this section makes the group ask, in the
        /// order of <see cref="ToGroup"/> - or null where it says nothing about
        /// the servers, and the group keeps those it has.
        /// </summary>
        /// <remarks>
        /// A lone hostname is a group of one, whose server is
        /// "&lt;group&gt;-1": the hostname form has no place for an id.
        /// </remarks>
        /// <param name="Group">The group's name.</param>
        public IReadOnlyList<String>? ServerIdsIn(String Group)

            => Servers  is not null ? NTSServerConfiguration.IdsOf(Group, Servers.Select(server => server.Id))
             : Hostname is not null ? NTSServerConfiguration.IdsOf(Group, [ null ])
             : null;

        #endregion

        #region OverriddenBy(Update)

        /// <summary>
        /// This section with another laid over it: the other's value for each
        /// key it names, and this one's for each key it does not.
        /// </summary>
        /// <remarks>
        /// What a save that sends part of the section amounts to, and what the
        /// file says once that part is merged into it. The list of servers is
        /// one value and is replaced whole, as it is in the file - and dropped
        /// when a lone hostname takes its place, as it is taken out of the file.
        /// An authority taken away is taken away, and not kept from before.
        /// </remarks>
        /// <param name="Update">The section laid over this one.</param>
        public NTSConfiguration OverriddenBy(NTSConfiguration Update)

            => new (Update.Enabled             ?? Enabled,
                    Update.Hostname            ?? Hostname,
                    Update.NTSKEPort           ?? NTSKEPort,
                    Update.NTPPort             ?? NTPPort,
                    Update.Timeout             ?? Timeout,
                    Update.CheckEvery          ?? CheckEvery,
                    Update.RemovesLegalTimeAuthority
                        ? null
                        : Update.LegalTimeAuthority ?? LegalTimeAuthority,
                    Update.LegalTimeTolerance  ?? LegalTimeTolerance,
                    Update.LegalTimeMaxAge     ?? LegalTimeMaxAge,
                    Update.Servers             ?? (Update.Hostname is not null ? null : Servers),
                    Update.MinServers          ?? MinServers,
                    Update.MaxDeviation        ?? MaxDeviation,
                    Update.RemovesDisplayName
                        ? null
                        : Update.DisplayName ?? DisplayName,
                    Update.ErrorLogging        ?? ErrorLogging,
                    Update.MaxErrors           ?? MaxErrors,
                    Update.OffsetReportingThreshold ?? OffsetReportingThreshold,
                    Update.Preflight           ?? Preflight);

        #endregion

        #region (static) QuorumFor(Wanted, Servers)

        /// <summary>
        /// The quorum a group of these servers can be held to: the one wanted,
        /// or all of them when fewer are switched on.
        /// </summary>
        /// <remarks>
        /// Lowered rather than refused, because this is for a quorum nobody
        /// named in the section at hand - the default, or one an earlier section
        /// set. A quorum a section names itself is checked against its servers
        /// when it is read, and refused there.
        /// </remarks>
        /// <param name="Wanted">The quorum wanted.</param>
        /// <param name="Servers">The servers of the group, switched on or not.</param>
        public static Byte QuorumFor(Byte                            Wanted,
                                     IEnumerable<NTSServerEndpoint>  Servers)

            => (Byte) Math.Max(1, Math.Min(Wanted, Servers.Count(server => server.Enabled)));

        #endregion

        #region (static) DefaultMaxErrorsOf(Id)

        /// <summary>
        /// How many checks in a row a group may produce no time before what
        /// rests on it is limited, when the file names no number: fifty for the
        /// "local" group and ten for every other, as the white paper has it.
        /// </summary>
        /// <param name="Id">The group's id.</param>
        public static UInt16 DefaultMaxErrorsOf(String Id)

            => Id == LocalId
                   ? DefaultLocalMaxErrors
                   : DefaultMaxErrors;

        #endregion

        #region ToJSON()

        /// <summary>
        /// The section as it is written to the file; what this node was not
        /// told about is not written.
        /// </summary>
        public JObject ToJSON()
        {

            var json = new JObject();

            if (Enabled.HasValue)      json.Add("enabled",         Enabled.  Value);
            if (Hostname is not null)  json.Add("hostname",        Hostname. ToString());
            if (Servers  is not null)  json.Add("servers",         new JArray(Servers.Select(server => server.ToJSON())));
            if (MinServers.HasValue)   json.Add("minServers",      MinServers.  Value);
            if (MaxDeviation.HasValue) json.Add("maxDeviationSeconds", MaxDeviation.Value.TotalSeconds);
            if (ErrorLogging.HasValue) json.Add("errorLogging",    ErrorLogging.Value);
            if (MaxErrors.   HasValue) json.Add("maxErrors",       MaxErrors.   Value);
            if (NTSKEPort.HasValue)    json.Add("ntsKEPort",       NTSKEPort.Value.ToUInt16());
            if (NTPPort.  HasValue)    json.Add("ntpPort",         NTPPort.  Value.ToUInt16());
            if (Timeout.  HasValue)    json.Add("timeoutSeconds",  Timeout.  Value.TotalSeconds);

            if (CheckEvery.HasValue)          json.Add("checkEverySeconds",           CheckEvery.        Value.TotalSeconds);
            if (LegalTimeAuthority is not null) json.Add("legalTimeAuthority",        LegalTimeAuthority);
            if (LegalTimeTolerance.HasValue)  json.Add("legalTimeToleranceSeconds",   LegalTimeTolerance.Value.TotalSeconds);
            if (LegalTimeMaxAge.   HasValue)  json.Add("legalTimeMaxAgeSeconds",      LegalTimeMaxAge.   Value.TotalSeconds);

            if (OffsetReportingThreshold.HasValue)
                json.Add(OffsetReportingThresholdKey, OffsetReportingThreshold.Value == TimeSpan.Zero
                                                          ? new JValue(false)
                                                          : new JValue((Int64) OffsetReportingThreshold.Value.TotalSeconds));

            if (Preflight.HasValue)
                json.Add(PreflightKey,                Preflight.Value == TimeSpan.Zero
                                                          ? new JValue(false)
                                                          : new JValue((Int64) Preflight.Value.TotalSeconds));

            if (DisplayName is not null)      json.Add("displayName",                 DisplayNameJSON(DisplayName));

            return json;

        }

        #endregion

        #region (static) TryReadDisplayName(JSON, Path, out DisplayName, out Error)

        /// <summary>
        /// The optional "displayName" of a group: a plain string for every
        /// language, or an object of a text by language - "en", "de", "de-at".
        /// </summary>
        /// <remarks>
        /// Blank texts count as absent, as everywhere else in the file, and so
        /// does an object holding nothing but those. A language is told apart
        /// regardless of case, and kept in lower case.
        /// </remarks>
        /// <param name="JSON">The group.</param>
        /// <param name="Path">Where the group is in the file, for the sentence.</param>
        /// <param name="DisplayName">The texts by language, "*" for every language; null where there are none.</param>
        public static Boolean TryReadDisplayName(JObject                                   JSON,
                                                 String                                    Path,
                                                 out IReadOnlyDictionary<String, String>?  DisplayName,
                                                 [NotNullWhen(false)] out String?          Error)
        {

            DisplayName  = null;
            Error        = null;

            if (!JSON.TryGetValue("displayName", out var token) || token.Type == JTokenType.Null)
                return true;

            var texts = new Dictionary<String, String>();

            if (token.Type == JTokenType.String)
                texts[AnyLanguage] = token.Value<String>() ?? "";

            else if (token is JObject byLanguage)
            {
                foreach (var (language, text) in byLanguage)
                {

                    if (!IsLanguage(language))
                    {
                        Error = $"'{Path}.displayName.{language}': '{language}' is not a language, which is written like \"en\", \"de\" or \"de-at\".";
                        return false;
                    }

                    if (text?.Type is not (JTokenType.String or JTokenType.Null))
                    {
                        Error = $"'{Path}.displayName.{language}' must be a string.";
                        return false;
                    }

                    texts[language.ToLowerInvariant()] = text?.Value<String>() ?? "";

                }
            }

            else
            {
                Error = $"'{Path}.displayName' must be a string, or an object of a string by language.";
                return false;
            }

            foreach (var (language, text) in texts.ToArray())
            {

                var trimmed = text.Trim();

                if (trimmed.Length == 0)
                    texts.Remove(language);

                else if (trimmed.Length > MaxDisplayNameLength)
                {
                    Error = $"'{Path}.displayName' is longer than {MaxDisplayNameLength} characters.";
                    return false;
                }

                else
                    texts[language] = trimmed;

            }

            DisplayName = texts.Count > 0 ? texts : null;
            return true;

        }

        #endregion

        #region (static) TryReadOffsetReportingThreshold(JSON, Path, out Threshold, out Error)

        /// <summary>
        /// The optional "offsetReportingThresholdSeconds" of the legal group: a
        /// whole number of seconds, or false - or nothing between the quotes,
        /// which is what a page sends for an emptied field - for never.
        /// </summary>
        /// <remarks>
        /// Never is a value of its own and not the key left out, which keeps
        /// the five seconds every node has without being told: a save that
        /// takes the key out of the file would not say "never" to the next
        /// start.
        /// </remarks>
        /// <param name="JSON">The group.</param>
        /// <param name="Path">Where the group is in the file, for the sentence.</param>
        /// <param name="Threshold">The threshold, TimeSpan.Zero for never, or null where the group says nothing.</param>
        public static Boolean TryReadOffsetReportingThreshold(JObject                           JSON,
                                                              String                            Path,
                                                              out TimeSpan?                     Threshold,
                                                              [NotNullWhen(false)] out String?  Error)
        {

            Threshold  = null;
            Error      = null;

            if (!JSON.TryGetValue(OffsetReportingThresholdKey, out var token) || token.Type == JTokenType.Null)
                return true;

            if ((token.Type == JTokenType.Boolean && !token.Value<Boolean>()) ||
                (token.Type == JTokenType.String  && token.Value<String>()?.Trim().Length == 0))
            {
                Threshold = TimeSpan.Zero;
                return true;
            }

            if (!ConfigurationReader.TryReadUInt32(JSON, OffsetReportingThresholdKey, Path, MinOffsetReportingThresholdSeconds, MaxOffsetReportingThresholdSeconds, out var seconds, out _))
            {
                Error = $"'{Path}.{OffsetReportingThresholdKey}' must be a whole number of seconds between {MinOffsetReportingThresholdSeconds} and {MaxOffsetReportingThresholdSeconds}, or false for never.";
                return false;
            }

            Threshold = TimeSpan.FromSeconds(seconds!.Value);
            return true;

        }

        #endregion

        #region (static) TryReadPreflight(JSON, Path, Preflight, out Error)

        /// <summary>
        /// The optional "preflightSeconds" of a group: a whole number of seconds
        /// without a round after which its servers are first sent a query whose
        /// answer is ignored, or false - or nothing between the quotes - for
        /// never.
        /// </summary>
        /// <remarks>
        /// Never is a value of its own, as for the reporting threshold: a page
        /// that empties the field says never, and a save keeps saying it.
        /// </remarks>
        /// <param name="JSON">The group.</param>
        /// <param name="Path">Where the group is in the file, for the sentence.</param>
        /// <param name="Preflight">The time, TimeSpan.Zero for never, or null where the group says nothing.</param>
        public static Boolean TryReadPreflight(JObject                           JSON,
                                               String                            Path,
                                               out TimeSpan?                     Preflight,
                                               [NotNullWhen(false)] out String?  Error)
        {

            Preflight  = null;
            Error      = null;

            if (!JSON.TryGetValue(PreflightKey, out var token) || token.Type == JTokenType.Null)
                return true;

            if ((token.Type == JTokenType.Boolean && !token.Value<Boolean>()) ||
                (token.Type == JTokenType.String  && token.Value<String>()?.Trim().Length == 0))
            {
                Preflight = TimeSpan.Zero;
                return true;
            }

            if (!ConfigurationReader.TryReadUInt32(JSON, PreflightKey, Path, MinPreflightSeconds, MaxPreflightSeconds, out var seconds, out _))
            {
                Error = $"'{Path}.{PreflightKey}' must be a whole number of seconds between {MinPreflightSeconds} and {MaxPreflightSeconds}, or false for never.";
                return false;
            }

            Preflight = TimeSpan.FromSeconds(seconds!.Value);
            return true;

        }

        #endregion

        #region (static) DisplayNameJSON(DisplayName)

        /// <summary>
        /// A display name as the file writes it: a plain string where it is
        /// the same in every language, an object by language otherwise.
        /// </summary>
        public static JToken DisplayNameJSON(IReadOnlyDictionary<String, String> DisplayName)

            => DisplayName.Count == 1 && DisplayName.TryGetValue(AnyLanguage, out var text)
                   ? new JValue(text)
                   : new JObject(DisplayName.Select(byLanguage => new JProperty(byLanguage.Key, byLanguage.Value)));

        #endregion

        #region (static) IsLanguage(Text)

        /// <summary>
        /// Whether a text is a language as a display name is written under: two
        /// or three letters, and optionally a region or script after a hyphen -
        /// or "*" for every language.
        /// </summary>
        public static Boolean IsLanguage(String Text)

            => Text == AnyLanguage ||
               System.Text.RegularExpressions.Regex.IsMatch(Text, "^[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8})*$");

        #endregion

    }

}
