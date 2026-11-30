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
using System.Security.Authentication;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using cloud.charging.open.protocols.WWCP.Node.Logins;
using cloud.charging.open.protocols.WWCP.Node.Connections;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Configuration
{

    /// <summary>
    /// The section of the configuration file of a node about one of its
    /// servers others connect to (see <see cref="Serving.InboundServer"/>): the
    /// WebSocket server whoever speaks a protocol with it connects to - OCPP,
    /// OCPI, Modbus -, and whether they may connect over the SSH subsystem of
    /// that protocol as well.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Whether the server listens, where, how a client may say who it is - by
    /// HTTP authentication without TLS or over it, or by its TLS client
    /// certificate -, which subprotocols it offers of those the node speaks,
    /// the names it is reached under, the oldest TLS accepted, how many may be
    /// connected at once, how often a silent connection is pinged, what is
    /// logged, SSH, and HTTP/3. Who a client is, is its WebSocket login.
    /// </para>
    /// <para>
    /// <b>Switched off unless somebody says otherwise</b>: it opens a port to a
    /// network rather than reaching out to one.
    /// </para>
    /// <para>
    /// As in every section, null means "the file does not say", and the
    /// defaults of the node stand: a field the file does not have is what it
    /// was before there was such a field, and a section is written with the
    /// fields it says, and no others.
    /// </para>
    /// </remarks>
    /// <param name="Enabled">Whether the server listens.</param>
    /// <param name="Address">The IP address it listens on.</param>
    /// <param name="TCPPort">The TCP port it listens on.</param>
    /// <param name="ClientAuthentication">How a client may say who it is.</param>
    /// <param name="CheckCertificateRevocation">Whether a TLS client certificate is checked for revocation.</param>
    /// <param name="SSH">Whether, and how, a client may connect over the SSH subsystem of the protocol as well.</param>
    /// <param name="Subprotocols">Which subprotocols are offered, of those the node speaks; all of them where null.</param>
    /// <param name="ReachableAs">The names and addresses the clients reach this server under - what its certificate has to be valid for.</param>
    /// <param name="MinimumTLSVersion">The oldest version of TLS accepted.</param>
    /// <param name="MaxConnections">How many clients may be connected at once; the transport's own limit where null.</param>
    /// <param name="PingEvery">How often a silent connection is pinged, which is how a client that went away is noticed; the transport's own where null.</param>
    /// <param name="Logging">What of this server ends up in the event log.</param>
    /// <param name="HTTP3">Whether WebSockets are taken over HTTP/3 as well, on the UDP port of the same number; not where not said.</param>
    public sealed record MessageServerConfiguration(Boolean?                                       Enabled                      = null,
                                                    IPAddress?                                     Address                      = null,
                                                    IPPort?                                        TCPPort                      = null,
                                                    IReadOnlyList<WebSocketClientAuthentication>?  ClientAuthentication         = null,
                                                    Boolean?                                       CheckCertificateRevocation   = null,
                                                    MessageServerSSH?                              SSH                          = null,
                                                    IReadOnlyList<String>?                         Subprotocols                 = null,
                                                    IReadOnlyList<String>?                         ReachableAs                  = null,
                                                    SslProtocols?                                  MinimumTLSVersion            = null,
                                                    UInt32?                                        MaxConnections               = null,
                                                    TimeSpan?                                      PingEvery                    = null,
                                                    MessageServerLogging?                          Logging                      = null,
                                                    Boolean?                                       HTTP3                        = null)
    {

        #region Data

        /// <summary>
        /// The name of the section where a node has one server others connect
        /// to: "webSocketServer".
        /// </summary>
        public const String  DefaultSectionName  = "webSocketServer";

        /// <summary>
        /// The name of the SSH object within it: "ssh": { "enabled": true }.
        /// </summary>
        public const String  SSHFieldName        = MessageServerSSH.FieldName;

        /// <summary>
        /// How a client may authenticate where nothing says otherwise: every way.
        /// </summary>
        public static readonly WebSocketClientAuthentication[]  DefaultClientAuthentication  = WebSocketClientAuthentications.All;

        /// <summary>
        /// The oldest TLS accepted where nothing says otherwise: TLS 1.2.
        /// </summary>
        public const           SslProtocols  DefaultMinimumTLSVersion  = SslProtocols.Tls12 | SslProtocols.Tls13;

        /// <summary>
        /// The most clients a server may be told to take at once.
        /// </summary>
        public const           UInt32        MaxMaxConnections         = 10000;

        /// <summary>
        /// The most names a server may be reached under, and the longest name.
        /// </summary>
        public const           Int32         MaxReachableAs            = 32;
        public const           Int32         MaxNameLength             = 253;

        /// <summary>
        /// The most subprotocols a section may name, and the longest one.
        /// </summary>
        public const           Int32         MaxSubprotocols           = 32;
        public const           Int32         MaxSubprotocolLength      = 64;

        /// <summary>
        /// The shortest and the longest time between two pings.
        /// </summary>
        public const           Double        MinPingEverySeconds       = 5;
        public const           Double        MaxPingEverySeconds       = 3600;

        #endregion

        #region Properties

        /// <summary>
        /// Whether the server listens.
        /// </summary>
        public Boolean IsEnabled
            => Enabled == true;

        /// <summary>
        /// Whether a client may connect over SSH as well.
        /// </summary>
        public Boolean TakesSSH
            => SSH?.IsEnabled == true;

        /// <summary>
        /// Whether WebSockets are taken over HTTP/3 as well.
        /// </summary>
        public Boolean TakesHTTP3
            => HTTP3 == true;

        /// <summary>
        /// Whether this section says anything at all.
        /// </summary>
        public Boolean IsEmpty

            => Enabled                    is null &&
               Address                    is null &&
               TCPPort                    is null &&
               ClientAuthentication       is null &&
               CheckCertificateRevocation is null &&
               (SSH     is null || SSH.    IsEmpty) &&
               Subprotocols               is null &&
               ReachableAs                is null &&
               MinimumTLSVersion          is null &&
               MaxConnections             is null &&
               PingEvery                  is null &&
               (Logging is null || Logging.IsEmpty) &&
               HTTP3                      is null;

        #endregion


        #region TryParse(JSON, SectionName, out Configuration, out Error, KnownSubprotocols = null, NodeNoun = null)

        /// <summary>
        /// The section, or the one sentence that says what is wrong with it.
        /// </summary>
        /// <param name="JSON">The section, as the file has it.</param>
        /// <param name="SectionName">What the section is called in the file, for what is said of it.</param>
        /// <param name="Configuration">The section.</param>
        /// <param name="Error">What is wrong with it.</param>
        /// <param name="KnownSubprotocols">The subprotocols the node speaks, which the section may choose from; any where null.</param>
        /// <param name="NodeNoun">What the node is called where something is said of it.</param>
        public static Boolean TryParse(JObject                                              JSON,
                                       String                                               SectionName,
                                       [NotNullWhen(true)]  out MessageServerConfiguration?  Configuration,
                                       [NotNullWhen(false)] out String?                      Error,
                                       IReadOnlyList<String>?                               KnownSubprotocols   = null,
                                       String?                                              NodeNoun            = null)
        {

            Configuration = null;

            if (!ConfigurationReader.TryReadBoolean(JSON, "enabled",                     SectionName, out var enabled,      out Error) ||
                !ConfigurationReader.TryReadPort   (JSON, "port",                        SectionName, out var port,         out Error) ||
                !ConfigurationReader.TryReadBoolean(JSON, "http3",                       SectionName, out var http3,        out Error) ||
                !ConfigurationReader.TryReadBoolean(JSON, "checkCertificateRevocation",  SectionName, out var checkCRL,     out Error) ||
                !ConfigurationReader.TryReadUInt32 (JSON, "maxConnections",              SectionName, 1, MaxMaxConnections, out var maxConnections, out Error) ||
                !ConfigurationReader.TryReadSeconds(JSON, "pingEverySeconds",            SectionName, MinPingEverySeconds, MaxPingEverySeconds, out var pingEvery, out Error) ||
                !ConfigurationReader.TryReadString (JSON, "address",                     SectionName, 45, out var addressText,    out Error) ||
                !ConfigurationReader.TryReadString (JSON, "minTLSVersion",               SectionName, 8,  out var tlsVersionText, out Error) ||
                !ConfigurationReader.TryReadStrings(JSON, "subprotocols",                SectionName, MaxSubprotocols, MaxSubprotocolLength, out var subprotocols, out Error) ||
                !ConfigurationReader.TryReadStrings(JSON, "reachableAs",                 SectionName, MaxReachableAs,  MaxNameLength,        out var reachableAs,  out Error))
            {
                return false;
            }

            #region The interface to listen on

            IPAddress? address = null;

            if (addressText is not null && (address = IPAddress.TryParse(addressText)) is null)
            {
                Error = $"'{SectionName}.address' must be an IP address, e.g. \"0.0.0.0\" for every interface.";
                return false;
            }

            #endregion

            #region The oldest version of TLS accepted

            SslProtocols? minimumTLSVersion = null;

            if (tlsVersionText is not null)
            {

                minimumTLSVersion = tlsVersionText switch {
                                        "1.2"  => SslProtocols.Tls12 | SslProtocols.Tls13,
                                        "1.3"  => SslProtocols.Tls13,
                                        _      => null
                                    };

                if (!minimumTLSVersion.HasValue)
                {
                    Error = $"'{SectionName}.minTLSVersion' must be \"1.2\" or \"1.3\". Nothing older than TLS 1.2 is offered.";
                    return false;
                }

            }

            #endregion

            #region Which subprotocols are offered

            if (subprotocols is not null &&
                !TryCheckSubprotocols(subprotocols, $"{SectionName}.subprotocols", "or a client has nothing to ask for", KnownSubprotocols, NodeNoun, out subprotocols, out Error))
            {
                return false;
            }

            #endregion

            #region How a client may authenticate

            IReadOnlyList<WebSocketClientAuthentication>? clientAuthentication = null;

            if (JSON["clientAuthentication"] is JToken authenticationToken && authenticationToken.Type != JTokenType.Null)
            {

                var ways = $"{String.Join(", ", WebSocketClientAuthentications.Names.Select(name => $"\"{name}\""))}";

                if (authenticationToken is not JArray authenticationArray)
                {
                    Error = $"'{SectionName}.clientAuthentication' must be an array of the ways a client may authenticate: {ways}.";
                    return false;
                }

                var authentications = new List<WebSocketClientAuthentication>();

                foreach (var token in authenticationArray)
                {

                    if (token.Type != JTokenType.String ||
                        !WebSocketClientAuthentications.TryParse(token.Value<String>(), out var authentication))
                    {
                        Error = $"'{SectionName}.clientAuthentication': {token.ToString(Newtonsoft.Json.Formatting.None)} is no way a client may authenticate; they are {ways}.";
                        return false;
                    }

                    if (!authentications.Contains(authentication))
                        authentications.Add(authentication);

                }

                if (authentications.Count == 0)
                {
                    Error = $"'{SectionName}.clientAuthentication' must allow at least one way, or no client can connect at all. Switch the server off instead.";
                    return false;
                }

                clientAuthentication = [.. authentications.Order()];

            }

            #endregion

            #region The names the clients reach this server under

            if (reachableAs is not null)
            {

                foreach (var name in reachableAs)
                {
                    if (!IPAddress.TryParse(name, out _) &&
                        !DomainName.TryParse(name, out _, out var problem))
                    {
                        Error = $"'{SectionName}.reachableAs': '{name}' is neither an IP address nor a domain name. {problem}";
                        return false;
                    }
                }

                reachableAs = [.. reachableAs.Distinct(StringComparer.OrdinalIgnoreCase)];

            }

            #endregion

            #region What of this server ends up in the event log

            MessageServerLogging? logging = null;

            if (JSON[MessageServerLogging.FieldName] is JToken loggingToken && loggingToken.Type != JTokenType.Null)
            {

                if (loggingToken is not JObject loggingJSON)
                {
                    Error = $"'{SectionName}.{MessageServerLogging.FieldName}' must be a JSON object.";
                    return false;
                }

                if (!MessageServerLogging.TryParse(loggingJSON, $"{SectionName}.{MessageServerLogging.FieldName}", out logging, out Error))
                    return false;

            }

            #endregion

            #region The protocol over SSH

            MessageServerSSH? ssh = null;

            if (JSON[SSHFieldName] is JToken sshToken && sshToken.Type != JTokenType.Null)
            {

                if (sshToken is not JObject sshJSON)
                {
                    Error = $"'{SectionName}.{SSHFieldName}' must be a JSON object, e.g. {{ \"enabled\": true }}.";
                    return false;
                }

                if (!MessageServerSSH.TryParse(sshJSON, $"{SectionName}.{SSHFieldName}", out ssh, out Error, KnownSubprotocols, NodeNoun))
                    return false;

            }

            #endregion

            Configuration = new MessageServerConfiguration(
                                enabled,
                                address,
                                port,
                                clientAuthentication,
                                checkCRL,
                                ssh,
                                subprotocols,
                                reachableAs,
                                minimumTLSVersion,
                                maxConnections,
                                pingEvery,
                                logging,
                                http3
                            );

            Error = null;
            return true;

        }

        #endregion

        #region (static) TryCheckSubprotocols(Subprotocols, Path, OrElse, KnownSubprotocols, NodeNoun, out Checked, out Error)

        /// <summary>
        /// The subprotocols a section names, each once - or the one sentence
        /// that says why they can not be offered: none at all, or one the node
        /// does not speak.
        /// </summary>
        /// <param name="Subprotocols">The subprotocols named.</param>
        /// <param name="Path">Where they are in the file.</param>
        /// <param name="OrElse">What follows "must name at least one subprotocol, ...".</param>
        /// <param name="KnownSubprotocols">The subprotocols the node speaks; any where null.</param>
        /// <param name="NodeNoun">What the node is called where something is said of it.</param>
        /// <param name="Checked">The subprotocols, each once.</param>
        /// <param name="Error">What is wrong with them.</param>
        public static Boolean TryCheckSubprotocols(IReadOnlyList<String>                          Subprotocols,
                                                   String                                         Path,
                                                   String                                         OrElse,
                                                   IReadOnlyList<String>?                         KnownSubprotocols,
                                                   String?                                        NodeNoun,
                                                   [NotNullWhen(true)]  out IReadOnlyList<String>?  Checked,
                                                   [NotNullWhen(false)] out String?                 Error)
        {

            Checked = null;

            if (Subprotocols.Count == 0)
            {
                Error = $"'{Path}' must name at least one subprotocol, {OrElse}.";
                return false;
            }

            if (KnownSubprotocols is not null &&
                Subprotocols.FirstOrDefault(subprotocol => !KnownSubprotocols.Contains(subprotocol)) is String unknown)
            {
                Error = $"'{Path}': '{unknown}' is not a subprotocol this {NodeNoun ?? NodeWording.Noun} speaks ({String.Join(", ", KnownSubprotocols)}).";
                return false;
            }

            Checked = [.. Subprotocols.Distinct()];
            Error   = null;
            return true;

        }

        #endregion

        #region Merge(Update)

        /// <summary>
        /// This section with the fields the update mentions written over it, and
        /// the ones it does not mention left as they are.
        /// </summary>
        /// <param name="Update">What is changed.</param>
        public MessageServerConfiguration Merge(MessageServerConfiguration? Update)

            => Update is null
                   ? this
                   : new MessageServerConfiguration(
                         Update.Enabled                    ?? Enabled,
                         Update.Address                    ?? Address,
                         Update.TCPPort                    ?? TCPPort,
                         Update.ClientAuthentication       ?? ClientAuthentication,
                         Update.CheckCertificateRevocation ?? CheckCertificateRevocation,
                         Update.SSH     is null ? SSH     : (SSH     ?? new MessageServerSSH()).    Merge(Update.SSH),
                         Update.Subprotocols               ?? Subprotocols,
                         Update.ReachableAs                ?? ReachableAs,
                         Update.MinimumTLSVersion          ?? MinimumTLSVersion,
                         Update.MaxConnections             ?? MaxConnections,
                         Update.PingEvery                  ?? PingEvery,
                         Update.Logging is null ? Logging : (Logging ?? new MessageServerLogging()).Merge(Update.Logging),
                         Update.HTTP3                      ?? HTTP3
                     );

        #endregion

        #region Effective(DefaultTCPPort, DefaultSubprotocols = null, DefaultMaxConnections = null, DefaultPingEvery = null)

        /// <summary>
        /// This section with every field filled in that has a default: the
        /// kind's, where it gives one, and else the node's. What has none -
        /// the subprotocols, the most connections, the pings - stays null where
        /// neither the file nor the kind says it: then it is the protocol's or
        /// the transport's own, as it was before the section could say it.
        /// </summary>
        /// <param name="DefaultTCPPort">The port of the node's kind, where the file names none.</param>
        /// <param name="DefaultSubprotocols">The subprotocols the kind offers, where the file names none.</param>
        /// <param name="DefaultMaxConnections">How many clients the kind takes at once, where the file says nothing.</param>
        /// <param name="DefaultPingEvery">How often the kind pings, where the file says nothing.</param>
        public MessageServerConfiguration Effective(IPPort                  DefaultTCPPort,
                                                    IReadOnlyList<String>?  DefaultSubprotocols     = null,
                                                    UInt32?                 DefaultMaxConnections   = null,
                                                    TimeSpan?               DefaultPingEvery        = null)

            => new (
                   Enabled                    ?? false,
                   Address                    ?? IPv4Address.Any,
                   TCPPort                    ?? DefaultTCPPort,
                   ClientAuthentication       ?? DefaultClientAuthentication,
                   CheckCertificateRevocation ?? false,
                   (SSH     ?? new MessageServerSSH()).    Effective(PingEvery ?? DefaultPingEvery),
                   Subprotocols               ?? DefaultSubprotocols,
                   ReachableAs                ?? [],
                   MinimumTLSVersion          ?? DefaultMinimumTLSVersion,
                   MaxConnections             ?? DefaultMaxConnections,
                   PingEvery                  ?? DefaultPingEvery,
                   (Logging ?? new MessageServerLogging()).Effective(),
                   HTTP3                      ?? false
               );

        #endregion

        #region NeedsARestartFor(Update)

        /// <summary>
        /// Which of the fields in an update wait for the port to be opened anew.
        /// </summary>
        /// <remarks>
        /// How a client may authenticate is deliberately not among them. A
        /// client is asked for a certificate on every connection whether or not
        /// one is a way in, and what is done with the one it sends - or does
        /// not send - is decided per connection. So narrowing or widening the
        /// ways is in effect as soon as it is saved. Where the ways ask for TLS
        /// on a port that has none, or for none on one that speaks it, the
        /// server opens the port anew. Nor is the logging, which is asked at
        /// every sign-in and every message, nor HTTP/3, which is switched on
        /// and off while the port listens.
        /// </remarks>
        /// <param name="Update">What is changed.</param>
        public IReadOnlyList<String> NeedsARestartFor(MessageServerConfiguration Update)
        {

            var fields = new List<String>();

            if (Update.Address is not null && !Update.Address.Equals(Address))
                fields.Add("address");

            if (Update.TCPPort.HasValue && Update.TCPPort != TCPPort)
                fields.Add("port");

            if (Update.Subprotocols is not null &&
                (Subprotocols is null || !Update.Subprotocols.SequenceEqual(Subprotocols)))
                fields.Add("subprotocols");

            if (Update.MinimumTLSVersion.HasValue && Update.MinimumTLSVersion != MinimumTLSVersion)
                fields.Add("minTLSVersion");

            if (Update.MaxConnections.HasValue && Update.MaxConnections != MaxConnections)
                fields.Add("maxConnections");

            if (Update.PingEvery.HasValue && Update.PingEvery != PingEvery)
                fields.Add("pingEverySeconds");

            if (Update.CheckCertificateRevocation.HasValue && Update.CheckCertificateRevocation != CheckCertificateRevocation)
                fields.Add("checkCertificateRevocation");

            if (Update.SSH is not null)
                fields.AddRange((SSH ?? new MessageServerSSH()).NeedsARestartFor(Update.SSH));

            return fields;

        }

        #endregion

        #region ToJSON()

        /// <summary>
        /// The section as it is written to the file: what it says, and nothing
        /// it was not told.
        /// </summary>
        public JObject ToJSON()
        {

            var json = new JObject();

            if (Enabled.HasValue)                     json.Add("enabled",                     Enabled.Value);
            if (Address is not null)                  json.Add("address",                     Address.ToString());
            if (TCPPort.HasValue)                     json.Add("port",                        TCPPort.Value.ToUInt16());
            if (HTTP3.HasValue)                       json.Add("http3",                       HTTP3.Value);
            if (ClientAuthentication is not null)     json.Add("clientAuthentication",        new JArray(ClientAuthentication.Select(authentication => authentication.ToText())));
            if (Subprotocols is not null)             json.Add("subprotocols",                new JArray(Subprotocols));
            if (ReachableAs is not null)              json.Add("reachableAs",                 new JArray(ReachableAs));
            if (MinimumTLSVersion.HasValue)           json.Add("minTLSVersion",               TLSVersionText(MinimumTLSVersion.Value));
            if (CheckCertificateRevocation.HasValue)  json.Add("checkCertificateRevocation",  CheckCertificateRevocation.Value);
            if (MaxConnections.HasValue)              json.Add("maxConnections",              MaxConnections.Value);
            if (PingEvery.HasValue)                   json.Add("pingEverySeconds",            PingEvery.Value.TotalSeconds);

            if (Logging is not null && !Logging.IsEmpty)
                json.Add(MessageServerLogging.FieldName, Logging.ToJSON());

            if (SSH     is not null && !SSH.    IsEmpty)
                json.Add(SSHFieldName,                   SSH.    ToJSON());

            return json;

        }

        #endregion

        #region (static) TLSVersionText(Protocols)

        /// <summary>
        /// The oldest version of TLS among the given ones, as the file says it.
        /// </summary>
        /// <param name="Protocols">The versions of TLS accepted.</param>
        public static String TLSVersionText(SslProtocols Protocols)

            => Protocols.HasFlag(SslProtocols.Tls12)
                   ? "1.2"
                   : "1.3";

        #endregion

        #region (override) ToString()

        /// <inheritdoc/>
        public override String ToString()

            => !IsEnabled
                   ? "WebSocket server off"
                   : $"WebSocket server on {Address?.ToString() ?? "every interface"}" +
                     (TCPPort.HasValue ? $":{TCPPort}"           : "") +
                     (TakesSSH         ? ", over SSH as well"    : "") +
                     (TakesHTTP3       ? ", over HTTP/3 as well" : "");

        #endregion

    }

}
