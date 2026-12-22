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

using cloud.charging.open.protocols.WWCP.Node.SecureShell;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Configuration
{

    /// <summary>
    /// The "dns" section of the configuration file: how this node
    /// resolves names.
    /// </summary>
    /// <remarks>
    /// Every field is optional, and null means "the file does not say" rather
    /// than "the file says nothing": what is missing keeps whatever the node
    /// was given at construction, and a node given nothing keeps the system
    /// default. That is what makes a half-written file a legitimate thing to
    /// have - somebody who only cares about the name servers should not have to
    /// write down the retry count to say so. The two nulls that say something
    /// are "recursionDesired": null, "leave it to the server" - see
    /// <see cref="RemovesRecursionDesired"/> - and "servers": null, "the ones
    /// the node was started with" - see <see cref="RemovesServers"/>.
    /// <para>
    /// A server with "transport": "SSH" is asked over the subsystem
    /// "dns@open.charging.cloud" of the white paper "DNS-over-SSH", and says
    /// how in "ssh": { "port", "user", "hostKeyPins", "hostCAs", "onMismatch" }
    /// - or { "connection": "shared" } alone - in the words of a time server
    /// whose key exchange goes over SSH, see <see cref="NTSServerSSH"/>. It
    /// shows no certificate, so nothing of <see cref="ServerPins"/> applies to
    /// it; and it is never stored without a way to believe it: a host key, a
    /// CA, or the connection to an SSH peer, which is held to its own.
    /// </para>
    /// </remarks>
    /// <param name="Enabled">Whether this node resolves names at all.</param>
    /// <param name="Servers">The name servers to ask; an empty list is not the same as none given.</param>
    /// <param name="QueryTimeout">How long one query may take.</param>
    /// <param name="RecursionDesired">Whether the RD bit is set; null leaves it to the server.</param>
    /// <param name="UseCache">Whether answers are remembered for as long as their time to live says.</param>
    /// <param name="DnssecOK">Whether the DO bit is set, i.e. whether signatures are asked for.</param>
    /// <param name="FollowCNAMEs">Whether a CNAME chain is followed.</param>
    /// <param name="MaxCNAMEFollows">How far.</param>
    /// <param name="MaxRetries">How often a server that did not answer, or answered SERVFAIL, is asked again.</param>
    /// <param name="Pins">What each of the servers reached over TLS or HTTPS is held to, beside what every one is held to - see <see cref="ServerPins"/>; only where the list of servers says so.</param>
    /// <param name="ServerIds">The id the file gives each of the servers, by its place in the list, or null where it gives none - see <see cref="Ids"/>.</param>
    /// <param name="EncryptedOnly">Whether only the servers reached over TLS, HTTPS or SSH are asked - see <see cref="InClearText"/>.</param>
    /// <param name="SSH">How each of the servers asked over SSH is reached and what its host key is held to - see <see cref="NTSServerSSH"/>; only where the list of servers says so.</param>
    /// <param name="Multicast">How names under ".local" are asked for by Multicast DNS - see <see cref="MulticastDNSConfiguration"/>.</param>
    /// <param name="OCPP">How each of the servers asked over an OCPP connection is asked - see <see cref="DNSOverOCPP"/>; only where the list of servers says so.</param>
    /// <param name="OCPPResolver">Whether this node answers the DNS queries of the nodes below it over their OCPP connection, and from which zone - see <see cref="DNSOCPPResolverConfiguration"/>.</param>
    /// <param name="ServeStale">How long an answer may still be used after its time to live has run out, while no name server answers - see <see cref="DNSClient.ServeStale"/>.</param>
    /// <param name="Push">Whether this node serves DNS Push Notifications to the logins it serves names to, and where it gets the changes from - see <see cref="DNSPushConfiguration"/>.</param>
    /// <param name="PushAt">Whether this node subscribes at each of the servers, and at which port of DNS Push over TLS - see <see cref="DNSServerPush"/>; only where the list of servers says so.</param>
    /// <param name="PushNames">The names this node subscribes to besides those it dials - see <see cref="DNSPushName"/>.</param>
    /// <param name="PushMoveSpread">Within how long a node leaves a target whose records were removed (white paper "DNS Push for OCPP", section 7.2); not in effect before such moves are built.</param>
    /// <param name="DNSSEC">The zones whose pushed changes are validated before a connection moves, and the trust anchors of a node's own - see <see cref="DNSSECConfiguration"/>.</param>
    /// <param name="TLS">Whether this node serves DNS over TLS to the nodes below it, on which port, and who may connect - see <see cref="DNSOverTLSConfiguration"/>.</param>
    /// <param name="ClientCertificates">The id of the TLS identity each of the servers asked over TLS is shown, where it asks for one - see <see cref="CertificateIdKey"/>; only where the list of servers says so.</param>
    public sealed record DNSConfiguration(Boolean?                        Enabled               = null,
                                          IReadOnlyList<DNSServerConfig>? Servers               = null,
                                          TimeSpan?                       QueryTimeout          = null,
                                          Boolean?                        RecursionDesired      = null,
                                          Boolean?                        UseCache              = null,
                                          Boolean?                        DnssecOK              = null,
                                          Boolean?                        FollowCNAMEs          = null,
                                          Byte?                           MaxCNAMEFollows       = null,
                                          Byte?                           MaxRetries            = null,
                                          IReadOnlyDictionary<DNSServerConfig, ServerPins>?  Pins  = null,
                                          IReadOnlyList<String?>?         ServerIds             = null,
                                          Boolean?                        EncryptedOnly         = null,
                                          IReadOnlyDictionary<DNSServerConfig, NTSServerSSH>?  SSH  = null,
                                          MulticastDNSConfiguration?      Multicast             = null,
                                          IReadOnlyDictionary<DNSServerConfig, DNSOverOCPP>?  OCPP  = null,
                                          TimeSpan?                       ServeStale            = null,
                                          DNSOCPPResolverConfiguration?   OCPPResolver          = null,
                                          DNSPushConfiguration?           Push                  = null,
                                          IReadOnlyDictionary<DNSServerConfig, DNSServerPush>?  PushAt  = null,
                                          IReadOnlyList<DNSPushName>?     PushNames             = null,
                                          TimeSpan?                       PushMoveSpread        = null,
                                          DNSSECConfiguration?            DNSSEC                = null,
                                          DNSOverTLSConfiguration?        TLS                   = null,
                                          IReadOnlyDictionary<DNSServerConfig, String>?  ClientCertificates  = null)
    {

        #region Data

        /// <summary>
        /// The name of this section in the configuration file.
        /// </summary>
        public const String  SectionName          = "dns";

        /// <summary>
        /// The key of an entry of "servers" that names the TLS identity shown to a
        /// name server over TLS that asks for one, by its id in the certificate store -
        /// as a connection names one.
        /// </summary>
        public const String  CertificateIdKey     = "certificateId";

        /// <summary>
        /// The most name servers one node may be given. Not a rule of DNS -
        /// a query goes to all of them at once, and a hundred of them would be
        /// a hundred packets for every name this node ever looks up.
        /// </summary>
        public const Int32   MaxServers           = 16;

        /// <summary>
        /// The longest a query may be allowed to take, in seconds.
        /// </summary>
        public const Double  MaxQueryTimeoutSeconds = 120;

        /// <summary>
        /// How long an answer may be served stale where the file says nothing: a
        /// day (white paper "DNS over OCPP", section 7.4).
        /// </summary>
        public const UInt32  DefaultServeStaleSeconds = 86400;

        /// <summary>
        /// The longest an answer may be served stale: a week.
        /// </summary>
        public const UInt32  MaxServeStaleSeconds     = 604800;

        /// <summary>
        /// The transports the file and the web interface know, by their names:
        /// those of the DNS client, with OCPP in the place of the delegated one,
        /// which is how a server over an OCPP connection is asked.
        /// </summary>
        public static IReadOnlyList<String> TransportNames { get; }
            = [ .. Enum.GetNames<DNSTransport>().Where(name => name != nameof(DNSTransport.Delegated)), DNSOverOCPP.Transport ];

        /// <summary>
        /// What a refusal of an "ssh" object says goes over the connection.
        /// </summary>
        private const String WhatGoesOverSSH      = "name resolution";

        #endregion

        #region Properties

        /// <summary>
        /// Whether this section takes the choice about recursion back - "leave
        /// it to the server" - rather than not mentioning it.
        /// </summary>
        /// <remarks>
        /// Said with "recursionDesired": null. Anywhere else in this section a
        /// null means "the file does not say"; here it is one of the three
        /// answers, and read as "not said" it made the page's "leave it to the
        /// server" a save that saved nothing once yes or no had been saved - as
        /// a null had done to the legal time authority, see
        /// <see cref="NTSConfiguration.RemovesLegalTimeAuthority"/>.
        /// </remarks>
        public Boolean  RemovesRecursionDesired  { get; init; }

        /// <summary>
        /// Whether this section gives the name servers back to whoever made the
        /// node - the operating system's, for a node given a client that looked
        /// for them - rather than not mentioning them.
        /// </summary>
        /// <remarks>
        /// Said with "servers": null, and kept apart from an empty list, which
        /// is refused: a node without a name server reaches nothing by name.
        /// What the servers were held to goes with them, as the servers it was
        /// started with are held to nothing.
        /// </remarks>
        public Boolean  RemovesServers           { get; init; }

        /// <summary>
        /// The keys a save of this section takes out of the file rather than
        /// leaving them as they are.
        /// </summary>
        public IEnumerable<String> RemovedKeys
        {
            get
            {

                if (RemovesRecursionDesired)
                    yield return "recursionDesired";

                if (RemovesServers)
                    yield return "servers";

            }
        }

        /// <summary>
        /// The id of every server, by its place in the list - the one the file
        /// gives it, or else "dns-&lt;n&gt;" - or null where the section names
        /// no servers.
        /// </summary>
        /// <remarks>
        /// What a CSMS knows a name server by: the instance of its
        /// DNSServerController. An id the file does not give is as stable as
        /// the server's place in the list, as for a time server - see
        /// <see cref="NTSServerConfiguration.IdsOf"/> - so whatever shows the
        /// ids to somebody writes them back with the list.
        /// </remarks>
        public IReadOnlyList<String>? Ids
            => Servers is not null
                   ? IdsOf(Servers.Select((_, index) => ServerIds?.ElementAtOrDefault(index)))
                   : null;

        #endregion


        #region (static) TryParse(JSON, out Configuration, out Error)

        /// <summary>
        /// The "dns" section, or the one sentence that says what is wrong with it.
        /// </summary>
        public static Boolean TryParse(JObject                                     JSON,
                                       [NotNullWhen(true)]  out DNSConfiguration?   Configuration,
                                       [NotNullWhen(false)] out String?             Error)
        {

            Configuration  = null;
            Error          = null;

            #region The name servers

            IReadOnlyList<DNSServerConfig>?                    servers  = null;
            Dictionary<DNSServerConfig, ServerPins>?          pins     = null;
            Dictionary<DNSServerConfig, NTSServerSSH>?        overSSH  = null;
            Dictionary<DNSServerConfig, DNSOverOCPP>?         overOCPP = null;
            Dictionary<DNSServerConfig, DNSServerPush>?       pushAt   = null;
            Dictionary<DNSServerConfig, String>?              shown    = null;
            List<String?>?                                     ids      = null;

            if (JSON["servers"] is JToken serversToken && serversToken.Type != JTokenType.Null)
            {

                if (serversToken is not JArray serverArray)
                {
                    Error = "'dns.servers' must be an array of name servers.";
                    return false;
                }

                if (serverArray.Count > MaxServers)
                {
                    Error = $"'dns.servers' may name at most {MaxServers} servers.";
                    return false;
                }

                var parsed = new List<DNSServerConfig>();

                pins       = [];
                overSSH    = [];
                overOCPP   = [];
                pushAt     = [];
                shown      = [];
                ids        = [];

                for (var index = 0; index < serverArray.Count; index++)
                {

                    if (!TryParseServer(serverArray[index], index, out var server, out var held, out var ssh, out var ocpp, out Error) ||
                        !TryReadId     (serverArray[index], index, ids, out var id, out Error))
                    {
                        return false;
                    }

                    // Whether this node subscribes there (white paper "DNS Push for OCPP", section 7.1).
                    DNSServerPush? serverPush = null;

                    if (serverArray[index] is JObject entry &&
                        !DNSServerPush.TryParse(entry, $"dns.servers[{index}]", server, out serverPush, out Error))
                    {
                        return false;
                    }

                    if (!TryReadCertificateId(serverArray[index], index, server, out var certificateId, out Error))
                        return false;

                    parsed.Add(server);
                    ids.   Add(id);

                    if (certificateId is not null)
                        shown[server] = certificateId;

                    if (serverPush is not null)
                        pushAt[server] = serverPush;

                    if (held is not null)
                        pins[server] = held;

                    if (ssh is not null)
                        overSSH[server] = ssh;

                    if (ocpp is not null)
                        overOCPP[server] = ocpp;

                }

                servers = parsed;

            }

            #endregion

            if (!ConfigurationReader.TryReadBoolean(JSON, "enabled",              "dns", out var enabled,          out Error) ||
                !ConfigurationReader.TryReadBoolean(JSON, "recursionDesired",     "dns", out var recursionDesired, out Error) ||
                !ConfigurationReader.TryReadBoolean(JSON, "useCache",             "dns", out var useCache,         out Error) ||
                !ConfigurationReader.TryReadBoolean(JSON, "dnssecOK",             "dns", out var dnssecOK,         out Error) ||
                !ConfigurationReader.TryReadBoolean(JSON, "followCNAMEs",         "dns", out var followCNAMEs,     out Error) ||
                !ConfigurationReader.TryReadBoolean(JSON, "encryptedOnly",        "dns", out var encryptedOnly,    out Error) ||
                !ConfigurationReader.TryReadByte   (JSON, "maxCNAMEFollows",      "dns", out var maxCNAMEFollows,  out Error) ||
                !ConfigurationReader.TryReadByte   (JSON, "maxRetries",           "dns", out var maxRetries,       out Error) ||
                !ConfigurationReader.TryReadSeconds(JSON, "queryTimeoutSeconds",  "dns", 0.1, MaxQueryTimeoutSeconds, out var queryTimeout, out Error) ||
                !ConfigurationReader.TryReadUInt32 (JSON, "serveStaleSeconds",    "dns", 0,   MaxServeStaleSeconds,   out var serveStale,   out Error) ||
                !ConfigurationReader.TryReadUInt32 (JSON, DNSPushName.MoveSpreadKey, "dns", 0, DNSPushName.MaxMoveSpreadSeconds, out var pushMoveSpread, out Error) ||
                !DNSPushName.TryParseNames         (JSON, "dns",                         out var pushNames,      out Error))
            {
                return false;
            }

            DNSOCPPResolverConfiguration? ocppResolver = null;

            if (JSON[DNSOCPPResolverConfiguration.Key] is JToken resolverToken && resolverToken.Type != JTokenType.Null &&
                !DNSOCPPResolverConfiguration.TryParse(resolverToken, out ocppResolver, out Error))
            {
                return false;
            }

            MulticastDNSConfiguration? multicast = null;

            if (JSON[MulticastDNSConfiguration.Key] is JToken multicastToken && multicastToken.Type != JTokenType.Null &&
                !MulticastDNSConfiguration.TryParse(multicastToken, out multicast, out Error))
            {
                return false;
            }

            DNSPushConfiguration? push = null;

            if (JSON[DNSPushConfiguration.Key] is JToken pushToken && pushToken.Type != JTokenType.Null &&
                !DNSPushConfiguration.TryParse(pushToken, out push, out Error))
            {
                return false;
            }

            DNSOverTLSConfiguration? tls = null;

            if (JSON[DNSOverTLSConfiguration.Key] is JToken tlsToken && tlsToken.Type != JTokenType.Null &&
                !DNSOverTLSConfiguration.TryParse(tlsToken, out tls, out Error))
            {
                return false;
            }

            DNSSECConfiguration? dnssec = null;

            if (JSON[DNSSECConfiguration.Key] is JToken dnssecToken && dnssecToken.Type != JTokenType.Null &&
                !DNSSECConfiguration.TryParse(dnssecToken, out dnssec, out Error))
            {
                return false;
            }

            Configuration = new DNSConfiguration(
                                enabled,
                                servers,
                                queryTimeout,
                                recursionDesired,
                                useCache,
                                dnssecOK,
                                followCNAMEs,
                                maxCNAMEFollows,
                                maxRetries,
                                pins,
                                ids,
                                encryptedOnly,
                                overSSH,
                                multicast,
                                overOCPP,
                                serveStale.HasValue ? TimeSpan.FromSeconds(serveStale.Value) : null,
                                ocppResolver,
                                push,
                                pushAt,
                                pushNames,
                                pushMoveSpread.HasValue ? TimeSpan.FromSeconds(pushMoveSpread.Value) : null,
                                dnssec,
                                tls,
                                shown
                            ) {
                                // Named, and null: "leave it to the server".
                                // See RemovesRecursionDesired.
                                RemovesRecursionDesired = recursionDesired is null &&
                                                          JSON.TryGetValue("recursionDesired", out var recursionToken) &&
                                                          recursionToken.Type == JTokenType.Null,
                                // Named, and null: the servers it was started
                                // with. See RemovesServers.
                                RemovesServers          = servers is null &&
                                                          JSON.TryGetValue("servers", out var serversNull) &&
                                                          serversNull.Type == JTokenType.Null
                            };

            return true;

        }

        #endregion

        #region (static) TryParseServer(JSON, out Server, out Error)

        /// <summary>
        /// One name server: an address or a domain name, a port, a transport.
        /// </summary>
        /// <remarks>
        /// A plain string is accepted as well as an object, because "8.8.8.8"
        /// is what somebody writes when they mean a name server and nothing
        /// else about it.
        /// </remarks>
        public static Boolean TryParseServer(JToken                                   JSON,
                                             [NotNullWhen(true)]  out DNSServerConfig? Server,
                                             [NotNullWhen(false)] out String?           Error)
        {

            Server  = null;
            Error   = null;

            var json = JSON as JObject;

            // Over an OCPP connection, which takes the place of an address and a
            // port (white paper "DNS over OCPP", section 7.6).
            if (DNSOverOCPP.IsTransport(json?.Value<String>("transport")))
                return TryParseOverOCPP(json!, "dns.servers[]", out Server, out _, out Error);

            var address = json is null
                              ? JSON.Value<String>()?.Trim()
                              : (json.Value<String>("address") ?? json.Value<String>("domainName"))?.Trim();

            if (String.IsNullOrEmpty(address))
            {
                Error = "Every name server needs an 'address' or a 'domainName'.";
                return false;
            }

            #region The transport, which decides the default port

            var transport = DNSTransport.UDP;

            var transportText = json?.Value<String>("transport")?.Trim();

            if (!String.IsNullOrEmpty(transportText))
            {

                // By its name and nothing else: Enum.TryParse takes numbers as
                // well, "3" for HTTP and "99" for a transport there is none of,
                // which was asked over UDP on port 53 and logged as "99://".
                // Nor the delegated one, which is how the node asks over a
                // connection of its own, and which the file calls OCPP.
                if (!TransportNames.Any(name => String.Equals(name, transportText, StringComparison.OrdinalIgnoreCase)) ||
                    !Enum.TryParse(transportText, ignoreCase: true, out transport))
                {
                    Error = $"'{transportText}' is not a DNS transport. Known transports: {String.Join(", ", TransportNames)}.";
                    return false;
                }

            }

            #endregion

            #region The port, and the per-server timeout

            // Left at null when the file does not say, so that DNSServerConfig
            // picks the port of the transport - 53, 853, 443 - instead of this
            // file keeping its own second list of which port means what. Read
            // as every other port of the file is: 0 was kept, a name server
            // that nothing ever answers on, and a port out of range threw.
            IPPort?   port         = null;
            TimeSpan? queryTimeout = null;

            if (json is not null &&
               (!ConfigurationReader.TryReadPort   (json, "port",                "dns.servers[]",                               out port,         out Error) ||
                !ConfigurationReader.TryReadSeconds(json, "queryTimeoutSeconds", "dns.servers[]", 0.1, MaxQueryTimeoutSeconds, out queryTimeout, out Error)))
            {
                return false;
            }

            // Over SSH the port is the SSH port, which "ssh" may name as the
            // entry of a time server names it: one port, wherever it is said.
            if (transport == DNSTransport.SSH && json?["ssh"] is JObject ssh)
            {

                if (!ConfigurationReader.TryReadPort(ssh, "port", "dns.servers[].ssh", out var sshPort, out Error))
                    return false;

                if (sshPort.HasValue && port.HasValue && sshPort.Value != port.Value)
                {
                    Error = $"'dns.servers[].port' says {port.Value} and 'dns.servers[].ssh.port' says {sshPort.Value}: a name server asked over SSH has one port, its SSH port.";
                    return false;
                }

                port ??= sshPort;

            }

            #endregion

            // An address first, because a name server named by a name is a name
            // that something has to resolve, and the thing that would resolve it
            // is this client.
            if (org.GraphDefined.Vanaheimr.Hermod.IPAddress.TryParse(address, out var ipAddress))
                Server = new DNSServerConfig(ipAddress, port, transport, QueryTimeout: queryTimeout);

            else if (DomainName.TryParse(address, out var domainName, out var problem))
                Server = new DNSServerConfig(domainName, port, transport, QueryTimeout: queryTimeout);

            else
            {
                Error = $"'dns.servers': \"{address}\" is neither an IP address nor a domain name: {problem}";
                return false;
            }

            return true;

        }

        #endregion


        #region (static) TryParseServer(JSON, Index, out Server, out Pins, out SSH, out Error)

        /// <summary>
        /// One name server, what its certificate is held to beside what every
        /// one is held to - see <see cref="ServerPins"/> - and, for one asked
        /// over SSH, how it is reached and what its host key is held to - see
        /// <see cref="NTSServerSSH"/>.
        /// </summary>
        /// <remarks>
        /// <para>
        /// Only a server reached over TLS or HTTPS shows a certificate, so only
        /// such a server can be held to one: a pin on a server asked over UDP
        /// would be a pin nobody ever compares, on a server its author believes
        /// to be held to something. That is refused, with the entry named - and
        /// so is "ssh" on a server that is not asked over SSH, by the same
        /// reasoning.
        /// </para>
        /// <para>
        /// A server asked over SSH has nothing but its host key to be believed
        /// by. One with neither a host key, nor a CA, nor the connection to an
        /// SSH peer to share is refused: it would be asked the names this node
        /// reaches everything else by, and anybody at that address could
        /// answer (white paper "DNS-over-SSH", section 7.2).
        /// </para>
        /// </remarks>
        /// <param name="JSON">The entry of the server.</param>
        /// <param name="Index">Its place in the list, to say which one is wrong.</param>
        public static Boolean TryParseServer(JToken                                   JSON,
                                             Int32                                    Index,
                                             [NotNullWhen(true)]  out DNSServerConfig? Server,
                                             out ServerPins?                           Pins,
                                             out NTSServerSSH?                         SSH,
                                             [NotNullWhen(false)] out String?           Error)

            => TryParseServer(JSON, Index, out Server, out Pins, out SSH, out _, out Error);

        /// <summary>
        /// One name server, what it is held to, how it is asked over SSH where it
        /// is, and over which OCPP connection where it is asked over one - see
        /// <see cref="DNSOverOCPP"/>.
        /// </summary>
        /// <param name="JSON">The entry of the server.</param>
        /// <param name="Index">Its place in the list, to say which one is wrong.</param>
        public static Boolean TryParseServer(JToken                                   JSON,
                                             Int32                                    Index,
                                             [NotNullWhen(true)]  out DNSServerConfig? Server,
                                             out ServerPins?                           Pins,
                                             out NTSServerSSH?                         SSH,
                                             out DNSOverOCPP?                          OCPP,
                                             [NotNullWhen(false)] out String?           Error)
        {

            Pins  = null;
            SSH   = null;
            OCPP  = null;

            var json = JSON as JObject;

            if (DNSOverOCPP.IsTransport(json?.Value<String>("transport")))
                return TryParseOverOCPP(json!, $"dns.servers[{Index}]", out Server, out OCPP, out Error);

            // "ocpp" says how a server is asked over OCPP, and nothing else.
            if (json?[DNSOverOCPP.Key] is JToken ocppToken && ocppToken.Type != JTokenType.Null)
            {
                Server  = null;
                Error   = $"'dns.servers[{Index}].ocpp' says how a name server is asked over an OCPP connection, and this one is asked over {json.Value<String>("transport") ?? "UDP"}: say \"transport\": \"OCPP\" as well, or leave it out.";
                return false;
            }

            if (!TryParseServer(JSON, out Server, out Error))
                return false;

            if (json is not null && !ServerPins.TryParse(json, $"dns.servers[{Index}]", out Pins, out Error))
                return false;

            var said = json?["ssh"] is JToken token && token.Type != JTokenType.Null
                           ? token
                           : null;

            if (Server.Transport != DNSTransport.SSH)
            {

                if (said is not null)
                {
                    Error  = $"'dns.servers[{Index}].ssh' says how a name server is asked over SSH, and this one is asked over {Server.Transport}: say \"transport\": \"SSH\" as well, or leave it out.";
                    Pins   = null;
                    return false;
                }

                if (Pins is not null && !ShowsCertificate(Server.Transport))
                {
                    Error  = $"'dns.servers[{Index}]' is held to a certificate and asked over {Server.Transport}, which shows none: only a name server reached over TLS or HTTPS can be held to one.";
                    Pins   = null;
                    return false;
                }

                return true;

            }

            if (Pins is not null)
            {
                Error  = $"'dns.servers[{Index}]' is held to a certificate and asked over SSH, which shows none: a name server asked over SSH is held to its host key, in \"ssh\": {{ \"hostKeyPins\" }} or {{ \"hostCAs\" }}.";
                Pins   = null;
                return false;
            }

            if (!NTSServerSSH.TryParse(said ?? new JObject(), $"dns.servers[{Index}].ssh", out var ssh, out Error, UsualUser: null, What: WhatGoesOverSSH))
                return false;

            // The connection of an SSH peer has the port of that peer.
            if (ssh.IsShared && json?["port"] is JToken ownPort && ownPort.Type != JTokenType.Null && Server.Port != IPPort.SSH)
            {
                Error = $"'dns.servers[{Index}].port' does not apply with \"connection\": \"shared\": {WhatGoesOverSSH} goes over the SSH connection the node shares with that host, with its port, its login and the host key it is held to.";
                return false;
            }

            if (!ssh.IsShared && !ssh.CanBeBelievedAt(Server.DomainName?.ToString() ?? Server.IPAddress?.ToString() ?? ""))
            {
                Error = $"'dns.servers[{Index}]' is asked over SSH and held to no host key, no CA and no SSHFP records: say which in \"ssh\": {{ \"hostKeyPins\" }}, {{ \"hostCAs\" }} or {{ \"sshfp\" }}, or have it share the connection to an SSH peer with {{ \"connection\": \"shared\" }}. A name server nobody could believe is never stored.";
                return false;
            }

            // Its port is the server's, said once.
            SSH = ssh.Port.HasValue
                      ? ssh with { Port = null }
                      : ssh;

            return true;

        }

        #endregion

        #region (private static) TryParseOverOCPP(JSON, Path, out Server, out OCPP, out Error)

        /// <summary>
        /// A name server over an OCPP connection: the connection and the timeout
        /// in "ocpp", and nothing of an address, a port, a certificate or SSH,
        /// which the connection has (white paper "DNS over OCPP", section 7.1).
        /// </summary>
        private static Boolean TryParseOverOCPP(JObject                                    JSON,
                                                String                                     Path,
                                                [NotNullWhen(true)]  out DNSServerConfig?  Server,
                                                [NotNullWhen(true)]  out DNSOverOCPP?      OCPP,
                                                [NotNullWhen(false)] out String?           Error)
        {

            Server  = null;
            OCPP    = null;

            foreach (var notHere in new[] { "address", "domainName", "port", "ssh", "certificateFingerprint", "certificateFingerprints", "rootFingerprint", "rootFingerprints", "rootGroup", "trustOnFirstUse", "onMismatch" })
                if (JSON[notHere] is JToken token && token.Type != JTokenType.Null)
                {
                    Error = $"'{Path}.{notHere}' does not apply to a name server asked over OCPP: it is asked over the connection \"ocpp\" names, and held to what that connection is held to.";
                    return false;
                }

            if (!DNSOverOCPP.TryParse(JSON[DNSOverOCPP.Key], $"{Path}.{DNSOverOCPP.Key}", out OCPP, out Error) ||
                !ConfigurationReader.TryReadSeconds(JSON, "queryTimeoutSeconds", Path, 0.1, MaxQueryTimeoutSeconds, out var queryTimeout, out Error))
            {
                OCPP = null;
                return false;
            }

            Server = OCPP.ServerConfig(QueryTimeout: queryTimeout);
            return true;

        }

        #endregion

        #region (private static) TryReadId(JSON, Index, Before, out Id, out Error)

        /// <summary>
        /// The id the file gives a name server, or null where it gives none: a
        /// server written as its address alone has none.
        /// </summary>
        /// <param name="JSON">The entry of the server.</param>
        /// <param name="Index">Its place in the list, to say which one is wrong.</param>
        /// <param name="Before">The ids of the servers before it, none of which it may have.</param>
        private static Boolean TryReadId(JToken                            JSON,
                                         Int32                             Index,
                                         List<String?>                     Before,
                                         out String?                       Id,
                                         [NotNullWhen(false)] out String?  Error)
        {

            Id     = null;
            Error  = null;

            if (JSON is not JObject json)
                return true;

            if (!ConfigurationReader.TryReadString(json, "id", $"dns.servers[{Index}]", NTSServerConfiguration.MaxIdLength, out Id, out Error))
                return false;

            if (Id is null)
                return true;

            if (!IsServerId(Id))
            {
                Error = $"'dns.servers[{Index}].id': '{Id}' cannot be the id of a name server, which is lower-case letters, digits and hyphens, beginning with a letter, and at most {NTSServerConfiguration.MaxIdLength} of them.";
                return false;
            }

            // Two servers of one id would be one instance to a CSMS, which
            // would change either of them, never knowing which.
            var other = Before.IndexOf(Id);

            if (other >= 0)
            {
                Error = $"'dns.servers[{Index}].id': '{Id}' is the id of 'dns.servers[{other}]' already.";
                return false;
            }

            return true;

        }

        #endregion

        #region (private static) TryReadCertificateId(JSON, Index, Server, out CertificateId, out Error)

        /// <summary>
        /// The id of the TLS identity a name server is shown, or null where the entry
        /// names none. Over TLS alone: over SSH a node signs in with its key, over OCPP
        /// with what the connection has, and nothing else asks who it is.
        /// </summary>
        /// <param name="JSON">The entry of the server.</param>
        /// <param name="Index">Its place in the list, to say which one is wrong.</param>
        /// <param name="Server">The name server the entry was read as.</param>
        private static Boolean TryReadCertificateId(JToken                            JSON,
                                                    Int32                             Index,
                                                    DNSServerConfig                   Server,
                                                    out String?                       CertificateId,
                                                    [NotNullWhen(false)] out String?  Error)
        {

            CertificateId  = null;
            Error          = null;

            if (JSON is not JObject json)
                return true;

            if (!ConfigurationReader.TryReadString(json, CertificateIdKey, $"dns.servers[{Index}]", 64, out CertificateId, out Error))
                return false;

            if (CertificateId is not null && Server.Transport != DNSTransport.TLS)
            {
                Error          = $"'dns.servers[{Index}].{CertificateIdKey}' names the client certificate shown to a name server over TLS, and this one is asked over {(Server.Transport == DNSTransport.Delegated ? DNSOverOCPP.Transport : Server.Transport.ToString())}.";
                CertificateId  = null;
                return false;
            }

            return true;

        }

        #endregion

        #region (static) IsServerId(Text)

        /// <summary>
        /// Whether a text can be the id of a name server: as for a time server,
        /// lower-case letters, digits and hyphens, beginning with a letter, and
        /// at most <see cref="NTSServerConfiguration.MaxIdLength"/> of them - the
        /// length of an OCPP instance.
        /// </summary>
        public static Boolean IsServerId(String? Text)

            => NTSServerConfiguration.IsServerId(Text);

        #endregion

        #region (static) IdsOf(Given)

        /// <summary>
        /// The id of every name server, by its place in the list: the one the
        /// file gives it, or else "dns-&lt;n&gt;" for the n-th server - the next
        /// number not taken where another server has that one already.
        /// </summary>
        /// <param name="Given">The id the file gives each server, by its place in the list, or null where it gives none.</param>
        public static IReadOnlyList<String> IdsOf(IEnumerable<String?> Given)

            => NTSServerConfiguration.IdsOf(SectionName, Given);

        #endregion

        #region (static) ShowsCertificate(Transport) / IsEncrypted(Transport)

        /// <summary>
        /// Whether a name server asked over this transport shows a certificate,
        /// and can be held to one: TLS and HTTPS.
        /// </summary>
        public static Boolean ShowsCertificate(DNSTransport Transport)

            => Transport is DNSTransport.TLS
                         or DNSTransport.HTTPS
                         or DNSTransport.HTTPS_Binary
                         or DNSTransport.HTTPS_JSON
                         or DNSTransport.HTTPS_GET;

        /// <summary>
        /// Whether a name server asked over this transport is asked where
        /// nobody on the path reads or answers in its place: TLS and HTTPS,
        /// which show a certificate, and SSH, which shows a host key (white
        /// paper "DNS-over-SSH", section 7.1).
        /// </summary>
        public static Boolean IsEncrypted(DNSTransport Transport)

            => ShowsCertificate(Transport) ||
               Transport == DNSTransport.SSH ||
               // Over a connection of this node, which is encrypted or not: the
               // node does not ask such a server over one in clear text while it
               // asks encrypted servers alone (white paper "DNS over OCPP", 7.1).
               Transport == DNSTransport.Delegated;

        #endregion

        #region (static) InClearText(Servers)

        /// <summary>
        /// The servers of the given ones that are asked in clear text - over
        /// UDP, TCP or plain HTTP, and neither over TLS, HTTPS nor SSH - and
        /// that a node asking only encrypted servers does not ask.
        /// </summary>
        /// <remarks>
        /// All servers are asked at once and the first answer wins, so name
        /// resolution is only as safe as the least safe server asked: beside
        /// one reached over TLS, one asked over UDP is where somebody on the
        /// path answers first (Secure DNS paper, section 2.4).
        /// </remarks>
        public static IReadOnlyList<DNSServerConfig> InClearText(IEnumerable<DNSServerConfig> Servers)

            => [.. Servers.Where(server => !IsEncrypted(server.Transport))];

        #endregion

        #region (static) ServerJSON(Server)

        /// <summary>
        /// One name server as the file keeps it and the web interface reads it.
        /// </summary>
        /// <remarks>
        /// An IPv6 address in the short form of RFC 5952, "2001:4860:4860::8888",
        /// which is how people write one and fits on a phone: spelled out, it was
        /// 39 characters, cut off at 320 pixels (found by the charging station).
        /// The name the log and the memory of known servers give a server is
        /// not this - see WWCPNode.NameOf - and stays as it was.
        /// </remarks>
        public static JObject ServerJSON(DNSServerConfig Server)

            => Server.Transport == DNSTransport.Delegated && Server.Delegate?.Name.StartsWith(DNSOverOCPP.NamePrefix, StringComparison.Ordinal) == true

                   // Over an OCPP connection: the connection, and no address or port.
                   ? new (
                         new JProperty("transport",             DNSOverOCPP.Transport),
                         new JProperty(DNSOverOCPP.Key,         new JObject(new JProperty("connection", Server.Delegate.Name[DNSOverOCPP.NamePrefix.Length..]))),
                         new JProperty("queryTimeoutSeconds",   Server.QueryTimeout?.TotalSeconds)
                     )

                   : new (
                   new JProperty("address",               Server.IPAddress?.ToString(IPv6Format.Short) ?? Server.DomainName?.ToString()),
                   new JProperty("port",                  Server.Port.ToUInt16()),
                   new JProperty("transport",             Server.Transport.ToString()),
                   new JProperty("queryTimeoutSeconds",   Server.QueryTimeout?.TotalSeconds)
               );

        /// <summary>
        /// One name server as the file keeps it, with what it is held to - in
        /// the keys the file writes it under, so that a page sending the entry
        /// back sends the pins back with it - and its id, where it has one.
        /// </summary>
        public static JObject ServerJSON(DNSServerConfig  Server,
                                         ServerPins?      Pins,
                                         String?          Id   = null)

            => ServerJSON(Server, Pins, null, Id);

        /// <summary>
        /// One name server as the file keeps it, with what it is held to, how
        /// it is asked over SSH where it is, and its id, where it has one.
        /// </summary>
        /// <remarks>
        /// A server on the connection of an SSH peer has no port of its own:
        /// the connection is made as the peer says, and a "port" written
        /// here would be read as one this entry decides.
        /// </remarks>
        public static JObject ServerJSON(DNSServerConfig  Server,
                                         ServerPins?      Pins,
                                         NTSServerSSH?    SSH,
                                         String?          Id   = null)

            => ServerJSON(Server, Pins, SSH, null, Id);

        /// <summary>
        /// One name server as the file keeps it, with what it is held to, how it
        /// is asked over SSH or over an OCPP connection where it is, and its id,
        /// where it has one.
        /// </summary>
        public static JObject ServerJSON(DNSServerConfig  Server,
                                         ServerPins?      Pins,
                                         NTSServerSSH?    SSH,
                                         DNSOverOCPP?     OCPP,
                                         String?          Id   = null)

            => ServerJSON(Server, Pins, SSH, OCPP, null, Id);

        /// <summary>
        /// One name server as the file keeps it, with what it is held to, how it is
        /// asked over SSH or over an OCPP connection where it is, whether this node
        /// subscribes there, its id, where it has one, and the client certificate it is
        /// shown, where it is.
        /// </summary>
        public static JObject ServerJSON(DNSServerConfig  Server,
                                         ServerPins?      Pins,
                                         NTSServerSSH?    SSH,
                                         DNSOverOCPP?     OCPP,
                                         DNSServerPush?   Push,
                                         String?          Id             = null,
                                         String?          CertificateId  = null)
        {

            var json = ServerJSON(Server);

            if (CertificateId is not null)
                json[CertificateIdKey] = CertificateId;

            Push?.WriteInto(json);

            if (OCPP is not null)
                json[DNSOverOCPP.Key] = OCPP.ToJSON();

            if (Id is not null)
                json.AddFirst(new JProperty("id", Id));

            Pins?.WriteInto(json);

            if (SSH is not null)
            {

                if (SSH.IsShared)
                    json.Remove("port");

                json.Add("ssh", SSH.ToJSON());

            }

            return json;

        }

        #endregion

        #region ToJSON()

        /// <summary>
        /// The section as it is written to the file; what this node was not
        /// told about is not written, so that the file keeps saying "the system
        /// decides" rather than freezing today's system default.
        /// </summary>
        public JObject ToJSON()
        {

            var json = new JObject();

            if (Enabled.            HasValue)  json.Add("enabled",              Enabled.            Value);
            if (Servers is not null)           json.Add("servers",              new JArray(Servers.Select((server, index) => ServerJSON(server, Pins?.GetValueOrDefault(server), SSH?.GetValueOrDefault(server), OCPP?.GetValueOrDefault(server), PushAt?.GetValueOrDefault(server), ServerIds?.ElementAtOrDefault(index), ClientCertificates?.GetValueOrDefault(server)))));
            if (QueryTimeout.       HasValue)  json.Add("queryTimeoutSeconds",  QueryTimeout.       Value.TotalSeconds);
            if (RecursionDesired.   HasValue)  json.Add("recursionDesired",     RecursionDesired.   Value);
            if (UseCache.           HasValue)  json.Add("useCache",             UseCache.           Value);
            if (DnssecOK.           HasValue)  json.Add("dnssecOK",             DnssecOK.           Value);
            if (FollowCNAMEs.       HasValue)  json.Add("followCNAMEs",         FollowCNAMEs.       Value);
            if (MaxCNAMEFollows.    HasValue)  json.Add("maxCNAMEFollows",      MaxCNAMEFollows.    Value);
            if (MaxRetries.         HasValue)  json.Add("maxRetries",           MaxRetries.         Value);
            if (EncryptedOnly.      HasValue)  json.Add("encryptedOnly",        EncryptedOnly.      Value);
            if (ServeStale.         HasValue)  json.Add("serveStaleSeconds",    (UInt32) ServeStale.Value.TotalSeconds);
            if (Multicast is not null)         json.Add(MulticastDNSConfiguration.Key, Multicast.ToJSON());
            if (OCPPResolver is not null)      json.Add(DNSOCPPResolverConfiguration.Key, OCPPResolver.ToJSON());
            if (Push is not null)              json.Add(DNSPushConfiguration.Key, Push.ToJSON());
            if (PushNames is not null)         json.Add(DNSPushName.NamesKey,      new JArray(PushNames.Select(name => name.ToString())));
            if (PushMoveSpread.     HasValue)  json.Add(DNSPushName.MoveSpreadKey, (UInt32) PushMoveSpread.Value.TotalSeconds);
            if (DNSSEC is not null)            json.Add(DNSSECConfiguration.Key,   DNSSEC.ToJSON());
            if (TLS is not null)               json.Add(DNSOverTLSConfiguration.Key, TLS.ToJSON());

            return json;

        }

        #endregion

    }

}
