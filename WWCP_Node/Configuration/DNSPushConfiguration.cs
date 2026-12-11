/*
 * Copyright (c) 2014-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of WWCP Node <https://github.com/OpenChargingCloud/WWCP_Node>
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

using org.GraphDefined.Vanaheimr.Hermod.DNS;

using cloud.charging.open.protocols.WWCP.Node.SecureShell;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Configuration
{

    /// <summary>
    /// Where a node that serves DNS Push gets the changes of names outside a zone
    /// of its own from (white paper "DNS Push for OCPP", sections 5.3 and 7.5).
    /// </summary>
    public enum DNSPushUpstream
    {

        /// <summary>
        /// Subscribed upwards where a name server of the node - or a push server
        /// found by "discover" - takes the subscription, asked for again at the
        /// end of the TTL where none does.
        /// </summary>
        Subscribe,

        /// <summary>
        /// Always asked for again at the end of the TTL.
        /// </summary>
        Poll,

        /// <summary>
        /// Nothing outside a zone of the node's own is pushed: a SUBSCRIBE of
        /// such a name is answered NOTAUTH.
        /// </summary>
        None

    }


    /// <summary>
    /// "dns.push": whether this node serves DNS Push Notifications (RFC 8765) to the
    /// logins it serves names to, and where it gets the changes from (white paper
    /// "DNS Push for OCPP", section 7.5).
    /// </summary>
    /// <remarks>
    /// <para>
    /// Off where absent. Where it is on, a login that may resolve names over SSH -
    /// the channel "dns@open.charging.cloud" of "ssh.dns" - may subscribe to them as
    /// well, at most "maxSubscriptions" at once over all its sessions (section 5.2).
    /// </para>
    /// <para>
    /// A name outside a zone of the node's own is watched upwards once for all its
    /// subscribers (section 5.3), as "upstream" says: subscribed at the node's own
    /// name servers, or at the push servers of the name's zone that "discover" looks
    /// for - "tls" for "_dns-push-tls._tcp", "ssh" for "_dns-push-ssh._tcp", in the
    /// order given -, and asked for again at the end of the TTL where none takes it.
    /// </para>
    /// <para>
    /// An SSH target found by its SRV record names no account: "zones" says, per
    /// zone, which user the node signs in as there - with its key for name servers -
    /// and what the target's host key is believed by, in the words of the "ssh"
    /// object of a name server: "user", "hostKeyPins", "hostCAs" and "sshfp". A zone
    /// without a user has its SSH targets left out. What vouches for a host key is a
    /// pin, an SSH CA, or SSHFP records the node validated with DNSSEC; nothing else,
    /// since whoever can forge the SRV record can forge the rest (section 4.4).
    /// </para>
    /// </remarks>
    /// <param name="Enabled">Whether subscriptions are served.</param>
    /// <param name="MaxSubscriptions">How many subscriptions one login may hold at once; <see cref="DefaultMaxSubscriptions"/> where null.</param>
    /// <param name="Upstream">Where the changes of names outside a zone of the node's own come from; <see cref="DNSPushUpstream.Subscribe"/> where null.</param>
    /// <param name="Discover">The SRV services looked up for the push servers of a zone, in the order they are tried; none where null or empty.</param>
    /// <param name="Zones">Per zone, the login and the host key checks for its SSH targets.</param>
    public sealed record DNSPushConfiguration(Boolean?                                    Enabled            = null,
                                              UInt32?                                     MaxSubscriptions   = null,
                                              DNSPushUpstream?                            Upstream           = null,
                                              IReadOnlyList<DNSPushServices>?             Discover           = null,
                                              IReadOnlyDictionary<String, NTSServerSSH>?  Zones              = null)
    {

        #region Data

        /// <summary>
        /// The key of this part of the "dns" section.
        /// </summary>
        public const String  Key                      = "push";

        /// <summary>
        /// Where it stands in the configuration file.
        /// </summary>
        public const String  Path                     = $"{DNSConfiguration.SectionName}.{Key}";

        /// <summary>
        /// How many subscriptions one login may hold where the file says nothing (section 5.2).
        /// </summary>
        public const UInt32  DefaultMaxSubscriptions  = 32;

        /// <summary>
        /// The most "maxSubscriptions" may say.
        /// </summary>
        public const UInt32  MaxMaxSubscriptions      = 1024;

        /// <summary>
        /// The most zones "zones" may name.
        /// </summary>
        public const Int32   MaxZones                 = 32;

        #endregion

        #region Properties

        /// <summary>
        /// Whether subscriptions are served.
        /// </summary>
        public Boolean                         IsEnabled
            => Enabled == true;

        /// <summary>
        /// How many subscriptions one login may hold at once.
        /// </summary>
        public UInt32                          MaxSubscriptionsInEffect
            => MaxSubscriptions ?? DefaultMaxSubscriptions;

        /// <summary>
        /// Where the changes of names outside a zone of the node's own come from.
        /// </summary>
        public DNSPushUpstream                 UpstreamInEffect
            => Upstream ?? DNSPushUpstream.Subscribe;

        /// <summary>
        /// The SRV services looked up, in their order; none where nothing is looked up.
        /// </summary>
        public IReadOnlyList<DNSPushServices>  DiscoverInEffect
            => Discover ?? [];

        #endregion


        #region ZoneOf(Zone)

        /// <summary>
        /// The login and the host key checks for the SSH targets of a zone; null where
        /// "zones" names it not.
        /// </summary>
        /// <param name="Zone">The zone, as its SOA record names its apex.</param>
        public NTSServerSSH? ZoneOf(String Zone)
        {

            if (Zones is null)
                return null;

            var wanted = Normalized(Zone);

            foreach (var (name, ssh) in Zones)
                if (Normalized(name) == wanted)
                    return ssh;

            return null;

        }

        private static String Normalized(String Zone)
            => Zone.Trim().TrimEnd('.').ToLowerInvariant();

        #endregion

        #region (static) UpstreamName(Upstream) / TryParseUpstream(Text, out Upstream)

        /// <summary>
        /// How the file says it.
        /// </summary>
        public static String UpstreamName(DNSPushUpstream Upstream)

            => Upstream switch {
                   DNSPushUpstream.Poll  => "poll",
                   DNSPushUpstream.None  => "none",
                   _                     => "subscribe"
               };

        public static Boolean TryParseUpstream(String               Text,
                                               out DNSPushUpstream  Upstream)
        {

            switch (Text.Trim().ToLowerInvariant())
            {
                case "subscribe": Upstream = DNSPushUpstream.Subscribe; return true;
                case "poll":      Upstream = DNSPushUpstream.Poll;      return true;
                case "none":      Upstream = DNSPushUpstream.None;      return true;
                default:          Upstream = default;                   return false;
            }

        }

        #endregion

        #region (static) ServiceName(Service)

        /// <summary>
        /// How the file says a push service: "tls" or "ssh".
        /// </summary>
        public static String ServiceName(DNSPushServices Service)

            => Service == DNSPushServices.SSH ? "ssh" : "tls";

        #endregion

        #region (static) TryParse(JSON, out Configuration, out Error)

        /// <summary>
        /// "dns.push", or the one sentence that says what is wrong with it.
        /// </summary>
        public static Boolean TryParse(JToken                                          JSON,
                                       [NotNullWhen(true)]  out DNSPushConfiguration?  Configuration,
                                       [NotNullWhen(false)] out String?                Error)
        {

            Configuration = null;

            if (JSON is not JObject json)
            {
                Error = $"'{Path}' must be an object: {{ \"enabled\", \"maxSubscriptions\", \"upstream\", \"discover\", \"zones\" }}.";
                return false;
            }

            if (!ConfigurationReader.TryReadBoolean(json, "enabled",           Path,                          out var enabled,      out Error) ||
                !ConfigurationReader.TryReadUInt32 (json, "maxSubscriptions",  Path, 1, MaxMaxSubscriptions,  out var max,          out Error) ||
                !ConfigurationReader.TryReadString (json, "upstream",          Path, 16,                      out var upstreamText, out Error) ||
                !ConfigurationReader.TryReadStrings(json, "discover",          Path, 2, 8,                    out var discoverText, out Error))
            {
                return false;
            }

            DNSPushUpstream? upstream = null;

            if (upstreamText is not null)
            {

                if (!TryParseUpstream(upstreamText, out var said))
                {
                    Error = $"'{Path}.upstream': '{upstreamText}' is none of \"subscribe\", \"poll\" and \"none\".";
                    return false;
                }

                upstream = said;

            }

            List<DNSPushServices>? discover = null;

            if (discoverText is not null)
            {

                discover = [];

                foreach (var text in discoverText)
                {

                    DNSPushServices service;

                    switch (text.ToLowerInvariant())
                    {
                        case "tls": service = DNSPushServices.TLS; break;
                        case "ssh": service = DNSPushServices.SSH; break;
                        default:
                            Error = $"'{Path}.discover': '{text}' is neither \"tls\" (_dns-push-tls._tcp) nor \"ssh\" (_dns-push-ssh._tcp).";
                            return false;
                    }

                    if (discover.Contains(service))
                    {
                        Error = $"'{Path}.discover' names \"{ServiceName(service)}\" twice.";
                        return false;
                    }

                    discover.Add(service);

                }

            }

            #region The zones

            Dictionary<String, NTSServerSSH>? zones = null;

            if (json["zones"] is JToken zonesToken && zonesToken.Type != JTokenType.Null)
            {

                if (zonesToken is not JObject zonesJSON)
                {
                    Error = $"'{Path}.zones' must be an object: per zone, {{ \"user\", \"hostKeyPins\", \"hostCAs\", \"sshfp\" }}.";
                    return false;
                }

                if (zonesJSON.Count > MaxZones)
                {
                    Error = $"'{Path}.zones' names {zonesJSON.Count} zones; at most {MaxZones} are allowed.";
                    return false;
                }

                zones = new Dictionary<String, NTSServerSSH>(StringComparer.OrdinalIgnoreCase);

                foreach (var property in zonesJSON.Properties())
                {

                    var zone = Normalized(property.Name);
                    var path = $"{Path}.zones.{property.Name}";

                    if (zone.Length == 0 || !DomainName.TryParse(zone, out _, out _))
                    {
                        Error = $"'{Path}.zones': '{property.Name}' is no zone name.";
                        return false;
                    }

                    if (zones.ContainsKey(zone))
                    {
                        Error = $"'{Path}.zones' names the zone '{zone}' twice.";
                        return false;
                    }

                    if (!NTSServerSSH.TryParse(property.Value, path, out var ssh, out Error, UsualUser: null, What: "DNS Push"))
                        return false;

                    if (WhyNotForATarget(ssh, path) is String why)
                    {
                        Error = why;
                        return false;
                    }

                    zones[zone] = ssh;

                }

            }

            #endregion

            Configuration = new DNSPushConfiguration(
                                enabled,
                                max,
                                upstream,
                                discover,
                                zones
                            );

            return true;

        }

        #endregion

        #region (private static) WhyNotForATarget(SSH, Path)

        /// <summary>
        /// What of an "ssh" object does not apply to an SSH target found by its SRV
        /// record (section 4.4), or null.
        /// </summary>
        private static String? WhyNotForATarget(NTSServerSSH  SSH,
                                                String        Path)
        {

            if (SSH.IsShared)
                return $"'{Path}': \"connection\": \"shared\" does not apply: a push server found by its SRV record is no SSH peer of this node.";

            if (SSH.Port is not null)
                return $"'{Path}.port' does not apply: the port of a push server is its SRV record's.";

            if (SSH.User is null)
                return $"'{Path}.user' is missing: an SRV record names no account, and without one the SSH targets of the zone are not used.";

            if (SSH.OnMismatch != PinMismatch.Refuse)
                return $"'{Path}.onMismatch' must be \"refuse\": a push server found by its SRV record is believed by a pin, an SSH CA or SSHFP records validated with DNSSEC, by nothing else.";

            if (SSH.SSHFP is not (SSHFPLevel.Off or SSHFPLevel.DNSSEC))
                return $"'{Path}.sshfp' must be \"dnssec\" or \"off\": SSHFP records that were not validated with DNSSEC are forged as easily as the SRV record that names the target.";

            if (SSH.SSHFPHostKeyPins is { Count: > 0 })
                return $"'{Path}.sshfpHostKeyPins' does not apply: nothing is adopted from the SSHFP records of a push server found by its SRV record; they are looked up at every connection.";

            return null;

        }

        #endregion

        #region ToJSON()

        /// <summary>
        /// The object as it is written to the file: what was not said is not written.
        /// </summary>
        public JObject ToJSON()
        {

            var json = new JObject();

            if (Enabled.HasValue)           json.Add("enabled",           Enabled.Value);
            if (MaxSubscriptions.HasValue)  json.Add("maxSubscriptions",  MaxSubscriptions.Value);
            if (Upstream.HasValue)          json.Add("upstream",          UpstreamName(Upstream.Value));
            if (Discover is not null)       json.Add("discover",          new JArray(Discover.Select(ServiceName)));

            if (Zones is not null)
                json.Add("zones", new JObject(Zones.Select(zone => new JProperty(zone.Key, zone.Value.ToJSON()))));

            return json;

        }

        #endregion

    }

}
