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

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Client;

using cloud.charging.open.protocols.WWCP.Node.Configuration;

using HermodDNSServer = org.GraphDefined.Vanaheimr.Hermod.DNS.DNSServer;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// DNS Push Notifications (RFC 8765) for the logins this node serves names to -
    /// "dns.push" of the configuration file (white paper "DNS Push for OCPP", sections
    /// 5 and 7.5).
    /// </summary>
    /// <remarks>
    /// <para>
    /// Where it is on, a login that resolves names over its SSH connection - the
    /// channel "dns@open.charging.cloud" of "ssh.dns" - may subscribe to them in that
    /// channel as well, at most "maxSubscriptions" at once over all its channels
    /// (section 5.2). A name is watched upwards once for all of them (section 5.3),
    /// by a push proxy on this node's own DNS client: subscribed at its name servers
    /// where one takes it, or at the push servers of the zone that "discover" looks
    /// for, and asked for again at the end of the TTL where none does.
    /// </para>
    /// <para>
    /// Every subscription and its end is logged with the login, the name and the
    /// type, and every change passed on with the number of logins it reached; the
    /// records themselves are not (section 5.4).
    /// </para>
    /// </remarks>
    public partial class WWCPNode
    {

        #region Data

        private          DNSPushConfiguration  dnsPush   = new ();
        private          DNSPushWatcher?       dnsPushWatcher;
        private          DNSPushProxy?         dnsPushProxy;

        #endregion

        #region Properties

        /// <summary>
        /// "dns.push" as it is in effect.
        /// </summary>
        public DNSPushConfiguration  DNSPush
            => dnsPush;

        /// <summary>
        /// Whether the logins that resolve names over SSH may subscribe to them now.
        /// </summary>
        public Boolean               ServesDNSPushToSSHLogins
            => loginNameServer?.Options.EnableDNSPush == true;

        /// <summary>
        /// The push proxy that watches names upwards for the logins while push is
        /// served and "upstream" is not "none", or null.
        /// </summary>
        public DNSPushProxy?         DNSPushProxy
            => dnsPushProxy;

        /// <summary>
        /// What watches the names of <see cref="DNSPushProxy"/> upwards, or null.
        /// </summary>
        public DNSPushWatcher?       DNSPushWatcher
            => dnsPushWatcher;

        /// <summary>
        /// How many subscriptions a login holds now, over all its channels and its
        /// connections of DNS over TLS.
        /// </summary>
        /// <param name="Login">The login.</param>
        public Int32 DNSPushSubscriptionsOf(String Login)

            => (loginNameServer?.     DNSPushSubscriptionsOf(Login) ?? 0) +
               (dnsOverTLSNameServer?.DNSPushSubscriptionsOf(Login) ?? 0);

        #endregion


        #region (private) ApplyDNSPush(Configuration)

        /// <summary>
        /// Put "dns.push" into effect, and say what changed. The name server of the
        /// SSH logins is made anew where it runs: its options are its own for its life.
        /// </summary>
        private IReadOnlyList<String> ApplyDNSPush(DNSPushConfiguration? Configuration)
        {

            if (Configuration is null)
                return [];

            var before = dnsPush;

            if (JToken.DeepEquals(before.ToJSON(), Configuration.ToJSON()))
                return [];

            dnsPush = Configuration;

            var changed = new List<String>();

            if (before.IsEnabled != Configuration.IsEnabled)
                changed.Add(Configuration.IsEnabled
                                ? "serving DNS Push to the SSH logins"
                                : "serving no DNS Push");

            if (Configuration.IsEnabled)
                changed.Add($"DNS Push: at most {Configuration.MaxSubscriptionsInEffect} subscription(s) per login, upstream {DNSPushConfiguration.UpstreamName(Configuration.UpstreamInEffect)}" +
                            (Configuration.DiscoverInEffect.Count > 0
                                 ? $", discovered by {String.Join(", ", Configuration.DiscoverInEffect.Select(DNSPushConfiguration.ServiceName))}"
                                 : ", nothing discovered") +
                            (Configuration.Zones is { Count: > 0 } zones
                                 ? $", SSH logins for {String.Join(", ", zones.Keys)}"
                                 : ""));

            // Not waited for: the section is applied under no lock of the SSH logins.
            if (loginNameServer is not null || ocppPushNameServer is not null || dnsOverTLSNameServer is not null)
                _ = ServeNamesToSSHLoginsAnew();

            return changed;

        }

        #endregion

        #region (private) ServeNamesToSSHLoginsAnew()

        /// <summary>
        /// Make the name server of the SSH logins anew, with "dns.push" as it is now.
        /// Channels open keep the server they had until they end. The DSO sessions
        /// of the connections below end with a Retry Delay, and their name server is
        /// made anew with the first that subscribes again.
        /// </summary>
        private async Task ServeNamesToSSHLoginsAnew()
        {

            await namesAndTimeLock.WaitAsync();

            try
            {

                if (dnsOverTLSNameServer is not null)
                    await StopServingDNSPushOverTLSAsync("'dns.push' changed");

                if (ocppPushNameServer is not null)
                    await StopServingDNSPushOverOCPPAsync();

                if (loginNameServer is null)
                    return;

                await StopServingNamesToSSHLogins();

                await ApplySSHNames(true);

            }
            catch (Exception e)
            {
                Log.Error($"The names of the SSH logins could not be served anew for DNS Push: {e.Message}", "ssh", "dns", "push");
            }
            finally
            {
                namesAndTimeLock.Release();
            }

        }

        #endregion

        #region (private) DNSPushServerOptions()

        /// <summary>
        /// The options of a name server that serves DNS Push to the nodes below - in
        /// the channel of the SSH logins, or in the DSO sessions over their OCPP
        /// connections: DNS Push as "dns.push" says, with the one push proxy both
        /// share, made with its watcher where there is none yet, it is on and
        /// "upstream" is not "none". Their listeners are none of this: neither is
        /// ever started.
        /// </summary>
        private DNSServerOptions DNSPushServerOptions()
        {

            var push = dnsPush;

            if (!push.IsEnabled)
                return new DNSServerOptions {
                           EnableDNSPush = false
                       };

            if (push.UpstreamInEffect != DNSPushUpstream.None && dnsPushProxy is null)
            {

                // At the name servers whose entry says "push": true, or says
                // nothing - "push": false keeps the proxy away from one as well.
                var watcher = new DNSPushWatcher(dnsClient) {
                                  SubscribeAtNameServers  = push.UpstreamInEffect == DNSPushUpstream.Subscribe,
                                  Services                = push.UpstreamInEffect == DNSPushUpstream.Subscribe
                                                                ? push.DiscoverInEffect
                                                                : [],
                                  SSHOptionsAsync         = PushServerSSHOptionsAsync,
                                  SubscribeAt             = ProxySubscribesAt,
                                  PushPortOf              = PushPortOf
                              };

                TellOfSubscriptions(watcher);

                var proxy   = new DNSPushProxy(watcher);

                proxy.OnPassedOn += (timestamp, _, name, type, changes, subscribers) => {

                    Log.Info($"DNS Push: {NameOf(name)} {type} changed upstream ({changes.Added.Count} added, {changes.Removed.Count} removed), " +
                             $"pushed to {subscribers} subscriber(s).",
                             "dns", "push");

                    return Task.CompletedTask;

                };

                dnsPushWatcher  = watcher;
                dnsPushProxy    = proxy;

            }

            return new DNSServerOptions {
                       EnableDNSPush                     = true,
                       DNSPushProxy                      = dnsPushProxy,
                       DNSPushMaxSubscriptionsPerClient  = (Int32) push.MaxSubscriptionsInEffect
                   };

        }

        #endregion

        #region (private) TellOfDNSPush(Server)

        /// <summary>
        /// Log every subscription of the SSH logins and its end (section 5.4).
        /// </summary>
        private void TellOfDNSPush(HermodDNSServer Server)
        {

            Server.OnDNSPushSubscribe += (timestamp, _, subscription, responseCode, refusal, _) => {

                if (responseCode == DNSResponseCodes.NoError)
                    Log.Info($"DNS Push: '{WhoOf(subscription)}' subscribed to {NameOf(subscription.Name)} {subscription.Type}.",
                             "dns", "push");

                else
                    Log.Warning($"DNS Push: '{WhoOf(subscription)}' subscribed to {NameOf(subscription.Name)} {subscription.Type}, refused ({responseCode}): {refusal}.",
                                "dns", "push", "security");

                return Task.CompletedTask;

            };

            Server.OnDNSPushSubscriptionEnded += (timestamp, _, subscription, reason, _) => {

                Log.Info($"DNS Push: the subscription of '{WhoOf(subscription)}' to {NameOf(subscription.Name)} {subscription.Type} ended: " +
                         (reason == DNSPushSubscriptionEndReasons.Unsubscribed
                              ? "unsubscribed."
                              : "its session ended."),
                         "dns", "push");

                return Task.CompletedTask;

            };

        }

        private static String WhoOf(DNSPushSubscriptionInfo Subscription)
            => Subscription.ClientIdentity ?? Subscription.RemoteSocket.ToString();

        // Without the root's dot, as every other sentence names a host.
        private static String NameOf(DNSServiceName Name)
            => Name.FullName.TrimEnd('.');

        #endregion

        #region (private) StopDNSPushUpstream()

        /// <summary>
        /// Let go of the push proxy and its watcher: its subscriptions upwards end.
        /// </summary>
        private async Task StopDNSPushUpstream()
        {

            var proxy    = dnsPushProxy;
            var watcher  = dnsPushWatcher;

            dnsPushProxy    = null;
            dnsPushWatcher  = null;

            if (proxy is not null)
                await proxy.  DisposeAsync().ConfigureAwait(false);

            if (watcher is not null)
                await watcher.DisposeAsync().ConfigureAwait(false);

            // The node's own names on a watcher of its own again - unless it stops.
            if (proxy is not null)
                _ = ReconcileDNSSubscriptionsAsync();

        }

        #endregion

        #region (private) PushServerSSHOptionsAsync(Server, CancellationToken)

        /// <summary>
        /// The login and the host key check for an SSH push server found by its SRV
        /// record (section 4.4): the user "dns.push.zones" names for its zone, this
        /// node's key for name servers, and its host key believed by a pin, an SSH CA
        /// or SSHFP records validated with DNSSEC - looked up before the key exchange,
        /// which cannot wait for them. Null where the zone names no user: its SSH
        /// targets are not used.
        /// </summary>
        private async ValueTask<SSHClientOptions?> PushServerSSHOptionsAsync(DNSPushServer      Server,
                                                                             CancellationToken  CancellationToken)
        {

            var zone = NameOf(Server.Zone);

            if (dnsPush.ZoneOf(zone) is not NTSServerSSH entry || entry.User is not User_Id user)
                return null;

            if (DNSSSHClientKey is not ISshHostKey key)
            {
                Log.Warning($"DNS Push: the push server {NameOf(Server.Target)} of {zone} is not used: this {Kind.Name} has no key to sign in with at name servers.",
                            "dns", "push", "ssh");
                return null;
            }

            var host   = NameOf(Server.Target);
            var sshfp  = await SSHFPAnswerBeforeConnecting(host, entry, null, CancellationToken).ConfigureAwait(false);

            return new SSHClientOptions {
                       Username          = user,
                       DNSClient         = NameResolver,
                       Credentials       = [ key ],
                       VerifyHostKey     = blob => {

                                               var believed = BelievesWithSSHFP(entry, blob, host, TimeProvider.GetUtcNow(), sshfp, out var shown, out var why, out _, out _);

                                               if (!believed)
                                                   Log.Warning($"DNS Push: the push server {host} of {zone} showed the host key {shown}, which is not believed: {why}.",
                                                               "dns", "push", "ssh", "security");

                                               return believed;

                                           },
                       RequireStrictKex  = true,
                       ConnectTimeout    = NameServerSSHConnectTimeout
                   };

        }

        private static String NameOf(DomainName Name)
            => Name.FullName.TrimEnd('.');

        #endregion

        #region (private) DNSPushJSON()

        /// <summary>
        /// DNS Push of the SSH logins as the SSH page shows it: what the file says,
        /// and what is served.
        /// </summary>
        private JObject DNSPushJSON()
        {

            var push = dnsPush;

            return new JObject(
                       new JProperty("enabled",           push.IsEnabled),
                       new JProperty("served",            ServesDNSPushToSSHLogins),
                       new JProperty("maxSubscriptions",  push.MaxSubscriptionsInEffect),
                       new JProperty("upstream",          DNSPushConfiguration.UpstreamName(push.UpstreamInEffect)),
                       new JProperty("discover",          new JArray(push.DiscoverInEffect.Select(DNSPushConfiguration.ServiceName))),
                       new JProperty("zones",             new JArray((push.Zones?.Keys ?? []).Order(StringComparer.Ordinal))),
                       new JProperty("watchedUpstream",   dnsPushProxy?.  Names    ?? 0),
                       new JProperty("sessionsUpstream",  dnsPushWatcher?.Sessions ?? 0)
                   );

        }

        #endregion

    }

}
