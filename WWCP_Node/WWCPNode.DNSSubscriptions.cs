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

using System.Collections.Concurrent;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.Connections;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// What became of the last attempt to subscribe at one of a node's name servers -
    /// DNSServerController.PushStatus (white paper "DNS Push for OCPP", section 7.1).
    /// </summary>
    public enum DNSPushStatus
    {

        /// <summary>
        /// The node does not subscribe there.
        /// </summary>
        Off,

        /// <summary>
        /// It took the last subscription it was asked for.
        /// </summary>
        Subscribed,

        /// <summary>
        /// It does not know DSO or DNS Push: names are asked for by TTL, as before.
        /// </summary>
        NotSupported,

        /// <summary>
        /// It refused a subscription (REFUSED, NOTAUTH).
        /// </summary>
        Refused,

        /// <summary>
        /// It answered with another error, or asked to be tried again later.
        /// </summary>
        RetryLater,

        /// <summary>
        /// Nothing was asked of it yet, or no connection to it could carry a DSO session.
        /// </summary>
        NotConnected

    }


    /// <summary>
    /// DNS Push Notifications for the names a node dials (white paper "DNS Push for OCPP",
    /// sections 3.3 and 6.1): subscribed at those of its name servers whose entry says
    /// "push": true - over TLS on the connection it asks them on, or on their port of DNS
    /// Push where that connection takes none, and over SSH in the channel it asks them in -
    /// and nowhere else: a node looks for no push servers of its own.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The names are those it dials - the hosts of the OCPP connections it makes by
    /// itself, with HTTPS over wss:// and A and AAAA, and the key exchange servers of its
    /// time servers, with A and AAAA - and "dns.pushNames", at most 16 in all. A pushed
    /// record answers the node's DNS client at once; what depends on it uses it the next
    /// time it dials (section 6.2: no connection is moved for it yet).
    /// </para>
    /// <para>
    /// A DNS client has one push watcher. Where the node serves DNS Push to its logins and
    /// watches names upstream for them, its push proxy has it, and the node's own names are
    /// watched through the proxy as well; otherwise the node has one of its own while it
    /// subscribes to anything.
    /// </para>
    /// </remarks>
    public partial class WWCPNode
    {

        #region Data

        private          IReadOnlyDictionary<DNSServerConfig, DNSServerPush>  dnsServerPush       = new Dictionary<DNSServerConfig, DNSServerPush>();
        private          IReadOnlyList<DNSPushName>                           dnsPushNames        = [];
        private          TimeSpan?                                             dnsPushMoveSpread;

        private readonly ConcurrentDictionary<DNSServerConfig, (DNSPushAttemptResults Result, DNSResponseCodes? ResponseCode)>  nameServerPushStates = new ();
        private readonly ConcurrentDictionary<String, Byte>                             pushRefusalsTold    = new (StringComparer.OrdinalIgnoreCase);

        private readonly SemaphoreSlim                                    subscriptionsLock   = new (1, 1);
        private readonly Dictionary<DNSPushName, IAsyncDisposable>        subscribedNames     = [];
        private          Object?                                          subscribedThrough;
        private          DNSPushWatcher?                                  subscriptionWatcher;
        private          Boolean                                          subscriptionsStopped;
        private          String?                                          subscriptionsCutSaid;

        #endregion

        #region Properties

        /// <summary>
        /// Within how long a node leaves a target whose records were removed
        /// (DNSClientController.PushMoveSpread). Kept and shown; not in effect before such
        /// moves are built.
        /// </summary>
        public TimeSpan                    DNSPushMoveSpread
            => dnsPushMoveSpread ?? DNSPushName.DefaultMoveSpread;

        /// <summary>
        /// The names this node subscribes to besides those it dials ("dns.pushNames").
        /// </summary>
        public IReadOnlyList<DNSPushName>  DNSPushNames
            => dnsPushNames;

        /// <summary>
        /// The names this node holds subscriptions for now - or watches by TTL, where no
        /// name server takes them.
        /// </summary>
        public IReadOnlyList<DNSPushName>  DNSSubscribedNames
        {
            get
            {
                lock (subscribedNames)
                    return [ .. subscribedNames.Keys ];
            }
        }

        #endregion

        #region Events

        /// <summary>
        /// A name server refused a subscription (REFUSED, NOTAUTH): once per name server
        /// and name, not per attempt - the security event DNSPushRefused (section 7.3).
        /// </summary>
        public event Action<DNSServerConfig, DNSPushName, DNSResponseCodes?>?  OnDNSPushRefused;

        #endregion


        #region DNSPushOf(Server) / DNSPushStatusOf(Server) / DNSPushSubscriptionsAt(Server)

        /// <summary>
        /// What the entry of the given name server says about DNS Push, or null where it
        /// says nothing.
        /// </summary>
        public DNSServerPush? DNSPushOf(DNSServerConfig Server)

            => dnsServerPush.GetValueOrDefault(Server);

        /// <summary>
        /// What became of the last attempt to subscribe at the given name server
        /// (DNSServerController.PushStatus).
        /// </summary>
        public DNSPushStatus DNSPushStatusOf(DNSServerConfig Server)
        {

            if (!SubscribesAt(Server))
                return DNSPushStatus.Off;

            if (!nameServerPushStates.TryGetValue(Server, out var state))
                return DNSPushStatus.NotConnected;

            return state.Result switch {
                       DNSPushAttemptResults.Subscribed    => DNSPushStatus.Subscribed,
                       DNSPushAttemptResults.NotSupported  => DNSPushStatus.NotSupported,
                       DNSPushAttemptResults.Refused       => DNSPushStatus.Refused,
                       DNSPushAttemptResults.RetryLater    => DNSPushStatus.RetryLater,
                       _                                   => DNSPushStatus.NotConnected
                   };

        }

        /// <summary>
        /// How many subscriptions this node holds at the given name server now
        /// (DNSServerController.PushSubscriptions).
        /// </summary>
        public Int32 DNSPushSubscriptionsAt(DNSServerConfig Server)

            => (dnsPushProxy?.Watcher ?? subscriptionWatcher)?.SubscriptionsAt(Server) ?? 0;

        #endregion


        #region (private) ApplyDNSSubscriptions(Configuration)

        /// <summary>
        /// Put "push" and "pushPort" of the name servers, "dns.pushNames" and
        /// "dns.pushMoveSpread" into effect, and say what changed. What a server says comes
        /// with the list, and only with it, as what it is held to does.
        /// </summary>
        private IReadOnlyList<String> ApplyDNSSubscriptions(DNSConfiguration Configuration)
        {

            var changed = new List<String>();

            if (Configuration.Servers is not null || Configuration.RemovesServers)
            {

                var before  = dnsServerPush;
                var now     = Configuration.RemovesServers
                                  ? new Dictionary<DNSServerConfig, DNSServerPush>()
                                  : Configuration.PushAt ?? new Dictionary<DNSServerConfig, DNSServerPush>();

                dnsServerPush = now;

                foreach (var server in before.Keys.Union(now.Keys).ToArray())
                {

                    var was = before.GetValueOrDefault(server);
                    var is_ = now.   GetValueOrDefault(server);

                    if (Equals(was, is_))
                        continue;

                    // Its last answer is no longer what it says.
                    nameServerPushStates.TryRemove(server, out _);

                    changed.Add(is_?.IsOn == true
                                    ? $"{NameOf(server)} takes subscriptions" + (server.Transport == DNSTransport.TLS ? $" (DNS Push port {is_.PushPortInEffect})" : "")
                                    : $"{NameOf(server)} takes no subscriptions");

                }

            }

            if (Configuration.PushNames is not null && !Configuration.PushNames.SequenceEqual(dnsPushNames))
            {
                dnsPushNames = Configuration.PushNames;
                changed.Add($"push names = {(dnsPushNames.Count > 0 ? String.Join(", ", dnsPushNames) : "none")}");
            }

            if (Configuration.PushMoveSpread.HasValue && Configuration.PushMoveSpread != dnsPushMoveSpread)
            {
                dnsPushMoveSpread = Configuration.PushMoveSpread;
                changed.Add($"push move spread = {DNSPushMoveSpread.TotalSeconds} s");
            }

            // Every time: the name servers themselves may have changed.
            (dnsPushProxy?.Watcher ?? subscriptionWatcher)?.Reconsider();

            _ = ReconcileDNSSubscriptionsAsync();

            return changed;

        }

        #endregion

        #region (private) SubscribesAt(Server) / PushPortOf(Server) / ProxySubscribesAt(Server)

        /// <summary>
        /// Whether this node subscribes at the given name server for names of its own.
        /// </summary>
        private Boolean SubscribesAt(DNSServerConfig Server)

            => dnsServerPush.GetValueOrDefault(Server)?.IsOn == true;

        /// <summary>
        /// Whether the push proxy subscribes upwards at the given name server: where its
        /// entry does not say, at every name server that takes subscriptions - over TLS,
        /// SSH and OCPP -, as before "push" was a word of an entry (white paper "DNS Push
        /// for OCPP", section 5.3).
        /// </summary>
        private Boolean ProxySubscribesAt(DNSServerConfig Server)

            => dnsServerPush.GetValueOrDefault(Server)?.Push ?? true;

        /// <summary>
        /// The port of DNS Push of a name server over TLS.
        /// </summary>
        private IPPort? PushPortOf(DNSServerConfig Server)

            => Server.Transport == DNSTransport.TLS
                   ? dnsServerPush.GetValueOrDefault(Server)?.PushPortInEffect ?? DNSServerPush.DefaultPushPort
                   : null;

        #endregion

        #region (private) WantedDNSPushNames()

        /// <summary>
        /// What this node subscribes to now: the names it dials and "dns.pushNames", at most
        /// 16 in all, the dialled ones first - and nothing where none of the name servers it
        /// asks takes subscriptions.
        /// </summary>
        private IReadOnlyList<DNSPushName> WantedDNSPushNames()
        {

            if (!DNSEnabled || !AskedDNSServers.Any(SubscribesAt))
                return [];

            var wanted = new List<DNSPushName>();

            foreach (var name in OCPPConnectionNames().
                                 Concat(TimeServerKeyExchangeNames()).
                                 Concat(dnsPushNames))
            {
                if (!wanted.Contains(name))
                    wanted.Add(name);
            }

            if (wanted.Count <= DNSPushName.MaxNames)
                return wanted;

            var left = String.Join(", ", wanted.Skip(DNSPushName.MaxNames));

            if (subscriptionsCutSaid != left)
            {
                subscriptionsCutSaid = left;
                Log.Warning($"DNS Push: this {Kind.Name} subscribes to at most {DNSPushName.MaxNames} names, and leaves {left} to their TTL.",
                            "dns", "push");
            }

            return wanted.Take(DNSPushName.MaxNames).ToArray();

        }

        /// <summary>
        /// The hosts of the OCPP connections this node makes by itself: HTTPS over wss://,
        /// and A and AAAA (section 6.1).
        /// </summary>
        private IEnumerable<DNSPushName> OCPPConnectionNames()
        {

            if (Connections is not ConnectionStore store)
                yield break;

            foreach (var connection in store.Connections.Where(connection => connection.Use == ConnectionUse.OCPP &&
                                                                             connection.AutoConnect &&
                                                                            !connection.Inbound))
            {

                if (connection.URL.Host.DomainName is not DomainName host ||
                    !DNSServiceName.TryParse(host.Trimmed, out var name, out _) ||
                    !IsSubscribable(name))
                {
                    continue;
                }

                if (connection.URL.ToString().StartsWith("wss://", StringComparison.OrdinalIgnoreCase))
                    yield return new DNSPushName(name, DNSResourceRecordTypes.HTTPS);

                yield return new DNSPushName(name, DNSResourceRecordTypes.A);
                yield return new DNSPushName(name, DNSResourceRecordTypes.AAAA);

            }

        }

        /// <summary>
        /// The key exchange servers of the enabled time servers, with A and AAAA.
        /// </summary>
        private IEnumerable<DNSPushName> TimeServerKeyExchangeNames()
        {

            var keyExchangeHosts = KeyExchangeHosts();

            foreach (var group in ntsGroups.Where(group => group.Enabled))
                foreach (var server in group.Settings?.Servers ?? [])
                {

                    if (!server.Enabled)
                        continue;

                    var host = server.NTSKEHostname ?? keyExchangeHosts.GetValueOrDefault(server.Hostname) ?? server.Hostname;

                    if (!DNSServiceName.TryParse(host.Trimmed, out var name, out _) || !IsSubscribable(name))
                        continue;

                    yield return new DNSPushName(name, DNSResourceRecordTypes.A);
                    yield return new DNSPushName(name, DNSResourceRecordTypes.AAAA);

                }

        }

        /// <summary>
        /// Not an address, and not a name of Multicast DNS: nothing a name server pushes.
        /// </summary>
        private static Boolean IsSubscribable(DNSServiceName Name)
        {

            var text = Name.FullName.TrimEnd('.');

            return text.Length > 0                                                       &&
                   !System.Net.IPAddress.TryParse(text, out _)                           &&
                   !text.EndsWith(".local", StringComparison.OrdinalIgnoreCase)          &&
                   !text.Equals("localhost", StringComparison.OrdinalIgnoreCase);

        }

        #endregion

        #region (private) ReconcileDNSSubscriptionsAsync()

        /// <summary>
        /// Hold exactly the subscriptions this node wants now: through the push proxy where
        /// there is one, else through a watcher of its own, made while it wants any.
        /// </summary>
        private async Task ReconcileDNSSubscriptionsAsync()
        {

            await subscriptionsLock.WaitAsync();

            try
            {

                // Not before the certificate store is read, which has the client
                // certificates name servers are shown: the constructor asks again then.
                if (subscriptionsStopped || Certificates is null)
                    return;

                var wanted   = WantedDNSPushNames();
                var proxy    = dnsPushProxy;

                if (proxy is null && wanted.Count > 0 && subscriptionWatcher is null)
                    subscriptionWatcher = NewSubscriptionWatcher();

                var through  = (Object?) proxy ?? subscriptionWatcher;

                // A proxy came or went: the subscriptions are made anew through what
                // there is now.
                if (!ReferenceEquals(through, subscribedThrough))
                {
                    await LetGoOfSubscriptionsAsync(_ => true);
                    subscribedThrough = through;
                }

                await LetGoOfSubscriptionsAsync(name => !wanted.Contains(name));

                IReadOnlyList<DNSPushName> missing;

                lock (subscribedNames)
                    missing = [ .. wanted.Where(name => !subscribedNames.ContainsKey(name)) ];

                if (missing.Count > 0)
                {

                    var made = missing.Select(name => (name, subscription: Subscribe(name, proxy))).ToArray();

                    lock (subscribedNames)
                        foreach (var (name, subscription) in made)
                            if (subscription is not null)
                                subscribedNames[name] = subscription;

                    Log.Info($"DNS Push: subscribing to {String.Join(", ", made.Where(made => made.subscription is not null).Select(made => made.name))} " +
                             $"at {String.Join(", ", AskedDNSServers.Where(SubscribesAt).Select(NameOf))}.",
                             "dns", "push");

                }

                // Nothing to watch, no proxy and no test: the DNS client is free again.
                if (wanted.Count == 0 && subscriptionWatcher is not null && dnsPushTest is null)
                {

                    var watcher = subscriptionWatcher;

                    subscriptionWatcher  = null;
                    subscribedThrough    = proxy;

                    await watcher.DisposeAsync();

                }

            }
            catch (Exception e)
            {
                Log.Warning($"DNS Push: the subscriptions could not all be made: {e.Message}", "dns", "push");
            }
            finally
            {
                subscriptionsLock.Release();
            }

        }

        /// <summary>
        /// One subscription: a feed of the proxy, or a watch of the node's own watcher -
        /// made without waiting for the name server's first answer, which may be long in
        /// coming: the watch asks on by itself until it has one. Null where it could not
        /// be made.
        /// </summary>
        private IAsyncDisposable? Subscribe(DNSPushName    Name,
                                            DNSPushProxy?  Proxy)
        {

            try
            {

                if (Proxy is not null)
                    return new FeedSubscription(Proxy.FeedOf(Name.Name, Name.Type).Subscribe(_ => {
                                                    NoteDNSPush(Name, IsPushedThrough(Proxy, Name));
                                                    DNSNameChanged(Name);
                                                }));

                if (subscriptionWatcher is not DNSPushWatcher watcher)
                    return null;

                return new WatchSubscription(watcher, Name, this);

            }
            catch (Exception e)
            {
                Log.Warning($"DNS Push: {Name} could not be subscribed to: {e.Message}", "dns", "push");
                return null;
            }

        }

        private sealed class FeedSubscription(DNSZoneSubscription Subscription) : IAsyncDisposable
        {
            public ValueTask DisposeAsync()
            {
                Subscription.Dispose();
                return ValueTask.CompletedTask;
            }
        }

        /// <summary>
        /// A watch of the node's own watcher, while it waits for its first answer and
        /// after: ended at once, whether it has one or not.
        /// </summary>
        private sealed class WatchSubscription : IAsyncDisposable
        {

            private readonly CancellationTokenSource  ending = new ();
            private readonly Task<DNSPushWatch>       watch;

            public WatchSubscription(DNSPushWatcher  Watcher,
                                     DNSPushName     Name,
                                     WWCPNode        Node)
            {

                // A change of it is a change of what a connection may have been dialled
                // through ("DNS Push in Operation", section 3.1).
                watch = Watcher.WatchAsync(Name.Name,
                                           Name.Type,
                                           OnChanges:          (watch, _) => {
                                                                   Node.NoteDNSPush(Name, watch.Mode == DNSPushWatchModes.Pushed);
                                                                   Node.DNSNameChanged(Name);
                                                                   return Task.CompletedTask;
                                                               },
                                           CancellationToken:  ending.Token);

                _ = watch.ContinueWith(failed => Node.Log.Warning($"DNS Push: {Name} could not be subscribed to: {failed.Exception?.GetBaseException().Message}", "dns", "push"),
                                       CancellationToken.None,
                                       TaskContinuationOptions.OnlyOnFaulted,
                                       TaskScheduler.Default);

            }

            public async ValueTask DisposeAsync()
            {

                ending.Cancel();

                try
                {
                    await (await watch).DisposeAsync();
                }
                catch (Exception)
                {
                    // Ended before it had its first answer, or never made: nothing to end.
                }

                ending.Dispose();

            }

        }

        /// <summary>
        /// End the subscriptions to the names the given filter picks.
        /// </summary>
        private async Task LetGoOfSubscriptionsAsync(Func<DNSPushName, Boolean> Which)
        {

            List<IAsyncDisposable> ending;

            lock (subscribedNames)
            {

                ending = [];

                foreach (var name in subscribedNames.Keys.Where(Which).ToArray())
                {
                    ending.Add(subscribedNames[name]);
                    subscribedNames.Remove(name);
                    dnsPushTracks.TryRemove(name, out _);
                }

            }

            foreach (var subscription in ending)
            {
                try
                {
                    await subscription.DisposeAsync();
                }
                catch (Exception e)
                {
                    Log.Debug($"DNS Push: a subscription did not end cleanly: {e.Message}", "dns", "push");
                }
            }

        }

        #endregion

        #region (private) NewSubscriptionWatcher() / TellOfSubscriptions(Watcher)

        /// <summary>
        /// The node's own watcher: at its name servers alone, those that take
        /// subscriptions (section 3.3).
        /// </summary>
        private DNSPushWatcher NewSubscriptionWatcher()
        {

            var watcher = new DNSPushWatcher(dnsClient) {
                              SubscribeAtNameServers  = true,
                              Services                = [],
                              SubscribeAt             = SubscribesAt,
                              PushPortOf              = PushPortOf
                          };

            TellOfSubscriptions(watcher);

            return watcher;

        }

        /// <summary>
        /// Keep what each name server answered, for DNSServerController.PushStatus, and tell
        /// a refusal once per name server and name.
        /// </summary>
        private void TellOfSubscriptions(DNSPushWatcher Watcher)
        {

            Watcher.OnNameServerAnswered += (timestamp, watcher, nameServer, name, type, result, responseCode) => {

                var before = nameServerPushStates.TryGetValue(nameServer, out var was) ? was.Result : (DNSPushAttemptResults?) null;

                nameServerPushStates[nameServer] = (result, responseCode);

                var pushName = new DNSPushName(name, type);
                var key      = $"{NameOf(nameServer)}|{pushName}";

                // Where, what, and since when: GetDNSSubscriptions ("DNS Push in
                // Operation", section 5.2).
                NoteDNSPushAnswered(timestamp, nameServer, pushName, result);

                if (result == DNSPushAttemptResults.Refused)
                {
                    if (pushRefusalsTold.TryAdd(key, 0))
                    {

                        Log.Warning($"DNS Push: the name server {NameOf(nameServer)} refused the subscription to {pushName} ({responseCode}).",
                                    "dns", "push", "security");

                        Tell(OnDNSPushRefused,
                             listener => listener(nameServer, pushName, responseCode),
                             $"the name server {NameOf(nameServer)} refused a subscription",
                             "dns");

                    }
                }

                else
                {

                    // Taken again: a later refusal is news again.
                    if (result == DNSPushAttemptResults.Subscribed)
                        pushRefusalsTold.TryRemove(key, out _);

                    if (before != result)
                        Log.Info($"DNS Push: the name server {NameOf(nameServer)}: {result}" +
                                 (responseCode is DNSResponseCodes code && code != DNSResponseCodes.NoError ? $" ({code})" : "") +
                                 $", asked for {pushName}.",
                                 "dns", "push");

                }

                return Task.CompletedTask;

            };

        }

        #endregion

        #region (private) WithoutOwnSubscriptionWatcherAsync(Make)

        /// <summary>
        /// Make what may make the push proxy, whose watcher needs the DNS client's one
        /// place for a watcher: the node's own watcher lets go of it first, and nothing
        /// makes it anew meanwhile. The node's names are watched through the proxy once
        /// it is there - or on a watcher of its own again where none was made.
        /// </summary>
        private async Task<T> WithoutOwnSubscriptionWatcherAsync<T>(Func<T> Make)
        {

            await subscriptionsLock.WaitAsync();

            try
            {

                // Only where a proxy is made: "dns.push" on, and watching upwards.
                if (dnsPush.IsEnabled && dnsPush.UpstreamInEffect != DNSPushUpstream.None &&
                    subscriptionWatcher is DNSPushWatcher watcher)
                {

                    await LetGoOfSubscriptionsAsync(_ => true);

                    subscribedThrough    = null;
                    subscriptionWatcher  = null;

                    await watcher.DisposeAsync();

                }

                return Make();

            }
            finally
            {
                subscriptionsLock.Release();
                _ = ReconcileDNSSubscriptionsAsync();
            }

        }

        #endregion

        #region (private) KeepingDNSPush(Servers, Sent, Entries)

        /// <summary>
        /// What each server sent says about DNS Push, and for one sent without "push" and
        /// "pushPort" what it said before: a page or a tool that knows nothing of them does
        /// not take them away.
        /// </summary>
        private IReadOnlyDictionary<DNSServerConfig, DNSServerPush>? KeepingDNSPush(IReadOnlyList<DNSServerConfig>                         Servers,
                                                                                   IReadOnlyDictionary<DNSServerConfig, DNSServerPush>?  Sent,
                                                                                   JArray                                                 Entries)
        {

            var kept = new Dictionary<DNSServerConfig, DNSServerPush>();

            for (var index = 0; index < Servers.Count; index++)
            {

                var server = Servers[index];

                if (Sent?.GetValueOrDefault(server) is DNSServerPush sent)
                    kept[server] = sent;

                else if ((Entries.ElementAtOrDefault(index) is not JObject entry || DNSServerPush.KeptBy(entry)) &&
                         dnsServerPush.GetValueOrDefault(server) is DNSServerPush before)
                    kept[server] = before;

            }

            return kept;

        }

        #endregion

        #region (private) StopDNSSubscriptionsAsync()

        /// <summary>
        /// End every subscription of the node's own, and its watcher, for good.
        /// </summary>
        private async Task StopDNSSubscriptionsAsync()
        {

            await subscriptionsLock.WaitAsync();

            try
            {

                subscriptionsStopped = true;

                await LetGoOfSubscriptionsAsync(_ => true);

                if (subscriptionWatcher is DNSPushWatcher watcher)
                {
                    subscriptionWatcher = null;
                    await watcher.DisposeAsync();
                }

            }
            finally
            {
                subscriptionsLock.Release();
            }

        }

        #endregion

    }

}
