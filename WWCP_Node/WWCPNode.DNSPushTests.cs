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

using org.GraphDefined.Vanaheimr.Hermod.DNS;

using cloud.charging.open.protocols.WWCP.Node.Connections;
using cloud.charging.open.protocols.WWCP.Node.Configuration;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// Why a TestDNSPush was not run - the reason codes of white paper "DNS Push in
    /// Operation", section 5.3, beside those of QueryDNS it shares (Disabled,
    /// UnknownServer, InvalidRecordType).
    /// </summary>
    public static class DNSPushTestRefusals
    {

        /// <summary>
        /// None of the name servers takes subscriptions - or not the one named.
        /// </summary>
        public const String NoPushServer  = "NoPushServer";

        /// <summary>
        /// The name is none a node may subscribe to: an address, localhost, a name of
        /// Multicast DNS, or no DNS name at all. Anything else is the push server's to
        /// decide, and comes back as the outcome Refused.
        /// </summary>
        public const String NotPermitted  = "NotPermitted";

        /// <summary>
        /// A test is running: one at a time - or the node holds the name already.
        /// </summary>
        public const String Busy          = "Busy";

    }


    /// <summary>
    /// The inventory of a node's DNS Push subscriptions and the test of one, end to end
    /// (white paper "DNS Push in Operation", chapter 5): GetDNSSubscriptions and
    /// TestDNSPush over OCPP, dnsSubscriptions and testDNSPush at the command line and
    /// the JSON API, the inventory on the DNS page.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Every answer is JSON, the one the page, the command line and OCPP read alike, as
    /// <see cref="ResolveAsync"/>'s is: a refusal says why in "refused", in a reason
    /// code of the paper, and in "error", in words.
    /// </para>
    /// <para>
    /// A name server is given by its place in the node's list, counted from 0; the JSON
    /// says it by its place ("server") and by its id ("serverId"), as OCPP 1.6 and 2.1
    /// name it.
    /// </para>
    /// </remarks>
    public partial class WWCPNode
    {

        #region Data

        /// <summary>
        /// What is known of one subscription beyond what its watch says: where it was
        /// asked last and what came of it, since when it is held, and its pushes.
        /// </summary>
        private sealed class DNSPushTrack
        {
            public DNSServerConfig?        Server;
            public DNSPushAttemptResults?  Result;
            public DateTimeOffset?         Since;
            public DateTimeOffset?         LastPush;
            public UInt64                  Pushes;
        }

        /// <summary>
        /// One test of a subscription, while it runs and after.
        /// </summary>
        private sealed class DNSPushTest
        {
            public required Int64           RequestId    { get; init; }
            public required DNSPushName     Name         { get; init; }
            public required String          Expect       { get; init; }
            public required TimeSpan        Timeout      { get; init; }
            public required DNSServerConfig? Only        { get; init; }
            public required String          AskedBy      { get; init; }
            public required DateTimeOffset  StartedAt    { get; init; }
            public required Func<JObject, Task>?  Notify  { get; init; }
            public readonly List<JObject>   Notifications = [];
            public Boolean                  Running       = true;
        }

        private readonly ConcurrentDictionary<DNSPushName, DNSPushTrack>  dnsPushTracks  = new ();
        private volatile DNSPushTest?                                     dnsPushTest;
        private volatile DNSPushTest?                                     lastDNSPushTest;

        /// <summary>
        /// The most subscriptions GetDNSSubscriptions lists (section 5.2).
        /// </summary>
        public const Int32 MaxDNSSubscriptionsListed = 64;

        /// <summary>
        /// How long a test waits for the expected record when nobody says: 60 seconds.
        /// </summary>
        public static readonly TimeSpan DefaultDNSPushTestTimeout  = TimeSpan.FromSeconds(60);

        /// <summary>
        /// The longest a test may wait for the expected record: 600 seconds.
        /// </summary>
        public static readonly TimeSpan MaxDNSPushTestTimeout      = TimeSpan.FromSeconds(600);

        #endregion

        #region Properties

        /// <summary>
        /// How long a test waits for its subscription to be taken, or turned down,
        /// before it says NotConnected.
        /// </summary>
        public TimeSpan  DNSPushTestSubscribeTime   { get; set; } = TimeSpan.FromSeconds(30);

        /// <summary>
        /// How long a test, once subscribed, waits for the first push before it says
        /// Subscribed without records.
        /// </summary>
        public TimeSpan  DNSPushTestFirstPushTime   { get; set; } = TimeSpan.FromSeconds(5);

        #endregion


        #region DNSSubscriptions(Server = null, Name = null, IncludeRecords = false)

        /// <summary>
        /// What this node holds at its name servers, which of its connections dialled
        /// through a name, and - where it serves DNS Push - what it holds upstream for
        /// those who subscribe at it: GetDNSSubscriptions (section 5.2).
        /// </summary>
        /// <param name="Server">Only the subscriptions at the name server at this place of the list, counted from 0.</param>
        /// <param name="Name">Only those of this name, and the connections dialled through it.</param>
        /// <param name="IncludeRecords">Whether the records held are included.</param>
        public JObject DNSSubscriptions(Int32?   Server           = null,
                                        String?  Name             = null,
                                        Boolean  IncludeRecords   = false)
        {

            if (!DNSEnabled)
                return DNSPushRefused($"Name resolution is switched off on this {Kind.Name}.", DNSQueryRefusals.Disabled);

            var servers  = configuredDNSServers;
            var ids      = DNSConfiguration.IdsOf(servers.Select((_, index) => dnsServerIdsGiven.ElementAtOrDefault(index)));

            DNSServerConfig? only = null;

            if (Server is Int32 which)
            {

                if (which < 0 || which >= servers.Count)
                    return DNSPushRefused($"This {Kind.Name} has no name server number {which + 1}.", DNSQueryRefusals.UnknownServer);

                only = servers[which];

            }

            var proxy    = dnsPushProxy;
            var watcher  = proxy?.Watcher ?? subscriptionWatcher;

            if (proxy is null && !AskedDNSServers.Any(SubscribesAt))
                return DNSPushRefused($"This {Kind.Name} subscribes to nothing: none of its name servers takes subscriptions.", DNSQueryRefusals.Disabled);

            var name     = NormalizedName(Name);
            var watches  = watcher?.Watches ?? [];
            var lives    = LiveEndpointsByName();

            #region Its own subscriptions, and the name a test holds

            var held     = DNSSubscribedNames.ToList();

            if (dnsPushTest is DNSPushTest test && test.Running && !held.Contains(test.Name))
                held.Add(test.Name);

            var subscriptions = new JArray();
            var more          = 0;

            foreach (var pushName in held)
            {

                if (name is not null && !SameName(pushName.Name, name))
                    continue;

                var watch  = watches.FirstOrDefault(watch => SameName(watch.Name, pushName.Name) && watch.Type == pushName.Type);
                var track  = dnsPushTracks.GetValueOrDefault(pushName);
                var at     = watch?.NameServer ?? track?.Server ?? FirstToSubscribeAt(proxy is not null);

                if (only is not null && !only.Equals(at))
                    continue;

                if (subscriptions.Count >= MaxDNSSubscriptionsListed)
                {
                    more++;
                    continue;
                }

                var state  = watch?.Mode switch {
                                 DNSPushWatchModes.Pushed   => "Subscribed",
                                 DNSPushWatchModes.Ended    => "Ended",
                                 DNSPushWatchModes.Polling  => track?.Result switch {
                                                                   DNSPushAttemptResults.Refused       => "Refused",
                                                                   DNSPushAttemptResults.NotSupported  => "NotSupported",
                                                                   null                                => "Pending",
                                                                   _                                   => "RetryLater"
                                                               },
                                 _                          => "Pending"
                             };

                var json   = new JObject(
                                 new JProperty("name",       pushName.Name.FullName.TrimEnd('.')),
                                 new JProperty("type",       RecordTypeName(pushName.Type))
                             );

                AddServer(json, at, servers, ids, watch?.Server?.ToString());

                json.Add(new JProperty("state", state));

                if (track is not null)
                    lock (track)
                    {

                        if (state == "Subscribed" && track.Since.HasValue)
                            json.Add(new JProperty("since",     Timestamped(track.Since.Value)));

                        if (track.LastPush.HasValue)
                            json.Add(new JProperty("lastPush",  Timestamped(track.LastPush.Value)));

                        json.Add(new JProperty("pushes", track.Pushes));

                    }

                if (pushName.Type is DNSResourceRecordTypes.A or DNSResourceRecordTypes.AAAA or DNSResourceRecordTypes.HTTPS)
                {

                    var usedBy = lives.Where(live => SameName(pushName.Name, live.Host)).Select(live => live.ConnectionId).ToArray();

                    if (usedBy.Length > 0)
                        json.Add(new JProperty("usedBy", new JArray(usedBy)));

                }

                if (DNSSECOfPushName(pushName) is String dnssec)
                    json.Add(new JProperty("dnssec", dnssec));

                if (IncludeRecords && watch is not null)
                    json.Add(new JProperty("records", RecordsJSON(watch.Records)));

                subscriptions.Add(json);

            }

            #endregion

            #region The connections dialled through a name

            var connections = new JArray();

            if (only is null)
                foreach (var live in lives)
                {

                    if (name is not null && !SameName(live.Host, name))
                        continue;

                    if (DNSChangeStatusOf(live.ConnectionId) is not DNSChangeStatus status)
                        continue;

                    var json = new JObject(
                                   new JProperty("connectionId",    status.ConnectionId),
                                   new JProperty("peerId",          status.PeerId),
                                   new JProperty("onDNSChange",     DNSChangeSettings.AsText(status.Mode)),
                                   new JProperty("dialledThrough",  new JArray(ChainOf(status.DialledThrough ?? live.Host))),
                                   new JProperty("current",         status.Current)
                               );

                    if (status.MoveAt.HasValue)
                        json.Add(new JProperty("pendingMove",  Timestamped(status.MoveAt.Value)));

                    if (status.LastMoveAt.HasValue)
                        json.Add(new JProperty("lastMove",     Timestamped(status.LastMoveAt.Value)));

                    json.Add(new JProperty("movesThisHour", status.MovesInTheLastHour));

                    connections.Add(json);

                }

            #endregion

            var result = new JObject(
                             new JProperty("subscriptions",  subscriptions),
                             new JProperty("connections",    connections)
                         );

            if (more > 0)
                result.Add(new JProperty("more", more));

            #region What it holds upstream for others

            if (proxy is not null)
            {

                var proxied = new JArray();

                foreach (var upstream in proxy.Upstreams)
                {

                    if (name is not null && !SameName(upstream.Name, name))
                        continue;

                    if (only is not null && !only.Equals(upstream.NameServer))
                        continue;

                    var json = new JObject(
                                   new JProperty("name",         upstream.Name.FullName.TrimEnd('.')),
                                   new JProperty("type",         RecordTypeName(upstream.Type)),
                                   new JProperty("upstream",     upstream.Mode switch {
                                                                     DNSPushWatchModes.Pushed  => "Subscribed",
                                                                     DNSPushWatchModes.Ended   => "Unreachable",
                                                                     _                         => "Polling"
                                                                 }),
                                   new JProperty("subscribers",  upstream.Subscribers)
                               );

                    if (upstream.NameServer is DNSServerConfig at)
                        AddServer(json, at, servers, ids, null);

                    if (upstream.LastChange.HasValue)
                        json.Add(new JProperty("lastChange", Timestamped(upstream.LastChange.Value)));

                    proxied.Add(json);

                }

                result.Add(new JProperty("proxied", proxied));

            }

            #endregion

            return result;

        }

        #endregion

        #region StartDNSPushTestAsync(RequestId, Name, Expect, Type = null, Server = null, Timeout = null, AskedBy = null, Notify = null)

        /// <summary>
        /// Subscribe to a probe name and tell when the expected record arrives:
        /// TestDNSPush (section 5.3). Answered at once - {"accepted": true}, or why not -,
        /// and what becomes of it told through <paramref name="Notify"/>: "Subscribed"
        /// once the subscription is taken, with the records of the first push, and
        /// "Completed" with its outcome. One test at a time.
        /// </summary>
        /// <param name="RequestId">The id the notifications carry.</param>
        /// <param name="Name">The probe name.</param>
        /// <param name="Expect">The record, in presentation format, whose arrival completes the test.</param>
        /// <param name="Type">The record type; TXT where null.</param>
        /// <param name="Server">Subscribe at the name server at this place of the list alone, counted from 0.</param>
        /// <param name="Timeout">How long the expected record is waited for once subscribed, 1 to 600 s; 60 s where null.</param>
        /// <param name="AskedBy">Who asked, for the log: a CSMS, the command line, a login of the web interface.</param>
        /// <param name="Notify">Told each notification of the test.</param>
        public async Task<JObject> StartDNSPushTestAsync(Int64                 RequestId,
                                                         String                Name,
                                                         String                Expect,
                                                         String?               Type      = null,
                                                         Int32?                Server    = null,
                                                         TimeSpan?             Timeout   = null,
                                                         String?               AskedBy   = null,
                                                         Func<JObject, Task>?  Notify    = null)
        {

            var askedBy  = AskedBy ?? "somebody";
            var text     = (Name ?? "").Trim().TrimEnd('.');

            if (!DNSEnabled)
                return DNSPushRefused($"Name resolution is switched off on this {Kind.Name}.", DNSQueryRefusals.Disabled);

            #region The name server, the name and the type

            var servers = configuredDNSServers;

            DNSServerConfig? only = null;

            if (Server is Int32 which)
            {

                if (which < 0 || which >= servers.Count)
                    return DNSPushRefused($"This {Kind.Name} has no name server number {which + 1}.", DNSQueryRefusals.UnknownServer);

                only = servers[which];

            }

            if (!DNSServiceName.TryParse(text, out var serviceName, out _) || !IsSubscribable(serviceName))
                return DNSPushRefused($"'{text}' is no name this {Kind.Name} may subscribe to.", DNSPushTestRefusals.NotPermitted);

            var typeText = String.IsNullOrWhiteSpace(Type) ? "TXT" : Type.Trim();

            if (!TryParseRecordType(typeText, out var recordType) ||
                !DNSPushName.TryParse($"{text}/{recordType}", out var pushName, out _))
            {
                return DNSPushRefused($"'{typeText}' is no record type to subscribe to.", DNSQueryRefusals.InvalidRecordType);
            }

            var timeout = Timeout ?? DefaultDNSPushTestTimeout;

            if (timeout < TimeSpan.FromSeconds(1))
                timeout = TimeSpan.FromSeconds(1);

            if (timeout > MaxDNSPushTestTimeout)
                timeout = MaxDNSPushTestTimeout;

            #endregion

            await subscriptionsLock.WaitAsync();

            try
            {

                if (subscriptionsStopped)
                    return DNSPushRefused($"This {Kind.Name} is shutting down.", DNSQueryRefusals.Disabled);

                var proxy       = dnsPushProxy;
                var candidates  = AskedDNSServers.Where(server => (proxy is null ? SubscribesAt(server) : ProxySubscribesAt(server)) && CarriesDSO(server)).ToArray();

                if (only is not null && !candidates.Contains(only))
                    return DNSPushRefused($"The name server {NameOf(only)} takes no subscriptions from this {Kind.Name}.", DNSPushTestRefusals.NoPushServer);

                if (candidates.Length == 0)
                    return DNSPushRefused($"None of this {Kind.Name}'s name servers takes subscriptions.", DNSPushTestRefusals.NoPushServer);

                if (dnsPushTest is DNSPushTest running && running.Running)
                    return DNSPushRefused($"A test of DNS Push is running (request {running.RequestId}, {running.Name}): one at a time.", DNSPushTestRefusals.Busy);

                if (proxy is null)
                    subscriptionWatcher ??= NewSubscriptionWatcher();

                var watcher = proxy?.Watcher ?? subscriptionWatcher!;

                if (watcher.Watches.Any(watch => SameName(watch.Name, pushName.Name) && watch.Type == pushName.Type))
                    return DNSPushRefused($"This {Kind.Name} holds {pushName} already, and does not test a name it holds.", DNSPushTestRefusals.Busy);

                var test = new DNSPushTest {
                               RequestId  = RequestId,
                               Name       = pushName,
                               Expect     = Expect ?? "",
                               Timeout    = timeout,
                               Only       = only,
                               AskedBy    = askedBy,
                               StartedAt  = TimeProvider.GetUtcNow(),
                               Notify     = Notify
                           };

                dnsPushTest      = test;
                lastDNSPushTest  = test;

                Log.Info($"{askedBy} asked this {Kind.Name} to test DNS Push with {pushName}" +
                         (only is not null ? $" at {NameOf(only)}" : "") +
                         $", expecting {test.Expect} within {timeout.TotalSeconds} s (request {RequestId}).",
                         "dns", "push", "test");

                _ = Task.Run(() => RunDNSPushTestAsync(test, watcher));

                return new JObject(
                           new JProperty("accepted",   true),
                           new JProperty("requestId",  RequestId)
                       );

            }
            finally
            {
                subscriptionsLock.Release();
            }

        }

        #endregion

        #region DNSPushTestState

        /// <summary>
        /// The last test of DNS Push - running, or what it came to -, as the command line
        /// and the JSON API show it; null where there was none.
        /// </summary>
        public JObject? DNSPushTestState
        {
            get
            {

                if (lastDNSPushTest is not DNSPushTest test)
                    return null;

                lock (test.Notifications)
                    return new JObject(
                               new JProperty("requestId",      test.RequestId),
                               new JProperty("name",           test.Name.Name.FullName.TrimEnd('.')),
                               new JProperty("type",           RecordTypeName(test.Name.Type)),
                               new JProperty("expect",         test.Expect),
                               new JProperty("timeout",        (Int64) test.Timeout.TotalSeconds),
                               new JProperty("askedBy",        test.AskedBy),
                               new JProperty("startedAt",      Timestamped(test.StartedAt)),
                               new JProperty("running",        test.Running),
                               new JProperty("notifications",  new JArray(test.Notifications.Select(notification => notification.DeepClone())))
                           );

            }
        }

        #endregion


        #region (private) RunDNSPushTestAsync(Test, Watcher)

        /// <summary>
        /// Subscribe, tell Subscribed with the records of the first push, wait for the
        /// expected record until the timeout, tell Completed, and let go of the name.
        /// </summary>
        private async Task RunDNSPushTestAsync(DNSPushTest     Test,
                                               DNSPushWatcher  Watcher)
        {

            var servers   = configuredDNSServers;
            var ids       = DNSConfiguration.IdsOf(servers.Select((_, index) => dnsServerIdsGiven.ElementAtOrDefault(index)));
            var changed   = new SemaphoreSlim(0);
            var answered  = (Server: (DNSServerConfig?) null, Result: (DNSPushAttemptResults?) null, Code: (DNSResponseCodes?) null);

            OnDNSPushNameServerAnsweredDelegate onAnswered = (timestamp, watcher, nameServer, name, type, result, responseCode) => {
                if (type == Test.Name.Type && SameName(name, Test.Name.Name))
                    answered = (nameServer, result, responseCode);
                return Task.CompletedTask;
            };

            Watcher.OnNameServerAnswered += onAnswered;

            DNSPushWatch? watch = null;

            try
            {

                #region Subscribe

                using (var subscribing = new CancellationTokenSource(DNSPushTestSubscribeTime))
                {
                    try
                    {
                        watch = await Watcher.WatchAsync(Test.Name.Name,
                                                         Test.Name.Type,
                                                         OnChanges:          (_, _) => {
                                                                                 changed.Release();
                                                                                 return Task.CompletedTask;
                                                                             },
                                                         SubscribeOnlyAt:    Test.Only is DNSServerConfig only
                                                                                 ? server => server.Equals(only)
                                                                                 : null,
                                                         CancellationToken:  subscribing.Token);
                    }
                    catch (OperationCanceledException)
                    {
                        await CompleteDNSPushTestAsync(Test, "NotConnected", answered.Server ?? Test.Only, servers, ids, null, null, null,
                                                       $"No name server took the subscription, or turned it down, within {DNSPushTestSubscribeTime.TotalSeconds} s.");
                        return;
                    }
                }

                if (watch.Mode != DNSPushWatchModes.Pushed)
                {

                    var (outcome, why) = answered.Result switch {
                        DNSPushAttemptResults.Refused       => ("Refused",       $"The name server {NameOf(answered.Server!)} refused the subscription ({answered.Code})."),
                        DNSPushAttemptResults.NotSupported  => ("NotSupported",  $"The name server {NameOf(answered.Server!)} does not know DNS Push."),
                        DNSPushAttemptResults.RetryLater    => ("NotConnected",  $"The name server {NameOf(answered.Server!)} asked to be tried again later" +
                                                                                 (answered.Code is DNSResponseCodes code ? $" ({code})." : ".")),
                        DNSPushAttemptResults.NotConnected  => ("NotConnected",  $"No connection to the name server {NameOf(answered.Server!)} carried a DSO session."),
                        _                                   => ("NotConnected",  "No name server was asked to take the subscription.")
                    };

                    await CompleteDNSPushTestAsync(Test, outcome, answered.Server ?? Test.Only, servers, ids, null, null, watch.Records, why);
                    return;

                }

                #endregion

                #region Subscribed, with the records of the first push

                var subscribedAt  = TimeProvider.GetUtcNow();
                var nameServer    = watch.NameServer ?? answered.Server;

                if (watch.Records.Count == 0)
                    await changed.WaitAsync(Test.Timeout < DNSPushTestFirstPushTime ? Test.Timeout : DNSPushTestFirstPushTime);

                var subscribed = NotificationOf(Test, "Subscribed", null, nameServer, servers, ids);
                subscribed.Add(new JProperty("subscribedAt", Timestamped(subscribedAt)));
                subscribed.Add(new JProperty("records",      RecordsJSON(watch.Records)));

                await TellOfDNSPushTestAsync(Test, subscribed);

                #endregion

                #region Wait for the expected record

                var deadline = subscribedAt + Test.Timeout;

                while (true)
                {

                    var records = watch.Records;

                    if (records.Any(record => Matches(RDataOf(record), Test.Expect)))
                    {

                        var receivedAt = TimeProvider.GetUtcNow();

                        // Of a validated zone: asked again with the DO bit, and Bogus where
                        // what arrived does not validate ("DNS Push in Operation", 4.2, 5.3).
                        if (ValidatesDNSSEC(Test.Name.Name.FullName))
                        {

                            var answer = await ValidatedAsync(DomainName.Parse(Test.Name.Name.FullName), [ Test.Name.Type ]).ConfigureAwait(false);

                            dnssecOfPushNames[Test.Name] = answer.Result;

                            if (answer.Result is DNSSECValidationResult.Secure or DNSSECValidationResult.Insecure)
                                await CompleteDNSPushTestAsync(Test, "Received", nameServer, servers, ids, subscribedAt, receivedAt, records, null, answer.Result.ToString());

                            else
                                await CompleteDNSPushTestAsync(Test, "Bogus", nameServer, servers, ids, subscribedAt, receivedAt, records,
                                                               $"{Test.Expect} arrived, but did not validate: {answer.Why}", answer.Result.ToString());

                            return;

                        }

                        await CompleteDNSPushTestAsync(Test, "Received", nameServer, servers, ids, subscribedAt, receivedAt, records, null);
                        return;

                    }

                    if (watch.Mode == DNSPushWatchModes.Ended)
                    {
                        await CompleteDNSPushTestAsync(Test, "NotConnected", nameServer, servers, ids, subscribedAt, null, records,
                                                       "The subscription ended before the expected record arrived.");
                        return;
                    }

                    var left = deadline - TimeProvider.GetUtcNow();

                    if (left <= TimeSpan.Zero)
                    {
                        await CompleteDNSPushTestAsync(Test, "NoPush", nameServer, servers, ids, subscribedAt, null, records,
                                                       $"Subscribed, but {Test.Expect} did not arrive within {Test.Timeout.TotalSeconds} s.");
                        return;
                    }

                    await changed.WaitAsync(left);

                }

                #endregion

            }
            catch (Exception e)
            {
                await CompleteDNSPushTestAsync(Test, "NotConnected", answered.Server ?? Test.Only, servers, ids, null, null, null,
                                               $"The test failed: {e.Message}");
            }
            finally
            {

                Watcher.OnNameServerAnswered -= onAnswered;

                if (watch is not null)
                {
                    try
                    {
                        await watch.DisposeAsync();
                    }
                    catch (Exception e)
                    {
                        Log.Debug($"DNS Push: the test's subscription did not end cleanly: {e.Message}", "dns", "push", "test");
                    }
                }

                Test.Running = false;

                await subscriptionsLock.WaitAsync();

                try
                {
                    if (ReferenceEquals(dnsPushTest, Test))
                        dnsPushTest = null;
                }
                finally
                {
                    subscriptionsLock.Release();
                }

                // The watcher the test made, where nothing else wants it.
                _ = ReconcileDNSSubscriptionsAsync();

            }

        }

        #endregion

        #region (private) CompleteDNSPushTestAsync(...) / TellOfDNSPushTestAsync(Test, Notification) / NotificationOf(...)

        private async Task CompleteDNSPushTestAsync(DNSPushTest                         Test,
                                                    String                              Outcome,
                                                    DNSServerConfig?                    NameServer,
                                                    IReadOnlyList<DNSServerConfig>      Servers,
                                                    IReadOnlyList<String>               Ids,
                                                    DateTimeOffset?                     SubscribedAt,
                                                    DateTimeOffset?                     ReceivedAt,
                                                    IReadOnlyList<IDNSResourceRecord>?  Records,
                                                    String?                             Error,
                                                    String?                             DNSSEC  = null)
        {

            var completed = NotificationOf(Test, "Completed", Outcome, NameServer, Servers, Ids);

            if (SubscribedAt.HasValue)
                completed.Add(new JProperty("subscribedAt", Timestamped(SubscribedAt.Value)));

            if (ReceivedAt.HasValue)
                completed.Add(new JProperty("receivedAt",   Timestamped(ReceivedAt.Value)));

            if (Records is not null)
                completed.Add(new JProperty("records",      RecordsJSON(Records)));

            if (DNSSEC is not null)
                completed.Add(new JProperty("dnssec",       DNSSEC));

            if (Error is not null)
                completed.Add(new JProperty("error",        Error));

            var line = $"DNS Push test {Test.RequestId} of {Test.Name}, asked by {Test.AskedBy}: {Outcome}" +
                       (ReceivedAt.HasValue && SubscribedAt.HasValue
                            ? $", {(Int64) (ReceivedAt.Value - SubscribedAt.Value).TotalMilliseconds} ms after it was subscribed"
                            : "") +
                       (Error is not null ? $" - {Error}" : "");

            if (Outcome == "Received")
                Log.Info   (line, "dns", "push", "test");
            else
                Log.Warning(line, "dns", "push", "test");

            await TellOfDNSPushTestAsync(Test, completed);

        }

        private async Task TellOfDNSPushTestAsync(DNSPushTest  Test,
                                                  JObject      Notification)
        {

            lock (Test.Notifications)
                Test.Notifications.Add(Notification);

            if (Test.Notify is null)
                return;

            try
            {
                await Test.Notify(Notification);
            }
            catch (Exception e)
            {
                Log.Warning($"DNS Push test {Test.RequestId}: {Test.AskedBy} could not be told {Notification.Value<String>("stage")}: {e.Message}",
                            "dns", "push", "test");
            }

        }

        private JObject NotificationOf(DNSPushTest                     Test,
                                       String                          Stage,
                                       String?                         Outcome,
                                       DNSServerConfig?                NameServer,
                                       IReadOnlyList<DNSServerConfig>  Servers,
                                       IReadOnlyList<String>           Ids)
        {

            var json = new JObject(
                           new JProperty("requestId",  Test.RequestId),
                           new JProperty("stage",      Stage)
                       );

            if (Outcome is not null)
                json.Add(new JProperty("outcome", Outcome));

            if (NameServer is not null)
                AddServer(json, NameServer, Servers, Ids, null);

            return json;

        }

        #endregion

        #region (private) NoteDNSPushAnswered(...) / NoteDNSPush(...)

        /// <summary>
        /// A name server answered a subscription of the node's: where, what, and since
        /// when it holds it.
        /// </summary>
        private void NoteDNSPushAnswered(DateTimeOffset         Timestamp,
                                         DNSServerConfig        NameServer,
                                         DNSPushName            Name,
                                         DNSPushAttemptResults  Result)
        {

            var track = dnsPushTracks.GetOrAdd(Name, _ => new DNSPushTrack());

            lock (track)
            {

                if (Result == DNSPushAttemptResults.Subscribed &&
                    (track.Result != DNSPushAttemptResults.Subscribed || !NameServer.Equals(track.Server)))
                {
                    track.Since = Timestamp;
                }

                track.Server  = NameServer;
                track.Result  = Result;

            }

        }

        /// <summary>
        /// The records of a subscription of the node's changed: counted as a push where a
        /// push server has it.
        /// </summary>
        private void NoteDNSPush(DNSPushName  Name,
                                 Boolean      Pushed)
        {

            if (!Pushed)
                return;

            var track = dnsPushTracks.GetOrAdd(Name, _ => new DNSPushTrack());

            lock (track)
            {
                track.LastPush = TimeProvider.GetUtcNow();
                track.Pushes++;
            }

        }

        /// <summary>
        /// Whether the push proxy's watch of a name is pushed now.
        /// </summary>
        private static Boolean IsPushedThrough(DNSPushProxy  Proxy,
                                               DNSPushName   Name)

            => Proxy.Watcher.Watches.Any(watch => watch.Mode == DNSPushWatchModes.Pushed &&
                                                  watch.Type == Name.Type                &&
                                                  SameName(watch.Name, Name.Name));

        #endregion

        #region (private) helpers

        private static JObject DNSPushRefused(String Error, String ReasonCode)

            => new (
                   new JProperty("refused",  ReasonCode),
                   new JProperty("error",    Error)
               );

        private static String Timestamped(DateTimeOffset Timestamp)
            => Timestamp.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ");

        private static String? NormalizedName(String? Name)
        {
            var text = Name?.Trim().TrimEnd('.');
            return String.IsNullOrEmpty(text) ? null : text;
        }

        private static Boolean SameName(DNSServiceName Name, String Other)
            => String.Equals(Name.FullName.TrimEnd('.'), Other.TrimEnd('.'), StringComparison.OrdinalIgnoreCase);

        private static Boolean SameName(String Name, String Other)
            => String.Equals(Name.TrimEnd('.'), Other.TrimEnd('.'), StringComparison.OrdinalIgnoreCase);

        private static Boolean SameName(DNSServiceName Name, DNSServiceName Other)
            => SameName(Name, Other.FullName);

        /// <summary>
        /// Whether a record, in presentation format, is the one expected: as written, or
        /// both without their quotes.
        /// </summary>
        private static Boolean Matches(String Value, String Expect)

            => String.Equals(Value,           Expect,           StringComparison.Ordinal) ||
               String.Equals(Value.Trim('"'), Expect.Trim('"'), StringComparison.Ordinal);

        /// <summary>
        /// Whether a name server can carry a DSO session at all - as the DNS client says.
        /// </summary>
        private static Boolean CarriesDSO(DNSServerConfig Server)

            => Server.Transport is DNSTransport.TLS or DNSTransport.SSH ||
               (Server.Transport == DNSTransport.Delegated && Server.Delegate?.DSO is not null);

        /// <summary>
        /// The transport of a name server as GetDNSSubscriptions names it: a delegate is
        /// an OCPP connection.
        /// </summary>
        private static String TransportOf(DNSServerConfig Server)

            => Server.Transport switch {
                   DNSTransport.Delegated  => "OCPP",
                   _                       => Server.Transport.ToString().ToUpperInvariant()
               };

        /// <summary>
        /// The name server a subscription is tried at first, where it was not asked yet.
        /// </summary>
        private DNSServerConfig? FirstToSubscribeAt(Boolean ThroughProxy)

            => AskedDNSServers.FirstOrDefault(server => (ThroughProxy ? ProxySubscribesAt(server) : SubscribesAt(server)) && CarriesDSO(server));

        /// <summary>
        /// "server" (its place, from 0), "serverId" and "transport" of a name server; a
        /// push server that is none of them by its name alone.
        /// </summary>
        private static void AddServer(JObject                         JSON,
                                      DNSServerConfig?                NameServer,
                                      IReadOnlyList<DNSServerConfig>  Servers,
                                      IReadOnlyList<String>           Ids,
                                      String?                         PushServer)
        {

            if (NameServer is not null)
            {

                var index = -1;

                for (var i = 0; i < Servers.Count; i++)
                    if (Servers[i].Equals(NameServer))
                    {
                        index = i;
                        break;
                    }

                if (index >= 0)
                {
                    JSON.Add(new JProperty("server",    index));
                    JSON.Add(new JProperty("serverId",  Ids[index]));
                }
                else
                    JSON.Add(new JProperty("serverId",  NameOf(NameServer)));

                JSON.Add(new JProperty("transport", TransportOf(NameServer)));

            }
            else if (PushServer is not null)
            {
                JSON.Add(new JProperty("serverId",  PushServer));
                JSON.Add(new JProperty("transport", "TLS"));
            }

        }

        private static JArray RecordsJSON(IEnumerable<IDNSResourceRecord> Records)

            => new (Records.Select(record => new JObject(
                                                 new JProperty("name",        record.DomainName.ToString()),
                                                 new JProperty("type",        RecordTypeName(record.Type)),
                                                 new JProperty("timeToLive",  (Int64) record.TimeToLive.TotalSeconds),
                                                 new JProperty("value",       RDataOf(record))
                                             )));

        /// <summary>
        /// The chain of a connection's last dial as GetDNSSubscriptions writes it: the
        /// name, then the record its address is and the address.
        /// </summary>
        private static IEnumerable<String> ChainOf(String DialledThrough)
        {

            var parts = DialledThrough.Split(", ", 2);

            if (parts.Length < 2)
                return [ parts[0] ];

            return [ $"{parts[0]} {(parts[1].Contains(':') ? "AAAA" : "A")} {parts[1]}" ];

        }

        /// <summary>
        /// The connections up now that were dialled to a name.
        /// </summary>
        private IReadOnlyList<(String ConnectionId, String Host)> LiveEndpointsByName()
        {

            lock (livePeers)
                return [ .. livePeers.Values.
                                      Where (live => !live.LetGo && HostOf(live.Connection) is not null).
                                      Select(live => (live.Connection.Id, HostOf(live.Connection)!)) ];

        }

        #endregion

    }

}
