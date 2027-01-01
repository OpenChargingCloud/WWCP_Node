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

using org.GraphDefined.Vanaheimr.Hermod.DNS;

using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.Configuration;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// The name servers this node shows a TLS identity that is replaced: they are shown
    /// the one that follows it, once they let that one in (white paper "DNS Push for
    /// OCPP", section 7.5).
    /// </summary>
    /// <remarks>
    /// <para>
    /// Asked first, and changed then: unlike a connection to a back end, a name server
    /// can be asked with the new certificate beside the connection that shows the old
    /// one. So nothing is lost where the node above does not know the new one yet - it
    /// was given a pin of the old key, say -: the old one is shown until it does.
    /// </para>
    /// <para>
    /// Asked again after <see cref="NameServerIdentityRetryAfter"/>, doubling up to
    /// <see cref="NameServerIdentityRetryAtMost"/>, for as long as an entry names the
    /// old one: a name server away for a day is not left with a certificate that runs
    /// out. What is not done when the node stops is not kept in a file: a node that
    /// renews says it again.
    /// </para>
    /// <para>
    /// The same for single name servers that are to be shown an identity, whatever they
    /// are shown now, or where they are shown none: <see cref="ShowNameServers"/>.
    /// </para>
    /// </remarks>
    public partial class WWCPNode
    {

        #region Data

        /// <summary>
        /// The identity that follows each one replaced, and who replaced it.
        /// </summary>
        private readonly Dictionary<String, (String Now, String? Origin)>  replacedIdentities        = new (StringComparer.OrdinalIgnoreCase);

        /// <summary>
        /// The name servers that are to be shown an identity each: what they were shown when
        /// that was said, what they are to be shown, and who said it.
        /// </summary>
        private readonly Dictionary<DNSServerConfig, (String? Before, String Now, String? Origin)>  toBeShown  = [];

        /// <summary>
        /// What was said of a name server that does not let an identity in: once each.
        /// </summary>
        private readonly HashSet<(DNSServerConfig Server, String Id)>      notLetInSaid              = [];

        private readonly CancellationTokenSource                           nameServerFollowingEnds   = new ();
        private          CancellationTokenSource?                          nameServerFollowingWaits;
        private          Task?                                             nameServerFollowing;

        /// <summary>
        /// How long after a name server did not let the new identity in it is asked again
        /// at most.
        /// </summary>
        public static readonly TimeSpan NameServerIdentityRetryAtMost = TimeSpan.FromHours(1);

        #endregion

        #region Properties

        /// <summary>
        /// How long after a name server did not let the new identity in it is asked again
        /// first.
        /// </summary>
        internal TimeSpan NameServerIdentityRetryAfter { get; set; } = TimeSpan.FromMinutes(1);

        #endregion


        #region ShowNameServersInstead(Before, Now, Origin = null)

        /// <summary>
        /// Have the name servers that are shown one TLS identity be shown another, each as
        /// soon as it lets that one in: what follows a renewal.
        /// </summary>
        /// <param name="Before">The id of the identity replaced.</param>
        /// <param name="Now">The id of the identity that follows it.</param>
        /// <param name="Origin">Who or what makes the change - see <see cref="ChangeOrigin"/>.</param>
        /// <returns>Whether there is a name server that will be shown it.</returns>
        public Boolean ShowNameServersInstead(String   Before,
                                              String   Now,
                                              String?  Origin   = null)
        {

            if (String.Equals(Before, Now, StringComparison.OrdinalIgnoreCase))
                return false;

            lock (replacedIdentities)
            {

                if (nameServerFollowingEnds.IsCancellationRequested)
                    return false;

                // Whoever still waits for the one replaced is to be shown the newest.
                var waiting = replacedIdentities.Where (replaced => String.Equals(replaced.Value.Now, Before, StringComparison.OrdinalIgnoreCase)).
                                                 Select(replaced => replaced.Key).
                                                 ToArray();

                foreach (var before in waiting)
                    replacedIdentities[before] = (Now, Origin);

                var servers = toBeShown.Where (shown => String.Equals(shown.Value.Now, Before, StringComparison.OrdinalIgnoreCase)).
                                        Select(shown => shown.Key).
                                        ToArray();

                foreach (var server in servers)
                    toBeShown[server] = (toBeShown[server].Before, Now, Origin);

                // And not back to the one before.
                replacedIdentities.Remove(Now);

                if (NamesIdentity(Before))
                    replacedIdentities[Before] = (Now, Origin);

                else if (waiting.Length == 0 && servers.Length == 0)
                    return false;

                nameServerFollowingWaits?.Cancel();
                nameServerFollowing ??= Task.Run(FollowReplacedIdentities);

                return true;

            }

        }

        #endregion

        #region ShowNameServers(Servers, Now, Origin = null)

        /// <summary>
        /// Have the given name servers be shown a TLS identity, each as soon as it lets that
        /// one in - in place of the one it is shown, or where it is shown none.
        /// </summary>
        /// <param name="Servers">Name servers of this node, asked over TLS; any other is passed over.</param>
        /// <param name="Now">The id of the identity they are to be shown.</param>
        /// <param name="Origin">Who or what makes the change - see <see cref="ChangeOrigin"/>.</param>
        /// <returns>Whether there is a name server that will be shown it.</returns>
        public Boolean ShowNameServers(IEnumerable<DNSServerConfig>  Servers,
                                       String                        Now,
                                       String?                       Origin   = null)
        {

            lock (replacedIdentities)
            {

                if (nameServerFollowingEnds.IsCancellationRequested)
                    return false;

                var asked = Servers.Where(server => server.Transport == DNSTransport.TLS   &&
                                                    configuredDNSServers.Contains(server)  &&
                                                    !String.Equals(dnsClientCertificates.GetValueOrDefault(server), Now, StringComparison.OrdinalIgnoreCase)).
                                    ToArray();

                if (asked.Length == 0)
                    return false;

                foreach (var server in asked)
                    toBeShown[server] = (dnsClientCertificates.GetValueOrDefault(server), Now, Origin);

                nameServerFollowingWaits?.Cancel();
                nameServerFollowing ??= Task.Run(FollowReplacedIdentities);

                return true;

            }

        }

        #endregion

        #region (private) NamesIdentity(Id)

        /// <summary>
        /// Whether the entry of a name server names the given identity.
        /// </summary>
        private Boolean NamesIdentity(String Id)

            => dnsClientCertificates.Values.Contains(Id, StringComparer.OrdinalIgnoreCase);

        #endregion

        #region (private) FollowsAt(Server)

        /// <summary>
        /// The identity the given name server is shown, the one it is to be shown instead,
        /// and who said so - or null where it is shown what it is to be shown. What was said
        /// of that one server goes before what was said of an identity.
        /// </summary>
        private (String? Before, String Now, String? Origin)? FollowsAt(DNSServerConfig Server)
        {
            lock (replacedIdentities)
            {

                var shown = dnsClientCertificates.GetValueOrDefault(Server);

                if (toBeShown.TryGetValue(Server, out var said) &&
                    String.Equals(said.Before, shown, StringComparison.OrdinalIgnoreCase))
                    return said;

                return shown is not null && replacedIdentities.TryGetValue(shown, out var follows)
                           ? (shown, follows.Now, follows.Origin)
                           : null;

            }
        }

        #endregion

        #region (private) FollowReplacedIdentities()

        /// <summary>
        /// Ask the name servers with the new identity until each is shown what it is to be
        /// shown.
        /// </summary>
        private async Task FollowReplacedIdentities()
        {

            var delay = NameServerIdentityRetryAfter;

            while (true)
            {

                CancellationTokenSource waits;

                lock (replacedIdentities)
                {

                    // Moved, or changed by hand meanwhile: that hand knew better. An
                    // identity taken out is not waited for either.
                    foreach (var before in replacedIdentities.Where (replaced => !NamesIdentity(replaced.Key) ||
                                                                                  Certificates.Get(replaced.Value.Now, CertificateKind.TLSIdentity) is null).
                                                              Select(replaced => replaced.Key).
                                                              ToArray())
                        replacedIdentities.Remove(before);

                    foreach (var server in toBeShown.Where (shown => !configuredDNSServers.Contains(shown.Key)                                                                         ||
                                                                     !String.Equals(dnsClientCertificates.GetValueOrDefault(shown.Key), shown.Value.Before, StringComparison.OrdinalIgnoreCase) ||
                                                                     Certificates.Get(shown.Value.Now, CertificateKind.TLSIdentity) is null).
                                                     Select(shown => shown.Key).
                                                     ToArray())
                        toBeShown.Remove(server);

                    if ((replacedIdentities.Count == 0 && toBeShown.Count == 0) || nameServerFollowingEnds.IsCancellationRequested)
                    {
                        nameServerFollowing = null;
                        notLetInSaid.Clear();
                        return;
                    }

                    // Made before they are asked: one replaced meanwhile is not slept through.
                    nameServerFollowingWaits  = waits = CancellationTokenSource.CreateLinkedTokenSource(nameServerFollowingEnds.Token);

                }

                try
                {

                    foreach (var server in configuredDNSServers.ToArray())
                        if (FollowsAt(server) is var (before, now, origin))
                            await FollowReplacedIdentity(server, before, now, origin);

                }
                catch (Exception e) when (!nameServerFollowingEnds.IsCancellationRequested)
                {
                    Log.Warning($"DNS: a name server could not be shown the client certificate that follows: {e.Message}", "dns", "certificates");
                }
                catch (Exception)
                { }

                if (configuredDNSServers.Any(server => FollowsAt(server) is not null))
                {
                    try
                    {
                        await Task.Delay(delay, TimeProvider, waits.Token);
                        delay = delay * 2 < NameServerIdentityRetryAtMost ? delay * 2 : NameServerIdentityRetryAtMost;
                    }
                    catch (OperationCanceledException)
                    {
                        delay = NameServerIdentityRetryAfter;
                    }
                }

                lock (replacedIdentities)
                {
                    nameServerFollowingWaits = null;
                    waits.Dispose();
                }

            }

        }

        #endregion

        #region (private) FollowReplacedIdentity(Server, Before, Now, Origin)

        /// <summary>
        /// Ask one name server with the new identity, and show it that from now on where it
        /// answered.
        /// </summary>
        private async Task FollowReplacedIdentity(DNSServerConfig  Server,
                                                  String?          Before,
                                                  String           Now,
                                                  String?          Origin)
        {

            // Asked nothing while name resolution is switched off, not even this.
            if (!DNSEnabled)
                return;

            var label = Certificates.Get(Now, CertificateKind.TLSIdentity)?.Label ?? Now;

            if (!TryGetNameServerIdentity(Now, out _, out var problem) ||
                !await AnswersWhenShown(Server, Now))
            {

                if (notLetInSaid.Add((Server, Now)))
                    Log.Warning($"DNS: {NameOf(Server)} does not answer when it is shown the new client certificate '{label}'" +
                                (problem is not null ? $": {problem}" : "") +
                                $". It is shown {(Before is not null ? "the one before" : "none")} until it does, and asked again from time to time.",
                                "dns", "certificates", "security");

                return;

            }

            IReadOnlyList<String> changed;

            await reconfigureLock.WaitAsync(nameServerFollowingEnds.Token);

            try
            {

                // Somebody was faster, or it is to be shown another one by now.
                if (!configuredDNSServers.Contains(Server)                 ||
                    FollowsAt(Server) is not var (before, now, _)          ||
                    !String.Equals(before, Before, StringComparison.OrdinalIgnoreCase) ||
                    !String.Equals(now,    Now,    StringComparison.OrdinalIgnoreCase))
                    return;

                // The list as a whole, as it is written and read.
                var update = new DNSConfiguration(Servers:             configuredDNSServers,
                                                  Pins:                dnsPins,
                                                  ServerIds:           dnsServerIdsGiven,
                                                  SSH:                 dnsSSH,
                                                  OCPP:                dnsOCPP,
                                                  PushAt:              dnsServerPush,
                                                  ClientCertificates:  new Dictionary<DNSServerConfig, String>(dnsClientCertificates) {
                                                                           [Server] = Now
                                                                       });

                if (!ConfigFile.TryMergeSection(DNSConfiguration.SectionName, update.ToJSON(), out var error))
                {
                    Log.Error($"DNS: that {NameOf(Server)} is shown the client certificate '{label}' from now on could not be written into '{ConfigFile.Path}': {error}",
                              "dns", "certificates", "security");
                    return;
                }

                changed = ApplyDNSConfiguration(update, Origin);

            }
            finally
            {
                reconfigureLock.Release();
            }

            // Subscribed again at once, on the connection that shows the new one.
            (dnsPushProxy?.Watcher ?? subscriptionWatcher)?.Reconsider();

            if (changed.Count > 0)
                DNSConfigurationChanged(changed, Origin);

        }

        #endregion

        #region (private) AnswersWhenShown(Server, CertificateId)

        /// <summary>
        /// Whether the given name server answers a question on a connection of its own that
        /// shows the given identity: whatever it answers, it let that one in. The handshake
        /// alone does not say so - in TLS 1.3 a client has made it before its certificate
        /// is looked at.
        /// </summary>
        private async Task<Boolean> AnswersWhenShown(DNSServerConfig  Server,
                                                     String           CertificateId)
        {

            using var client = ClientFor(Server,
                                         new Dictionary<DNSServerConfig, String> { [Server] = CertificateId });

            try
            {

                // A name this node asks there anyway, or the root.
                var answer = await client.Query(WantedDNSPushNames().FirstOrDefault()?.Name ?? DNSServiceName.Parse("."),
                                                [ DNSResourceRecordTypes.A ],
                                                RecursionDesired:   dnsClient.RecursionDesired,
                                                ForceUpdate:        true,
                                                CancellationToken:  nameServerFollowingEnds.Token);

                return answer.IsValid && !answer.IsTimeout;

            }
            catch (Exception) when (!nameServerFollowingEnds.IsCancellationRequested)
            {
                return false;
            }

        }

        #endregion

        #region (private) StopFollowingReplacedIdentities()

        /// <summary>
        /// End the asking for good: before the lock and the DNS client it needs are gone.
        /// </summary>
        private async Task StopFollowingReplacedIdentities()
        {

            Task? following;

            lock (replacedIdentities)
            {
                nameServerFollowingEnds.Cancel();
                following = nameServerFollowing;
            }

            if (following is not null)
                await following;

        }

        #endregion

    }

}
