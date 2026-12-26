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

using System.Security.Cryptography.X509Certificates;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.Configuration;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// Who this node is to a name server over TLS that asks: the TLS identity
    /// "certificateId" of its entry names (white paper "DNS Push for OCPP",
    /// section 7.1), as a connection names one.
    /// </summary>
    /// <remarks>
    /// For the DNS over TLS service of the node above ("dns.tls"), which names its
    /// clients by their certificates and takes subscriptions from those alone. An
    /// identity that cannot be shown - switched off, taken out, unreadable - is said,
    /// and the server is asked without one: it says itself whether it answers then. What
    /// follows the renewal of one is in WWCPNode.NameServerIdentityRenewal.cs.
    /// </remarks>
    public partial class WWCPNode
    {

        #region Data

        private          IReadOnlyDictionary<DNSServerConfig, String>        dnsClientCertificates       = new Dictionary<DNSServerConfig, String>();

        /// <summary>
        /// Handed to the DNS client one after another: what it is given last is what
        /// this node has last.
        /// </summary>
        private readonly Lock                                                dnsServersGivenLock         = new ();

        /// <summary>
        /// The identities read for a handshake, by their id - the beginning of the
        /// fingerprint, so that one id is one certificate for good. Kept, because the
        /// DNS client shows them at every connection it makes.
        /// </summary>
        private readonly Dictionary<String, X509Certificate2[]>              nameServerIdentities        = new (StringComparer.OrdinalIgnoreCase);

        private readonly Dictionary<DNSServerConfig, String>                 nameServerIdentityProblems  = [];

        #endregion


        #region NameServerClientCertificateOf(Server) / NameServerClientCertificateProblemOf(Server)

        /// <summary>
        /// The id of the TLS identity the entry of the given name server says it is
        /// shown, or null where it says none.
        /// </summary>
        public String? NameServerClientCertificateOf(DNSServerConfig Server)

            => dnsClientCertificates.GetValueOrDefault(Server);

        /// <summary>
        /// Why the given name server is not shown the identity its entry names, or null
        /// where it is, or where it names none.
        /// </summary>
        public String? NameServerClientCertificateProblemOf(DNSServerConfig Server)

            => dnsClientCertificates.TryGetValue(Server, out var id) &&
              !TryGetNameServerIdentity(id, out _, out var problem)
                   ? problem
                   : null;

        #endregion

        #region (private) TryGetNameServerIdentity(Id, out Chain, out Problem)

        /// <summary>
        /// The identity with the given id as a handshake takes it: its certificate with
        /// the key first, then the CAs that travel with it. Read from the store as it is
        /// now, so that one switched off is not shown again.
        /// </summary>
        private Boolean TryGetNameServerIdentity(String                                                                   Id,
                                                 [System.Diagnostics.CodeAnalysis.NotNullWhen(true)]  out X509Certificate2[]?  Chain,
                                                 [System.Diagnostics.CodeAnalysis.NotNullWhen(false)] out String?              Problem)
        {

            Chain    = null;
            Problem  = null;

            if (Certificates.Get(Id, CertificateKind.TLSIdentity) is not CertificateEntry identity)
            {
                Problem = $"this {Kind.Name} has no TLS identity '{Id}'";
                return false;
            }

            if (!identity.IsActive)
            {
                Problem = $"the TLS identity '{identity.Label}' is switched off";
                return false;
            }

            lock (nameServerIdentities)
            {

                if (nameServerIdentities.TryGetValue(Id, out Chain))
                    return true;

                if (!Certificates.TryLoadForHandshake(identity, out var shown, out var above, out var unreadable))
                {
                    Problem = $"the TLS identity '{identity.Label}' cannot be presented ({unreadable})";
                    return false;
                }

                nameServerIdentities[Id] = Chain = [ shown, .. above ];

                return true;

            }

        }

        #endregion

        #region (private) WithClientCertificate(Server[, CertificateIds])

        /// <summary>
        /// The given name server as the DNS client is given it: showing the identity its
        /// entry names, where it names one that can be shown.
        /// </summary>
        /// <param name="Server">The server.</param>
        /// <param name="CertificateIds">Which identity each server is shown; null for those in effect.</param>
        private DNSServerConfig WithClientCertificate(DNSServerConfig                                Server,
                                                      IReadOnlyDictionary<DNSServerConfig, String>?  CertificateIds   = null)

            => Server.Transport == DNSTransport.TLS                                                    &&
               Server.TLSClientCertificateChain is null                                                &&
               (CertificateIds ?? dnsClientCertificates).GetValueOrDefault(Server) is String id        &&
               // Read before there is a store: the constructor comes back once there is.
               Certificates is not null                                                                &&
               TryGetNameServerIdentity(id, out var chain, out _)
                   ? Server.WithTLSClientCertificate(chain)
                   : Server;

        #endregion

        #region (private) GiveTheDNSClientItsServers()

        /// <summary>
        /// Have the DNS client ask exactly the name servers this node means it to ask,
        /// each as it is asked. A server shown another identity than before is asked on a
        /// new connection.
        /// </summary>
        private void GiveTheDNSClientItsServers()
        {
            lock (dnsServersGivenLock)
                dnsClient.SetDNSServers(DNSEnabled
                                            ? WithOCPP(WithSSH(AskedDNSServers.Select(server => WithClientCertificate(server))))
                                            : []);
        }

        #endregion

        #region (private) NameServerIdentitiesChanged()

        /// <summary>
        /// The certificate store changed: name servers whose identity can be shown now, or
        /// no longer, are asked on a new connection - and every other goes on as it was.
        /// </summary>
        private void NameServerIdentitiesChanged()
        {

            if (dnsClientCertificates.Count == 0)
                return;

            SayWhatNameServersAreNotShown();

            var changed = dnsClient.DNSServers.Any(server => server.Transport == DNSTransport.TLS                &&
                                                             dnsClientCertificates.TryGetValue(server, out var id) &&
                                                             TryGetNameServerIdentity(id, out var chain, out _) != (server.TLSClientCertificateChain is not null));

            if (!changed)
                return;

            GiveTheDNSClientItsServers();

            // Whoever was turned away for want of it tries again at once.
            (dnsPushProxy?.Watcher ?? subscriptionWatcher)?.Reconsider();

        }

        #endregion

        #region (private) SayWhatNameServersAreNotShown()

        /// <summary>
        /// Log which name servers are not shown the identity their entry names, and why:
        /// once for each reason.
        /// </summary>
        private void SayWhatNameServersAreNotShown()
        {

            foreach (var server in dnsClientCertificates.Keys)
            {

                var problem = NameServerClientCertificateProblemOf(server);

                lock (nameServerIdentityProblems)
                {

                    if (nameServerIdentityProblems.GetValueOrDefault(server) == problem)
                        continue;

                    if (problem is null)
                        nameServerIdentityProblems.Remove(server);
                    else
                        nameServerIdentityProblems[server] = problem;

                }

                if (problem is null)
                    Log.Notice ($"DNS: {NameOf(server)} is shown the client certificate its entry names again.",
                                "dns", "certificates");
                else
                    Log.Warning($"DNS: {NameOf(server)} is asked without the client certificate its entry names: {problem}.",
                                "dns", "certificates", "security");

            }

        }

        #endregion

        #region (private) ApplyNameServerClientCertificates(CertificateIds)

        /// <summary>
        /// Put "certificateId" of the name servers into effect, and say what changed. It
        /// comes with the list, and only with it, as what a server is held to does - and
        /// before the DNS client is given its servers.
        /// </summary>
        private IReadOnlyList<String> ApplyNameServerClientCertificates(IReadOnlyDictionary<DNSServerConfig, String>? CertificateIds)
        {

            var before   = dnsClientCertificates;
            var now      = CertificateIds ?? new Dictionary<DNSServerConfig, String>();

            dnsClientCertificates = now;

            lock (nameServerIdentityProblems)
                foreach (var server in nameServerIdentityProblems.Keys.Where(server => before.GetValueOrDefault(server) != now.GetValueOrDefault(server)).ToArray())
                    nameServerIdentityProblems.Remove(server);

            // At the start before there is a store: said once there is.
            if (Certificates is not null)
                SayWhatNameServersAreNotShown();

            return [.. before.Keys.Union(now.Keys).
                              Where (server => !String.Equals(before.GetValueOrDefault(server), now.GetValueOrDefault(server), StringComparison.OrdinalIgnoreCase)).
                              Select(server => now.GetValueOrDefault(server) is String id
                                                   ? $"{NameOf(server)} shown the client certificate '{Certificates?.Get(id, CertificateKind.TLSIdentity)?.Label ?? id}'"
                                                   : $"{NameOf(server)} shown no client certificate") ];

        }

        #endregion

        #region (private) TryKeepClientCertificates(Sent, Entries, out Kept, out Error)

        /// <summary>
        /// Which identity each server sent is shown, and for one sent without
        /// "certificateId" the one it was shown before: a page or a tool that knows
        /// nothing of it does not take it away; null does. An identity this node does not
        /// have is refused, unless the server named it before.
        /// </summary>
        private Boolean TryKeepClientCertificates(DNSConfiguration                                                      Sent,
                                                  Newtonsoft.Json.Linq.JArray                                           Entries,
                                                  out IReadOnlyDictionary<DNSServerConfig, String>                      Kept,
                                                  [System.Diagnostics.CodeAnalysis.NotNullWhen(false)] out String?      Error)
        {

            var kept  = new Dictionary<DNSServerConfig, String>();

            Kept      = kept;
            Error     = null;

            for (var index = 0; index < Sent.Servers!.Count; index++)
            {

                var server  = Sent.Servers[index];
                var before  = dnsClientCertificates.GetValueOrDefault(server);

                if (Sent.ClientCertificates?.GetValueOrDefault(server) is String id)
                {

                    if (!String.Equals(id, before, StringComparison.OrdinalIgnoreCase) &&
                        Certificates.Get(id, CertificateKind.TLSIdentity) is null)
                    {
                        Error = $"'dns.servers[{index}].{DNSConfiguration.CertificateIdKey}': this {Kind.Name} has no TLS identity '{id}'.";
                        return false;
                    }

                    kept[server] = id;

                }

                else if (before is not null &&
                         (Entries.ElementAtOrDefault(index) is not Newtonsoft.Json.Linq.JObject entry || !entry.ContainsKey(DNSConfiguration.CertificateIdKey)))
                    kept[server] = before;

            }

            return true;

        }

        #endregion

        #region (private) NameServersThatAreShown(Handle, Kind)

        /// <summary>
        /// The name servers shown the identity with the given handle, as the sentence a
        /// refusal to delete it says; null where there is none.
        /// </summary>
        private String? NameServersThatAreShown(String            Handle,
                                                CertificateKind?  Kind)
        {

            if (Kind is not null && Kind != CertificateKind.TLSIdentity)
                return null;

            var shown = dnsClientCertificates.Where (named => String.Equals(named.Value, Handle, StringComparison.OrdinalIgnoreCase)).
                                              Select(named => NameOf(named.Key)).
                                              ToArray();

            return shown.Length == 0
                       ? null
                       : $"The name server{(shown.Length == 1 ? "" : "s")} {String.Join(", ", shown)} {(shown.Length == 1 ? "is" : "are")} shown it. " +
                         $"Name another identity in '{DNSConfiguration.CertificateIdKey}' of 'dns.servers' first - or switch this one off, which keeps it.";

        }

        #endregion

    }

}
