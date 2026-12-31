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

using System.Collections.Concurrent;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.Configuration;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// What taking a root away from the time servers would do to the legal
    /// time: a refusal where its quorum would be lost, a note where servers
    /// would be lost and the quorum not - or neither.
    /// </summary>
    /// <param name="Refusal">Why the root must stay: the legal time meets its quorum now, and would not without it; null where it may go.</param>
    /// <param name="Note">Which servers of the legal time would no longer be believed, where the root may go all the same; null where none would.</param>
    /// <param name="Lost">The time servers of the legal time that are believed now and would not be without the root.</param>
    public sealed record TimeServerRootLoss(String?                Refusal,
                                            String?                Note,
                                            IReadOnlyList<String>  Lost)
    {

        /// <summary>
        /// Nothing would be lost.
        /// </summary>
        public static readonly TimeServerRootLoss None = new (null, null, []);

    }


    /// <summary>
    /// Whether a root of this node's store may be taken away from the time
    /// servers - deleted, switched off, or told it is for something else - as
    /// the white paper "NTS Client Configuration" asks in section 8: the legal
    /// time must not lose its quorum by it.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Without a connection: what each server of the legal time showed at its
    /// last handshake over TLS is judged again as if the root were gone, its
    /// revocation not asked again - see <see cref="JudgeServer"/> with
    /// WithoutRoots and Offline. A server is counted as believed now where its
    /// last handshake was taken; over SSH, where its last host key was. A
    /// server over SSH owes nothing to a root of TLS.
    /// </para>
    /// <para>
    /// A server that was not asked since the start is not counted as
    /// believed: what it would show is not known, and the quorum it would
    /// help to keep is not the one there is now.
    /// </para>
    /// </remarks>
    public partial class WWCPNode
    {

        #region Data

        /// <summary>
        /// What a server showed at its last handshake over TLS: its
        /// certificate, the certificates it sent beside it, and what the
        /// machine found - kept to judge it again without a connection.
        /// </summary>
        private sealed record ShownCertificate(Byte[]           Certificate,
                                               Byte[][]         Sent,
                                               SslPolicyErrors  PolicyErrors)
        {

            /// <summary>
            /// What a handshake handed over, copied: neither the certificate
            /// nor the chain outlives it.
            /// </summary>
            public static ShownCertificate Of(X509Certificate2  Certificate,
                                              X509Chain?        Chain,
                                              SslPolicyErrors   PolicyErrors)

                => new (Certificate.RawData,
                        Chain?.ChainPolicy.ExtraStore.Select(sent => sent.RawData).ToArray() ?? [],
                        PolicyErrors);

        }

        private readonly ConcurrentDictionary<String, ShownCertificate> shownByTimeServers = new (StringComparer.OrdinalIgnoreCase);

        #endregion


        #region (private) RememberShown(Hostname, Certificate, Chain, PolicyErrors)

        /// <summary>
        /// Keep what a time server showed at a handshake over TLS, whatever it
        /// came to.
        /// </summary>
        private void RememberShown(DomainName         Hostname,
                                   X509Certificate2?  Certificate,
                                   X509Chain?         Chain,
                                   SslPolicyErrors    PolicyErrors)
        {

            if (Certificate is null)
            {
                shownByTimeServers.TryRemove(Hostname.Trimmed, out _);
                return;
            }

            shownByTimeServers[Hostname.Trimmed] = ShownCertificate.Of(Certificate, Chain, PolicyErrors);

        }

        #endregion

        #region TimeServersWithout(Root, HeldToStays = false)

        /// <summary>
        /// What taking the given root away from the time servers would do to
        /// the legal time - see <see cref="TimeServerRootLoss"/>.
        /// </summary>
        /// <param name="Root">The root, as the store keeps it.</param>
        /// <param name="HeldToStays">True where the root stays in the store for other services: a server held to it by its pins is still anchored at it, whatever it is kept for.</param>
        public TimeServerRootLoss TimeServersWithout(CertificateEntry  Root,
                                                     Boolean           HeldToStays = false)
        {

            var group = LegalTime;

            if (!group.Enabled)
                return TimeServerRootLoss.None;

            var quorum   = group.Sources.MinServers;
            var now      = new List<String>();
            var then     = new List<String>();
            var lost     = new List<String>();

            foreach (var source in group.Sources.Sources.Where(source => source.Enabled))
            {

                var host = source.Hostname;

                if (source.ConnectOverSSH is not null)
                {
                    if (HostKeyJudgementOf(host)?.Accepted == true)
                    {
                        now. Add(host.Trimmed);
                        then.Add(host.Trimmed);
                    }
                    continue;
                }

                if (LastJudgementOf(host)?.Accepted != true)
                    continue;

                now.Add(host.Trimmed);

                if (BelievedWithout(host, Root, HeldToStays))
                    then.Add(host.Trimmed);
                else
                    lost.Add(host.Trimmed);

            }

            if (lost.Count == 0)
                return TimeServerRootLoss.None;

            var named = $"'{String.Join("', '", lost)}'";

            if (now.Count >= quorum && then.Count < quorum)
                return new TimeServerRootLoss(
                           $"Without the root '{Root.Label}', the legal time would no longer believe {named}, and {then.Count} of its servers would be left where its quorum is {quorum}: it would have no legal time.",
                           null,
                           lost
                       );

            return new TimeServerRootLoss(
                       null,
                       $"Without the root '{Root.Label}', the legal time no longer believes {named}; {then.Count} of its servers still would, and its quorum is {quorum}.",
                       lost
                   );

        }

        #endregion

        #region (private) BelievedWithout(Hostname, Root, HeldToStays)

        /// <summary>
        /// Whether a time server would still be believed with what it showed
        /// last, were the root gone: judged again without a connection.
        /// </summary>
        private Boolean BelievedWithout(DomainName        Hostname,
                                        CertificateEntry  Root,
                                        Boolean           HeldToStays)
        {

            var pins = PinsOf(Hostname)?.Pins;

            // Held to it by its pins, and it stays in the store for others: a
            // root a server is held to is believed whatever it is kept as.
            if (HeldToStays && pins is not null && pins.Roots.Any(pinned => String.Equals(pinned, Root.Thumbprint, StringComparison.OrdinalIgnoreCase)))
                return true;

            if (HeldToStays && pins is not null && pins.Roots.Any(ServerPins.IsKeyPin) && Certificates.TryLoad(Root, out var rootCertificate, out _))
            {
                using (rootCertificate)
                    if (pins.Roots.Contains(ServerPins.KeyPinOf(rootCertificate), StringComparer.OrdinalIgnoreCase))
                        return true;
            }

            // Believed now and nothing known of what it showed: nothing to judge
            // it by, and a deletion is not refused on a guess.
            if (!shownByTimeServers.TryGetValue(Hostname.Trimmed, out var shown))
                return true;

            // A chain the machine trusted, of a server held to no group of
            // roots: the machine's own question, which no root of the store
            // answers - the machine's roots are not left out.
            if (ValidityOf(Hostname) is null &&
                pins?.RootGroup is null &&
                !shown.PolicyErrors.HasFlag(SslPolicyErrors.RemoteCertificateChainErrors) &&
                !shown.PolicyErrors.HasFlag(SslPolicyErrors.RemoteCertificateNotAvailable))
                return true;

            return JudgedAgain(Hostname, pins, shown, [ Root.Thumbprint ], ValidityOf(Hostname));

        }

        /// <summary>
        /// Whether what a time server showed would be believed again, without
        /// a connection: judged as at its handshake, without the roots left out
        /// and with its validity asked as given, nothing remembered.
        /// </summary>
        /// <param name="Hostname">The time server.</param>
        /// <param name="Pins">What it is held to.</param>
        /// <param name="Shown">What it showed at its last handshake over TLS.</param>
        /// <param name="WithoutRoots">The roots of the store to judge without, or null.</param>
        /// <param name="Validity">When its validity is asked at, or null for this machine's clock.</param>
        private Boolean JudgedAgain(DomainName                    Hostname,
                                    ServerPins?                   Pins,
                                    ShownCertificate              Shown,
                                    IReadOnlyCollection<String>?  WithoutRoots,
                                    CertificateValidity?          Validity)
        {

            using var certificate  = X509CertificateLoader.LoadCertificate(Shown.Certificate);
            using var chain        = new X509Chain();

            chain.ChainPolicy.RevocationMode               = X509RevocationMode.NoCheck;
            chain.ChainPolicy.DisableCertificateDownloads  = true;

            var sent = Shown.Sent.Select(raw => X509CertificateLoader.LoadCertificate(raw)).ToArray();

            try
            {

                // What the server sent beside its certificate, which is what
                // the chain is built against the store's roots with.
                chain.ChainPolicy.ExtraStore.AddRange(sent);

                return JudgeServer(CertificateUsages.NTS,
                                   Hostname.Trimmed,
                                   Pins,
                                   certificate,
                                   chain,
                                   Shown.PolicyErrors,
                                   Evidence:      false,
                                   Learn:         null,
                                   Remember:      false,
                                   WithoutRoots:  WithoutRoots,
                                   Offline:       true,
                                   Validity:      Validity).Accepted;

            }
            finally
            {
                foreach (var one in sent)
                    one.Dispose();
            }

        }

        #endregion

        #region (private) TimeServersWouldLose(Entry, ActiveAfter, UsagesAfter)

        /// <summary>
        /// The sentence that refuses a change of a certificate after which the
        /// legal time would lose its quorum - see <see cref="TimeServersWithout"/> -
        /// or null.
        /// </summary>
        /// <remarks>
        /// Asked only where the change takes something away from the time
        /// servers: a root switched off or deleted, or told it is for
        /// something else than "nts" and its groups ("ntsca-...") where it was
        /// for them. A root told it is for every use loses nothing.
        /// </remarks>
        private String? TimeServersWouldLose(CertificateEntry                  Entry,
                                             Boolean                           ActiveAfter,
                                             IReadOnlyList<CertificateUsage>?  UsagesAfter)
        {

            var takenAway = !ActiveAfter
                                ? Entry.IsActive
                                : UsagesAfter is not null &&
                                  NTSUsagesOf(Entry.Usages).Except(NTSUsagesOf(UsagesAfter), StringComparer.OrdinalIgnoreCase).Any();

            if (!takenAway)
                return null;

            return TimeServersWithout(Entry, HeldToStays: ActiveAfter).Refusal;

        }

        /// <summary>
        /// What of the given usages is about the time servers: "nts" and the
        /// marks of its groups. A root for every use is for "nts", and for
        /// none of the groups, which are only the roots marked for them.
        /// </summary>
        private static IEnumerable<String> NTSUsagesOf(IReadOnlyList<CertificateUsage>? Usages)

            => Usages is null
                   ? [ CertificateUsages.NTS ]
                   : Usages.Select (usage => usage.ToString()).
                            Where  (usage => usage == CertificateUsages.NTS ||
                                             usage.StartsWith(ServerPins.MarkOf(CertificateUsages.NTS, ""), StringComparison.Ordinal));

        #endregion

    }

}
