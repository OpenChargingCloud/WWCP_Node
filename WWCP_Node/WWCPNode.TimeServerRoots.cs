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
        /// <param name="HeldToStays">True where the root stays in the store for other services: a server held to it by its pins is still anchored at it, whatever it is kept for - unless it is held to a group of roots as well, which the root is no longer of.</param>
        public TimeServerRootLoss TimeServersWithout(CertificateEntry  Root,
                                                     Boolean           HeldToStays = false)

            => TimeServersAfter(Root,
                                HeldToStays,
                                [.. (Root.Usages ?? []).Where(usage => !IsNTSUsage(usage.ToString()))]);

        #endregion

        #region (private) TimeServersAfter(Root, Stays, UsagesAfter)

        /// <summary>
        /// What a change of the given root would do to the legal time - see
        /// <see cref="TimeServerRootLoss"/>.
        /// </summary>
        /// <param name="Root">The root, as the store keeps it.</param>
        /// <param name="Stays">Whether it would be in the store afterwards, and switched on.</param>
        /// <param name="UsagesAfter">What it would be for afterwards, where it stays; null for every use.</param>
        private TimeServerRootLoss TimeServersAfter(CertificateEntry                  Root,
                                                    Boolean                           Stays,
                                                    IReadOnlyList<CertificateUsage>?  UsagesAfter)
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

                if (BelievedAfter(host, Root, Stays, UsagesAfter))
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

        #region (private) AnchorsTimeServerAfter(Pins, Root, UsagesAfter)

        /// <summary>
        /// Whether a root that stays in the store for the given usages may
        /// still vouch for a time server held to these pins - see
        /// <see cref="AnchorsFor"/>: for one held to a group of roots where it
        /// is marked for that group, and a pin of the root changes nothing of
        /// it; for any other where it is for the time servers, for
        /// every use, or what the server is held to.
        /// </summary>
        private Boolean AnchorsTimeServerAfter(ServerPins?                       Pins,
                                               CertificateEntry                  Root,
                                               IReadOnlyList<CertificateUsage>?  UsagesAfter)

            => Pins?.RootGroup is String group
                   ? UsagesAfter?.Contains(CertificateUsage.Parse(ServerPins.MarkOf(CertificateUsages.NTS, group))) == true
                   : NTSUsagesOf(UsagesAfter).Contains(CertificateUsages.NTS) ||
                     IsHeldTo(Pins, Root);

        #endregion

        #region (private) BelievedAfter(Hostname, Root, Stays, UsagesAfter)

        /// <summary>
        /// Whether a time server would still be believed with what it showed
        /// last, were the root gone or for these usages alone: judged again
        /// without a connection.
        /// </summary>
        private Boolean BelievedAfter(DomainName                        Hostname,
                                      CertificateEntry                  Root,
                                      Boolean                           Stays,
                                      IReadOnlyList<CertificateUsage>?  UsagesAfter)
        {

            var pins = PinsOf(Hostname)?.Pins;

            // It vouches for the server afterwards as it does now.
            if (Stays && AnchorsTimeServerAfter(pins, Root, UsagesAfter))
                return true;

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
        /// for them. A root told it is for every use is for none of the groups.
        /// </remarks>
        private String? TimeServersWouldLose(CertificateEntry                  Entry,
                                             Boolean                           ActiveAfter,
                                             IReadOnlyList<CertificateUsage>?  UsagesAfter)
        {

            var takenAway = !ActiveAfter
                                ? Entry.IsActive
                                : NTSUsagesOf(Entry.Usages).Except(NTSUsagesOf(UsagesAfter), StringComparer.OrdinalIgnoreCase).Any();

            if (!takenAway)
                return null;

            return TimeServersAfter(Entry, ActiveAfter, UsagesAfter).Refusal;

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
                            Where  (IsNTSUsage);

        /// <summary>
        /// Whether a usage is "nts" or the mark of one of its groups.
        /// </summary>
        private static Boolean IsNTSUsage(String Usage)

            => Usage == CertificateUsages.NTS ||
               Usage.StartsWith(ServerPins.MarkOf(CertificateUsages.NTS, ""), StringComparison.Ordinal);

        #endregion

    }

}
