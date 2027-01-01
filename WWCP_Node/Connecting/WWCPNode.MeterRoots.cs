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

using org.GraphDefined.Vanaheimr.Illias;

using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.Configuration;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// Which meters owe being believed to a root of this node's store - for a
    /// root a back end wants deleted, and for one that went (white paper
    /// "Secure Modbus", section 9.2).
    /// </summary>
    /// <remarks>
    /// <para>
    /// Without a connection, as for the roots of the legal time (see
    /// <see cref="TimeServersWithout"/>): what each meter showed at its last
    /// handshake over TLS is judged again as if the roots were gone, its
    /// revocation not asked again - see <see cref="JudgeServer"/> with
    /// WithoutRoots and Offline.
    /// </para>
    /// <para>
    /// A meter that is not believed now owes nothing to any root, and one
    /// whose last handshake is not known since the start is not refused on a
    /// guess: what it would show is not known.
    /// </para>
    /// </remarks>
    public partial class WWCPNode
    {

        #region Data

        /// <summary>
        /// What a meter showed at its last handshake over TLS, by the name it is
        /// judged by - kept to judge it again without a connection.
        /// </summary>
        private readonly ConcurrentDictionary<String, ShownCertificate> shownByMeters = new (StringComparer.OrdinalIgnoreCase);

        #endregion


        #region ServersOf(Service)

        /// <summary>
        /// The servers this node is set up to connect to for the given service,
        /// by the names they are judged by - see <see cref="JudgeServer"/>.
        /// </summary>
        /// <remarks>
        /// The node knows its connections: those whose server is judged for
        /// this service (see <see cref="CertificateUsageOf"/>) over TLS, by
        /// their host - and the meters it reads over Modbus/TLS itself.
        /// </remarks>
        /// <param name="Service">What the servers are to the node: "meter".</param>
        public virtual IEnumerable<String> ServersOf(String Service)

            => (Connections?.Connections.Where (connection => connection.IsSecure &&
                                                              CertificateUsageOf(connection) == Service).
                                         Select(connection => connection.URL.Host.ToString()) ?? []).
                   Concat  (Service == MeterCertificateUsage
                                ? ConfiguredMeters().Select(meter => MeterJudgedAs(meter.Settings)).OfType<String>()
                                : []).
                   Distinct(StringComparer.OrdinalIgnoreCase).
                   ToArray();

        #endregion

        #region KeepWhatAMeterShowed(Server, Certificate, Chain, PolicyErrors)

        /// <summary>
        /// Keep what a meter showed at a handshake over TLS, whatever it came
        /// to - asked by whoever judges the meter, before it does.
        /// </summary>
        /// <param name="Server">The meter, by the name it is judged by.</param>
        /// <param name="Certificate">The certificate it showed, or null where it showed none.</param>
        /// <param name="Chain">The chain the machine built for it, with the certificates the meter sent beside it.</param>
        /// <param name="PolicyErrors">What building that chain, and comparing the name, found.</param>
        public void KeepWhatAMeterShowed(String             Server,
                                         X509Certificate2?  Certificate,
                                         X509Chain?         Chain,
                                         SslPolicyErrors    PolicyErrors)
        {

            var key = Server.TrimEnd('.').ToLowerInvariant();

            if (Certificate is null)
            {
                shownByMeters.TryRemove(key, out _);
                return;
            }

            shownByMeters[key] = ShownCertificate.Of(Certificate, Chain, PolicyErrors);

        }

        #endregion

        #region MetersNotBelieved(Servers, WithoutRoots = null)

        /// <summary>
        /// The last judgements of those of the given meters that are believed
        /// now and would not be believed again with what they showed last -
        /// without the given roots, or with the store as it is.
        /// </summary>
        /// <param name="Servers">The meters, by the names they are judged by.</param>
        /// <param name="WithoutRoots">The fingerprints of roots of the store to judge without, as if they were deleted; null for the store as it is.</param>
        public IReadOnlyList<ServerJudgement> MetersNotBelieved(IEnumerable<String>           Servers,
                                                                IReadOnlyCollection<String>?  WithoutRoots   = null)
        {

            var lost = new List<ServerJudgement>();

            foreach (var server in Servers.Distinct(StringComparer.OrdinalIgnoreCase))
                if (LastJudgementOf(CertificateUsages.Meter, server) is ServerJudgement { Accepted: true } judgement &&
                    !MeterBelievedAgain(server, judgement.HeldTo, WithoutRoots))
                {
                    lost.Add(judgement);
                }

            return lost;

        }

        #endregion

        #region (private) MeterBelievedAgain(Server, Pins, WithoutRoots)

        /// <summary>
        /// Whether a meter would be believed again with what it showed last:
        /// judged without a connection, held to what it was held to then.
        /// </summary>
        private Boolean MeterBelievedAgain(String                        Server,
                                           ServerPins?                   Pins,
                                           IReadOnlyCollection<String>?  WithoutRoots)

            // Believed now and nothing known of what it showed: nothing to judge
            // it by, and a deletion is not refused on a guess.
            => !shownByMeters.TryGetValue(Server.TrimEnd('.').ToLowerInvariant(), out var shown) ||
               BelievedAgain(CertificateUsages.Meter, Server, Pins, shown, WithoutRoots);

        #endregion

        #region (private) BelievedAgain(Service, Server, Pins, Shown, WithoutRoots)

        /// <summary>
        /// Whether a server would be believed again with what it showed:
        /// judged without a connection, and nothing of it remembered.
        /// </summary>
        /// <param name="Service">What the server is to the node: "meter", "ocpp".</param>
        /// <param name="Server">The server, by the name it is judged by.</param>
        /// <param name="Pins">What it is held to.</param>
        /// <param name="Shown">What it showed.</param>
        /// <param name="WithoutRoots">The fingerprints of roots of the store to judge without, as if they were deleted; null for the store as it is.</param>
        private Boolean BelievedAgain(String                        Service,
                                      String                        Server,
                                      ServerPins?                   Pins,
                                      ShownCertificate              Shown,
                                      IReadOnlyCollection<String>?  WithoutRoots)
        {

            // A chain the machine trusted, of a server held to no group of roots:
            // the machine's own question, which no root of the store answers.
            if (Pins?.RootGroup is null &&
                !Shown.PolicyErrors.HasFlag(SslPolicyErrors.RemoteCertificateChainErrors) &&
                !Shown.PolicyErrors.HasFlag(SslPolicyErrors.RemoteCertificateNotAvailable))
                return true;

            using var certificate  = X509CertificateLoader.LoadCertificate(Shown.Certificate);
            using var chain        = new X509Chain();

            chain.ChainPolicy.RevocationMode               = X509RevocationMode.NoCheck;
            chain.ChainPolicy.DisableCertificateDownloads  = true;

            var sent = Shown.Sent.Select(raw => X509CertificateLoader.LoadCertificate(raw)).ToArray();

            try
            {

                chain.ChainPolicy.ExtraStore.AddRange(sent);

                return JudgeServer(Service,
                                   Server,
                                   Pins,
                                   certificate,
                                   chain,
                                   Shown.PolicyErrors,
                                   Evidence:      false,
                                   Learn:         null,
                                   Remember:      false,
                                   WithoutRoots:  WithoutRoots,
                                   Offline:       true).Accepted;

            }
            finally
            {
                foreach (var one in sent)
                    one.Dispose();
            }

        }

        #endregion

        #region (private) MeterRootsChanged()

        /// <summary>
        /// Let go of the connection to every meter read over a WebSocket that
        /// would no longer be believed with what it showed, now that the store
        /// changed, and connect to it anew - judged against the store as it is
        /// then.
        /// </summary>
        /// <remarks>
        /// A connection to a meter is kept for as long as it lasts, and its
        /// certificate is looked at only when it is made: a meter believed
        /// through a root that was deleted, switched off, or told it is for
        /// something else went on being read on the strength of it. Its last
        /// judgement is forgotten with it, as a name server's is, so that what
        /// the next handshake makes of it is news.
        /// </remarks>
        private void MeterRootsChanged()
        {

            if (hungUpOnTheMeters)
                return;

            foreach (var (id, link) in meterLinks.ToArray())
            {

                var connection  = link.Connection;

                if (!connection.IsSecure || CertificateUsageOf(connection) != CertificateUsages.Meter)
                    continue;

                var server      = connection.URL.Host.ToString();

                if (MetersNotBelieved([ server ]) is not [ ServerJudgement judgement ])
                    continue;

                if (!meterLinks.TryRemove(KeyValuePair.Create(id, link)))
                    continue;

                judgements.TryRemove((CertificateUsages.Meter, server.TrimEnd('.').ToLowerInvariant()), out _);

                Log.Notice($"The connection to the energy meter '{connection.Description.FirstText()}' ({server}) is let go of and made anew, " +
                           $"because the root '{judgement.AnchoredBy ?? judgement.RootFingerprint}' it was believed through no longer vouches for it.",
                           "meter", "certificates", "security");

                _ = Task.Run(async () => {
                        await link.LetGo();
                        await DisposeQuietly(link.Client);
                        ConnectToTheMeterAgain(id, TimeSpan.Zero);
                    });

            }

        }

        #endregion

    }

}
