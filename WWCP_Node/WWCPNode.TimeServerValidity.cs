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
using System.Security.Cryptography.X509Certificates;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Norn.Monitoring;
using org.GraphDefined.Vanaheimr.Norn.TimeSync;

using cloud.charging.open.protocols.WWCP.Node.Logging;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// When the validity of a server's certificate - its notBefore and its
    /// notAfter - is asked at, where it is not asked by the clock of this
    /// machine: at the given time, or not at all.
    /// </summary>
    /// <param name="At">The time it is asked at, or null where it is not asked.</param>
    public sealed record CertificateValidity(DateTimeOffset? At)
    {

        /// <summary>
        /// Not asked at all.
        /// </summary>
        public static readonly CertificateValidity NotAsked = new ((DateTimeOffset?) null);

        /// <summary>
        /// Have a chain built with this policy ask the validity of its
        /// certificates as this says.
        /// </summary>
        /// <param name="Policy">The policy of the chain.</param>
        public void ApplyTo(X509ChainPolicy Policy)
        {

            if (At is DateTimeOffset at)
            {
                Policy.VerificationTime = at.UtcDateTime;
            }

            else
                Policy.VerificationFlags |= X509VerificationFlags.IgnoreNotTimeValid    |
                                            X509VerificationFlags.IgnoreNotTimeNested   |
                                            X509VerificationFlags.IgnoreCtlNotTimeValid;

        }

    }


    /// <summary>
    /// A time server whose entry says noCertTimeCheckAfterReboot: the validity
    /// of its certificate is not asked by the clock of this machine, which may
    /// not be set after a start without a real-time clock - the very moment the
    /// certificates of the time servers are needed to learn the time.
    /// </summary>
    /// <remarks>
    /// <para>
    /// From the start of this node until the legal time finds a time, the
    /// validity of such a server's certificate is not asked at its handshake.
    /// Everything else is - its name, its chain, its pins, revocation - and
    /// what its time comes to is asked again, at the time the round found:
    /// a server whose certificate is out of its validity then does not count
    /// in that round, which may be left without a time by it.
    /// </para>
    /// <para>
    /// Once the legal time has found a time, the validity is asked at that
    /// time - this machine's clock and the offset the legal time last found -
    /// and never again not at all, whatever the servers are changed to: this
    /// node never sets its clock, so a clock that was wrong at the start is
    /// as wrong after the first time found, and the time found is what a
    /// certificate is to be valid at. A start of this node alone counts as a
    /// start, as its clock is just as unconfirmed after it.
    /// </para>
    /// <para>
    /// Over TLS alone: a server over SSH shows no certificate, and one asked
    /// without protection none either. Without a legal time switched on there
    /// is no time found to ask at, and the validity is asked by the clock.
    /// White papers "Secure Time Synchronization", section 3.2.4, and "NTS
    /// Client Configuration", section 4.8.
    /// </para>
    /// </remarks>
    public partial class WWCPNode
    {

        #region Data

        /// <summary>
        /// The offset the legal time found at its last round that found a time
        /// since this node started, or null before the first.
        /// </summary>
        private TimeFoundSinceStart? timeFound;

        private sealed record TimeFoundSinceStart(TimeSpan Offset);

        /// <summary>
        /// The time servers believed at their last handshake without the
        /// validity of their certificate asked, by their trimmed name: their
        /// key exchange may serve many rounds, and each of them asks what it
        /// showed at the time it found.
        /// </summary>
        private readonly ConcurrentDictionary<String, Byte> validityUnasked = new (StringComparer.OrdinalIgnoreCase);

        #endregion

        #region Properties

        /// <summary>
        /// The offset of this machine's clock the legal time found at its last
        /// round that found a time since this node started, or null before the
        /// first: what a certificate's validity is asked at for a time server
        /// whose entry says noCertTimeCheckAfterReboot.
        /// </summary>
        public TimeSpan? TimeFoundOffset
            => timeFound?.Offset;

        #endregion


        #region (private) ValidityOf(Hostname)

        /// <summary>
        /// When the validity of the given time server's certificate is asked
        /// at: null for this machine's clock, where its entry does not say
        /// noCertTimeCheckAfterReboot or no legal time is switched on; not at
        /// all, before the legal time found a time since this node started;
        /// and at the time found afterwards.
        /// </summary>
        private CertificateValidity? ValidityOf(DomainName Hostname)
        {

            if (!NTSEnabled || !NoCertTimeCheckOf(Hostname))
                return null;

            return timeFound is TimeFoundSinceStart found
                       ? new CertificateValidity(TimeProvider.GetUtcNow() + found.Offset)
                       : CertificateValidity.NotAsked;

        }

        /// <summary>
        /// Whether an entry naming the given time server says
        /// noCertTimeCheckAfterReboot, in any group.
        /// </summary>
        private Boolean NoCertTimeCheckOf(DomainName Hostname)

            => ntsGroups.Any(group => group.Settings?.Servers?.Any(server => server.Hostname.Equals(Hostname) &&
                                                                             server.NoCertTimeCheckAfterReboot) == true);

        #endregion

        #region (private) NotedUnasked(Hostname, Unasked)

        /// <summary>
        /// Note whether the given time server was believed at its handshake
        /// without the validity of its certificate asked.
        /// </summary>
        private void NotedUnasked(DomainName  Hostname,
                                  Boolean     Unasked)
        {

            if (Unasked)
                validityUnasked[Hostname.Trimmed] = 0;

            else
                validityUnasked.TryRemove(Hostname.Trimmed, out _);

        }

        #endregion

        #region (internal) TimeFound(Offset)

        /// <summary>
        /// The legal time found a time: from now on the validity of a
        /// certificate is asked at it. Internal for the tests, which have no
        /// round of the legal time to find one.
        /// </summary>
        /// <remarks>
        /// The first time found since the start forgets every key exchange
        /// believed without the validity of its certificate asked: the next
        /// round makes a new one, judged at the time found, rather than go on
        /// with one for as long as its cookies last.
        /// </remarks>
        internal void TimeFound(TimeSpan Offset)
        {

            var first  = timeFound is null;

            timeFound  = new TimeFoundSinceStart(Offset);

            if (first)
                foreach (var hostname in validityUnasked.Keys)
                    if (DomainName.TryParse(hostname, out var server, out _))
                        timeEngine.ForgetKeyExchange(server);

        }

        #endregion

        #region (private) AskedAtTheTimeFound(Group, Verdict)

        /// <summary>
        /// What a round comes to once every server believed without the
        /// validity of its certificate asked is asked it at the time the round
        /// found: a server out of its validity then counts as one that gave no
        /// time, and the round is judged again without it - which may leave it
        /// without a time.
        /// </summary>
        /// <remarks>
        /// Judged again until nothing more is taken away, as the time found
        /// moves with the servers that count: at most once for every server.
        /// </remarks>
        /// <param name="Group">The group of the round.</param>
        /// <param name="Verdict">What its servers' answers came to.</param>
        private TimeSyncVerdict AskedAtTheTimeFound(NTSGroup         Group,
                                                    TimeSyncVerdict  Verdict)
        {

            if (validityUnasked.IsEmpty)
                return Verdict;

            var results  = Verdict.Results.ToList();
            var refused  = new List<String>();
            var verdict  = Verdict;

            for (var again = 0; again <= results.Count; again++)
            {

                // No time found: nothing to ask a validity at, and the round
                // has no time either way.
                if (verdict.Offset is not TimeSpan offset)
                    break;

                var at       = TimeProvider.GetUtcNow() + offset;
                var changed  = false;

                for (var index = 0; index < results.Count; index++)
                {

                    var result = results[index];

                    if (!TimeSyncVerdict.CanBeTrusted(result) ||
                        !validityUnasked.ContainsKey(result.ServerHostname.Trimmed) ||
                        ValidAt(result.ServerHostname, at))
                    {
                        continue;
                    }

                    results[index]  = NotValidAt(result, at);
                    changed         = true;

                    refused.Add(result.ServerHostname.Trimmed);

                }

                if (!changed)
                    break;

                verdict = TimeSyncVerdict.From(results, Group.Sources.MinServers, Group.Sources.MaxDeviation, Group.Sources.Agreement);

            }

            if (refused.Count > 0)
                LogTime(Group,
                        LogLevel.Warning,
                        $"NTS: the certificate of {String.Join(", ", refused)} is not valid at the time found, and {(refused.Count == 1 ? "its time does" : "their times do")} not count: " +
                        $"{(refused.Count == 1 ? "its" : "their")} validity was not asked at the handshake, as this {Kind.Name} had found no time since it started (noCertTimeCheckAfterReboot).",
                        "nts", "certificates", "security");

            return verdict;

        }

        /// <summary>
        /// Whether what the given time server showed at its last handshake over
        /// TLS is believed at the given time.
        /// </summary>
        private Boolean ValidAt(DomainName      Hostname,
                                DateTimeOffset  At)

            => shownByTimeServers.TryGetValue(Hostname.Trimmed, out var shown) &&
               JudgedAgain(Hostname, PinsOf(Hostname)?.Pins, shown, null, new CertificateValidity(At));

        /// <summary>
        /// The answer of a server, as one that gave no time: its certificate is
        /// not valid at the time found.
        /// </summary>
        private static NTSMeasurementResult NotValidAt(NTSMeasurementResult  Result,
                                                       DateTimeOffset        At)

            => new (Result.ServerHostname,
                    Result.RoundId,
                    Result.MeasurementId,
                    Result.Timestamp) {
                   DNS             = Result.DNS,
                   NTSKE           = Result.NTSKE,
                   NTSKEFromCache  = Result.NTSKEFromCache,
                   NTP             = Result.NTP,
                   Success         = false,
                   ErrorMessage    = Error.Create($"Its certificate is not valid at the time found, {At.UtcDateTime:yyyy-MM-dd HH:mm:ss} UTC."),
                   ErrorCategory   = MonitoringErrorCategory.TLSCertificate,
                   TotalDuration   = Result.TotalDuration,
                   PreflightSent   = Result.PreflightSent,
                   SignedResponse  = Result.SignedResponse,
                   NTPv5           = Result.NTPv5
               };

        #endregion

    }

}
