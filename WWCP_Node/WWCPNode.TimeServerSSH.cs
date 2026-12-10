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
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Client;
using org.GraphDefined.Vanaheimr.Norn.NTP;
using org.GraphDefined.Vanaheimr.Norn.NTS;
using org.GraphDefined.Vanaheimr.Norn.Monitoring;

using cloud.charging.open.protocols.WWCP.Node.Logging;
using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.SecureShell;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// What a host key a time server showed over SSH came to: the key it showed,
    /// whether it was one the server is held to, and whether it was taken.
    /// </summary>
    /// <param name="At">When it was shown.</param>
    /// <param name="Shown">The SHA-256 fingerprint of the key, "SHA256:...".</param>
    /// <param name="Matched">Whether it is a pinned key, or certified by one of the server's CAs.</param>
    /// <param name="Accepted">Whether the connection went on: matched, or a mismatch to be recorded or accepted.</param>
    /// <param name="Why">What it was believed by, or why not.</param>
    /// <param name="Previously">The host key it was believed with before, where this one is another.</param>
    /// <param name="Certificate">The SSH host certificate it was believed by, where one of its CAs signed it and it is another one than before, or the first.</param>
    public sealed record TimeServerHostKeyJudgement(DateTimeOffset             At,
                                                    String                     Shown,
                                                    Boolean                    Matched,
                                                    Boolean                    Accepted,
                                                    String                     Why,
                                                    String?                    Previously    = null,
                                                    SSHHostCertificateChange?  Certificate   = null)
    {

        /// <summary>
        /// As the NTS page and the OCPP Device Model read it.
        /// </summary>
        public JObject ToJSON()

            => JSONObject.Create(
                   new JProperty("at",                At.ToString("o")),
                   new JProperty("hostKey",           Shown),
                   new JProperty("matched",           Matched),
                   new JProperty("accepted",          Accepted),
                   new JProperty("why",               Why),
                   Previously is not null
                       ? new JProperty("previously",  Previously)
                       : null,
                   Certificate is not null
                       ? new JProperty("hostCertificate",  Certificate.ToJSON())
                       : null
               );

    }


    /// <summary>
    /// Which news an SSH connection of its own to a time server is: what its
    /// host key came to, or why it was not had - what a CSMS is told without
    /// asking, as for name servers in section 9 of the white paper "DNS Client
    /// Configuration for OCPP".
    /// </summary>
    public enum TimeServerSSHNews
    {

        /// <summary>
        /// It showed a host key nothing vouches for, or an invalid host
        /// certificate, and was refused: InvalidTimeServerHostKey.
        /// </summary>
        HostKeyRefused,

        /// <summary>
        /// It showed a host key nothing vouches for and was used all the same,
        /// as its entry says: InvalidTimeServerHostKey as well.
        /// </summary>
        HostKeyTolerated,

        /// <summary>
        /// It was believed with another host key than before:
        /// TimeServerHostKeyChanged.
        /// </summary>
        HostKeyChanged,

        /// <summary>
        /// It was believed by another SSH host certificate of one of its CAs
        /// than before - a renewal, or another of its CAs:
        /// TimeServerHostCertificateChanged.
        /// </summary>
        HostCertificateChanged,

        /// <summary>
        /// It did not take the node's key: TimeServerAuthenticationFailed.
        /// </summary>
        AuthenticationFailed,

        /// <summary>
        /// It does not signal strict KEX: InvalidSSHAlgorithms.
        /// </summary>
        WeakAlgorithms

    }


    /// <summary>
    /// Time servers whose key exchange goes over SSH - the subsystem
    /// "ntske/1@open.charging.cloud" of the white paper "NTS Key Establishment
    /// over SSH" - instead of TLS: NTSSSH in the OCPP Device Model.
    /// </summary>
    /// <remarks>
    /// <para>
    /// By the rule of every other setting of a time server: the first entry
    /// naming a host across every group decides, and the key exchanges of a host
    /// are one, whichever group asks it.
    /// </para>
    /// <para>
    /// The node signs in with a key of its own, made at its first need and kept
    /// beside its SSH host key - never the host key itself, which is what its
    /// own SSH server is known by. Whoever runs the time server enters the
    /// public half into its authorized_keys, or has it certified by an SSH CA:
    /// a CSMS reads it as SSHClientPublicKey.
    /// </para>
    /// <para>
    /// Or it shares the SSH connection the node keeps to the SSH peer the time
    /// server's host is, where the server's entry says "connection": "shared":
    /// then it signs in as that connection does, and the host key is the one
    /// the peer is held to (see <see cref="SSHPeers"/>).
    /// </para>
    /// </remarks>
    public partial class WWCPNode
    {

        #region Data

        /// <summary>
        /// What the file of the key this node signs in with at the SSH servers
        /// of its time servers is called, beside its SSH host key.
        /// </summary>
        public const String  NTSKEClientKeyFileName  = "ntske_client_ed25519_key";

        /// <summary>
        /// How long the SSH connection of a key exchange may take to be had.
        /// </summary>
        public static readonly TimeSpan  TimeServerSSHConnectTimeout  = TimeSpan.FromSeconds(10);

        private readonly Object                                                      ntskeClientKeyLock    = new ();
        private          ISshHostKey?                                                ntskeClientKey;
        private          String?                                                     ntskeClientKeyProblem;
        private readonly ConcurrentDictionary<DomainName, TimeServerHostKeyJudgement> hostKeyJudgements     = new ();
        private readonly ConcurrentDictionary<DomainName, TimeServerSSHNews>          timeServerSSHFailures = new ();

        #endregion

        #region Events

        /// <summary>
        /// A time server asked over an SSH connection of its own showed a host
        /// key that came to another verdict than the one before - refused, or
        /// used although nothing vouches for it - or was believed with another
        /// host key than before; or it did not take the node's key, or does not
        /// signal strict KEX. Said once per change of the verdict, and not again
        /// at every round.
        /// </summary>
        /// <remarks>
        /// For a key that was not taken, the judgement is the one of the host
        /// key the server showed before, with why the connection was not had
        /// all the same; for no strict KEX, which ends the connection before a
        /// host key is shown, its key is empty and it was not taken.
        /// <para>
        /// What the host key of a shared connection came to is news of the SSH
        /// peer it is the connection of. Told from inside the key exchange, so
        /// a listener that takes long holds up a round.
        /// </para>
        /// </remarks>
        public event Action<DomainName, TimeServerHostKeyJudgement, TimeServerSSHNews>?  OnTimeServerSSHNews;

        #endregion

        #region Properties

        /// <summary>
        /// Where the key this node signs in with at its time servers' SSH servers
        /// is kept: beside its SSH host key.
        /// </summary>
        public String  NTSKEClientKeyPath
            => Beside(ConfigFile.Path, Path.Combine(DefaultSSHDirectory, NTSKEClientKeyFileName));

        /// <summary>
        /// The public key this node signs in with at the SSH servers of its time
        /// servers, as a line of an authorized_keys file - made now where there
        /// is none yet; null where it can be neither read nor made, which the
        /// log says why.
        /// </summary>
        /// <remarks>
        /// SSHClientPublicKey of section 7 of the white paper "NTS Key
        /// Establishment over SSH": a CSMS reads it before it switches a server
        /// to NTSSSH, and enters it at that server.
        /// </remarks>
        public String? NTSKEClientPublicKey

            => NTSKEClientKey is ISshHostKey key
                   ? SshPublicKey.FromHostKey(key, $"{Kind.Tag}-ntske@{Environment.MachineName}").ToAuthorizedKeyLine()
                   : null;

        /// <summary>
        /// The key this node signs in with at the SSH servers of its time
        /// servers: read from its file, or made and written there at the first
        /// need; null where neither can be done.
        /// </summary>
        private ISshHostKey? NTSKEClientKey
        {
            get
            {

                lock (ntskeClientKeyLock)
                {

                    if (ntskeClientKey is not null)
                        return ntskeClientKey;

                    var path = NTSKEClientKeyPath;

                    try
                    {

                        // A private key: whoever can read it can sign in as this node.
                        OwnerOnly.Directory(Path.GetDirectoryName(path)!, problem => Log.Warning(problem, Kind.Tag, "nts", "ssh", "security"));

                        if (File.Exists(path))
                            ntskeClientKey = SshKeyGenerator.LoadPrivateKey(File.ReadAllText(path)).Key;

                        else
                        {

                            var key = SshHostKey.GenerateEd25519();

                            SshKeyGenerator.WriteKeyPairAsync(key, path, Comment: $"{Kind.Tag}-ntske@{Environment.MachineName}").GetAwaiter().GetResult();

                            Log.Metrological(LogLevel.Notice,
                                             $"A key was made for this {Kind.Name} to sign in with at the SSH servers of its time servers: " +
                                             $"{key.AlgorithmNames[0]} {SshFingerprint.Sha256(key.PublicKeyBlob)}, kept in '{path}'.",
                                             Kind.Tag, "nts", "ssh", "security");

                            ntskeClientKey = key;

                        }

                        ntskeClientKeyProblem = null;

                    }
                    catch (Exception problem)
                    {

                        var said = $"The key this {Kind.Name} signs in with at the SSH servers of its time servers could not be had from '{path}': {problem.Message}";

                        if (said != ntskeClientKeyProblem)
                            Log.Error(said, Kind.Tag, "nts", "ssh", "security");

                        ntskeClientKeyProblem = said;

                    }

                    return ntskeClientKey;

                }

            }
        }

        #endregion


        #region TimeServersOverSSH() / SSHOf(Hostname) / TimeServerEntryOf(Hostname)

        /// <summary>
        /// Every time server as the first entry naming it across every group says
        /// it is asked: its mode - over SSH or not -, and how
        /// it is reached over SSH, where it is.
        /// </summary>
        /// <remarks>
        /// The first entry decides, also where it says TLS: a server is one
        /// server, whichever group asks it, and it is asked one way.
        /// </remarks>
        private Dictionary<DomainName, NTSServerConfiguration> TimeServersOverSSH()
        {

            var entries = new Dictionary<DomainName, NTSServerConfiguration>();

            foreach (var server in ntsGroups.SelectMany(group => group.Settings?.Servers ?? []))
                entries.TryAdd(server.Hostname, server);

            return entries;

        }

        /// <summary>
        /// How the given time server is reached over SSH - its key exchange in
        /// mode NTSSSH, its NTP in mode NTPSSH -, or null where it is not.
        /// </summary>
        public NTSServerSSH? SSHOf(DomainName Hostname)

            => TimeServerEntryOf(Hostname)?.SSH;

        /// <summary>
        /// The entry that says how the given time server is asked: the first
        /// naming it across every group, or null where none does.
        /// </summary>
        public NTSServerConfiguration? TimeServerEntryOf(DomainName Hostname)

            => TimeServersOverSSH().TryGetValue(Hostname, out var entry)
                   ? entry
                   : null;

        #endregion

        #region HostKeyJudgementOf(Hostname)

        /// <summary>
        /// What the host key the given time server showed last came to, or null
        /// where it showed none yet.
        /// </summary>
        public TimeServerHostKeyJudgement? HostKeyJudgementOf(DomainName Hostname)

            => hostKeyJudgements.TryGetValue(Hostname, out var judgement)
                   ? judgement
                   : null;

        #endregion

        #region (private) PutSSH()

        /// <summary>
        /// Give each time server whose key exchange goes over SSH the connection
        /// it is made on, on the servers of every group; and every other one
        /// none.
        /// </summary>
        private void PutSSH()
        {

            var entries = TimeServersOverSSH();

            foreach (var source in ntsGroups.SelectMany(group => group.Sources.Sources))
            {

                var hostname  = source.Hostname;
                var entry     = entries.GetValueOrDefault(hostname);
                var ssh       = entry?.SSH;

                // Its mode as the first entry says, on the servers of every
                // group: one server, asked one way. Its versions are put by
                // PutNTPVersions, by the same rule.
                if (entry is not null)
                    source.Protection   = entry.Protection;

                // The subsystem of the key exchange, or of NTP over SSH.
                var subsystem = entry?.Protection == NTPProtection.NTPOverSSH
                                    ? NTPOverSSH.SubsystemName
                                    : NTSKE_SSH.SubsystemName;

                source.ConnectOverSSH         = ssh is not null
                                                    ? ssh.IsShared
                                                          ? cancellationToken => SharedSSHConnectionTo(hostname, subsystem, cancellationToken)
                                                          : cancellationToken => ConnectToTimeServerOverSSH(hostname,
                                                                                                            // As the entry is now: pins adopted from SSHFP
                                                                                                            // are written without a new PutSSH.
                                                                                                            SSHOf(hostname) is { IsShared: false } now ? now : ssh,
                                                                                                            entry!.UsualSSHUser,
                                                                                                            cancellationToken)
                                                    : null;

                // The shared connection goes on after the key exchange and beside
                // the channel of NTP; one of its own does not.
                source.SSHConnectionIsShared  = ssh?.IsShared == true;

            }

        }

        #endregion

        #region (private) SSHChanges(Was)

        /// <summary>
        /// What changed about how the time servers' key exchanges go over SSH
        /// since the given state, as the log line says it - and each server
        /// whose way changed lets go of its key exchange and of what its host
        /// key came to.
        /// </summary>
        /// <param name="Was">The servers over SSH before, by <see cref="TimeServersOverSSH"/>.</param>
        /// <param name="Origin">Who or what changed it - see <see cref="ChangeOrigin"/> - or null: at the start, where nothing was before.</param>
        /// <remarks>
        /// A change of the host keys and CAs a server is held to goes into the
        /// metrological log, whoever made it (Achim, 2026-12-09): not at the
        /// start, where nothing was before it.
        /// </remarks>
        private IEnumerable<String> SSHChanges(Dictionary<DomainName, NTSServerConfiguration>  Was,
                                               String?                                          Origin)
        {

            var now      = TimeServersOverSSH();
            var changes  = new List<String>();

            foreach (var server in Was.Keys.Union(now.Keys).ToArray())
            {

                var wasEntry  = Was.GetValueOrDefault(server);
                var nowEntry  = now.GetValueOrDefault(server);

                var before    = WayOf(wasEntry);
                var after     = WayOf(nowEntry);

                if (nowEntry is not null &&
                    (wasEntry is not null || Origin is not null) &&
                    SSHFPPinsChangeOf(wasEntry?.SSH, nowEntry.SSH) is String sshfpChanged)
                {
                    Log.Metrological(LogLevel.Notice,
                                     $"The time server {server.Trimmed} is {sshfpChanged}{ChangeOrigin.By(Origin)}.",
                                     Kind.Tag, "nts", "ssh", "sshfp", "config", "security");
                }

                if (before == after)
                    continue;

                if (nowEntry is not null &&
                    (wasEntry is not null || Origin is not null) &&
                    SSHPinsChange(wasEntry?.SSH, nowEntry.SSH) is String pinsChanged)
                {
                    Log.Metrological(LogLevel.Notice,
                                     $"The time server {server.Trimmed} is {pinsChanged} over SSH{ChangeOrigin.By(Origin)}.",
                                     Kind.Tag, "nts", "ssh", "config", "security");
                }

                // Also where only its mode changed: a key exchange, a channel or
                // a negotiation of NTPv5 belongs to the way it was made.
                timeEngine.ForgetKeyExchange(server);
                hostKeyJudgements.TryRemove(server, out _);
                timeServerSSHFailures.TryRemove(server, out _);

                changes.Add(DescribeWay(server, nowEntry));

            }

            return changes;

        }

        /// <summary>
        /// How a server is asked, as a text to compare: null for NTS over TLS,
        /// what every server was asked by before there were modes. Its versions
        /// are compared in WWCPNode.TimeServerVersions.cs.
        /// </summary>
        private static String? WayOf(NTSServerConfiguration? Entry)

            => Entry is null || (Entry.Protection == NTPProtection.NTS && Entry.SSH is null)
                   ? null
                   : $"{Entry.Mode} {WithoutAdoptedPins(Entry.SSH)?.ToJSON().ToString(Newtonsoft.Json.Formatting.None)}";

        /// <summary>
        /// How a server is asked, as the log line says it.
        /// </summary>
        private static String DescribeWay(DomainName               Server,
                                          NTSServerConfiguration?  Entry)
        {

            return Entry switch {
                       { Protection: NTPProtection.NTPOverSSH, SSH: NTSServerSSH ssh }  => $"{Server.Trimmed}'s NTP over {ssh.TextFor(Server.Trimmed, Entry.UsualSSHUser)}",
                       { Protection: NTPProtection.NTPOverTLS }                         => $"{Server.Trimmed}'s NTP over TLS",
                       { Protection: NTPProtection.None }                               => $"{Server.Trimmed}'s NTP without authentication",
                       { SSH: NTSServerSSH ssh }                                        => $"{Server.Trimmed}'s key exchange over {ssh.TextFor(Server.Trimmed)}",
                       _                                                                => $"{Server.Trimmed}'s key exchange over TLS"
                   };

        }

        #endregion

        #region (private) ConnectToTimeServerOverSSH(Hostname, SSH, CancellationToken)

        /// <summary>
        /// An SSH connection to the given time server for a key exchange: its
        /// host key judged, and this node signed in with its own key - with
        /// that key and nothing else, so no password is ever sent - to a server
        /// that signals strict KEX.
        /// </summary>
        /// <remarks>
        /// Strict KEX is the protection against Terrapin (CVE-2023-48795): a
        /// server without it is refused before anything is authenticated, and
        /// one that does not take the node's key is no connection either. Both
        /// are said once, when they are new, as a host key is.
        /// </remarks>
        /// <param name="UsualUser">The user name where its entry names none: "ntske" for the key exchange, "ntp" for NTP over SSH.</param>
        private async ValueTask<SSHClient> ConnectToTimeServerOverSSH(DomainName         Hostname,
                                                                      NTSServerSSH       SSH,
                                                                      String             UsualUser,
                                                                      CancellationToken  CancellationToken)
        {

            var key = NTSKEClientKey
                          ?? throw new InvalidOperationException(ntskeClientKeyProblem ?? $"This {Kind.Name} has no key to sign in with.");

            var user = SSH.User ?? User_Id.Parse(UsualUser);

            // Its SSHFP records, before the key exchange that cannot wait for them.
            var sshfp = await SSHFPAnswerBeforeConnecting(Hostname.Trimmed, SSH, null, CancellationToken).ConfigureAwait(false);

            SSHFPJudgement? judged = null;

            SSHClient client;

            try
            {

                client = await SSHClient.Connect(
                                   Hostname.Trimmed,
                                   SSH.PortOrDefault,
                                   new SSHClientOptions {
                                       Username          = user,
                                       DNSClient         = NameResolver,
                                       Credentials       = [ key ],
                                       VerifyHostKey     = blob => JudgeTimeServerHostKey(Hostname, SSH, blob, sshfp, judgement => judged = judgement),
                                       RequireStrictKex  = true,
                                       ConnectTimeout    = TimeServerSSHConnectTimeout
                                   },
                                   CancellationToken
                               ).ConfigureAwait(false);

            }
            catch (SshStrictKexRequiredException)
            {
                TimeServerSSHFailed(Hostname, TimeServerSSHNews.WeakAlgorithms,
                                    "it does not signal strict KEX, which is required against Terrapin (CVE-2023-48795)");
                throw;
            }
            catch (SshAuthenticationException e)
            {
                TimeServerSSHFailed(Hostname, TimeServerSSHNews.AuthenticationFailed,
                                    $"it did not take the key of this {Kind.Name} for the login '{user}': {e.Message}");
                throw;
            }

            if (timeServerSSHFailures.TryRemove(Hostname, out _))
                Log.Notice($"The time server {Hostname.Trimmed} is asked over SSH again.", Kind.Tag, "nts", "ssh", "security");

            // Adopted or followed from SSHFP: written down once the server let
            // the node in.
            if (judged is { Changed: true })
                AdoptTimeServerSSHFPPins(Hostname, SSH, judged);

            return client;

        }

        #endregion

        #region (private) TimeServerSSHFailed(Hostname, News, Why)

        /// <summary>
        /// Say that an SSH connection to a time server was not had after its
        /// host key, or before it, where that is another verdict than the one
        /// before: in the log, and to whatever listens.
        /// </summary>
        private void TimeServerSSHFailed(DomainName         Hostname,
                                         TimeServerSSHNews  News,
                                         String             Why)
        {

            if (timeServerSSHFailures.TryGetValue(Hostname, out var before) && before == News)
                return;

            timeServerSSHFailures[Hostname] = News;

            Log.Warning($"The time server {Hostname.Trimmed} is not asked over SSH: {Why}.", Kind.Tag, "nts", "ssh", "security");

            var now = TimeProvider.GetUtcNow();

            // No strict KEX ends the connection before a host key is shown; a
            // key that was not taken follows the host key judged just now.
            var judgement = News == TimeServerSSHNews.AuthenticationFailed && HostKeyJudgementOf(Hostname) is TimeServerHostKeyJudgement shown
                                ? new TimeServerHostKeyJudgement(now, shown.Shown, shown.Matched, shown.Accepted, Why)
                                : new TimeServerHostKeyJudgement(now, "",         false,         false,          Why);

            TellTimeServerSSHNews(Hostname, judgement, News);

        }

        #endregion

        #region (private) JudgeTimeServerHostKey(Hostname, SSH, HostKeyBlob, SSHFP = null, Judged = null)

        /// <summary>
        /// Whether the connection to a time server goes on with the host key it
        /// showed: one it is held to, or a mismatch its entry records or accepts.
        /// </summary>
        /// <remarks>
        /// A mismatch is said once, when it is new - a key exchange that is
        /// refused is tried again at every round, and the log would say the same
        /// thing every time. Recorded, it goes into the metrological log as well,
        /// as a certificate's would.
        /// <para>
        /// A key the server is held to is remembered as what it was believed
        /// with, between starts as well, so that another one next time is
        /// noticed - as a certificate is, under the name "ssh://host:port" beside
        /// the name its certificate is remembered by.
        /// </para>
        /// </remarks>
        /// <param name="Hostname">The time server.</param>
        /// <param name="SSH">Its entry.</param>
        /// <param name="HostKeyBlob">The host key it showed.</param>
        /// <param name="SSHFP">Its SSHFP records as looked up before the connection, or null where they were not.</param>
        /// <param name="Judged">Told what the SSHFP rules made of the key, where they had a say.</param>
        private Boolean JudgeTimeServerHostKey(DomainName                Hostname,
                                               NTSServerSSH              SSH,
                                               Byte[]                    HostKeyBlob,
                                               SSHFPAnswer?              SSHFP   = null,
                                               Action<SSHFPJudgement?>?  Judged  = null)
        {

            var now       = TimeProvider.GetUtcNow();
            var matched   = BelievesWithSSHFP(SSH, HostKeyBlob, Hostname.Trimmed, now, SSHFP, out var shown, out var why, out var verdict, out var sshfp);
            var accepted  = matched || SSH.OnMismatch != PinMismatch.Refuse;

            Judged?.Invoke(sshfp);

            // Believed by one of its CAs: the certificate, remembered and in
            // the metrological log where it is another one than before.
            var certificate = matched && verdict == SSHHostKeyVerdict.Certified
                                  ? ObserveSSHHostCertificate(CertificateUsages.NTS,
                                                              SSHNameOf(Hostname, SSH),
                                                              $"The time server {Hostname.Trimmed}",
                                                              HostKeyBlob,
                                                              now,
                                                              Kind.Tag, "nts", "ssh", "security")
                                  : null;

            String? previously = null;

            if (matched)
            {

                var known = KnownServers.Observe(CertificateUsages.NTS, SSHNameOf(Hostname, SSH), shown, null, now);

                if (known is not null && !String.Equals(known.Certificate, shown, StringComparison.Ordinal))
                    previously = known.Certificate;

            }

            var judgement = new TimeServerHostKeyJudgement(now, shown, matched, accepted, why, previously, certificate);

            var before    = HostKeyJudgementOf(Hostname);

            hostKeyJudgements[Hostname] = judgement;

            if (!accepted)
                timeServerSSHFailures.TryRemove(Hostname, out _);

            if (previously is not null && sshfp?.Outcome != SSHFPOutcome.Followed)
            {

                Log.Notice($"The time server {Hostname.Trimmed} is believed with the SSH host key {shown} now, and was with {previously} before.",
                           Kind.Tag, "nts", "ssh", "security");

                TellTimeServerSSHNews(Hostname, judgement, TimeServerSSHNews.HostKeyChanged);

            }

            if (certificate is { IsFirst: false })
                TellTimeServerSSHNews(Hostname, judgement, TimeServerSSHNews.HostCertificateChanged);

            if (!matched && (before is null || before.Matched || before.Shown != shown))
            {

                var said = $"The time server {Hostname.Trimmed} showed the SSH host key {shown} at its key exchange over SSH, but {why}: " +
                           (SSH.OnMismatch switch {
                                PinMismatch.Record  => "used, and recorded.",
                                PinMismatch.Accept  => "used, as its entry says.",
                                _                   => "refused."
                            });

                if (SSH.OnMismatch == PinMismatch.Record)
                    Log.Metrological(LogLevel.Warning, said, Kind.Tag, "nts", "ssh", "security");
                else
                    Log.Warning(said, Kind.Tag, "nts", "ssh", "security");

                TellTimeServerSSHNews(Hostname,
                                      judgement,
                                      accepted
                                          ? TimeServerSSHNews.HostKeyTolerated
                                          : TimeServerSSHNews.HostKeyRefused);

            }

            return accepted;

        }

        #region (private) AdoptTimeServerSSHFPPins(Hostname, Used, Judgement)

        /// <summary>
        /// Hold a time server to the host key its SSHFP records named, from now
        /// on: written into its entry of the configuration file, as the pins
        /// adopted from SSHFP - see <see cref="NTSServerSSH.SSHFPHostKeyPins"/>.
        /// </summary>
        /// <remarks>
        /// As a pin learned on first use is: from the key exchange that believed
        /// it, which is not forgotten for it, waiting a moment for a
        /// reconfiguration somebody else is in the middle of, and leaving it to
        /// the next key exchange where that takes longer. Where the entry
        /// changed in between, somebody else's word counts, and nothing is
        /// written.
        /// </remarks>
        /// <returns>Whether the server is held to it now.</returns>
        private Boolean AdoptTimeServerSSHFPPins(DomainName      Hostname,
                                                 NTSServerSSH    Used,
                                                 SSHFPJudgement  Judgement)
        {

            NTSGroup? adoptedIn = null;

            if (!reconfigureLock.Wait(LearningWait))
                return false;

            try
            {

                // The entry that says how the server is asked: the first naming
                // it, across every group, as TimeServersOverSSH reads it.
                foreach (var group in ntsGroups)
                {

                    var servers = group.Settings?.Servers?.ToList();
                    var index   = servers?.FindIndex(server => server.Hostname.Equals(Hostname)) ?? -1;

                    if (servers is null || index < 0)
                        continue;

                    if (servers[index].SSH is not NTSServerSSH ssh ||
                        !SameButForAdoptedPins(ssh, Used) ||
                        !ssh.AdoptedPins.SequenceEqual(Judgement.Before, StringComparer.Ordinal))
                    {
                        return false;
                    }

                    servers[index] = servers[index] with { SSH = ssh.WithAdoptedPins(Judgement.AdoptedPins) };

                    var update = new NTSConfiguration(Servers: servers);

                    if (!TryWriteNTSGroup(group.Id, update, out var error, out _))
                    {
                        Log.Error($"NTS: the SSH host key {Hostname.Trimmed} is held to from SSHFP could not be written into '{ConfigFile.Path}': {error}",
                                  Kind.Tag, "nts", "ssh", "sshfp", "security");
                        return false;
                    }

                    group.Settings = group.Settings!.OverriddenBy(update);

                    adoptedIn = group;

                    break;

                }

            }
            finally
            {
                reconfigureLock.Release();
            }

            if (adoptedIn is null)
                return false;

            SSHFPPinsAdopted(SSHFPClient.TimeServer, Hostname.Trimmed, Hostname.Trimmed, Judgement,
                             $"The time server {Hostname.Trimmed}",
                             Kind.Tag, "nts", "ssh");

            NTSGroupChanged(adoptedIn, [ $"{Hostname.Trimmed} held to {String.Join(", ", Judgement.AdoptedPins)} from SSHFP" ], ChangeOrigin.SSHFP);

            return true;

        }

        #endregion

        /// <summary>
        /// The name a time server's host key is remembered by: "ssh://host:port".
        /// </summary>
        private static String SSHNameOf(DomainName    Hostname,
                                        NTSServerSSH  SSH)

            => $"ssh://{Hostname.Trimmed.ToLowerInvariant()}:{SSH.PortOrDefault}";

        private void TellTimeServerSSHNews(DomainName                  Hostname,
                                           TimeServerHostKeyJudgement  Judgement,
                                           TimeServerSSHNews           News)

            => Tell(OnTimeServerSSHNews, listener => listener(Hostname, Judgement, News), $"the time server {Hostname.Trimmed} was asked over SSH ({News})", CertificateUsages.NTS);

        #endregion

    }

}
