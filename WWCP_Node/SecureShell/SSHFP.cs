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

using System.Diagnostics.CodeAnalysis;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.SecureShell
{

    /// <summary>
    /// Which SSHFP answers count for an SSH client: whether its server's host
    /// key may be pinned from the DNS at all, and by whom (white paper "SSH
    /// Host Key Fingerprints in the DNS", section 3).
    /// </summary>
    /// <remarks>
    /// <para>
    /// The level decides who may pin the host key of a server: whoever can
    /// produce an answer that counts. A level weaker than the network deserves
    /// hands the authentication of the server to anybody who can forge a DNS
    /// answer - and where the pin follows changed records, not only once but at
    /// every connection. A host key pin is often the only check of an SSH
    /// server, so this is a setting per entry, chosen for that entry
    /// (Achim, 2026-12-10).
    /// </para>
    /// <para>
    /// The members are ordered by what they demand: an answer that counts at
    /// a level counts at every level below it.
    /// </para>
    /// </remarks>
    public enum SSHFPLevel
    {

        /// <summary>
        /// No lookup is made; nothing is pinned from the DNS.
        /// </summary>
        Off       = 0,

        /// <summary>
        /// Any answer counts, plain UDP included: for closed networks, as a
        /// stand-in for trust on first use, where an attacker has to forge the
        /// DNS and answer the connection.
        /// </summary>
        Any       = 1,

        /// <summary>
        /// An answer counts where it validated as at <see cref="DNSSEC"/>, or
        /// where it carries the AD bit and came from a name server reached over
        /// an authenticated transport - TLS, HTTPS or SSH, never UDP or TCP -
        /// and believed by a pin, a root CA or an SSH CA configured on this node.
        /// </summary>
        Resolver  = 2,

        /// <summary>
        /// An answer counts only where the node validated it itself, from its
        /// trust anchors - the IANA root's - down to the SSHFP records. The
        /// default.
        /// </summary>
        DNSSEC    = 3

    }

    /// <summary>
    /// What changed SSHFP records do to the host key pins a client adopted
    /// from them (white paper "SSH Host Key Fingerprints in the DNS", section
    /// 6).
    /// </summary>
    public enum SSHFPUpdates
    {

        /// <summary>
        /// Nothing: an adopted pin is as fixed as one somebody wrote, and only
        /// an admin or the CSMS changes it.
        /// </summary>
        Keep,

        /// <summary>
        /// The records are looked up again, and where an answer that counts
        /// names the key the server shows now, it replaces the adopted pins -
        /// written into the metrological log. The default.
        /// </summary>
        Follow,

        /// <summary>
        /// As <see cref="Follow"/>, and the change is reported to the CSMS as a
        /// security event.
        /// </summary>
        FollowAndReport

    }

    /// <summary>
    /// The words the configuration file uses for <see cref="SSHFPLevel"/> and
    /// <see cref="SSHFPUpdates"/>.
    /// </summary>
    public static class SSHFPExtensions
    {

        /// <summary>
        /// The level when an entry says nothing.
        /// </summary>
        public const SSHFPLevel    DefaultLevel    = SSHFPLevel.DNSSEC;

        /// <summary>
        /// What changed records do when an entry says nothing.
        /// </summary>
        public const SSHFPUpdates  DefaultUpdates  = SSHFPUpdates.Follow;

        /// <summary>
        /// The word of a level: "off", "any", "resolver" or "dnssec".
        /// </summary>
        public static String AsText(this SSHFPLevel Level)

            => Level switch {
                   SSHFPLevel.Off       => "off",
                   SSHFPLevel.Any       => "any",
                   SSHFPLevel.Resolver  => "resolver",
                   _                    => "dnssec"
               };

        /// <summary>
        /// The word of an update mode: "keep", "follow" or "followAndReport".
        /// </summary>
        public static String AsText(this SSHFPUpdates Updates)

            => Updates switch {
                   SSHFPUpdates.Keep             => "keep",
                   SSHFPUpdates.FollowAndReport  => "followAndReport",
                   _                             => "follow"
               };

        /// <summary>
        /// The name the OCPP Device Model uses: "Off", "Any", "Resolver", "DNSSEC".
        /// </summary>
        public static String AsOption(this SSHFPLevel Level)

            => Level switch {
                   SSHFPLevel.Off       => "Off",
                   SSHFPLevel.Any       => "Any",
                   SSHFPLevel.Resolver  => "Resolver",
                   _                    => "DNSSEC"
               };

        /// <summary>
        /// The name the OCPP Device Model uses: "Keep", "Follow", "FollowAndReport".
        /// </summary>
        public static String AsOption(this SSHFPUpdates Updates)

            => Updates.ToString();

        /// <summary>
        /// A level as somebody wrote it, in any case.
        /// </summary>
        public static Boolean TryParse(String? Text, out SSHFPLevel Level)
        {

            switch (Text?.Trim().ToLowerInvariant())
            {
                case "off":       Level = SSHFPLevel.Off;       return true;
                case "any":       Level = SSHFPLevel.Any;       return true;
                case "resolver":  Level = SSHFPLevel.Resolver;  return true;
                case "dnssec":    Level = SSHFPLevel.DNSSEC;    return true;
                default:          Level = DefaultLevel;         return false;
            }

        }

        /// <summary>
        /// An update mode as somebody wrote it, in any case.
        /// </summary>
        public static Boolean TryParse(String? Text, out SSHFPUpdates Updates)
        {

            switch (Text?.Trim().ToLowerInvariant())
            {
                case "keep":             Updates = SSHFPUpdates.Keep;             return true;
                case "follow":           Updates = SSHFPUpdates.Follow;           return true;
                case "followandreport":  Updates = SSHFPUpdates.FollowAndReport;  return true;
                default:                 Updates = DefaultUpdates;                return false;
            }

        }

    }

    /// <summary>
    /// What a lookup of the SSHFP records of a host brought.
    /// </summary>
    /// <param name="Host">The name looked up.</param>
    /// <param name="Fingerprints">The SHA-256 fingerprints of its SHA-256 records, as ssh-keygen -l writes them: "SHA256:" and 43 characters of base64. SHA-1 records are left out.</param>
    /// <param name="CountsAt">The highest level the answer counts at, or null where it counts at none - no records, a failed lookup, or signatures that failed.</param>
    /// <param name="AnsweredBy">The name server that answered, as a sentence names it; null where none did.</param>
    /// <param name="Bogus">Whether the answer's signatures failed to validate: no answer, and a line in the security log.</param>
    /// <param name="Why">What came of it, in words, for the log.</param>
    public sealed record SSHFPAnswer(String                 Host,
                                     IReadOnlyList<String>  Fingerprints,
                                     SSHFPLevel?            CountsAt,
                                     String?                AnsweredBy,
                                     Boolean                Bogus,
                                     String                 Why)
    {

        /// <summary>
        /// An answer that counts at no level.
        /// </summary>
        /// <param name="Host">The name, or what stood in its place.</param>
        /// <param name="Why">Why there is none, in words.</param>
        /// <param name="AnsweredBy">The name server that answered, where one did.</param>
        /// <param name="Bogus">Whether signatures failed.</param>
        public static SSHFPAnswer None(String   Host,
                                       String   Why,
                                       String?  AnsweredBy  = null,
                                       Boolean  Bogus       = false)

            => new (Host, [], null, AnsweredBy, Bogus, Why);

        /// <summary>
        /// Whether the answer counts at the given level.
        /// </summary>
        public Boolean CountsFor(SSHFPLevel Level)

            => Level != SSHFPLevel.Off &&
               CountsAt is SSHFPLevel countsAt &&
               countsAt >= Level &&
               Fingerprints.Count > 0;

        /// <summary>
        /// The SHA-256 fingerprints of the SSHFP records among the answers
        /// of a DNS response: SHA-256 records only, each once.
        /// </summary>
        public static IReadOnlyList<String> FingerprintsOf(IEnumerable<IDNSResourceRecord> Answers)
        {

            var fingerprints = new List<String>();

            foreach (var record in Answers.OfType<SSHFP>())
            {

                if (record.FingerprintType != SSHFP_FingerprintType.SHA256 ||
                    record.Fingerprint is not { Length: 32 } hash)
                    continue;

                var text = FingerprintOf(hash);

                if (!fingerprints.Contains(text))
                    fingerprints.Add(text);

            }

            return fingerprints;

        }

        /// <summary>
        /// A SHA-256 hash as ssh-keygen -l writes it: "SHA256:" and the hash
        /// in base64 without its padding.
        /// </summary>
        public static String FingerprintOf(Byte[] SHA256)

            => "SHA256:" + Convert.ToBase64String(SHA256).TrimEnd('=');

    }

    /// <summary>
    /// What the SSHFP rules made of the host key a server showed.
    /// </summary>
    public enum SSHFPOutcome
    {

        /// <summary>
        /// The client looks up no SSHFP records, or holds pins or CAs somebody
        /// configured, which always win: the rules have no say.
        /// </summary>
        NotAsked,

        /// <summary>
        /// The key is one of the pins adopted from SSHFP before.
        /// </summary>
        Pinned,

        /// <summary>
        /// Nothing was adopted before, and an answer that counts names the key:
        /// it is adopted.
        /// </summary>
        Adopted,

        /// <summary>
        /// The key is none of the pins adopted before, and an answer that
        /// counts names it: it replaces them, as the client follows updates.
        /// </summary>
        Followed,

        /// <summary>
        /// Nothing was adopted before, and no answer counts: the client goes on
        /// as if it looked up nothing - trust on first use, or refusal.
        /// </summary>
        NoAnswer,

        /// <summary>
        /// A pin mismatch: records that count name other keys, or the key is
        /// none of the pins adopted before and nothing that counts names it.
        /// What it leads to is the client's OnPinMismatch; trust on first use
        /// is never tried.
        /// </summary>
        Mismatch

    }

    /// <summary>
    /// What the SSHFP rules made of the host key a server showed, and what
    /// is to be written and told.
    /// </summary>
    /// <param name="Outcome">What came of it.</param>
    /// <param name="AdoptedPins">The pins adopted from SSHFP from now on: changed only where the outcome is <see cref="SSHFPOutcome.Adopted"/> or <see cref="SSHFPOutcome.Followed"/>.</param>
    /// <param name="Before">The pins adopted before, for the log.</param>
    /// <param name="CountedAt">The level the answer counted at, where one counted.</param>
    /// <param name="Report">Whether the change is told to the CSMS as a security event.</param>
    /// <param name="Why">What came of it, in words, for the log.</param>
    public sealed record SSHFPJudgement(SSHFPOutcome           Outcome,
                                        IReadOnlyList<String>  AdoptedPins,
                                        IReadOnlyList<String>  Before,
                                        SSHFPLevel?            CountedAt,
                                        Boolean                Report,
                                        String                 Why)
    {

        /// <summary>
        /// Whether the server is believed by the SSHFP rules.
        /// </summary>
        public Boolean Believed

            => Outcome is SSHFPOutcome.Pinned or SSHFPOutcome.Adopted or SSHFPOutcome.Followed;

        /// <summary>
        /// Whether the adopted pins changed and are to be written into the
        /// configuration and the metrological log.
        /// </summary>
        public Boolean Changed

            => Outcome is SSHFPOutcome.Adopted or SSHFPOutcome.Followed;

    }

    /// <summary>
    /// The rules of the white paper "SSH Host Key Fingerprints in the DNS":
    /// when to look up, and what a host key shown comes to.
    /// </summary>
    public static class SSHFPRules
    {

        #region HasRecords(Host)

        /// <summary>
        /// Whether a server dialled by the given name or address can have SSHFP
        /// records: a name has; an address has not, nor a name of Multicast
        /// DNS, which cannot be signed, nor "localhost", "invalid" and the
        /// names below them, which no name server answers for (RFC 6761,
        /// sections 6.3 and 6.4).
        /// </summary>
        /// <param name="Host">The name or address the server is dialled by.</param>
        public static Boolean HasRecords(String Host)
        {

            var host = Host.Trim().TrimEnd('.');

            return host.Length > 0                                                    &&
                   !System.Net.IPAddress.TryParse(host.Trim('[', ']'), out _)         &&
                   !host.Equals  ("local",       StringComparison.OrdinalIgnoreCase)  &&
                   !host.EndsWith(".local",      StringComparison.OrdinalIgnoreCase)  &&
                   !host.Equals  ("localhost",   StringComparison.OrdinalIgnoreCase)  &&
                   !host.EndsWith(".localhost",  StringComparison.OrdinalIgnoreCase)  &&
                   !host.Equals  ("invalid",     StringComparison.OrdinalIgnoreCase)  &&
                   !host.EndsWith(".invalid",    StringComparison.OrdinalIgnoreCase);

        }

        #endregion

        #region NeedsLookup(Level, Updates, ConfiguredPins, AdoptedPins)

        /// <summary>
        /// Whether the SSHFP records of a server are to be looked up before a
        /// connection to it is made: where the client looks them up at all,
        /// holds nothing somebody configured, and either adopted nothing yet or
        /// follows updates (section 4 and 6).
        /// </summary>
        /// <param name="Level">The client's level.</param>
        /// <param name="Updates">What changed records do to adopted pins.</param>
        /// <param name="ConfiguredPins">Whether the client holds host keys or CAs somebody configured.</param>
        /// <param name="AdoptedPins">The pins it adopted from SSHFP before.</param>
        public static Boolean NeedsLookup(SSHFPLevel             Level,
                                          SSHFPUpdates           Updates,
                                          Boolean                ConfiguredPins,
                                          IReadOnlyList<String>  AdoptedPins)

            => Level != SSHFPLevel.Off &&
               !ConfiguredPins &&
               (AdoptedPins.Count == 0 || Updates != SSHFPUpdates.Keep);

        #endregion

        #region Judge(Shown, Level, Updates, ConfiguredPins, AdoptedPins, Answer)

        /// <summary>
        /// What the host key a server showed comes to under the SSHFP rules.
        /// </summary>
        /// <remarks>
        /// Only the record that matches the key shown is adopted, never the
        /// whole set: SSHFP has no port, so several servers under one name
        /// share one set of records, and a client bound to the key it saw
        /// cannot mistake one of them for another after its first connection
        /// (section 5, Achim 2026-12-10). An answer that is missing, failed,
        /// bogus or does not count never takes an adopted pin away (section 6).
        /// </remarks>
        /// <param name="Shown">The SHA-256 fingerprint of the key the server showed - of the certified key, where it showed a certificate.</param>
        /// <param name="Level">The client's level.</param>
        /// <param name="Updates">What changed records do to adopted pins.</param>
        /// <param name="ConfiguredPins">Whether the client holds host keys or CAs somebody configured: then the rules have no say.</param>
        /// <param name="AdoptedPins">The pins it adopted from SSHFP before.</param>
        /// <param name="Answer">What the lookup made before the connection brought; null where none was made.</param>
        public static SSHFPJudgement Judge(String                 Shown,
                                           SSHFPLevel             Level,
                                           SSHFPUpdates           Updates,
                                           Boolean                ConfiguredPins,
                                           IReadOnlyList<String>  AdoptedPins,
                                           SSHFPAnswer?           Answer)
        {

            if (Level == SSHFPLevel.Off || ConfiguredPins)
                return new (SSHFPOutcome.NotAsked, AdoptedPins, AdoptedPins, null, false,
                            Level == SSHFPLevel.Off
                                ? "it looks up no SSHFP records"
                                : "it is held to host keys or CAs configured for it, which the DNS does not change");

            if (AdoptedPins.Contains(Shown, StringComparer.Ordinal))
                return new (SSHFPOutcome.Pinned, AdoptedPins, AdoptedPins, null, false,
                            $"its host key {Shown} was adopted from SSHFP records before");

            var counts   = Answer is not null && Answer.CountsFor(Level);
            var named    = counts && Answer!.Fingerprints.Contains(Shown, StringComparer.Ordinal);
            var from     = Answer?.AnsweredBy is String server ? $" from {server}" : "";

            if (AdoptedPins.Count > 0)
            {

                if (Updates == SSHFPUpdates.Keep)
                    return new (SSHFPOutcome.Mismatch, AdoptedPins, AdoptedPins, null, false,
                                $"its host key {Shown} is none of those adopted from SSHFP records before ({String.Join(", ", AdoptedPins)}), " +
                                "which are kept as they are");

                if (named)
                {

                    var countedAt = Answer!.CountsAt!.Value;

                    return new (SSHFPOutcome.Followed, [ Shown ], AdoptedPins, countedAt,
                                // An answer that counted only at a level below
                                // DNSSEC could have been forged by whoever can
                                // answer for the name: what it changes is told,
                                // whatever the client says (Q1, 2026-12-10).
                                Updates == SSHFPUpdates.FollowAndReport || countedAt < SSHFPLevel.DNSSEC,
                                $"its host key {Shown} replaces {String.Join(", ", AdoptedPins)}, named by SSHFP records that count at {countedAt.AsOption()}{from}");

                }

                return new (SSHFPOutcome.Mismatch, AdoptedPins, AdoptedPins, counts ? Answer!.CountsAt : null, false,
                            counts
                                ? $"its host key {Shown} is none of those adopted from SSHFP records before ({String.Join(", ", AdoptedPins)}), " +
                                  $"and the records{from} name only {String.Join(", ", Answer!.Fingerprints)}"
                                : $"its host key {Shown} is none of those adopted from SSHFP records before ({String.Join(", ", AdoptedPins)}), " +
                                  $"and no SSHFP answer that counts at {Level.AsOption()} names it" + (Answer is not null ? $": {Answer.Why}" : ""));

            }

            if (named)
                return new (SSHFPOutcome.Adopted, [ Shown ], [], Answer!.CountsAt, false,
                            $"its host key {Shown} is named by SSHFP records that count at {Answer.CountsAt!.Value.AsOption()}{from}, and is adopted");

            if (counts)
                return new (SSHFPOutcome.Mismatch, [], [], Answer!.CountsAt, false,
                            $"its host key {Shown} is none of those its SSHFP records{from} name ({String.Join(", ", Answer.Fingerprints)})");

            return new (SSHFPOutcome.NoAnswer, [], [], null, false,
                        Answer is null
                            ? "no SSHFP records were looked up"
                            : $"no SSHFP answer counts at {Level.AsOption()}: {Answer.Why}");

        }

        #endregion

        #region TryParsePins(Texts, Path, out Pins, out Error)

        /// <summary>
        /// The most pins a client adopts from SSHFP records.
        /// </summary>
        public const Int32 MaxAdoptedPins = 16;

        /// <summary>
        /// Pins adopted from SSHFP as the configuration file writes them:
        /// SHA-256 fingerprints, each once.
        /// </summary>
        public static Boolean TryParsePins(IEnumerable<String>?                          Texts,
                                           String                                        Path,
                                           out IReadOnlyList<String>                     Pins,
                                           [NotNullWhen(false)] out String?              Error)
        {

            var pins = new List<String>();

            Pins   = pins;
            Error  = null;

            foreach (var text in Texts ?? [])
            {

                if (!Configuration.NTSServerSSH.TryParseFingerprint(text, out var pin))
                {
                    Error = $"'{Path}': '{text}' is no SHA-256 fingerprint of an SSH key, which ssh-keygen -l writes as \"SHA256:\" and 43 characters of base64.";
                    return false;
                }

                if (!pins.Contains(pin))
                    pins.Add(pin);

            }

            if (pins.Count > MaxAdoptedPins)
            {
                Error = $"'{Path}' holds {pins.Count} pins, and at most {MaxAdoptedPins} are adopted from SSHFP records.";
                return false;
            }

            return true;

        }

        #endregion

    }

}
