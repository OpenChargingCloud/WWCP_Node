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

using System.Diagnostics.CodeAnalysis;
using System.Text.RegularExpressions;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using cloud.charging.open.protocols.WWCP.Node.SecureShell;
using org.GraphDefined.Vanaheimr.Hermod;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Configuration
{

    /// <summary>
    /// What a host key a server showed over SSH came to, by what its entry
    /// holds it to - see <see cref="NTSServerSSH.Believes(Byte[], String, DateTimeOffset, out String, out String, out SSHHostKeyVerdict)"/>.
    /// </summary>
    public enum SSHHostKeyVerdict
    {

        /// <summary>
        /// The key is one of the pinned ones.
        /// </summary>
        Pinned,

        /// <summary>
        /// It came as a host certificate for the server's name, valid now, of
        /// one of its CAs.
        /// </summary>
        Certified,

        /// <summary>
        /// Neither a pin nor a CA vouches for it: PinMismatch, in the words of
        /// the OCPP Device Model.
        /// </summary>
        NotVouchedFor,

        /// <summary>
        /// It came as a host certificate of one of its CAs that is not valid
        /// now, or not for the name the server was asked under: Untrusted.
        /// </summary>
        InvalidCertificate

    }


    /// <summary>
    /// How the key exchange with a time server goes over SSH instead of TLS:
    /// the subsystem "ntske/1@open.charging.cloud" of the white paper "NTS Key
    /// Establishment over SSH", on the server's SSH port, signed in under a
    /// user name with this node's own key, and the server held to its host key.
    /// </summary>
    /// <remarks>
    /// <para>
    /// "ssh" in the entry of a server: { "port", "user", "hostKeyPins",
    /// "hostCAs", "onMismatch", "sshfp", "sshfpUpdates", "sshfpHostKeyPins" },
    /// every one of them optional - or { "connection": "shared" } alone. The
    /// last three say whether its host key may be pinned from SSHFP records,
    /// where it is held to no host key and no CA (white paper "SSH Host Key
    /// Fingerprints in the DNS"): looked up at DNSSEC and followed where it
    /// says nothing. Its mode is NTSSSH in the OCPP
    /// Device Model (section 7 of the white paper).
    /// </para>
    /// <para>
    /// With "connection": "shared" - SSHConnection Shared of the Device Model -
    /// the key exchange is one more channel of the SSH connection the node
    /// keeps to the SSH peer the server's host is (section 8.3): with the
    /// login, the key and the host key of that connection, so neither port,
    /// user, host key nor CA of its own applies. The connection is the node's:
    /// where nothing else made it yet, the key exchange has it made. Where the
    /// host is no SSH peer of the node, the server cannot be reached for its
    /// key exchange, and the cookies it handed out before keep NTP going.
    /// </para>
    /// <para>
    /// A file written before says "useOCPPConnection": true for the same, and
    /// is read as it was; what is written says "connection".
    /// </para>
    /// <para>
    /// There is no certificate, so a server is believed by its host key alone:
    /// a SHA-256 fingerprint it is pinned to - of the key itself, as ssh-keygen
    /// -l shows it, "SHA256:..." - or an SSH CA whose host certificate for its
    /// name it shows. Neither is the same as a certificate pin, which hashes a
    /// whole certificate. A server held to none of them is believed by nobody,
    /// unless its mismatches are recorded or accepted.
    /// </para>
    /// <para>
    /// What a name server asked over SSH is held to is said in the same words -
    /// "ssh" in its entry of "dns.servers" - and believed by the same rule: see
    /// <see cref="DNSConfiguration"/>. Only its login differs: where its entry
    /// names none, it is the name the node calls itself.
    /// </para>
    /// </remarks>
    /// <param name="Port">Its SSH port, or null for <see cref="DefaultPort"/>.</param>
    /// <param name="User">The user name to sign in under, or null for <see cref="DefaultUser"/>.</param>
    /// <param name="HostKeyPins">The SHA-256 fingerprints of the host keys it may show.</param>
    /// <param name="HostCAs">The SHA-256 fingerprints of the SSH CA keys that may sign its host certificate.</param>
    /// <param name="OnMismatch">What a host key comes to that is none of them.</param>
    /// <param name="Connection">Whether the key exchange has an SSH connection of its own, or shares the node's connection to the SSH peer the server's host is.</param>
    /// <param name="SSHFP">Which SSHFP answers may pin its host key, where it is held to no host key and no CA (white paper "SSH Host Key Fingerprints in the DNS").</param>
    /// <param name="SSHFPUpdates">What changed SSHFP records do to the pins adopted from them.</param>
    /// <param name="SSHFPHostKeyPins">The host keys adopted from SSHFP records, written by the node.</param>
    public sealed record NTSServerSSH(IPPort?                 Port               = null,
                                      User_Id?                User               = null,
                                      IReadOnlyList<String>?  HostKeyPins        = null,
                                      IReadOnlyList<String>?  HostCAs            = null,
                                      PinMismatch             OnMismatch         = PinMismatch.Refuse,
                                      SSHConnection           Connection         = SSHConnection.Dedicated,
                                      SSHFPLevel              SSHFP              = SSHFPExtensions.DefaultLevel,
                                      SSHFPUpdates            SSHFPUpdates       = SSHFPExtensions.DefaultUpdates,
                                      IReadOnlyList<String>?  SSHFPHostKeyPins   = null)
    {

        #region Data

        /// <summary>
        /// The SSH port where an entry names none.
        /// </summary>
        public readonly static IPPort DefaultPort = IPPort.SSH;

        /// <summary>
        /// The user name where an entry names none, as section 7 of the white
        /// paper has it.
        /// </summary>
        public const String  DefaultUser      = "ntske";

        /// <summary>
        /// The longest user name.
        /// </summary>
        public const Int32   MaxUserLength    = 32;

        /// <summary>
        /// How many host keys a server may be pinned to.
        /// </summary>
        public const Int32   MaxHostKeyPins   = 16;

        /// <summary>
        /// How many SSH CAs may sign a server's host certificate.
        /// </summary>
        public const Int32   MaxHostCAs       = 4;

        private static readonly Regex  userName     = new ("^[A-Za-z0-9._][A-Za-z0-9._@-]*$",         RegexOptions.CultureInvariant);
        private static readonly Regex  fingerprint  = new ("^SHA256:([A-Za-z0-9+/]{43})=?$",           RegexOptions.CultureInvariant);

        #endregion

        #region Properties

        /// <summary>
        /// Whether the key exchange shares the node's SSH connection to the
        /// server's host, instead of one of its own.
        /// </summary>
        public Boolean                IsShared
            => Connection == SSHConnection.Shared;

        /// <summary>
        /// The SSH port it is asked on.
        /// </summary>
        public IPPort                 PortOrDefault
            => Port ?? DefaultPort;

        /// <summary>
        /// The user name it is signed in under.
        /// </summary>
        public User_Id                UserOrDefault
            => User ?? User_Id.Parse(DefaultUser);

        /// <summary>
        /// The host keys it may show; none where it is held to none.
        /// </summary>
        public IReadOnlyList<String>  Pins
            => HostKeyPins ?? [];

        /// <summary>
        /// The SSH CAs that may sign its host certificate; none where it is held to none.
        /// </summary>
        public IReadOnlyList<String>  CAs
            => HostCAs ?? [];

        /// <summary>
        /// Whether it is held to a host key or a CA at all.
        /// </summary>
        public Boolean                IsPinned
            => Pins.Count > 0 || CAs.Count > 0;

        /// <summary>
        /// Whether anything could believe the host key of a server dialled by
        /// the given name or address: a pin or a CA somebody configured, or
        /// SSHFP records looked up - which a name has, and an address or a name
        /// of Multicast DNS has not. An entry that can be believed by nothing
        /// is never stored.
        /// </summary>
        /// <param name="Host">The name or address the server is dialled by.</param>
        public Boolean CanBeBelievedAt(String Host)
            => IsPinned || (SSHFP != SSHFPLevel.Off && SSHFPRules.HasRecords(Host));

        /// <summary>
        /// The host keys adopted from SSHFP records; none where none was.
        /// </summary>
        public IReadOnlyList<String>  AdoptedPins
            => SSHFPHostKeyPins ?? [];

        /// <summary>
        /// Whether its SSHFP records are to be looked up before it is
        /// connected to: where it looks them up at all, is held to nothing
        /// somebody configured, and adopted nothing yet or follows updates.
        /// </summary>
        public Boolean                NeedsSSHFPLookup
            => !IsShared && SSHFPRules.NeedsLookup(SSHFP, SSHFPUpdates, IsPinned, AdoptedPins);

        /// <summary>
        /// The same, with the pins adopted from SSHFP records replaced - what
        /// is written into the configuration when the rules adopt or follow.
        /// </summary>
        public NTSServerSSH WithAdoptedPins(IReadOnlyList<String> Pins)
            => this with { SSHFPHostKeyPins = Pins.Count > 0 ? [.. Pins] : null };

        #endregion


        #region IsHeldTo(HostKeyBlob, Hostname, Now)

        /// <summary>
        /// Whether the host key a server showed is one somebody configured for
        /// this entry, or certified by a CA somebody did - and not one adopted
        /// from SSHFP records, which <see cref="Believes(Byte[], String, DateTimeOffset, out String, out String)"/>
        /// believes as well.
        /// </summary>
        /// <param name="HostKeyBlob">The host key as the server sent it: a key, or a certificate.</param>
        /// <param name="Hostname">The name it was asked under, which a host certificate has to name.</param>
        /// <param name="Now">The time a certificate has to be valid at.</param>
        public Boolean IsHeldTo(Byte[]          HostKeyBlob,
                                String          Hostname,
                                DateTimeOffset  Now)

            => IsPinned && Believes(HostKeyBlob, Hostname, Now, out _, out _);

        #endregion

        #region Believes(HostKeyBlob, Hostname, Now, out Shown, out Why)

        /// <summary>
        /// Whether the host key a server showed is one this entry holds it to:
        /// a pinned key, or a host certificate for its name, valid now, signed
        /// by one of the CAs.
        /// </summary>
        /// <param name="HostKeyBlob">The host key as the server sent it: a key, or a certificate.</param>
        /// <param name="Hostname">The name it was asked under, which a host certificate has to name.</param>
        /// <param name="Now">The time a certificate has to be valid at.</param>
        /// <param name="Shown">The SHA-256 fingerprint of the key it showed - the certified key, where it showed a certificate.</param>
        /// <param name="Why">Why it is none of them, or what it was believed by.</param>
        public Boolean Believes(Byte[]          HostKeyBlob,
                                String          Hostname,
                                DateTimeOffset  Now,
                                out String      Shown,
                                out String      Why)

            => Believes(HostKeyBlob, Hostname, Now, out Shown, out Why, out _);

        /// <summary>
        /// Whether the host key a server showed is one this entry holds it to,
        /// and which of the ways to be believed, or not to be, it came to - for
        /// whoever has to tell a key nothing vouches for from a host certificate
        /// that is not valid for the name it was asked under.
        /// </summary>
        /// <param name="HostKeyBlob">The host key as the server sent it: a key, or a certificate.</param>
        /// <param name="Hostname">The name it was asked under, which a host certificate has to name.</param>
        /// <param name="Now">The time a certificate has to be valid at.</param>
        /// <param name="Shown">The SHA-256 fingerprint of the key it showed - the certified key, where it showed a certificate.</param>
        /// <param name="Why">Why it is none of them, or what it was believed by.</param>
        /// <param name="Verdict">What it was believed by, or which way it was not.</param>
        public Boolean Believes(Byte[]                 HostKeyBlob,
                                String                 Hostname,
                                DateTimeOffset         Now,
                                out String             Shown,
                                out String             Why,
                                out SSHHostKeyVerdict  Verdict)
        {

            SshCertificate? certificate = null;

            if (SshCertificate.TryParse(HostKeyBlob, out var parsed) && parsed is not null)
                certificate = parsed;

            Shown = SshFingerprint.Sha256(certificate?.SubjectPublicKey ?? HostKeyBlob);

            var shown = Shown;

            if (Pins.Any(pin => String.Equals(pin, shown, StringComparison.Ordinal)))
            {
                Why      = $"its host key {shown} is pinned";
                Verdict  = SSHHostKeyVerdict.Pinned;
                return true;
            }

            // Pins adopted from SSHFP records are believed like those somebody
            // wrote - but only where nobody wrote any, nor a CA: a configured
            // pin always wins over the DNS, and a signed pin set leaves the
            // adopted ones alone (Q4, 2026-12-10).
            if (!IsPinned && AdoptedPins.Any(pin => String.Equals(pin, shown, StringComparison.Ordinal)))
            {
                Why      = $"its host key {shown} was adopted from SSHFP records";
                Verdict  = SSHHostKeyVerdict.Pinned;
                return true;
            }

            if (certificate is not null)
            {

                var ca = certificate.CaFingerprint;

                if (!CAs.Any(trusted => String.Equals(trusted, ca, StringComparison.Ordinal)))
                {
                    Why      = $"its host key {shown} is pinned nowhere, and its host certificate was signed by {ca}, which is none of its CAs";
                    Verdict  = SSHHostKeyVerdict.NotVouchedFor;
                    return false;
                }

                var validation = SshCertificateValidator.Validate(
                                     certificate,
                                     SshCertType.Host,
                                     Hostname,
                                     new SshCertificateAuthorityTrust().TrustCA(certificate.SignatureKey),
                                     Now
                                 );

                if (!validation.IsValid)
                {
                    Why      = $"its host certificate of {ca} is not valid for {Hostname} now: {validation.Reason}";
                    Verdict  = SSHHostKeyVerdict.InvalidCertificate;
                    return false;
                }

                Why      = $"its host certificate for {Hostname} was signed by its CA {ca}";
                Verdict  = SSHHostKeyVerdict.Certified;
                return true;

            }

            Why      = IsPinned
                           ? $"its host key {shown} is none it is held to"
                           : AdoptedPins.Count > 0
                                 ? $"its host key {shown} is none of those adopted from SSHFP records ({String.Join(", ", AdoptedPins)})"
                                 : $"it is held to no host key and no CA, and showed {shown}";
            Verdict  = SSHHostKeyVerdict.NotVouchedFor;

            return false;

        }

        #endregion


        #region (static) TryParse(JSON, Path, out SSH, out Error)

        /// <summary>
        /// Read the "ssh" object of a server's entry.
        /// </summary>
        /// <param name="JSON">The value of "ssh".</param>
        /// <param name="Path">Where it is in the file: "nts.groups.local.servers[0].ssh".</param>
        /// <param name="UsualUser">The user name that is written as nothing, and read the same: <see cref="DefaultUser"/> for a time server; null where every name is kept as it was said, because the usual one is no name of the file's - a name server signs in as the node calls itself.</param>
        /// <param name="What">What goes over the connection, as a refusal says it: "the key exchange" for a time server.</param>
        public static Boolean TryParse(JToken                                 JSON,
                                       String                                 Path,
                                       [NotNullWhen(true)]  out NTSServerSSH? SSH,
                                       [NotNullWhen(false)] out String?       Error,
                                       String?                                UsualUser   = DefaultUser,
                                       String                                 What        = "the key exchange")
        {

            SSH    = null;
            Error  = null;

            if (JSON is not JObject json)
            {
                Error = $"'{Path}' must be an object: {{ \"port\", \"user\", \"hostKeyPins\", \"hostCAs\", \"onMismatch\", \"sshfp\", \"sshfpUpdates\", \"sshfpHostKeyPins\" }}, or {{ \"connection\": \"shared\" }}.";
                return false;
            }

            // What a file written before calls it.
            if (!ConfigurationReader.TryReadBoolean(json, "useOCPPConnection", Path,     out var useOCPPConnection, out Error) ||
                !ConfigurationReader.TryReadString (json, "connection",        Path, 16, out var connectionText,    out Error))
            {
                return false;
            }

            var connection = useOCPPConnection == true
                                 ? SSHConnection.Shared
                                 : SSHConnection.Dedicated;

            if (connectionText is not null)
            {

                if (!SSHConnectionExtensions.TryParse(connectionText, out var said))
                {
                    Error = $"'{Path}.connection': '{connectionText}' is neither \"dedicated\" nor \"shared\".";
                    return false;
                }

                if (useOCPPConnection.HasValue && (said == SSHConnection.Shared) != useOCPPConnection.Value)
                {
                    Error = $"'{Path}': \"connection\": \"{connectionText}\" and \"useOCPPConnection\": {(useOCPPConnection.Value ? "true" : "false")} say two things; \"connection\" alone says it.";
                    return false;
                }

                connection = said;

            }

            // The shared connection brings its own port, login, key and host key.
            if (connection == SSHConnection.Shared)
            {

                var ofItsOwn = new[] { "port", "user", "hostKeyPins", "hostCAs", "onMismatch", "sshfp", "sshfpUpdates", "sshfpHostKeyPins" }.
                                   Where(name => json[name] is JToken token && token.Type != JTokenType.Null).
                                   ToArray();

                if (ofItsOwn.Length > 0)
                {
                    Error = $"'{Path}': {String.Join(", ", ofItsOwn.Select(name => $"\"{name}\""))} do{(ofItsOwn.Length == 1 ? "es" : "")} not apply with \"connection\": \"shared\": " +
                            $"{What} goes over the SSH connection the node shares with that host, with its port, its login and the host key it is held to.";
                    return false;
                }

                SSH = new NTSServerSSH(Connection: SSHConnection.Shared);
                return true;

            }

            if (!ConfigurationReader.TryReadPort   (json, "port",        Path,                                     out var port,  out Error) ||
                !ConfigurationReader.TryReadString (json, "user",        Path, MaxUserLength,                      out var user,  out Error) ||
                !ConfigurationReader.TryReadStrings(json, "hostKeyPins", Path, MaxHostKeyPins, 100,                out var pins,  out Error) ||
                !ConfigurationReader.TryReadStrings(json, "hostCAs",     Path, MaxHostCAs,     100,                out var cas,   out Error) ||
                !ConfigurationReader.TryReadString (json, "onMismatch",  Path, 16,                                 out var onMismatchText, out Error) ||
                !ConfigurationReader.TryReadString (json, "sshfp",       Path, 16,                                 out var sshfpText,      out Error) ||
                !ConfigurationReader.TryReadString (json, "sshfpUpdates",Path, 32,                                 out var updatesText,    out Error) ||
                !ConfigurationReader.TryReadStrings(json, "sshfpHostKeyPins", Path, SSHFPRules.MaxAdoptedPins, 100, out var adopted,      out Error))
            {
                return false;
            }

            var sshfp = SSHFPExtensions.DefaultLevel;

            if (sshfpText is not null && !SSHFPExtensions.TryParse(sshfpText, out sshfp))
            {
                Error = $"'{Path}.sshfp': '{sshfpText}' is none of \"off\", \"any\", \"resolver\" and \"dnssec\".";
                return false;
            }

            var sshfpUpdates = SSHFPExtensions.DefaultUpdates;

            if (updatesText is not null && !SSHFPExtensions.TryParse(updatesText, out sshfpUpdates))
            {
                Error = $"'{Path}.sshfpUpdates': '{updatesText}' is none of \"keep\", \"follow\" and \"followAndReport\".";
                return false;
            }

            if (!SSHFPRules.TryParsePins(adopted, $"{Path}.sshfpHostKeyPins", out var adoptedPins, out Error))
                return false;

            if (user is not null && !userName.IsMatch(user))
            {
                Error = $"'{Path}.user': '{user}' is no user name: letters, digits, '.', '_', '-' and '@', and at most {MaxUserLength} of them.";
                return false;
            }

            if (!TryFingerprints(pins, $"{Path}.hostKeyPins", out var hostKeyPins, out Error) ||
                !TryFingerprints(cas,  $"{Path}.hostCAs",     out var hostCAs,     out Error))
            {
                return false;
            }

            var onMismatch = PinMismatch.Refuse;

            if (onMismatchText is not null)
            {

                if (!PinMismatchExtensions.TryParse(onMismatchText, out onMismatch))
                {
                    Error = $"'{Path}.onMismatch': '{onMismatchText}' is none of \"refuse\", \"record\" and \"accept\".";
                    return false;
                }

                if (onMismatch != PinMismatch.Refuse && hostKeyPins.Count == 0 && hostCAs.Count == 0 && sshfp == SSHFPLevel.Off && adoptedPins.Count == 0)
                {
                    Error = $"'{Path}.onMismatch' says what a host key that is none it is held to comes to, but it is held to no host key and no CA.";
                    return false;
                }

            }

            SSH = new NTSServerSSH(
                      port,
                      // The usual name is written as nothing, and read the same.
                      user is not null && user != UsualUser ? User_Id.Parse(user) : null,
                      hostKeyPins.Count > 0 ? hostKeyPins : null,
                      hostCAs.    Count > 0 ? hostCAs     : null,
                      onMismatch,
                      SSHConnection.Dedicated,
                      sshfp,
                      sshfpUpdates,
                      adoptedPins.Count > 0 ? adoptedPins : null
                  );

            return true;

        }

        #endregion

        #region (static) TryParseFingerprint(Text, out Fingerprint)

        /// <summary>
        /// A SHA-256 fingerprint of an SSH key as ssh-keygen -l writes it -
        /// "SHA256:" and 43 characters of base64 - with the padding a copy may
        /// carry taken off.
        /// </summary>
        public static Boolean TryParseFingerprint(String?                          Text,
                                                  [NotNullWhen(true)] out String?  Fingerprint)
        {

            Fingerprint = null;

            var match = fingerprint.Match(Text?.Trim() ?? "");

            if (!match.Success)
                return false;

            Fingerprint = "SHA256:" + match.Groups[1].Value;
            return true;

        }

        private static Boolean TryFingerprints(IReadOnlyList<String>?                   Texts,
                                               String                                   Path,
                                               out IReadOnlyList<String>                Fingerprints,
                                               [NotNullWhen(false)] out String?         Error)
        {

            var parsed = new List<String>();

            Fingerprints  = parsed;
            Error         = null;

            foreach (var text in Texts ?? [])
            {

                if (!TryParseFingerprint(text, out var one))
                {
                    Error = $"'{Path}': '{text}' is no SHA-256 fingerprint of an SSH key, which ssh-keygen -l writes as \"SHA256:\" and 43 characters of base64.";
                    return false;
                }

                if (!parsed.Contains(one))
                    parsed.Add(one);

            }

            return true;

        }

        #endregion

        #region ToJSON()

        /// <summary>
        /// The "ssh" object of the entry, with the usual left out.
        /// </summary>
        public JObject ToJSON()
        {

            var json = new JObject();

            if (IsShared)
                return new JObject(new JProperty("connection", SSHConnection.Shared.AsText()));

            if (Port.HasValue)                      json.Add("port",        Port.Value.ToUInt16());
            if (User is User_Id login)              json.Add("user",        login.ToString());
            if (Pins.Count > 0)                     json.Add("hostKeyPins", new JArray(Pins));
            if (CAs. Count > 0)                     json.Add("hostCAs",     new JArray(CAs));
            if (OnMismatch != PinMismatch.Refuse)   json.Add("onMismatch",  OnMismatch.AsText());
            if (SSHFP        != SSHFPExtensions.DefaultLevel)    json.Add("sshfp",             SSHFP.       AsText());
            if (SSHFPUpdates != SSHFPExtensions.DefaultUpdates)  json.Add("sshfpUpdates",      SSHFPUpdates.AsText());
            if (AdoptedPins.Count > 0)                           json.Add("sshfpHostKeyPins",  new JArray(AdoptedPins));

            return json;

        }

        #endregion

        #region Text

        /// <summary>
        /// What it is, as a sentence says it: "ssh://ntske@time.lan:22, held to
        /// SHA256:...", or "the shared SSH connection to time.lan" - for the
        /// log.
        /// </summary>
        /// <param name="UsualUser">The user name where none is named, or null for <see cref="DefaultUser"/>.</param>
        public String TextFor(String   Hostname,
                              String?  UsualUser = null)

            => IsShared
                   ? $"the shared SSH connection to {Hostname}"
                   : $"ssh://{User?.ToString() ?? UsualUser ?? DefaultUser}@{Hostname}:{PortOrDefault}" +
                     (IsPinned
                          ? $", held to {String.Join(", ", Pins.Concat(CAs.Select(ca => $"the CA {ca}")))}"
                          : AdoptedPins.Count > 0
                                ? $", held to {String.Join(", ", AdoptedPins)} from SSHFP"
                                : ", held to no host key");

        #endregion

    }

}
