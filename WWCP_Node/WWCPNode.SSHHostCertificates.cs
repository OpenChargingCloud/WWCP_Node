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

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;

using org.GraphDefined.Vanaheimr.Hermod.SSH;

using cloud.charging.open.protocols.WWCP.Node.Logging;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.Connections;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// An SSH host certificate a server was believed by: one of the CAs it is
    /// held to signed it.
    /// </summary>
    /// <param name="Fingerprint">The SHA-256 fingerprint of the certificate as a whole, "SHA256:...": another one for every certificate the CA signs, also for the same key.</param>
    /// <param name="CA">The SHA-256 fingerprint of the CA key that signed it.</param>
    /// <param name="Serial">Its serial number, as the CA gave it.</param>
    /// <param name="KeyId">Its key id, as the CA gave it.</param>
    /// <param name="ValidBefore">Until when it is valid.</param>
    public sealed record SSHHostCertificateSeen(String          Fingerprint,
                                                String          CA,
                                                UInt64          Serial,
                                                String          KeyId,
                                                DateTimeOffset  ValidBefore)
    {

        /// <summary>
        /// The given certificate, as it is remembered and said.
        /// </summary>
        public static SSHHostCertificateSeen Of(SshCertificate Certificate)

            => new (SshFingerprint.Sha256(Certificate.Blob),
                    Certificate.CaFingerprint,
                    Certificate.Serial,
                    Certificate.KeyId,
                    Certificate.ValidBefore);

        /// <summary>
        /// As a sentence says it.
        /// </summary>
        public String Text

            => $"{Fingerprint} (serial {Serial}, key id '{KeyId}', valid until {ValidBefore:yyyy-MM-ddTHH:mm:ssZ}) of the CA {CA}";

        /// <summary>
        /// As the pages, the log and the OCPP Device Model read it.
        /// </summary>
        public JObject ToJSON()

            => new (
                   new JProperty("fingerprint",  Fingerprint),
                   new JProperty("ca",           CA),
                   new JProperty("serial",       Serial.ToString()),
                   new JProperty("keyId",        KeyId),
                   new JProperty("validBefore",  ValidBefore.ToString("o"))
               );

    }


    /// <summary>
    /// A server believed by an SSH host certificate another than the one it
    /// was believed by before - or by one for the first time.
    /// </summary>
    /// <param name="Now">The certificate it is believed by now.</param>
    /// <param name="Previously">The SHA-256 fingerprint of the certificate it was believed by before; null the first time.</param>
    /// <param name="PreviousCA">The SHA-256 fingerprint of the CA of that certificate; null the first time.</param>
    public sealed record SSHHostCertificateChange(SSHHostCertificateSeen  Now,
                                                  String?                 Previously,
                                                  String?                 PreviousCA)
    {

        /// <summary>
        /// Whether it was believed by no certificate before.
        /// </summary>
        public Boolean IsFirst
            => Previously is null;

        /// <summary>
        /// Whether another of its CAs signed the certificate it is believed
        /// by now than the one before.
        /// </summary>
        public Boolean ByAnotherCA
            => PreviousCA is not null &&
               !String.Equals(PreviousCA, Now.CA, StringComparison.Ordinal);

        /// <summary>
        /// As the pages, the log and the OCPP Device Model read it.
        /// </summary>
        public JObject ToJSON()
        {

            var json = new JObject(
                           new JProperty("certificate",  Now.ToJSON())
                       );

            if (Previously is not null)
                json.Add("previously",  Previously);

            if (PreviousCA is not null)
                json.Add("previousCA",  PreviousCA);

            return json;

        }

        /// <summary>
        /// As the security event says it, what matters most first - the
        /// techInfo of a security event is cut after 255 characters, and four
        /// fingerprints do not fit: the certificate and its CA, then whether
        /// another CA signed it than before, then the certificate before. Its
        /// serial, key id and validity are in the metrological log.
        /// </summary>
        public String TechInfo

            => $"host certificate {Now.Fingerprint} of the CA {Now.CA}" +
               (IsFirst
                    ? ", the first one"
                    : ByAnotherCA
                          ? $", another CA than {PreviousCA}; before {Previously}"
                          : $", renewed; before {Previously}");

    }


    /// <summary>
    /// The SSH host certificates the servers of this node were believed by,
    /// and the pins and CAs they are held to: what is evidence of whom the
    /// node asked, and goes into the metrological log.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Achim decided on 2026-12-09: a server believed by one of the SSH CAs
    /// it is held to says so in the metrological log - the first time, at
    /// every certificate after that (a new one of the same CA, as at a
    /// renewal, which may keep the key), and where another of its CAs signed
    /// it - and the CSMS is told of every change, as of a host key. A change
    /// of the host keys and CAs a server is held to goes into the
    /// metrological log as well, whoever made it: the page, the file or a
    /// CSMS. That holds for time servers, name servers and the node's
    /// connections over ssh:// alike.
    /// </para>
    /// <para>
    /// The certificate is remembered beside the key it certifies, in the
    /// known servers of the node, under the name the key is remembered by
    /// with "#certificate" after it, and its CA as the root: what it was
    /// believed by before is known between starts as well.
    /// </para>
    /// </remarks>
    public partial class WWCPNode
    {

        #region (internal) ObserveSSHHostCertificate(Service, SSHName, What, HostKeyBlob, Now, params Tags)

        /// <summary>
        /// Remember the SSH host certificate a server was believed by, and say
        /// it in the metrological log where it is another one than before, or
        /// the first: the change, or null where it is the same.
        /// </summary>
        /// <param name="Service">What the server is to the node: CertificateUsages.NTS, .DNS, ...</param>
        /// <param name="SSHName">The name its host key is remembered by, "ssh://host:port" or the name of the server.</param>
        /// <param name="What">The server, as a sentence begins with it: "The time server time.lan".</param>
        /// <param name="HostKeyBlob">The host key it showed: a certificate, or nothing is remembered.</param>
        /// <param name="Now">When.</param>
        /// <param name="Tags">What the log line is about.</param>
        internal SSHHostCertificateChange? ObserveSSHHostCertificate(String           Service,
                                                                     String           SSHName,
                                                                     String           What,
                                                                     Byte[]           HostKeyBlob,
                                                                     DateTimeOffset   Now,
                                                                     params String[]  Tags)
        {

            if (!SshCertificate.TryParse(HostKeyBlob, out var certificate) || certificate is null)
                return null;

            var seen   = SSHHostCertificateSeen.Of(certificate);
            var known  = KnownServers.Observe(Service, CertificateNameOf(SSHName), seen.Fingerprint, seen.CA, Now);

            if (known is not null &&
                String.Equals(known.Certificate, seen.Fingerprint, StringComparison.OrdinalIgnoreCase) &&
                String.Equals(known.Root,        seen.CA,          StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }

            var change = new SSHHostCertificateChange(seen, known?.Certificate, known?.Root);

            Log.Metrological(change.ByAnotherCA ? LogLevel.Warning : LogLevel.Notice,
                             change.IsFirst
                                 ? $"{What} is believed with the SSH host certificate {seen.Text}, the first one it is known by."
                                 : change.ByAnotherCA
                                       ? $"{What} is believed with the SSH host certificate {seen.Text} now, and was with {change.Previously} of the CA {change.PreviousCA} before: another of its CAs signed it."
                                       : $"{What} is believed with the SSH host certificate {seen.Text} now, and was with {change.Previously} of the same CA before.",
                             change.ToJSON(),
                             Tags);

            return change;

        }

        /// <summary>
        /// The name the SSH host certificate of a server is remembered by,
        /// beside the name its host key is remembered by.
        /// </summary>
        internal static String CertificateNameOf(String SSHName)
            => $"{SSHName}#certificate";

        #endregion

        #region (internal static) SSHPinsChange(Was, Now)

        /// <summary>
        /// How the host keys and CAs a server over SSH is held to changed, as a
        /// sentence ends with it: "held to SHA256:b and the CA SHA256:y from
        /// now on, and was to SHA256:a before"; null where they did not.
        /// </summary>
        /// <remarks>
        /// A server on a connection shared with an SSH peer is held to what
        /// the peer is held to, and to nothing of its own.
        /// </remarks>
        internal static String? SSHPinsChange(NTSServerSSH?  Was,
                                              NTSServerSSH?  Now)
        {

            static (IReadOnlyList<String> Pins, IReadOnlyList<String> CAs) HeldTo(NTSServerSSH? SSH)

                => SSH is null || SSH.IsShared
                       ? ([], [])
                       : (SSH.Pins, SSH.CAs);

            var before  = HeldTo(Was);
            var after   = HeldTo(Now);

            return SSHPinsChange(before.Pins, before.CAs, after.Pins, after.CAs);

        }

        /// <summary>
        /// How the host keys and CAs a server over SSH is held to changed, as a
        /// sentence ends with it; null where they did not. The order they are
        /// written in is no change.
        /// </summary>
        internal static String? SSHPinsChange(IEnumerable<String>  WasPins,
                                              IEnumerable<String>  WasCAs,
                                              IEnumerable<String>  NowPins,
                                              IEnumerable<String>  NowCAs)
        {

            var wasPins  = WasPins.Order(StringComparer.Ordinal).ToArray();
            var wasCAs   = WasCAs. Order(StringComparer.Ordinal).ToArray();
            var nowPins  = NowPins.Order(StringComparer.Ordinal).ToArray();
            var nowCAs   = NowCAs. Order(StringComparer.Ordinal).ToArray();

            if (wasPins.SequenceEqual(nowPins, StringComparer.Ordinal) &&
                wasCAs. SequenceEqual(nowCAs,  StringComparer.Ordinal))
            {
                return null;
            }

            return $"held to {HeldToText(nowPins, nowCAs)} from now on, and was to {HeldToText(wasPins, wasCAs)} before";

        }

        /// <summary>
        /// What the server of an ssh:// connection is held to was changed:
        /// into the metrological log, by whoever changed it, and to the CSMS
        /// where it was not the CSMS (Achim, 2026-12-09).
        /// </summary>
        private void WhenSshHostKeysChanged(ConnectionEntry  Connection,
                                            String?          Before,
                                            String?          Origin)
        {

            if (SSHPinsChange(ConnectionEntry.KeysOf(Before), ConnectionEntry.CAsOf(Before),
                              Connection.SshHostKeys,         Connection.SshHostCAs) is not String change)
                return;

            Log.Metrological(LogLevel.Notice,
                             $"The server of '{Connection.Description.FirstText()}' ({Connection.URL}) is {change} over SSH{ChangeOrigin.By(Origin)}.",
                             JSONObject.Create(
                                 new JProperty("connection",  Connection.Id),
                                 new JProperty("hostKeys",    new JArray(Connection.SshHostKeys)),
                                 new JProperty("hostCAs",     new JArray(Connection.SshHostCAs)),
                                 new JProperty("before",      new JObject(
                                                                  new JProperty("hostKeys",  new JArray(ConnectionEntry.KeysOf(Before))),
                                                                  new JProperty("hostCAs",   new JArray(ConnectionEntry.CAsOf(Before)))
                                                              )),
                                 Origin is not null
                                     ? new JProperty("origin", Origin)
                                     : null
                             ),
                             TagsOf(Connection, "connections", "ssh", "config", "security"));

            if (!ChangeOrigin.IsOCPP(Origin))
                SshSecurityEvent(Connection, "ReconfigurationOfSecurityParameters",
                                 $"'{Connection.Id}': host keys and CAs changed{ChangeOrigin.By(Origin)}");

        }

        /// <summary>
        /// Host keys and CAs, as a sentence says them: "SHA256:a and the CA
        /// SHA256:x", or "nothing".
        /// </summary>
        internal static String HeldToText(IEnumerable<String>  Pins,
                                          IEnumerable<String>  CAs)
        {

            var all = Pins.Concat(CAs.Select(ca => $"the CA {ca}")).ToArray();

            return all.Length switch {
                       0  => "nothing",
                       1  => all[0],
                       _  => $"{String.Join(", ", all[..^1])} and {all[^1]}"
                   };

        }

        #endregion

    }

}
