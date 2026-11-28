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

using org.GraphDefined.Vanaheimr.Norn.Monitoring;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Configuration
{

    /// <summary>
    /// The modes of a time server, as the
    /// white paper "Secure Time Synchronization" names them (section 3.2.4) - in
    /// the configuration file, on the page and in the OCPP Device Model alike.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A mode is the protection, and only the protection: NTS, NTS whose key
    /// exchange runs over SSH, NTP over TLS, NTP over SSH, or NTP without any.
    /// The version of NTP is the other setting, NTSServerConfiguration.Versions. The
    /// earlier names of the paper, which named both at once - NTPv4, NTSv4,
    /// NTPv4TLS and NTSv4SSH - are no modes any more.
    /// </para>
    /// <para>
    /// The legal group never asks a server in mode NTP: its time is what
    /// calibration law rests on, and an answer without authentication is
    /// anybody's on the way.
    /// </para>
    /// </remarks>
    public static class TimeServerModes
    {

        #region Data

        /// <summary>NTS (RFC 8915), its key exchange over TLS.</summary>
        public const String NTS     = "NTS";

        /// <summary>NTS whose key exchange runs over SSH ("NTS Key Establishment over SSH").</summary>
        public const String NTSSSH  = "NTSSSH";

        /// <summary>NTP over TLS after chapter 7 of BSI TR-03109-5, for a smart meter gateway.</summary>
        public const String NTPTLS  = "NTPTLS";

        /// <summary>NTP over SSH, section 10 of "NTS Key Establishment over SSH".</summary>
        public const String NTPSSH  = "NTPSSH";

        /// <summary>NTP over UDP without any authentication.</summary>
        public const String NTP     = "NTP";

        /// <summary>
        /// Every mode, in the order the paper lists them.
        /// </summary>
        public static IReadOnlyList<String> All { get; } = [ NTP, NTS, NTSSSH, NTPTLS, NTPSSH ];

        /// <summary>
        /// The user name a server of NTP over SSH is signed in under where its
        /// entry names none, as section 10.7 of the white paper has it.
        /// </summary>
        public const String DefaultNTPOverSSHUser = "ntp";

        /// <summary>
        /// The port of NTP over TLS where an entry names none: chapter 7 of BSI
        /// TR-03109-5 names 443.
        /// </summary>
        public const UInt16 DefaultNTPOverTLSPort = 443;

        #endregion


        #region NameOf(Protection, OverSSH)

        /// <summary>
        /// The mode of a server of the given protection, whose key exchange - or
        /// whose NTP - goes over SSH or not.
        /// </summary>
        public static String NameOf(NTPProtection  Protection,
                                    Boolean        OverSSH)

            => Protection switch {
                   NTPProtection.NTPOverTLS  => NTPTLS,
                   NTPProtection.NTPOverSSH  => NTPSSH,
                   NTPProtection.None        => NTP,
                   _                         => OverSSH ? NTSSSH : NTS
               };

        #endregion

        #region TryParse(Text, out Protection, out OverSSH)

        /// <summary>
        /// The protection a mode stands for, and whether it goes over SSH -
        /// whatever its case, as people type it.
        /// </summary>
        public static Boolean TryParse(String             Text,
                                       out NTPProtection  Protection,
                                       out Boolean        OverSSH)
        {

            OverSSH = false;

            switch (Text.Trim().ToUpperInvariant())
            {

                case NTS:     Protection = NTPProtection.NTS;                         return true;
                case NTSSSH:  Protection = NTPProtection.NTS;         OverSSH = true; return true;
                case NTPTLS:  Protection = NTPProtection.NTPOverTLS;                  return true;
                case NTPSSH:  Protection = NTPProtection.NTPOverSSH;  OverSSH = true; return true;
                case NTP:     Protection = NTPProtection.None;                        return true;

                default:      Protection = NTPProtection.NTS;                         return false;

            }

        }

        #endregion

    }

}
