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

namespace cloud.charging.open.protocols.WWCP.Node.Connections
{

    /// <summary>
    /// Which protocol a connection carries, and in which version: OCPP 2.1,
    /// OCPI 2.2.1 - see <see cref="ConnectionEntry.Protocol"/>.
    /// </summary>
    /// <remarks>
    /// <para>
    /// What a server of a node lets in is said by it: a server speaks one
    /// version of one protocol - the node of OCPP 2.1 has one, the node of
    /// OCPP 1.6 another, OCPI one per version - and a connection the other end
    /// makes is let in at the server of its own, and at no other (see
    /// WWCPNode.Accepting.cs).
    /// </para>
    /// <para>
    /// Every version of OCPP is one, as it is written: "OCPP2.1". A version of
    /// OCPI is written as OCPI labels it, behind the protocol's name: "OCPI 2.2.1".
    /// </para>
    /// </remarks>
    /// <param name="Use">The protocol.</param>
    /// <param name="Version">Its version, as the protocol writes it: "2.1" of OCPP, "2.2.1" of OCPI.</param>
    public readonly record struct ProtocolVersion(ConnectionUse  Use,
                                                  String         Version)
    {

        #region (static) OCPI(Version)

        /// <summary>
        /// The given version of OCPI: "2.1.1", "2.2.1" or "2.3.0".
        /// </summary>
        /// <param name="Version">The version, as OCPI labels it.</param>
        public static ProtocolVersion OCPI(String Version)

            => new (ConnectionUse.OCPI, Version);

        #endregion

        #region (static) Modbus

        /// <summary>
        /// Modbus, which has no version: the frames of Modbus/TCP.
        /// </summary>
        public static ProtocolVersion Modbus { get; } = new (ConnectionUse.Modbus, "");

        #endregion

        #region (static) PKI

        /// <summary>
        /// The messages of a PKI, which have no version: requests and responses
        /// as OCPP-J frames them - see <c>PKI.PKIWireNames</c>.
        /// </summary>
        public static ProtocolVersion PKI { get; } = new (ConnectionUse.PKI, "");

        #endregion

        #region (static) OpenADR(Binding)

        /// <summary>
        /// OpenADR 3, in the given binding: its JSON messages, or its REST API
        /// in a tunnel. The two are told apart as versions are, because a server
        /// lets in the one it serves and not the other - see
        /// <c>OpenADR.OpenADRWireNames</c>.
        /// </summary>
        /// <param name="Binding">How OpenADR goes over the connection.</param>
        public static ProtocolVersion OpenADR(OpenADRBinding Binding)

            => new (ConnectionUse.OpenADR, ConnectionEntry.AsText(Binding));

        #endregion

        #region (implicit) ProtocolVersion(OCPPVersion)

        /// <summary>
        /// The given version of OCPP.
        /// </summary>
        /// <param name="Version">The version of OCPP.</param>
        public static implicit operator ProtocolVersion(OCPPVersion Version)

            => new (ConnectionUse.OCPP,
                    Version == OCPPVersion.OCPP1_6
                        ? "1.6"
                        : "2.1");

        #endregion

        #region AsText()

        /// <summary>
        /// The protocol and its version as the files of a node write them,
        /// under "protocol": "OCPP 2.1", "OCPI 2.2.1", "OpenADR messages",
        /// "Modbus" - the protocol's name, and its version behind it where it
        /// has one.
        /// </summary>
        public String AsText()

            => Version.Length > 0
                   ? $"{Use} {Version}"
                   : Use.ToString();

        #endregion

        #region (static) TryParse(Text, out Protocol)

        /// <summary>
        /// A protocol and its version as <see cref="AsText"/> writes them - and
        /// a version of OCPP as it is written beside, "OCPP2.1".
        /// </summary>
        /// <remarks>
        /// Only what a node knows: a version of OCPP it speaks, a version of
        /// OCPI it labels, a binding of OpenADR; no version for Modbus and a PKI,
        /// which have none.
        /// </remarks>
        /// <param name="Text">The text.</param>
        /// <param name="Protocol">The protocol and its version, where it is one.</param>
        public static Boolean TryParse(String?              Text,
                                       out ProtocolVersion  Protocol)
        {

            Protocol = default;

            var text = Text?.Trim();

            if (String.IsNullOrEmpty(text) || !Char.IsLetter(text[0]))
                return false;

            var space    = text.IndexOf(' ');
            var name     = space < 0 ? text : text[..space];
            var version  = space < 0 ? ""   : text[(space + 1)..].Trim();

            // "OCPP2.1", as a version of OCPP is written in "ocppVersion".
            if (space < 0 && name.Length > 4 && name.StartsWith("OCPP", StringComparison.OrdinalIgnoreCase) && Char.IsDigit(name[4]))
            {
                version  = name[4..];
                name     = "OCPP";
            }

            if (!Enum.TryParse<ConnectionUse>(name, ignoreCase: true, out var use) || !Enum.IsDefined(use))
                return false;

            switch (use)
            {

                case ConnectionUse.OCPP:
                    if (version.Length == 0 || !ConnectionEntry.TryParseVersion(version, out var ocppVersion))
                        return false;
                    Protocol = ocppVersion;
                    return true;

                case ConnectionUse.OCPI:
                    if (!ConnectionEntry.OCPIVersions.Contains(version))
                        return false;
                    Protocol = OCPI(version);
                    return true;

                case ConnectionUse.OpenADR:
                    var binding = version.ToLowerInvariant();
                    if (binding != ConnectionEntry.AsText(OpenADRBinding.Messages) && binding != ConnectionEntry.AsText(OpenADRBinding.REST))
                        return false;
                    Protocol = new (ConnectionUse.OpenADR, binding);
                    return true;

                default:
                    if (version.Length > 0)
                        return false;
                    Protocol = new (use, "");
                    return true;

            }

        }

        #endregion

        #region (override) ToString()

        /// <summary>
        /// The protocol and its version, as the log and the page say it:
        /// "OCPP2.1", as a version of OCPP is always written - see
        /// <see cref="ConnectionEntry.AsText(OCPPVersion)"/> -, and "OCPI 2.2.1".
        /// </summary>
        public override String ToString()

            => Use switch {
                   ConnectionUse.OCPI    => $"OCPI {Version}",
                   ConnectionUse.Modbus  => "Modbus",
                   ConnectionUse.PKI     => "PKI",
                   ConnectionUse.OpenADR => Version == ConnectionEntry.AsText(OpenADRBinding.REST)
                                                ? "OpenADR (REST)"
                                                : "OpenADR",
                   _                     => $"OCPP{Version}"
               };

        #endregion

    }

}
