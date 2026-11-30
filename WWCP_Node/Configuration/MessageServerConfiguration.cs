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

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod;

using cloud.charging.open.protocols.WWCP.Node.Logins;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Configuration
{

    /// <summary>
    /// The section of the configuration file of a node about one of its
    /// message servers (see <see cref="Serving.MessageServer"/>): the WebSocket
    /// server whoever speaks a protocol of messages with it connects to - OCPI,
    /// say, rather than over HTTP -, and whether they may connect over the SSH
    /// subsystem of that protocol as well.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The section of the station port of a node of OCPP, as far as it is no
    /// matter of OCPP: whether the server listens, where, and how a client may
    /// say who it is - by HTTP authentication without TLS or over it, or by its
    /// TLS client certificate. Who it is, is its WebSocket login. The
    /// subprotocols are the protocol's, of the versions the node speaks, and
    /// not configured here.
    /// </para>
    /// <para>
    /// <b>Switched off unless somebody says otherwise</b>, as the station port
    /// of a node of OCPP: it opens a port to a network rather than reaching out
    /// to one.
    /// </para>
    /// <para>
    /// As in every section, null means "the file does not say", and the
    /// defaults of the node stand.
    /// </para>
    /// </remarks>
    /// <param name="Enabled">Whether the server listens.</param>
    /// <param name="Address">The IP address it listens on.</param>
    /// <param name="TCPPort">The TCP port it listens on.</param>
    /// <param name="ClientAuthentication">How a client may say who it is.</param>
    /// <param name="CheckCertificateRevocation">Whether a TLS client certificate is checked for revocation.</param>
    /// <param name="SSH">Whether a client may connect over the SSH subsystem of the protocol as well.</param>
    public sealed record MessageServerConfiguration(Boolean?                                       Enabled                      = null,
                                                    IPAddress?                                     Address                      = null,
                                                    IPPort?                                        TCPPort                      = null,
                                                    IReadOnlyList<WebSocketClientAuthentication>?  ClientAuthentication         = null,
                                                    Boolean?                                       CheckCertificateRevocation   = null,
                                                    Boolean?                                       SSH                          = null)
    {

        #region Data

        /// <summary>
        /// The name of the section where a node has one message server:
        /// "webSocketServer", as an EMSP calls it.
        /// </summary>
        public const String  DefaultSectionName  = "webSocketServer";

        /// <summary>
        /// The name of the switch of the SSH subsystem within it: "ssh": { "enabled": true }.
        /// </summary>
        public const String  SSHFieldName        = "ssh";

        /// <summary>
        /// How a client may authenticate where nothing says otherwise: every way.
        /// </summary>
        public static readonly WebSocketClientAuthentication[]  DefaultClientAuthentication  = WebSocketClientAuthentications.All;

        #endregion

        #region Properties

        /// <summary>
        /// Whether the server listens.
        /// </summary>
        public Boolean IsEnabled
            => Enabled == true;

        /// <summary>
        /// Whether a client may connect over SSH as well.
        /// </summary>
        public Boolean TakesSSH
            => SSH == true;

        /// <summary>
        /// Whether this section says anything at all.
        /// </summary>
        public Boolean IsEmpty
            => Enabled                    is null &&
               Address                    is null &&
               TCPPort                    is null &&
               ClientAuthentication       is null &&
               CheckCertificateRevocation is null &&
               SSH                        is null;

        #endregion


        #region TryParse(JSON, SectionName, out Configuration, out Error)

        /// <summary>
        /// The section, or the one sentence that says what is wrong with it.
        /// </summary>
        /// <param name="JSON">The section, as the file has it.</param>
        /// <param name="SectionName">What the section is called in the file, for what is said of it.</param>
        /// <param name="Configuration">The section.</param>
        /// <param name="Error">What is wrong with it.</param>
        public static Boolean TryParse(JObject                                              JSON,
                                       String                                               SectionName,
                                       [NotNullWhen(true)]  out MessageServerConfiguration?  Configuration,
                                       [NotNullWhen(false)] out String?                      Error)
        {

            Configuration = null;

            if (!ConfigurationReader.TryReadBoolean(JSON, "enabled",                     SectionName, out var enabled,      out Error) ||
                !ConfigurationReader.TryReadPort   (JSON, "port",                        SectionName, out var port,         out Error) ||
                !ConfigurationReader.TryReadBoolean(JSON, "checkCertificateRevocation",  SectionName, out var checkCRL,     out Error) ||
                !ConfigurationReader.TryReadString (JSON, "address",                     SectionName, 45, out var addressText, out Error))
            {
                return false;
            }

            IPAddress? address = null;

            if (addressText is not null && (address = IPAddress.TryParse(addressText)) is null)
            {
                Error = $"'{SectionName}.address' must be an IP address, e.g. \"0.0.0.0\" for every interface.";
                return false;
            }

            IReadOnlyList<WebSocketClientAuthentication>? clientAuthentication = null;

            if (JSON["clientAuthentication"] is JToken authenticationToken && authenticationToken.Type != JTokenType.Null)
            {

                var ways = $"{String.Join(", ", WebSocketClientAuthentications.Names.Select(name => $"\"{name}\""))}";

                if (authenticationToken is not JArray authenticationArray)
                {
                    Error = $"'{SectionName}.clientAuthentication' must be an array of the ways a client may authenticate: {ways}.";
                    return false;
                }

                var authentications = new List<WebSocketClientAuthentication>();

                foreach (var token in authenticationArray)
                {

                    if (token.Type != JTokenType.String ||
                        !WebSocketClientAuthentications.TryParse(token.Value<String>(), out var authentication))
                    {
                        Error = $"'{SectionName}.clientAuthentication': {token.ToString(Newtonsoft.Json.Formatting.None)} is no way a client may authenticate; they are {ways}.";
                        return false;
                    }

                    if (!authentications.Contains(authentication))
                        authentications.Add(authentication);

                }

                if (authentications.Count == 0)
                {
                    Error = $"'{SectionName}.clientAuthentication' must allow at least one way, or no client can connect at all. Switch the server off instead.";
                    return false;
                }

                clientAuthentication = [.. authentications.Order()];

            }

            Boolean? ssh = null;

            if (JSON[SSHFieldName] is JToken sshToken && sshToken.Type != JTokenType.Null)
            {

                if (sshToken is not JObject sshJSON)
                {
                    Error = $"'{SectionName}.{SSHFieldName}' must be a JSON object, e.g. {{ \"enabled\": true }}.";
                    return false;
                }

                if (!ConfigurationReader.TryReadBoolean(sshJSON, "enabled", $"{SectionName}.{SSHFieldName}", out ssh, out Error))
                    return false;

            }

            Configuration = new MessageServerConfiguration(
                                enabled,
                                address,
                                port,
                                clientAuthentication,
                                checkCRL,
                                ssh
                            );

            Error = null;
            return true;

        }

        #endregion

        #region Effective(DefaultTCPPort)

        /// <summary>
        /// This section with every field filled in.
        /// </summary>
        /// <param name="DefaultTCPPort">The port of the node's kind, where the file names none.</param>
        public MessageServerConfiguration Effective(IPPort DefaultTCPPort)

            => new (
                   Enabled                    ?? false,
                   Address                    ?? IPv4Address.Any,
                   TCPPort                    ?? DefaultTCPPort,
                   ClientAuthentication       ?? DefaultClientAuthentication,
                   CheckCertificateRevocation ?? false,
                   SSH                        ?? false
               );

        #endregion

        #region ToJSON()

        /// <summary>
        /// The section as it is written to the file: what it says, and nothing
        /// it was not told.
        /// </summary>
        public JObject ToJSON()
        {

            var json = new JObject();

            if (Enabled.HasValue)                     json.Add("enabled",                     Enabled.Value);
            if (Address is not null)                  json.Add("address",                     Address.ToString());
            if (TCPPort.HasValue)                     json.Add("port",                        TCPPort.Value.ToUInt16());
            if (ClientAuthentication is not null)     json.Add("clientAuthentication",        new JArray(ClientAuthentication.Select(authentication => authentication.ToText())));
            if (CheckCertificateRevocation.HasValue)  json.Add("checkCertificateRevocation",  CheckCertificateRevocation.Value);
            if (SSH.HasValue)                         json.Add(SSHFieldName,                  new JObject(new JProperty("enabled", SSH.Value)));

            return json;

        }

        #endregion

        #region (override) ToString()

        /// <inheritdoc/>
        public override String ToString()

            => !IsEnabled
                   ? "WebSocket server off"
                   : $"WebSocket server on {Address?.ToString() ?? "every interface"}" +
                     (TCPPort.HasValue ? $":{TCPPort}"           : "") +
                     (TakesSSH         ? ", over SSH as well"    : "");

        #endregion

    }

}
