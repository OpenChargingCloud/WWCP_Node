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

using org.GraphDefined.Vanaheimr.Hermod.DNS;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Configuration
{

    /// <summary>
    /// How a name server is asked over an OCPP connection of this node: the
    /// "ocpp" object of an entry of "dns.servers" with "transport": "OCPP"
    /// (white paper "DNS over OCPP", section 7.6).
    /// </summary>
    /// <remarks>
    /// <para>
    /// The node itself knows nothing of OCPP: to its DNS client such a server is
    /// one of <see cref="DNSTransport.Delegated"/>, whose queries go, in batches,
    /// to whatever the protocol of the connection makes of them - see
    /// <see cref="ConnectingProtocol.ResolveDNSAsync"/>.
    /// </para>
    /// <para>
    /// The connection is held to what it is held to, and the name server with
    /// it: nothing of a certificate or of SSH applies.
    /// </para>
    /// </remarks>
    /// <param name="Connection">The id of the connection on the Connections page, or "CentralSystem" for the one to the central system.</param>
    /// <param name="TimeoutSeconds">The timeout of its requests, 1 to 30 seconds, or null for 10.</param>
    public sealed record DNSOverOCPP(String  Connection,
                                     Byte?   TimeoutSeconds   = null)
    {

        #region Data

        /// <summary>
        /// The word of the file for the transport.
        /// </summary>
        public const String  Transport               = "OCPP";

        /// <summary>
        /// The key of the "ocpp" object in an entry of "dns.servers".
        /// </summary>
        public const String  Key                     = "ocpp";

        /// <summary>
        /// The connection to the central system, the one there is in OCPP 1.6.
        /// </summary>
        public const String  CentralSystem           = "CentralSystem";

        /// <summary>
        /// The timeout of a request where the entry says none, in seconds.
        /// </summary>
        public const Byte    DefaultTimeoutSeconds   = 10;

        /// <summary>
        /// The prefix of the name the DNS client knows such a server by.
        /// </summary>
        public const String  NamePrefix              = "ocpp:";

        #endregion

        #region Properties

        /// <summary>
        /// The timeout of its requests.
        /// </summary>
        public TimeSpan Timeout
            => TimeSpan.FromSeconds(TimeoutSeconds ?? DefaultTimeoutSeconds);

        /// <summary>
        /// The name the DNS client knows this server by: one per connection.
        /// </summary>
        public String   Name
            => NamePrefix + Connection;

        #endregion


        #region (static) IsTransport(Text)

        /// <summary>
        /// Whether the transport of an entry says OCPP.
        /// </summary>
        public static Boolean IsTransport(String? Text)

            => String.Equals(Text?.Trim(), Transport, StringComparison.OrdinalIgnoreCase);

        #endregion

        #region (static) TryParse(JSON, Path, out OverOCPP, out Error)

        /// <summary>
        /// The "ocpp" object of an entry, or the sentence that says what is wrong
        /// with it.
        /// </summary>
        /// <param name="JSON">The "ocpp" object.</param>
        /// <param name="Path">Where it is, to say which one is wrong.</param>
        public static Boolean TryParse(JToken?                                JSON,
                                       String                                 Path,
                                       [NotNullWhen(true)]  out DNSOverOCPP?  OverOCPP,
                                       [NotNullWhen(false)] out String?       Error)
        {

            OverOCPP = null;

            if (JSON is not JObject json)
            {
                Error = $"'{Path}' must name the OCPP connection to ask over: {{ \"connection\": \"<id>\" }}.";
                return false;
            }

            if (!ConfigurationReader.TryReadString(json, "connection", Path, 64, out var connection, out Error))
                return false;

            if (String.IsNullOrWhiteSpace(connection))
            {
                Error = $"'{Path}.connection' must name the OCPP connection to ask over, by its id on the Connections page.";
                return false;
            }

            if (!ConfigurationReader.TryReadByte(json, "timeoutSeconds", Path, out var timeout, out Error))
                return false;

            if (timeout is < 1 or > 30)
            {
                Error = $"'{Path}.timeoutSeconds' must be between 1 and 30.";
                return false;
            }

            OverOCPP = new DNSOverOCPP(connection.Trim(), timeout);
            return true;

        }

        #endregion

        #region ToJSON()

        /// <summary>
        /// The "ocpp" object of the entry.
        /// </summary>
        public JObject ToJSON()
        {

            var json = new JObject(new JProperty("connection", Connection));

            if (TimeoutSeconds.HasValue)
                json.Add("timeoutSeconds", TimeoutSeconds.Value);

            return json;

        }

        #endregion

        #region ServerConfig(Send = null, QueryTimeout = null)

        /// <summary>
        /// The name server as the DNS client knows it: one of
        /// <see cref="DNSTransport.Delegated"/>, by its <see cref="Name"/>.
        /// </summary>
        /// <param name="Send">How its batches are sent; null for one that is only compared, never asked.</param>
        /// <param name="QueryTimeout">How long one query to it may take.</param>
        /// <param name="DSO">The DSO session over its connection, which carries its subscriptions (white paper "DNS Push for OCPP", section 4.3); null for none.</param>
        public DNSServerConfig ServerConfig(DNSBatchSender?   Send          = null,
                                            TimeSpan?         QueryTimeout  = null,
                                            DNSDelegatedDSO?  DSO           = null)

            => DNSServerConfig.Delegated(
                   Name,
                   Send ?? Unbound,
                   QueryTimeout,
                   DSO: DSO
               );

        /// <summary>
        /// A sender of a server read from the file, which the node binds to its
        /// connection before anybody asks it.
        /// </summary>
        private static Task<IReadOnlyList<Byte[]>> Unbound(IReadOnlyList<Byte[]>  Queries,
                                                           TimeSpan               Timeout,
                                                           Object?                Context,
                                                           CancellationToken      CancellationToken)

            => throw new InvalidOperationException("A name server over OCPP is asked through the connection the node binds it to.");

        #endregion

    }

}
