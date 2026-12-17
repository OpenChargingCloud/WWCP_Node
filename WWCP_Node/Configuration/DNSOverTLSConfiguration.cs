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

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Configuration
{

    /// <summary>
    /// Whether a client that connects to the DNS over TLS service of a node has
    /// to show a certificate of its own.
    /// </summary>
    public enum DNSOverTLSClientCertificate
    {

        /// <summary>
        /// Every client shows one, and is the login it names - or is turned away.
        /// </summary>
        Required,

        /// <summary>
        /// A client without one is let in to resolve names, and to nothing else:
        /// it subscribes to none.
        /// </summary>
        Optional

    }


    /// <summary>
    /// "dns.tls": whether this node serves DNS over TLS (RFC 7858) to the nodes
    /// below it - a local controller to its stations -, on which port, and who
    /// may connect (white paper "DNS Push for OCPP", section 7.5, decisions Q10
    /// to Q12).
    /// </summary>
    /// <remarks>
    /// <para>
    /// Off where absent. On, the node passes the names it is asked on to its own
    /// name servers, as "ssh.dns" does: it answers none itself, never
    /// authoritatively, the AD bit clear.
    /// </para>
    /// <para>
    /// A client certificate names the login as at the node's WebSocket port - by
    /// a key pin listed for a login, or by a certificate that leads to a chain
    /// the node accepts for its logins -, and the login's group has to give it
    /// "dns@open.charging.cloud", the right of "ssh.dns". Where "clientCertificate"
    /// is "optional", a client without one resolves names and subscribes to none.
    /// </para>
    /// <para>
    /// The certificate the service shows is a TLS server identity of the node
    /// chosen for the listener "dns-tls", as for HTTPS.
    /// </para>
    /// </remarks>
    /// <param name="Enabled">Whether it is served at all.</param>
    /// <param name="Port">The TCP port, 853 where null.</param>
    /// <param name="ClientCertificate">Whether a client has to show a certificate; required where null.</param>
    public sealed record DNSOverTLSConfiguration(Boolean?                      Enabled            = null,
                                                 IPPort?                       Port               = null,
                                                 DNSOverTLSClientCertificate?  ClientCertificate  = null)
    {

        #region Data

        /// <summary>
        /// The key of this part of the "dns" section.
        /// </summary>
        public const String  Key                    = "tls";

        /// <summary>
        /// Where it stands in the configuration file.
        /// </summary>
        public const String  Path                   = $"{DNSConfiguration.SectionName}.{Key}";

        /// <summary>
        /// The port of DNS over TLS (RFC 7858, section 3.1).
        /// </summary>
        public static readonly IPPort  DefaultPort  = IPPort.Parse(853);

        /// <summary>
        /// How "clientCertificate" is written: "required" or "optional".
        /// </summary>
        public static readonly IReadOnlyList<String>  ClientCertificateNames  = [ "required", "optional" ];

        #endregion

        #region Properties

        /// <summary>
        /// Whether it is served.
        /// </summary>
        public Boolean                      IsEnabled
            => Enabled ?? false;

        /// <summary>
        /// The port it is served on.
        /// </summary>
        public IPPort                       PortInEffect
            => Port ?? DefaultPort;

        /// <summary>
        /// Whether a client has to show a certificate.
        /// </summary>
        public DNSOverTLSClientCertificate  ClientCertificateInEffect
            => ClientCertificate ?? DNSOverTLSClientCertificate.Required;

        #endregion


        #region (static) ClientCertificateName(ClientCertificate)

        /// <summary>
        /// How the given requirement is written.
        /// </summary>
        public static String ClientCertificateName(DNSOverTLSClientCertificate ClientCertificate)

            => ClientCertificate == DNSOverTLSClientCertificate.Optional
                   ? "optional"
                   : "required";

        #endregion

        #region (static) TryParse(JSON, out Configuration, out Error)

        /// <summary>
        /// "dns.tls", or the one sentence that says what is wrong with it.
        /// </summary>
        public static Boolean TryParse(JToken                                              JSON,
                                       [NotNullWhen(true)]  out DNSOverTLSConfiguration?   Configuration,
                                       [NotNullWhen(false)] out String?                    Error)
        {

            Configuration = null;

            if (JSON is not JObject json)
            {
                Error = $"'{Path}' must be an object: {{ \"enabled\": true, \"port\": 853, \"clientCertificate\": \"required\" }}.";
                return false;
            }

            if (!ConfigurationReader.TryReadBoolean(json, "enabled",            Path,      out var enabled, out Error) ||
                !ConfigurationReader.TryReadPort   (json, "port",               Path,      out var port,    out Error) ||
                !ConfigurationReader.TryReadString (json, "clientCertificate",  Path, 16,  out var text,    out Error))
            {
                return false;
            }

            DNSOverTLSClientCertificate? clientCertificate = null;

            if (text is not null)
            {

                clientCertificate = text switch {
                                        "required"  => DNSOverTLSClientCertificate.Required,
                                        "optional"  => DNSOverTLSClientCertificate.Optional,
                                        _           => null
                                    };

                if (clientCertificate is null)
                {
                    Error = $"'{Path}.clientCertificate' is \"required\" or \"optional\", not \"{text}\".";
                    return false;
                }

            }

            Configuration = new DNSOverTLSConfiguration(enabled, port, clientCertificate);
            Error         = null;
            return true;

        }

        #endregion

        #region ToJSON()

        /// <summary>
        /// "dns.tls", as the file writes it: what it was not told is not written.
        /// </summary>
        public JObject ToJSON()
        {

            var json = new JObject();

            if (Enabled.          HasValue)  json.Add("enabled",            Enabled.Value);
            if (Port.             HasValue)  json.Add("port",               Port.Value.ToUInt16());
            if (ClientCertificate.HasValue)  json.Add("clientCertificate",  ClientCertificateName(ClientCertificate.Value));

            return json;

        }

        #endregion

    }

}
