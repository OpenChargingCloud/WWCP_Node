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
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

using cloud.charging.open.protocols.WWCP.Node.Configuration;

using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.Connections;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// The server of a wss:// connection that is checked by its CA: judged as
    /// this station judges every server it connects to - a time server, a name
    /// server, a meter - and held to what its connection says, under the same
    /// names.
    /// </summary>
    /// <remarks>
    /// Is the certificate issued for the server's name? Does its chain end at a
    /// root this machine trusts - or at a TLS root of this station's own store
    /// kept for "ocpp" ("meter" for a connection to an energy meter, see
    /// <see cref="CertificateUsageOf"/>), or at one of the group of roots the
    /// connection names?
    /// And is it a certificate, and a root, the connection holds it to, by
    /// fingerprint or by the pin of its key? See
    /// <see cref="WWCPNode.JudgeServer"/> and <see cref="ServerPins"/>.
    ///
    /// The other way a wss:// connection knows its server - by the key pin of
    /// its key and nothing else - is in WWCPNode.KeyPins.cs, and a
    /// connection goes one way or the other, never both.
    /// </remarks>
    public partial class WWCPNode
    {

        #region Data

        /// <summary>
        /// What a TLS root of the certificate store is kept for where it may
        /// vouch for the servers of the OCPP connections, and for nothing else.
        /// </summary>
        public const String  OCPPCertificateUsage  = ConnectionEntry.PinsService;

        #endregion


        #region (private) JudgedAsAServer(ConnectionId, ConnectedURL)

        /// <summary>
        /// What the WebSocket client of a wss:// connection checked by its CA
        /// asks at every TLS handshake: the node's judgement of the certificate
        /// its server showed, with what the connection holds it to at that
        /// moment.
        /// </summary>
        /// <param name="ConnectionId">The connection.</param>
        /// <param name="ConnectedURL">Where it went when it was connected to: what is learned on first use is written down for this one, and not for wherever it was changed to since.</param>
        protected RemoteTLSServerCertificateValidationHandler<IWebSocketClient> JudgedAsAServer(String  ConnectionId,
                                                                                               URL     ConnectedURL)

            => (sender, certificate, chain, client, policyErrors) => {

                   var judgement = JudgeConnection(ConnectionId, ConnectedURL, certificate, chain, policyErrors);

                   return judgement.Accepted
                              ? TLSValidationResult.Success()
                              : TLSValidationResult.Failed(WhyRefused(judgement));

               };

        #endregion

        #region (internal) JudgeConnection(ConnectionId, ConnectedURL, Certificate, Chain, PolicyErrors)

        /// <summary>
        /// Whether to go ahead with the certificate the server of a wss://
        /// connection showed.
        /// </summary>
        public ServerJudgement JudgeConnection(String             ConnectionId,
                                                 URL                ConnectedURL,
                                                 X509Certificate2?  Certificate,
                                                 X509Chain?         Chain,
                                                 SslPolicyErrors    PolicyErrors)
        {

            // As it is written down now, so that a pin taken away or a root
            // learned since it was connected to counts from this handshake on. Not
            // where it goes elsewhere by now: that one is connected to anew, and
            // this client is on its way out.
            var now    = Connections.CopyOf(ConnectionId);
            var pins   = now is not null && now.URL == ConnectedURL && !now.IsKeyPinned
                             ? now.Pins
                             : null;

            // A meter is believed as a meter, whichever way it is read - and
            // what is news about it is evidence, as it is over Modbus/TLS: the
            // meter of an EVSE is what a charge is billed by.
            var usage  = CertificateUsageOf(now);

            // What it showed, to judge it again without a connection where a
            // root is to be taken away - see WWCPNode.MeterRoots.cs.
            if (usage == CertificateUsages.Meter)
                KeepWhatAMeterShowed(ConnectedURL.Host.ToString(), Certificate, Chain, PolicyErrors);

            ServerJudgement Judge()

                => JudgeServer(usage,
                               ConnectedURL.Host.ToString(),
                               pins,
                               Certificate,
                               Chain,
                               PolicyErrors,
                               Evidence:  usage == CertificateUsages.Meter,
                               Learn:     (what, fingerprint) => Connections.TryLearnPin(ConnectionId, ConnectedURL, what, fingerprint));

            var judgement = Judge();

            // How it was believed, to let go of it once its root no longer
            // vouches for it - see WWCPNode.ConnectionRoots.cs. A root that went
            // while it was judged is asked about again.
            if (usage != CertificateUsages.Meter &&
                judgement.Accepted               &&
                Certificate is not null          &&
                !KeepHowItWasBelieved(ConnectionId, judgement, ShownCertificate.Of(Certificate, Chain, PolicyErrors), pins))
            {

                judgement = Judge();

                if (judgement.Accepted)
                    KeepHowItWasBelieved(ConnectionId, judgement, ShownCertificate.Of(Certificate, Chain, PolicyErrors), pins);

            }

            return judgement;

        }

        #endregion

        #region (private static) WhyRefused(Judgement)

        /// <summary>
        /// Every step that refused it, and not only the last: "refused, as its
        /// configuration says" says nothing without what it was held to and
        /// what it showed.
        /// </summary>
        protected static String WhyRefused(ServerJudgement Judgement)
        {

            var refusals = Judgement.Steps.Where (step => step.Level == "error").
                                           Select(step => step.Text).
                                           ToArray();

            return refusals.Length > 0
                       ? String.Join(" ", refusals)
                       : $"The certificate was not accepted: {Judgement.Outcome}.";

        }

        #endregion

        #region (internal) TryTakeSignedServerCAKeyPins(Connection, Pins, Version, Signer, out Error)

        /// <summary>
        /// Take the key pins of a signed pin set as the roots the chain of the
        /// server of a wss:// connection may end at, once a signer this station
        /// believes was found to have signed them: what a variable beside
        /// ServerKeyPins hands over.
        /// </summary>
        /// <remarks>
        /// Only with a higher version than the one the connection holds. The
        /// pins are those of keys - the SHA-256 over the SubjectPublicKeyInfo
        /// of a CA - and replace every root the connection was held to. They
        /// narrow what the CA check believes: the chain still has to end at a
        /// root this station trusts, and a root of the operator's own comes in
        /// through the certificate store, not through a pin. The connection is
        /// connected to again, so that a server whose chain ends elsewhere is not
        /// kept.
        /// </remarks>
        /// <param name="Connection">The connection, by its identification.</param>
        /// <param name="Pins">The key pins of the pin set, separated by commas.</param>
        /// <param name="Version">The version of the pin set.</param>
        /// <param name="Signer">Who signed it, for the log.</param>
        /// <param name="Error">Why the pins were not taken.</param>
        public Boolean TryTakeSignedServerCAKeyPins(String                           Connection,
                                                      String                           Pins,
                                                      UInt64                           Version,
                                                      String                           Signer,
                                                      [NotNullWhen(false)] out String? Error)
        {

            if (!Connections.TryTakeSignedServerCAKeyPins(Connection, Pins, Version, out Error))
                return false;

            if (Connections.CopyOf(Connection) is ConnectionEntry entry)
            {

                Log.Notice($"'{entry.Description.FirstText()}': the signed pin set of version {Version}, signed by '{Signer}', holds its server to the root " +
                           $"{String.Join(" or ", entry.Pins?.Roots ?? [])}.", TagsOf(entry, "connections", "pins", "security"));

                KeyPinSecurityEvent(entry, "ReconfigurationOfSecurityParameters",
                                    $"Root pins of endpoint '{entry.Id}' ({entry.URL}) set by a signed pin set of version {Version}");

            }

            return true;

        }

        #endregion

    }

}
