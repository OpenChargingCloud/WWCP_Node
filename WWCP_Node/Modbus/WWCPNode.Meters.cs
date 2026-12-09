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
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod.SunSpecModbusTLS.Common;

using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.Modbus;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// Whom a node is to the meters it reads, and whom it believes them to be -
    /// the same for the meter of an EVSE at a charging station as for a meter
    /// at a Local Controller (white paper "Secure Modbus", section 9.7).
    /// </summary>
    /// <remarks>
    /// <para>
    /// Whom a node is to a meter is a TLS identity of its certificate store
    /// whose certificate carries a SunSpec role: a meter decides what a peer may
    /// do by that role, so a node reads with one and writes with another. The
    /// one to read with, where none is configured, is the identity with the
    /// least role that may read - ReadOnlySunSpec, where there is one; the one
    /// to write with is never guessed.
    /// </para>
    /// <para>
    /// Whom a node believes a meter to be is judged as every server it connects
    /// to is judged, for the service "meter": issued for the host it is reached
    /// at, chained to a root this machine trusts or a TLS root of the store for
    /// "meter", and held to what its configuration says - learning a pin the
    /// first time it is believed, where it says so.
    /// </para>
    /// </remarks>
    public partial class WWCPNode
    {

        #region MeterIdentityFor(Configured, Operation, Meter)

        /// <summary>
        /// Whom this node is to a meter for a read or a write, right now: the
        /// identity configured for it, or, to read, the least that may - or why
        /// it is nobody.
        /// </summary>
        /// <remarks>
        /// Read anew for every connection, with its private key and the CAs its
        /// file holds beside it; whoever asks disposes of it.
        /// </remarks>
        /// <param name="Configured">The id of the identity configured for the operation, or null.</param>
        /// <param name="Operation">A read or a write.</param>
        /// <param name="Meter">The meter as a sentence names it: "the meter of EVSE 1".</param>
        public IdentityChoice MeterIdentityFor(String?          Configured,
                                               ModbusOperation  Operation,
                                               String           Meter)
        {

            var what = Operation == ModbusOperation.Read ? "read" : "write";

            if (Configured is null)
            {

                if (Operation == ModbusOperation.Write)
                    return new IdentityChoice(null, $"No TLS identity is configured to write to {Meter}, so nothing is written to it. The Meters page says which one may.");

                return LeastIdentityThatMayRead() is MeterIdentity least
                           ? new IdentityChoice(least, null)
                           : new IdentityChoice(null, $"There is no TLS identity in this {Kind.Name}'s certificate store whose certificate carries a SunSpec role, so there is nothing to show the meter. " +
                                                      "Import one, with the role the meter lets read - ReadOnlySunSpec is enough.");

            }

            if (Certificates.Get(Configured) is not CertificateEntry entry || entry.Kind != CertificateKind.TLSIdentity)
                return new IdentityChoice(null, $"The TLS identity '{Configured}' configured to {what} {Meter} is not in the certificate store.");

            if (!entry.IsUsable)
                return new IdentityChoice(null, $"The TLS identity '{entry.Label}' configured to {what} {Meter} is switched off or not valid now.");

            return TryLoadMeterIdentity(entry, out var identity)
                       ? new IdentityChoice(identity, null)
                       : new IdentityChoice(null, $"The TLS identity '{entry.Label}' configured to {what} {Meter} carries no SunSpec role a meter knows, or has no private key.");

        }

        #endregion

        #region LeastIdentityThatMayRead()

        /// <summary>
        /// The TLS identity of the store that carries the least SunSpec role,
        /// or null where none does.
        /// </summary>
        public MeterIdentity? LeastIdentityThatMayRead()
        {

            MeterIdentity? best = null;

            foreach (var entry in Certificates.UsableByKind(CertificateKind.TLSIdentity))
            {

                if (!TryLoadMeterIdentity(entry, out var identity))
                    continue;

                if (best is null || RankOf(identity.Role) < RankOf(best.Role))
                {
                    best?.Dispose();
                    best = identity;
                }
                else
                    identity.Dispose();

            }

            return best;

        }

        /// <summary>
        /// The least that may read first - SunSpec lists them that way: a node
        /// that reads a meter has no business holding the role that may reset
        /// its counters.
        /// </summary>
        private static Int32 RankOf(String Role)

            => Array.IndexOf([.. SunSpecRoles.AllMandatory], Role) is Int32 rank and >= 0
                   ? rank
                   : Int32.MaxValue;

        #endregion

        #region TryLoadMeterIdentity(Entry, out Identity, AnyRole = false)

        /// <summary>
        /// One TLS identity of the store, where its certificate carries a
        /// SunSpec role a meter knows - or any, where asked - and its file has
        /// the private key.
        /// </summary>
        public Boolean TryLoadMeterIdentity(CertificateEntry                         Entry,
                                            [NotNullWhen(true)] out MeterIdentity?   Identity,
                                            Boolean                                  AnyRole   = false)
        {

            Identity = null;

            X509Certificate2Collection collection;

            try
            {
                // On Windows into a key store of the user's for as long as it is
                // held: SChannel will not show a certificate whose key is in no
                // store, and a key read from a file is in none.
                collection = X509CertificateLoader.LoadPkcs12CollectionFromFile(
                                 Certificates.FullPath(Entry),
                                 null,
                                 OperatingSystem.IsWindows()
                                     ? X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.Exportable
                                     : X509KeyStorageFlags.EphemeralKeySet
                             );
            }
            catch
            {
                return false;
            }

            var leaf = collection.FirstOrDefault(certificate => certificate.HasPrivateKey);
            var role = leaf is null ? null : RoleExtractor.TryExtractRole(leaf);

            if (leaf is null || (!AnyRole && !SunSpecRoles.IsMandatoryRole(role)))
            {
                foreach (var certificate in collection)
                    certificate.Dispose();
                return false;
            }

            Identity = new MeterIdentity(
                           leaf,
                           [.. collection.Where(certificate => !ReferenceEquals(certificate, leaf))],
                           role ?? "",
                           Entry.Label,
                           Entry.Id
                       );

            return true;

        }

        #endregion

        #region MeterIdentitiesJSON()

        /// <summary>
        /// The TLS identities of the store a meter can be shown, with the role
        /// each carries - what a page offers to read and to write with.
        /// </summary>
        public JArray MeterIdentitiesJSON()
        {

            var identities = new JArray();

            foreach (var entry in Certificates.ByKind(CertificateKind.TLSIdentity))
            {

                String? role = null;

                if (Certificates.TryLoad(entry, out var certificate, out _))
                    using (certificate)
                        role = RoleExtractor.TryExtractRole(certificate);

                if (!SunSpecRoles.IsMandatoryRole(role))
                    continue;

                identities.Add(new JObject(
                                   new JProperty("id",        entry.Id),
                                   new JProperty("label",     entry.Label),
                                   new JProperty("role",      role),
                                   new JProperty("subject",   entry.Subject),
                                   new JProperty("notAfter",  entry.NotAfter.ToString("o")),
                                   new JProperty("usable",    entry.IsUsable)
                               ));

            }

            return identities;

        }

        #endregion

        #region JudgeMeter(Endpoint, Pins, Certificate, Chain, PolicyErrors, Learn = null)

        /// <summary>
        /// Whether to go ahead with the certificate a meter showed, as this node
        /// judges every server it connects to - with what the meter's
        /// configuration holds it to, and learns.
        /// </summary>
        /// <param name="Endpoint">Where the meter is read.</param>
        /// <param name="Pins">What its configuration holds it to; null for nothing.</param>
        /// <param name="Certificate">What it showed.</param>
        /// <param name="Chain">The chain the handshake built.</param>
        /// <param name="PolicyErrors">What the handshake found wrong.</param>
        /// <param name="Learn">Hold the meter to what it was first believed with, where its configuration says to learn: whether it is held to it now.</param>
        public MeterJudgement JudgeMeter(MeterEndpoint                            Endpoint,
                                         ServerPins?                              Pins,
                                         X509Certificate2?                        Certificate,
                                         X509Chain?                               Chain,
                                         SslPolicyErrors                          PolicyErrors,
                                         Func<TrustOnFirstUse, String, Boolean>?  Learn   = null)
        {

            // What it showed, to judge it again without a connection where a
            // root is to be taken away (white paper "Secure Modbus", 9.2).
            KeepWhatAMeterShowed(Endpoint.Server, Certificate, Chain, PolicyErrors);

            var judgement = JudgeServer(CertificateUsages.Meter,
                                        Endpoint.Server,
                                        Pins,
                                        Certificate,
                                        Chain,
                                        PolicyErrors,
                                        Evidence:  true,
                                        Learn:     Learn);

            // Every step that refused it, and not only the last: "refused, as
            // its configuration says" says nothing without what it was held to
            // and what it showed.
            var refusals = judgement.Steps.Where (step => step.Level == "error").
                                           Select(step => step.Text).
                                           ToArray();

            return new MeterJudgement(
                       judgement.Accepted,
                       judgement.Outcome,
                       refusals.Length > 0 ? String.Join(" ", refusals) : null
                   );

        }

        #endregion

    }

}
