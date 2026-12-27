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

using System.Collections.Concurrent;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.SecureShell;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// The SSHFP records of the servers this node's SSH clients dial: looked
    /// up before a connection is made, and judged by the level the client
    /// asks for (white paper "SSH Host Key Fingerprints in the DNS").
    /// </summary>
    public partial class WWCPNode
    {

        #region Properties

        /// <summary>
        /// The trust anchors SSHFP answers are validated from at the level
        /// DNSSEC; null for the IANA root's (KSK-2017 and KSK-2024).
        /// </summary>
        /// <remarks>
        /// For a private zone signed under an anchor of its own, and for
        /// tests, which sign a zone of their own.
        /// </remarks>
        public IEnumerable<DS>?  SSHFPTrustAnchors    { get; set; }

        #endregion


        #region LookUpSSHFPAsync(Host, Level, NotThrough = null, CancellationToken = default)

        /// <summary>
        /// Look up the SSHFP records of a host through this node's name
        /// servers, and say at which level the answer counts.
        /// </summary>
        /// <remarks>
        /// <para>
        /// The name servers are asked one by one, in their order, each on its
        /// own and without a cache - as QueryDNS asks one - until one of them
        /// gives a valid answer; that answer is what counts, records or none.
        /// At the levels Resolver and DNSSEC the query asks for signatures,
        /// whatever the node's dnssecOK says.
        /// </para>
        /// <para>
        /// An address has no SSHFP records, and a name under ".local" is never
        /// looked up: Multicast DNS cannot be signed.
        /// </para>
        /// <para>
        /// The SSHFP records of a name server over SSH are asked through the
        /// other name servers (<paramref name="NotThrough"/>): its own answer
        /// about its own key would prove nothing.
        /// </para>
        /// <para>
        /// At Resolver, the AD bit of a name server counts only where this
        /// node was told what to hold that server to, and it held: see
        /// <see cref="WhyItsADBitDoesNotCount"/>.
        /// </para>
        /// </remarks>
        /// <param name="Host">The name the client dials.</param>
        /// <param name="Level">The level the client asks for; nothing is looked up at Off.</param>
        /// <param name="NotThrough">A name server not to ask: the one whose own key is looked up.</param>
        /// <param name="CancellationToken">An optional token to cancel the lookup.</param>
        public async Task<SSHFPAnswer> LookUpSSHFPAsync(String             Host,
                                                        SSHFPLevel         Level,
                                                        DNSServerConfig?   NotThrough          = null,
                                                        CancellationToken  CancellationToken   = default)
        {

            var host = Host.Trim().TrimEnd('.');

            if (Level == SSHFPLevel.Off)
                return SSHFPAnswer.None(host, "no SSHFP records are looked up");

            if (System.Net.IPAddress.TryParse(host.Trim('[', ']'), out _))
                return SSHFPAnswer.None(host, $"{host} is an address, which has no SSHFP records");

            if (host.Equals("local", StringComparison.OrdinalIgnoreCase) ||
                host.EndsWith(".local", StringComparison.OrdinalIgnoreCase))
                return SSHFPAnswer.None(host, $"{host} is a name of Multicast DNS, which cannot be signed");

            if (!SSHFPRules.HasRecords(host))
                return SSHFPAnswer.None(host, $"{host} is a name of this machine, which no name server answers for");

            if (!DomainName.TryParse(host, out var domainName, out _) || domainName is null)
                return SSHFPAnswer.None(host, $"'{host}' is no name to look up");

            var servers = dnsClient.DNSServers.
                              Where(server => NotThrough is null || !server.Equals(NotThrough)).
                              ToArray();

            if (servers.Length == 0)
                return SSHFPAnswer.None(host,
                                        NotThrough is null
                                            ? "this node has no name server to ask"
                                            : "this node has no other name server to ask than the one whose key is looked up");

            var why = new List<String>();

            foreach (var server in servers)
            {

                CancellationToken.ThrowIfCancellationRequested();

                await using var client = ClientFor(server);

                if (Level >= SSHFPLevel.Resolver)
                    client.DnssecOK = true;

                // What the certificate of the server is believed by, at the
                // handshakes of this very lookup: whether its AD bit counts.
                var handshakes = new ConcurrentQueue<ServerJudgement>();

                if (Level == SSHFPLevel.Resolver &&
                    client.RemoteCertificateValidator == NameServerValidator)
                {
                    client.RemoteCertificateValidator = (asked, certificate, chain, policyErrors) => {

                                                            var judgement = JudgeNameServer(asked, certificate, chain, policyErrors);

                                                            handshakes.Enqueue(judgement);

                                                            return ResultOf(asked, judgement);

                                                        };
                }

                DNSInfo response;

                try
                {

                    response = await client.Query(
                                         domainName,
                                         [ DNSResourceRecordTypes.SSHFP ],
                                         CancellationToken: CancellationToken
                                     ).ConfigureAwait(false);

                }
                catch (OperationCanceledException) when (CancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception e)
                {
                    why.Add($"{TextOf(server)}: {e.Message}");
                    continue;
                }

                if (!response.IsValid || response.IsTimeout ||
                    (response.ResponseCode != DNSResponseCodes.NoError && response.ResponseCode != DNSResponseCodes.NameError))
                {
                    why.Add($"{TextOf(server)}: " + (response.IsTimeout ? "no answer in time" : $"answered {response.ResponseCode}"));
                    continue;
                }

                var adBitDoesNotCount = Level == SSHFPLevel.Resolver
                                            ? WhyItsADBitDoesNotCount(server, handshakes)
                                            : null;

                return await Judged(host, domainName, Level, server, client, response, adBitDoesNotCount, CancellationToken).ConfigureAwait(false);

            }

            return SSHFPAnswer.None(host, "no name server gave an answer: " + String.Join("; ", why));

        }

        #endregion

        #region (private) Judged(Host, DomainName, Level, Server, Client, Response, ADBitDoesNotCount, CancellationToken)

        private async Task<SSHFPAnswer> Judged(String             Host,
                                               DomainName         DomainName,
                                               SSHFPLevel         Level,
                                               DNSServerConfig    Server,
                                               DNSClient          Client,
                                               DNSInfo            Response,
                                               String?            ADBitDoesNotCount,
                                               CancellationToken  CancellationToken)
        {

            var answeredBy    = TextOf(Server);
            var fingerprints  = SSHFPAnswer.FingerprintsOf(Response.Answers);

            if (fingerprints.Count == 0)
                return SSHFPAnswer.None(Host,
                                        Response.Answers.OfType<SSHFP>().Any()
                                            ? $"{answeredBy} has SHA-1 SSHFP records only for {Host}, which are not taken"
                                            : $"{answeredBy} has no SSHFP records for {Host}",
                                        answeredBy);

            // At Any, an answer counts as it is: nothing to validate.
            if (Level == SSHFPLevel.Any)
                return new (Host, fingerprints, SSHFPLevel.Any, answeredBy, false,
                            $"{answeredBy} names {fingerprints.Count} SHA-256 SSHFP record(s) for {Host}, taken unvalidated");

            DNSSECValidationResult validation;

            try
            {

                var validator = SSHFPTrustAnchors is IEnumerable<DS> anchors
                                    ? new DNSSECValidator(Client, anchors)
                                    : DNSSECValidator.WithRootTrustAnchor(Client);

                validation = await validator.ValidateAsync(
                                       Response,
                                       (DomainName, DNSResourceRecordTypes.SSHFP),
                                       TimeProvider.GetUtcNow(),
                                       CancellationToken
                                   ).ConfigureAwait(false);

            }
            catch (OperationCanceledException) when (CancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception e)
            {
                validation = DNSSECValidationResult.Indeterminate;
                answeredBy = $"{answeredBy} (validation failed: {e.Message})";
            }

            if (validation == DNSSECValidationResult.Secure)
                return new (Host, fingerprints, SSHFPLevel.DNSSEC, answeredBy, false,
                            $"{answeredBy} names {fingerprints.Count} SHA-256 SSHFP record(s) for {Host}, validated by this node");

            // Bogus only where the records carry signatures and those fail: an
            // unsigned answer whose zone this node cannot prove insecure - a
            // private zone, a name server that answers for nothing above it -
            // is unvalidated, not forged, and is said so in the log instead of
            // as an attack (section 3).
            var signed = Response.Answers.OfType<RRSIG>().Any(signature => signature.TypeCovered == DNSResourceRecordTypes.SSHFP);

            if (validation == DNSSECValidationResult.Bogus && signed)
                return SSHFPAnswer.None(Host, $"the SSHFP records {answeredBy} gave for {Host} carry signatures that fail (Bogus)", answeredBy, Bogus: true);

            if (Level == SSHFPLevel.Resolver && Response.AuthenticData && ADBitDoesNotCount is null)
                return new (Host, fingerprints, SSHFPLevel.Resolver, answeredBy, false,
                            $"{answeredBy} names {fingerprints.Count} SHA-256 SSHFP record(s) for {Host} with the AD bit, over {Server.Transport}");

            return new (Host, fingerprints, SSHFPLevel.Any, answeredBy, false,
                        $"{answeredBy} names {fingerprints.Count} SHA-256 SSHFP record(s) for {Host}, which this node could not validate ({validation})" +
                        (Level == SSHFPLevel.Resolver
                             ? Response.AuthenticData
                                   ? $", and its AD bit does not count: {ADBitDoesNotCount}"
                                   : ", and they carry no AD bit"
                             : ""));

        }

        #endregion

        #region WhyItsADBitDoesNotCount(Server, Handshakes)

        /// <summary>
        /// Why the AD bit of an answer the given name server just gave does not
        /// count at Resolver, or null where it does: where the server was
        /// reached over an authenticated transport, and is believed by a pin, a
        /// root CA or an SSH CA somebody configured for it on this node (white
        /// paper "SSH Host Key Fingerprints in the DNS", section 3).
        /// </summary>
        /// <remarks>
        /// <para>
        /// The AD bit is the word of the name server, and what it vouches for is
        /// pinned as the host key of another server. So it is not enough that
        /// the node uses the name server: a mismatch its entry records or
        /// accepts is used as well, and is whoever answered. Nor is a root this
        /// machine came with, which vouches for every name server there is; nor
        /// a host key adopted from SSHFP records, which another answer of the
        /// DNS vouched for.
        /// </para>
        /// <para>
        /// A certificate learned on trust on first use counts from the next
        /// handshake on, held to what was learned.
        /// </para>
        /// </remarks>
        /// <param name="Server">The name server that gave the answer.</param>
        /// <param name="Handshakes">What this node made of the certificates it showed for that answer.</param>
        public String? WhyItsADBitDoesNotCount(DNSServerConfig               Server,
                                               IEnumerable<ServerJudgement>  Handshakes)
        {

            if (!IsAuthenticatedTransport(Server.Transport))
                return $"it came over {Server.Transport}, which is no authenticated transport";

            if (Server.Transport == DNSTransport.SSH)
                return dnsSSHHeldTo.TryGetValue(Server, out var heldTo) && heldTo
                           ? null
                           : "the name server is not believed by a host key or an SSH CA configured for it";

            var judged = false;

            foreach (var judgement in Handshakes)
            {

                judged = true;

                if (judgement.Outcome != "accepted")
                    return $"the certificate of the name server is used without being believed ({judgement.Outcome})";

                var pins = judgement.HeldTo ?? ServerPins.None;

                if (!pins.IsPinned &&
                    judgement.AnchoredBy is null &&
                    !AnchorsFor(CertificateUsages.DNS, pins).
                         Any(anchor => String.Equals(anchor.Thumbprint, judgement.RootFingerprint, StringComparison.OrdinalIgnoreCase)))
                {
                    return $"the name server is believed by a root of this machine alone, and by no pin and no root CA of this {Kind.Name}";
                }

            }

            return judged
                       ? null
                       : $"this {Kind.Name} did not judge the certificate of the name server";

        }

        #endregion

        #region (static) IsAuthenticatedTransport(Transport)

        /// <summary>
        /// Whether the AD bit of a name server reached over this transport may
        /// count at all: TLS, HTTPS and SSH, where the node can hold the server
        /// to its certificate or host key - never UDP, TCP, plain HTTP or the
        /// JSON APIs (section 3). Whether it does is said by
        /// <see cref="WhyItsADBitDoesNotCount"/>.
        /// </summary>
        public static Boolean IsAuthenticatedTransport(DNSTransport Transport)

            => Transport is DNSTransport.TLS
                         or DNSTransport.HTTPS
                         or DNSTransport.HTTPS_Binary
                         or DNSTransport.HTTPS_GET
                         or DNSTransport.SSH;

        #endregion

        #region (private static) TextOf(Server)

        private static String TextOf(DNSServerConfig Server)

            => $"the name server {(Server.DomainName?.ToString() ?? Server.IPAddress?.ToString() ?? "?").TrimEnd('.')}:{Server.Port} ({Server.Transport})";

        #endregion

    }

}
