/*
 * Copyright (c) 2014-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using cloud.charging.open.protocols.WWCP.NetworkingNode;
using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.Connections;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// What a configuration of name resolution would resolve, asked without
    /// putting it into effect - see <see cref="WWCPNode.ResolveWithAsync"/>.
    /// </summary>
    /// <param name="Resolved">Every name asked, and whether it resolved to an address.</param>
    /// <param name="Judgements">What was made of the certificates of the name servers asked over TLS or HTTPS, in the order they were asked.</param>
    /// <param name="Error">Why the configuration could not be asked at all: the one sentence a save of it would have been refused with.</param>
    /// <param name="Unanswered">The names among them that did not resolve because no name server answered: they may resolve, only nobody said so. Not those a name server answered to have no address, those nobody was to be asked for, and those whose name servers were all refused for their certificates - those do not resolve.</param>
    public sealed record DNSPreflight(IReadOnlyDictionary<String, Boolean>  Resolved,
                                      IReadOnlyList<ServerJudgement>        Judgements,
                                      String?                               Error        = null,
                                      IReadOnlyCollection<String>?          Unanswered   = null)
    {

        /// <summary>
        /// Whether the given name resolved.
        /// </summary>
        /// <param name="Name">A name that was asked, in any case.</param>
        public Boolean Resolves(String Name)

            => Resolved.Any(name => String.Equals(name.Key, Name, StringComparison.OrdinalIgnoreCase) && name.Value);

        /// <summary>
        /// Whether no name server answered for the given name, so that nothing
        /// is known about it.
        /// </summary>
        /// <param name="Name">A name that was asked, in any case.</param>
        public Boolean GotNoAnswer(String Name)

            => Unanswered?.Contains(Name, StringComparer.OrdinalIgnoreCase) == true;

        /// <summary>
        /// Whether the given name resolved, or may resolve for all that is
        /// known: what must not be lost is not given up for a name server that
        /// was slow for a moment.
        /// </summary>
        /// <param name="Name">A name that was asked, in any case.</param>
        public Boolean MayResolve(String Name)

            => Resolves(Name) || GotNoAnswer(Name);

    }


    /// <summary>
    /// A dry run of a configuration of name resolution: whether names would
    /// resolve with it, before anybody puts it into effect.
    /// </summary>
    /// <remarks>
    /// For a change that could cut a node off from what it must reach - its
    /// back end, say - when nothing would show it before the next connection,
    /// days later.
    /// </remarks>
    public partial class WWCPNode
    {

        #region ResolveWithAsync(Section, Names, Within, CancellationToken = default, WithoutRoots = null, AnsweringOver = null)

        /// <summary>
        /// Resolve the given names as this node would with the given "dns"
        /// section saved, without saving it or putting any of it into effect.
        /// </summary>
        /// <remarks>
        /// <para>
        /// The section is read as <see cref="TryUpdateDNSConfiguration(JObject, out String?)"/>
        /// reads it: what it does not mention is as it is now, so an empty one
        /// asks the configuration in effect. A client of its own asks, without a
        /// cache, because an answer remembered from before says nothing about
        /// the servers that would be asked.
        /// </para>
        /// <para>
        /// A certificate is judged as at every handshake, against what the
        /// section holds its server to - but nothing about it is news: no line
        /// in the log, no pin learned on first use, nothing kept as the
        /// server's last judgement or as what it was believed with. A
        /// configuration that is not in effect has nothing to report.
        /// </para>
        /// <para>
        /// A server asked over SSH is asked by what the section holds it to,
        /// on a connection of this dry run's own - or on the one the node
        /// shares with an SSH peer, which stays. And such a server on a shared
        /// connection is not asked for the name of the host that connection is
        /// connected to by: after the next reconnect that name would have to be
        /// resolved before there is a connection to ask it over (white paper
        /// "DNS-over-SSH", section 7.2). So a name that only such a server
        /// would resolve does not resolve here, although it does while the
        /// connection lasts. The same for a server over an OCPP connection of
        /// this node and the name that connection is dialled by.
        /// </para>
        /// <para>
        /// A dry run made while this node answers a request - a SetVariables
        /// of its CSMS - does not ask over the connection that request came
        /// over: the node reads nothing more from it until it has answered, so
        /// a server over OCPP there would only be waited for until the time is
        /// up. It is not asked at all, and what only it would resolve does not
        /// resolve here (white paper "DNS over OCPP", section 7.2).
        /// </para>
        /// <para>
        /// A name no name server answered for in time is said to have got no
        /// answer (<see cref="DNSPreflight.GotNoAnswer"/>), which is not the
        /// same as not to resolve: the next time it may.
        /// </para>
        /// </remarks>
        /// <param name="Section">A change of the "dns" section, in the shape of the configuration file.</param>
        /// <param name="Names">The names to resolve.</param>
        /// <param name="Within">How long all of them may take together.</param>
        /// <param name="CancellationToken">A cancellation token.</param>
        /// <param name="WithoutRoots">The fingerprints of roots of this node's store to resolve without, as if they were deleted: whether the names would still resolve after a deletion of them.</param>
        /// <param name="AnsweringOver">The node a request this node is answering came from directly - the last hop of its network path -, whose connections are not asked over; null for none.</param>
        public async Task<DNSPreflight> ResolveWithAsync(JObject                       Section,
                                                         IEnumerable<String>           Names,
                                                         TimeSpan                      Within,
                                                         CancellationToken             CancellationToken   = default,
                                                         IReadOnlyCollection<String>?  WithoutRoots        = null,
                                                         NetworkingNode_Id?            AnsweringOver       = null)
        {

            var names = Names.Select   (name => name.Trim().TrimEnd('.')).
                              Where    (name => name.Length > 0).
                              Distinct (StringComparer.OrdinalIgnoreCase).
                              ToArray  ();

            // What a save would refuse is said as a save would say it.
            if (!DNSConfiguration.TryParse(Section, out var candidate, out var error) ||
                !TryKeepEncryptedOnly(candidate, out error))
            {
                return new DNSPreflight(new Dictionary<String, Boolean>(), [], error);
            }

            var enabled  = candidate.Enabled ?? DNSEnabled;
            var servers  = candidate.RemovesServers
                               ? startDNSServers
                               : candidate.Servers ?? configuredDNSServers;

            // Those in clear text are not asked where only encrypted ones are.
            if (candidate.EncryptedOnly ?? DNSEncryptedOnly)
                servers  = [.. servers.Where(server => DNSConfiguration.IsEncrypted(server.Transport))];
            var pins     = candidate.RemovesServers
                               ? new Dictionary<DNSServerConfig, ServerPins>()
                               : candidate.Servers is not null
                                     ? candidate.Pins ?? new Dictionary<DNSServerConfig, ServerPins>()
                                     : dnsPins;

            // How those over SSH would be asked, by the same rule as the pins.
            var overSSH  = candidate.RemovesServers
                               ? new Dictionary<DNSServerConfig, NTSServerSSH>()
                               : candidate.Servers is not null
                                     ? candidate.SSH ?? new Dictionary<DNSServerConfig, NTSServerSSH>()
                                     : dnsSSH;

            // And those over a connection of this node, by the same rule.
            var overOCPP = candidate.RemovesServers
                               ? new Dictionary<DNSServerConfig, DNSOverOCPP>()
                               : candidate.Servers is not null
                                     ? candidate.OCPP ?? new Dictionary<DNSServerConfig, DNSOverOCPP>()
                                     : dnsOCPP;

            // And the client certificate those over TLS would be shown: one not sent
            // is the one they are shown now, as a save would keep it.
            var shown    = candidate.RemovesServers
                               ? new Dictionary<DNSServerConfig, String>()
                               : dnsClientCertificates;

            if (candidate.Servers is not null && Section["servers"] is JArray entries)
            {
                if (!TryKeepClientCertificates(candidate, entries, out shown, out error))
                    return new DNSPreflight(new Dictionary<String, Boolean>(), [], error);
            }

            if (!enabled || servers.Count == 0)
                return new DNSPreflight(names.ToDictionary(name => name, _ => false, StringComparer.OrdinalIgnoreCase), []);

            var judged   = new ConcurrentQueue<ServerJudgement>();

            // The servers refused for their certificates, which is an answer
            // of its own: asked again, they would be refused again.
            var refused  = new ConcurrentDictionary<String, Boolean>(StringComparer.OrdinalIgnoreCase);

            // The servers on the connection of an SSH peer, by the host that
            // connection is connected to by: none of them is asked for that name.
            // The same for a server over a connection of this node: it cannot
            // be asked for the name its own connection is dialled by - nor for
            // any name over the connection of a request this node is answering,
            // which it reads nothing more from until it has answered.
            Boolean CarriedBy(DNSServerConfig Server, String Name)

                => (overSSH.GetValueOrDefault(Server) is { IsShared: true } &&
                    String.Equals(SSHHostOf(Server), Name, StringComparison.OrdinalIgnoreCase)) ||

                   (overOCPP.GetValueOrDefault(Server) is DNSOverOCPP ocpp &&
                    ConnectionOfNameServer(ocpp) is ConnectionEntry connection &&
                    (String.Equals(connection.URL.Host.ToString().Trim('[', ']'), Name, StringComparison.OrdinalIgnoreCase) ||
                     (AnsweringOver is NetworkingNode_Id answeringOver && NextHopOf(connection) == answeringOver)));

            DNSClient ClientAsking(IEnumerable<DNSServerConfig> Asked)

                => new (Asked.Select(server => server.Transport == DNSTransport.SSH && server.SSH is null && overSSH.GetValueOrDefault(server) is NTSServerSSH ssh
                                                   ? ForADryRun(server, ssh)
                                                   : overOCPP.GetValueOrDefault(server) is DNSOverOCPP ocpp
                                                         ? ocpp.ServerConfig((queries, timeout, context, cancellationToken) => AskOverConnectionAsync(ocpp, queries, timeout, context, cancellationToken, Record: false),
                                                                             server.QueryTimeout)
                                                         : WithClientCertificate(server, shown)),
                        QueryTimeout:   candidate.QueryTimeout ?? dnsClient.QueryTimeout,
                        UseQueryCache:  false) {

                                   RecursionDesired            = candidate.RemovesRecursionDesired
                                                                     ? null
                                                                     : candidate.RecursionDesired ?? dnsClient.RecursionDesired,
                                   DnssecOK                    = candidate.DnssecOK        ?? dnsClient.DnssecOK,
                                   FollowCNAMEs                = candidate.FollowCNAMEs    ?? dnsClient.FollowCNAMEs,
                                   MaxCNAMEFollows             = candidate.MaxCNAMEFollows ?? dnsClient.MaxCNAMEFollows,
                                   MaxRetries                  = candidate.MaxRetries      ?? dnsClient.MaxRetries,

                                   RemoteCertificateValidator  = (server, certificate, chain, policyErrors) => {

                                       var judgement = JudgeServer(CertificateUsages.DNS,
                                                                   NameOf(server),
                                                                   pins.GetValueOrDefault(server),
                                                                   certificate,
                                                                   chain,
                                                                   policyErrors,
                                                                   Evidence:      false,
                                                                   Learn:         null,
                                                                   Remember:      false,
                                                                   WithoutRoots:  WithoutRoots);

                                       judged.Enqueue(judgement);

                                       if (!judgement.Accepted)
                                           refused.TryAdd(NameOf(server), true);

                                       return judgement.Accepted
                                                  ? TLSValidationResult.Success()
                                                  : TLSValidationResult.Failed(judgement.Steps.LastOrDefault(step => step.Level == "error").Text
                                                                                   ?? $"The certificate of the name server {NameOf(server)} was refused.");

                                   }

                               };

            using var client = ClientAsking(servers);

            using var within = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
            within.CancelAfter(Within);

            async Task<(String Name, Boolean Resolved, Boolean Unanswered)> Resolve(String Name)
            {

                if (!DNSServiceName.TryParse(Name, out var serviceName, out _))
                    return (Name, false, false);

                // Without the servers that name carries: with none left, it
                // resolves nowhere.
                var others  = servers.Where(server => !CarriedBy(server, Name)).ToArray();

                if (others.Length == 0)
                    return (Name, false, false);

                using var without = others.Length < servers.Count
                                        ? ClientAsking(others)
                                        : null;

                // Each type on its own: put together as one, an answer that there
                // is no IPv6 address would hide that nobody answered for the
                // IPv4 address.
                async Task<DNSInfo?> Ask(DNSResourceRecordTypes Type)
                {
                    try
                    {
                        return await (without ?? client).Query(serviceName,
                                                               [ Type ],
                                                               ForceUpdate:        true,
                                                               CancellationToken:  within.Token).ConfigureAwait(false);
                    }
                    catch
                    {
                        // Not answered in time, or not at all: the judgements
                        // say why where a certificate was the reason.
                        return null;
                    }
                }

                var answers     = await Task.WhenAll(Ask(DNSResourceRecordTypes.A),
                                                     Ask(DNSResourceRecordTypes.AAAA)).ConfigureAwait(false);

                var resolves    = answers.Any(answer => answer?.ResponseCode == DNSResponseCodes.NoError &&
                                                        answer.Answers.Any(record => record.Type is DNSResourceRecordTypes.A or DNSResourceRecordTypes.AAAA));

                // A server that failed to find out (SERVFAIL) did not answer
                // the question either; the client reports a timeout and a
                // connection that failed with the same response code. That
                // there is no such name is an answer for both types.
                var unanswered  = !resolves &&
                                  !answers.Any(answer => answer?.ResponseCode == DNSResponseCodes.NameError) &&
                                   answers.Any(answer => answer is null || !answer.IsValid || answer.ResponseCode == DNSResponseCodes.ServerFailure) &&
                                  !others. All(server => refused.ContainsKey(NameOf(server)));

                return (Name, resolves, unanswered);

            }

            var resolved = await Task.WhenAll(names.Select(Resolve)).ConfigureAwait(false);

            return new DNSPreflight(resolved.ToDictionary(name => name.Name, name => name.Resolved, StringComparer.OrdinalIgnoreCase),
                                    [.. judged],
                                    Unanswered:  [.. resolved.Where(name => name.Unanswered).Select(name => name.Name)]);

        }

        #endregion

    }

}
