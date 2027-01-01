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

using System.Net;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Norn.Monitoring;

using cloud.charging.open.protocols.WWCP.NetworkingNode;
using cloud.charging.open.protocols.WWCP.Node.Configuration;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// What a change of the time servers would do to the legal time, asked
    /// by name: a refusal where its quorum would be lost, a note where servers
    /// would be lost and the quorum not - or neither.
    /// </summary>
    /// <param name="Refusal">Why the change must not be made: the legal time meets its quorum now by servers whose names resolve, and would not afterwards - or may be so, where no name server answered for some of the names; null where it may be made.</param>
    /// <param name="Note">Which servers of the legal time would not resolve after the change, where it may be made all the same; null where none would.</param>
    /// <param name="Lost">The servers of the legal time after the change whose names would not resolve, and whose names do not resolve among its servers now.</param>
    public sealed record TimeServerNameLoss(String?                Refusal,
                                            String?                Note,
                                            IReadOnlyList<String>  Lost)
    {

        /// <summary>
        /// Nothing would be lost.
        /// </summary>
        public static readonly TimeServerNameLoss None = new (null, null, []);

    }


    /// <summary>
    /// Whether a change of the time servers of the legal group leaves it
    /// servers it can reach, as the white paper "NTS Client Configuration"
    /// asks in section 8 - asked by name only: whether the names the node
    /// would dial resolve, before the change is put into effect.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The smaller of the two checks Achim decided on 2026-12-06: a handshake
    /// with every server changed would say more - its certificate, its port -
    /// and is not built. A name is resolved as <see cref="ResolveWithAsync"/>
    /// resolves it with the name resolution in effect: without a cache, and
    /// with nothing of it news. Asked while the node answers a request of a
    /// CSMS, nothing is asked over the connection that request came over (see
    /// there).
    /// </para>
    /// <para>
    /// A server is reached by name where the name it is dialled by resolves:
    /// the host of its key exchange over NTS, its own host over NTP over TLS,
    /// over UDP or over a connection of its own over SSH. A server given by
    /// its address, and one over the connection the node shares with an SSH
    /// peer, need no name and are always reached.
    /// </para>
    /// <para>
    /// Only the legal group is asked: the other groups have no time anything
    /// rests on. A change that switches the legal group off loses nothing by
    /// name - switching it off is said where it is switched - and neither
    /// does one while the legal time does not meet its quorum by name now,
    /// so that a broken configuration can be repaired.
    /// </para>
    /// <para>
    /// A name no name server answered for may resolve or not. While the last
    /// check of the clock counts, there is a legal time to lose, and a change
    /// is refused where that could cost it, depending on which of these names
    /// resolve. One that takes no server away and raises no quorum never
    /// could. Without such a check there is none to lose, and such a name
    /// counts as one that does not resolve: the time servers of a node that is
    /// not connected to a network yet can be set.
    /// </para>
    /// </remarks>
    public partial class WWCPNode
    {

        #region Data

        /// <summary>
        /// How long the names of the time servers may take to resolve, all of
        /// them together, before a change is put into effect.
        /// </summary>
        public static readonly TimeSpan TimeServerNamesWithin = TimeSpan.FromSeconds(10);

        #endregion

        #region (private) record DialledByName

        /// <summary>
        /// A time server of the legal group, and the name it is dialled by -
        /// null where it needs none.
        /// </summary>
        private sealed record DialledByName(String   Server,
                                            String?  Name);

        #endregion


        #region LegalTimeServersAfterAsync(Change, CancellationToken = default, AnsweringOver = null)

        /// <summary>
        /// What the given change of the legal group would do to it by the
        /// names of its servers - see <see cref="TimeServerNameLoss"/>.
        /// </summary>
        /// <param name="Change">The change of the legal group, in the shape of a group of the "nts" section: what a page or a CSMS sends.</param>
        /// <param name="CancellationToken">A cancellation token.</param>
        /// <param name="AnsweringOver">The node a request this node is answering came from directly - the last hop of its network path -, whose connections are not asked over; null for none.</param>
        public async Task<TimeServerNameLoss> LegalTimeServersAfterAsync(JObject             Change,
                                                                         CancellationToken   CancellationToken   = default,
                                                                         NetworkingNode_Id?  AnsweringOver       = null)
        {

            var group = LegalTime;

            // What a save would refuse anyway is not asked: its refusal says more.
            if (!NTSConfiguration.TryParse(Change, out var configuration, out _, NTSSection.PathOf(group.Id)))
                return TimeServerNameLoss.None;

            if (!group.Enabled || !(configuration.Enabled ?? group.Enabled))
                return TimeServerNameLoss.None;

            var now          = ServersNow();
            var then         = ServersAfter(configuration) ?? now;
            var quorumNow    = group.Sources.MinServers;
            var quorumThen   = configuration.MinServers ?? quorumNow;

            var names        = now.Concat(then).
                                   Select  (server => server.Name).
                                   OfType<String>().
                                   Where   (name   => !IPAddress.TryParse(name.Trim('[', ']'), out _)).
                                   Distinct(StringComparer.OrdinalIgnoreCase).
                                   ToArray ();

            var resolved     = names.Length > 0
                                   ? await ResolveWithAsync(new JObject(), names, TimeServerNamesWithin, CancellationToken, AnsweringOver: AnsweringOver).ConfigureAwait(false)
                                   : new DNSPreflight(new Dictionary<String, Boolean>(), []);

            // The name resolution in effect cannot be asked at all: nothing to
            // say about the change, which is not to be held up by it.
            if (resolved.Error is not null)
                return TimeServerNameLoss.None;

            Boolean Reached(DialledByName Server)

                => Server.Name is null ||
                   IPAddress.TryParse(Server.Name.Trim('[', ']'), out _) ||
                   resolved.Resolves(Server.Name);

            var reachedNow   = now. Where(Reached).ToArray();
            var reachedThen  = then.Where(Reached).ToArray();

            // Lost by the change: a server that does not resolve now either is
            // nothing the change takes away.
            var lost         = then.Where (server => !Reached(server) &&
                                                     !now.Any(was => String.Equals(was.Server, server.Server, StringComparison.OrdinalIgnoreCase) &&
                                                                     String.Equals(was.Name,   server.Name,   StringComparison.OrdinalIgnoreCase) &&
                                                                     !Reached(was))).
                                    Select(server => server.Server).
                                    Distinct(StringComparer.OrdinalIgnoreCase).
                                    ToArray();

            var asked        = resolved.Judgements.Count > 0
                                   ? $" ({String.Join(", ", resolved.Judgements.Select(judgement => $"{judgement.Server} {judgement.Outcome}"))})"
                                   : "";

            // Whether the last check of the clock still counts: only then is
            // there a legal time that a name without an answer could cost.
            var holds        = group.LastCheck is DateTimeOffset lastCheck &&
                               TimeProvider.GetUtcNow() - lastCheck <= group.MaxAge;

            var unanswered   = names.Where(resolved.GotNoAnswer).ToArray();

            if (CouldLoseTheQuorum(now, then,
                                   reachedNow. Length, reachedThen.Length,
                                   quorumNow,          quorumThen,
                                   holds ? unanswered : []))
            {

                var named = lost.Length > 0
                                ? $"'{String.Join("', '", lost)}' would not resolve, and "
                                : "";

                return new TimeServerNameLoss(
                           $"After this change {named}{reachedThen.Length} servers of the legal time would be left whose names resolve, where its quorum is {quorumThen}: it would have no legal time{asked}.{WithoutAnAnswer(unanswered)}",
                           null,
                           lost
                       );

            }

            if (lost.Length == 0)
                return TimeServerNameLoss.None;

            var openThen     = then.Where (server => lost.Contains(server.Server, StringComparer.OrdinalIgnoreCase)).
                                    Select(server => server.Name).
                                    OfType<String>().
                                    Where (resolved.GotNoAnswer).
                                    Distinct(StringComparer.OrdinalIgnoreCase);

            return new TimeServerNameLoss(
                       null,
                       $"After this change '{String.Join("', '", lost)}' of the legal time would not resolve; {reachedThen.Length} of its servers still would, and its quorum is {quorumThen}{asked}.{WithoutAnAnswer(openThen)}",
                       lost
                   );

        }

        #endregion

        #region (private static) CouldLoseTheQuorum(Now, Then, ReachedNow, ReachedThen, QuorumNow, QuorumThen, Unanswered)

        /// <summary>
        /// Whether the legal time meets its quorum now and would not after the
        /// change, for at least one way the names without an answer may
        /// resolve - each of them the same way now and then, as the name
        /// resolution is not what is changed.
        /// </summary>
        /// <param name="Now">The servers now.</param>
        /// <param name="Then">The servers after the change.</param>
        /// <param name="ReachedNow">How many of those now are known to be reached.</param>
        /// <param name="ReachedThen">How many of those after the change are known to be reached.</param>
        /// <param name="QuorumNow">The quorum now.</param>
        /// <param name="QuorumThen">The quorum after the change.</param>
        /// <param name="Unanswered">The names that may resolve or not.</param>
        private static Boolean CouldLoseTheQuorum(DialledByName[]      Now,
                                                  DialledByName[]      Then,
                                                  Int32                ReachedNow,
                                                  Int32                ReachedThen,
                                                  UInt32               QuorumNow,
                                                  UInt32               QuorumThen,
                                                  IEnumerable<String>  Unanswered)
        {

            // By how many servers would be reached now: the fewest that would
            // be reached then. Several servers may share the name of one key
            // exchange, so a name may count more than once on either side.
            var fewest = new Dictionary<Int32, Int32> { [ReachedNow] = ReachedThen };

            foreach (var name in Unanswered)
            {

                var addsNow   = Now. Count(server => String.Equals(server.Name, name, StringComparison.OrdinalIgnoreCase));
                var addsThen  = Then.Count(server => String.Equals(server.Name, name, StringComparison.OrdinalIgnoreCase));

                foreach (var (reachedNow, reachedThen) in fewest.ToArray())
                    fewest[reachedNow + addsNow] = Math.Min(reachedThen + addsThen,
                                                            fewest.GetValueOrDefault(reachedNow + addsNow, Int32.MaxValue));

            }

            return fewest.Any(reached => reached.Key   >= QuorumNow &&
                                         reached.Value <  QuorumThen);

        }

        #endregion

        #region (private static) WithoutAnAnswer(Names)

        /// <summary>
        /// The sentence that says for which names no name server answers, or
        /// nothing where there are none: asked again, the answer may be another.
        /// </summary>
        private static String WithoutAnAnswer(IEnumerable<String> Names)

            => Names.Any()
                   ? $" As things are, no name server answers for '{String.Join("', '", Names)}'."
                   : "";

        #endregion

        #region (private) ServersNow() / ServersAfter(Configuration)

        /// <summary>
        /// The enabled servers of the legal group in effect, by the names they
        /// are dialled by.
        /// </summary>
        private DialledByName[] ServersNow()

            => [.. LegalTime.Sources.Sources.
                   Where (source => source.Enabled).
                   Select(source => new DialledByName(
                                        source.Hostname.Trimmed,
                                        DialledBy(source.Hostname,
                                                  source.NTSKEHost,
                                                  SSHOf(source.Hostname),
                                                  source.Protection)
                                    )) ];

        /// <summary>
        /// The enabled servers of the legal group after the given change, by
        /// the names they would be dialled by - null where the change names no
        /// servers, and leaves them as they are.
        /// </summary>
        private DialledByName[]? ServersAfter(NTSConfiguration Configuration)
        {

            if (Configuration.Servers is IEnumerable<NTSServerConfiguration> servers)
                return [.. servers.
                           Where (server => server.Enabled).
                           Select(server => new DialledByName(
                                                server.Hostname.Trimmed,
                                                DialledBy(server.Hostname,
                                                          server.NTSKEHostname ?? KeyExchangeHostOf(server.Hostname),
                                                          server.SSH,
                                                          server.Protection)
                                            )) ];

            if (Configuration.Hostname is DomainName hostname)
                return [ new DialledByName(hostname.Trimmed, hostname.Trimmed) ];

            return null;

        }

        #endregion

        #region (private static) DialledBy(Hostname, KeyExchangeHost, SSH, Protection)

        /// <summary>
        /// The name a time server is dialled by, or null where it needs none: a
        /// server over the connection the node shares with an SSH peer.
        /// </summary>
        private static String? DialledBy(DomainName     Hostname,
                                         DomainName?    KeyExchangeHost,
                                         NTSServerSSH?  SSH,
                                         NTPProtection  Protection)
        {

            if (SSH is not null)
                return SSH.IsShared
                           ? null
                           : Hostname.Trimmed;

            return Protection == NTPProtection.NTS && KeyExchangeHost is DomainName keyExchange
                       ? keyExchange.Trimmed
                       : Hostname.Trimmed;

        }

        #endregion

    }

}
