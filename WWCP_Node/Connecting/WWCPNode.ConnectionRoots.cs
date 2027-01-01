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

using org.GraphDefined.Vanaheimr.Illias;

using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.Connections;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// The wss:// connections that were believed through a root of this node's
    /// store, let go of once that root no longer vouches for their server -
    /// whatever they carry, but for the meters, which have rules of their own
    /// (see WWCPNode.MeterRoots.cs).
    /// </summary>
    /// <remarks>
    /// The certificate of a server is only looked at in the handshake, and a
    /// connection is kept for as long as it lasts: one believed through a root
    /// that was deleted, switched off, or told it is for something else went on
    /// being used on the strength of it.
    /// </remarks>
    public partial class WWCPNode
    {

        #region Data

        /// <summary>
        /// How a connection was believed, and what its server showed then -
        /// kept to judge it again without a connection.
        /// </summary>
        private sealed record BelievedConnection(ServerJudgement   Judgement,
                                                 ShownCertificate  Shown);

        /// <summary>
        /// How each connection was believed at its last handshake that went
        /// ahead, by its identification.
        /// </summary>
        /// <remarks>
        /// By the connection and not by its server, as <see cref="LastJudgementOf"/>
        /// has it: two connections to one host may be held to different roots.
        /// </remarks>
        private readonly ConcurrentDictionary<String, BelievedConnection> believedConnections = new ();

        #endregion

        #region Properties

        /// <summary>
        /// How long after a root went a connection believed through it is let
        /// go of.
        /// </summary>
        /// <remarks>
        /// A back end may delete a root over the very connection that root
        /// vouches for, and is still to get its answer. And a root that is back
        /// by then, or replaced by one just as good, took nothing along.
        /// </remarks>
        public TimeSpan LetGoOfConnectionsAfter { get; set; } = TimeSpan.FromSeconds(1);

        #endregion


        #region (private) VouchesStill(Judgement, Pins)

        /// <summary>
        /// Whether the root a server was believed through vouches for it with
        /// the store as it is now. A root the machine trusts owes nothing to
        /// this store.
        /// </summary>
        private Boolean VouchesStill(ServerJudgement  Judgement,
                                     ServerPins?      Pins)

            => Judgement.AnchoredBy is null ||
               AnchorsFor(Judgement.Service, Pins ?? ServerPins.None).
                   Any(anchor => String.Equals(anchor.Thumbprint, Judgement.RootFingerprint, StringComparison.OrdinalIgnoreCase));

        #endregion

        #region (private) KeepHowItWasBelieved(ConnectionId, Judgement, Shown, Pins)

        /// <summary>
        /// Keep how the server of the given connection was believed, and say
        /// whether its root still vouches for it - asked after it was kept, so
        /// that a root going during the handshake is noticed here or by
        /// <see cref="ConnectionRootsChanged"/>, and never by neither.
        /// </summary>
        private Boolean KeepHowItWasBelieved(String            ConnectionId,
                                             ServerJudgement   Judgement,
                                             ShownCertificate  Shown,
                                             ServerPins?       Pins)
        {

            believedConnections[ConnectionId] = new BelievedConnection(Judgement, Shown);

            return VouchesStill(Judgement, Pins);

        }

        #endregion

        #region (private) BelievedConnections()

        /// <summary>
        /// The connections there are, as they are now, whose server was believed
        /// by its certificate, and how each was.
        /// </summary>
        private IReadOnlyList<(ConnectionEntry Connection, BelievedConnection Believed)> BelievedConnections()
        {

            var connections = new List<(ConnectionEntry, BelievedConnection)>();

            foreach (var believed in believedConnections.ToArray())
            {

                // Taken away since, or known by its key or as another server
                // now: made anew for that change, and judged anew then.
                if (Connections?.CopyOf(believed.Key) is not ConnectionEntry connection ||
                    !connection.IsSecure                                                ||
                     connection.IsKeyPinned                                             ||
                    !String.Equals(connection.URL.Host.ToString().TrimEnd('.'), believed.Value.Judgement.Server, StringComparison.OrdinalIgnoreCase))
                {
                    believedConnections.TryRemove(believed);
                    continue;
                }

                connections.Add((connection, believed.Value));

            }

            return connections;

        }

        #endregion

        #region (private) ConnectionsNoLongerVouchedFor()

        /// <summary>
        /// The connections whose server was believed through a root of the store
        /// that no longer vouches for it, and how each was believed.
        /// </summary>
        private IReadOnlyList<(ConnectionEntry Connection, BelievedConnection Believed)> ConnectionsNoLongerVouchedFor()

            => [.. BelievedConnections().Where(one => !VouchesStill(one.Believed.Judgement, one.Connection.Pins))];

        #endregion

        #region ConnectionsLostWithout(Service, Root, HeldToStays = false)

        /// <summary>
        /// The connections whose server would be believed again as the store is,
        /// and would not be were the given root taken away from the given
        /// service: for a deletion not yet made.
        /// </summary>
        /// <remarks>
        /// Without a connection, as for the meters (see <see cref="MetersNotBelieved"/>):
        /// what each server showed at its last handshake that went ahead is
        /// judged again. A connection that was not made since the start is not
        /// among them: what its server would show is not known, and a deletion
        /// is not refused on a guess.
        ///
        /// Asked of the store as it is, and not of how the server was believed
        /// then: where one of two roots was deleted a moment ago, the server
        /// owes being believed again to the other one.
        /// </remarks>
        /// <param name="Service">What the servers are to the node, and what the root would no longer vouch for: "ocpp".</param>
        /// <param name="Root">The root, as the store keeps it.</param>
        /// <param name="HeldToStays">True where the root stays in the store for other services: a server held to it by its pins is still anchored at it, whatever it is kept for.</param>
        public IReadOnlyList<ConnectionEntry> ConnectionsLostWithout(String            Service,
                                                                     CertificateEntry  Root,
                                                                     Boolean           HeldToStays   = false)
        {

            var lost = new List<ConnectionEntry>();

            foreach (var (connection, believed) in BelievedConnections())
            {

                if (believed.Judgement.Service != Service)
                    continue;

                if (HeldToStays && IsHeldTo(connection.Pins, Root))
                    continue;

                Boolean Believed(IReadOnlyCollection<String>? WithoutRoots)
                    => BelievedAgain(Service, believed.Judgement.Server, connection.Pins, believed.Shown, WithoutRoots);

                if (Believed(null) && !Believed([ Root.Thumbprint ]))
                    lost.Add(connection);

            }

            return lost;

        }

        #endregion

        #region (private) IsHeldTo(Pins, Root)

        /// <summary>
        /// Whether these pins anchor a server at the given root whatever the
        /// store keeps it for - by its fingerprint or by its key. A server held
        /// to a group of roots is anchored at those of the group alone, see
        /// <see cref="AnchorsFor"/>.
        /// </summary>
        private Boolean IsHeldTo(ServerPins?       Pins,
                                 CertificateEntry  Root)
        {

            if (Pins is null || Pins.RootGroup is not null)
                return false;

            if (Pins.Roots.Contains(Root.Thumbprint, StringComparer.OrdinalIgnoreCase))
                return true;

            if (!Pins.Roots.Any(ServerPins.IsKeyPin) || !Certificates.TryLoad(Root, out var certificate, out _))
                return false;

            using (certificate)
                return Pins.Roots.Contains(ServerPins.KeyPinOf(certificate), StringComparer.OrdinalIgnoreCase);

        }

        #endregion

        #region (private) ConnectionRootsChanged()

        /// <summary>
        /// Let go of every connection whose root no longer vouches for its
        /// server, now that the store changed, and make it anew - judged against
        /// the store as it is then.
        /// </summary>
        /// <remarks>
        /// As a name server's and a meter's, the last judgement is forgotten
        /// with it, so that what the next handshake makes of the server is news.
        /// </remarks>
        private void ConnectionRootsChanged()
        {

            if (ConnectionsNoLongerVouchedFor().Count == 0)
                return;

            _ = Task.Run(async () => {

                    await Task.Delay(LetGoOfConnectionsAfter);

                    foreach (var (connection, believed) in ConnectionsNoLongerVouchedFor())
                    {

                        var judgement = believed.Judgement;

                        if (!believedConnections.TryRemove(KeyValuePair.Create(connection.Id, believed)))
                            continue;

                        judgements.TryRemove((judgement.Service, judgement.Server.ToLowerInvariant()), out _);

                        Log.Notice($"The connection '{connection.Description.FirstText()}' ({connection.URL}) is let go of and made anew, " +
                                   $"because the root '{judgement.AnchoredBy}' its server was believed through no longer vouches for it.",
                                   TagsOf(connection, "connections", "certificates", "security"));

                        Connections.ConnectAgain(connection.Id);

                    }

                });

        }

        #endregion

    }

}
