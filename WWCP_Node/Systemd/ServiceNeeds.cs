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

namespace cloud.charging.open.protocols.WWCP.Node.Systemd
{

    /// <summary>
    /// What a kind of node needs of the machine beyond what every node gets
    /// in its unit: address families beside AF_INET, AF_INET6, AF_UNIX and
    /// AF_NETLINK, and capabilities beside CAP_NET_BIND_SERVICE for a port
    /// below 1024 - and why, which the unit says above them.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The unit holds a node to the least it needs: RestrictAddressFamilies=
    /// and an empty CapabilityBoundingSet=. A vehicle that pairs with a
    /// station over SLAC, EtherType 0x88E1, or joins the 10BASE-T1S bus of a
    /// megawatt coupler speaks Ethernet itself, over AF_PACKET with
    /// CAP_NET_RAW; under the unit of every node both would be refused, and
    /// the vehicle could not find a real station. So a kind names here what it
    /// needs, in its <see cref="CommandLine.NodeUsage"/>, and the unit grants
    /// that and nothing more.
    /// </para>
    /// <para>
    /// What is given is checked as systemd would read it - an address family
    /// is AF_ and upper-case letters, digits or underscores, a capability
    /// CAP_ and the same - so that a typing error is said when the program is
    /// written, not when the unit is loaded.
    /// </para>
    /// </remarks>
    public sealed class ServiceNeeds
    {

        #region Properties

        /// <summary>
        /// The address families beside AF_INET, AF_INET6, AF_UNIX and AF_NETLINK: "AF_PACKET".
        /// </summary>
        public IReadOnlyList<String>  AddressFamilies    { get; }

        /// <summary>
        /// The capabilities beside CAP_NET_BIND_SERVICE: "CAP_NET_RAW".
        /// </summary>
        public IReadOnlyList<String>  Capabilities       { get; }

        /// <summary>
        /// Why, in a sentence or two: written as comment lines above them in the unit.
        /// </summary>
        public String                 Why                { get; }

        #endregion

        #region Constructor(s)

        /// <summary>
        /// What a kind of node needs of the machine beyond what every node gets.
        /// </summary>
        /// <param name="Why">Why, in a sentence or two: written as comment lines above them in the unit.</param>
        /// <param name="AddressFamilies">The address families beside AF_INET, AF_INET6, AF_UNIX and AF_NETLINK: "AF_PACKET".</param>
        /// <param name="Capabilities">The capabilities beside CAP_NET_BIND_SERVICE: "CAP_NET_RAW".</param>
        public ServiceNeeds(String                Why,
                            IEnumerable<String>?  AddressFamilies   = null,
                            IEnumerable<String>?  Capabilities      = null)
        {

            if (String.IsNullOrWhiteSpace(Why))
                throw new ArgumentException("What a node needs beyond every node is to be said why.", nameof(Why));

            this.Why              = Why.Trim();
            this.AddressFamilies  = Checked(AddressFamilies, "AF_",  nameof(AddressFamilies));
            this.Capabilities     = Checked(Capabilities,    "CAP_", nameof(Capabilities));

        }

        #endregion


        #region (private static) Checked(Names, Prefix, Parameter)

        private static String[] Checked(IEnumerable<String>?  Names,
                                        String                Prefix,
                                        String                Parameter)
        {

            var names = (Names ?? []).Distinct(StringComparer.Ordinal).ToArray();

            foreach (var name in names)
            {
                if (name.Length <= Prefix.Length ||
                    !name.StartsWith(Prefix, StringComparison.Ordinal) ||
                    !name.All(c => c is (>= 'A' and <= 'Z') or (>= '0' and <= '9') or '_'))
                {
                    throw new ArgumentException($"'{name}' is not {Prefix} and upper-case letters, digits or underscores, as systemd reads it.", Parameter);
                }
            }

            return names;

        }

        #endregion

    }

}
