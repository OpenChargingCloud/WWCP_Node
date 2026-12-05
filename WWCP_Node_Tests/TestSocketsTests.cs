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

using System.Net;
using System.Net.Sockets;

using NUnit.Framework;

using cloud.charging.open.protocols.WWCP.Node.TestKit;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// The sockets the kit binds for a server of the test's own: each holds
    /// a port of its own on 127.0.0.1 until it is disposed, and the port is
    /// not handed out again in this test run.
    /// </summary>
    [TestFixture]
    public class TestSocketsTests
    {

        #region ATCPSocketListensAndHoldsItsPort()

        /// <summary>
        /// A connection to the port of a TCP socket is accepted on it, nobody
        /// else can bind the port while the socket holds it, and the port is
        /// claimed for the rest of the test run.
        /// </summary>
        [Test]
        [CancelAfter(10_000)]
        public async Task ATCPSocketListensAndHoldsItsPort(CancellationToken CancellationToken)
        {

            using var socket  = TestSockets.ListeningTCP();
            var port          = TestSockets.PortOf(socket);

            using var client  = new TcpClient();
            await client.ConnectAsync(System.Net.IPAddress.Loopback, port.ToInt32(), CancellationToken);
            using var served  = await socket.AcceptAsync(CancellationToken);

            using var second  = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);

            Assert.Multiple(() => {
                Assert.That(((IPEndPoint) served.LocalEndPoint!).Port,                                      Is.EqualTo(port.ToInt32()));
                Assert.That(() => second.Bind(new IPEndPoint(System.Net.IPAddress.Loopback, port.ToInt32())), Throws.InstanceOf<SocketException>());
                Assert.That(TestPorts.TryClaim(port),                                                       Is.False, "claimed");
            });

        }

        #endregion

        #region AUDPSocketReceivesAndHoldsItsPort()

        /// <summary>
        /// A datagram to the port of a UDP socket arrives on it, nobody else
        /// can bind the port while the socket holds it, and the port is
        /// claimed for the rest of the test run.
        /// </summary>
        [Test]
        [CancelAfter(10_000)]
        public async Task AUDPSocketReceivesAndHoldsItsPort(CancellationToken CancellationToken)
        {

            using var socket  = TestSockets.BoundUDP();
            var port          = TestSockets.PortOf(socket);

            using var client  = new UdpClient(AddressFamily.InterNetwork);
            await client.SendAsync(new Byte[] { 42 }, new IPEndPoint(System.Net.IPAddress.Loopback, port.ToInt32()), CancellationToken);

            var buffer        = new Byte[16];
            var received      = await socket.ReceiveAsync(buffer, SocketFlags.None, CancellationToken);

            using var second  = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);

            Assert.Multiple(() => {
                Assert.That(received,                                                                       Is.EqualTo(1));
                Assert.That(buffer[0],                                                                      Is.EqualTo(42));
                Assert.That(() => second.Bind(new IPEndPoint(System.Net.IPAddress.Loopback, port.ToInt32())), Throws.InstanceOf<SocketException>());
                Assert.That(TestPorts.TryClaim(port),                                                       Is.False, "claimed");
            });

        }

        #endregion

        #region SocketsHoldPortsOfTheirOwn()

        /// <summary>
        /// Sockets asked for one after another hold different ports.
        /// </summary>
        [Test]
        public void SocketsHoldPortsOfTheirOwn()
        {

            using var a = TestSockets.ListeningTCP();
            using var b = TestSockets.ListeningTCP();
            using var c = TestSockets.BoundUDP();
            using var d = TestSockets.BoundUDP();

            Assert.That(new[] { a, b, c, d }.Select(TestSockets.PortOf).Distinct().Count(), Is.EqualTo(4));

        }

        #endregion

    }

}
