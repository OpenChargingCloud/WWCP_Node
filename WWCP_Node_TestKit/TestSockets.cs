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

using IPPort = org.GraphDefined.Vanaheimr.Hermod.IPPort;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.TestKit
{

    /// <summary>
    /// Sockets bound for a server of the test's own, which it is handed
    /// instead of a port: bound on 127.0.0.1, and held until the test
    /// disposes of them.
    /// </summary>
    /// <remarks>
    /// A port from <see cref="TestPorts.Free()"/> is let go of before the
    /// server binds it, and in that gap the operating system may hand it to
    /// anybody asking for any free port - another test run on the machine,
    /// or the outgoing connection of a test before. The time servers of the
    /// NTS tests lost their ports so: in a full run of the suite every test of
    /// NTSServerOverSSHTests failed at once, in its set-up, and passed alone
    /// and in the next run. Norn's NTSServer accepts on sockets it is handed,
    /// as systemd hands them to it, so a test that binds them itself leaves
    /// no gap at all.
    ///
    /// The port is taken as <see cref="TestPorts"/> takes one: of the
    /// operating system's choice, unless it offered one this test run has
    /// been handed already, and claimed, so that it is not handed out again
    /// in this test run once the socket has let go of it.
    /// </remarks>
    public static class TestSockets
    {

        #region ListeningTCP()

        /// <summary>
        /// A TCP socket bound to a port of 127.0.0.1, and listening.
        /// </summary>
        /// <remarks>
        /// On Windows it is bound with SO_EXCLUSIVEADDRUSE, so that a port
        /// looked for elsewhere is passed over where somebody listens on it on
        /// 0.0.0.0, rather than bound next to that.
        /// </remarks>
        /// <exception cref="InvalidOperationException">No port was found that this test run had not been handed and that nobody else held.</exception>
        public static Socket ListeningTCP()

            => Take(port => {

                   var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);

                   try
                   {

                       if (OperatingSystem.IsWindows())
                           socket.ExclusiveAddressUse = true;

                       socket.Bind(new IPEndPoint(System.Net.IPAddress.Loopback, port.ToInt32()));
                       socket.Listen(16);

                       return socket;

                   }
                   catch
                   {
                       socket.Dispose();
                       throw;
                   }

               });

        #endregion

        #region BoundUDP()

        /// <summary>
        /// A UDP socket bound to a port of 127.0.0.1.
        /// </summary>
        /// <exception cref="InvalidOperationException">No port was found that this test run had not been handed and that nobody else held.</exception>
        public static Socket BoundUDP()

            => Take(port => {

                   var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);

                   try
                   {

                       if (OperatingSystem.IsWindows())
                           socket.ExclusiveAddressUse = true;

                       socket.Bind(new IPEndPoint(System.Net.IPAddress.Loopback, port.ToInt32()));

                       return socket;

                   }
                   catch
                   {
                       socket.Dispose();
                       throw;
                   }

               });

        #endregion

        #region PortOf(Socket)

        /// <summary>
        /// The port the given socket is bound to.
        /// </summary>
        public static IPPort PortOf(Socket Socket)

            => IPPort.Parse((UInt16) ((IPEndPoint) Socket.LocalEndPoint!).Port);

        #endregion


        #region (private static) Take(Bind)

        private static Socket Take(Func<IPPort, Socket> Bind)

            => TestPorts.Take(Bound:      port => TestPorts.OnceThereIsRoom(() => Bind(port), TimeSpan.FromMilliseconds(200)),
                              PortOf:     PortOf,
                              LetGo:      socket => socket.Dispose(),
                              Elsewhere:  null);

        #endregion

    }

}
