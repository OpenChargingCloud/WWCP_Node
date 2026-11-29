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

using System.Net.Sockets;
using System.Text;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Systemd
{

    /// <summary>
    /// Tells systemd how the service is: what sd_notify(3) sends.
    /// </summary>
    public interface ISystemdNotifier
    {

        /// <summary>
        /// Send the given state - "READY=1", "STOPPING=1", "WATCHDOG=1",
        /// "STATUS=...", several of them one per line - and say whether it went.
        /// </summary>
        /// <param name="State">The state, as sd_notify(3) spells it.</param>
        Boolean Notify(String State);

    }


    /// <summary>
    /// Tells systemd how the service is, over the datagram socket NOTIFY_SOCKET
    /// names - what sd_notify(3) does, without libsystemd.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A unit of Type=notify is "activating" until the service says READY=1,
    /// so that 'systemctl start' and every unit ordered after it wait for the
    /// node to listen, rather than merely for the process to exist. STOPPING=1
    /// says that a stop has begun, and WATCHDOG=1, where the unit asks for it
    /// with WatchdogSec=, that the node is still alive.
    /// </para>
    /// <para>
    /// A name beginning with '@' is in Linux's abstract namespace, where the
    /// '@' stands for a leading zero byte.
    /// </para>
    /// <para>
    /// Nothing it sends is worth stopping a node for: a state that could not
    /// be sent is false, and nothing is thrown.
    /// </para>
    /// </remarks>
    public sealed class SystemdNotifier : ISystemdNotifier,
                                          IDisposable
    {

        #region Data

        private readonly Socket                     socket;
        private readonly UnixDomainSocketEndPoint   endPoint;
        private readonly Lock                       padlock  = new();

        #endregion

        #region Properties

        /// <summary>
        /// Sends nothing, for wherever systemd is not listening.
        /// </summary>
        public static ISystemdNotifier  Nobody  { get; } = new NoNotifier();

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Tell systemd how the service is over the given socket.
        /// </summary>
        /// <param name="NotifySocket">What NOTIFY_SOCKET says: a path, or '@' and a name in the abstract namespace.</param>
        public SystemdNotifier(String NotifySocket)
        {

            this.endPoint  = new UnixDomainSocketEndPoint(NotifySocket.StartsWith('@')
                                                              ? "\0" + NotifySocket[1..]
                                                              : NotifySocket);

            this.socket    = new Socket(AddressFamily.Unix, SocketType.Dgram, ProtocolType.Unspecified);

        }

        #endregion


        #region (static) For(Systemd)

        /// <summary>
        /// What tells systemd how the service is - or nobody, where systemd did
        /// not start this, gave it no socket, or the socket cannot be made.
        /// </summary>
        /// <param name="Systemd">What systemd told this process.</param>
        public static ISystemdNotifier For(SystemdEnvironment Systemd)
        {

            if (Systemd.NotifySocket is not String notifySocket)
                return Nobody;

            try
            {
                return new SystemdNotifier(notifySocket);
            }
            catch (Exception)
            {
                return Nobody;
            }

        }

        #endregion

        #region Notify(State)

        /// <summary>
        /// Send the given state, and say whether it went.
        /// </summary>
        /// <param name="State">The state, as sd_notify(3) spells it.</param>
        public Boolean Notify(String State)
        {
            lock (padlock)
            {
                try
                {
                    socket.SendTo(Encoding.UTF8.GetBytes(State), endPoint);
                    return true;
                }
                catch (Exception)
                {
                    return false;
                }
            }
        }

        #endregion

        #region Dispose()

        /// <summary>
        /// Let go of the socket.
        /// </summary>
        public void Dispose()
        {
            socket.Dispose();
        }

        #endregion


        #region (private class) NoNotifier

        private sealed class NoNotifier : ISystemdNotifier
        {
            public Boolean Notify(String State)
                => false;
        }

        #endregion

    }

}
