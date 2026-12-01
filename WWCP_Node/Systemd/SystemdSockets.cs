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
using System.Runtime.InteropServices;

using org.GraphDefined.Vanaheimr.Hermod;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Systemd
{

    /// <summary>
    /// A socket systemd handed over: what it is called, and the socket.
    /// </summary>
    /// <param name="Name">Its name: FileDescriptorName= of its .socket unit, the unit's own name by default, or "unknown".</param>
    /// <param name="Socket">The socket, bound and listening.</param>
    public sealed record HandedOverSocket(String  Name,
                                          Socket  Socket)
    {

        /// <summary>
        /// The port the socket is bound to.
        /// </summary>
        public IPPort  Port
            => IPPort.Parse(((IPEndPoint) Socket.LocalEndPoint!).Port);

        /// <summary>
        /// Where the socket is bound to, and what it is called: "127.0.0.1:2360 ('pkicli.socket')".
        /// </summary>
        public override String ToString()
            => Socket.SocketType == SocketType.Dgram
                   ? $"UDP {Socket.LocalEndPoint} ('{Name}')"
                   : $"{Socket.LocalEndPoint} ('{Name}')";

    }


    /// <summary>
    /// The sockets systemd handed over to this process, where a .socket unit
    /// started it (socket activation): bound and listening by systemd before
    /// the node was even started, and each taken by the listener of the node
    /// on the same port - see <see cref="For"/>.
    /// </summary>
    /// <remarks>
    /// <para>
    /// What sd_listen_fds(3) does, without libsystemd: LISTEN_PID names this
    /// process, LISTEN_FDS says how many descriptors there are, beginning at
    /// 3, and LISTEN_FDNAMES what each is called, colon-separated. The
    /// variables are taken out of the environment once they are read, so that
    /// a process this one starts does not take them for its own, and the
    /// descriptors are closed on exec for the same reason.
    /// </para>
    /// <para>
    /// A socket is matched to a listener by its port, not by its name: the
    /// port is what the configuration, the links of the web interface and the
    /// banner say, and a listener given a socket on another port would make
    /// all of them wrong. Its name is what the log says of it. A descriptor
    /// that is not a TCP socket listening on an IP address - a datagram socket,
    /// a FIFO - is no socket for a listener of a node, and said as a problem.
    /// </para>
    /// <para>
    /// The sockets are the unit's, and outlive the process: a listener stopped
    /// and started again - the SSH server, when its section of the
    /// configuration changes - accepts on the same socket again, and nothing
    /// ever closes one.
    /// </para>
    /// </remarks>
    public sealed class SystemdSockets
    {

        #region Data

        /// <summary>
        /// The first descriptor systemd hands over (SD_LISTEN_FDS_START).
        /// </summary>
        public const Int32 FirstDescriptor = 3;

        private readonly List<HandedOverSocket>  sockets;
        private readonly HashSet<Socket>         taken    = [];
        private readonly Lock                    padlock  = new();

        private static readonly Lazy<SystemdSockets> current = new (() => Of(SystemdEnvironment.Current, ForgetTheVariables: true));

        #endregion

        #region Properties

        /// <summary>
        /// The sockets systemd handed over to this process - none anywhere else.
        /// </summary>
        public static SystemdSockets  Current
            => current.Value;

        /// <summary>
        /// No socket: where systemd did not start this, or started it without a .socket unit.
        /// </summary>
        public static SystemdSockets  None    { get; } = new ([], []);


        /// <summary>
        /// Every socket handed over, in the order systemd handed them over.
        /// </summary>
        public IReadOnlyList<HandedOverSocket>  All
            => sockets;

        /// <summary>
        /// What was handed over and is no socket for a listener, one sentence each.
        /// </summary>
        public IReadOnlyList<String>            Problems   { get; }

        /// <summary>
        /// The sockets no listener of the node has taken so far.
        /// </summary>
        public IReadOnlyList<HandedOverSocket>  Untaken
        {
            get
            {
                lock (padlock)
                    return [.. sockets.Where(socket => !taken.Contains(socket.Socket))];
            }
        }

        #endregion

        #region Constructor(s)

        /// <summary>
        /// The given sockets, handed over - and what could not be.
        /// </summary>
        /// <param name="Sockets">The sockets.</param>
        /// <param name="Problems">What was handed over and is no socket for a listener.</param>
        public SystemdSockets(IEnumerable<HandedOverSocket>  Sockets,
                              IEnumerable<String>?           Problems = null)
        {
            this.sockets   = [.. Sockets];
            this.Problems  = [.. Problems ?? []];
        }

        #endregion


        #region (static) Of(Systemd, Open = null, ForgetTheVariables = false)

        /// <summary>
        /// The sockets systemd says it handed over to this process.
        /// </summary>
        /// <param name="Systemd">What systemd told this process.</param>
        /// <param name="Open">The socket of a descriptor; the descriptor itself, on Linux, by default.</param>
        /// <param name="ForgetTheVariables">Whether LISTEN_PID, LISTEN_FDS and LISTEN_FDNAMES are taken out of the environment, and the descriptors closed on exec.</param>
        public static SystemdSockets Of(SystemdEnvironment      Systemd,
                                        Func<Int32, Socket>?    Open                = null,
                                        Boolean                 ForgetTheVariables  = false)
        {

            var descriptors = Systemd.ListenDescriptors;

            if (ForgetTheVariables && descriptors.Count > 0)
            {
                Environment.SetEnvironmentVariable("LISTEN_PID",     null);
                Environment.SetEnvironmentVariable("LISTEN_FDS",     null);
                Environment.SetEnvironmentVariable("LISTEN_FDNAMES", null);
            }

            if (descriptors.Count == 0)
                return None;

            Open ??= OpenDescriptor;

            var sockets   = new List<HandedOverSocket>();
            var problems  = new List<String>();

            foreach (var (descriptor, name) in descriptors)
            {

                if (ForgetTheVariables)
                    CloseOnExec(descriptor);

                try
                {

                    var socket = Open(descriptor);

                    // A datagram socket as well: what a name server answers
                    // UDP on, ListenDatagram=, taken with AllFor().
                    if (socket.SocketType     is not (SocketType.Stream or SocketType.Dgram) ||
                        socket.LocalEndPoint  is not IPEndPoint)
                    {
                        problems.Add($"The descriptor {descriptor} ('{name}') systemd handed over is no TCP or UDP socket on an IP address: ListenStream= or ListenDatagram= with a port, rather than ListenFIFO= or a path, is what a listener of the node takes.");
                        continue;
                    }

                    sockets.Add(new HandedOverSocket(name, socket));

                }
                catch (Exception e)
                {
                    problems.Add($"The descriptor {descriptor} ('{name}') systemd handed over could not be taken as a socket: {e.Message}");
                }

            }

            return new SystemdSockets(sockets, problems);

        }

        #endregion

        #region For(Port)

        /// <summary>
        /// The socket handed over for the given port - the one bound to it - or
        /// none; the same socket for the same port every time it is asked for.
        /// </summary>
        /// <param name="Port">The port of a listener of the node.</param>
        public HandedOverSocket? For(IPPort Port)
        {
            lock (padlock)
            {

                // A TCP socket: what every listener of a node accepts on.
                var socket = sockets.FirstOrDefault(handedOver => handedOver.Port == Port &&
                                                                  handedOver.Socket.SocketType == SocketType.Stream);

                if (socket is not null)
                    taken.Add(socket.Socket);

                return socket;

            }
        }

        #endregion

        #region AllFor(Port, SocketType)

        /// <summary>
        /// Every socket of the given type handed over for the given port - none,
        /// one, or one for each address family where the .socket unit binds
        /// both on a socket of its own; the same every time it is asked for.
        /// </summary>
        /// <remarks>
        /// For a listener that answers on several sockets of one port, as a name
        /// server answers DNS over UDP and over TCP on 53, and on IPv4 and IPv6.
        /// </remarks>
        /// <param name="Port">The port of the listener.</param>
        /// <param name="SocketType">Stream for TCP, Dgram for UDP.</param>
        public IReadOnlyList<HandedOverSocket> AllFor(IPPort      Port,
                                                      SocketType  SocketType)
        {
            lock (padlock)
            {

                var all = sockets.Where(handedOver => handedOver.Port == Port &&
                                                      handedOver.Socket.SocketType == SocketType).
                                  ToArray();

                foreach (var handedOver in all)
                    taken.Add(handedOver.Socket);

                return all;

            }
        }

        #endregion


        #region (private static) OpenDescriptor(Descriptor)

        private static Socket OpenDescriptor(Int32 Descriptor)
        {

            if (!OperatingSystem.IsLinux())
                throw new PlatformNotSupportedException("Sockets are handed over by systemd on Linux alone.");

            return new Socket(new SafeSocketHandle(Descriptor, ownsHandle: false));

        }

        #endregion

        #region (private static) CloseOnExec(Descriptor)

        private const Int32 F_GETFD    = 1;
        private const Int32 F_SETFD    = 2;
        private const Int32 FD_CLOEXEC = 1;

        [DllImport("libc", SetLastError = true)]
        private static extern Int32 fcntl(Int32 Descriptor, Int32 Command, Int32 Argument);

        /// <summary>
        /// Have the descriptor closed in whatever this process starts, as
        /// sd_listen_fds(3) does: systemd hands it over open on exec.
        /// </summary>
        private static void CloseOnExec(Int32 Descriptor)
        {

            if (!OperatingSystem.IsLinux())
                return;

            try
            {

                var flags = fcntl(Descriptor, F_GETFD, 0);

                if (flags >= 0)
                    fcntl(Descriptor, F_SETFD, flags | FD_CLOEXEC);

            }
            catch (Exception)
            {
                // Where libc cannot be asked, a process this one starts sees
                // the socket, and does nothing with it.
            }

        }

        #endregion

    }

}
