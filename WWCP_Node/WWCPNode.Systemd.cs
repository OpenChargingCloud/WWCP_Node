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

using org.GraphDefined.Vanaheimr.Hermod;

using cloud.charging.open.protocols.WWCP.Node.Systemd;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// What a node does with what systemd gives it beside its environment:
    /// the sockets of a .socket unit that started it (socket activation), and
    /// SIGHUP, which 'systemctl reload' sends (<see cref="Reload"/>).
    /// </summary>
    public partial class WWCPNode
    {

        #region Properties

        /// <summary>
        /// The sockets systemd handed over to this process, which the listeners
        /// of this node take by their ports when it starts - see <see cref="SystemdSockets"/>.
        /// Set before the start, for the tests; what systemd handed over by default.
        /// </summary>
        public SystemdSockets  HandedOverSockets    { get; set; } = SystemdSockets.Current;

        #endregion


        #region HandedOverSocketFor(Port, What)

        /// <summary>
        /// The socket systemd handed over for the given port, for a listener to
        /// accept on rather than binding one of its own - said in the log - or
        /// none.
        /// </summary>
        /// <remarks>
        /// For every listener of the node, and for those a kind of node opens
        /// in its <see cref="OnListening"/>.
        /// </remarks>
        /// <param name="Port">The port of the listener.</param>
        /// <param name="What">What the listener is, as the log says it: "The web interface".</param>
        public Socket? HandedOverSocketFor(IPPort  Port,
                                           String  What)
        {

            if (HandedOverSockets.For(Port) is not HandedOverSocket handedOver)
                return null;

            Log.Notice($"{What} accepts on the socket systemd handed over: {handedOver}.", "systemd");

            return handedOver.Socket;

        }

        #endregion

        #region HandedOverSocketsFor(Port, SocketType, What)

        /// <summary>
        /// Every socket of the given type systemd handed over for the given
        /// port - one for each address family the .socket unit binds on a
        /// socket of its own - for a listener to answer on rather than binding
        /// its own; said in the log. None where systemd handed over none.
        /// </summary>
        /// <remarks>
        /// For a listener that is not one TCP socket: a name server answers
        /// DNS over UDP (ListenDatagram=) and over TCP (ListenStream=) on the
        /// same port.
        /// </remarks>
        /// <param name="Port">The port of the listener.</param>
        /// <param name="SocketType">Stream for TCP, Dgram for UDP.</param>
        /// <param name="What">What the listener is, as the log says it: "DNS over UDP".</param>
        public IReadOnlyList<Socket> HandedOverSocketsFor(IPPort      Port,
                                                          SocketType  SocketType,
                                                          String      What)
        {

            var handedOver = HandedOverSockets.AllFor(Port, SocketType);

            if (handedOver.Count > 0)
                Log.Notice($"{What} answers on the socket(s) systemd handed over: {String.Join(", ", handedOver)}.", "systemd");

            return [ .. handedOver.Select(socket => socket.Socket) ];

        }

        #endregion

        #region (private) SayWhatSystemdHandedOver()

        /// <summary>
        /// Say what systemd handed over that is no socket for a listener, and
        /// every socket no listener took: nobody is accepted on it.
        /// </summary>
        private void SayWhatSystemdHandedOver()
        {

            foreach (var problem in HandedOverSockets.Problems)
                Log.Warning(problem, "systemd");

            foreach (var socket in HandedOverSockets.Untaken)
                Log.Warning($"systemd handed over the socket {socket}, and no listener of this {NodeNoun} is on port {socket.Port}: " +
                             "nobody is accepted on it. The ListenStream= and ListenDatagram= of the .socket unit are the ports of the configuration, " +
                             "as --systemd-socket writes them.",
                            "systemd");

        }

        #endregion


        #region Reload()

        /// <summary>
        /// Read again what this node keeps in files and may change while it
        /// runs - what 'systemctl reload' asks for, with SIGHUP.
        /// </summary>
        /// <remarks>
        /// <para>
        /// The log file is opened anew, for logrotate. The certificate store is
        /// read again, and every listener shows the certificate it is to show
        /// now; so are the PEM files the web interface shows a certificate of,
        /// where it shows one of files. The connections are read again, of
        /// whatever store the node has - made again where they changed, by whoever follows the store - and the
        /// chains each message server accepts. Then whatever the kind of node
        /// reads again, <see cref="OnReload"/>.
        /// </para>
        /// <para>
        /// Not the configuration file: its ports and addresses are had by the
        /// sockets that listen, which a restart gives up and takes anew.
        /// </para>
        /// <para>
        /// What cannot be read is said, and the rest read all the same: a
        /// reload that fails halfway leaves the node running as it was.
        /// </para>
        /// </remarks>
        public async Task Reload()
        {

            Log.Notice($"Reloading: the log file, the certificates, the connections and the accepted chains of this {NodeNoun}.", "systemd");

            void Step(String What, Action Do)
            {
                try
                {
                    Do();
                }
                catch (Exception e)
                {
                    Log.Warning($"Reloading {What} failed: {e.Message}", "systemd");
                }
            }

            Step("the log file", () => fileLog?.Reopen());

            Step("the certificates", () => {
                Certificates.Reload();
                ListenerCertificates.Check();
            });

            // The PEM files of --https-cert and --https-key, or of the "web"
            // section: at once, not only within the ten seconds they are looked
            // at again by themselves - certbot's deploy hook reloads, and checks.
            Step("the certificate of the web interface", () => WebCertificate?.Reload());

            // Of a store the kind of node made itself as well, as a charging
            // station does, and not only of one it has from UseConnections.
            if (Connections is not null)
                Step("the connections", Connections.Reload);

            foreach (var server in InboundServers)
                Step($"the accepted chains of {server.Name}", server.ClientTrust.Reload);

            try
            {

                if (connectsByItself)
                    await ApplyConnectionChanges();

                await OnReload();

            }
            catch (Exception e)
            {
                Log.Warning($"Reloading failed: {e.Message}", "systemd");
            }

            Log.Notice("Reloaded.", "systemd");

        }

        #endregion

        #region (protected virtual) OnReload()

        /// <summary>
        /// What a node of a particular kind reads again on a reload, after the
        /// node's own: nothing, unless it overrides this.
        /// </summary>
        protected virtual Task OnReload()
            => Task.CompletedTask;

        #endregion

    }

}
