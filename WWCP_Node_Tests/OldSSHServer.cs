/*
 * Copyright (c) 2014-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of WWCP Node <https://github.com/OpenChargingCloud/WWCP_Node>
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
using org.GraphDefined.Vanaheimr.Hermod.SSH;

using cloud.charging.open.protocols.WWCP.Node.TestKit;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// An SSH server from before strict KEX - an OpenSSH older than 9.6, open
    /// to Terrapin (CVE-2023-48795): it answers every connection with a
    /// KEXINIT without the marker "kex-strict-s-v00@openssh.com", and waits
    /// for the client to go. A server that can do no more is all a client
    /// needs that refuses it at that point, before any host key is shown.
    /// </summary>
    internal sealed class OldSSHServer : IAsyncDisposable
    {

        private readonly Socket                   listening;
        private readonly CancellationTokenSource  stop        = new();
        private readonly Task                     serving;
        private          Int32                    connections;

        /// <summary>
        /// The port it listens on, on the loopback interface.
        /// </summary>
        public IPPort  Port
            => TestSockets.PortOf(listening);

        /// <summary>
        /// How many connections it was sent its KEXINIT over.
        /// </summary>
        public Int32   Connections
            => Volatile.Read(ref connections);

        private OldSSHServer()
        {
            listening  = TestSockets.ListeningTCP();
            serving    = Serve();
        }

        /// <summary>
        /// An old server listening on a port of its own.
        /// </summary>
        public static OldSSHServer Start()
            => new();

        private async Task Serve()
        {

            var running = new List<Task>();

            while (!stop.IsCancellationRequested)
            {

                Socket accepted;

                try
                {
                    accepted = await listening.AcceptAsync(stop.Token);
                }
                catch (Exception)
                {
                    break;
                }

                running.Add(Task.Run(async () => {

                    using var socket = accepted;

                    try
                    {

                        var pipe = DuplexPipe.FromStream(new NetworkStream(socket, ownsSocket: false));

                        await SshVersionExchange.WriteAsync(pipe.Output, SshIdentificationString.Parse("SSH-2.0-OpenSSH_9.3"));
                        await SshVersionExchange.ReadAsync (pipe.Input);

                        SshPacketFraming.WritePacket(pipe.Output, NullTransportCipher.Instance, KexInitMessage.CreateLocal(IsServer: true, Initial: false).Encode());
                        await pipe.Output.FlushAsync();

                        Interlocked.Increment(ref connections);

                        while (true)
                        {
                            var read = await pipe.Input.ReadAsync(stop.Token);
                            pipe.Input.AdvanceTo(read.Buffer.End);
                            if (read.IsCompleted)
                                return;
                        }

                    }
                    catch (Exception)
                    { }

                }));

            }

            await Task.WhenAll(running);

        }

        public async ValueTask DisposeAsync()
        {
            stop.Cancel();
            listening.Close();
            await serving;
            listening.Dispose();
            stop.Dispose();
        }

    }

}
