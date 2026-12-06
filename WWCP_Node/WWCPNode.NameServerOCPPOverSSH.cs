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

using System.Buffers.Binary;
using System.Collections.Concurrent;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SSH;

using cloud.charging.open.protocols.WWCP.Node.Connections;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// A name server over an OCPP connection that is ssh:// is asked over a
    /// channel of DNS-over-SSH of that connection first, and over OCPP only
    /// where its far end serves no DNS-over-SSH (white paper "DNS over OCPP",
    /// section 6.2 and decision Q9): the channel has its own flow control, and
    /// the queries do not wait behind OCPP messages.
    /// </summary>
    public partial class WWCPNode
    {

        #region Data

        /// <summary>
        /// How long the far end of a connection over ssh:// that refused the
        /// subsystem of DNS-over-SSH is asked over OCPP alone, before the
        /// channel is tried again.
        /// </summary>
        public static readonly TimeSpan DNSOverSSHChannelRetry = TimeSpan.FromMinutes(15);

        // The connections whose far end refused the subsystem, and when.
        private readonly ConcurrentDictionary<String, DateTimeOffset> dnsOverSSHChannelRefused = new (StringComparer.OrdinalIgnoreCase);

        #endregion


        #region (private) AskOverSSHChannelAsync(Connection, Queries, Timeout, CancellationToken)

        /// <summary>
        /// Ask the given queries over a channel of DNS-over-SSH of the SSH
        /// connection the given connection over ssh:// is a channel of - one
        /// after the other, each framed as over TCP, the answers in their order.
        /// </summary>
        /// <returns>
        /// The answers; TimedOut where they did not come in time; or null where
        /// the queries go over OCPP instead: the host is no SSH peer of this
        /// node, its connection is not shared now, its far end refused the
        /// subsystem not long ago or now, or the channel failed.
        /// </returns>
        private async Task<DNSOverConnectionAnswer?> AskOverSSHChannelAsync(ConnectionEntry        Connection,
                                                                            IReadOnlyList<Byte[]>  Queries,
                                                                            TimeSpan               Timeout,
                                                                            CancellationToken      CancellationToken)
        {

            if (!DomainName.TryParse(Connection.URL.Host.ToString(), out var host, out _) || host is null || SSHPeerTo(host) is null)
                return null;

            if (dnsOverSSHChannelRefused.TryGetValue(Connection.Id, out var refusedAt) &&
                TimeProvider.GetUtcNow() - refusedAt < DNSOverSSHChannelRetry)
                return null;

            // A query shorter than its header is none, and goes the way it came.
            if (Queries.Any(query => query.Length < 12 || query.Length > UInt16.MaxValue))
                return null;

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
            timeout.CancelAfter(Timeout);

            SshMuxChannel? channel = null;

            try
            {

                var ssh  = await SharedSSHConnectionTo(host, DNSServer.SSHSubsystemName, timeout.Token).ConfigureAwait(false);
                channel  = await ssh.OpenSubsystem(DNSServer.SSHSubsystemName, timeout.Token).ConfigureAwait(false);

                dnsOverSSHChannelRefused.TryRemove(Connection.Id, out _);

                var answers  = new List<Byte[]>(Queries.Count);
                var length   = new Byte[2];

                foreach (var query in Queries)
                {

                    var framed = new Byte[2 + query.Length];
                    BinaryPrimitives.WriteUInt16BigEndian(framed, (UInt16) query.Length);
                    query.CopyTo(framed, 2);

                    await channel.SendDataAsync(framed, timeout.Token).ConfigureAwait(false);

                    await channel.Input.ReadExactlyAsync(length, timeout.Token).ConfigureAwait(false);

                    var answer = new Byte[BinaryPrimitives.ReadUInt16BigEndian(length)];
                    await channel.Input.ReadExactlyAsync(answer, timeout.Token).ConfigureAwait(false);

                    // One query at a time, so the answer is to this one: the same ID.
                    if (answer.Length < 12 || answer[0] != query[0] || answer[1] != query[1])
                        throw new IOException($"The channel of DNS-over-SSH answered a query with ID {BinaryPrimitives.ReadUInt16BigEndian(query)} with one of another ID.");

                    answers.Add(answer);

                }

                return DNSOverConnectionAnswer.Answered(answers);

            }
            catch (SshSubsystemRefusedException)
            {
                dnsOverSSHChannelRefused[Connection.Id] = TimeProvider.GetUtcNow();
                Log.Debug($"DNS: the far end of '{Connection.Id}' serves no DNS-over-SSH; its name server is asked over OCPP, and the channel tried again in {DNSOverSSHChannelRetry.TotalMinutes} min.", Kind.Tag, "dns", "ssh");
                return null;
            }
            catch (OperationCanceledException) when (timeout.IsCancellationRequested && !CancellationToken.IsCancellationRequested)
            {
                return DNSOverConnectionAnswer.Failed(DNSOverConnectionStatus.TimedOut, $"No answer over the channel of DNS-over-SSH of '{Connection.Id}' within {Timeout.TotalSeconds} s.");
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                Log.Debug($"DNS: the channel of DNS-over-SSH of '{Connection.Id}' was not used ({e.Message}); its name server is asked over OCPP.", Kind.Tag, "dns", "ssh");
                return null;
            }
            finally
            {
                if (channel is not null)
                {
                    try
                    {
                        await channel.CloseAsync(CancellationToken.None).ConfigureAwait(false);
                    }
                    catch (Exception)
                    {
                        // Closed already, with its connection.
                    }
                }
            }

        }

        #endregion

    }

}
