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

using Newtonsoft.Json.Linq;

using cloud.charging.open.protocols.WWCP.Node.Serving;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.Logins;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// What came of a change of a server others connect to: whether it was
    /// made, what is wrong with it where not, whether that was the
    /// configuration file's, and which of its fields wait for the next start.
    /// </summary>
    /// <param name="Changed">Whether it is written and in effect - or waits for the request that asked for it to be answered.</param>
    /// <param name="Error">What is wrong with it, where it was not made.</param>
    /// <param name="NotSaved">Whether the configuration file could not be read or written: nothing about the change was wrong, and nothing was changed.</param>
    /// <param name="WaitingForARestart">The fields saved and not in effect.</param>
    public sealed record MessageServerChange(Boolean                Changed,
                                             String?                Error,
                                             Boolean                NotSaved,
                                             IReadOnlyList<String>  WaitingForARestart)
    {

        /// <summary>
        /// Not made, for the given reason.
        /// </summary>
        public static MessageServerChange Refused(String Error, Boolean NotSaved = false)
            => new (false, Error, NotSaved, []);

    }


    public partial class WWCPNode
    {

        #region Data

        /// <summary>
        /// One change of a server at a time: two read, merged and written at
        /// once would each write what the other did not see.
        /// </summary>
        private readonly SemaphoreSlim messageServerChanges = new (1, 1);

        #endregion


        #region TryUpdateMessageServer(Server, JSON, TakesEffectAfter = null)

        /// <summary>
        /// Change a server others connect to by the fields of its section
        /// given - what is said, and nothing else: written to the configuration
        /// file first, and then put into effect.
        /// </summary>
        /// <remarks>
        /// <para>
        /// Written first, as everywhere in a node: a change put into effect and
        /// not written down is a change that is gone at the next start without
        /// anybody noticing.
        /// </para>
        /// <para>
        /// What can be put into effect now is - the server switched on or off,
        /// the ways in, SSH, HTTP/3, what is logged -, and what is decided when
        /// the port opens is said as waiting for the next start, rather than
        /// quietly not done.
        /// </para>
        /// <para>
        /// A server hosted on the port of another has the port, the door and
        /// the ways in of that one: of its own section only the subprotocols
        /// it offers are changed here.
        /// </para>
        /// </remarks>
        /// <param name="Server">The server.</param>
        /// <param name="JSON">The fields of its section to change, as the file writes them.</param>
        /// <param name="TakesEffectAfter">What switching the server, SSH or HTTP/3 on or off, or opening the port anew, waits for - the answer to the request that asked for it, which a connection dropped before would take with it; at once where null.</param>
        public async Task<MessageServerChange> TryUpdateMessageServer(InboundServer  Server,
                                                                      JObject        JSON,
                                                                      Task?          TakesEffectAfter   = null)
        {

            if (!MessageServerConfiguration.TryParse(JSON,
                                                     Server.Setup.SectionName,
                                                     out var update,
                                                     out var error,
                                                     Server.KnownSubprotocols is { Count: > 0 } known ? known : null,
                                                     NodeNoun))
                return MessageServerChange.Refused(error);

            if (WhyMessageServerUpdateIsRefused(Server, update) is String refused)
                return MessageServerChange.Refused(refused);

            await messageServerChanges.WaitAsync();

            try
            {

                // Everything this refuses is the file's: read, merged, written.
                if (!ConfigFile.TryMergeSection(Server.Setup.SectionName, update.ToJSON(), out error))
                    return MessageServerChange.Refused(error, NotSaved: true);

                Server.UpdateSettings(update);

                if (TakesEffectAfter is null)
                    await Server.ApplySettings();

                else
                    _ = TakesEffectAfter.ContinueWith(async _ => {
                            try
                            {
                                await Server.ApplySettings();
                            }
                            catch (Exception e)
                            {
                                Log.Warning($"{Server.Name} could not take what was saved: {e.Message}", [.. Server.Setup.LogTags, "config"]);
                            }
                        }, TaskScheduler.Default);

                var waiting = Server.WaitingForARestart;

                Log.Notice($"{Server.Name} was reconfigured: {update}." +
                           (waiting.Count > 0
                                ? $" {String.Join(", ", waiting)} take effect at the next start."
                                : ""),
                           [.. Server.Setup.LogTags, "config"]);

                MessageServerReconfigured(Server, update);

                return new MessageServerChange(true, null, false, waiting);

            }
            finally
            {
                messageServerChanges.Release();
            }

        }

        #endregion

        #region (protected internal virtual) WhyMessageServerUpdateIsRefused(Server, Update)

        /// <summary>
        /// Why the given change of a server is not made, before anything is
        /// written - or null, where it may be.
        /// </summary>
        /// <remarks>
        /// <para>
        /// Refused by every node: a port nobody could come through - only ways
        /// in over TLS, and nothing to present -, a window for logging message
        /// contents that is over before it begins, and of a server hosted on
        /// the port of another anything but its subprotocols.
        /// </para>
        /// <para>
        /// A kind of node says more by overriding it, and asks this first.
        /// </para>
        /// </remarks>
        /// <param name="Server">The server.</param>
        /// <param name="Update">What is changed.</param>
        protected internal virtual String? WhyMessageServerUpdateIsRefused(InboundServer               Server,
                                                                           MessageServerConfiguration  Update)
        {

            if (Server.Host is InboundServer host &&
                !(Update with { Subprotocols = null }).IsEmpty)
                return $"{Server.Name} is served on the port of {host.Name}, and has its port, its door and its ways in: " +
                       $"change those of {host.Name}. Of its own, only the subprotocols it offers are changed here.";

            if (Update.ClientAuthentication is { Count: > 0 } ways &&
                ways.All(way => way.IsOverTLS()) &&
                !Server.HasCertificate)
                return $"Every way in that is left needs TLS, and {Server.Name} has no server certificate yet. Make a TLS server identity " +
                       $"for the listener '{Server.Setup.Listener}' on the Server identities page, or a server key of it for the clients " +
                        "to pin, or allow HTTP authentication without TLS as well.";

            if (Update.Logging?.Payloads == true &&
                Update.Logging.PayloadsUntil <= TimeProvider.GetUtcNow())
                return $"The window for logging message contents ends at {Update.Logging.PayloadsUntil:yyyy-MM-dd HH:mm}'Z', " +
                       $"which by this {NodeNoun}'s clock has already passed - it is now {TimeProvider.GetUtcNow():yyyy-MM-dd HH:mm}'Z'.";

            return null;

        }

        #endregion

        #region (protected internal virtual) MessageServerReconfigured(Server, Update)

        /// <summary>
        /// The given change of a server was written and put into effect - or
        /// waits for the answer that asked for it: what a kind of node keeps
        /// beside the section, as OCPP's Device Model, follows here. Nothing
        /// by default.
        /// </summary>
        /// <param name="Server">The server.</param>
        /// <param name="Update">What was changed.</param>
        protected internal virtual void MessageServerReconfigured(InboundServer               Server,
                                                                  MessageServerConfiguration  Update)
        { }

        #endregion

    }

}
