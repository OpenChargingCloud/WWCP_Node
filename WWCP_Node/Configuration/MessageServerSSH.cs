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

using System.Diagnostics.CodeAnalysis;

using Newtonsoft.Json.Linq;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Configuration
{

    /// <summary>
    /// The "ssh" object of the section of a server others connect to (see
    /// <see cref="MessageServerConfiguration"/>): the protocol over the SSH
    /// subsystem of its own on the SSH server of the node, beside the WebSocket
    /// port - "ocpp@open.charging.cloud", say, or "ocpi@open.charging.cloud".
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>No port of its own.</b> The SSH server is the node's, the one that
    /// serves the command line and SFTP, and its port is the "ssh" section's.
    /// What is said here is whether it serves the protocol as well, and how.
    /// </para>
    /// <para>
    /// <b>Switched off unless somebody says otherwise</b>, for the reason the
    /// WebSocket server is: it is a way in from a network. And only while the
    /// WebSocket server is switched on: the two are one server, reached two
    /// ways. Who may come in is its logins'.
    /// </para>
    /// <para>
    /// As in every section, null means "the file does not say".
    /// </para>
    /// </remarks>
    /// <param name="Enabled">Whether a client may connect over SSH as well.</param>
    /// <param name="Subprotocols">Which subprotocols are offered over SSH; those of the WebSocket port where null.</param>
    /// <param name="MaxMessageSize">The largest message taken and sent over SSH, in bytes.</param>
    /// <param name="PingEvery">How often a connection is pinged over SSH, which is how a client that went away is noticed.</param>
    public sealed record MessageServerSSH(Boolean?                Enabled          = null,
                                          IReadOnlyList<String>?  Subprotocols     = null,
                                          UInt32?                 MaxMessageSize   = null,
                                          TimeSpan?               PingEvery        = null)
    {

        #region Data

        /// <summary>
        /// The name of this object inside its section.
        /// </summary>
        public const String  FieldName              = "ssh";

        /// <summary>
        /// The largest message, when nothing says otherwise: 64 MiB, what the
        /// SSH message protocol takes by default and what a WebSocket takes, so
        /// that a message that got in over one gets out over the other.
        /// </summary>
        public const UInt32  DefaultMaxMessageSize  = 64 * 1024 * 1024;

        /// <summary>
        /// The smallest largest message that may be configured: no less than
        /// what a firmware update's certificate chain needs.
        /// </summary>
        public const UInt32  MinMaxMessageSize      = 64 * 1024;

        /// <summary>
        /// The largest largest message that may be configured: no more than a
        /// mistyped number should be able to reserve.
        /// </summary>
        public const UInt32  MaxMaxMessageSize      = 64 * 1024 * 1024;

        #endregion

        #region Properties

        /// <summary>
        /// Whether a client may connect over SSH.
        /// </summary>
        public Boolean IsEnabled
            => Enabled == true;

        /// <summary>
        /// Whether this object says anything at all.
        /// </summary>
        public Boolean IsEmpty

            => !Enabled.HasValue         &&
                Subprotocols   is null   &&
               !MaxMessageSize.HasValue  &&
               !PingEvery.HasValue;

        #endregion


        #region (static) TryParse(JSON, Path, out SSH, out Error, KnownSubprotocols = null, NodeNoun = null)

        /// <summary>
        /// The "ssh" object, or the one sentence that says what is wrong with it.
        /// </summary>
        /// <param name="JSON">The object, as the file has it.</param>
        /// <param name="Path">Where it is in the file, for what is said of it: "webSocketServer.ssh".</param>
        /// <param name="SSH">The object.</param>
        /// <param name="Error">What is wrong with it.</param>
        /// <param name="KnownSubprotocols">The subprotocols the node speaks; any where null.</param>
        /// <param name="NodeNoun">What the node is called where something is said of it.</param>
        public static Boolean TryParse(JObject                                     JSON,
                                       String                                      Path,
                                       [NotNullWhen(true)]  out MessageServerSSH?  SSH,
                                       [NotNullWhen(false)] out String?            Error,
                                       IReadOnlyList<String>?                      KnownSubprotocols   = null,
                                       String?                                     NodeNoun            = null)
        {

            SSH = null;

            if (!ConfigurationReader.TryReadBoolean(JSON, "enabled",           Path, out var enabled, out Error) ||
                !ConfigurationReader.TryReadStrings(JSON, "subprotocols",      Path, MessageServerConfiguration.MaxSubprotocols, MessageServerConfiguration.MaxSubprotocolLength, out var subprotocols, out Error) ||
                !ConfigurationReader.TryReadUInt32 (JSON, "maxMessageSize",    Path, MinMaxMessageSize, MaxMaxMessageSize, out var maxMessageSize, out Error) ||
                !ConfigurationReader.TryReadSeconds(JSON, "pingEverySeconds",  Path, MessageServerConfiguration.MinPingEverySeconds, MessageServerConfiguration.MaxPingEverySeconds, out var pingEvery, out Error))
            {
                return false;
            }

            if (subprotocols is not null &&
                !MessageServerConfiguration.TryCheckSubprotocols(subprotocols, $"{Path}.subprotocols", "or leave it out to offer those of the WebSocket port", KnownSubprotocols, NodeNoun, out subprotocols, out Error))
            {
                return false;
            }

            SSH = new MessageServerSSH(
                      enabled,
                      subprotocols,
                      maxMessageSize,
                      pingEvery
                  );

            Error = null;
            return true;

        }

        #endregion

        #region Merge(Update) / Effective(DefaultPingEvery)

        /// <summary>
        /// This object with what the update mentions written over it.
        /// </summary>
        /// <param name="Update">What is changed.</param>
        public MessageServerSSH Merge(MessageServerSSH? Update)

            => Update is null
                   ? this
                   : new MessageServerSSH(
                         Update.Enabled         ?? Enabled,
                         Update.Subprotocols    ?? Subprotocols,
                         Update.MaxMessageSize  ?? MaxMessageSize,
                         Update.PingEvery       ?? PingEvery
                     );

        /// <summary>
        /// This object with every field filled in - but the subprotocols, which
        /// stay null where nothing says them: then they are the WebSocket
        /// port's, whatever those are; and the pings, where neither this object
        /// nor its section says them: then they are the transport's own.
        /// </summary>
        /// <param name="DefaultPingEvery">How often the WebSocket port pings, where this object says nothing.</param>
        public MessageServerSSH Effective(TimeSpan? DefaultPingEvery = null)

            => new (
                   Enabled         ?? false,
                   Subprotocols,
                   MaxMessageSize  ?? DefaultMaxMessageSize,
                   PingEvery       ?? DefaultPingEvery
               );

        #endregion

        #region NeedsARestartFor(Update)

        /// <summary>
        /// Which of the fields in an update wait for the next start.
        /// </summary>
        /// <remarks>
        /// Switching it on and off is not among them: the subsystem is served
        /// or no longer served while the SSH server runs, and the sessions it
        /// served end when it is switched off. The subprotocols, the message
        /// size and the pings are those of the server of the subsystem, which
        /// is built at the start, as the WebSocket port's are.
        /// </remarks>
        /// <param name="Update">What is changed.</param>
        public IReadOnlyList<String> NeedsARestartFor(MessageServerSSH Update)
        {

            var fields = new List<String>();

            if (Update.Subprotocols is not null &&
                (Subprotocols is null || !Update.Subprotocols.SequenceEqual(Subprotocols)))
                fields.Add($"{FieldName}.subprotocols");

            if (Update.MaxMessageSize.HasValue && Update.MaxMessageSize != MaxMessageSize)
                fields.Add($"{FieldName}.maxMessageSize");

            if (Update.PingEvery.HasValue && Update.PingEvery != PingEvery)
                fields.Add($"{FieldName}.pingEverySeconds");

            return fields;

        }

        #endregion

        #region ToJSON()

        /// <summary>
        /// The object as it is written to the file: what it says, and nothing
        /// it was not told.
        /// </summary>
        public JObject ToJSON()
        {

            var json = new JObject();

            if (Enabled.HasValue)         json.Add("enabled",           Enabled.Value);
            if (Subprotocols is not null) json.Add("subprotocols",      new JArray(Subprotocols));
            if (MaxMessageSize.HasValue)  json.Add("maxMessageSize",    MaxMessageSize.Value);
            if (PingEvery.HasValue)       json.Add("pingEverySeconds",  PingEvery.Value.TotalSeconds);

            return json;

        }

        #endregion

        #region (override) ToString()

        /// <inheritdoc/>
        public override String ToString()

            => IsEnabled
                   ? $"over SSH as well{(Subprotocols is not null ? $", speaking {String.Join(" and ", Subprotocols)}" : "")}"
                   : "not over SSH";

        #endregion

    }

}
