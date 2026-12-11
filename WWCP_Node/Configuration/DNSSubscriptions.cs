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

using System.Diagnostics.CodeAnalysis;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Configuration
{

    /// <summary>
    /// Whether a node subscribes at one of its name servers (white paper "DNS Push for
    /// OCPP", sections 6.1 and 7.1): "push" and "pushPort" of an entry of "dns.servers",
    /// as DNSServerController.Push and PushPort, and "dns.&lt;n&gt;.push" and
    /// ".pushPort" over OCPP 1.6.
    /// </summary>
    /// <param name="Push">Whether the node subscribes there; null where the entry does not say, which is no.</param>
    /// <param name="PushPort">Over TLS: the port of DNS Push, dialled where the connection for queries takes no subscription; null where the entry does not say, which is 5352.</param>
    public sealed record DNSServerPush(Boolean?  Push,
                                       IPPort?   PushPort)
    {

        #region Data

        /// <summary>
        /// The key of whether the node subscribes there.
        /// </summary>
        public const String PushKey      = "push";

        /// <summary>
        /// The key of the port of DNS Push.
        /// </summary>
        public const String PushPortKey  = "pushPort";

        /// <summary>
        /// The port of DNS Push over TLS (RFC 8765 §6.1).
        /// </summary>
        public static readonly IPPort DefaultPushPort = IPPort.Parse(5352);

        #endregion

        #region Properties

        /// <summary>
        /// Whether the node subscribes there.
        /// </summary>
        public Boolean  IsOn
            => Push == true;

        /// <summary>
        /// The port of DNS Push over TLS in effect.
        /// </summary>
        public IPPort   PushPortInEffect
            => PushPort ?? DefaultPushPort;

        #endregion


        #region (static) TryParse(JSON, Path, Server, out ServerPush, out Error)

        /// <summary>
        /// "push" and "pushPort" of one entry of "dns.servers"; null where it says
        /// neither. Over TLS, SSH and OCPP alone, and "pushPort" over TLS alone: over
        /// SSH the subscription goes in the channel the queries go in, over OCPP in
        /// SubscribeDNS on the connection the queries go over.
        /// </summary>
        /// <param name="JSON">The entry.</param>
        /// <param name="Path">Where it is, for the error, e.g. "dns.servers[2]".</param>
        /// <param name="Server">The name server the entry was read as.</param>
        /// <param name="ServerPush">What it says.</param>
        /// <param name="Error">Why it was refused.</param>
        public static Boolean TryParse(JObject                           JSON,
                                       String                            Path,
                                       DNSServerConfig                   Server,
                                       out DNSServerPush?                ServerPush,
                                       [NotNullWhen(false)] out String?  Error)
        {

            ServerPush = null;

            if (!ConfigurationReader.TryReadBoolean(JSON, PushKey,      Path, out var push,     out Error) ||
                !ConfigurationReader.TryReadPort   (JSON, PushPortKey,  Path, out var pushPort, out Error))
            {
                return false;
            }

            if (push is null && pushPort is null)
                return true;

            if (push == true && Server.Transport is not (DNSTransport.TLS or DNSTransport.SSH or DNSTransport.Delegated))
            {
                Error = $"'{Path}.{PushKey}': a node subscribes at a name server over TLS, SSH or OCPP, and this one is asked over {TransportOf(Server)}.";
                return false;
            }

            if (pushPort is not null && Server.Transport != DNSTransport.TLS)
            {
                Error = $"'{Path}.{PushPortKey}' is the port of DNS Push over TLS, and this name server is asked over {TransportOf(Server)}.";
                return false;
            }

            ServerPush = new DNSServerPush(push, pushPort);
            return true;

        }

        private static String TransportOf(DNSServerConfig Server)

            => Server.Transport == DNSTransport.Delegated
                   ? DNSOverOCPP.Transport
                   : Server.Transport.ToString();

        #endregion

        #region WriteInto(JSON)

        /// <summary>
        /// Write what this says into the given entry, in the keys the file writes it under.
        /// </summary>
        public void WriteInto(JObject JSON)
        {

            if (Push.    HasValue)
                JSON[PushKey]      = Push.Value;

            if (PushPort.HasValue)
                JSON[PushPortKey]  = PushPort.Value.ToUInt16();

        }

        #endregion

        #region (static) KeptBy(JSON)

        /// <summary>
        /// Whether a server sent without "push" and "pushPort" keeps what it had: a page or
        /// a tool that knows nothing of them does not take them away.
        /// </summary>
        public static Boolean KeptBy(JObject JSON)

            => !JSON.ContainsKey(PushKey) && !JSON.ContainsKey(PushPortKey);

        #endregion

    }


    /// <summary>
    /// A name and a record type a node subscribes to (white paper "DNS Push for OCPP",
    /// section 6.1): one of "dns.pushNames", or a name it dials.
    /// </summary>
    /// <param name="Name">The name.</param>
    /// <param name="Type">The record type.</param>
    public sealed record DNSPushName(DNSServiceName          Name,
                                     DNSResourceRecordTypes  Type)
    {

        #region Data

        /// <summary>
        /// The key of the names subscribed to besides those dialled.
        /// </summary>
        public const String  NamesKey             = "pushNames";

        /// <summary>
        /// The key of the time within which a node leaves a target whose records were
        /// removed.
        /// </summary>
        public const String  MoveSpreadKey        = "pushMoveSpread";

        /// <summary>
        /// The most names a node subscribes to, those it dials and "dns.pushNames"
        /// together (section 6.1).
        /// </summary>
        public const Int32   MaxNames             = 16;

        /// <summary>
        /// The default of "dns.pushMoveSpread" (section 7.2).
        /// </summary>
        public static readonly TimeSpan DefaultMoveSpread = TimeSpan.FromSeconds(600);

        /// <summary>
        /// The most "dns.pushMoveSpread" may say, in seconds (section 7.2).
        /// </summary>
        public const UInt32  MaxMoveSpreadSeconds = 86400;

        #endregion


        #region (static) TryParse(Text, out Name, out Error)

        /// <summary>
        /// "&lt;name&gt;/&lt;type&gt;", e.g. "_ntske._tcp.time.example.org/SRV". A type
        /// of a query alone - ANY, AXFR, IXFR, OPT and the like - is refused: a node
        /// subscribes to records.
        /// </summary>
        public static Boolean TryParse(String                                 Text,
                                       [NotNullWhen(true)]  out DNSPushName?  Name,
                                       [NotNullWhen(false)] out String?       Error)
        {

            Name   = null;
            Error  = null;

            var slash = Text.LastIndexOf('/');

            if (slash <= 0 || slash == Text.Length - 1)
            {
                Error = $"'{Text}' is not a name and a record type, as in \"csms.example.org/HTTPS\".";
                return false;
            }

            var typeText = Text[(slash + 1)..].Trim();

            if (!typeText.All(Char.IsAsciiLetterOrDigit) || !typeText.Any(Char.IsAsciiLetter) ||
                !Enum.TryParse<DNSResourceRecordTypes>(typeText, ignoreCase: true, out var type) ||
                !Enum.IsDefined(type))
            {
                Error = $"'{typeText}' of '{Text}' is no record type.";
                return false;
            }

            if (type == DNSResourceRecordTypes.OPT || (UInt16) type >= (UInt16) DNSResourceRecordTypes.TKEY)
            {
                Error = $"'{Text}': {type} is a type of a query, not of records a node could subscribe to.";
                return false;
            }

            if (!DNSServiceName.TryParse(Text[..slash].Trim(), out var name, out var why))
            {
                Error = $"'{Text[..slash].Trim()}' of '{Text}' is no name: {why}";
                return false;
            }

            Name = new DNSPushName(name, type);
            return true;

        }

        #endregion

        #region (static) TryParseNames(JSON, Path, out Names, out Error)

        /// <summary>
        /// "dns.pushNames": at most 16, none twice.
        /// </summary>
        public static Boolean TryParseNames(JObject                                 JSON,
                                            String                                  Path,
                                            out IReadOnlyList<DNSPushName>?         Names,
                                            [NotNullWhen(false)] out String?        Error)
        {

            Names = null;

            if (!ConfigurationReader.TryReadStrings(JSON, NamesKey, Path, MaxNames, 300, out var texts, out Error))
                return false;

            if (texts is null)
                return true;

            var names = new List<DNSPushName>();

            foreach (var text in texts)
            {

                if (!TryParse(text, out var name, out Error))
                {
                    Error = $"'{Path}.{NamesKey}': {Error}";
                    return false;
                }

                if (names.Contains(name))
                {
                    Error = $"'{Path}.{NamesKey}' names '{name}' twice.";
                    return false;
                }

                names.Add(name);

            }

            Names = names;
            return true;

        }

        #endregion


        #region Equals / GetHashCode / ToString

        /// <summary>
        /// The same name, whatever its case and its root's dot, and the same type.
        /// </summary>
        public Boolean Equals(DNSPushName? Other)

            => Other is not null &&
               Type == Other.Type &&
               String.Equals(Name.FullName.TrimEnd('.'), Other.Name.FullName.TrimEnd('.'), StringComparison.OrdinalIgnoreCase);

        public override Int32 GetHashCode()

            => HashCode.Combine(Name.FullName.TrimEnd('.').ToLowerInvariant(), Type);

        /// <summary>
        /// "&lt;name&gt;/&lt;type&gt;", as the file and OCPP say it.
        /// </summary>
        public override String ToString()

            => $"{Name.FullName.TrimEnd('.')}/{Type}";

        #endregion

    }

}
