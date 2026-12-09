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

using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.SecureShell;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    #region FileTransferClientCertificate

    /// <summary>
    /// The TLS client certificate a node shows an https file server that asks
    /// for one - for its uploads, or for its downloads: an identity of its
    /// certificate store, shown to every such server or only to the hosts
    /// named, and the identity it replaced, kept until a transfer has worked
    /// with the new one (white paper "Certificate Enrollment over OCPP",
    /// section 6.3).
    /// </summary>
    /// <param name="Identity">The identity shown.</param>
    /// <param name="Hosts">The hosts it is shown to; none: every server that asks.</param>
    /// <param name="Previous">The identity it replaced, tried once more where the new one is refused; null where there is none, or it is gone.</param>
    public sealed record FileTransferClientCertificate(String                 Identity,
                                                       IReadOnlyList<String>  Hosts,
                                                       String?                Previous)
    {

        /// <summary>
        /// The section of the configuration file: { "upload": {...}, "download": {...} }.
        /// </summary>
        public const String SectionName = "fileTransferClientCertificates";

        public JObject ToJSON()
        {

            var json = new JObject(new JProperty("identity", Identity));

            if (Hosts.Count > 0)
                json.Add("hosts", new JArray(Hosts));

            if (Previous is not null)
                json.Add("previous", Previous);

            return json;

        }

        public static FileTransferClientCertificate? Parse(JToken? JSON)

            => JSON is JObject json && json["identity"]?.Type == JTokenType.String
                   ? new (json["identity"]!.Value<String>()!,
                          json["hosts"] is JArray hosts ? [.. hosts.Where(host => host.Type == JTokenType.String).Select(host => host.Value<String>()!)] : [],
                          json["previous"]?.Type == JTokenType.String ? json["previous"]!.Value<String>() : null)
                   : null;

    }

    #endregion


    public partial class WWCPNode
    {

        private readonly Object fileTransferClientCertificatesLock = new ();

        private static String NameOf(FileTransferDirections Direction)
            => Direction == FileTransferDirections.Download ? "download" : "upload";

        #region FileTransferClientCertificateOf(Direction)

        /// <summary>
        /// The client certificate of the given direction - uploads or
        /// downloads -, or null where none is set.
        /// </summary>
        public FileTransferClientCertificate? FileTransferClientCertificateOf(FileTransferDirections Direction)
        {

            if (!ConfigFile.TryLoadDocument(out var document, out var error))
            {
                Log.Warning($"The client certificates of file transfers could not be read: {error}", Kind.Tag, "http", "filetransfer", "security");
                return null;
            }

            return FileTransferClientCertificate.Parse(document[FileTransferClientCertificate.SectionName]?[NameOf(Direction)]);

        }

        #endregion

        #region TrySetFileTransferClientCertificate(Direction, Identity, Hosts, out Error)

        /// <summary>
        /// Show the given identity to the https file servers of the given
        /// direction that ask for a client certificate - to every one, or to the
        /// hosts given. The identity shown before is kept, and tried once more
        /// where the new one is refused, until a transfer has worked with the
        /// new one.
        /// </summary>
        public Boolean TrySetFileTransferClientCertificate(FileTransferDirections            Direction,
                                                           String                            Identity,
                                                           IReadOnlyList<String>?            Hosts,
                                                           [NotNullWhen(false)] out String?  Error)
        {

            if (Direction is not (FileTransferDirections.Upload or FileTransferDirections.Download))
            {
                Error = "a client certificate is set for uploads or for downloads";
                return false;
            }

            if (Certificates.Get(Identity, CertificateKind.TLSIdentity) is null)
            {
                Error = $"'{Identity}' is no TLS identity of this {Kind.Name}";
                return false;
            }

            lock (fileTransferClientCertificatesLock)
            {

                var before   = FileTransferClientCertificateOf(Direction);
                var previous = before is null
                                   ? null
                                   : before.Identity == Identity
                                         ? before.Previous
                                         : before.Identity;

                var set      = new FileTransferClientCertificate(Identity, Hosts ?? [], previous);

                if (!Write(Direction, set, out Error))
                    return false;

                Log.Notice($"The {NameOf(Direction)}s of this {Kind.Name} show https file servers that ask for a client certificate the identity '{Identity}'" +
                           (set.Hosts.Count > 0 ? $" - {String.Join(", ", set.Hosts)} only" : "") +
                           (previous is not null ? $"; '{previous}' is tried once more where it is refused, until a transfer has worked with the new one." : "."),
                           Kind.Tag, "http", "filetransfer", "security");

                return true;

            }

        }

        #endregion

        #region (private) ForgetPreviousFileTransferClientCertificate(Direction, Identity)

        /// <summary>
        /// A transfer worked with the given identity: the one before it is no
        /// longer tried.
        /// </summary>
        private void ForgetPreviousFileTransferClientCertificate(FileTransferDirections Direction, String Identity)
        {

            lock (fileTransferClientCertificatesLock)
            {

                if (FileTransferClientCertificateOf(Direction) is not FileTransferClientCertificate set ||
                    set.Identity != Identity ||
                    set.Previous is null)
                {
                    return;
                }

                if (Write(Direction, set with { Previous = null }, out var error))
                    Log.Notice($"A transfer worked with the client certificate '{Identity}' of {NameOf(Direction)}s: '{set.Previous}' is no longer tried.",
                               Kind.Tag, "http", "filetransfer", "security");
                else
                    Log.Warning($"'{set.Previous}' could not be taken out of the client certificates of {NameOf(Direction)}s: {error}",
                                Kind.Tag, "http", "filetransfer", "security");

            }

        }

        #endregion

        private Boolean Write(FileTransferDirections Direction, FileTransferClientCertificate Set, [NotNullWhen(false)] out String? Error)
        {

            if (!ConfigFile.TryLoadDocument(out var document, out Error))
                return false;

            var section = document[FileTransferClientCertificate.SectionName] as JObject ?? new JObject();

            section[NameOf(Direction)] = Set.ToJSON();

            return ConfigFile.TryReplaceSection(FileTransferClientCertificate.SectionName, section, out Error);

        }

    }

}
