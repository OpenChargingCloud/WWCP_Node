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

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.SFTP;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Client;

using cloud.charging.open.protocols.WWCP.Node.Logging;
using cloud.charging.open.protocols.WWCP.Node.SecureShell;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    #region FileTransferRefusal / FileTransferJudgement

    /// <summary>
    /// Why a request for a file transfer is not carried out, as the response to
    /// it says: little, on purpose. The two reason codes of section 5.1 of the
    /// white paper "SFTP for Logfile Uploads and Firmware Downloads".
    /// </summary>
    public enum FileTransferRefusal
    {

        /// <summary>
        /// It is carried out.
        /// </summary>
        None,

        /// <summary>
        /// The URL is no sftp:// URL as the paper reads it, or carries a
        /// password: InvalidURL.
        /// </summary>
        InvalidURL,

        /// <summary>
        /// The configuration knows no file server of that host and port, or
        /// does not allow this direction, login or path, or has no confirmed
        /// key for it: FileServerNotPermitted. One code for all of them, so
        /// that a response does not say which peers a node has.
        /// </summary>
        FileServerNotPermitted

    }


    /// <summary>
    /// What a request for a file transfer came to before anything was sent:
    /// which file server, which login and which way - or why not.
    /// </summary>
    /// <param name="Refusal">Whether, and by which reason code, it is refused.</param>
    /// <param name="Why">What exactly was missing: for the node's own log and the security event, not for the response.</param>
    /// <param name="Location">What the URL names, where it could be read.</param>
    /// <param name="Server">The file server it goes to.</param>
    /// <param name="Login">The login it is signed in under.</param>
    /// <param name="Shared">Whether it goes as one more channel of the node's connection to that peer.</param>
    /// <param name="HTTPLocation">What an "http://" or "https://" URL names, where it could be read and is allowed.</param>
    /// <param name="HTTPServer">The HTTP file server it goes to.</param>
    public sealed record FileTransferJudgement(FileTransferRefusal  Refusal,
                                               String               Why,
                                               SFTPLocation?        Location      = null,
                                               SSHFileServer?       Server        = null,
                                               User_Id?             Login         = null,
                                               Boolean              Shared        = false,
                                               Uri?                 HTTPLocation  = null,
                                               HTTPFileServer?      HTTPServer    = null)
    {

        /// <summary>
        /// Whether the transfer is carried out.
        /// </summary>
        public Boolean IsAllowed
            => Refusal == FileTransferRefusal.None;

    }

    #endregion

    #region FileTransferOutcome / FileTransferResult

    /// <summary>
    /// How a file transfer ended: section 5.4 of the white paper maps each to a
    /// status of OCPP, and says which is tried again.
    /// </summary>
    public enum FileTransferOutcome
    {

        /// <summary>The file is where it was to go.</summary>
        Done,

        /// <summary>The request was refused before anything was sent (<see cref="FileTransferJudgement"/>).</summary>
        Refused,

        /// <summary>The name was not resolved, the connection refused, timed out or lost. Tried again.</summary>
        Unreachable,

        /// <summary>The server showed a host key that neither a pin nor a CA vouches for. Never tried again.</summary>
        HostKeyRefused,

        /// <summary>The server does not signal strict KEX. Not tried again.</summary>
        AlgorithmsRefused,

        /// <summary>The server did not take the node's key for that login. Not tried again.</summary>
        LoginRefused,

        /// <summary>The server serves no sftp subsystem, or not to this login. Not tried again.</summary>
        NoSftp,

        /// <summary>SSH_FX_PERMISSION_DENIED. Not tried again.</summary>
        PermissionDenied,

        /// <summary>SSH_FX_NO_SUCH_FILE. Not tried again.</summary>
        NoSuchFile,

        /// <summary>The file to download is larger than allowed. Not tried again.</summary>
        TooLarge,

        /// <summary>The file to upload is there already: nothing is written over. Not tried again.</summary>
        FileExists,

        /// <summary>A quota, a full disk, another failure of the server. Tried again.</summary>
        Failed,

        /// <summary>The transfer was cancelled.</summary>
        Cancelled,

        /// <summary>An HTTP file server showed a TLS certificate the node does not believe. Never tried again.</summary>
        CertificateRefused,

        /// <summary>An HTTP file server does not take the PUT or the GET there: 405 or 501. Not tried again.</summary>
        MethodNotAllowed,

        /// <summary>An HTTP file server answered with another status that says the request was wrong: a redirect it may not follow, 400, 409, ... Not tried again.</summary>
        RejectedByServer,

        /// <summary>
        /// The file to download changed since the attempt before, and what it
        /// brought is no part of the new one: the caller throws it away and
        /// starts anew - which the download does itself where its destination
        /// can be cut back. Tried again.
        /// </summary>
        Changed

    }


    /// <summary>
    /// How a file transfer ended.
    /// </summary>
    /// <param name="Outcome">How it ended.</param>
    /// <param name="Why">What happened, for the log.</param>
    /// <param name="Judgement">What the request came to before anything was sent.</param>
    /// <param name="Bytes">How many bytes were moved by this attempt.</param>
    /// <param name="RemotePath">The remote file, where one was named.</param>
    /// <param name="HostKeyShown">The SHA-256 fingerprint of a host key that was refused.</param>
    /// <param name="Validator">What an HTTP file server said the file it sent is - its strong entity tag, or else the time it was last written - for the attempt after this one to ask whether it is still the same (If-Range); null where it said neither.</param>
    public sealed record FileTransferResult(FileTransferOutcome    Outcome,
                                            String                 Why,
                                            FileTransferJudgement  Judgement,
                                            Int64                  Bytes         = 0,
                                            String?                RemotePath    = null,
                                            String?                HostKeyShown  = null,
                                            String?                Validator     = null)
    {

        /// <summary>
        /// Whether the file is where it was to go.
        /// </summary>
        public Boolean IsDone
            => Outcome == FileTransferOutcome.Done;

        /// <summary>
        /// Whether another attempt may end differently: what is unreachable now
        /// may be reachable in a minute. A refused host key, a refused login and
        /// a missing permission would only be asked for again.
        /// </summary>
        public Boolean MayBeTriedAgain
            => Outcome is FileTransferOutcome.Unreachable or FileTransferOutcome.Failed or FileTransferOutcome.Changed;

    }

    #endregion


    /// <summary>
    /// File transfers of a node over SFTP, on somebody's request: a file of the
    /// node uploaded to a file server, a file of a file server downloaded -
    /// OCPP's GetLog, GetDiagnostics, UpdateFirmware and PublishFirmware with an
    /// "sftp://" URL, by the white paper "SFTP for Logfile Uploads and Firmware
    /// Downloads".
    /// </summary>
    /// <remarks>
    /// <para>
    /// A request chooses among the file servers the node holds, and never
    /// introduces one. Its URL names a host, a port, a login and a path; who
    /// that host is believed by, what it may be used for and the key the node
    /// signs in with come from the node's own configuration. There is no trust
    /// on first use, no mismatch that is recorded or accepted, and a server the
    /// configuration does not know is refused before a packet leaves the node.
    /// </para>
    /// <para>
    /// What the file is, is nothing this knows: a log, diagnostics and a
    /// firmware image are a stream and a name here. Collecting, packing,
    /// verifying and installing is the logic above.
    /// </para>
    /// <para>
    /// The node signs in with a key of its own per file server and login, made
    /// by itself and kept beside its SSH host key, and uses it only once
    /// somebody confirmed that the server holds its public half.
    /// </para>
    /// </remarks>
    public partial class WWCPNode
    {

        #region Data

        /// <summary>
        /// Where the keys this node signs in with at its file servers are kept,
        /// beside its SSH host key: one directory per file server.
        /// </summary>
        public const String  FileTransferKeysDirectory     = "filetransfer";

        /// <summary>
        /// How long the SSH connection of a file transfer may take to be had.
        /// </summary>
        public TimeSpan      FileTransferConnectTimeout    { get; set; }  = TimeSpan.FromSeconds(30);

        /// <summary>
        /// How long a transfer may go without a byte moving before it counts as
        /// lost.
        /// </summary>
        public TimeSpan      FileTransferIdleTimeout       { get; set; }  = TimeSpan.FromSeconds(60);

        /// <summary>
        /// The file in the directory of a file server's keys that says which
        /// host and port they were made for.
        /// </summary>
        private const String  FileServerMarker  = ".server";

        private readonly Object   fileServersLock   = new ();
        private          String?  fileServersSeen;
        private          Int32    fileServersFollowed;

        #endregion

        #region Events

        /// <summary>
        /// A request named a file server, a login or a path the configuration
        /// does not allow: somebody with the right to send requests asked this
        /// node to move a file to or from a place it does not know. The security
        /// event FileTransferRefused.
        /// </summary>
        public event Action<FileTransferJudgement, FileTransferDirections>?  OnFileTransferRefused;

        /// <summary>
        /// A file server showed a host key that neither a pin nor a CA vouches
        /// for. The security event InvalidFileServerHostKey.
        /// </summary>
        public event Action<SSHFileServer, String>?                          OnFileServerHostKeyRefused;

        #endregion

        #region FileServers / FileTransferIdentity

        /// <summary>
        /// The SSH peers of this node that are file servers: those of its
        /// configuration whose entry says what they may be used for
        /// ("fileTransfers"). They are changed as the peers are, by
        /// <see cref="TryUpdateSSHPeers"/>, and by nothing else.
        /// </summary>
        public IReadOnlyList<SSHFileServer> FileServers
        {
            get
            {

                SSHFileServer[] servers = [.. ConfiguredSSHPeers.
                                                  Where (peer => peer.FileTransfers is not null).
                                                  Select(peer => new SSHFileServer(peer.Id, peer.Address.Trimmed, peer.User, peer.Trust, peer.FileTransfers!)).
                                                  Where (server => server.Problem is null)];

                // From the first time somebody asks - and before that no key was made - the keys
                // follow every change of the peers, when it is made and not when somebody asks next.
                if (Interlocked.Exchange(ref fileServersFollowed, 1) == 0)
                    OnSSHPeersChanged += () => _ = FileServers;

                KeepOnlyTheKeysOf(servers);

                return servers;

            }
        }

        /// <summary>
        /// What "{id}" stands for in the paths of a file server, and the login
        /// where neither a request nor the peer names one: the identity of this
        /// node, which is the login it has at its SSH peers.
        /// </summary>
        public String FileTransferIdentity
            => DefaultSSHPeerUser.ToString();

        #endregion

        #region (private) KeepOnlyTheKeysOf(Servers)

        /// <summary>
        /// Delete the keys of file servers and logins that are there no longer:
        /// added again, they get new ones. So do the keys of a peer whose
        /// address or port changed - under the same name it is another server,
        /// and its keys were never shown there.
        /// </summary>
        /// <remarks>
        /// Decided by what is on disk, not by what was seen before, so that a
        /// node that was restarted between two changes forgets no deletion.
        /// </remarks>
        private void KeepOnlyTheKeysOf(IReadOnlyList<SSHFileServer> Servers)
        {

            var seen = String.Join("|", Servers.Select(server => $"{server.Id}={server.Host}:{server.Port}:{String.Join(",", LoginsOf(server))}"));

            lock (fileServersLock)
            {

                if (seen == fileServersSeen)
                    return;

                fileServersSeen = seen;

                try
                {

                    var root = Path.GetDirectoryName(Path.GetDirectoryName(FileTransferKeyPath("x", User_Id.Parse("x")))!)!;

                    if (!Directory.Exists(root))
                        return;

                    foreach (var directory in Directory.GetDirectories(root))
                    {

                        var id      = Path.GetFileName(directory);
                        var server  = Servers.FirstOrDefault(candidate => String.Equals(candidate.Id, id, StringComparison.OrdinalIgnoreCase));
                        var marker  = Path.Combine(directory, FileServerMarker);
                        var madeFor = File.Exists(marker) ? File.ReadAllText(marker).Trim() : null;

                        if (server is null || madeFor != $"{server.Host}:{server.Port}")
                        {
                            DeleteFileTransferKeys(id, null);
                            continue;
                        }

                        var logins = LoginsOf(server);

                        foreach (var file in Directory.GetFiles(directory, "*_ed25519_key"))
                        {
                            if (User_Id.TryParse(Path.GetFileName(file)[..^"_ed25519_key".Length]) is User_Id login &&
                                !logins.Contains(login))
                            {
                                DeleteFileTransferKeys(id, login);
                            }
                        }

                    }

                }
                catch (Exception problem)
                {
                    Log.Warning($"The keys of file servers that are there no longer could not be looked for: {problem.Message}",
                                Kind.Tag, "ssh", "sftp", "filetransfer", "security");
                }

            }

        }

        #endregion

        #region (private) LoginOf(Server) / LoginsOf(Server) / FileServerOf(Id)

        /// <summary>
        /// The login of a file server where a request names none.
        /// </summary>
        private User_Id LoginOf(SSHFileServer Server)
            => Server.User ?? DefaultSSHPeerUser;

        /// <summary>
        /// The logins this node may sign in under at a file server.
        /// </summary>
        private IReadOnlyList<User_Id> LoginsOf(SSHFileServer Server)
            => Server.FileTransfers.Logins.Count > 0
                   ? Server.FileTransfers.Logins
                   : [ LoginOf(Server) ];

        /// <summary>
        /// The SSH peer the node keeps a connection to that is this file
        /// server: the same host, on the same port.
        /// </summary>
        private SSHPeer? PeerOf(SSHFileServer Server)
        {
            try
            {
                return SSHPeerTo(DomainName.Parse(Server.Host!)) is SSHPeer peer && peer.Port == Server.Port
                           ? peer
                           : null;
            }
            catch (Exception)
            {
                return null;
            }
        }

        /// <summary>
        /// The logins this node may sign in under at the given file server; none
        /// where that is no file server of this node.
        /// </summary>
        public IReadOnlyList<User_Id> FileTransferLogins(String ServerId)
            => FileServerOf(ServerId) is SSHFileServer server
                   ? LoginsOf(server)
                   : [];

        private SSHFileServer? FileServerOf(String Id)
            => FileServers.FirstOrDefault(server => String.Equals(server.Id, Id, StringComparison.OrdinalIgnoreCase));

        #endregion


        #region Keys: FileTransferKeyPath / FileTransferPublicKey / ConfirmFileTransferKey / IsFileTransferKeyConfirmed

        /// <summary>
        /// Where the key for the given login at the given file server is kept.
        /// </summary>
        public String FileTransferKeyPath(String ServerId, User_Id Login)
            => Beside(ConfigFile.Path,
                      Path.Combine(DefaultSSHDirectory, FileTransferKeysDirectory, ServerId.ToLowerInvariant(), $"{Login}_ed25519_key"));

        /// <summary>
        /// The public key this node signs in with under the given login at the
        /// given file server, as a line of an authorized_keys file - made now
        /// where there is none yet. Null where that is no login of that file
        /// server, or the key can be neither read nor made, which the log says
        /// why. FileTransferPublicKey[login] of SSHPeerController.
        /// </summary>
        public String? FileTransferPublicKey(String ServerId, User_Id Login)
            => FileServerOf(ServerId) is SSHFileServer server                    &&
               LoginsOf(server).Contains(Login)          &&
               FileTransferKey(server, Login, Make: true) is ISshHostKey key
                   ? SshPublicKey.FromHostKey(key, $"{Login}@{server.Id}").ToAuthorizedKeyLine()
                   : null;

        /// <summary>
        /// The public key this node signs in with under the given login at the
        /// given file server, as a line of an authorized_keys file, where it
        /// was made already - read, never made: a page looked at makes no key.
        /// Null where there is none yet, or that is no login of that file
        /// server.
        /// </summary>
        public String? FileTransferPublicKeyIfMade(String ServerId, User_Id Login)
            => FileServerOf(ServerId) is SSHFileServer server                    &&
               LoginsOf(server).Contains(Login)          &&
               FileTransferKey(server, Login, Make: false) is ISshHostKey key
                   ? SshPublicKey.FromHostKey(key, $"{Login}@{server.Id}").ToAuthorizedKeyLine()
                   : null;

        /// <summary>
        /// Whether somebody confirmed that the given file server holds the
        /// public half of the key for the given login: before that, the key is
        /// not used, as the server would refuse the login anyway.
        /// </summary>
        public Boolean IsFileTransferKeyConfirmed(String ServerId, User_Id Login)
        {

            if (FileServerOf(ServerId) is not SSHFileServer server ||
                FileTransferKey(server, Login, Make: false) is not ISshHostKey key)
            {
                return false;
            }

            try
            {
                var marker = FileTransferKeyPath(server.Id, Login) + ".confirmed";
                return File.Exists(marker) &&
                       File.ReadAllText(marker).Trim() == SshFingerprint.Sha256(key.PublicKeyBlob);
            }
            catch (Exception)
            {
                return false;
            }

        }

        /// <summary>
        /// Somebody says that the given file server holds the public half of
        /// the key for the given login: an SSHKeySigned of the CSMS, or an
        /// account on the node itself.
        /// </summary>
        /// <param name="PublicKey">The key that was enrolled, as a line of authorized_keys or a SHA-256 fingerprint; null where whoever confirms saw the key on the node itself.</param>
        /// <returns>Why it is not confirmed, or null.</returns>
        public String? ConfirmFileTransferKey(String ServerId, User_Id Login, String? PublicKey = null)
        {

            if (FileServerOf(ServerId) is not SSHFileServer server)
                return $"'{ServerId}' is no file server of this {Kind.Name}";

            if (!LoginsOf(server).Contains(Login))
                return $"'{Login}' is no login of the file server '{server.Id}'";

            if (FileTransferKey(server, Login, Make: false) is not ISshHostKey key)
                return $"there is no key for '{Login}' at the file server '{server.Id}' yet";

            var fingerprint = SshFingerprint.Sha256(key.PublicKeyBlob);

            if (PublicKey is not null)
            {

                var enrolled = PublicKey.Trim();

                var said = enrolled.StartsWith("SHA256:", StringComparison.Ordinal)
                               ? enrolled.TrimEnd('=')
                               : SshPublicKey.TryParse(enrolled, out var parsed) && parsed is not null
                                     ? SshFingerprint.Sha256(parsed.Blob)
                                     : null;

                // The next key of a rotation (section 9.3): it becomes the key.
                if (said is not null && said != fingerprint &&
                    LoadKey(PendingFileTransferKeyPath(server.Id, Login)) is ISshHostKey next &&
                    said == SshFingerprint.Sha256(next.PublicKeyBlob))
                {
                    return PromoteFileTransferKey(server, Login, next);
                }

                if (said != fingerprint)
                    return $"the key that was enrolled is not the key for '{Login}' at the file server '{server.Id}', which is {fingerprint}" +
                           (File.Exists(PendingFileTransferKeyPath(server.Id, Login)) ? ", nor its next key" : "");

            }

            try
            {
                File.WriteAllText(FileTransferKeyPath(server.Id, Login) + ".confirmed", fingerprint + Environment.NewLine);
            }
            catch (Exception problem)
            {
                return $"the confirmation could not be kept: {problem.Message}";
            }

            Log.Notice($"The key {fingerprint} this {Kind.Name} signs in with as '{Login}' at the file server '{server.Id}' is confirmed as enrolled there.",
                       Kind.Tag, "ssh", "sftp", "filetransfer", "security");

            return null;

        }

        /// <summary>
        /// The key for the given login at the given file server: read from its
        /// file, or made and written there; null where neither can be done.
        /// </summary>
        private ISshHostKey? FileTransferKey(SSHFileServer Server, User_Id Login, Boolean Make)
        {

            var path = FileTransferKeyPath(Server.Id, Login);

            lock (fileServersLock)
            {
                try
                {

                    if (File.Exists(path))
                        return SshKeyGenerator.LoadPrivateKey(File.ReadAllText(path)).Key;

                    if (!Make)
                        return null;

                    // A private key: whoever can read it can sign in as this node.
                    Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                    OwnerOnly.Directory(Path.GetDirectoryName(path)!, problem => Log.Warning(problem, Kind.Tag, "ssh", "sftp", "filetransfer", "security"));

                    // Which server the keys of this directory are for: another host or port
                    // under the same name is another server.
                    File.WriteAllText(Path.Combine(Path.GetDirectoryName(path)!, FileServerMarker), $"{Server.Host}:{Server.Port}{Environment.NewLine}");

                    var key = SshHostKey.GenerateEd25519();
                    SshKeyGenerator.WriteKeyPairAsync(key, path, Comment: $"{Login}@{Server.Id}").GetAwaiter().GetResult();

                    Log.Notice($"A key was made for this {Kind.Name} to sign in with as '{Login}' at the file server '{Server.Id}': " +
                               $"{key.AlgorithmNames[0]} {SshFingerprint.Sha256(key.PublicKeyBlob)}, kept in '{path}'. It is used once it is confirmed as enrolled there.",
                               Kind.Tag, "ssh", "sftp", "filetransfer", "security");

                    return key;

                }
                catch (Exception problem)
                {
                    Log.Error($"The key this {Kind.Name} signs in with as '{Login}' at the file server '{Server.Id}' could not be had from '{path}': {problem.Message}",
                              Kind.Tag, "ssh", "sftp", "filetransfer", "security");
                    return null;
                }
            }

        }

        /// <summary>
        /// Delete the keys of a file server: of one login, or of all of them.
        /// </summary>
        private void DeleteFileTransferKeys(String ServerId, User_Id? Login)
        {
            try
            {

                var directory = Path.GetDirectoryName(FileTransferKeyPath(ServerId, User_Id.Parse("x")))!;

                if (!Directory.Exists(directory))
                    return;

                if (Login is null)
                    Directory.Delete(directory, recursive: true);
                else
                    foreach (var file in Directory.GetFiles(directory, $"{Login}_ed25519_key*"))
                        File.Delete(file);

                Log.Notice(Login is null
                               ? $"'{ServerId}' is no file server of this {Kind.Name} any more: its keys are deleted."
                               : $"'{Login}' is no login at the file server '{ServerId}' any more: its key is deleted.",
                           Kind.Tag, "ssh", "sftp", "filetransfer", "security");

            }
            catch (Exception problem)
            {
                Log.Warning($"The keys of the file server '{ServerId}' could not be deleted: {problem.Message}",
                            Kind.Tag, "ssh", "sftp", "filetransfer", "security");
            }
        }

        #endregion


        #region Rotation: RotateFileTransferKey / FileTransferPendingPublicKey / FileTransferKeyState

        // White paper "SFTP for Logfile Uploads and Firmware Downloads", section 9.3:
        // the next key of a login waits beside its key until somebody confirms that the
        // file server holds it; then it is the key, and the one before is kept and offered
        // second until a transfer has worked with the new one.

        private String PendingFileTransferKeyPath(String ServerId, User_Id Login)
            => FileTransferKeyPath(ServerId, Login) + ".next";

        private String PreviousFileTransferKeyPath(String ServerId, User_Id Login)
            => FileTransferKeyPath(ServerId, Login) + ".previous";

        /// <summary>
        /// The state of the key of the given login at the given file server, as
        /// FileTransferKeyStates of SSHPeerController says it: "Rotating" while
        /// a next key waits to be confirmed, "Confirmed" where the key is used,
        /// "Unconfirmed" before. Null where that is no login of that file server.
        /// </summary>
        public String? FileTransferKeyState(String ServerId, User_Id Login)
        {

            if (FileServerOf(ServerId) is not SSHFileServer server || !LoginsOf(server).Contains(Login))
                return null;

            return File.Exists(PendingFileTransferKeyPath(server.Id, Login))
                       ? "Rotating"
                       : IsFileTransferKeyConfirmed(server.Id, Login)
                             ? "Confirmed"
                             : "Unconfirmed";

        }

        /// <summary>
        /// The next key of the given login at the given file server, as a line
        /// of an authorized_keys file, while one waits to be confirmed; null
        /// otherwise. FileTransferPendingPublicKeys of SSHPeerController.
        /// </summary>
        public String? FileTransferPendingPublicKey(String ServerId, User_Id Login)
        {

            if (FileServerOf(ServerId) is not SSHFileServer server || !LoginsOf(server).Contains(Login))
                return null;

            return LoadKey(PendingFileTransferKeyPath(server.Id, Login)) is ISshHostKey next
                       ? SshPublicKey.FromHostKey(next, $"{Login}@{server.Id}").ToAuthorizedKeyLine()
                       : null;

        }

        /// <summary>
        /// A new key for the given login at the given file server, to be shown
        /// to whoever enters it there - an EnrollCertificate of LogUploadSSHKey
        /// or FirmwareDownloadSSHKey ("Certificate Enrollment over OCPP",
        /// section 5.2). A key that is confirmed stays in use and the new one
        /// waits beside it until it is confirmed in turn; a key nobody confirmed
        /// yet is used by nothing, and is replaced. Where a next key waits
        /// already, that one is shown again.
        /// </summary>
        /// <returns>The key to be entered at the file server, as a line of authorized_keys; null where there is none, and Error says why.</returns>
        public String? RotateFileTransferKey(String ServerId, User_Id Login, out String? Error)
        {

            Error = null;

            if (FileServerOf(ServerId) is not SSHFileServer server)
            {
                Error = $"'{ServerId}' is no file server of this {Kind.Name}";
                return null;
            }

            if (!LoginsOf(server).Contains(Login))
            {
                Error = $"'{Login}' is no login of the file server '{server.Id}'";
                return null;
            }

            lock (fileServersLock)
            {
                try
                {

                    var path = FileTransferKeyPath(server.Id, Login);

                    if (!IsFileTransferKeyConfirmed(server.Id, Login))
                    {

                        // Used by nothing yet: a new key in its place.
                        foreach (var file in new[] { path, path + ".pub", path + ".confirmed" })
                            if (File.Exists(file))
                                File.Delete(file);

                        return FileTransferPublicKey(server.Id, Login)
                                   ?? throw new IOException("no key could be made");

                    }

                    var pending = PendingFileTransferKeyPath(server.Id, Login);

                    if (!File.Exists(pending))
                    {

                        var key = SshHostKey.GenerateEd25519();
                        SshKeyGenerator.WriteKeyPairAsync(key, pending, Comment: $"{Login}@{server.Id}").GetAwaiter().GetResult();

                        Log.Notice($"The next key for this {Kind.Name} to sign in with as '{Login}' at the file server '{server.Id}' was made: " +
                                   $"{key.AlgorithmNames[0]} {SshFingerprint.Sha256(key.PublicKeyBlob)}. The key before stays in use until the next one is confirmed as enrolled there.",
                                   Kind.Tag, "ssh", "sftp", "filetransfer", "security");

                    }

                    return FileTransferPendingPublicKey(server.Id, Login)
                               ?? throw new IOException("the next key could not be read back");

                }
                catch (Exception problem)
                {
                    Error = $"no new key could be made for '{Login}' at the file server '{server.Id}': {problem.Message}";
                    Log.Error(Error, Kind.Tag, "ssh", "sftp", "filetransfer", "security");
                    return null;
                }
            }

        }

        /// <summary>
        /// The next key is confirmed: it becomes the key, and the one before is
        /// kept - offered second - until a transfer has worked with the new one.
        /// </summary>
        private String? PromoteFileTransferKey(SSHFileServer Server, User_Id Login, ISshHostKey Next)
        {

            lock (fileServersLock)
            {
                try
                {

                    var path      = FileTransferKeyPath        (Server.Id, Login);
                    var pending   = PendingFileTransferKeyPath (Server.Id, Login);
                    var previous  = PreviousFileTransferKeyPath(Server.Id, Login);

                    MoveKey(path,    previous);
                    MoveKey(pending, path);

                    var fingerprint = SshFingerprint.Sha256(Next.PublicKeyBlob);

                    File.WriteAllText(path + ".confirmed", fingerprint + Environment.NewLine);

                    Log.Notice($"The key {fingerprint} this {Kind.Name} signs in with as '{Login}' at the file server '{Server.Id}' is confirmed as enrolled there, and used from now on: " +
                               "the key before is offered second until a transfer has worked with the new one.",
                               Kind.Tag, "ssh", "sftp", "filetransfer", "security");

                    return null;

                }
                catch (Exception problem)
                {
                    return $"the next key could not be put in place: {problem.Message}";
                }
            }

        }

        /// <summary>
        /// A transfer worked with the new key: the one before goes.
        /// </summary>
        private void ForgetPreviousFileTransferKey(SSHFileServer Server, User_Id Login)
        {

            lock (fileServersLock)
            {
                try
                {

                    var previous = PreviousFileTransferKeyPath(Server.Id, Login);

                    if (!File.Exists(previous))
                        return;

                    File.Delete(previous);

                    if (File.Exists(previous + ".pub"))
                        File.Delete(previous + ".pub");

                    Log.Notice($"A file transfer worked with the new key of '{Login}' at the file server '{Server.Id}': the key before is deleted.",
                               Kind.Tag, "ssh", "sftp", "filetransfer", "security");

                }
                catch (Exception problem)
                {
                    Log.Warning($"The key before of '{Login}' at the file server '{Server.Id}' could not be deleted: {problem.Message}",
                                Kind.Tag, "ssh", "sftp", "filetransfer", "security");
                }
            }

        }

        private static void MoveKey(String From, String To)
        {

            foreach (var (from, to) in new[] { (From, To), (From + ".pub", To + ".pub") })
            {

                if (File.Exists(to))
                    File.Delete(to);

                if (File.Exists(from))
                    File.Move(from, to);

            }

        }

        private ISshHostKey? LoadKey(String Path)
        {
            lock (fileServersLock)
            {
                try
                {
                    return File.Exists(Path)
                               ? SshKeyGenerator.LoadPrivateKey(File.ReadAllText(Path)).Key
                               : null;
                }
                catch (Exception problem)
                {
                    Log.Error($"The key in '{Path}' could not be read: {problem.Message}", Kind.Tag, "ssh", "sftp", "filetransfer", "security");
                    return null;
                }
            }
        }

        #endregion


        #region JudgeFileTransfer(URL, Direction)

        /// <summary>
        /// What a request for a file transfer comes to, decided without the
        /// network, so that a refusal is an answer and not a failure some
        /// minutes later: section 5.1 of the white paper.
        /// </summary>
        /// <param name="URL">The location of the request.</param>
        /// <param name="Direction">Upload: the URL names the directory. Download: it names the file.</param>
        public FileTransferJudgement JudgeFileTransfer(String?                 URL,
                                                       FileTransferDirections  Direction)
        {

            var judgement = Judge(URL, Direction);

            if (!judgement.IsAllowed)
            {

                Log.Warning($"A request for {(Direction == FileTransferDirections.Upload ? "an upload to" : "a download from")} " +
                            $"{judgement.Location?.WithoutUserInfo ?? "a location that could not be read"} is refused: {judgement.Why}.",
                            Kind.Tag, "ssh", "sftp", "filetransfer", "security");

                // A malformed URL is a mistake; a server nobody configured is somebody trying.
                if (judgement.Refusal == FileTransferRefusal.FileServerNotPermitted)
                    try { OnFileTransferRefused?.Invoke(judgement, Direction); } catch (Exception) { }

            }

            return judgement;

        }

        private FileTransferJudgement Judge(String?                 URL,
                                            FileTransferDirections  Direction)
        {

            if (Direction is not (FileTransferDirections.Upload or FileTransferDirections.Download))
                return new (FileTransferRefusal.InvalidURL, "a transfer goes in one direction");

            // 1. The URL.
            if (!SFTPLocation.TryParse(URL, out var location, out var error))
                return new (FileTransferRefusal.InvalidURL, error);

            FileTransferJudgement No(String Why, SSHFileServer? Server = null, User_Id? Login = null)
                => new (FileTransferRefusal.FileServerNotPermitted, Why, location, Server, Login);

            // 2. A peer of that host and port. Compared as text: a name is never resolved to compare it.
            if (FileServers.FirstOrDefault(candidate => candidate.Host == location.Host && candidate.Port == location.Port) is not SSHFileServer server)
                return No($"{location.Host}:{location.Port} is no file server of this {Kind.Name}");

            // 3. This direction, this login, this path.
            if (!server.FileTransfers.Allows(Direction))
                return No($"the file server '{server.Id}' is not allowed {(Direction == FileTransferDirections.Upload ? "uploads" : "downloads")}", server);

            // The login the URL names, or the file server's own one.
            if ((location.User is String user ? User_Id.TryParse(user) : LoginOf(server)) is not User_Id login)
                return No($"'{location.User}' is no login", server);

            if (!server.FileTransfers.AllowsLogin(login, LoginOf(server)))
                return No($"'{login}' is no login this {Kind.Name} has at the file server '{server.Id}'", server, login);

            if (!server.FileTransfers.AllowsPath(Direction, location.Path, FileTransferIdentity))
                return No($"'{location.Path}' lies in no directory the file server '{server.Id}' is allowed {(Direction == FileTransferDirections.Upload ? "uploads to" : "downloads from")}", server, login);

            // 4. Held to a host key before the request arrived - by its entry, or by its SSHFP
            //    records, which the node looks up, never the request; and what the URL expects
            //    must not contradict it.
            if (!server.Trust.CanBeBelievedAt(server.Host!))
                return No($"the file server '{server.Id}' is held to no host key, no CA and no SSHFP records", server, login);

            if (location.Fingerprint is String expected &&
                !server.Trust.Pins.Contains(expected, StringComparer.Ordinal) &&
                !(!server.Trust.IsPinned && server.Trust.AdoptedPins.Contains(expected, StringComparer.Ordinal)))
            {
                return No($"the URL expects the host key {expected}, which is none the file server '{server.Id}' is held to", server, login);
            }

            // As one more channel of the connection the node keeps to that peer, where the peer says
            // so, the login is that connection's, and the connection may carry it now.
            if (server.FileTransfers.IsShared   &&
                login == LoginOf(server)        &&
                PeerOf(server) is SSHPeer peer  &&
                peer.WhyNot?.Invoke("sftp") is null)
            {
                return new (FileTransferRefusal.None, $"as a channel of the connection to '{server.Id}'", location, server, login, Shared: true);
            }

            // 5. A key for this login, confirmed as enrolled there.
            if (FileTransferKey(server, login, Make: true) is null)
                return No($"there is no key for '{login}' at the file server '{server.Id}'", server, login);

            if (!IsFileTransferKeyConfirmed(server.Id, login))
                return No($"the key for '{login}' at the file server '{server.Id}' is not confirmed as enrolled there yet", server, login);

            return new (FileTransferRefusal.None, $"on a connection of its own to '{server.Id}'", location, server, login);

        }

        #endregion

        #region UploadFileAsync(URL, Content, FileName, ...)

        /// <summary>
        /// Upload a file to the directory an "sftp://" URL names: one attempt.
        /// </summary>
        /// <remarks>
        /// Written under another name and renamed when the last byte is
        /// acknowledged, so that nobody on the server reads half a file; and
        /// never over a file that is there. An attempt that failed is not taken
        /// up again: the next one starts anew, as this node cannot read what
        /// arrived, and must not have to.
        /// </remarks>
        /// <param name="URL">The directory.</param>
        /// <param name="Content">The file, read from its current position to its end.</param>
        /// <param name="FileName">The name it gets there.</param>
        /// <param name="Progress">Told the number of bytes the server acknowledged so far.</param>
        public async Task<FileTransferResult> UploadFileAsync(String?            URL,
                                                              Stream             Content,
                                                              String             FileName,
                                                              IProgress<Int64>?  Progress           = null,
                                                              CancellationToken  CancellationToken  = default)
        {

            var judgement = JudgeFileTransfer(URL, FileTransferDirections.Upload);

            if (!judgement.IsAllowed)
                return new (FileTransferOutcome.Refused, judgement.Why, judgement);

            if (!SFTPLocation.IsFileName(FileName))
                return new (FileTransferOutcome.Refused, $"'{FileName}' is no name of a file to upload", judgement);

            var remote = judgement.Location!.FileIn(FileName);
            var part   = remote + SFTPLocation.PartSuffix;

            return await Transfer(judgement,
                                  remote,
                                  async (sftp, alive, cancellationToken) => {

                                      Int64 bytes;

                                      // The name is to be free, and to stay so: nothing is written over.
                                      if (await Exists(sftp, remote, cancellationToken).ConfigureAwait(false))
                                          throw new FileIsThereException(remote);

                                      // What an attempt before left behind, or somebody else's: not this one's
                                      // to write over, and not this one's to remove.
                                      if (await Exists(sftp, part, cancellationToken).ConfigureAwait(false))
                                          throw new FileIsThereException(part);

                                      try
                                      {
                                          bytes = await sftp.UploadAsync(part, Content, Exclusive: true, Progress: Alive(Progress, alive), CancellationToken: cancellationToken).ConfigureAwait(false);
                                      }
                                      catch (FileIsThereException)
                                      {
                                          throw;
                                      }
                                      catch (Exception)
                                      {
                                          try { await sftp.RemoveAsync(part, CancellationToken.None).ConfigureAwait(false); } catch (Exception) { }
                                          throw;
                                      }

                                      // The plain rename, which fails where the name was taken meanwhile;
                                      // posix-rename would write over it.
                                      try
                                      {
                                          await sftp.RenameAsync(part, remote, cancellationToken).ConfigureAwait(false);
                                      }
                                      catch
                                      {
                                          try { await sftp.RemoveAsync(part, CancellationToken.None).ConfigureAwait(false); } catch (Exception) { }
                                          throw;
                                      }

                                      return bytes;

                                  },
                                  CancellationToken).ConfigureAwait(false);

        }

        #endregion

        #region DownloadFileAsync(URL, Destination, Offset, MaxSize, ...)

        /// <summary>
        /// Download the file an "sftp://" URL names into a stream: one attempt,
        /// which may take up where the one before stopped.
        /// </summary>
        /// <param name="URL">The file.</param>
        /// <param name="Destination">Where its bytes go, in order: from its current position on, the bytes the attempt before brought just in front of it.</param>
        /// <param name="Offset">The first byte to read: what an attempt before brought already.</param>
        /// <param name="MaxSize">The most the whole file may have; a larger one is refused before a byte of it is read.</param>
        /// <param name="Validator">What the attempt before learned the file was - its size and the time it was last written (<see cref="FileTransferResult.Validator"/>) -, to be sure the rest is of the same file; null where it learned nothing.</param>
        /// <param name="Progress">Told the position in the remote file reached so far.</param>
        /// <remarks>
        /// <para>
        /// The host key says who the server is, not what the file is: whether a
        /// firmware image is genuine and may be installed is decided after the
        /// download, by its signature, in the logic above.
        /// </para>
        /// <para>
        /// Before a byte is read, the file is asked for its size and the time
        /// it was last written. Where an attempt before brought its beginning,
        /// and the file says another size or time now, it is another file:
        /// what the attempt before brought is cut away from the destination and
        /// the file read from its first byte - or, where the destination cannot
        /// be cut back, Changed, for the caller to start anew.
        /// </para>
        /// </remarks>
        public async Task<FileTransferResult> DownloadFileAsync(String?            URL,
                                                                Stream             Destination,
                                                                Int64              Offset             = 0,
                                                                Int64?             MaxSize            = null,
                                                                String?            Validator          = null,
                                                                IProgress<Int64>?  Progress           = null,
                                                                CancellationToken  CancellationToken  = default)
        {

            var judgement = JudgeFileTransfer(URL, FileTransferDirections.Download);

            if (!judgement.IsAllowed)
                return new (FileTransferOutcome.Refused, judgement.Why, judgement);

            var remote   = judgement.Location!.RemotePath;
            String? learned = null;

            var result   = await Transfer(judgement,
                                          remote,
                                          async (sftp, alive, cancellationToken) => {

                                              var attributes  = await sftp.StatAsync(remote, cancellationToken).ConfigureAwait(false);
                                              var offset      = Offset;

                                              learned = attributes.Size is Int64 size
                                                            ? $"sftp:{size}:{attributes.ModifyTime?.ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "-"}"
                                                            : null;

                                              // Another file than the one begun: begun anew.
                                              if (offset > 0 && Validator is not null && learned != Validator)
                                              {

                                                  if (!Destination.CanSeek)
                                                      throw new FileChangedException(remote, Validator, learned);

                                                  var start = Destination.Position - offset;

                                                  Destination.SetLength(start);
                                                  Destination.Position = start;

                                                  Log.Info($"'{remote}' changed since the attempt before ({Validator}, now {learned ?? "unknown"}): it is fetched anew from its first byte.",
                                                           Kind.Tag, "sftp", "filetransfer");

                                                  offset = 0;

                                              }

                                              return await sftp.DownloadAsync(remote, Destination, offset, MaxSize, Alive(Progress, alive), cancellationToken).ConfigureAwait(false);

                                          },
                                          CancellationToken).ConfigureAwait(false);

            return result with { Validator = learned };

        }

        /// <summary>
        /// The file to download is another one than the attempt before began,
        /// and the destination cannot be cut back.
        /// </summary>
        private sealed class FileChangedException(String Path, String Before, String? Now)
            : Exception($"'{Path}' changed since the attempt before ({Before}, now {Now ?? "unknown"}), and what it brought is no part of it")
        { }

        #endregion

        #region (private) Transfer(Judgement, RemotePath, Move, CancellationToken)

        private sealed class FileIsThereException(String Path) : Exception($"'{Path}' is there already, and nothing is written over")
        { }

        /// <summary>
        /// A progress that also says the transfer is alive.
        /// </summary>
        private static IProgress<Int64> Alive(IProgress<Int64>? Progress, Action Alive)
            => new Told(Progress, Alive);

        private sealed class Told(IProgress<Int64>? Progress, Action Alive) : IProgress<Int64>
        {
            public void Report(Int64 Value)
            {
                Alive();
                Progress?.Report(Value);
            }
        }

        private static async Task<Boolean> Exists(SFTPClient Sftp, String Path, CancellationToken CancellationToken)
        {
            try
            {
                await Sftp.LStatAsync(Path, CancellationToken).ConfigureAwait(false);
                return true;
            }
            catch (SftpException)
            {
                // Not there - or not to be seen, which a write-only directory makes of everything.
                return false;
            }
        }

        /// <summary>
        /// Make the connection the judgement says, open sftp on it, move the
        /// file, and say how it ended: section 5.2 to 5.4 of the white paper.
        /// </summary>
        private async Task<FileTransferResult> Transfer(FileTransferJudgement                                       Judgement,
                                                        String                                                      RemotePath,
                                                        Func<SFTPClient, Action, CancellationToken, Task<Int64>>    Move,
                                                        CancellationToken                                           CancellationToken)
        {

            var server  = Judgement.Server!;
            var login   = Judgement.Login!.Value;
            var what    = $"{Judgement.Location!.WithoutUserInfo} as '{login}'";
            String? shown = null;

            FileTransferResult Ended(FileTransferOutcome Outcome, String Why, Int64 Bytes = 0)
            {

                var said = $"The file transfer with {what} ({Judgement.Why}) " +
                           (Outcome == FileTransferOutcome.Done
                                ? $"is done: {Bytes} bytes, '{RemotePath}'."
                                : $"ended as {Outcome}: {Why}");

                if (Outcome == FileTransferOutcome.Done)
                    Log.Info(said, Kind.Tag, "ssh", "sftp", "filetransfer");
                else
                    Log.Warning(said, Kind.Tag, "ssh", "sftp", "filetransfer");

                return new (Outcome, Why, Judgement, Bytes, RemotePath, Outcome == FileTransferOutcome.HostKeyRefused ? shown : null);

            }

            // Without a byte moving for too long, a transfer counts as lost.
            using var idle    = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
            void StillAlive() { try { idle.CancelAfter(FileTransferIdleTimeout); } catch (ObjectDisposedException) { } }

            SSHClient?   own   = null;
            SFTPClient?  sftp  = null;

            // During a rotation, the key before is offered second (section 9.3).
            ISshHostKey? before   = null;
            var          withNew  = false;

            try
            {

                SSHClient client;

                if (Judgement.Shared)
                {
                    // One more channel of the node's connection to that peer: the host is the one
                    // that connection believed, and the login the one it signed in under.
                    client = await SharedSSHConnectionTo(DomainName.Parse(server.Host!), "sftp", CancellationToken).ConfigureAwait(false);
                }
                else
                {

                    var key = FileTransferKey(server, login, Make: false)
                                  ?? throw new InvalidOperationException($"There is no key for '{login}' at the file server '{server.Id}'.");

                    // Its SSHFP records, before the key exchange that cannot wait for them.
                    var sshfp = await SSHFPAnswerBeforeConnecting(server.Host!, server.Trust, null, CancellationToken).ConfigureAwait(false);

                    SSHFPJudgement? judged = null;

                    ValueTask<SSHClient> SignedInWith(ISshHostKey Key)

                        => SSHClient.Connect(
                               server.Host!,
                               server.Port,
                               new SSHClientOptions {
                                   Username          = login,
                                   DNSClient         = NameResolver,
                                   // This key and nothing else: no password, no other key of the node.
                                   Credentials       = [ Key ],
                                   // A pin, a CA or its SSHFP records, or nothing: what a mismatch comes to elsewhere is not read here.
                                   VerifyHostKey     = blob => {
                                                           var believed = BelievesWithSSHFP(server.Trust, blob, server.Host!, TimeProvider.GetUtcNow(), sshfp, out shown, out _, out _, out var judgement);
                                                           judged = judgement;
                                                           return believed;
                                                       },
                                   RequireStrictKex  = true,
                                   ConnectTimeout    = FileTransferConnectTimeout
                               },
                               CancellationToken
                           );

                    before = LoadKey(PreviousFileTransferKeyPath(server.Id, login));

                    try
                    {
                        own     = client = await SignedInWith(key).ConfigureAwait(false);
                        withNew = true;
                    }
                    catch (SshAuthenticationException problem) when (before is not null)
                    {

                        Log.Warning($"The file server '{server.Id}' did not take the new key for '{login}' ({problem.Message}): the key before is offered.",
                                    Kind.Tag, "ssh", "sftp", "filetransfer", "security");

                        own = client = await SignedInWith(before).ConfigureAwait(false);

                    }

                    // Adopted or followed from SSHFP: written down once the server let the node in.
                    if (judged is { Changed: true } adopted)
                        _ = AdoptSSHPeerSSHFPPins(server.Id, server.Trust, adopted, SSHFPClient.FileServer);

                }

                sftp = await client.OpenSFTPClient(CancellationToken).ConfigureAwait(false);

                StillAlive();
                var bytes = await Move(sftp, StillAlive, idle.Token).ConfigureAwait(false);

                if (withNew && before is not null)
                    ForgetPreviousFileTransferKey(server, login);

                return Ended(FileTransferOutcome.Done, "", bytes);

            }
            catch (OperationCanceledException) when (CancellationToken.IsCancellationRequested)
            {
                return Ended(FileTransferOutcome.Cancelled, "it was cancelled.");
            }
            catch (OperationCanceledException)
            {
                return Ended(FileTransferOutcome.Unreachable, $"no byte moved for {FileTransferIdleTimeout.TotalSeconds:0} seconds.");
            }
            catch (SshHostKeyRejectedException)
            {

                shown ??= "a host key";

                Log.Metrological(LogLevel.Warning,
                                 $"The file server '{server.Id}' ({server.Host}:{server.Port}) showed the SSH host key {shown}, which neither a pin nor a CA of it vouches for: " +
                                 "nothing was sent to it, and it is not asked again for this request.",
                                 Kind.Tag, "ssh", "sftp", "filetransfer", "security");

                try { OnFileServerHostKeyRefused?.Invoke(server, shown); } catch (Exception) { }

                return Ended(FileTransferOutcome.HostKeyRefused, $"the server showed {shown}, which is none of the host keys it is held to.");

            }
            catch (SshStrictKexRequiredException problem)
            {
                return Ended(FileTransferOutcome.AlgorithmsRefused, problem.Message);
            }
            catch (SshAuthenticationException problem)
            {
                return Ended(FileTransferOutcome.LoginRefused, $"the server did not take the key for '{login}': {problem.Message}");
            }
            catch (SshSubsystemRefusedException)
            {
                return Ended(FileTransferOutcome.NoSftp, $"the server serves no sftp to '{login}'.");
            }
            catch (FileIsThereException problem)
            {
                return Ended(FileTransferOutcome.FileExists, problem.Message + ".");
            }
            catch (FileChangedException problem)
            {
                return Ended(FileTransferOutcome.Changed, problem.Message + ".");
            }
            catch (SftpFileTooLargeException problem)
            {
                return Ended(FileTransferOutcome.TooLarge, problem.Message);
            }
            catch (SftpException problem)
            {
                return Ended(problem.Code switch {
                                 SftpStatusCode.PermissionDenied  => FileTransferOutcome.PermissionDenied,
                                 SftpStatusCode.NoSuchFile        => FileTransferOutcome.NoSuchFile,
                                 _                                => FileTransferOutcome.Failed
                             },
                             $"{problem.Code}: {problem.Message}");
            }
            catch (InvalidOperationException problem)
            {
                // No key, or a shared connection that may not carry it now.
                return Ended(FileTransferOutcome.Refused, problem.Message);
            }
            catch (Exception problem) when (problem is SshWireException or SshChannelClosedException or SshConnectionLostException or
                                                       SocketException or IOException or TimeoutException or SshNameResolutionException)
            {
                return Ended(FileTransferOutcome.Unreachable, $"{problem.GetType().Name}: {problem.Message}");
            }
            finally
            {

                if (sftp is not null)
                    try { await sftp.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }

                // A connection of its own ends with the transfer; a shared one is the node's, and stays.
                if (own is not null)
                    try { await own.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }

            }

        }

        #endregion

    }

}
