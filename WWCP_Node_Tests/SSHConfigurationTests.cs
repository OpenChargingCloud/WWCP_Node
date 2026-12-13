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
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text;

using Newtonsoft.Json.Linq;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Client;

using cloud.charging.open.protocols.WWCP.Node.SecureShell;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.TestKit;
using cloud.charging.open.protocols.WWCP.Node.Web;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// The SSH server as its page shows it, and its settings changed from
    /// there - saved, and made at once: a server moved answers on its new port
    /// and on its old one no more, a port that is taken leaves it where it was,
    /// and a switch on the command line wins and is said to.
    /// </summary>
    public class SSHConfigurationTests
    {

        #region Data

        private          String          directory  = "";
        private readonly List<WWCPNode>  nodes      = [];
        private readonly List<PageAPI>   apis       = [];

        /// <summary>
        /// The JSON API every node has, as a kind of node brings it.
        /// </summary>
        private sealed class PageAPI(WWCPNode TheNode)
            : NodeHTTPAPI(TheNode.HTTPServer, TheNode, TheNode.ExtAPI, TheNode.Log);

        #endregion

        #region Setup / TearDown

        [SetUp]
        public void Setup()
        {
            directory = Path.Combine(Path.GetTempPath(), "node-ssh-page-" + Guid.NewGuid().ToString("N")[..12]);
            Directory.CreateDirectory(directory);
        }

        [TearDown]
        public async Task TearDown()
        {

            foreach (var node in nodes)
            {
                try
                {
                    await node.DisposeAsync();
                }
                catch (Exception)
                { }
            }

            nodes.Clear();

            try
            {
                if (Directory.Exists(directory))
                    Directory.Delete(directory, recursive: true);
            }
            catch (Exception)
            { }

        }

        #endregion


        #region (helpers) Started(CommandLine, SftpByDefault) / Client(Node) / Send(...) / Listens(Port) / SignIn(Node, Key)

        private String ConfigFile
            => Path.Combine(directory, WWCPConfigFile.DefaultFileName);

        /// <summary>
        /// A node whose SSH server the file puts on a port of its own - or the
        /// command line, where it says so - started, and that port; serving
        /// SFTP where the file does not say, where its program says so.
        /// </summary>
        /// <remarks>
        /// Made again on fresh ports where one was taken before the node could
        /// bind it, the file written again with the new one.
        /// </remarks>
        private async Task<(WWCPNode Node, IPPort Port)> Started(Boolean CommandLine    = false,
                                                                 Boolean SftpByDefault  = false)
        {

            IPPort   port  = IPPort.Zero;
            PageAPI? api   = null;

            var node = await TestPorts.StartedOnFreshPorts(() => {

                           port = TestPorts.Free();

                           File.WriteAllText(ConfigFile, CommandLine
                                                             ? """{ "nts": { "groups": { "legal": { "enabled": false } } } }"""
                                                             : $$"""{ "nts": { "groups": { "legal": { "enabled": false } } }, "ssh": { "enabled": true, "port": {{port}} } }""");

                           var made = new WWCPNode(HTTPPort:          TestPorts.Free(),
                                                   AccountsPath:      Path.Combine(directory, "accounts"),
                                                   ConfigFile:        new WWCPConfigFile(ConfigFile),
                                                   CertificatesPath:  Path.Combine(directory, "certificates"),
                                                   LogToConsole:      false,
                                                   BridgeDebugLog:    false,
                                                   SSH:               CommandLine
                                                                          ? new SSHSettings(Enabled: true, Port: port, SftpByDefault: SftpByDefault)
                                                                          : new SSHSettings(OnByDefault: false, SftpByDefault: SftpByDefault));

                           api = new PageAPI(made);

                           return made;

                       });

            nodes.Add(node);
            apis. Add(api!);

            return (node, port);

        }

        private static HttpClient Client(WWCPNode Node, String Login = "root", String? Password = null)
        {

            var client = new HttpClient { BaseAddress = new Uri(Node.WebInterfaceURL.ToString()), Timeout = TimeSpan.FromSeconds(20) };

            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue(
                                                             "Basic",
                                                             Convert.ToBase64String(Encoding.UTF8.GetBytes($"{Login}:{Password ?? Node.GeneratedPassword}"))
                                                         );

            return client;

        }

        private static async Task<(HttpStatusCode Status, JObject JSON)> Send(HttpClient  HTTP,
                                                                             HttpMethod  Method,
                                                                             JObject?    JSON = null)
        {

            using var request   = new HttpRequestMessage(Method, "api/v1/configuration/ssh");

            if (JSON is not null)
                request.Content = new StringContent(JSON.ToString(), Encoding.UTF8, "application/json");

            using var response  = await HTTP.SendAsync(request);
            var text            = await response.Content.ReadAsStringAsync();

            return (response.StatusCode, text.Length > 0 ? JObject.Parse(text) : new JObject());

        }

        /// <summary>
        /// Whether something accepts a connection on the given port of this machine.
        /// </summary>
        private static async Task<Boolean> Listens(IPPort Port)
        {
            try
            {
                using var client = new TcpClient();
                await client.ConnectAsync(System.Net.IPAddress.Loopback, Port.ToInt32()).WaitAsync(TimeSpan.FromSeconds(5));
                return true;
            }
            catch (Exception)
            {
                return false;
            }
        }

        /// <summary>
        /// Sign in to the node over SSH as root, with the given key, on the
        /// port it serves SSH on now, believing nothing but its own host key.
        /// </summary>
        private static ValueTask<SSHClient> SignIn(WWCPNode Node, ISshHostKey Key)

            => SSHClient.Connect("127.0.0.1",
                                      Node.SSHPort!.Value,
                                      new SSHClientOptions {
                                          Username       = User_Id.Parse("root"),
                                          VerifyHostKey  = blob => Node.SSHHostKey == $"ssh-ed25519 {SshFingerprint.Sha256(blob)}",
                                          Credentials    = [ Key ]
                                      });

        private static JObject Section(String File)
            => (JObject) JObject.Parse(System.IO.File.ReadAllText(File))["ssh"]!;

        /// <summary>
        /// Whether a client from before strict KEX - an OpenSSH older than 9.6:
        /// its KEXINIT without the marker - is turned away: the server ends the
        /// connection within 5 s. Not turned away, it is still waited for after
        /// 1.5 s, for the key exchange's next message.
        /// </summary>
        private static async Task<Boolean> AnOldClientIsTurnedAway(IPPort Port)
        {

            using var tcp = new TcpClient();
            await tcp.ConnectAsync(System.Net.IPAddress.Loopback, Port.ToInt32()).WaitAsync(TimeSpan.FromSeconds(5));

            var pipe = DuplexPipe.FromStream(tcp.GetStream());

            await SshVersionExchange.WriteAsync(pipe.Output, SshIdentificationString.Parse("SSH-2.0-OpenSSH_9.3"));
            await SshVersionExchange.ReadAsync (pipe.Input);

            SshPacketFraming.WritePacket(pipe.Output, NullTransportCipher.Instance, KexInitMessage.CreateLocal(IsServer: false, Initial: false).Encode());
            await pipe.Output.FlushAsync();

            using var within = new CancellationTokenSource(TimeSpan.FromSeconds(1.5));

            try
            {
                while (true)
                {
                    var read = await pipe.Input.ReadAsync(within.Token);
                    pipe.Input.AdvanceTo(read.Buffer.End);
                    if (read.IsCompleted)
                        return true;
                }
            }
            catch (OperationCanceledException)
            {
                return false;
            }
            catch (IOException)
            {
                return true;
            }

        }

        #endregion


        #region TheSSHServerIsShownAsItRuns()

        /// <summary>
        /// Whether it runs and where, what the file says, its host key as a
        /// client compares it and as known_hosts takes it, what it allows and
        /// offers, who is connected, and the keys every account signs in with.
        /// </summary>
        [Test]
        public async Task TheSSHServerIsShownAsItRuns()
        {

            var (node, port) = await Started();
            var key      = SshHostKey.GenerateEd25519();

            Assert.That((await node.AuthorizeSSHKey(User_Id.Parse("root"), SshPublicKey.FromHostKey(key, "tester").ToAuthorizedKeyLine())).IsAdded, Is.True);

            await using var client = await SignIn(node, key);
            await using var shell  = await client.OpenShell(new SshPty("xterm", new SshWindowSize(80, 24), new Dictionary<Byte, UInt32>()));

            for (var waited = 0; node.CommandLineSessions.Count == 0 && waited < 100; waited++)
                await Task.Delay(50);

            using var http      = Client(node);
            var (status, ssh)   = await Send(http, HttpMethod.Get);
            var hostKey         = ssh["hostKeys"]![0]!;
            var root            = ssh["accounts"]!.Children<JObject>().Single(account => account.Value<String>("account") == "root");

            Assert.Multiple(() => {

                Assert.That(status,                                                Is.EqualTo(HttpStatusCode.OK), ssh.ToString());
                Assert.That(ssh.Value<Boolean>("enabled"),                         Is.True);
                Assert.That(ssh.Value<UInt16>("port"),                             Is.EqualTo(port.ToUInt16()));
                Assert.That(ssh.Value<String>("url"),                              Is.EqualTo(node.SSHURL));
                Assert.That(ssh["configured"]!.Value<UInt16>("port"),              Is.EqualTo(port.ToUInt16()), "what the file says");
                Assert.That(ssh["commandLine"]!.Children().Any(),                  Is.False, "a switch said something");
                Assert.That(ssh.Value<Boolean>("sftp"),                            Is.False, "SFTP served where neither the file nor the program says so");
                Assert.That(ssh.Value<Boolean>("sftpByDefault"),                   Is.False);

                Assert.That($"{hostKey.Value<String>("algorithm")} {hostKey.Value<String>("fingerprint")}",
                                                                                   Is.EqualTo(node.SSHHostKey), "the host key a client is shown");
                Assert.That(hostKey.Value<String>("knownHosts"),                   Does.StartWith($"[127.0.0.1]:{port} ssh-ed25519 AAAA"));
                Assert.That(hostKey.Value<String>("publicKey"),                    Does.StartWith("ssh-ed25519 AAAA"));

                Assert.That(ssh["algorithms"]!["keyExchange"]!.Values<String>(),   Does.Contain("curve25519-sha256").And.Contain("mlkem768x25519-sha256"));
                Assert.That(ssh["algorithms"]!["hostKey"]!.Values<String>(),       Is.EqualTo(new[] { "ssh-ed25519" }));
                Assert.That(ssh["algorithms"]!["cipher"]!.Values<String>(),        Does.Contain("chacha20-poly1305@openssh.com"));
                Assert.That(ssh["limits"]!.Value<Int32>("loginGraceTime"),         Is.EqualTo(30));
                Assert.That(ssh["limits"]!.Value<Int32>("maxSessions"),            Is.EqualTo(4));

                Assert.That(ssh.Value<Int32>("connections"),                       Is.Positive);
                Assert.That(ssh["sessions"]!.Select(session => session.Value<String>("account")),
                                                                                   Is.EqualTo(new[] { "root" }), "who is connected");
                Assert.That(ssh["sessions"]![0]!.Value<String>("key"),             Is.EqualTo(SshFingerprint.Sha256(key.PublicKeyBlob)));
                Assert.That(root["keys"]!.Select(one => one.Value<String>("fingerprint")),
                                                                                   Does.Contain(SshFingerprint.Sha256(key.PublicKeyBlob)), "the keys an account signs in with");
                Assert.That(root["keys"]!.Single(one => one.Value<String>("fingerprint") == SshFingerprint.Sha256(key.PublicKeyBlob)).Value<String>("comment"),
                                                                                   Is.EqualTo("tester"));

            });

        }

        #endregion

        #region SftpByTheProgramsDefaultIsServedUntilTheFileSaysOtherwise()

        /// <summary>
        /// A program that serves SFTP by default serves it where the file says
        /// nothing, and the page shows it so, without writing it into the file;
        /// the file's "sftp": false, saved from the page, wins over it.
        /// </summary>
        [Test]
        public async Task SftpByTheProgramsDefaultIsServedUntilTheFileSaysOtherwise()
        {

            var (node, _)    = await Started(SftpByDefault: true);
            var key          = SshHostKey.GenerateEd25519();

            Assert.That((await node.AuthorizeSSHKey(User_Id.Parse("root"), SshPublicKey.FromHostKey(key).ToAuthorizedKeyLine())).IsAdded, Is.True);

            using var http   = Client(node);
            var (_, shown)   = await Send(http, HttpMethod.Get);

            Assert.Multiple(() => {
                Assert.That(node.SFTPEnabled,                            Is.True,  "not served by the program's default");
                Assert.That(shown.Value<Boolean>("sftp"),                Is.True);
                Assert.That(shown.Value<Boolean>("sftpByDefault"),       Is.True);
                Assert.That(shown["configured"]!["sftp"],                Is.Null,  "the file was said to say so");
                Assert.That(Section(ConfigFile)["sftp"],                 Is.Null,  "the default was written into the file");
            });

            await using (var client = await SignIn(node, key))
            await using (var sftp   = await client.OpenSFTPClient())
                Assert.That(await sftp.ListDirectoryAsync("/"), Is.Not.Null);

            var (status, off) = await Send(http, HttpMethod.Put, new JObject(new JProperty("sftp", false)));

            Assert.Multiple(() => {
                Assert.That(status,                                      Is.EqualTo(HttpStatusCode.OK), off.ToString());
                Assert.That(node.SFTPEnabled,                            Is.False, "the default won over the file");
                Assert.That(off.Value<Boolean>("sftp"),                  Is.False);
                Assert.That(off.Value<Boolean>("sftpByDefault"),         Is.True);
                Assert.That(Section(ConfigFile).Value<Boolean?>("sftp"), Is.False, "not saved in the file");
            });

            await using (var client = await SignIn(node, key))
                Assert.That(async () => await client.OpenSFTPClient(), Throws.InstanceOf<SshWireException>(), "served although the file says no");

        }

        #endregion

        #region AServerMovedAnswersOnItsNewPortAndOnItsOldNoMore()

        /// <summary>
        /// Moved, it is saved in the file, answers on the new port - with the
        /// same host key - and no longer on the old one.
        /// </summary>
        [Test]
        public async Task AServerMovedAnswersOnItsNewPortAndOnItsOldNoMore()
        {

            var (node, before) = await Started();
            var after   = TestPorts.Free();
            var hostKey = node.SSHHostKey;

            using var http      = Client(node);
            var (status, ssh)   = await Send(http, HttpMethod.Put, new JObject(new JProperty("enabled", true), new JProperty("port", after.ToUInt16())));

            Assert.Multiple(async () => {
                Assert.That(status,                               Is.EqualTo(HttpStatusCode.OK), ssh.ToString());
                Assert.That(ssh.Value<UInt16>("port"),            Is.EqualTo(after.ToUInt16()));
                Assert.That(node.SSHPort,             Is.EqualTo(after));
                Assert.That(Section(ConfigFile).Value<UInt16>("port"), Is.EqualTo(after.ToUInt16()), "saved in the file");
                Assert.That(await Listens(after),                 Is.True,  "nothing answers on the new port");
                Assert.That(await Listens(before),                Is.False, "the old port still answers");
                Assert.That(node.SSHHostKey,                      Is.EqualTo(hostKey), "moved, it is another machine to its clients");
            });

            var key = SshHostKey.GenerateEd25519();
            Assert.That((await node.AuthorizeSSHKey(User_Id.Parse("root"), SshPublicKey.FromHostKey(key).ToAuthorizedKeyLine())).IsAdded, Is.True);

            await using var client = await SignIn(node, key);

            Assert.That(client, Is.Not.Null, "signing in on the new port");

        }

        #endregion

        #region APortThatIsTakenLeavesTheServerWhereItWas()

        /// <summary>
        /// A port another program listens on is a 409: nothing is saved, and the
        /// server goes on on the port it had.
        /// </summary>
        [Test]
        public async Task APortThatIsTakenLeavesTheServerWhereItWas()
        {

            var (node, before) = await Started();

            // On the address the node listens on: on Windows, one on 0.0.0.0
            // leaves 127.0.0.1 to be bound all the same.
            using var squatter = new TcpListener(System.Net.IPAddress.Loopback, 0);
            squatter.Start();
            var taken     = IPPort.Parse(((IPEndPoint) squatter.LocalEndpoint).Port);

            using var http      = Client(node);
            var (status, said)  = await Send(http, HttpMethod.Put, new JObject(new JProperty("enabled", true), new JProperty("port", taken.ToUInt16())));

            Assert.Multiple(async () => {
                Assert.That(status,                                    Is.EqualTo(HttpStatusCode.Conflict), said.ToString());
                Assert.That(said.Value<String>("error"),               Does.Contain($"Port {taken} is taken").And.Contain($"goes on on port {before}"));
                Assert.That(node.SSHPort,                  Is.EqualTo(before));
                Assert.That(Section(ConfigFile).Value<UInt16>("port"), Is.EqualTo(before.ToUInt16()), "saved although it did not happen");
                Assert.That(await Listens(before),                     Is.True, "the server stopped where it was");
            });

        }

        #endregion

        #region SwitchedOffItListensNowhereAndPasswordsAreToldAtOnce()

        /// <summary>
        /// Switched off it listens nowhere; switched on again it listens where
        /// it did; and told that passwords open it - on the port it has, which
        /// it binds again once the old server let go - it says so.
        /// </summary>
        [Test]
        public async Task SwitchedOffItListensNowhereAndPasswordsAreToldAtOnce()
        {

            var (node, port) = await Started();

            using var http   = Client(node);

            var (off, offJSON)   = await Send(http, HttpMethod.Put, new JObject(new JProperty("enabled", false)));

            Assert.Multiple(async () => {
                Assert.That(off,                                Is.EqualTo(HttpStatusCode.OK), offJSON.ToString());
                Assert.That(offJSON.Value<Boolean>("enabled"),  Is.False);
                Assert.That(node.SSHEnabled,                    Is.False);
                Assert.That(await Listens(port),                Is.False, "switched off, it still listens");
            });

            var (on, onJSON)     = await Send(http, HttpMethod.Put, new JObject(new JProperty("enabled", true)));

            Assert.Multiple(async () => {
                Assert.That(on,                                 Is.EqualTo(HttpStatusCode.OK), onJSON.ToString());
                Assert.That(await Listens(port),                Is.True, "switched on again, it does not listen where it did");
            });

            var (told, toldJSON) = await Send(http, HttpMethod.Put, new JObject(new JProperty("passwords", true)));

            Assert.Multiple(async () => {
                Assert.That(told,                                       Is.EqualTo(HttpStatusCode.OK), toldJSON.ToString());
                Assert.That(toldJSON.Value<Boolean>("passwords"),       Is.True);
                Assert.That(node.SSHPasswords,                          Is.True);
                Assert.That(Section(ConfigFile).Value<Boolean>("passwords"), Is.True);
                Assert.That(await Listens(port),                        Is.True, "the server did not come back on its port");
            });

        }

        #endregion

        #region TheCommandLineWinsAndIsSaidSo()

        /// <summary>
        /// A port given with --ssh-port wins over the file, as at a start: what
        /// was sent is saved for a start without the switch, and that is said.
        /// </summary>
        [Test]
        public async Task TheCommandLineWinsAndIsSaidSo()
        {

            var (node, port) = await Started(CommandLine: true);
            var asked   = TestPorts.Free();

            using var http      = Client(node);
            var (status, ssh)   = await Send(http, HttpMethod.Put, new JObject(new JProperty("port", asked.ToUInt16())));

            Assert.Multiple(async () => {
                Assert.That(status,                                    Is.EqualTo(HttpStatusCode.OK), ssh.ToString());
                Assert.That(ssh.Value<String>("notice"),               Does.Contain($"--ssh-port {port}"));
                Assert.That(ssh["commandLine"]!.Value<UInt16>("port"), Is.EqualTo(port.ToUInt16()));
                Assert.That(node.SSHPort,                  Is.EqualTo(port), "the switch lost");
                Assert.That(Section(ConfigFile).Value<UInt16>("port"), Is.EqualTo(asked.ToUInt16()), "what was sent was not saved");
                Assert.That(await Listens(port),                       Is.True);
                Assert.That(await Listens(asked),                      Is.False);
            });

        }

        #endregion

        #region AClientWithoutStrictKexIsTurnedAwayUntilTheFileSaysOtherwise()

        /// <summary>
        /// Strict KEX is required where the file says nothing: a client without
        /// it is turned away before it signs in, one with it signs in. Saved as
        /// "strictKex": false, the server starts anew and lets the old one in.
        /// </summary>
        [Test]
        public async Task AClientWithoutStrictKexIsTurnedAwayUntilTheFileSaysOtherwise()
        {

            var (node, port) = await Started();
            var key          = SshHostKey.GenerateEd25519();

            Assert.That((await node.AuthorizeSSHKey(User_Id.Parse("root"), SshPublicKey.FromHostKey(key, "tester").ToAuthorizedKeyLine())).IsAdded, Is.True);

            using var http   = Client(node);
            var (_, before)  = await Send(http, HttpMethod.Get);

            Assert.Multiple(() => {
                Assert.That(node.SSHStrictKex,                           Is.True, "strict KEX is required where the file says nothing");
                Assert.That(before.Value<Boolean>("strictKex"),          Is.True);
                Assert.That(before["configured"]!["strictKex"],          Is.Null, "nothing was written into the file for it");
            });

            Assert.That(await AnOldClientIsTurnedAway(port), Is.True, "a client without strict KEX was let go on");

            // One that requires strict KEX itself gets in only where both agreed on it.
            await using (var client = await SSHClient.Connect("127.0.0.1", port, new SSHClientOptions {
                                                                       Username          = User_Id.Parse("root"),
                                                                       VerifyHostKey     = blob => node.SSHHostKey == $"ssh-ed25519 {SshFingerprint.Sha256(blob)}",
                                                                       Credentials       = [ key ],
                                                                       RequireStrictKex  = true
                                                                   }))
                Assert.That(client.Closed.IsCompleted, Is.False, "a client with strict KEX signs in as before");

            var (status, after) = await Send(http, HttpMethod.Put, new JObject { ["strictKex"] = false });

            Assert.Multiple(() => {
                Assert.That(status,                                      Is.EqualTo(HttpStatusCode.OK), after.ToString());
                Assert.That(node.SSHStrictKex,                           Is.False);
                Assert.That(Section(ConfigFile).Value<Boolean>("strictKex"), Is.False, "saved to the file");
                Assert.That(node.SSHPort,                    Is.EqualTo(port), "the server started anew where it was");
            });

            Assert.That(await AnOldClientIsTurnedAway(port), Is.False, "a client without strict KEX was turned away although the file lets it in");

        }

        #endregion

        #region AViewerSeesItAndChangesNothing()

        /// <summary>
        /// Somebody who may read everything sees the SSH server, and may not
        /// change it: a 403, and the server where it was.
        /// </summary>
        [Test]
        public async Task AViewerSeesItAndChangesNothing()
        {

            var (node, port) = await Started();
            var password  = "a viewer's password, 1234";

            Assert.That(node.ExtAPI.TryGetOrganization(Organization_Id.Parse(node.Kind.Organization), out var organization) && organization is Organization, Is.True);

            await node.ExtAPI.CreateUser(User_Id.Parse("viewer1"),
                                         I18NString.Create(Languages.en, "viewer1"),
                                         SimpleEMailAddress.Parse("viewer1@localhost"),
                                         User2OrganizationEdgeLabel.IsMember,
                                         (Organization) organization!,
                                         Password:                  password,
                                         SkipDefaultNotifications:  true,
                                         SkipNewUserEMail:          true,
                                         SkipNewUserNotifications:  true,
                                         AcceptedEULA:              DateTimeOffset.UtcNow.AddSeconds(-1),
                                         IsAuthenticated:           true);

            Assert.That(node.ExtAPI.TryGetUser(User_Id.Parse("viewer1"), out var viewer) && viewer is User, Is.True);
            Assert.That(node.ExtAPI.TryGetUserGroup(UserGroup_Id.Parse("viewer"), out var group) && group is UserGroup, Is.True);

            await node.ExtAPI.AddUserToUserGroup((User) viewer!, User2UserGroupEdgeLabel.IsMember, (UserGroup) group!);

            using var http         = Client(node, "viewer1", password);
            var (read,  shown)     = await Send(http, HttpMethod.Get);
            var (moved, refused)   = await Send(http, HttpMethod.Put, new JObject(new JProperty("enabled", false)));

            Assert.Multiple(async () => {
                Assert.That(read,                Is.EqualTo(HttpStatusCode.OK), shown.ToString());
                Assert.That(moved,               Is.EqualTo(HttpStatusCode.Forbidden), refused.ToString());
                Assert.That(node.SSHEnabled,     Is.True);
                Assert.That(await Listens(port), Is.True);
            });

        }

        #endregion

        #region SSHListenAddress_CanBeConfiguredIndependentlyOfTheWebInterface()

        [Test]
        public async Task SSHListenAddress_CanBeConfiguredIndependentlyOfTheWebInterface()
        {

            // 1. CLI argument parsing & validation.
            var parsed = CommandLine.NodeArguments.Parse([ "--ssh-listen", "0.0.0.0", "--ssh-port", "22399" ]);
            Assert.That(parsed.Problem,   Is.Null);
            Assert.That(parsed.SSHListen, Is.EqualTo((org.GraphDefined.Vanaheimr.Hermod.IPAddress) IPv4Address.Any));
            Assert.That(parsed.SSH.Listen, Is.EqualTo((org.GraphDefined.Vanaheimr.Hermod.IPAddress) IPv4Address.Any));

            var anyParsed = CommandLine.NodeArguments.Parse([ "--ssh-listen", "any" ]);
            Assert.That(anyParsed.Problem,                  Is.Null);
            Assert.That(anyParsed.SSHListen is IPvXAddress, Is.True);

            var clash = CommandLine.NodeArguments.Parse([ "--no-ssh", "--ssh-listen", "0.0.0.0" ]);
            Assert.That(clash.Problem, Does.Contain("--no-ssh"));

            var bad = CommandLine.NodeArguments.Parse([ "--ssh-listen", "not-an-address" ]);
            Assert.That(bad.Problem, Does.Contain("--ssh-listen"));

            // 2. Systemd .socket unit binds web on 127.0.0.1 and SSH on --ssh-listen.
            var usage  = new CommandLine.NodeUsage("TestCLI",
                                                   new NodeKind("node", "node", "Node", "Node", "node"),
                                                   IPPort.Parse(2361),
                                                   "Frontend");
            var socket = Systemd.SystemdUnit.SocketOf(usage, parsed);
            Assert.That(socket, Does.Contain("ListenStream=127.0.0.1:2361"));
            Assert.That(socket, Does.Contain("ListenStream=0.0.0.0:22399"));

            var anySocket = Systemd.SystemdUnit.SocketOf(usage, anyParsed);
            Assert.That(anySocket, Does.Contain("ListenStream=127.0.0.1:2361"));
            Assert.That(anySocket, Does.Contain("ListenStream=22361"));
            Assert.That(anySocket, Does.Contain("BindIPv6Only=both"));

            // 3. Live node: web interface on 127.0.0.1, SSH changed live to 0.0.0.0 and cleared back to 127.0.0.1.
            var (node, port) = await Started();
            Assert.That(node.SSHListenAddress.ToString(), Is.EqualTo("127.0.0.1"));
            Assert.That(node.WebInterfaceURL.ToString(),  Does.Contain("127.0.0.1"));

            using var http = Client(node);

            var (changedCode, changedBody) = await Send(http, HttpMethod.Put, new JObject(new JProperty("listen", "0.0.0.0")));
            Assert.That(changedCode,                               Is.EqualTo(HttpStatusCode.OK), changedBody.ToString());
            Assert.That(node.SSHListenAddress.ToString(),          Is.EqualTo("0.0.0.0"));
            Assert.That(changedBody["listenAddress"]!.Value<String>(), Is.EqualTo("0.0.0.0"));
            Assert.That(node.SSHURL,                               Is.EqualTo($"ssh://0.0.0.0:{port}"));
            Assert.That(await Listens(port),                       Is.True);

            var (clearedCode, clearedBody) = await Send(http, HttpMethod.Put, new JObject(new JProperty("listen", JValue.CreateNull())));
            Assert.That(clearedCode,                               Is.EqualTo(HttpStatusCode.OK), clearedBody.ToString());
            Assert.That(node.SSHListenAddress.ToString(),          Is.EqualTo("127.0.0.1"));
            Assert.That(clearedBody["configured"]!["listen"],      Is.Null);
            Assert.That(await Listens(port),                       Is.True);

        }

        #endregion

    }

}
