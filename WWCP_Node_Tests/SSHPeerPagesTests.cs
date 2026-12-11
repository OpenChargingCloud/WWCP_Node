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
using System.Text;

using NUnit.Framework;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.Mail;

using cloud.charging.open.protocols.WWCP.Node.SecureShell;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.TestKit;
using cloud.charging.open.protocols.WWCP.Node.Web;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// The SSH peers and the file servers among them as their pages see them:
    /// a peer added, changed and taken out one at a time, by its name; what a
    /// page of the peers does not say - what a peer may be used for as a file
    /// server, the host keys it adopted from SSHFP records - kept; and the
    /// keys a node signs in with at a file server, shown without being made by
    /// a look, made, confirmed and rotated.
    /// </summary>
    public class SSHPeerPagesTests
    {

        #region Data

        private const String Pin1  = "SHA256:N09YbIseXi6qHT4L2l3MQ1bXfYFg8SSZmtmYTdOfsUI";
        private const String Pin2  = "SHA256:Y1QyhbfIVpbkUFovZIJF5bz5aHw1V0VHYdJrhLsQBj0";

        private          String          directory  = "";
        private readonly List<WWCPNode>  nodes      = [];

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
            directory = Path.Combine(Path.GetTempPath(), "node-ssh-peer-pages-" + Guid.NewGuid().ToString("N")[..12]);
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


        #region (helpers) Started(Peers) / Client(Node) / Send(...) / FileSays()

        private String ConfigFile
            => Path.Combine(directory, WWCPConfigFile.DefaultFileName);

        /// <summary>
        /// A node whose file names the given peers - a JSON list - started.
        /// </summary>
        private async Task<WWCPNode> Started(String Peers = "[]")
        {

            var node = await TestPorts.StartedOnFreshPorts(() => {

                           File.WriteAllText(ConfigFile, $$"""{ "nts": { "groups": { "legal": { "enabled": false } } }, "ssh": { "peers": {{Peers}} } }""");

                           var made = new WWCPNode(HTTPPort:          TestPorts.Free(),
                                                   AccountsPath:      Path.Combine(directory, "accounts"),
                                                   ConfigFile:        new WWCPConfigFile(ConfigFile),
                                                   CertificatesPath:  Path.Combine(directory, "certificates"),
                                                   LogToConsole:      false,
                                                   BridgeDebugLog:    false,
                                                   SSH:               new SSHSettings(OnByDefault: false));

                           _ = new PageAPI(made);

                           return made;

                       });

            nodes.Add(node);

            return node;

        }

        private static HttpClient Client(WWCPNode Node, Boolean SignedIn = true)
        {

            var client = new HttpClient { BaseAddress = new Uri(Node.WebInterfaceURL.ToString()), Timeout = TimeSpan.FromSeconds(20) };

            if (SignedIn)
                client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue(
                                                                 "Basic",
                                                                 Convert.ToBase64String(Encoding.UTF8.GetBytes($"root:{Node.GeneratedPassword}"))
                                                             );

            return client;

        }

        private static async Task<(HttpStatusCode Status, JObject JSON)> Send(HttpClient  HTTP,
                                                                             String      Path,
                                                                             JObject?    JSON = null)
        {

            using var request   = new HttpRequestMessage(JSON is null ? HttpMethod.Get : HttpMethod.Post, "api/v1/configuration/" + Path);

            if (JSON is not null)
                request.Content = new StringContent(JSON.ToString(), Encoding.UTF8, "application/json");

            using var response  = await HTTP.SendAsync(request);
            var text            = await response.Content.ReadAsStringAsync();

            return (response.StatusCode, text.Length > 0 ? JObject.Parse(text) : new JObject());

        }

        /// <summary>
        /// The peers as the file says them.
        /// </summary>
        private JArray FileSays()
            => JObject.Parse(File.ReadAllText(ConfigFile))["ssh"]?["peers"] as JArray ?? [];

        private static JObject PeerOf(JObject Page, String Id)
            => Page["peers"]!.OfType<JObject>().Single(peer => peer.Value<String>("id") == Id);

        #endregion


        #region APeerIsAddedChangedAndTakenOut_OneAtATime()

        /// <summary>
        /// A peer is added under a name that is not there yet, changed under
        /// one that is, and taken out - each saved and shown at once; another
        /// peer of the file stays as it is all the while.
        /// </summary>
        [Test]
        public async Task APeerIsAddedChangedAndTakenOut_OneAtATime()
        {

            var node = await Started($$"""[ { "id": "other", "address": "other.example.test", "hostKeyPins": [ "{{Pin2}}" ] } ]""");
            using var http = Client(node);

            var (status, page) = await Send(http, "sshPeers");

            Assert.That(status,                                                  Is.EqualTo(HttpStatusCode.OK));
            Assert.That(page["peers"]!.Select(peer => peer.Value<String>("id")),   Is.EqualTo(new[] { "other" }));
            Assert.That(page.Value<String>("defaultUser"),                         Is.EqualTo(node.FileTransferIdentity));
            Assert.That(page.Value<String>("clientPublicKey"),                     Does.StartWith("ssh-ed25519 "));
            Assert.That(page.Value<Int32>("maxPeers"),                             Is.EqualTo(SSHPeerConfiguration.MaxPeers));

            var (added, afterAdd) = await Send(http, "sshPeers", JObject.Parse($$"""{ "new": true, "id": "p1", "address": "peer.example.test", "port": 2222, "user": "cs001", "hostKeyPins": [ "{{Pin1}}" ] }"""));

            Assert.That(added,                                    Is.EqualTo(HttpStatusCode.OK), afterAdd.ToString());
            Assert.That(PeerOf(afterAdd, "p1").Value<Int32>("port"),  Is.EqualTo(2222));
            Assert.That(PeerOf(afterAdd, "p1").Value<Boolean>("connected"), Is.False);
            Assert.That(FileSays().Select(peer => peer.Value<String>("id")), Is.EqualTo(new[] { "other", "p1" }));

            var (again, refusedAgain) = await Send(http, "sshPeers", JObject.Parse($$"""{ "new": true, "id": "P1", "address": "else.example.test", "hostKeyPins": [ "{{Pin1}}" ] }"""));
            Assert.That(again,                                    Is.EqualTo(HttpStatusCode.Conflict));
            Assert.That(refusedAgain.ToString(),                  Does.Contain("There is an SSH peer 'p1' already."));

            var (unknown, _) = await Send(http, "sshPeers", JObject.Parse($$"""{ "id": "nobody", "address": "else.example.test", "hostKeyPins": [ "{{Pin1}}" ] }"""));
            Assert.That(unknown,                                  Is.EqualTo(HttpStatusCode.NotFound));

            var (changed, afterChange) = await Send(http, "sshPeers", JObject.Parse($$"""{ "id": "p1", "address": "peer.example.test", "hostKeyPins": [ "{{Pin2}}" ] }"""));

            Assert.That(changed,                                  Is.EqualTo(HttpStatusCode.OK), afterChange.ToString());
            Assert.That(PeerOf(afterChange, "p1").Value<Int32>("port"),  Is.EqualTo(22));
            Assert.That(PeerOf(afterChange, "p1")["user"],              Is.Null);
            Assert.That(FileSays()[1]["hostKeyPins"]!.Values<String>(), Is.EqualTo(new[] { Pin2 }));

            // Into the metrological log, by whoever changed it.
            Assert.That(node.Log.Recent(200, Tag: "peers").Where(entry => entry.Metrological).Select(entry => entry.Message),
                        Has.Some.Contains("The SSH peer 'p1' (peer.example.test) is held to").And.Contains(Pin2).And.Contains("root"));

            var (removed, afterRemove) = await Send(http, "sshPeers/remove", JObject.Parse("""{ "id": "p1" }"""));

            Assert.That(removed,                                  Is.EqualTo(HttpStatusCode.OK));
            Assert.That(afterRemove["peers"]!.Select(peer => peer.Value<String>("id")), Is.EqualTo(new[] { "other" }));
            Assert.That(FileSays().Select(peer => peer.Value<String>("id")),            Is.EqualTo(new[] { "other" }));

            var (gone, _) = await Send(http, "sshPeers/remove", JObject.Parse("""{ "id": "p1" }"""));
            Assert.That(gone,                                     Is.EqualTo(HttpStatusCode.NotFound));

        }

        #endregion

        #region APeerNobodyCouldBelieve_IsRefused_AndNothingIsWritten()

        /// <summary>
        /// A peer at an address, with no key, no CA - and no SSHFP records an
        /// address could have - is refused, as the file would refuse it, and
        /// the file stays as it was. So is a request from nobody signed in.
        /// </summary>
        [Test]
        public async Task APeerNobodyCouldBelieve_IsRefused_AndNothingIsWritten()
        {

            var node  = await Started();
            var file  = File.ReadAllText(ConfigFile);
            using var http = Client(node);

            var (status, answer) = await Send(http, "sshPeers", JObject.Parse("""{ "new": true, "id": "p1", "address": "192.0.2.7" }"""));

            Assert.That(status,                     Is.EqualTo(HttpStatusCode.BadRequest));
            Assert.That(answer.ToString(),          Does.Contain("A peer nobody could believe is never stored."));
            Assert.That(File.ReadAllText(ConfigFile), Is.EqualTo(file));

            using var stranger = Client(node, SignedIn: false);

            var (anonymous, _) = await Send(stranger, "sshPeers", JObject.Parse($$"""{ "new": true, "id": "p1", "address": "peer.example.test", "hostKeyPins": [ "{{Pin1}}" ] }"""));

            Assert.That(anonymous,                  Is.Not.EqualTo(HttpStatusCode.OK));
            Assert.That(File.ReadAllText(ConfigFile), Is.EqualTo(file));

        }

        #endregion

        #region APageOfThePeers_KeepsWhatItDoesNotSay()

        /// <summary>
        /// A save of the peer's page says nothing of the file server it is or
        /// of the host keys it adopted from its SSHFP records: both are kept -
        /// but the adopted keys only as long as it is the same host and port.
        /// </summary>
        [Test]
        public async Task APageOfThePeers_KeepsWhatItDoesNotSay()
        {

            var node = await Started($$"""
                                       [ { "id": "files", "address": "files.example.test", "sshfp": "any",
                                           "sshfpHostKeyPins": [ "{{Pin1}}" ],
                                           "fileTransfers": { "directions": [ "upload" ], "uploadPaths": [ "/upload/" ] } } ]
                                       """);
            using var http = Client(node);

            var (same, _) = await Send(http, "sshPeers", JObject.Parse("""{ "id": "files", "address": "files.example.test", "sshfp": "any", "user": "logs" }"""));

            Assert.That(same,                                                Is.EqualTo(HttpStatusCode.OK));
            Assert.That(FileSays()[0]["sshfpHostKeyPins"]!.Values<String>(), Is.EqualTo(new[] { Pin1 }));
            Assert.That(FileSays()[0]["fileTransfers"]?["uploadPaths"]?.Values<String>(), Is.EqualTo(new[] { "/upload/" }));
            Assert.That(FileSays()[0].Value<String>("user"),                 Is.EqualTo("logs"));

            var (moved, _) = await Send(http, "sshPeers", JObject.Parse("""{ "id": "files", "address": "files2.example.test", "sshfp": "any", "user": "logs" }"""));

            Assert.That(moved,                                               Is.EqualTo(HttpStatusCode.OK));
            Assert.That(FileSays()[0]["sshfpHostKeyPins"],                   Is.Null, "the keys of the host before");
            Assert.That(FileSays()[0]["fileTransfers"],                      Is.Not.Null);

        }

        #endregion

        #region AFileServer_ItsKeysShownMadeConfirmedAndRotated()

        /// <summary>
        /// A look at a file server the file names makes no key; a key made is
        /// shown, unconfirmed, until somebody confirms the server holds it; a
        /// new key waits beside it until it is confirmed in turn. A peer made a
        /// file server has its key at once, and one that is none any more has
        /// none.
        /// </summary>
        [Test]
        public async Task AFileServer_ItsKeysShownMadeConfirmedAndRotated()
        {

            var node = await Started($$"""
                                       [ { "id": "files", "address": "files.example.test", "user": "cs001", "hostKeyPins": [ "{{Pin1}}" ],
                                           "fileTransfers": { "directions": [ "upload" ], "uploadPaths": [ "/upload/" ] } },
                                         { "id": "plain", "address": "plain.example.test", "hostKeyPins": [ "{{Pin2}}" ] } ]
                                       """);
            using var http = Client(node);

            var (_, page) = await Send(http, "sshPeers");
            var login     = PeerOf(page, "files")["fileServer"]!["logins"]![0]!;

            Assert.That(login.Value<String>("login"),      Is.EqualTo("cs001"));
            Assert.That(login.Value<String>("publicKey"),  Is.Null);
            Assert.That(login.Value<String>("state"),      Is.EqualTo("None"));
            Assert.That(PeerOf(page, "plain")["fileServer"], Is.Null);
            Assert.That(File.Exists(node.FileTransferKeyPath("files", User_Id.Parse("cs001"))), Is.False, "a look made a key");

            var (made, afterMake) = await Send(http, "sshPeers/fileTransferKeys", JObject.Parse("""{ "id": "files", "login": "cs001", "action": "make" }"""));
            var key = PeerOf(afterMake, "files")["fileServer"]!["logins"]![0]!;

            Assert.That(made,                              Is.EqualTo(HttpStatusCode.OK), afterMake.ToString());
            Assert.That(key.Value<String>("publicKey"),    Does.StartWith("ssh-ed25519 ").And.EndWith(" cs001@files"));
            Assert.That(key.Value<String>("fingerprint"),  Does.StartWith("SHA256:"));
            Assert.That(key.Value<String>("state"),        Is.EqualTo("Unconfirmed"));

            var (foreign, wrong) = await Send(http, "sshPeers/fileTransferKeys", JObject.Parse($$"""{ "id": "files", "login": "cs001", "action": "confirm", "publicKey": "{{Pin2}}" }"""));
            Assert.That(foreign,                           Is.EqualTo(HttpStatusCode.BadRequest));
            Assert.That(wrong.ToString(),                  Does.Contain("The key that was enrolled is not the key"));

            var (_, confirmed) = await Send(http, "sshPeers/fileTransferKeys", JObject.Parse($$"""{ "id": "files", "login": "cs001", "action": "confirm", "publicKey": "{{key.Value<String>("publicKey")}}" }"""));
            Assert.That(PeerOf(confirmed, "files")["fileServer"]!["logins"]![0]!.Value<String>("state"), Is.EqualTo("Confirmed"));

            var (_, rotating) = await Send(http, "sshPeers/fileTransferKeys", JObject.Parse("""{ "id": "files", "login": "cs001", "action": "rotate" }"""));
            var next = PeerOf(rotating, "files")["fileServer"]!["logins"]![0]!;

            Assert.That(next.Value<String>("state"),           Is.EqualTo("Rotating"));
            Assert.That(next.Value<String>("publicKey"),       Is.EqualTo(key.Value<String>("publicKey")), "the key confirmed stays in use");
            Assert.That(next.Value<String>("nextPublicKey"),   Does.StartWith("ssh-ed25519 ").And.Not.EqualTo(key.Value<String>("publicKey")));

            var (_, rotated) = await Send(http, "sshPeers/fileTransferKeys", JObject.Parse($$"""{ "id": "files", "login": "cs001", "action": "confirm", "publicKey": "{{next.Value<String>("nextPublicKey")}}" }"""));
            var now = PeerOf(rotated, "files")["fileServer"]!["logins"]![0]!;

            Assert.That(now.Value<String>("state"),            Is.EqualTo("Confirmed"));
            Assert.That(now.Value<String>("publicKey"),        Is.EqualTo(next.Value<String>("nextPublicKey")));
            Assert.That(now.Value<String>("nextPublicKey"),    Is.Null);

            var (nobody, _) = await Send(http, "sshPeers/fileTransferKeys", JObject.Parse("""{ "id": "files", "login": "somebody", "action": "make" }"""));
            Assert.That(nobody,                                Is.EqualTo(HttpStatusCode.NotFound));

            // Made a file server: its key at once, under the node's own login.
            var (madeOne, plain) = await Send(http, "sshPeers/fileTransfers", JObject.Parse("""{ "id": "plain", "fileTransfers": { "directions": [ "download" ], "downloadPaths": [ "/firmware/" ] } }"""));
            var plainLogin = PeerOf(plain, "plain")["fileServer"]!["logins"]![0]!;

            Assert.That(madeOne,                               Is.EqualTo(HttpStatusCode.OK), plain.ToString());
            Assert.That(plainLogin.Value<String>("login"),     Is.EqualTo(node.FileTransferIdentity));
            Assert.That(plainLogin.Value<String>("state"),     Is.EqualTo("Unconfirmed"));
            Assert.That(FileSays()[1]["hostKeyPins"]!.Values<String>(), Is.EqualTo(new[] { Pin2 }), "the rest of the peer");

            var (wrongPath, badPath) = await Send(http, "sshPeers/fileTransfers", JObject.Parse("""{ "id": "plain", "fileTransfers": { "directions": [ "download" ], "downloadPaths": [ "firmware" ] } }"""));
            Assert.That(wrongPath,                             Is.EqualTo(HttpStatusCode.BadRequest));
            Assert.That(badPath.ToString(),                    Does.Contain("is no directory"));

            var (noMore, afterNone) = await Send(http, "sshPeers/fileTransfers", JObject.Parse("""{ "id": "plain", "fileTransfers": null }"""));

            Assert.That(noMore,                                Is.EqualTo(HttpStatusCode.OK));
            Assert.That(PeerOf(afterNone, "plain")["fileServer"], Is.Null);
            Assert.That(FileSays()[1]["fileTransfers"],        Is.Null);
            Assert.That(Directory.Exists(Path.GetDirectoryName(node.FileTransferKeyPath("plain", User_Id.Parse("x")))), Is.False,
                        "the keys of a file server that is none any more");

        }

        #endregion

    }

}
