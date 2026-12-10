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
using System.Net.Sockets;

using Newtonsoft.Json.Linq;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Norn.NTS;
using org.GraphDefined.Vanaheimr.Norn.NTPv5;
using org.GraphDefined.Vanaheimr.Norn.Monitoring;

using cloud.charging.open.protocols.WWCP.Node.Configuration;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// "mode" and "versions" in the entry of a time server: how its time is
    /// protected - NTS, NTSSSH, NTPTLS, NTPSSH or NTP, as the white paper
    /// "Secure Time Synchronization" names the modes (section 3.2.4) - and the
    /// versions of NTP it is asked in.
    /// </summary>
    [TestFixture]
    public class TimeServerModeConfigurationTests
    {

        private static readonly String pin = "SHA256:" + new String('A', 43);

        private static NTSServerConfiguration Parsed(String JSON, String Section = "nts.groups.local")
        {
            Assert.That(NTSServerConfiguration.TryParse(JToken.Parse(JSON), 0, out var parsed, out var error, Section), Is.True, error);
            return parsed!;
        }

        private static String Refused(String JSON)
        {
            Assert.That(NTSServerConfiguration.TryParse(JToken.Parse(JSON), 0, out _, out var error, "nts.groups.local"), Is.False, "it was taken");
            return error!;
        }


        #region EveryModeIsWrittenAndReadBack()

        /// <summary>
        /// A mode without NTS is written as it was said; NTS and NTSSSH go
        /// without saying, "ssh" being the difference. Versions other than NTPv4
        /// alone are written as a list, the preferred one first.
        /// </summary>
        [Test]
        public void EveryModeIsWrittenAndReadBack()
        {

            var ntpssh  = Parsed($$"""{ "hostname": "lc.lan", "mode": "ntpssh", "versions": [ "v5", "v4" ], "ssh": { "port": 2222, "hostKeyPins": [ "{{pin}}" ] } }""");
            var bare    = Refused("""{ "hostname": "lc.lan", "mode": "NTPSSH", "ssh": { "sshfp": "off" } }""");
            var ntptls  = Parsed("""{ "hostname": "smgw.lan", "mode": "NTPTLS" }""");
            var ntp     = Parsed("""{ "hostname": "time.lan", "mode": "NTP", "ntpPort": 1123, "versions": [ "v5" ] }""");
            var ntsssh  = Parsed($$"""{ "hostname": "time.lan", "mode": "NTSSSH", "ssh": { "hostKeyPins": [ "{{pin}}" ] } }""");
            var nts     = Parsed("""{ "hostname": "time.lan", "mode": "NTS", "versions": [ "v4" ] }""");

            Assert.Multiple(() => {

                Assert.That(ntpssh.Protection,                  Is.EqualTo(NTPProtection.NTPOverSSH));
                Assert.That(ntpssh.Mode,                        Is.EqualTo("NTPSSH"));
                Assert.That(ntpssh.Versions,                    Is.EqualTo(new Byte[] { 5, 4 }));
                Assert.That(ntpssh.UsualSSHUser,                Is.EqualTo("ntp"));
                Assert.That(JToken.DeepEquals(ntpssh.ToJSON(), JToken.Parse($$"""{ "hostname": "lc.lan.", "mode": "NTPSSH", "versions": [ "v5", "v4" ], "ssh": { "port": 2222, "hostKeyPins": [ "{{pin}}" ] } }""")),
                            Is.True, ntpssh.ToJSON().ToString());

                // NTPSSH is over SSH, with or without "ssh" - and held to no host
                // key and no SSHFP records, which is never stored.
                Assert.That(bare,                               Does.Contain("is asked over SSH and held to no host key, no CA and no SSHFP records").And.Contain("never stored"));

                Assert.That(ntptls.Mode,                        Is.EqualTo("NTPTLS"));
                Assert.That(ntptls.ToEndpoint().NTPPort,        Is.EqualTo(IPPort.Parse(443)), "NTP over TLS on its own port where none is named");
                Assert.That(ntptls.ToEndpoint().Protection,     Is.EqualTo(NTPProtection.NTPOverTLS));

                Assert.That(ntp.Protection,                     Is.EqualTo(NTPProtection.None));
                Assert.That(ntp.ToEndpoint().NTPPort,           Is.EqualTo(IPPort.Parse(1123)));
                Assert.That(ntp.ToEndpoint().NTPVersions,       Is.EqualTo(new Byte[] { 5 }));

                Assert.That(ntsssh.Mode,                        Is.EqualTo("NTSSSH"));
                Assert.That(ntsssh.ToJSON()["mode"],            Is.Null, "NTSSSH is \"ssh\"");
                Assert.That(ntsssh.UsualSSHUser,                Is.EqualTo("ntske"));

                Assert.That(nts.ToJSON().Type,                  Is.EqualTo(JTokenType.String), "NTS in NTPv4 is a bare host name");
                Assert.That(nts.ToEndpoint().NTPVersions,       Is.EqualTo(new Byte[] { 4 }));

            });

        }

        #endregion

        #region WhatDoesNotApplyInAModeIsRefused()

        /// <summary>
        /// Without NTS there is no key exchange, and nothing of it applies; in
        /// NTP over SSH no port of NTP, in NTP without authentication no
        /// certificate, and in modes without SSH no "ssh". The earlier names of
        /// the modes are no names in the file.
        /// </summary>
        [Test]
        public void WhatDoesNotApplyInAModeIsRefused()
        {

            Assert.Multiple(() => {
                Assert.That(Refused("""{ "hostname": "lc.lan",   "mode": "NTPSSH", "ntpPort": 123 }"""),                 Does.Contain("ntpPort do not apply"));
                Assert.That(Refused("""{ "hostname": "lc.lan",   "mode": "NTPSSH", "aead": "AES-SIV-CMAC-256" }"""),     Does.Contain("aead do not apply"));
                Assert.That(Refused("""{ "hostname": "smgw.lan", "mode": "NTPTLS", "minRefreshSeconds": 3600 }"""),      Does.Contain("minRefreshSeconds do not apply"));
                Assert.That(Refused("""{ "hostname": "smgw.lan", "mode": "NTPTLS", "signedResponses": true }"""),        Does.Contain("signedResponses do not apply"));
                Assert.That(Refused("""{ "hostname": "time.lan", "mode": "NTP", "ntsKEPort": 4460 }"""),                 Does.Contain("ntsKEPort do not apply"));
                Assert.That(Refused($$"""{ "hostname": "time.lan", "mode": "NTP", "certificateFingerprint": "{{new String('a', 64)}}" }"""), Does.Contain("what its certificate is held to"));
                Assert.That(Refused("""{ "hostname": "time.lan", "mode": "NTP", "ssh": { } }"""),                        Does.Contain("nothing goes over SSH"));
                Assert.That(Refused("""{ "hostname": "time.lan", "mode": "NTS", "ssh": { } }"""),                        Does.Contain("nothing goes over SSH"));
                Assert.That(Refused("""{ "hostname": "time.lan", "mode": "NTSv4" }"""),                                  Does.Contain("is no mode of a time server"));
                Assert.That(Refused("""{ "hostname": "time.lan", "versions": [ "v6" ] }"""),                             Does.Contain("is not a version of NTP"));
                Assert.That(Refused("""{ "hostname": "time.lan", "versions": [ "v4", "v4" ] }"""),                       Does.Contain("twice"));
            });

        }

        #endregion

        #region TheLegalGroupNeverAsksInModeNTP()

        /// <summary>
        /// "Clients of the legal group MUST NOT use NTP" (section 3.2.4 of the
        /// white paper); every other group may.
        /// </summary>
        [Test]
        public void TheLegalGroupNeverAsksInModeNTP()
        {

            var servers = JObject.Parse("""{ "servers": [ { "hostname": "time.lan", "mode": "NTP" } ] }""");

            var legal   = NTSConfiguration.TryParse(servers, out _, out var legalError, NTSSection.PathOf(NTSGroup.LegalId));
            var local   = NTSConfiguration.TryParse(servers, out _, out var localError, NTSSection.PathOf("local"));

            Assert.Multiple(() => {
                Assert.That(legal,       Is.False);
                Assert.That(legalError,  Does.Contain("never asks a server in mode NTP"));
                Assert.That(local,       Is.True,  localError);
            });

        }

        #endregion

    }


    /// <summary>
    /// A node asking a server of Norn's own in a mode without NTS, as its
    /// configuration file says: NTP over SSH and NTP, in the versions named,
    /// in the rounds of its group and in the test of one server.
    /// </summary>
    [TestFixture]
    [NonParallelizable]
    public class TimeServerModeRoundTests
    {

        #region Data

        private static readonly IPPort  keyPort  = FindFreeTCPPort();
        private static readonly IPPort  sshPort  = FindFreeTCPPort();
        private static readonly IPPort  ntpPort  = FindFreeUDPPort();

        private String      directory  = "";
        private NTSServer?  server;

        #endregion

        #region SetUp / TearDown

        [SetUp]
        public void SetUp()
        {
            directory = Path.Combine(Path.GetTempPath(), "node-modes-" + Guid.NewGuid().ToString("N")[..12]);
            Directory.CreateDirectory(directory);
        }

        [TearDown]
        public async Task TearDown()
        {

            if (server is not null)
                await server.DisposeAsync();

            try { Directory.Delete(directory, recursive: true); } catch { }

        }

        #endregion

        #region (helper) Node(Server)

        private WWCPNode Node(String Server)
        {

            var configuration = Path.Combine(directory, WWCPConfigFile.DefaultFileName);

            File.WriteAllText(configuration, $$"""
                { "nts": { "groups": {
                    "legal": { "enabled": false },
                    "local": { "enabled": true, "minServers": 1, "servers": [ {{Server}} ] }
                } } }
                """);

            return new WWCPNode(
                       AccountsPath:      Path.Combine(directory, "accounts"),
                       ConfigFile:        new WWCPConfigFile(configuration),
                       CertificatesPath:  Path.Combine(directory, "certificates"),
                       LogToConsole:      false,
                       BridgeDebugLog:    false
                   );

        }

        #endregion


        #region NTPOverSSHIsAskedInItsChannel()

        /// <summary>
        /// Mode NTPSSH in the file: the group's rounds and the test of the server
        /// ask in a channel of NTP over SSH, signed in under "ntp" with the
        /// node's own key, the server held to its host key - and nothing over
        /// UDP, which the server answers nothing plain on. A host key it is not
        /// held to is no time, and never asked over UDP instead.
        /// </summary>
        [Test]
        public async Task NTPOverSSHIsAskedInItsChannel()
        {

            // The node's key, to let in at the server: made at the first read.
            await using var first  = Node($$"""{ "id": "lc", "hostname": "127.0.0.1", "mode": "NTPSSH", "ssh": { "hostKeyPins": [ "SHA256:{{new String('A', 43)}}" ] } }""");

            String? user           = null;

            server                 = new NTSServer(NTSKEPort:           keyPort,
                                                   NTSPort:             ntpPort,
                                                   MasterKeysFilePath:  null,
                                                   SSHPort:             sshPort,
                                                   SSHAuthenticator:    new NamedUser(SshPublicKey.Parse(first.NTSKEClientPublicKey!).Blob, name => user = name),
                                                   NTSKEOverTLS:        false,
                                                   PlainNTP:            false,
                                                   NTPOverSSH:          true);

            await server.Start();

            var hostKey            = SshFingerprint.Sha256(server.SSHHostKeys[0].PublicKeyBlob);

            await first.DisposeAsync();

            await using var node   = Node($$"""{ "id": "lc", "hostname": "127.0.0.1", "mode": "NTPSSH", "ssh": { "port": {{sshPort}}, "hostKeyPins": [ "{{hostKey}}" ] } }""");

            var round              = await node.SyncTimeAsync(node.NTSGroupOf("local")!);
            var tested             = await node.TestTimeServerAsync(node.NTSGroupOf("local")!, "127.0.0.1");
            var shown              = node.NTSConfigurationJSON(node.NTSGroupOf("local")!)["timeSources"]?[0];
            var metrics            = server.Metrics;

            await using var wrong  = Node($$"""{ "id": "lc", "hostname": "127.0.0.1", "mode": "NTPSSH", "ssh": { "port": {{sshPort}}, "hostKeyPins": [ "SHA256:{{new String('A', 43)}}" ] } }""");

            var refused            = await wrong.SyncTimeAsync(wrong.NTSGroupOf("local")!);

            Assert.Multiple(() => {

                Assert.That(round.Value<Boolean>("ok"),                Is.True,  round.ToString());
                Assert.That(tested.Value<Boolean>("ok"),               Is.True,  tested.ToString());
                Assert.That(tested["steps"]?.Select(step => step.Value<String>("text")), Has.Some.Contains("Mode NTPSSH, without a key exchange"));

                Assert.That(user,                                      Is.EqualTo("ntp"));
                Assert.That(shown?.Value<String>("mode"),              Is.EqualTo("NTPSSH"));
                Assert.That(metrics.NTPOverSSHRequestsReceived,        Is.GreaterThanOrEqualTo(2));
                Assert.That(metrics.NTPPlainRequestsIgnored,           Is.Zero,  "asked over UDP");
                Assert.That(metrics.NTSKEResponsesSent,                Is.Zero,  "a key exchange");

                Assert.That(refused.Value<Boolean>("ok"),              Is.False, "a host key it is held to by nothing");
                Assert.That(server.Metrics.NTPPlainRequestsIgnored,    Is.Zero,  "asked over UDP after SSH refused it");

            });

        }

        #endregion

        #region NTPIsAskedInTheVersionsNamed()

        /// <summary>
        /// Mode NTP: "versions": [ "v4" ] asks in NTPv4 alone, [ "v5" ] in NTPv5,
        /// and [ "v5", "v4" ] in NTPv4 first, offering NTPv5, and in NTPv5 from
        /// the round after the server echoed the offer.
        /// </summary>
        [Test]
        public async Task NTPIsAskedInTheVersionsNamed()
        {

            server = new NTSServer(NTSKEPort:           keyPort,
                                   NTSPort:             ntpPort,
                                   MasterKeysFilePath:  null,
                                   NTSKEOverTLS:        false,
                                   NTPv5:               NTPv5Support.Draft);

            await server.Start();

            await using var v4      = Node($$"""{ "hostname": "127.0.0.1", "mode": "NTP", "ntpPort": {{ntpPort}} }""");
            var inV4                = await v4.SyncTimeAsync(v4.NTSGroupOf("local")!);
            var afterV4             = server.Metrics.NTPv5RequestsReceived;

            await using var v5      = Node($$"""{ "hostname": "127.0.0.1", "mode": "NTP", "ntpPort": {{ntpPort}}, "versions": [ "v5" ] }""");
            var inV5                = await v5.SyncTimeAsync(v5.NTSGroupOf("local")!);
            var afterV5             = server.Metrics.NTPv5RequestsReceived;

            await using var both    = Node($$"""{ "hostname": "127.0.0.1", "mode": "NTP", "ntpPort": {{ntpPort}}, "versions": [ "v5", "v4" ] }""");
            var offered             = await both.SyncTimeAsync(both.NTSGroupOf("local")!);
            var afterOffer          = server.Metrics.NTPv5RequestsReceived;
            var taken               = await both.SyncTimeAsync(both.NTSGroupOf("local")!);
            var afterTaken          = server.Metrics.NTPv5RequestsReceived;

            Assert.Multiple(() => {

                Assert.That(inV4.   Value<Boolean>("ok"),  Is.True,  inV4.   ToString());
                Assert.That(inV5.   Value<Boolean>("ok"),  Is.True,  inV5.   ToString());
                Assert.That(offered.Value<Boolean>("ok"),  Is.True,  offered.ToString());
                Assert.That(taken.  Value<Boolean>("ok"),  Is.True,  taken.  ToString());

                Assert.That(afterV4,                       Is.Zero,                      "NTPv5 where v4 alone is named");
                Assert.That(afterV5,                       Is.GreaterThan(afterV4),      "no NTPv5 where v5 is named");
                Assert.That(afterOffer,                    Is.EqualTo(afterV5),          "NTPv5 before the server echoed the offer");
                Assert.That(afterTaken,                    Is.GreaterThan(afterOffer),   "no NTPv5 after the echo");
                Assert.That(server.Metrics.NTSKEResponsesSent, Is.Zero,                  "a key exchange");

            });

        }

        #endregion


        #region (private sealed class) NamedUser

        /// <summary>
        /// Lets one key in, and says under which user name it signed in.
        /// </summary>
        private sealed class NamedUser(Byte[]          Key,
                                       Action<String>  Named) : ISshUserAuthenticator
        {

            private readonly ISshUserAuthenticator keys = SshUserAuthenticator.ForAuthorizedKeys(Key);

            public IReadOnlyList<String> OfferedMethods
                => keys.OfferedMethods;

            public ValueTask<Boolean> AuthorizePublicKeyAsync(SshPublicKeyAuthRequest  Request,
                                                              CancellationToken        CancellationToken = default)
            {
                Named(Request.Username.ToString());
                return keys.AuthorizePublicKeyAsync(Request, CancellationToken);
            }

        }

        #endregion

        #region (private static) FindFreeTCPPort() / FindFreeUDPPort()

        private static IPPort FindFreeTCPPort()
        {
            using var listener = new TcpListener(System.Net.IPAddress.Loopback, 0);
            listener.Start();
            return IPPort.Parse(((IPEndPoint) listener.LocalEndpoint).Port);
        }

        private static IPPort FindFreeUDPPort()
        {
            using var udpClient = new UdpClient(new IPEndPoint(System.Net.IPAddress.Loopback, 0));
            return IPPort.Parse(((IPEndPoint) udpClient.Client.LocalEndPoint!).Port);
        }

        #endregion

    }

}
