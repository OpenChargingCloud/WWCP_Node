/*
 * Copyright (c) 2014-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

using System.Diagnostics;
using System.Security.Cryptography.X509Certificates;

using Newtonsoft.Json.Linq;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using cloud.charging.open.protocols.WWCP.Node.TestKit;
using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.Configuration;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// The node below: one that asks the DNS over TLS service of the node above, and
    /// shows it the TLS identity "certificateId" of its name server names.
    /// </summary>
    public partial class DNSOverTLSTests
    {

        #region (helpers) Below(Port, ...) / FileOf(Node)

        /// <summary>
        /// A node below the one that serves DNS over TLS on the given port: it believes that
        /// node's certificate, has the given client certificate as a TLS identity, and
        /// subscribes to the name that is pushed.
        /// </summary>
        private async Task<(TestNode Node, String IdentityId)> Below(TestNode           Above,
                                                                     IPPort             Port,
                                                                     X509Certificate2   Identity,
                                                                     String             More                = "",
                                                                     CancellationToken  CancellationToken   = default)
        {

            var below  = Path.Combine(directory, "below");
            var id     = "";

            Directory.CreateDirectory(below);

            // The store first: the file names an identity it has from the start on.
            var first  = new TestNode(below, null);
            nodes.Add(first);

            Assert.That(first.Certificates.Import(Identity.Export(X509ContentType.Pkcs12), CertificateKind.TLSIdentity, null, "station", out var entry, out var error), Is.True, error);
            id = entry!.Id;

            var shown = Above.Certificates.ByKind(CertificateKind.TLSServerIdentity).Single();

            Assert.That(Above.Certificates.TryLoad(shown, out var certificate, out error), Is.True, error);

            using (certificate)
                Assert.That(first.Certificates.Import(System.Text.Encoding.ASCII.GetBytes(certificate!.ExportCertificatePem()), CertificateKind.TLSRoot, null, null,
                                                      [ CertificateUsages.DNS ], out _, out error),
                            Is.True, error);

            await first.DisposeAsync();
            nodes.Remove(first);

            var node = await TestPorts.StartedOnFreshPorts(() => {

                File.WriteAllText(Path.Combine(below, WWCPConfigFile.DefaultFileName),
                                  $$"""
                                  {
                                    "nts":   { "groups": { "legal": { "enabled": false } } },
                                    "dns":   { "servers": [ { "id": "above", "address": "127.0.0.1", "port": {{Port}}, "transport": "TLS",
                                                              "certificateId": "{{id}}", "push": true, "pushPort": {{Port}}{{More}} } ],
                                               "pushNames": [ "{{PushedName}}/A" ], "queryTimeoutSeconds": {{(Int32) Patience.TotalSeconds}}, "maxRetries": 0 }
                                  }
                                  """);

                var made = new TestNode(below, null);

                made.Log.OnLogged += entry => { lock (said) said.Add(entry.Message); };

                nodes.Add(made);

                return made;

            }, CancellationToken);

            return (node, id);

        }

        private static JObject ServerInTheFileOf(TestNode Node)
            => (JObject) JObject.Parse(File.ReadAllText(Node.ConfigFile.Path))["dns"]!["servers"]![0]!;

        /// <summary>
        /// How many pushes the one subscription of the node has had.
        /// </summary>
        private static Int64 PushesTo(TestNode Node)
            => (Node.DNSSubscriptions(Name: PushedName)["subscriptions"] as JArray)?.FirstOrDefault()?.Value<Int64?>("pushes") ?? 0;

        private static Task<String[]> AddressesOf(TestNode Node, String Name, CancellationToken CancellationToken)

            => UnlessTooSlow(async () => (await Node.DNSClient.Query(DNSServiceName.Parse(Name + "."), [ DNSResourceRecordTypes.A ], ForceUpdate: true, CancellationToken: CancellationToken)).
                                             Answers.OfType<A>().Select(a => a.IPv4Address.ToString()).Order().ToArray(),
                             addresses => addresses.Length > 0,
                             CancellationToken);

        /// <summary>
        /// What was asked for, asked again where it failed for want of time alone: the DNS client
        /// gives a connection and its TLS handshake five seconds each, and a busy machine has
        /// taken longer. What fails sooner was refused, and is the answer.
        /// </summary>
        private static async Task<T> UnlessTooSlow<T>(Func<Task<T>> Asking, Func<T, Boolean> IsAnswered, CancellationToken CancellationToken)
        {

            var since = Stopwatch.StartNew();

            while (true)
            {

                var asked   = Stopwatch.StartNew();
                var answer  = await Asking();

                // Broken off is no answer, whatever was made of it.
                CancellationToken.ThrowIfCancellationRequested();

                if (IsAnswered(answer) || asked.Elapsed < ATCPClient.DefaultConnectTimeout || since.Elapsed > 2 * Patience)
                    return answer;

            }

        }

        #endregion


        #region ANodeBelow_ShowsItsIdentity_Subscribes_AndFollowsAChange

        /// <summary>
        /// The node below resolves names at the node above and subscribes there, both under
        /// the login its certificate names, and a change upstream reaches its DNS client by a
        /// push. Its server's certificate is learned on first use meanwhile, which writes the
        /// list of name servers: whom it shows itself as and where it subscribes stay in it.
        /// </summary>
        [Test]
        [CancelAfter(AtMost)]
        public async Task ANodeBelow_ShowsItsIdentity_Subscribes_AndFollowsAChange(CancellationToken CancellationToken)
        {

            try
            {

                var (above, port)    = await Started(Push: """{ "enabled": true }""", CancellationToken: CancellationToken);
                using var station    = Certificate("cs001", Server: false);

                Pinned(above, "cs001", station);

                var (below, id)      = await Below(above, port, station, """, "trustOnFirstUse": "certificate" """, CancellationToken: CancellationToken);
                var server           = below.DNSServers[0];

                Assert.That(await Until(() => below.DNSPushStatusOf(server) == DNSPushStatus.Subscribed && above.DNSPushSubscriptionsOf("cs001") == 1, CancellationToken: CancellationToken),
                            Is.True, $"not subscribed: {below.DNSPushStatusOf(server)}{Environment.NewLine}{String.Join(Environment.NewLine, said)}");

                Assert.That(await AddressesOf(below, Name, CancellationToken), Is.EqualTo(new[] { "127.0.0.42" }));

                // The records as they are come first: what is counted is the change.
                Assert.That(await Until(() => PushesTo(below) > 0, CancellationToken: CancellationToken), Is.True, "the records as they are were not pushed");

                var before = PushesTo(below);

                zone!.Add(PushedA("127.0.0.51"));

                Assert.That(await Until(() => PushesTo(below) > before, CancellationToken: CancellationToken), Is.True, "the change was not pushed to the node below");

                Assert.That((await below.DNSClient.Query(DNSServiceName.Parse(PushedName + "."), [ DNSResourceRecordTypes.A ], CancellationToken: CancellationToken)).Answers.OfType<A>().Select(a => a.IPv4Address.ToString()),
                            Does.Contain("127.0.0.51"));

                var written = ServerInTheFileOf(below);

                Assert.Multiple(() => {
                    Assert.That(above.DNSOverTLSConnections.Select(connection => connection.Login).Distinct(), Is.EqualTo(new[] { "cs001" }));
                    Assert.That(written.Value<String>("certificateFingerprint"),  Is.Not.Null, "nothing was learned, so nothing was written");
                    Assert.That(written.Value<String>("certificateId"),           Is.EqualTo(id));
                    Assert.That(written.Value<Boolean?>("push"),                  Is.True, "the learned pin took the subscription out of the file");
                    Assert.That(written.Value<Int32?>("pushPort"),                Is.EqualTo((Int32) port.ToUInt16()));
                    Assert.That(below.DNSConfigurationJSON()["servers"]![0]!["certificateId"]!.Value<String>(), Is.EqualTo(id));
                    Assert.That(below.DNSConfigurationJSON()["servers"]![0]!["certificateProblem"],             Is.Null);
                });

            }
            finally
            {
                PushedNameAsItWas();
            }

        }

        #endregion

        #region AnIdentitySwitchedOff_IsNotShown_AndShownAgainWhenItIsOn

        /// <summary>
        /// Switched off, the identity is not shown again: the connection it was shown on is let
        /// go of, and the node above, which requires one, answers nothing. Switched on, the node
        /// below subscribes again at once, not after a retry delay.
        /// </summary>
        [Test]
        [CancelAfter(AtMost)]
        public async Task AnIdentitySwitchedOff_IsNotShown_AndShownAgainWhenItIsOn(CancellationToken CancellationToken)
        {

            var (above, port)    = await Started(Push: """{ "enabled": true }""", CancellationToken: CancellationToken);
            using var station    = Certificate("cs001", Server: false);

            Pinned(above, "cs001", station);

            var (below, id)      = await Below(above, port, station, CancellationToken: CancellationToken);
            var server           = below.DNSServers[0];

            Assert.That(await Until(() => below.DNSPushStatusOf(server) == DNSPushStatus.Subscribed, CancellationToken: CancellationToken), Is.True, String.Join(Environment.NewLine, said));
            Assert.That(await AddressesOf(below, Name, CancellationToken), Is.EqualTo(new[] { "127.0.0.42" }));

            Assert.That(below.Certificates.SetActive(id, false, out _, out var error), Is.True, error);

            Assert.That(await Until(() => above.DNSOverTLSConnections.Count == 0, CancellationToken: CancellationToken), Is.True, "the connection it was shown on is still there");

            Assert.That(await AddressesOf(below, Name, CancellationToken), Is.Empty, "answered without the certificate the node above requires");
            Assert.That(below.DNSConfigurationJSON()["servers"]![0]!["certificateProblem"]!.Value<String>(), Does.Contain("is switched off"));
            Assert.That(Said("is asked without the client certificate its entry names: the TLS identity 'station' is switched off."), Is.True, String.Join(Environment.NewLine, said));

            // At once, and not after the minute a retry takes: within less than that. Where a busy
            // machine took too long for the handshake, it is switched off and on once more.
            var subscribed = false;

            for (var attempt = 1; !subscribed && attempt <= 3; attempt++)
            {

                if (attempt > 1)
                {
                    Assert.That(below.Certificates.SetActive(id, false, out _, out error), Is.True, error);
                    Assert.That(await Until(() => above.DNSOverTLSConnections.Count == 0, CancellationToken: CancellationToken), Is.True, "the connection it was shown on is still there");
                }

                Assert.That(below.Certificates.SetActive(id, true, out _, out error), Is.True, error);

                subscribed = await Until(() => above.DNSPushSubscriptionsOf("cs001") == 1 && below.DNSPushStatusOf(server) == DNSPushStatus.Subscribed,
                                         Patience, CancellationToken: CancellationToken);

            }

            Assert.That(subscribed, Is.True, String.Join(Environment.NewLine, said));
            Assert.That(await AddressesOf(below, Name, CancellationToken), Is.EqualTo(new[] { "127.0.0.42" }));
            Assert.That(Said("is shown the client certificate its entry names again."), Is.True);

        }

        #endregion

        #region ASaveKeepsTheIdentity_UntilItSaysOtherwise

        /// <summary>
        /// A save that does not mention the identity keeps it, null takes it away, one the node
        /// does not have is refused; and while a name server is shown it, it cannot be deleted.
        /// </summary>
        [Test]
        [CancelAfter(AtMost)]
        public async Task ASaveKeepsTheIdentity_UntilItSaysOtherwise(CancellationToken CancellationToken)
        {

            var (above, port)    = await Started(CancellationToken: CancellationToken);
            using var station    = Certificate("cs001", Server: false);

            Pinned(above, "cs001", station);

            var (below, id)      = await Below(above, port, station, CancellationToken: CancellationToken);
            var entry            = $$""" "address": "127.0.0.1", "port": {{port}}, "transport": "TLS" """;

            Assert.That(await AddressesOf(below, Name, CancellationToken), Is.EqualTo(new[] { "127.0.0.42" }));

            Assert.That(below.TryUpdateDNSConfiguration(JObject.Parse($$""" { "servers": [ { {{entry}} } ] } """), out var error), Is.True, error);

            Assert.That(ServerInTheFileOf(below).Value<String>("certificateId"),  Is.EqualTo(id), "a save that does not mention it took it away");
            Assert.That(below.WhatUses(id, CertificateKind.TLSIdentity),          Does.Contain("is shown it").And.Contain("certificateId"));
            Assert.That(below.WhatUses(id, CertificateKind.TLSRoot),              Is.Null);

            Assert.That(below.TryUpdateDNSConfiguration(JObject.Parse($$""" { "servers": [ { {{entry}}, "certificateId": "0123456789abcdef" } ] } """), out error), Is.False);
            Assert.That(error,                                                    Does.Contain("dns.servers[0].certificateId").And.Contain("has no TLS identity '0123456789abcdef'"));
            Assert.That(ServerInTheFileOf(below).Value<String>("certificateId"),  Is.EqualTo(id));

            Assert.That(await AddressesOf(below, Name, CancellationToken), Is.EqualTo(new[] { "127.0.0.42" }));

            Assert.That(below.TryUpdateDNSConfiguration(JObject.Parse($$""" { "servers": [ { {{entry}}, "certificateId": null } ] } """), out error), Is.True, error);

            Assert.That(ServerInTheFileOf(below).ContainsKey("certificateId"),    Is.False);
            Assert.That(below.NameServerClientCertificateOf(below.DNSServers[0]), Is.Null);
            Assert.That(below.WhatUses(id, CertificateKind.TLSIdentity),          Is.Null);
            Assert.That(await AddressesOf(below, Name, CancellationToken),                           Is.Empty, "the certificate is still shown");

        }

        #endregion

        #region ADryRun_ShowsTheIdentityASaveWouldShow

        /// <summary>
        /// Whether names would still resolve after a change is asked with the identity the
        /// change leaves the server with.
        /// </summary>
        [Test]
        [CancelAfter(AtMost)]
        public async Task ADryRun_ShowsTheIdentityASaveWouldShow(CancellationToken CancellationToken)
        {

            var (above, port)    = await Started(CancellationToken: CancellationToken);
            using var station    = Certificate("cs001", Server: false);

            Pinned(above, "cs001", station);

            var (below, _)       = await Below(above, port, station, CancellationToken: CancellationToken);
            var entry            = $$""" "address": "127.0.0.1", "port": {{port}}, "transport": "TLS" """;

            var kept     = await UnlessTooSlow(() => below.ResolveWithAsync(JObject.Parse($$""" { "servers": [ { {{entry}} } ] } """), [ Name ], Patience, CancellationToken),
                                               tried => tried.Resolved[Name], CancellationToken);
            var without  = await below.ResolveWithAsync(JObject.Parse($$""" { "servers": [ { {{entry}}, "certificateId": null } ] } """), [ Name ], Patience, CancellationToken);

            Assert.Multiple(() => {
                Assert.That(kept.   Resolved[Name],  Is.True);
                Assert.That(without.Resolved[Name],  Is.False);
            });

        }

        #endregion

    }


    /// <summary>
    /// "certificateId" of a name server, as the file says it.
    /// </summary>
    [TestFixture]
    public class NameServerCertificateIdTests
    {

        [Test]
        public void ItIsReadAndWrittenBack_OverTLSAlone()
        {

            Assert.That(DNSConfiguration.TryParse(JObject.Parse("""{ "servers": [ { "address": "192.0.2.1", "transport": "TLS", "certificateId": "0123456789abcdef" }, { "address": "192.0.2.2" } ] }"""),
                                                  out var configuration, out var error),
                        Is.True, error);

            var written = configuration!.ToJSON()["servers"]!;

            Assert.That(written[0]!.Value<String>("certificateId"),              Is.EqualTo("0123456789abcdef"));
            Assert.That(((JObject) written[1]!).ContainsKey("certificateId"),    Is.False);

            foreach (var other in new[] { "UDP", "HTTPS", "SSH" })
            {

                var ssh = other == "SSH" ? $$""", "ssh": { "hostKeyPins": [ "SHA256:{{new String('A', 43)}}" ] } """ : "";

                Assert.That(DNSConfiguration.TryParse(JObject.Parse($$"""{ "servers": [ { "address": "192.0.2.1", "transport": "{{other}}", "certificateId": "0123456789abcdef"{{ssh}} } ] }"""),
                                                      out _, out error),
                            Is.False, other);

                Assert.That(error, Does.Contain("'dns.servers[0].certificateId'").And.Contain($"asked over {other}"));

            }

        }

    }

}
