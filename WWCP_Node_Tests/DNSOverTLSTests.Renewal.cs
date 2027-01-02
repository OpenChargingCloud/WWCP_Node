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
    /// The identity of a node below is renewed: its name server follows, once it lets the
    /// new one in.
    /// </summary>
    public partial class DNSOverTLSTests
    {

        #region (helper) Another(Node, Certificate, Label)

        private static String Another(TestNode Node, X509Certificate2 Certificate, String Label)
        {
            Assert.That(Node.Certificates.Import(Certificate.Export(X509ContentType.Pkcs12), CertificateKind.TLSIdentity, null, Label, out var entry, out var error), Is.True, error);
            return entry!.Id;
        }

        #endregion


        #region ARenewedIdentity_IsShown_OnceTheNodeAboveLetsItIn

        /// <summary>
        /// The node above knows the key of the old certificate alone: the node below goes on
        /// showing that one, and names go on being resolved. Once the node above was given the
        /// new key, the name server is shown the new certificate, subscribed at again, and the
        /// file says so - with everything else its entry says.
        /// </summary>
        [Test]
        [CancelAfter(AtMost)]
        public async Task ARenewedIdentity_IsShown_OnceTheNodeAboveLetsItIn(CancellationToken CancellationToken)
        {

            var (above, port)   = await Started(Push: """{ "enabled": true }""", CancellationToken: CancellationToken);
            using var old       = Certificate("cs001", Server: false);
            using var renewed   = Certificate("cs001", Server: false);

            Pinned(above, "cs001", old);

            var (below, before) = await Below(above, port, old, CancellationToken: CancellationToken);
            var server          = below.DNSServers[0];
            var now             = Another(below, renewed, "station, renewed");
            var told            = new List<(String Change, String? Origin)>();

            below.NameServerIdentityRetryAfter = TimeSpan.FromMilliseconds(300);
            below.OnDNSConfigurationChanged   += (changes, origin) => { lock (told) told.AddRange(changes.Select(change => (change, origin))); };

            Assert.That(await Until(() => below.DNSPushStatusOf(server) == DNSPushStatus.Subscribed, CancellationToken: CancellationToken), Is.True, String.Join(Environment.NewLine, said));

            Assert.That(below.ShowNameServersInstead(before, now, ChangeOrigin.Renewal), Is.True);

            Assert.That(await Until(() => Said("does not answer when it is shown the new client certificate 'station, renewed'"), CancellationToken: CancellationToken), Is.True, String.Join(Environment.NewLine, said));

            // Asked a few times more, and nothing lost meanwhile.
            await Task.Delay(TimeSpan.FromSeconds(1), CancellationToken);

            Assert.Multiple(() => {
                Assert.That(below.NameServerClientCertificateOf(server),              Is.EqualTo(before));
                Assert.That(ServerInTheFileOf(below).Value<String>("certificateId"),  Is.EqualTo(before));
                Assert.That(below.DNSPushStatusOf(server),                            Is.EqualTo(DNSPushStatus.Subscribed));
                Assert.That(told,                                                     Is.Empty);
                lock (said)
                    Assert.That(said.Count(line => line.Contains("does not answer when it is shown")), Is.EqualTo(1), "said at every attempt");
            });

            Assert.That(await AddressesOf(below, Name, CancellationToken), Is.EqualTo(new[] { "127.0.0.42" }));

            Pinned(above, "cs001", renewed);

            Assert.That(await Until(() => below.NameServerClientCertificateOf(server) == now, CancellationToken: CancellationToken), Is.True, String.Join(Environment.NewLine, said));

            // The old key goes at the node above: what still works does with the new one.
            Assert.That(above.Stations.Logins.TryRemoveKeyPin(User_Id.Parse("cs001"), KeyPin.FromCertificate(old).ToCurl(), out var error), Is.True, error);

            Assert.That(await Until(() => below.DNSPushStatusOf(server) == DNSPushStatus.Subscribed && above.DNSPushSubscriptionsOf("cs001") == 1, CancellationToken: CancellationToken),
                        Is.True, String.Join(Environment.NewLine, said));

            Assert.That(await AddressesOf(below, Name, CancellationToken), Is.EqualTo(new[] { "127.0.0.42" }));

            var written = ServerInTheFileOf(below);

            Assert.Multiple(() => {
                Assert.That(written.Value<String>("certificateId"),           Is.EqualTo(now));
                Assert.That(written.Value<String>("id"),                      Is.EqualTo("above"));
                Assert.That(written.Value<Boolean?>("push"),                  Is.True);
                Assert.That(written.Value<Int32?>("pushPort"),                Is.EqualTo((Int32) port.ToUInt16()));
                Assert.That(below.WhatUses(before, CertificateKind.TLSIdentity), Is.Null, "the old one cannot be deleted");
                Assert.That(below.WhatUses(now,    CertificateKind.TLSIdentity), Does.Contain("is shown it"));
                lock (told)
                {
                    Assert.That(told, Has.Count.EqualTo(1));
                    Assert.That(told[0].Change,  Does.Contain("shown the client certificate 'station, renewed'"));
                    Assert.That(told[0].Origin,  Is.EqualTo(ChangeOrigin.Renewal));
                }
            });

        }

        #endregion

        #region RenewedAgainMeanwhile_TheNewestIsShown

        /// <summary>
        /// The identity that follows is itself replaced before the node above let it in: the
        /// newest is shown, and nothing is left waiting for the one between.
        /// </summary>
        [Test]
        [CancelAfter(AtMost)]
        public async Task RenewedAgainMeanwhile_TheNewestIsShown(CancellationToken CancellationToken)
        {

            var (above, port)   = await Started(CancellationToken: CancellationToken);
            using var first     = Certificate("cs001", Server: false);
            using var second    = Certificate("cs001", Server: false);
            using var third     = Certificate("cs001", Server: false);

            Pinned(above, "cs001", first);
            Pinned(above, "cs001", third);

            var (below, before) = await Below(above, port, first, CancellationToken: CancellationToken);
            var server          = below.DNSServers[0];
            var between         = Another(below, second, "the second");
            var newest          = Another(below, third,  "the third");

            Assert.That(below.ShowNameServersInstead(before, between), Is.True);
            Assert.That(await Until(() => Said("the new client certificate 'the second'"), CancellationToken: CancellationToken), Is.True, String.Join(Environment.NewLine, said));

            // Not a minute later: it is asked with the third at once.
            Assert.That(below.ShowNameServersInstead(between, newest), Is.True);
            Assert.That(await Until(() => below.NameServerClientCertificateOf(server) == newest, CancellationToken: CancellationToken), Is.True, String.Join(Environment.NewLine, said));

            Assert.That(await AddressesOf(below, Name, CancellationToken), Is.EqualTo(new[] { "127.0.0.42" }));

            Assert.That(below.ShowNameServersInstead(between, before), Is.False, "no name server is shown the second");
            Assert.That(below.ShowNameServersInstead(newest,  newest), Is.False);

        }

        #endregion

        #region WhatSomebodyChoseMeanwhile_Stays

        /// <summary>
        /// While the new identity waits to be let in, somebody chooses another one by hand:
        /// that one stays.
        /// </summary>
        [Test]
        [CancelAfter(AtMost)]
        public async Task WhatSomebodyChoseMeanwhile_Stays(CancellationToken CancellationToken)
        {

            var (above, port)   = await Started(CancellationToken: CancellationToken);
            using var old       = Certificate("cs001", Server: false);
            using var renewed   = Certificate("cs001", Server: false);
            using var chosen    = Certificate("cs001", Server: false);

            Pinned(above, "cs001", old);
            Pinned(above, "cs001", chosen);

            var (below, before) = await Below(above, port, old, CancellationToken: CancellationToken);
            var server          = below.DNSServers[0];
            var now             = Another(below, renewed, "station, renewed");
            var byHand          = Another(below, chosen,  "chosen");

            below.NameServerIdentityRetryAfter = TimeSpan.FromMilliseconds(300);

            Assert.That(below.ShowNameServersInstead(before, now), Is.True);
            Assert.That(await Until(() => Said("the new client certificate 'station, renewed'"), CancellationToken: CancellationToken), Is.True, String.Join(Environment.NewLine, said));

            Assert.That(below.TryUpdateDNSConfiguration(JObject.Parse($$""" { "servers": [ { "address": "127.0.0.1", "port": {{port}}, "transport": "TLS", "certificateId": "{{byHand}}" } ] } """), out var error),
                        Is.True, error);

            Pinned(above, "cs001", renewed);

            await Task.Delay(TimeSpan.FromSeconds(2), CancellationToken);

            Assert.That(below.NameServerClientCertificateOf(server), Is.EqualTo(byHand));

        }

        #endregion

        #region ANameServerShownNone_IsShownAnIdentity_OnceItLetsItIn

        /// <summary>
        /// A name server is to be shown an identity for the first time: its entry names it
        /// once the node above lets it in, and not before - and where that one is replaced
        /// before it was let in, the one that follows.
        /// </summary>
        [TestCase(false)]
        [TestCase(true)]
        [CancelAfter(AtMost)]
        public async Task ANameServerShownNone_IsShownAnIdentity_OnceItLetsItIn(Boolean ReplacedMeanwhile, CancellationToken CancellationToken)
        {

            var (above, port)   = await Started(CancellationToken: CancellationToken);
            using var old       = Certificate("cs001", Server: false);
            using var first     = Certificate("cs001", Server: false);
            using var second    = Certificate("cs001", Server: false);

            Pinned(above, "cs001", old);

            var (below, _)      = await Below(above, port, old, CancellationToken: CancellationToken);

            Assert.That(below.TryUpdateDNSConfiguration(JObject.Parse($$""" { "servers": [ { "address": "127.0.0.1", "port": {{port}}, "transport": "TLS", "certificateId": null } ] } """), out var error),
                        Is.True, error);

            var server          = below.DNSServers[0];
            var now             = Another(below, first,  "the first");
            var next            = Another(below, second, "the second");

            Assert.That(below.NameServerClientCertificateOf(server), Is.Null);

            below.NameServerIdentityRetryAfter = TimeSpan.FromMilliseconds(300);

            Assert.That(below.ShowNameServers([ server ], now, ChangeOrigin.Renewal), Is.True);
            Assert.That(await Until(() => Said("the new client certificate 'the first'"), CancellationToken: CancellationToken), Is.True, String.Join(Environment.NewLine, said));

            Assert.Multiple(() => {
                Assert.That(below.NameServerClientCertificateOf(server),  Is.Null);
                Assert.That(Said("It is shown none until it does"),       Is.True, String.Join(Environment.NewLine, said));
            });

            if (ReplacedMeanwhile)
                Assert.That(below.ShowNameServersInstead(now, next, ChangeOrigin.Renewal), Is.True);

            Pinned(above, "cs001", first);
            Pinned(above, "cs001", second);

            var shown = ReplacedMeanwhile ? next : now;

            Assert.That(await Until(() => below.NameServerClientCertificateOf(server) == shown, CancellationToken: CancellationToken), Is.True, String.Join(Environment.NewLine, said));

            Assert.Multiple(() => {
                Assert.That(ServerInTheFileOf(below).Value<String>("certificateId"),        Is.EqualTo(shown));
                Assert.That(below.ShowNameServers([ server ], shown),                       Is.False, "it is shown it already");
            });

            Assert.That(await AddressesOf(below, Name, CancellationToken), Is.EqualTo(new[] { "127.0.0.42" }));

        }

        #endregion

        #region OnlyTheNameServersNamed_AreShownIt

        /// <summary>
        /// Two name servers are shown the same identity, and one of them is to be shown
        /// another: the other one goes on being shown the one before.
        /// </summary>
        [Test]
        [CancelAfter(AtMost)]
        public async Task OnlyTheNameServersNamed_AreShownIt(CancellationToken CancellationToken)
        {

            var (above,  port)   = await Started(CancellationToken: CancellationToken);
            var (beside, port2)  = await Started(CancellationToken: CancellationToken);
            using var old        = Certificate("cs001", Server: false);
            using var renewed    = Certificate("cs001", Server: false);

            foreach (var node in new[] { above, beside })
            {
                Pinned(node, "cs001", old);
                Pinned(node, "cs001", renewed);
            }

            var (below, before)  = await Below(above, port, old, CancellationToken: CancellationToken);

            Assert.That(below.TryUpdateDNSConfiguration(JObject.Parse($$"""
                                                                        { "servers": [ { "address": "127.0.0.1", "port": {{port}},  "transport": "TLS", "certificateId": "{{before}}" },
                                                                                       { "address": "127.0.0.1", "port": {{port2}}, "transport": "TLS", "certificateId": "{{before}}" } ] }
                                                                        """), out var error),
                        Is.True, error);

            var now              = Another(below, renewed, "station, renewed");
            var servers          = below.DNSServers;

            below.NameServerIdentityRetryAfter = TimeSpan.FromMilliseconds(300);

            Assert.That(below.ShowNameServers([ servers[0] ], now), Is.True);
            Assert.That(await Until(() => below.NameServerClientCertificateOf(servers[0]) == now, CancellationToken: CancellationToken), Is.True, String.Join(Environment.NewLine, said));

            await Task.Delay(TimeSpan.FromSeconds(1), CancellationToken);

            Assert.That(below.NameServerClientCertificateOf(servers[1]), Is.EqualTo(before));

        }

        #endregion

    }

}
