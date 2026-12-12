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

using Newtonsoft.Json.Linq;

using NUnit.Framework;

using cloud.charging.open.protocols.WWCP.Node.Configuration;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// "dns.dnssec": the zones validated before a connection moves and the trust anchors of
    /// a node's own (white paper "DNS Push in Operation", sections 4.7 and 6.2).
    /// </summary>
    [TestFixture]
    public class DNSSECConfigurationTests
    {

        #region Data

        private const String  Digest   = "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D";
        private const String  Anchor   = "csms.example. IN DS 12345 13 2 " + Digest;

        private String         directory = "";
        private WWCPNode?      node;

        #endregion

        #region Setup / TearDown

        [SetUp]
        public void Setup()
        {
            directory = Path.Combine(Path.GetTempPath(), "node-dnssec-config-" + Guid.NewGuid().ToString("N")[..12]);
            Directory.CreateDirectory(directory);
        }

        [TearDown]
        public async Task TearDown()
        {

            if (node is not null)
                await node.DisposeAsync();

            node = null;

            try
            {
                if (Directory.Exists(directory))
                    Directory.Delete(directory, recursive: true);
            }
            catch (Exception)
            { }

        }

        #endregion


        #region ATrustAnchor_IsADSRecord_WithOrWithoutTimeToLiveAndClass

        [TestCase("csms.example. IN DS 12345 13 2 " + Digest)]
        [TestCase("csms.example. 3600 IN DS 12345 13 2 " + Digest)]
        [TestCase("csms.example 86400 DS 12345 13 2 " + Digest)]
        [TestCase("CSMS.example. DS 12345 13 2 E06D44B80B8F1D39A95C0B0D7C65D084 58E880409BBC683457104237C7F8EC8D")]
        public void ATrustAnchor_IsADSRecord_WithOrWithoutTimeToLiveAndClass(String Text)
        {

            Assert.That(DNSSECConfiguration.TryParseTrustAnchor(Text, out var anchor, out var error), Is.True, error);

            Assert.Multiple(() => {
                Assert.That(anchor!.KeyTag,                    Is.EqualTo(12345));
                Assert.That(anchor.Algorithm,                  Is.EqualTo(13));
                Assert.That(anchor.DigestType,                 Is.EqualTo(2));
                Assert.That(DNSSECConfiguration.TextOf(anchor), Is.EqualTo(Anchor));
            });

        }

        #endregion

        #region WhatIsNoTrustAnchor_IsRefused

        [TestCase("csms.example. IN DS 12345 13 2",                        "no DS record")]
        [TestCase("csms.example. IN DNSKEY 257 3 13 abc",                   "no DS record")]
        [TestCase("csms.example. IN DS 12345 13 2 XYZ0",                    "not hexadecimal")]
        [TestCase("csms.example. IN DS 12345 13 2 E06D44",                  "has 32 bytes, not 3")]
        [TestCase("csms.example. IN DS 12345 13 3 " + Digest,               "digest type 3")]
        [TestCase("csms.example. IN DS 70000 13 2 " + Digest,               "no DS record")]
        public void WhatIsNoTrustAnchor_IsRefused(String Text, String Said)
        {
            Assert.That(DNSSECConfiguration.TryParseTrustAnchor(Text, out _, out var error), Is.False);
            Assert.That(error, Does.Contain(Said));
        }

        #endregion

        #region TheZones_AreNamesBelowTheRoot_AtMostSixteen

        [Test]
        public void TheZones_AreNamesBelowTheRoot_AtMostSixteen()
        {

            Assert.That(DNSSECConfiguration.TryParseZones([ "CSMS.example.", "csms.example", "cpo.example" ], out var zones, out var error), Is.True, error);
            Assert.That(zones, Is.EqualTo(new[] { "csms.example", "cpo.example" }), "lower case, without the dot, once");

            Assert.That(DNSSECConfiguration.TryParseZones([ "." ], out _, out error), Is.False);
            Assert.That(error, Does.Contain("root"));

            Assert.That(DNSSECConfiguration.TryParseZones([ "not a zone" ], out _, out error), Is.False);
            Assert.That(error, Does.Contain("no zone"));

            Assert.That(DNSSECConfiguration.TryParseZones(Enumerable.Range(1, 17).Select(i => $"z{i}.example"), out _, out error), Is.False);
            Assert.That(error, Does.Contain("at most 16"));

        }

        #endregion

        #region ASaveOfTheZones_KeepsTheTrustAnchors_AndTheFileSaysBoth

        /// <summary>
        /// A page that sends the zones keeps the trust anchors, and one that sends the
        /// anchors keeps the zones; the file says both, and the node takes them into
        /// effect. Without a clock set by time servers it says NoTime.
        /// </summary>
        [Test]
        public void ASaveOfTheZones_KeepsTheTrustAnchors_AndTheFileSaysBoth()
        {

            var file = Path.Combine(directory, WWCPConfigFile.DefaultFileName);

            File.WriteAllText(file, """{ "nts": { "groups": { "legal": { "enabled": false } } } }""");

            node = new WWCPNode(AccountsPath:      Path.Combine(directory, "accounts"),
                                ConfigFile:        new WWCPConfigFile(file),
                                CertificatesPath:  Path.Combine(directory, "certificates"),
                                LogToConsole:      false,
                                BridgeDebugLog:    false);

            Assert.That(node.DNSSECStatus, Is.EqualTo(DNSSECStatuses.Off));

            Assert.That(node.TryUpdateDNSConfiguration(JObject.Parse($$"""{ "dnssec": { "trustAnchors": [ "{{Anchor}}" ] } }"""), out var error), Is.True, error);
            Assert.That(node.TryUpdateDNSConfiguration(JObject.Parse("""{ "dnssec": { "validateZones": [ "csms.example" ] } }"""),      out error), Is.True, error);

            var inFile = JObject.Parse(File.ReadAllText(file))["dns"]?["dnssec"];
            var shown  = node.DNSConfigurationJSON();

            Assert.Multiple(() => {

                Assert.That(node.DNSSECValidateZones,                                     Is.EqualTo(new[] { "csms.example" }));
                Assert.That(node.DNSSECTrustAnchors.Select(DNSSECConfiguration.TextOf),   Is.EqualTo(new[] { Anchor }), "kept by the save of the zones");

                Assert.That(inFile?["validateZones"]?.Values<String>(),                    Is.EqualTo(new[] { "csms.example" }));
                Assert.That(inFile?["trustAnchors"]?. Values<String>(),                    Is.EqualTo(new[] { Anchor }));

                Assert.That(shown["dnssec"]?["validateZones"]?.Values<String>(),           Is.EqualTo(new[] { "csms.example" }));
                Assert.That(shown.Value<String>("dnssecStatus"),                           Is.EqualTo(DNSSECStatuses.NoTime));

                Assert.That(node.ValidatesDNSSEC("csms.example"),                          Is.True);
                Assert.That(node.ValidatesDNSSEC("node1.CSMS.example."),                   Is.True);
                Assert.That(node.ValidatesDNSSEC("xcsms.example"),                         Is.False);
                Assert.That(node.ValidatesDNSSEC("127.0.0.1"),                             Is.False);

            });

            Assert.That(node.TryUpdateDNSConfiguration(JObject.Parse("""{ "dnssec": { "validateZones": [ "." ] } }"""), out error), Is.False);
            Assert.That(error, Does.Contain("root"));

            Assert.That(node.TryUpdateDNSConfiguration(JObject.Parse("""{ "dnssec": { "validateZones": [] } }"""), out error), Is.True, error);
            Assert.That(node.DNSSECStatus, Is.EqualTo(DNSSECStatuses.Off));

        }

        #endregion

    }

}
