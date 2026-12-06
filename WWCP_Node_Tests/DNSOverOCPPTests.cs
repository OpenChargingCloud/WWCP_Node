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

using Newtonsoft.Json.Linq;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.Logins;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// DNS over OCPP as far as the node knows of it, which is no OCPP at all:
    /// a name server over a connection in "dns.servers", the resolver for the
    /// nodes below ("dns.ocppResolver"), and the names, types and rate a rights
    /// profile allows beside the right to "ResolveDNS" (white paper "DNS over
    /// OCPP", chapters 5 and 7). Over OCPP itself it is tested in WWCP_OCPP.
    /// </summary>
    public class DNSOverOCPPTests
    {

        #region Data

        private String directory = "";

        private String ConfigurationPath
            => Path.Combine(directory, WWCPConfigFile.DefaultFileName);

        private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(5);

        #endregion

        #region Setup / TearDown

        [SetUp]
        public void Setup()
        {
            directory = Path.Combine(Path.GetTempPath(), "node-dnsocpp-" + Guid.NewGuid().ToString("N")[..12]);
            Directory.CreateDirectory(directory);
        }

        [TearDown]
        public void TearDown()
        {
            try
            {
                if (Directory.Exists(directory))
                    Directory.Delete(directory, recursive: true);
            }
            catch (Exception)
            {
                // A temporary directory that outlives one test run is not worth
                // failing the run over.
            }
        }

        #endregion

        #region (private) NodeWith(DNS)

        private WWCPNode NodeWith(String DNS)
        {

            File.WriteAllText(ConfigurationPath, $$"""{ "nts": { "groups": { "legal": { "enabled": false } } }, "dns": {{DNS}} }""");

            return new WWCPNode(
                       AccountsPath:      Path.Combine(directory, "accounts"),
                       ConfigFile:        new WWCPConfigFile(ConfigurationPath),
                       CertificatesPath:  Path.Combine(directory, "certificates"),
                       LogToConsole:      false
                   );

        }

        private const String WithZone = """
                                        { "servers": [], "ocppResolver": { "enabled": true, "zone": { "name": "station.internal", "records": [ "lc1 300 IN A 10.10.0.1", "cs1 300 IN A 10.10.0.11" ] } } }
                                        """;

        private static Byte[] QueryFor(String Name, DNSResourceRecordTypes Type = DNSResourceRecordTypes.A)
        {
            using var stream = new MemoryStream();
            DNSPacket.Query(DNSServiceName.Parse(Name), 4096, true, Type).Serialize(stream, false, []);
            return stream.ToArray();
        }

        private static DNSPacket Read(Byte[] Message)

            => DNSPacket.Parse(IPSocket.Zero, IPSocket.Zero, new MemoryStream(Message));

        private static ExtendedDNSErrorCode? ExtendedErrorOf(DNSPacket Message)

            => Message.AdditionalRRs.OfType<OPT>().SelectMany(opt => opt.Options).OfType<EDNSExtendedDNSError>().FirstOrDefault()?.InfoCode;

        #endregion


        #region AResolverThatIsOffAnswersNothing()

        /// <summary>
        /// "dns.ocppResolver" off, as it is by default: a request is refused as
        /// a whole, which OCPP says as a SecurityError, and nothing is resolved
        /// (section 5.2, decision Q7).
        /// </summary>
        [Test]
        public async Task AResolverThatIsOffAnswersNothing()
        {

            await using var node = NodeWith("""{ "servers": [] }""");

            var served = await node.AnswerResolveDNSAsync("cs1", "cs1", null, [ "lc1" ], null,
                                                          [ QueryFor("lc1.station.internal") ], Timeout, []);

            Assert.Multiple(() => {
                Assert.That(node.DNSOCPPResolverEnabled,  Is.False);
                Assert.That(served.IsAnswered,            Is.False);
                Assert.That(served.Refusal,               Is.Not.Null);
            });

        }

        #endregion

        #region TheZoneOfTheResolverIsAnsweredFirst()

        /// <summary>
        /// The resolver's own zone answers the names it has, with "ra" set, in
        /// the order the queries came, a name it does not have NXDOMAIN.
        /// </summary>
        [Test]
        public async Task TheZoneOfTheResolverIsAnsweredFirst()
        {

            await using var node = NodeWith(WithZone);

            var served = await node.AnswerResolveDNSAsync("cs1", "cs1", null, [ "lc1" ], null,
                                                          [ QueryFor("cs1.station.internal"),
                                                            QueryFor("nope.station.internal"),
                                                            QueryFor("lc1.station.internal") ],
                                                          Timeout, []);

            Assert.That(served.IsAnswered, Is.True, served.Refusal);

            var answers = served.Answers!.Select(Read).ToArray();

            Assert.Multiple(() => {
                Assert.That(answers,                                                          Has.Length.EqualTo(3));
                Assert.That(answers[0].AnswerRRs.OfType<A>().Single().IPv4Address.ToString(), Is.EqualTo("10.10.0.11"));
                Assert.That(answers[1].ResponseCode,                                          Is.EqualTo(DNSResponseCodes.NameError));
                Assert.That(answers[2].AnswerRRs.OfType<A>().Single().IPv4Address.ToString(), Is.EqualTo("10.10.0.1"));
            });

            Assert.That(node.DNSConfigurationJSON()["ocppResolver"]?["zone"]?.Value<String>("name"), Is.EqualTo("station.internal"));

        }

        #endregion

        #region QueriesThatCameThroughThisNodeAreAnsweredSERVFAIL()

        /// <summary>
        /// A request whose way names one of this node's identities came round in
        /// a loop: every query SERVFAIL, nothing asked (section 5.4).
        /// </summary>
        [Test]
        public async Task QueriesThatCameThroughThisNodeAreAnsweredSERVFAIL()
        {

            await using var node = NodeWith(WithZone);

            var served = await node.AnswerResolveDNSAsync("cs1", "cs1", null, [ "lc1" ], null,
                                                          [ QueryFor("lc1.station.internal"), QueryFor("cs1.station.internal") ],
                                                          Timeout, [ "LC1", "cs7" ]);

            Assert.That(served.Answers!.Select(answer => Read(answer).ResponseCode),
                        Is.All.EqualTo(DNSResponseCodes.ServerFailure));

        }

        #endregion

        #region TooManyRequestsAreRefusedAsBlocked()

        /// <summary>
        /// A login that sends more requests than its profile's rate and burst:
        /// every query of the request REFUSED, EDE 15 Blocked - and another login
        /// counted apart (section 5.2).
        /// </summary>
        [Test]
        public async Task TooManyRequestsAreRefusedAsBlocked()
        {

            await using var node = NodeWith(WithZone);

            var limits = new ResolveDNSLimits(RequestsPerSecond: 0.01, Burst: 1);

            var first  = await node.AnswerResolveDNSAsync("cs1", "stations", [ limits ], [ "lc1" ], null, [ QueryFor("lc1.station.internal") ], Timeout, []);
            var second = await node.AnswerResolveDNSAsync("cs1", "stations", [ limits ], [ "lc1" ], null, [ QueryFor("lc1.station.internal") ], Timeout, []);
            var other  = await node.AnswerResolveDNSAsync("cs2", "others",   [ limits ], [ "lc1" ], null, [ QueryFor("lc1.station.internal") ], Timeout, []);

            Assert.Multiple(() => {
                Assert.That(Read(first. Answers!.Single()).ResponseCode,       Is.EqualTo(DNSResponseCodes.NoError));
                Assert.That(Read(second.Answers!.Single()).ResponseCode,       Is.EqualTo(DNSResponseCodes.Refused));
                Assert.That(ExtendedErrorOf(Read(second.Answers!.Single())),   Is.EqualTo(ExtendedDNSErrorCode.Blocked));
                Assert.That(Read(other. Answers!.Single()).ResponseCode,       Is.EqualTo(DNSResponseCodes.NoError), "a login of its own");
            });

        }

        #endregion

        #region ANameTheProfileDoesNotAllowIsRefusedAsProhibited()

        /// <summary>
        /// A name or a type the profile does not list: that query REFUSED, EDE 18
        /// Prohibited, said in the log with who and what; the others of the
        /// request answered (section 5.2).
        /// </summary>
        [Test]
        public async Task ANameTheProfileDoesNotAllowIsRefusedAsProhibited()
        {

            await using var node = NodeWith(WithZone);

            var limits = new ResolveDNSLimits(Names: [ "*.station.internal" ], Types: [ "A" ]);
            var before = node.Log.LastId;

            var served = await node.AnswerResolveDNSAsync("cs1", "stations", [ limits, new ResolveDNSLimits(Names: [ "station.internal", "example.com" ]) ], [ "lc1" ], null,
                                                          [ QueryFor("lc1.station.internal"),
                                                            QueryFor("example.com"),
                                                            QueryFor("lc1.station.internal", DNSResourceRecordTypes.TXT) ],
                                                          Timeout, []);

            var answers = served.Answers!.Select(Read).ToArray();

            Assert.Multiple(() => {
                Assert.That(answers[0].ResponseCode,        Is.EqualTo(DNSResponseCodes.NoError));
                Assert.That(answers[1].ResponseCode,        Is.EqualTo(DNSResponseCodes.Refused));
                Assert.That(ExtendedErrorOf(answers[1]),    Is.EqualTo(ExtendedDNSErrorCode.Prohibited));
                Assert.That(answers[2].ResponseCode,        Is.EqualTo(DNSResponseCodes.Refused));
                Assert.That(ExtendedErrorOf(answers[2]),    Is.EqualTo(ExtendedDNSErrorCode.Prohibited));
                Assert.That(node.Log.Recent(100, before, null).Select(entry => entry.Message),
                            Has.Some.Contains("'cs1'").And.Contains("example.com"));
            });

        }

        #endregion

        #region WhatAnEntryOfTheListCovers(Entry, Name, Covered)

        [TestCase("station.internal",    "station.internal",       true)]
        [TestCase("station.internal",    "lc1.station.internal",   true)]
        [TestCase("station.internal",    "xstation.internal",      false)]
        [TestCase("*.station.internal",  "station.internal",       false)]
        [TestCase("*.station.internal",  "a.b.station.internal",   true)]
        [TestCase("Station.Internal.",   "LC1.station.internal.",  true)]
        public void WhatAnEntryOfTheListCovers(String Entry, String Name, Boolean Covered)

            => Assert.That(ResolveDNSLimits.Covers(Entry, Name), Is.EqualTo(Covered));

        #endregion

        #region ARightsProfileKeepsWhatItAllowsBesideTheRight()

        /// <summary>
        /// "resolveDNS" of a rights profile as the file says it, written back as
        /// it was; a type that is none, a rate out of bounds refused with a
        /// sentence naming the profile.
        /// </summary>
        [Test]
        public void ARightsProfileKeepsWhatItAllowsBesideTheRight()
        {

            var json = JObject.Parse("""
                                     { "id": "stations", "protocol": "OCPP", "inbound": [ "ResolveDNS" ],
                                       "resolveDNS": { "names": [ "*.cpo.example" ], "types": [ "A", "AAAA" ], "requestsPerSecond": 2.5, "burst": 5 } }
                                     """);

            Assert.That(RightsProfile.TryParse(json, out var profile, out var error), Is.True, error);

            Assert.Multiple(() => {
                Assert.That(profile!.ResolveDNS!.Names,                    Is.EqualTo(new[] { "*.cpo.example" }));
                Assert.That(profile .ResolveDNS!.Rate,                     Is.EqualTo(2.5));
                Assert.That(profile .ResolveDNS!.Capacity,                 Is.EqualTo(5));
                Assert.That(profile .ToJSON()["resolveDNS"]!.ToString(),   Is.EqualTo(json["resolveDNS"]!.ToString()));
            });

            json["resolveDNS"]!["types"] = new JArray("A", "NOPE");
            Assert.That(RightsProfile.TryParse(json, out _, out error), Is.False);
            Assert.That(error, Does.Contain("NOPE").And.Contain("stations"));

            json["resolveDNS"]!["types"]             = new JArray("A");
            json["resolveDNS"]!["requestsPerSecond"] = 0;
            Assert.That(RightsProfile.TryParse(json, out _, out error), Is.False);
            Assert.That(error, Does.Contain("requestsPerSecond"));

        }

        #endregion

        #region AZoneThatCannotBeReadIsRefused()

        /// <summary>
        /// A record of the resolver's zone that is no record: the section is
        /// refused with a sentence, and the node keeps what it had.
        /// </summary>
        [Test]
        public async Task AZoneThatCannotBeReadIsRefused()
        {

            await using var node = NodeWith(WithZone);

            Assert.That(node.TryUpdateDNSConfiguration(JObject.Parse("""
                            { "ocppResolver": { "enabled": true, "zone": { "name": "station.internal", "records": [ "lc1 300 IN A not-an-address" ] } } }
                            """), out var error),
                        Is.False);

            Assert.That(error, Does.Contain("ocppResolver"));

            var served = await node.AnswerResolveDNSAsync("cs1", "cs1", null, [ "lc1" ], null, [ QueryFor("lc1.station.internal") ], Timeout, []);

            Assert.That(Read(served.Answers!.Single()).AnswerRRs.OfType<A>().Single().IPv4Address.ToString(), Is.EqualTo("10.10.0.1"));

        }

        #endregion

        #region ANameServerOverAConnectionThatIsNoneIsNotConnected()

        /// <summary>
        /// A name server over an OCPP connection this node does not dial: asked,
        /// it is "NotConnected", which the page and the API show, and what is
        /// asked of it is not answered.
        /// </summary>
        [Test]
        public async Task ANameServerOverAConnectionThatIsNoneIsNotConnected()
        {

            await using var node = NodeWith("""
                                             { "servers": [ { "transport": "OCPP", "ocpp": { "connection": "CentralSystem" }, "queryTimeoutSeconds": 1 } ], "useCache": false }
                                             """);

            var answer = await node.DNSClient.Query(DomainName.Parse("host.example.test"), [ DNSResourceRecordTypes.A ]);

            var server = node.DNSConfigurationJSON()["servers"]![0]!;

            Assert.Multiple(() => {
                Assert.That(answer.IsValid,                                   Is.False);
                Assert.That(server["ocpp"]?.Value<String>("connection"),      Is.EqualTo("CentralSystem"));
                Assert.That(server.Value<String>("ocppStatus"),               Is.EqualTo(nameof(DNSOverConnectionStatus.NotConnected)));
                Assert.That(node.DNSConfigurationJSON()["limits"]!["transports"]!.Values<String>(), Has.Member("OCPP"));
            });

        }

        #endregion

        #region ServeStaleIsADayUnlessSaidOtherwise()

        /// <summary>
        /// Stale answers are served a day by default, as long as the file says,
        /// and never: 0 (section 7.4).
        /// </summary>
        [Test]
        public async Task ServeStaleIsADayUnlessSaidOtherwise()
        {

            await using var node = NodeWith("""{ "servers": [] }""");

            Assert.That(node.DNSClient.ServeStale, Is.EqualTo(TimeSpan.FromDays(1)));

            Assert.That(node.TryUpdateDNSConfiguration(JObject.Parse("""{ "serveStaleSeconds": 0 }"""), out var error), Is.True, error);
            Assert.That(node.DNSClient.ServeStale, Is.EqualTo(TimeSpan.Zero));

            Assert.That(node.TryUpdateDNSConfiguration(JObject.Parse("""{ "serveStaleSeconds": 604801 }"""), out error), Is.False);

        }

        #endregion

    }

}
