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

using System.Security.Cryptography;

using Newtonsoft.Json.Linq;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SSH;

using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.Connections;
using cloud.charging.open.protocols.WWCP.Node.SecureShell;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// SSHFP records as host key pins (white paper "SSH Host Key Fingerprints
    /// in the DNS"): the settings, the rules, and the lookup through the
    /// node's name servers at each level.
    /// </summary>
    [TestFixture]
    public class SSHFPTests
    {

        #region Data

        private const           String  Zone   = "example.test";
        private const           String  Host   = "ssh.example.test";

        private static readonly String  pinA   = "SHA256:" + new String('A', 43);
        private static readonly String  pinB   = "SHA256:" + new String('B', 43);
        private static readonly String  pinC   = "SHA256:" + new String('C', 43);

        private          String                  directory  = "";
        private readonly List<DNSServer>         servers    = [];
        private readonly List<WWCPNode>          nodes      = [];
        private readonly List<DNSSECSigningKey>  keys       = [];

        #endregion

        #region Setup / TearDown

        [SetUp]
        public void Setup()
        {
            directory = Path.Combine(Path.GetTempPath(), "node-sshfp-" + Guid.NewGuid().ToString("N")[..12]);
            Directory.CreateDirectory(directory);
        }

        [TearDown]
        public async Task TearDown()
        {

            foreach (var node in nodes)
                await node.DisposeAsync();

            foreach (var server in servers)
                await server.Stop();

            foreach (var key in keys)
                key.Dispose();

            nodes.  Clear();
            servers.Clear();
            keys.   Clear();

            try
            {
                if (Directory.Exists(directory))
                    Directory.Delete(directory, recursive: true);
            }
            catch
            { }

        }

        #endregion


        #region Settings

        /// <summary>
        /// An "ssh" object that says nothing of SSHFP looks its records up at
        /// DNSSEC and follows updates, and writes none of it; one that says
        /// otherwise reads back as it was written.
        /// </summary>
        [Test]
        public void TheSSHBlockReadsAndWritesItsSSHFPSettings()
        {

            Assert.That(NTSServerSSH.TryParse(JObject.Parse("""{ "user": "ntske" }"""), "ssh", out var bare, out var error), Is.True, error);

            var said = JObject.Parse($$"""{ "sshfp": "Resolver", "sshfpUpdates": "followandreport", "sshfpHostKeyPins": [ "{{pinA}}=", "{{pinA}}", "{{pinB}}" ] }""");

            Assert.That(NTSServerSSH.TryParse(said, "ssh", out var full, out error), Is.True, error);

            Assert.Multiple(() => {

                Assert.That(bare!.SSHFP,             Is.EqualTo(SSHFPLevel.DNSSEC));
                Assert.That(bare. SSHFPUpdates,      Is.EqualTo(SSHFPUpdates.Follow));
                Assert.That(bare. AdoptedPins,       Is.Empty);
                Assert.That(bare. NeedsSSHFPLookup,  Is.True);
                Assert.That(JToken.DeepEquals(bare.ToJSON(), new JObject()), Is.True, bare.ToJSON().ToString());

                Assert.That(full!.SSHFP,             Is.EqualTo(SSHFPLevel.Resolver));
                Assert.That(full. SSHFPUpdates,      Is.EqualTo(SSHFPUpdates.FollowAndReport));
                Assert.That(full. AdoptedPins,       Is.EqualTo(new[] { pinA, pinB }));
                Assert.That(JToken.DeepEquals(full.ToJSON(), JObject.Parse($$"""{ "sshfp": "resolver", "sshfpUpdates": "followAndReport", "sshfpHostKeyPins": [ "{{pinA}}", "{{pinB}}" ] }""")),
                            Is.True, full.ToJSON().ToString());

            });

        }

        /// <summary>
        /// Words that are none, more pins than may be adopted, and SSHFP on a
        /// shared connection, which has no host key of its own, are refused.
        /// </summary>
        [Test]
        public void TheSSHBlockRefusesWhatIsNoSSHFPSetting()
        {

            String Refused(String JSON)
            {
                Assert.That(NTSServerSSH.TryParse(JObject.Parse(JSON), "ssh", out _, out var error), Is.False, JSON);
                return error!;
            }

            var many = String.Join(", ", Enumerable.Range(0, SSHFPRules.MaxAdoptedPins + 1).Select(i => $"\"SHA256:{Convert.ToBase64String(SHA256.HashData([ (Byte) i ])).TrimEnd('=')}\""));

            Assert.Multiple(() => {
                Assert.That(Refused("""{ "sshfp": "maybe" }"""),                              Does.Contain("'ssh.sshfp'"));
                Assert.That(Refused("""{ "sshfpUpdates": "sometimes" }"""),                   Does.Contain("'ssh.sshfpUpdates'"));
                Assert.That(Refused("""{ "sshfpHostKeyPins": [ "MD5:aa:bb" ] }"""),           Does.Contain("'ssh.sshfpHostKeyPins'"));
                Assert.That(Refused($$"""{ "sshfpHostKeyPins": [ {{many}} ] }"""),            Does.Contain("at most 16"));
                Assert.That(Refused("""{ "connection": "shared", "sshfp": "off" }"""),         Does.Contain("\"sshfp\""));
            });

        }

        /// <summary>
        /// A peer is written with what its "ssh" block holds, at its own top
        /// level: the SSHFP settings among it.
        /// </summary>
        [Test]
        public void APeerCarriesItsSSHFPSettings()
        {

            var json = JObject.Parse($$"""{ "id": "lc", "address": "lc.example.test", "hostKeyPins": [ "{{pinC}}" ], "sshfp": "off", "sshfpUpdates": "keep", "sshfpHostKeyPins": [ "{{pinA}}" ] }""");

            Assert.That(SSHPeerConfiguration.TryParse(json, "ssh.peers[0]", out var peer, out var error), Is.True, error);

            Assert.Multiple(() => {
                Assert.That(peer!.Trust.SSHFP,         Is.EqualTo(SSHFPLevel.Off));
                Assert.That(peer. Trust.SSHFPUpdates,  Is.EqualTo(SSHFPUpdates.Keep));
                Assert.That(peer. Trust.AdoptedPins,   Is.EqualTo(new[] { pinA }));
                Assert.That(peer. ToJSON().Value<String>("sshfp"),         Is.EqualTo("off"));
                Assert.That(peer. ToJSON().Value<String>("sshfpUpdates"),  Is.EqualTo("keep"));
            });

        }

        /// <summary>
        /// An ssh:// connection writes its SSHFP settings where they are not
        /// the usual ones, and reads them back.
        /// </summary>
        [Test]
        public void AnSSHConnectionReadsAndWritesItsSSHFPSettings()
        {

            var store = new ConnectionStore(Path.Combine(directory, "connections"));

            Assert.That(store.TryAddConnection(I18NString.Create("The CSMS"), URL.Parse("ssh://csms.example.test:2222"), "CSMS", false, null, null,
                                               out var id, out var error),
                        Is.True, error);

            var json = store.Connections.Single(connection => connection.Id == id).ToJSON();

            Assert.Multiple(() => {
                Assert.That(json.ContainsKey("sshfp"),             Is.False, "The usual level is not written.");
                Assert.That(json.ContainsKey("sshfpUpdates"),      Is.False, "The usual update mode is not written.");
                Assert.That(json.ContainsKey("sshfpHostKeyPins"),  Is.False, "Nothing was adopted.");
            });

            json["sshfp"]             = "any";
            json["sshfpUpdates"]      = "keep";
            json["sshfpHostKeyPins"]  = new JArray(pinA);

            Assert.That(ConnectionEntry.TryParse(json, out var parsed, out error), Is.True, error);

            Assert.Multiple(() => {
                Assert.That(parsed!.SshFPLevel,        Is.EqualTo(SSHFPLevel.Any));
                Assert.That(parsed. SshFPUpdates,      Is.EqualTo(SSHFPUpdates.Keep));
                Assert.That(parsed. SshFPHostKeyPins,  Is.EqualTo(new[] { pinA }));
                Assert.That(parsed. Copy().SshFPHostKeyPins, Is.EqualTo(new[] { pinA }));
                Assert.That(parsed. ToJSON().Value<String>("sshfp"),         Is.EqualTo("any"));
                Assert.That(parsed. ToJSON().Value<String>("sshfpUpdates"),  Is.EqualTo("keep"));
            });

            json["sshfp"] = "sometimes";

            Assert.That(ConnectionEntry.TryParse(json, out _, out error), Is.False);
            Assert.That(error, Does.Contain("'sshfp'"));

        }

        #endregion

        #region Believing

        /// <summary>
        /// A pin adopted from SSHFP is believed like one somebody wrote - but
        /// only where nobody wrote one, nor a CA (Q4).
        /// </summary>
        [Test]
        public void AnAdoptedPinIsBelievedOnlyWhereNothingIsConfigured()
        {

            var key       = SshHostKey.GenerateEd25519();
            var blob      = key.PublicKeyBlob;
            var shown     = SshFingerprint.Sha256(blob);

            var adopted   = new NTSServerSSH(SSHFPHostKeyPins: [ shown ]);
            var outvoted  = new NTSServerSSH(HostKeyPins: [ pinA ], SSHFPHostKeyPins: [ shown ]);

            Assert.Multiple(() => {

                Assert.That(adopted. Believes(blob, Host, DateTimeOffset.UtcNow, out _, out var why),  Is.True);
                Assert.That(why, Does.Contain("adopted from SSHFP"));

                Assert.That(outvoted.Believes(blob, Host, DateTimeOffset.UtcNow, out _, out why),      Is.False);
                Assert.That(outvoted.NeedsSSHFPLookup, Is.False, "Pins somebody wrote leave nothing to look up.");

            });

        }

        #endregion

        #region Rules

        private static SSHFPAnswer Answer(SSHFPLevel CountsAt, params String[] Fingerprints)
            => new (Host, Fingerprints, CountsAt, "the name server", false, "test");

        /// <summary>
        /// Off, and pins somebody configured, leave the rules no say.
        /// </summary>
        [Test]
        public void OffAndConfiguredPinsLeaveTheRulesNoSay()
        {
            Assert.Multiple(() => {
                Assert.That(SSHFPRules.Judge(pinA, SSHFPLevel.Off,    SSHFPUpdates.Follow, false, [], Answer(SSHFPLevel.DNSSEC, pinA)).Outcome, Is.EqualTo(SSHFPOutcome.NotAsked));
                Assert.That(SSHFPRules.Judge(pinA, SSHFPLevel.DNSSEC, SSHFPUpdates.Follow, true,  [], Answer(SSHFPLevel.DNSSEC, pinA)).Outcome, Is.EqualTo(SSHFPOutcome.NotAsked));
                Assert.That(SSHFPRules.NeedsLookup(SSHFPLevel.Off,    SSHFPUpdates.Follow, false, []),     Is.False);
                Assert.That(SSHFPRules.NeedsLookup(SSHFPLevel.DNSSEC, SSHFPUpdates.Follow, true,  []),     Is.False);
                Assert.That(SSHFPRules.NeedsLookup(SSHFPLevel.DNSSEC, SSHFPUpdates.Keep,   false, [pinA]), Is.False);
                Assert.That(SSHFPRules.NeedsLookup(SSHFPLevel.DNSSEC, SSHFPUpdates.Follow, false, [pinA]), Is.True);
                Assert.That(SSHFPRules.NeedsLookup(SSHFPLevel.DNSSEC, SSHFPUpdates.Keep,   false, []),     Is.True);
            });
        }

        /// <summary>
        /// Nothing adopted yet: a record that counts and names the key is
        /// adopted - only that one, not the whole set (section 5); records that
        /// count and name others are a mismatch, never trust on first use; an
        /// answer that does not count at the level is none.
        /// </summary>
        [Test]
        public void TheFirstAnswerAdoptsOnlyTheKeyShown()
        {

            var adopted   = SSHFPRules.Judge(pinA, SSHFPLevel.DNSSEC,   SSHFPUpdates.Follow, false, [], Answer(SSHFPLevel.DNSSEC,   pinB, pinA));
            var other     = SSHFPRules.Judge(pinC, SSHFPLevel.DNSSEC,   SSHFPUpdates.Follow, false, [], Answer(SSHFPLevel.DNSSEC,   pinB, pinA));
            var unsigned  = SSHFPRules.Judge(pinA, SSHFPLevel.DNSSEC,   SSHFPUpdates.Follow, false, [], Answer(SSHFPLevel.Any,      pinA));
            var resolver  = SSHFPRules.Judge(pinA, SSHFPLevel.Resolver, SSHFPUpdates.Follow, false, [], Answer(SSHFPLevel.DNSSEC,   pinA));
            var none      = SSHFPRules.Judge(pinA, SSHFPLevel.DNSSEC,   SSHFPUpdates.Follow, false, [], null);

            Assert.Multiple(() => {

                Assert.That(adopted. Outcome,      Is.EqualTo(SSHFPOutcome.Adopted));
                Assert.That(adopted. AdoptedPins,  Is.EqualTo(new[] { pinA }));
                Assert.That(adopted. Changed,      Is.True);
                Assert.That(adopted. Report,       Is.False, "A first adoption is logged, not reported.");

                Assert.That(other.   Outcome,      Is.EqualTo(SSHFPOutcome.Mismatch));
                Assert.That(other.   Believed,     Is.False);

                Assert.That(unsigned.Outcome,      Is.EqualTo(SSHFPOutcome.NoAnswer));
                Assert.That(resolver.Outcome,      Is.EqualTo(SSHFPOutcome.Adopted), "An answer that counts at DNSSEC counts at Resolver too.");
                Assert.That(none.    Outcome,      Is.EqualTo(SSHFPOutcome.NoAnswer));

            });

        }

        /// <summary>
        /// A key adopted before is believed without asking; another key is
        /// followed where the records name it, kept out where they do not or
        /// where the client keeps its pins - and an answer that counts at no
        /// level takes nothing away.
        /// </summary>
        [Test]
        public void AdoptedPinsAreFollowedOrKept()
        {

            var pinned    = SSHFPRules.Judge(pinA, SSHFPLevel.DNSSEC, SSHFPUpdates.Keep,   false, [pinA], null);
            var followed  = SSHFPRules.Judge(pinB, SSHFPLevel.DNSSEC, SSHFPUpdates.Follow, false, [pinA], Answer(SSHFPLevel.DNSSEC, pinB));
            var kept      = SSHFPRules.Judge(pinB, SSHFPLevel.DNSSEC, SSHFPUpdates.Keep,   false, [pinA], Answer(SSHFPLevel.DNSSEC, pinB));
            var unnamed   = SSHFPRules.Judge(pinB, SSHFPLevel.DNSSEC, SSHFPUpdates.Follow, false, [pinA], Answer(SSHFPLevel.DNSSEC, pinC));
            var silent    = SSHFPRules.Judge(pinB, SSHFPLevel.DNSSEC, SSHFPUpdates.Follow, false, [pinA], SSHFPAnswer.None(Host, "no answer"));

            Assert.Multiple(() => {

                Assert.That(pinned.  Outcome,      Is.EqualTo(SSHFPOutcome.Pinned));

                Assert.That(followed.Outcome,      Is.EqualTo(SSHFPOutcome.Followed));
                Assert.That(followed.AdoptedPins,  Is.EqualTo(new[] { pinB }));
                Assert.That(followed.Before,       Is.EqualTo(new[] { pinA }));
                Assert.That(followed.Report,       Is.False, "Follow at DNSSEC is logged, not reported.");

                Assert.That(kept.    Outcome,      Is.EqualTo(SSHFPOutcome.Mismatch));
                Assert.That(kept.    AdoptedPins,  Is.EqualTo(new[] { pinA }));

                Assert.That(unnamed. Outcome,      Is.EqualTo(SSHFPOutcome.Mismatch));
                Assert.That(unnamed. AdoptedPins,  Is.EqualTo(new[] { pinA }));

                Assert.That(silent.  Outcome,      Is.EqualTo(SSHFPOutcome.Mismatch));
                Assert.That(silent.  AdoptedPins,  Is.EqualTo(new[] { pinA }), "Silence never takes a pin away.");

            });

        }

        /// <summary>
        /// A replaced pin is reported under FollowAndReport - and always where
        /// the answer counted only at Any or Resolver, whatever the client
        /// says (Q1).
        /// </summary>
        [Test]
        public void AReplacementFromAWeakAnswerIsAlwaysReported()
        {
            Assert.Multiple(() => {
                Assert.That(SSHFPRules.Judge(pinB, SSHFPLevel.DNSSEC,   SSHFPUpdates.FollowAndReport, false, [pinA], Answer(SSHFPLevel.DNSSEC,   pinB)).Report, Is.True);
                Assert.That(SSHFPRules.Judge(pinB, SSHFPLevel.Any,      SSHFPUpdates.Follow,          false, [pinA], Answer(SSHFPLevel.Any,      pinB)).Report, Is.True);
                Assert.That(SSHFPRules.Judge(pinB, SSHFPLevel.Resolver, SSHFPUpdates.Follow,          false, [pinA], Answer(SSHFPLevel.Resolver, pinB)).Report, Is.True);
                Assert.That(SSHFPRules.Judge(pinB, SSHFPLevel.Any,      SSHFPUpdates.Follow,          false, [pinA], Answer(SSHFPLevel.DNSSEC,   pinB)).Report, Is.False, "An answer that validated is no weak one.");
            });
        }

        #endregion

        #region Lookup

        #region (private) helpers

        private static IDNSResourceRecord[] RecordsOf(Byte[] KeyBlob)

            => [ new SSHFP(DomainName.Parse(Host + "."), DNSQueryClasses.IN, TimeSpan.FromMinutes(5), SSHFP_Algorithm.Ed25519, SSHFP_FingerprintType.SHA256, SHA256.HashData(KeyBlob)),
                 new SSHFP(DomainName.Parse(Host + "."), DNSQueryClasses.IN, TimeSpan.FromMinutes(5), SSHFP_Algorithm.Ed25519, SSHFP_FingerprintType.SHA1,   SHA1.  HashData(KeyBlob)) ];

        private static InMemoryDNSZone ZoneWith(params IDNSResourceRecord[] Records)

            => new InMemoryDNSZone().
                   Add(new SOA(DomainName.        Parse(Zone + "."),
                               DNSQueryClasses.IN,
                               TimeSpan.          FromHours(1),
                               DomainName.        Parse("ns." + Zone + "."),
                               SimpleEMailAddress.Parse("hostmaster@" + Zone),
                               1,
                               TimeSpan.          FromHours(1),
                               TimeSpan.          FromMinutes(15),
                               TimeSpan.          FromDays(7),
                               TimeSpan.          FromMinutes(3))).
                   Add(Records);

        private async Task<DNSServerConfig> Serving(InMemoryDNSZone Zone)
        {

            var server = new DNSServer(
                             new AuthoritativeDNSRequestHandler(Zone),
                             new DNSServerOptions {
                                 EnableUDPUnicast    = false,
                                 EnableUDPMulticast  = false,
                                 EnableTCPUnicast    = true,
                                 TCPUnicastSocket    = new IPSocket(IPv4Address.Localhost, IPPort.Parse(0))
                             }
                         );

            await server.Start();
            servers.Add(server);

            return new DNSServerConfig(IPv4Address.Localhost, server.ActiveTCPUnicastSocket!.Value.Port, DNSTransport.TCP);

        }

        private WWCPNode NodeAsking(params DNSServerConfig[] NameServers)
        {

            var configFile = Path.Combine(directory, $"config-{nodes.Count}.json");
            File.WriteAllText(configFile, "{}");

            var node = new WWCPNode(DNSClient:         new DNSClient(ManualDNSServers: NameServers),
                                    AccountsPath:      Path.Combine(directory, $"accounts-{nodes.Count}"),
                                    ConfigFile:        new WWCPConfigFile(configFile),
                                    CertificatesPath:  Path.Combine(directory, $"certificates-{nodes.Count}"),
                                    LogToConsole:      false,
                                    BridgeDebugLog:    false);

            nodes.Add(node);

            return node;

        }

        private DNSSECSigningKey ZoneKey()
        {
            var key = DNSSECSigningKey.Generate(DomainName.Parse(Zone), 13, KeySigningKey: true);
            keys.Add(key);
            return key;
        }

        private static Byte[] AKeyBlob()

            => SshHostKey.GenerateEd25519().PublicKeyBlob;

        #endregion

        /// <summary>
        /// Unsigned records over TCP: taken at Any, SHA-256 only; at Resolver
        /// and DNSSEC they count at no level that high.
        /// </summary>
        [Test]
        public async Task UnsignedRecordsCountAtAnyOnly()
        {

            var blob    = AKeyBlob();
            var node    = NodeAsking(await Serving(ZoneWith(RecordsOf(blob))));

            var any       = await node.LookUpSSHFPAsync(Host, SSHFPLevel.Any);
            var resolver  = await node.LookUpSSHFPAsync(Host, SSHFPLevel.Resolver);
            var dnssec    = await node.LookUpSSHFPAsync(Host, SSHFPLevel.DNSSEC);

            Assert.Multiple(() => {

                Assert.That(any.Fingerprints,                       Is.EqualTo(new[] { SshFingerprint.Sha256(blob) }), "SHA-256 only: " + any.Why);
                Assert.That(any.CountsFor(SSHFPLevel.Any),          Is.True,  any.Why);

                Assert.That(resolver.CountsFor(SSHFPLevel.Resolver), Is.False, resolver.Why);
                Assert.That(dnssec.  CountsFor(SSHFPLevel.DNSSEC),   Is.False, dnssec.Why);
                Assert.That(dnssec.  CountsFor(SSHFPLevel.Any),      Is.True,  "What was found is still there, it only counts lower.");
                Assert.That(dnssec.  Bogus,                          Is.False);

            });

        }

        /// <summary>
        /// Records of a zone signed under the node's trust anchor validate:
        /// they count at DNSSEC, and so at every level below.
        /// </summary>
        [Test]
        public async Task SignedRecordsValidateAtDNSSEC()
        {

            var blob    = AKeyBlob();
            var key     = ZoneKey();
            var node    = NodeAsking(await Serving(ZoneWith(RecordsOf(blob)).Sign([ key ])));

            node.SSHFPTrustAnchors = [ key.DelegationSigner() ];

            var answer  = await node.LookUpSSHFPAsync(Host, SSHFPLevel.DNSSEC);

            Assert.Multiple(() => {
                Assert.That(answer.CountsAt,                     Is.EqualTo(SSHFPLevel.DNSSEC), answer.Why);
                Assert.That(answer.Fingerprints,                 Is.EqualTo(new[] { SshFingerprint.Sha256(blob) }));
                Assert.That(answer.CountsFor(SSHFPLevel.Any),    Is.True);
                Assert.That(SSHFPRules.Judge(SshFingerprint.Sha256(blob), SSHFPLevel.DNSSEC, SSHFPUpdates.Follow, false, [], answer).Outcome,
                            Is.EqualTo(SSHFPOutcome.Adopted));
            });

        }

        /// <summary>
        /// Records whose signatures fail under the node's trust anchor are no
        /// answer at all, and say so.
        /// </summary>
        [Test]
        public async Task RecordsWhoseSignaturesFailAreNoAnswer()
        {

            var blob      = AKeyBlob();
            var key       = ZoneKey();
            var stranger  = ZoneKey();
            var node      = NodeAsking(await Serving(ZoneWith(RecordsOf(blob)).Sign([ key ])));

            node.SSHFPTrustAnchors = [ stranger.DelegationSigner() ];

            var answer    = await node.LookUpSSHFPAsync(Host, SSHFPLevel.DNSSEC);

            Assert.Multiple(() => {
                Assert.That(answer.Bogus,                     Is.True,  answer.Why);
                Assert.That(answer.CountsFor(SSHFPLevel.Any), Is.False, "Bogus is no answer at any level.");
            });

        }

        /// <summary>
        /// A name server is never asked about its own key: with no other one,
        /// there is nobody to ask; with another one, that one answers.
        /// </summary>
        [Test]
        public async Task ANameServerIsNotAskedAboutItself()
        {

            var blob    = AKeyBlob();
            var itself  = await Serving(ZoneWith());
            var other   = await Serving(ZoneWith(RecordsOf(blob)));

            var alone   = await NodeAsking(itself).       LookUpSSHFPAsync(Host, SSHFPLevel.Any, NotThrough: itself);
            var through = await NodeAsking(itself, other).LookUpSSHFPAsync(Host, SSHFPLevel.Any, NotThrough: itself);

            Assert.Multiple(() => {
                Assert.That(alone.  CountsFor(SSHFPLevel.Any), Is.False);
                Assert.That(alone.  Why,                       Does.Contain("no other name server"));
                Assert.That(through.Fingerprints,              Is.EqualTo(new[] { SshFingerprint.Sha256(blob) }), through.Why);
            });

        }

        /// <summary>
        /// Addresses and names of Multicast DNS are never looked up, nor
        /// anything at Off.
        /// </summary>
        [Test]
        public async Task AddressesAndLocalNamesAreNotLookedUp()
        {

            var node = NodeAsking(await Serving(ZoneWith(RecordsOf(AKeyBlob()))));

            await Assert.MultipleAsync(async () => {
                Assert.That((await node.LookUpSSHFPAsync("192.0.2.1",     SSHFPLevel.Any)).Why, Does.Contain("is an address"));
                Assert.That((await node.LookUpSSHFPAsync("[2001:db8::1]", SSHFPLevel.Any)).Why, Does.Contain("is an address"));
                Assert.That((await node.LookUpSSHFPAsync("lc.local",      SSHFPLevel.Any)).Why, Does.Contain("Multicast DNS"));
                Assert.That((await node.LookUpSSHFPAsync(Host,            SSHFPLevel.Off)).CountsAt, Is.Null);
            });

        }

        #endregion

    }

}
