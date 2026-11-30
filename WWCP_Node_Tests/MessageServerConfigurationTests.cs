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

using System.Security.Authentication;

using Newtonsoft.Json.Linq;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;

using cloud.charging.open.protocols.WWCP.Node.Logins;
using cloud.charging.open.protocols.WWCP.Node.Configuration;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// The section of a server others connect to says what the station port of
    /// a node of OCPP says - which subprotocols, the names it is reached under,
    /// the oldest TLS, how many at once, the pings, what is logged, SSH and
    /// HTTP/3 - for every protocol. What a file does not say is what it was
    /// before there was such a field, and a section is written with what it
    /// says, and nothing else.
    /// </summary>
    [TestFixture]
    public class MessageServerConfigurationTests
    {

        private static readonly IPPort DefaultPort = IPPort.Parse(2357);


        #region EverythingItSays_ComesBackAsItWasWritten()

        [Test]
        public void EverythingItSays_ComesBackAsItWasWritten()
        {

            var written = JObject.Parse("""
                {
                  "enabled": true,
                  "address": "127.0.0.1",
                  "port": 4711,
                  "http3": true,
                  "clientAuthentication": [ "httpAuthOverTLS", "tlsClientCertificate" ],
                  "subprotocols": [ "ocpp2.1", "ocpp1.6" ],
                  "reachableAs": [ "csms.example.org", "192.0.2.7" ],
                  "minTLSVersion": "1.3",
                  "checkCertificateRevocation": true,
                  "maxConnections": 500,
                  "pingEverySeconds": 45.0,
                  "logging": { "connections": false, "messages": true },
                  "ssh": { "enabled": true, "subprotocols": [ "ocpp2.1" ], "maxMessageSize": 1048576, "pingEverySeconds": 60.0 }
                }
                """);

            Assert.That(MessageServerConfiguration.TryParse(written, "webSocketServer", out var section, out var error, [ "ocpp1.6", "ocpp2.0.1", "ocpp2.1" ]), Is.True, error);

            Assert.Multiple(() => {
                Assert.That(section!.TakesHTTP3,             Is.True);
                Assert.That(section.TakesSSH,                Is.True);
                Assert.That(section.Subprotocols,            Is.EqualTo(new[] { "ocpp2.1", "ocpp1.6" }));
                Assert.That(section.ReachableAs,             Is.EqualTo(new[] { "csms.example.org", "192.0.2.7" }));
                Assert.That(section.MinimumTLSVersion,       Is.EqualTo(SslProtocols.Tls13));
                Assert.That(section.MaxConnections,          Is.EqualTo(500));
                Assert.That(section.PingEvery,               Is.EqualTo(TimeSpan.FromSeconds(45)));
                Assert.That(section.Logging?.Messages,       Is.True);
                Assert.That(section.SSH?.MaxMessageSize,     Is.EqualTo(1048576));
                Assert.That(section.ToJSON().ToString(),     Is.EqualTo(written.ToString()));
            });

        }

        #endregion

        #region WhatItDoesNotSay_IsNotWritten()

        /// <summary>
        /// A section as a meter or an EMSP wrote it before there were these
        /// fields is read as it was, and written back without a field it did not
        /// have: the file of a node that did not change anything does not
        /// change either.
        /// </summary>
        [TestCase("""{ }""")]
        [TestCase("""{ "enabled": true, "port": 4711 }""")]
        [TestCase("""{ "enabled": true, "ssh": { "enabled": true } }""")]
        [TestCase("""{ "enabled": true, "ssh": { "enabled": false } }""")]
        public void WhatItDoesNotSay_IsNotWritten(String Section)
        {

            var written = JObject.Parse(Section);

            Assert.That(MessageServerConfiguration.TryParse(written, "webSocketServer", out var section, out var error), Is.True, error);

            Assert.That(section!.ToJSON().ToString(), Is.EqualTo(written.ToString()));

        }

        #endregion

        #region WhatItDoesNotSay_IsWhatItWasBefore()

        /// <summary>
        /// Every field that has no default stays the protocol's or the
        /// transport's own: no limit of connections, no pings and no
        /// subprotocols a server did not have before; HTTP/3 off.
        /// </summary>
        [Test]
        public void WhatItDoesNotSay_IsWhatItWasBefore()
        {

            var effective = new MessageServerConfiguration().Effective(DefaultPort);

            Assert.Multiple(() => {
                Assert.That(effective.IsEnabled,                  Is.False);
                Assert.That(effective.TCPPort,                    Is.EqualTo(DefaultPort));
                Assert.That(effective.TakesSSH,                   Is.False);
                Assert.That(effective.TakesHTTP3,                 Is.False);
                Assert.That(effective.Subprotocols,               Is.Null);
                Assert.That(effective.MaxConnections,             Is.Null);
                Assert.That(effective.PingEvery,                  Is.Null);
                Assert.That(effective.ReachableAs,                Is.Empty);
                Assert.That(effective.MinimumTLSVersion,          Is.EqualTo(SslProtocols.Tls12 | SslProtocols.Tls13));
                Assert.That(effective.Logging?.Connections,       Is.True);
                Assert.That(effective.Logging?.Authentication,    Is.True);
                Assert.That(effective.Logging?.Payloads,          Is.False);
                Assert.That(effective.SSH?.MaxMessageSize,        Is.EqualTo(MessageServerSSH.DefaultMaxMessageSize));
            });

        }

        #endregion

        #region TheKind_SaysItsOwnDefaults()

        /// <summary>
        /// A kind of node gives the defaults it has always had - OCPP's 250
        /// stations and 30 seconds -, and the file still wins.
        /// </summary>
        [Test]
        public void TheKind_SaysItsOwnDefaults()
        {

            var effective = new MessageServerConfiguration(MaxConnections: 10).
                                Effective(DefaultPort,
                                          DefaultSubprotocols:    [ "ocpp2.1", "ocpp2.0.1" ],
                                          DefaultMaxConnections:  250,
                                          DefaultPingEvery:       TimeSpan.FromSeconds(30));

            Assert.Multiple(() => {
                Assert.That(effective.Subprotocols,     Is.EqualTo(new[] { "ocpp2.1", "ocpp2.0.1" }));
                Assert.That(effective.MaxConnections,   Is.EqualTo(10));
                Assert.That(effective.PingEvery,        Is.EqualTo(TimeSpan.FromSeconds(30)));
                Assert.That(effective.SSH?.PingEvery,   Is.EqualTo(TimeSpan.FromSeconds(30)));
            });

        }

        #endregion

        #region TheSection_IsRefused_WhereItIsWrong(Section, Says)

        [TestCase("""{ "subprotocols": [ ] }""",                                  "at least one subprotocol")]
        [TestCase("""{ "subprotocols": [ "ocpp9" ] }""",                          "'ocpp9' is not a subprotocol")]
        [TestCase("""{ "ssh": { "subprotocols": [ "ocpp9" ] } }""",               "'ocpp9' is not a subprotocol")]
        [TestCase("""{ "minTLSVersion": "1.1" }""",                               "must be \"1.2\" or \"1.3\"")]
        [TestCase("""{ "reachableAs": [ "not a name!" ] }""",                     "neither an IP address nor a domain name")]
        [TestCase("""{ "maxConnections": 0 }""",                                  "maxConnections")]
        [TestCase("""{ "pingEverySeconds": 1 }""",                                "pingEverySeconds")]
        [TestCase("""{ "logging": { "payloads": true } }""",                      "payloadsUntil")]
        [TestCase("""{ "logging": true }""",                                      "must be a JSON object")]
        [TestCase("""{ "ssh": { "maxMessageSize": 10 } }""",                      "maxMessageSize")]
        public void TheSection_IsRefused_WhereItIsWrong(String  Section,
                                                        String  Says)
        {

            Assert.That(MessageServerConfiguration.TryParse(JObject.Parse(Section), "ocppServer", out _, out var error, [ "ocpp1.6", "ocpp2.1" ]), Is.False);

            Assert.Multiple(() => {
                Assert.That(error, Does.Contain(Says));
                Assert.That(error, Does.Contain("ocppServer"));
            });

        }

        #endregion

        #region AnySubprotocol_IsTaken_WhereTheNodeSaysNone()

        [Test]
        public void AnySubprotocol_IsTaken_WhereTheNodeSaysNone()
        {

            Assert.That(MessageServerConfiguration.TryParse(JObject.Parse("""{ "subprotocols": [ "ocpi2.2.1", "ocpi2.2.1" ] }"""), "webSocketServer", out var section, out var error), Is.True, error);

            Assert.That(section!.Subprotocols, Is.EqualTo(new[] { "ocpi2.2.1" }));

        }

        #endregion

        #region AnUpdate_KeepsWhatItDoesNotSay_AndTakesThePayloadWindowWithItsSwitch()

        [Test]
        public void AnUpdate_KeepsWhatItDoesNotSay_AndTakesThePayloadWindowWithItsSwitch()
        {

            var until   = DateTimeOffset.Parse("2027-01-01T00:00:00Z");

            var before  = new MessageServerConfiguration(Enabled:  true,
                                                         TCPPort:  IPPort.Parse(4711),
                                                         Logging:  new MessageServerLogging(Payloads: true, PayloadsUntil: until),
                                                         SSH:      new MessageServerSSH(Enabled: true));

            var after   = before.Merge(new MessageServerConfiguration(Logging: new MessageServerLogging(Payloads: false),
                                                                      SSH:     new MessageServerSSH(MaxMessageSize: 1048576)));

            Assert.Multiple(() => {
                Assert.That(after.TCPPort,                 Is.EqualTo(IPPort.Parse(4711)));
                Assert.That(after.Logging?.Payloads,       Is.False);
                Assert.That(after.Logging?.PayloadsUntil,  Is.Null);
                Assert.That(after.TakesSSH,                Is.True);
                Assert.That(after.SSH?.MaxMessageSize,     Is.EqualTo(1048576));
            });

        }

        #endregion

        #region WhatWaitsForTheNextStart_IsSaid()

        /// <summary>
        /// What opens the port anew is said by its field; how a client may
        /// authenticate, the logging and HTTP/3 are not among them.
        /// </summary>
        [Test]
        public void WhatWaitsForTheNextStart_IsSaid()
        {

            var before  = new MessageServerConfiguration(Enabled: true, TCPPort: IPPort.Parse(4711));

            var fields  = before.NeedsARestartFor(new MessageServerConfiguration(
                                                      TCPPort:               IPPort.Parse(4712),
                                                      Subprotocols:          [ "ocpp2.1" ],
                                                      ClientAuthentication:  [ WebSocketClientAuthentication.TLSClientCertificate ],
                                                      Logging:               new MessageServerLogging(Messages: true),
                                                      HTTP3:                 true,
                                                      SSH:                   new MessageServerSSH(Enabled: true, MaxMessageSize: 1048576)
                                                  ));

            Assert.That(fields, Is.EqualTo(new[] { "port", "subprotocols", "ssh.maxMessageSize" }));

        }

        #endregion

    }

}
