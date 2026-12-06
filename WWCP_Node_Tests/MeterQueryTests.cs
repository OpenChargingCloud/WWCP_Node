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

using System.Formats.Asn1;
using System.Net.Sockets;
using System.Security.Authentication;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;

using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.Connections;
using cloud.charging.open.protocols.WWCP.Node.TestKit;

using URL = org.GraphDefined.Vanaheimr.Hermod.HTTP.URL;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// QueryModbus over a meter's connection (white paper "QueryModbus",
    /// sections 2 and 3): the meter is held to what its connection holds it
    /// to, but a query writes nothing down and tells nothing - its answer is
    /// the report; it signs in as configured, with a secret nobody knows, or
    /// with nothing.
    /// </summary>
    public class MeterQueryTests
    {

        #region (class) AMeterReader

        private sealed class AMeterReader : WWCPNode
        {

            public readonly List<String> Told = [];

            public AMeterReader(String Directory)

                : base(AccountsPath:      Path.Combine(Directory, "accounts"),
                       ConfigFile:        new WWCPConfigFile(Path.Combine(Directory, WWCPConfigFile.DefaultFileName)),
                       CertificatesPath:  Path.Combine(Directory, "certificates"),
                       LogToConsole:      false,
                       BridgeDebugLog:    false)

            {
                UseConnections(new ConnectionRules { Types = [ ConnectionType.EnergyMeter ] }, "meters@tests", "meters");
            }

            protected internal override void ReportSecurityEvent(ConnectionEntry?  Connection,
                                                                 String            Type,
                                                                 String            TechInfo)
            {
                lock (Told)
                    Told.Add(Type);
            }

        }

        #endregion

        #region Data

        private const String       NotTheMetersKey  = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

        /// <summary>
        /// Read two holding registers from 40000: the SunSpec marker.
        /// </summary>
        private static readonly Byte[] ReadTheMarker = [ 0x03, 0x9C, 0x40, 0x00, 0x02 ];

        private String             directory        = "";
        private WWCPNode?          meter;
        private AMeterReader?      reader;

        #endregion

        #region Setup / TearDown

        [SetUp]
        public async Task Setup()
        {

            directory = Path.Combine(Path.GetTempPath(), "node-meter-queries-" + Guid.NewGuid().ToString("N")[..12]);
            Directory.CreateDirectory(Path.Combine(directory, "meter"));
            Directory.CreateDirectory(Path.Combine(directory, "reader"));

            // Whatever serves SSH shows a host key and refuses a login it does
            // not know: that is all that is asked of the meter here.
            meter  = await TestPorts.StartedOnFreshPorts(() => {

                         var config = Path.Combine(directory, "meter", WWCPConfigFile.DefaultFileName);

                         File.WriteAllText(config,
                                           $$"""
                                           {
                                             "nts": { "groups": { "legal": { "enabled": false } } },
                                             "ssh": { "enabled": true, "port": {{TestPorts.Free()}} }
                                           }
                                           """);

                         return new WWCPNode(HTTPPort:          TestPorts.Free(),
                                             AccountsPath:      Path.Combine(directory, "meter", "accounts"),
                                             ConfigFile:        new WWCPConfigFile(config),
                                             CertificatesPath:  Path.Combine(directory, "meter", "certificates"),
                                             LogToConsole:      false,
                                             BridgeDebugLog:    false);

                     });

            reader = new AMeterReader(Path.Combine(directory, "reader"));

        }

        [TearDown]
        public async Task TearDown()
        {

            try { if (reader is not null) await reader.DisposeAsync(); } catch { }
            try { if (meter  is not null) await meter. DisposeAsync(); } catch { }

            try
            {
                if (Directory.Exists(directory))
                    Directory.Delete(directory, recursive: true);
            }
            catch
            { }

        }

        #endregion

        #region (helpers) TheMeter(...) / MetersHostKey / Ask(...)

        private ConnectionEntry TheMeter(String?            HostKey  = null,
                                         SshTrustSettings?  Trust    = null)
        {

            Assert.That(reader!.Connections.TryAddConnection(I18NString.Create("The meter"),
                                                             URL.Parse($"ssh://station@127.0.0.1:{meter!.SSHPort}"),
                                                             nameof(ConnectionType.EnergyMeter),
                                                             false,
                                                             null,
                                                             null,
                                                             out var id,
                                                             out var error,
                                                             SshHostKey:  HostKey,
                                                             SshTrust:    Trust),
                        Is.True, error);

            return reader.Connections.CopyOf(id!)!;

        }

        private String MetersHostKey

            => meter!.SSHHostKey!.Split(' ')[^1];

        private Task<MeterQueryAnswer> Ask(ConnectionEntry   Connection,
                                           MeterQuerySignIn  SignIn,
                                           Boolean           NewConnection  = true,
                                           String?           Identity       = null)

            => reader!.QueryMeterAsync(Connection.Id, 1, ReadTheMarker, SignIn, Identity, NewConnection, TimeSpan.FromSeconds(5));

        #endregion


        #region Over SSH: held to the host key, nothing written down, nothing told

        [Test]
        public async Task AHostKeyShownUnderAsk_IsNotBelieved_NorWrittenDown_NorTold()
        {

            var connection = TheMeter(Trust: new SshTrustSettings("Ask", null, null));

            var answer     = await Ask(connection, MeterQuerySignIn.Configured);

            Assert.Multiple(() => {
                Assert.That(answer.Outcome,                                                 Is.EqualTo("Untrusted"),      answer.Error);
                Assert.That(answer.MeterAccepted,                                           Is.False);
                Assert.That(answer.MeterStatus,                                             Is.EqualTo("Awaiting"));
                Assert.That(answer.HostKeyFingerprint,                                      Is.EqualTo(MetersHostKey));
                Assert.That(answer.Connection,                                              Is.EqualTo("New"));
                Assert.That(reader!.Connections.CopyOf(connection.Id)!.SshAwaitingHostKey,  Is.Null,                      "a query wrote a host key down");
                Assert.That(reader.Told,                                                    Is.Empty,                     "a query told a security event");
            });

        }

        [Test]
        public async Task AHostKeyMatchingNoPin_IsRefused_AndNotTold()
        {

            var answer = await Ask(TheMeter(HostKey: NotTheMetersKey), MeterQuerySignIn.Configured);

            Assert.Multiple(() => {
                Assert.That(answer.Outcome,         Is.EqualTo("Untrusted"),    answer.Error);
                Assert.That(answer.MeterAccepted,   Is.False);
                Assert.That(answer.MeterStatus,     Is.EqualTo("PinMismatch"));
                Assert.That(reader!.Told,           Is.Empty,                   "a query told a security event");
            });

        }

        [TestCase(MeterQuerySignIn.Ephemeral, "SSHKey")]
        [TestCase(MeterQuerySignIn.None,      "None")]
        public async Task ALoginTheMeterDoesNotKnow_IsRefused(MeterQuerySignIn SignIn, String Method)
        {

            var answer = await Ask(TheMeter(HostKey: MetersHostKey), SignIn);

            Assert.Multiple(() => {
                Assert.That(answer.Outcome,         Is.EqualTo("Refused"),           answer.Error);
                Assert.That(answer.MeterAccepted,   Is.True,                         "the pinned host key was not believed");
                Assert.That(answer.MeterStatus,     Is.EqualTo("Accepted"));
                Assert.That(answer.SignedInAs,      Is.EqualTo(SignIn.ToString()));
                Assert.That(answer.Method,          Is.EqualTo(Method));
                Assert.That(answer.Login,           Is.EqualTo("station"));
                Assert.That(answer.Fingerprint,     SignIn == MeterQuerySignIn.Ephemeral ? Is.Not.Null : Is.Null);
            });

        }

        [Test]
        public async Task OverTheConnectionThatIsNotUp_NothingIsSent_AndANamedIdentity_IsNotApplicable()
        {

            var connection = TheMeter(HostKey: MetersHostKey);

            var existing   = await Ask(connection, MeterQuerySignIn.Configured, NewConnection: false);
            var named      = await Ask(connection, MeterQuerySignIn.Named,      Identity: "some-identity");

            Assert.Multiple(() => {
                Assert.That(existing.Outcome,   Is.EqualTo("NotConnected"),   existing.Error);
                Assert.That(named.Outcome,      Is.EqualTo("NotApplicable"),  named.Error);
            });

        }

        #endregion

        #region What a failure is called, and the ephemeral certificate

        [Test]
        public void WhatAFailureIsCalled()
        {

            Assert.Multiple(() => {
                Assert.That(WWCPNode.MeterQueryOutcomeOf(new IOException("x"),                                        false, true),   Is.EqualTo("Untrusted"));
                Assert.That(WWCPNode.MeterQueryOutcomeOf(new OperationCanceledException(),                            true,  false),  Is.EqualTo("TimedOut"));
                Assert.That(WWCPNode.MeterQueryOutcomeOf(new SocketException((Int32) SocketError.ConnectionRefused),  false, false),  Is.EqualTo("Unreachable"));
                Assert.That(WWCPNode.MeterQueryOutcomeOf(new IOException("x", new AuthenticationException("no")),     false, false),  Is.EqualTo("Refused"));
                Assert.That(WWCPNode.MeterQueryOutcomeOf(new InvalidOperationException("x"),                         false, false),  Is.EqualTo("Failed"));
            });

        }

        [Test]
        public void AnEphemeralCertificate_CarriesTheRoleAsked_AndItsKey()
        {

            using var certificate = WWCPNode.MakeEphemeralClientCertificate("GridServiceSunSpec");

            var extension = certificate.Extensions.FirstOrDefault(extension => extension.Oid?.Value == "1.3.6.1.4.1.50316.802.1");

            Assert.Multiple(() => {
                Assert.That(certificate.HasPrivateKey,                               Is.True);
                Assert.That(certificate.NotAfter - certificate.NotBefore,            Is.LessThanOrEqualTo(TimeSpan.FromHours(2)));
                Assert.That(extension,                                               Is.Not.Null, "no SunSpec role");
                Assert.That(new AsnReader(extension!.RawData, AsnEncodingRules.DER).ReadCharacterString(UniversalTagNumber.UTF8String),
                            Is.EqualTo("GridServiceSunSpec"));
            });

            using var nobody = WWCPNode.MakeEphemeralClientCertificate();

            Assert.That(nobody.Extensions.Any(extension => extension.Oid?.Value == "1.3.6.1.4.1.50316.802.1"), Is.False, "a role nobody asked for");

        }

        #endregion

    }

}
