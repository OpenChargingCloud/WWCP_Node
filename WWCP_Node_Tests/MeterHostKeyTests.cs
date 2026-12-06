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
    /// The host key of a meter read over SSH is believed as every SSH
    /// connection's (white paper "Secure Modbus", section 9.8; ModbusSSH.md,
    /// section 3): one shown under trust on first use by asking is written
    /// down and waits for an admin; one refused, and a mismatch let through by
    /// Record, are told to the CSMS - once for the same news -, by the events
    /// of every SSH connection.
    /// </summary>
    public class MeterHostKeyTests
    {

        #region (class) AMeterReader

        /// <summary>
        /// A node with connections to meters, dialled by hand, keeping the
        /// security events it would tell.
        /// </summary>
        private sealed class AMeterReader : WWCPNode
        {

            public readonly List<(String Type, String TechInfo)> Told = [];

            public AMeterReader(String Directory)

                : base(AccountsPath:      Path.Combine(Directory, "accounts"),
                       ConfigFile:        new WWCPConfigFile(Path.Combine(Directory, WWCPConfigFile.DefaultFileName)),
                       CertificatesPath:  Path.Combine(Directory, "certificates"),
                       LogToConsole:      false,
                       BridgeDebugLog:    false)

            {
                UseConnections(new ConnectionRules { Types = [ ConnectionType.EnergyMeter ] }, "meters@tests", "meters");
            }

            public Task Dial(ConnectionEntry Connection)

                => ConnectTo(Connection, CancellationToken.None);

            protected internal override void ReportSecurityEvent(ConnectionEntry?  Connection,
                                                                 String            Type,
                                                                 String            TechInfo)
            {
                lock (Told)
                    Told.Add((Type, TechInfo));
            }

            public String[] TypesTold()
            {
                lock (Told)
                    return [.. Told.Select(told => told.Type)];
            }

        }

        #endregion

        #region Data

        private const String       NotTheMetersKey  = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

        private String             directory        = "";
        private WWCPNode?          meter;
        private AMeterReader?      reader;

        #endregion

        #region Setup / TearDown

        [SetUp]
        public async Task Setup()
        {

            directory = Path.Combine(Path.GetTempPath(), "node-meter-hostkeys-" + Guid.NewGuid().ToString("N")[..12]);
            Directory.CreateDirectory(Path.Combine(directory, "meter"));
            Directory.CreateDirectory(Path.Combine(directory, "reader"));

            // Whatever serves SSH shows a host key: the handshake is all that
            // is asked of the meter here.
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

        #region (helpers) TheMeter(...) / MetersHostKey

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

        /// <summary>
        /// The SHA-256 fingerprint of the host key the meter shows.
        /// </summary>
        private String MetersHostKey

            => meter!.SSHHostKey!.Split(' ')[^1];

        #endregion


        #region AHostKeyShownUnderAsk_IsWrittenDown_AndToldOnce()

        /// <summary>
        /// Under trust on first use by asking, the host key the meter showed is
        /// written down to wait for an admin, and told once, however often the
        /// connection is tried.
        /// </summary>
        [Test]
        public async Task AHostKeyShownUnderAsk_IsWrittenDown_AndToldOnce()
        {

            var connection = TheMeter(Trust: new SshTrustSettings("Ask", null, null));

            await reader!.Dial(connection);
            await reader. Dial(reader.Connections.CopyOf(connection.Id)!);

            Assert.Multiple(() => {
                Assert.That(reader.Connections.CopyOf(connection.Id)!.SshAwaitingHostKey,                     Is.EqualTo(MetersHostKey), "the host key shown was not written down");
                Assert.That(reader.TypesTold().Count(type => type == "CsmsHostKeyAwaitingConfirmation"), Is.EqualTo(1),           String.Join(", ", reader.TypesTold()));
            });

        }

        #endregion

        #region AHostKeyMatchingNoPin_IsRefused_AndTold()

        /// <summary>
        /// A host key that matches none of the pins is refused, and told.
        /// </summary>
        [Test]
        public async Task AHostKeyMatchingNoPin_IsRefused_AndTold()
        {

            await reader!.Dial(TheMeter(HostKey: NotTheMetersKey));

            Assert.That(reader.Told.Where(told => told.Type == "InvalidCsmsHostKey").Select(told => told.TechInfo),
                        Has.One.Contain(MetersHostKey).And.Contain("refused"),
                        String.Join(", ", reader.TypesTold()));

        }

        #endregion

        #region AMismatchLetThroughByRecord_IsToldOnce()

        /// <summary>
        /// A host key that matches none of the pins, let through by Record, is
        /// told once - not again at the next connection to the same key.
        /// </summary>
        [Test]
        public async Task AMismatchLetThroughByRecord_IsToldOnce()
        {

            var connection = TheMeter(HostKey: NotTheMetersKey, Trust: new SshTrustSettings(null, "Record", null));

            await reader!.Dial(connection);
            await reader. Dial(connection);

            Assert.That(reader.Told.Where(told => told.Type == "InvalidCsmsHostKey").Select(told => told.TechInfo),
                        Has.Exactly(1).Contain("went ahead (Record)"),
                        String.Join(", ", reader.TypesTold()));

        }

        #endregion

    }

}
