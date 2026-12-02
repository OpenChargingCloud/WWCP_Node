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

using NUnit.Framework;

using cloud.charging.open.protocols.WWCP.Node.Logging;
using cloud.charging.open.protocols.WWCP.Node.TestKit;
using cloud.charging.open.protocols.WWCP.Node.Configuration;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// Who may connect is followed before the connections of the node are
    /// there: a CSMS writes the logins of its station port - and so is asked
    /// to follow them - before it builds its connection stores. Nobody can be
    /// in yet, so there is nothing to bring up to date, and nothing to warn of.
    /// </summary>
    [TestFixture]
    public class InboundConnectionsBeforeTheStoresTests
    {

        #region Data

        private String     directory  = "";
        private TestNode?  node;

        #endregion

        #region TestNode

        /// <summary>
        /// A node that has not built its connections yet.
        /// </summary>
        private sealed class TestNode(String Directory)

            : WWCPNode(HTTPPort:        TestPorts.Free(),
                       AccountsPath:    Path.Combine(Directory, "accounts"),
                       ConfigFile:      new WWCPConfigFile(Path.Combine(Directory, WWCPConfigFile.DefaultFileName)),
                       LogToConsole:    false,
                       BridgeDebugLog:  false)

        {

            public void FollowNow()
                => FollowInboundConnections();

        }

        #endregion

        #region SetUp / TearDown

        [SetUp]
        public void MakeADirectory()
        {
            directory = TestNodes.TemporaryDirectory("inbound-before-stores");
            Directory.CreateDirectory(directory);
        }

        [TearDown]
        public async Task StopAndRemove()
        {

            if (node is not null)
                await node.DisposeAsync();

            node = null;

            TestNodes.Remove(directory);

        }

        #endregion


        #region FollowingWhoMayConnect_BeforeTheConnectionsAreThere_SaysNothing()

        /// <summary>
        /// Followed before the node has its connections: no warning - it used
        /// to be "could not be brought up to date: Object reference not set to
        /// an instance of an object" at the first start of every new CSMS.
        /// </summary>
        [Test]
        public void FollowingWhoMayConnect_BeforeTheConnectionsAreThere_SaysNothing()
        {

            node = new TestNode(directory);

            node.FollowNow();

            Assert.That(node.Log.Recent(200).Where(entry => entry.Level == LogLevel.Warning &&
                                                            entry.Message.Contains("could not be brought up to date")),
                        Is.Empty);

        }

        #endregion

    }

}
