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

using org.GraphDefined.Vanaheimr.Illias;

using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.Connections;

using URL = org.GraphDefined.Vanaheimr.Hermod.HTTP.URL;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// A reload ('systemctl reload') reads the connections again - of a store
    /// the kind of node made itself as well, as a charging station does - and
    /// tells whoever follows the store, so that a connection a hand changed in
    /// the file is connected again, and only that one.
    /// </summary>
    public class ReloadedConnectionsTests
    {

        #region (class) ANodeWithAStoreOfItsOwn

        /// <summary>
        /// A node that keeps a connection store it made itself, rather than one
        /// of UseConnections.
        /// </summary>
        private sealed class ANodeWithAStoreOfItsOwn(String Directory)

            : WWCPNode(AccountsPath:      Path.Combine(Directory, "accounts"),
                       ConfigFile:        new WWCPConfigFile(Path.Combine(Directory, WWCPConfigFile.DefaultFileName)),
                       CertificateKinds:  [],
                       LogToConsole:      false,
                       BridgeDebugLog:    false)

        {

            public void Keeps(ConnectionStore Store)

                => Connections = Store;

        }

        #endregion

        #region Data

        private String  directory  = "";

        #endregion

        #region Setup / TearDown

        [SetUp]
        public void Setup()
        {
            directory = Path.Combine(Path.GetTempPath(), "node-reloaded-" + Guid.NewGuid().ToString("N")[..12]);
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
            catch
            { }
        }

        #endregion

        #region (helpers) AStore(out Changed, out Kept) / ChangeInTheFile(Store, Id, Property, Value)

        private ConnectionStore AStore(out String Changed, out String Kept)
        {

            var store = new ConnectionStore(Path.Combine(directory, "conn"));

            Assert.That(store.TryAddConnection(I18NString.Create("Changed by hand"), URL.Parse("ws://127.0.0.1:20001/cs001"), "CSMS", false, null, null,
                                               out var changed, out var error),
                        Is.True, error);

            Assert.That(store.TryAddConnection(I18NString.Create("Left alone"),      URL.Parse("ws://127.0.0.1:20002/cs001"), "CSMS", false, null, null,
                                               out var kept, out error),
                        Is.True, error);

            Changed  = changed!;
            Kept     = kept!;

            return store;

        }

        private static void ChangeInTheFile(ConnectionStore  Store,
                                            String           Id,
                                            String           Property,
                                            JToken           Value)
        {

            var file = Path.Combine(Store.Path, File.Exists(Path.Combine(Store.Path, ConnectionStore.PeersFileName))
                                                    ? ConnectionStore.PeersFileName
                                                    : ConnectionStore.ConnectionsFileName);
            var json = JToken.Parse(File.ReadAllText(file));

            json.SelectTokens("$..*").OfType<JObject>().Single(entry => entry.Value<String>("id") == Id && entry["url"] is not null)[Property] = Value;

            File.WriteAllText(file, json.ToString());

        }

        #endregion


        #region AReload_TellsWhoFollowsTheStore_AndConnectsAgainOnlyWhatChanged()

        /// <summary>
        /// A reload is told to whoever follows the store; the connection a hand
        /// changed in how it is connected has a new revision, which connects it
        /// again, and the one left alone keeps its own.
        /// </summary>
        [Test]
        public async Task AReload_TellsWhoFollowsTheStore_AndConnectsAgainOnlyWhatChanged()
        {

            var store          = AStore(out var changed, out var kept);

            var changedBefore  = store.ConnectionRevisionOf(changed);
            var keptBefore     = store.ConnectionRevisionOf(kept);

            var told           = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            store.OnConnectionsChanged += () => told.TrySetResult();

            ChangeInTheFile(store, changed, "url", "ws://127.0.0.1:20003/cs001");

            store.Reload();

            Assert.That(await Task.WhenAny(told.Task, Task.Delay(TimeSpan.FromSeconds(10))), Is.SameAs(told.Task), "the reload was not told to whoever follows the store");

            Assert.Multiple(() => {
                Assert.That(store.CopyOf(changed)!.URL.ToString(),   Is.EqualTo("ws://127.0.0.1:20003/cs001"));
                Assert.That(store.ConnectionRevisionOf(changed),     Is.GreaterThan(changedBefore), "the connection changed by hand is not connected again");
                Assert.That(store.ConnectionRevisionOf(kept),        Is.EqualTo(keptBefore),        "the connection left alone is connected again");
            });

        }

        #endregion

        #region ANodeReloadsAStoreItMadeItself()

        /// <summary>
        /// The reload of a node reads the connections of a store it made itself
        /// again, and not only one it has from UseConnections.
        /// </summary>
        [Test]
        public async Task ANodeReloadsAStoreItMadeItself()
        {

            var store = AStore(out var changed, out _);

            await using var node = new ANodeWithAStoreOfItsOwn(directory);

            node.Keeps(store);

            ChangeInTheFile(store, changed, "url", "ws://127.0.0.1:20004/cs001");

            await node.Reload();

            Assert.That(store.CopyOf(changed)!.URL.ToString(), Is.EqualTo("ws://127.0.0.1:20004/cs001"), "the node's reload did not read its store again");

        }

        #endregion

    }

}
