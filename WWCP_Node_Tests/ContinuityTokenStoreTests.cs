/*
 * Copyright (c) 2014-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of WWCP Node <https://github.com/OpenChargingCloud/WWCP_Node>
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#region Usings

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

using cloud.charging.open.protocols.WWCP.Node.Connections;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// The continuity tokens a node keeps per endpoint (white paper "EVQI Transport", section 12.5): on
    /// disk, read again by a store of the same directory, forgotten where a 101 gave none, and nothing kept
    /// that is no token.
    /// </summary>
    [TestFixture]
    public class ContinuityTokenStoreTests
    {

        private String directory = "";

        [SetUp]
        public void ADirectory()
        {
            directory = Path.Combine(Path.GetTempPath(), "continuity-tokens-" + Guid.NewGuid().ToString("N"));
        }

        [TearDown]
        public void TakeItAwayAgain()
        {
            if (Directory.Exists(directory))
                Directory.Delete(directory, recursive: true);
        }

        private static readonly URL CSMS   = URL.Parse("wss://csms.example.org:8443/cs001");
        private static readonly URL Other  = URL.Parse("wss://csms.example.org:8443/cs002");


        [Test]
        public void AToken_IsKeptPerEndpoint_AndReadAgain()
        {

            var token = WebSocketContinuity.NewToken();
            var store = new ContinuityTokenStore(directory);

            store.Remember(CSMS, token);

            var again = new ContinuityTokenStore(directory);

            Assert.Multiple(() => {
                Assert.That(store.TokenFor(CSMS),   Is.EqualTo(token));
                Assert.That(again.TokenFor(CSMS),   Is.EqualTo(token));
                Assert.That(again.TokenFor(Other),  Is.Null);
                Assert.That(again.Count,            Is.EqualTo(1));
            });

        }

        [Test]
        public void ANewToken_ReplacesTheOld_AndNone_ForgetsIt()
        {

            var store = new ContinuityTokenStore(directory);
            var first = WebSocketContinuity.NewToken();
            var next  = WebSocketContinuity.NewToken();

            store.Remember(CSMS,  first);
            store.Remember(Other, first);
            store.Remember(CSMS,  next);

            Assert.That(new ContinuityTokenStore(directory).TokenFor(CSMS), Is.EqualTo(next));

            store.Remember(CSMS, null);

            var again = new ContinuityTokenStore(directory);

            Assert.Multiple(() => {
                Assert.That(again.TokenFor(CSMS),   Is.Null);
                Assert.That(again.TokenFor(Other),  Is.EqualTo(first));
            });

        }

        [Test]
        public void WhatIsNoToken_IsNeitherKeptNorRead()
        {

            var store = new ContinuityTokenStore(directory);

            store.Remember(CSMS, "not a token");

            Assert.That(store.Count, Is.Zero);

            Directory.CreateDirectory(directory);
            File.WriteAllText(Path.Combine(directory, ContinuityTokenStore.FileName),
                              $$"""{ "{{CSMS}}": "too short", "{{Other}}": 42 }""");

            Assert.That(new ContinuityTokenStore(directory).Count, Is.Zero);

        }

        [Test]
        public void AFileThatCannotBeRead_IsIgnored_AndSaidSo()
        {

            Directory.CreateDirectory(directory);
            File.WriteAllText(Path.Combine(directory, ContinuityTokenStore.FileName), "{ not JSON");

            var complaints = new List<String>();
            var store      = new ContinuityTokenStore(directory, complaints.Add);

            Assert.Multiple(() => {
                Assert.That(store.Count,  Is.Zero);
                Assert.That(complaints,   Has.Count.EqualTo(1).And.Some.Contains(ContinuityTokenStore.FileName));
            });

        }

        [Test]
        public void WithoutADirectory_TheTokensAreKeptInMemory()
        {

            var token = WebSocketContinuity.NewToken();
            var store = new ContinuityTokenStore(null);

            store.Remember(CSMS, token);

            Assert.That(store.TokenFor(CSMS), Is.EqualTo(token));

        }

    }

}
