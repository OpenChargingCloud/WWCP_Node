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

using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.Configuration;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// A root of the node's store is not taken away from the time servers -
    /// deleted, switched off, told it is for something else - where the legal
    /// time would lose its quorum by it, as section 8 of the white paper "NTS
    /// Client Configuration" asks; where it would lose servers and keep its
    /// quorum, it goes with a note. Judged without a connection, from what
    /// each server showed last.
    /// </summary>
    [TestFixture]
    public class TimeServerRootDeletionTests
    {

        #region Data

        private static readonly DomainName  ServerA  = DomainName.Parse("time-a.example.org");
        private static readonly DomainName  ServerB  = DomainName.Parse("time-b.example.org");

        private String            directory  = "";
        private X509Certificate2  caA        = default!;
        private X509Certificate2  caB        = default!;
        private X509Certificate2  leafA      = default!;
        private X509Certificate2  leafB      = default!;

        #endregion

        #region Setup / TearDown

        [SetUp]
        public void Setup()
        {

            directory  = Path.Combine(Path.GetTempPath(), "node-rootdeletion-" + Guid.NewGuid().ToString("N")[..12]);

            Directory.CreateDirectory(directory);

            caA        = TimeServerPinningTests.CA("Time Server CA A");
            caB        = TimeServerPinningTests.CA("Time Server CA B");
            leafA      = TimeServerPinningTests.Leaf(ServerA.Trimmed, caA);
            leafB      = TimeServerPinningTests.Leaf(ServerB.Trimmed, caB);

        }

        [TearDown]
        public void TearDown()
        {

            caA.  Dispose();
            caB.  Dispose();
            leafA.Dispose();
            leafB.Dispose();

            try
            {
                if (Directory.Exists(directory))
                    Directory.Delete(directory, recursive: true);
            }
            catch (Exception)
            { }

        }

        #endregion


        #region (helpers) Node(Legal) / Root(Node, CA, Usages) / Shown(Node, Server, Leaf)

        /// <summary>
        /// A node whose legal group is the JSON given.
        /// </summary>
        private WWCPNode Node(String Legal)
        {

            var configuration = Path.Combine(directory, WWCPConfigFile.DefaultFileName);

            File.WriteAllText(configuration, $$"""{ "nts": { "groups": { "legal": {{Legal}} } } }""");

            return new WWCPNode(
                       AccountsPath:      Path.Combine(directory, "accounts"),
                       ConfigFile:        new WWCPConfigFile(configuration),
                       CertificatesPath:  Path.Combine(directory, "certificates"),
                       LogToConsole:      false,
                       BridgeDebugLog:    false
                   );

        }

        private static CertificateEntry Root(WWCPNode          Node,
                                             X509Certificate2  CA,
                                             String[]?         Usages = null)
        {

            Assert.That(Node.Certificates.Import(System.Text.Encoding.ASCII.GetBytes(CA.ExportCertificatePem()),
                                                 CertificateKind.TLSRoot, null, CA.GetNameInfo(X509NameType.SimpleName, false),
                                                 Usages, out var entry, out var error),
                        Is.True,
                        error);

            return entry!;

        }

        /// <summary>
        /// A key exchange with the server, showing the leaf, whose root the
        /// machine does not know: believed through a root of the node's own.
        /// </summary>
        private static void Shown(WWCPNode          Node,
                                  DomainName        Server,
                                  X509Certificate2  Leaf)
        {

            using var chain = new X509Chain();

            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;

            var errors    = chain.Build(Leaf) ? SslPolicyErrors.None : SslPolicyErrors.RemoteCertificateChainErrors;
            var judgement = Node.JudgeTimeServer(Server, Leaf, chain, errors);

            Assert.That(judgement.Accepted, Is.True, String.Join(" | ", judgement.Steps.Select(step => step.Text)));

        }

        #endregion


        #region TheRootTheLegalTimeRestsOnStays()

        /// <summary>
        /// The one server of the legal time is believed through a root of the
        /// node's own: deleting it, switching it off or telling it it is for
        /// the name servers alone would leave no legal time, and is refused,
        /// naming the server.
        /// </summary>
        [Test]
        public async Task TheRootTheLegalTimeRestsOnStays()
        {

            await using var node = Node($$"""{ "servers": [ "{{ServerA.Trimmed}}" ], "minServers": 1 }""");

            var root = Root(node, caA, [ CertificateUsages.NTS ]);

            Shown(node, ServerA, leafA);

            var loss = node.TimeServersWithout(root);

            Assert.Multiple(() => {
                Assert.That(loss.Refusal,  Does.Contain(ServerA.Trimmed).And.Contain("no legal time"));
                Assert.That(loss.Lost,     Is.EqualTo(new[] { ServerA.Trimmed }));
                Assert.That(node.WhatWouldLose(root, false, root.Usages),                                     Is.EqualTo(loss.Refusal), "deleted or switched off");
                Assert.That(node.WhatWouldLose(root, true,  [ CertificateUsage.Parse(CertificateUsages.DNS) ]),  Is.EqualTo(loss.Refusal), "told it is for the name servers alone");
                Assert.That(node.WhatWouldLose(root, true,  [ CertificateUsage.Parse(CertificateUsages.NTS),
                                                              CertificateUsage.Parse(CertificateUsages.DNS) ]),  Is.Null,                  "kept for the time servers");
                Assert.That(node.WhatWouldLose(root, true,  null),                                            Is.Null,                  "told it is for every use");
            });

        }

        #endregion

        #region ARootTheQuorumDoesNotNeedGoesWithANote()

        /// <summary>
        /// Two servers on two roots, a quorum of one: the root of one of them
        /// goes, and the answer names the server that is lost.
        /// </summary>
        [Test]
        public async Task ARootTheQuorumDoesNotNeedGoesWithANote()
        {

            await using var node = Node($$"""{ "servers": [ "{{ServerA.Trimmed}}", "{{ServerB.Trimmed}}" ], "minServers": 1 }""");

            var rootA = Root(node, caA, [ CertificateUsages.NTS ]);
            var rootB = Root(node, caB, [ CertificateUsages.NTS ]);

            Shown(node, ServerA, leafA);
            Shown(node, ServerB, leafB);

            var loss = node.TimeServersWithout(rootA);

            Assert.Multiple(() => {
                Assert.That(loss.Refusal,                                  Is.Null);
                Assert.That(loss.Note,                                     Does.Contain(ServerA.Trimmed).And.Contain("1 of its servers still would"));
                Assert.That(loss.Lost,                                     Is.EqualTo(new[] { ServerA.Trimmed }));
                Assert.That(node.WhatWouldLose(rootA, false, rootA.Usages), Is.Null);
            });

        }

        #endregion

        #region AQuorumOfTwoNeedsBothRoots()

        /// <summary>
        /// Two servers on two roots, a quorum of two: either root is needed.
        /// </summary>
        [Test]
        public async Task AQuorumOfTwoNeedsBothRoots()
        {

            await using var node = Node($$"""{ "servers": [ "{{ServerA.Trimmed}}", "{{ServerB.Trimmed}}" ], "minServers": 2 }""");

            var rootA = Root(node, caA, [ CertificateUsages.NTS ]);
            var rootB = Root(node, caB, [ CertificateUsages.NTS ]);

            Shown(node, ServerA, leafA);
            Shown(node, ServerB, leafB);

            Assert.Multiple(() => {
                Assert.That(node.TimeServersWithout(rootA).Refusal,  Does.Contain(ServerA.Trimmed).And.Contain("quorum is 2"));
                Assert.That(node.TimeServersWithout(rootB).Refusal,  Does.Contain(ServerB.Trimmed).And.Contain("quorum is 2"));
            });

        }

        #endregion

        #region ARootNobodyRestsOnGoes()

        /// <summary>
        /// A root none of the servers was believed through goes without a word,
        /// and so does any root before a server was asked: what it would show
        /// is not known.
        /// </summary>
        [Test]
        public async Task ARootNobodyRestsOnGoes()
        {

            await using var node = Node($$"""{ "servers": [ "{{ServerA.Trimmed}}" ], "minServers": 1 }""");

            var rootA  = Root(node, caA, [ CertificateUsages.NTS ]);
            var rootB  = Root(node, caB, [ CertificateUsages.NTS ]);

            var before = node.TimeServersWithout(rootA);

            Shown(node, ServerA, leafA);

            Assert.Multiple(() => {
                Assert.That(before,                            Is.SameAs(TimeServerRootLoss.None), "a server not asked yet");
                Assert.That(node.TimeServersWithout(rootB),    Is.SameAs(TimeServerRootLoss.None), "a root nobody rests on");
                Assert.That(node.WhatWouldLose(rootB, false, rootB.Usages),  Is.Null);
            });

        }

        #endregion

        #region ARootAServerIsHeldToStaysItsAnchorWhileItIsKeptForOthers()

        /// <summary>
        /// A root a server is held to by its pins anchors it whatever the store
        /// keeps it for: taken away from the time servers and kept for the
        /// name servers, it still does; deleted, it does not.
        /// </summary>
        [Test]
        public async Task ARootAServerIsHeldToStaysItsAnchorWhileItIsKeptForOthers()
        {

            await using var node = Node($$"""{ "servers": [ { "hostname": "{{ServerA.Trimmed}}", "rootFingerprint": "{{CertificateEntry.ThumbprintOf(caA)}}" } ], "minServers": 1 }""");

            var root = Root(node, caA, [ CertificateUsages.NTS, CertificateUsages.DNS ]);

            Shown(node, ServerA, leafA);

            Assert.Multiple(() => {
                Assert.That(node.TimeServersWithout(root, HeldToStays: true).Refusal,  Is.Null);
                Assert.That(node.WhatWouldLose(root, true, [ CertificateUsage.Parse(CertificateUsages.DNS) ]),  Is.Null, "kept for the name servers");
                Assert.That(node.TimeServersWithout(root).Refusal,                     Does.Contain(ServerA.Trimmed));
                Assert.That(node.WhatWouldLose(root, false, root.Usages),                                       Does.Contain(ServerA.Trimmed), "deleted");
            });

        }

        #endregion

        #region WhatIsSaidOfAChangeIsWhatComesOfIt(HeldTo, Before, After, Lost)

        private const String None         = "";
        private const String Fingerprint  = "fingerprint";
        private const String Key          = "key";
        private const String Group        = "group";

        /// <summary>
        /// Whether a change of what a root is for is refused is whether the one
        /// server of the legal time would be believed no longer: asked before
        /// the change, and seen by making it and judging the server again.
        /// </summary>
        /// <remarks>
        /// A server held to a group of roots is anchored at the roots marked
        /// for it alone: a pin of the root beside it narrows that and never
        /// widens it, and a root told it is for every use is for no group.
        /// </remarks>
        /// <param name="HeldTo">What the server is held to: its root by its fingerprint or key, the group "a", or both.</param>
        /// <param name="Before">What the root is for, separated by spaces.</param>
        /// <param name="After">What it is told it is for; "*" for every use.</param>
        /// <param name="Lost">Whether the server is lost by it.</param>
        [TestCase(None,                       "nts dns",        "dns",      true)]
        [TestCase(None,                       "nts ntsca-a",    "ntsca-a",  true)]
        [TestCase(Fingerprint,                "nts dns",        "dns",      false)]
        [TestCase(Key,                        "nts dns",        "dns",      false)]
        [TestCase(Group,                      "ntsca-a dns",    "dns",      true)]
        [TestCase(Group + " " + Fingerprint,  "ntsca-a dns",    "dns",      true)]
        [TestCase(Group + " " + Key,          "ntsca-a dns",    "dns",      true)]
        [TestCase(Group,                      "ntsca-a nts",    "nts",      true)]
        [TestCase(Group + " " + Fingerprint,  "ntsca-a nts",    "nts",      true)]
        [TestCase(Group,                      "ntsca-a",        "*",        true)]
        [TestCase(Group + " " + Fingerprint,  "ntsca-a",        "*",        true)]
        [TestCase(Group,                      "nts ntsca-a",    "ntsca-a",  false)]
        [TestCase(Group + " " + Fingerprint,  "nts ntsca-a",    "ntsca-a",  false)]
        [TestCase(Group,                      "ntsca-a ntsca-b", "ntsca-a", false)]
        [TestCase(Group,                      "ntsca-a ntsca-b", "ntsca-b", true)]
        public async Task WhatIsSaidOfAChangeIsWhatComesOfIt(String   HeldTo,
                                                             String   Before,
                                                             String   After,
                                                             Boolean  Lost)
        {

            var held     = HeldTo.Split(' ');
            var pins     = (held.Contains(Group)       ? """, "rootGroup": "a" """                                                    : "") +
                           (held.Contains(Fingerprint) ? $$""", "rootFingerprint": "{{CertificateEntry.ThumbprintOf(caA)}}" """        : "") +
                           (held.Contains(Key)         ? $$""", "rootFingerprint": "{{ServerPins.KeyPinOf(caA)}}" """                  : "");

            await using var node = Node($$"""{ "servers": [ { "hostname": "{{ServerA.Trimmed}}"{{pins}} } ], "minServers": 1 }""");

            var root     = Root(node, caA, Before.Split(' '));
            var after    = After == "*" ? null : After.Split(' ');

            Shown(node, ServerA, leafA);

            var refusal  = node.WhatWouldLose(root, true, after?.Select(CertificateUsage.Parse).ToArray());

            Assert.That(node.Certificates.SetUsages(root.Id, after, out _, out var error), Is.True, error);

            using var chain = new X509Chain();

            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;

            var errors   = chain.Build(leafA) ? SslPolicyErrors.None : SslPolicyErrors.RemoteCertificateChainErrors;
            var then     = node.JudgeTimeServer(ServerA, leafA, chain, errors);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(then.Accepted,        Is.EqualTo(!Lost),                 "what came of it: " + String.Join(" | ", then.Steps.Select(step => step.Text)));
                Assert.That(refusal is not null,  Is.EqualTo(Lost),                  "what was said of it before: " + (refusal ?? "nothing"));
                Assert.That(refusal ?? "",        Does.Contain(Lost ? ServerA.Trimmed : ""));
            }

        }

        #endregion

        #region ARootOfTheMachineIsNoneOfTheNodesToTakeAway()

        /// <summary>
        /// A server whose chain the machine trusts owes nothing to the node's
        /// store: a root of the store that is the same certificate goes.
        /// </summary>
        [Test]
        public async Task ARootOfTheMachineIsNoneOfTheNodesToTakeAway()
        {

            await using var node = Node($$"""{ "servers": [ "{{ServerA.Trimmed}}" ], "minServers": 1 }""");

            var root = Root(node, caA, [ CertificateUsages.NTS ]);

            using var chain = new X509Chain();

            chain.ChainPolicy.TrustMode       = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.RevocationMode  = X509RevocationMode.NoCheck;
            chain.ChainPolicy.CustomTrustStore.Add(caA);

            Assert.That(chain.Build(leafA), Is.True);
            Assert.That(node.JudgeTimeServer(ServerA, leafA, chain, SslPolicyErrors.None).Accepted, Is.True);

            Assert.Multiple(() => {
                Assert.That(node.TimeServersWithout(root),                Is.SameAs(TimeServerRootLoss.None));
                Assert.That(node.WhatWouldLose(root, false, root.Usages),  Is.Null);
            });

        }

        #endregion

    }

}
