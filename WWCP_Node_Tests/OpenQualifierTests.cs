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

using cloud.charging.open.protocols.WWCP.Node.Logins;
using cloud.charging.open.protocols.WWCP.Node.Serving;
using cloud.charging.open.protocols.WWCP.Node.Connections;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// An entry of a catalogue with a variant for every qualifier it reads off
    /// a message (section 3.6.5 of Node-Connections-Concept.md): a DataTransfer
    /// by its vendorId, whose vendors are not known beforehand. A profile names
    /// one vendor as "DataTransfer:com.vendor" and is allowed that vendor's
    /// messages alone; "DataTransfer" alone allows them all.
    /// </summary>
    public class OpenQualifierTests
    {

        #region Catalogue

        private static readonly IReadOnlyList<ActionPermission> Catalogue = [

            ActionPermission.Needs("DataTransfer",       "datatransfer:run").
                             QualifiedBy(payload => payload?["vendorId"]?.Value<String>()),

            ActionPermission.Needs("SetChargingProfile", "charging:edit").
                             Qualified("ChargingStationExternalConstraints"),

            ActionPermission.Needs("GetThings",          "things:read")

        ];

        private static JObject DataTransferOf(String? VendorId)

            => VendorId is null
                   ? new JObject()
                   : new JObject(new JProperty("vendorId", VendorId));

        private static RightsProfile Outbound(params String[] Entries)

            => new ("partner", "Partner", ConnectionUse.OCPI, [], Entries);

        #endregion


        #region AnyQualifier_IsKnown_WhereTheCatalogueReadsItOffTheMessage()

        [Test]
        public void AnyQualifier_IsKnown_WhereTheCatalogueReadsItOffTheMessage()
        {

            Assert.That(Outbound("DataTransfer:com.vendor").WhyNotKnownTo(Catalogue),          Is.Null);
            Assert.That(Outbound("DataTransfer:org.other-one").WhyNotKnownTo(Catalogue),       Is.Null);
            Assert.That(Outbound("GetThings:look").WhyNotKnownTo(Catalogue),                   Does.Contain("GetThings has no variant 'look'"));
            Assert.That(Outbound("SetChargingProfile:Other").WhyNotKnownTo(Catalogue),         Does.Contain("SetChargingProfile has no variant 'Other'"));

        }

        #endregion

        #region TheQualifiedName_AllowsTheMessagesOfThatQualifierAlone()

        [Test]
        public void TheQualifiedName_AllowsTheMessagesOfThatQualifierAlone()
        {

            var profile = Outbound("DataTransfer:com.vendor");

            Assert.That(profile.WhyNot(Catalogue, "DataTransfer", DataTransferOf("com.vendor"),  MessageDirection.Out),  Is.Null);

            Assert.That(profile.WhyNot(Catalogue, "DataTransfer", DataTransferOf("org.other"),   MessageDirection.Out),
                        Does.Contain("datatransfer:run, which DataTransfer:org.other needs"));

            Assert.That(profile.WhyNot(Catalogue, "DataTransfer", DataTransferOf(null),          MessageDirection.Out),
                        Does.Contain("which DataTransfer needs"),
                        "a message without a vendorId was allowed by the name of one vendor");

            Assert.That(profile.WhyNot(Catalogue, "DataTransfer", DataTransferOf("not a qualifier"), MessageDirection.Out),
                        Does.Contain("which DataTransfer needs"),
                        "a vendorId that can be no qualifier was allowed by the name of one vendor");

        }

        #endregion

        #region TheNameOfTheAction_ThePermissionAndEverything_AllowEveryQualifier()

        [Test]
        public void TheNameOfTheAction_ThePermissionAndEverything_AllowEveryQualifier()
        {

            foreach (var entry in new[] { "DataTransfer", "datatransfer:run", "*" })
                foreach (var vendorId in new[] { "com.vendor", "org.other", null, "not a qualifier" })
                    Assert.That(Outbound(entry).WhyNot(Catalogue, "DataTransfer", DataTransferOf(vendorId), MessageDirection.Out),
                                Is.Null,
                                $"'{entry}' did not allow the vendorId '{vendorId}'");

        }

        #endregion

        #region AFixedVariant_IsNamedAsBefore()

        [Test]
        public void AFixedVariant_IsNamedAsBefore()
        {

            var profile = Outbound("SetChargingProfile:ChargingStationExternalConstraints");

            Assert.That(profile.WhyNot(Catalogue, "SetChargingProfile", new JObject(), MessageDirection.Out),  Is.Null);
            Assert.That(profile.WhyNot(Catalogue, "GetThings",          new JObject(), MessageDirection.Out),  Does.Contain("things:read"));

        }

        #endregion

        #region AnEntry_IsOneVariantOrHasOneForEveryQualifier_NotBoth()

        [Test]
        public void AnEntry_IsOneVariantOrHasOneForEveryQualifier_NotBoth()
        {

            Assert.That(() => ActionPermission.Needs("DataTransfer", "datatransfer:run").
                                               Qualified  ("Fixed").
                                               QualifiedBy(payload => payload?["vendorId"]?.Value<String>()),
                        Throws.ArgumentException);

            var open = ActionPermission.Needs("DataTransfer", "datatransfer:run").
                                        QualifiedBy(payload => payload?["vendorId"]?.Value<String>()).
                                        If((connectionId, peerId, payload) => null);

            Assert.That(open.QualifierOf,                                     Is.Not.Null, "If() forgot what reads the qualifier");
            Assert.That(open.QualifiedNameFor(DataTransferOf("com.vendor")),  Is.EqualTo("DataTransfer:com.vendor"));
            Assert.That(open.QualifiedNameFor(null),                          Is.EqualTo("DataTransfer"));

        }

        #endregion

    }

}
