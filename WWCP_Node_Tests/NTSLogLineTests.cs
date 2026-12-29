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

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Norn.Monitoring;
using org.GraphDefined.Vanaheimr.Norn.TimeSync;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// The lines a synchronisation writes into the log with numbers in them.
    /// </summary>
    /// <remarks>
    /// Under a German culture - the one the machines these nodes are written
    /// on run - they read "+702,4 ms from 4 server(s), spread 0,5 ms": a
    /// decimal comma in the middle of an English sentence, in a log whose
    /// numbers then change their punctuation with the machine that wrote
    /// them. Every test here runs under de-DE for that reason.
    /// </remarks>
    [SetCulture("de-DE")]
    public class NTSLogLineTests
    {

        #region (private static) Answer(Name, OffsetMilliseconds)

        /// <summary>
        /// One server that answered, authenticated, with the given offset.
        /// </summary>
        private static NTSMeasurementResult Answer(String  Name,
                                                   Double  OffsetMilliseconds,
                                                   Double  RootDispersionSeconds  = 0.002)

            => new (DomainName.Parse(Name),
                    Guid.Empty) {

                   Success  = true,
                   NTP      = new NTPMeasurementResult {
                                  Success                 = true,
                                  NTSAuthenticationValid  = true,
                                  Offset                  = TimeSpan.FromMilliseconds(OffsetMilliseconds),
                                  Precision               = -20,
                                  RootDispersionSeconds   = RootDispersionSeconds
                              }

               };

        #endregion


        #region TheAnsweredLineReadsTheSameUnderEveryCulture()

        /// <summary>
        /// The line a synchronisation that produced a time ends with: the
        /// verdict is Norn's, and Norn writes it invariantly now.
        /// </summary>
        [Test]
        public void TheAnsweredLineReadsTheSameUnderEveryCulture()
        {

            var verdict = TimeSyncVerdict.From(
                              [ Answer("a.example", 1.5), Answer("b.example", 2.5), Answer("c.example", 3.5) ],
                              MinServers:    2,
                              MaxDeviation:  TimeSpan.FromSeconds(60)
                          );

            Assert.That(WWCPNode.AnsweredLine("legal", 766, verdict),
                        Is.EqualTo("NTS: group 'legal' answered in 766 ms - +2.5 ms from 3 server(s), spread 2.0 ms."));

        }

        #endregion

        #region TheDeviationWarningKeepsItsPointAndItsDeviation()

        /// <summary>
        /// The warning beside it, likewise - and with the agreed deviation in
        /// full, which may be set as low as a millisecond and was written in
        /// whole seconds: 0.001 s read "0 s".
        /// </summary>
        [Test]
        public void TheDeviationWarningKeepsItsPointAndItsDeviation()
        {

            Assert.Multiple(() => {

                Assert.That(WWCPNode.DeviationWarning("legal", TimeSpan.FromMilliseconds(2.2), TimeSpan.FromMilliseconds(1)),
                            Is.EqualTo("NTS: the time servers of group 'legal' disagree by 2.2 ms, " +
                                       "which reaches the agreed deviation of 0.001 s."));

                // And a whole number of seconds stays one, without a tail of
                // zeros to read past.
                Assert.That(WWCPNode.DeviationWarning("legal", TimeSpan.FromMilliseconds(61234.5), TimeSpan.FromSeconds(60)),
                            Is.EqualTo("NTS: the time servers of group 'legal' disagree by 61234.5 ms, " +
                                       "which reaches the agreed deviation of 60 s."));

            });

        }

        #endregion

        #region TheVerdictTheLineEndsWithHasAPointToo()

        /// <summary>
        /// The line of a group whose servers disagree ends with a verdict that
        /// says so, and that verdict keeps its point as well.
        /// </summary>
        /// <remarks>
        /// Three servers, the furthest 22.2 ms apart, in a group that agreed on a
        /// millisecond, each at most three milliseconds wrong as it says: two of
        /// them agree and outvote the third. The verdict is
        /// Norn's; what is asked here is the line this node writes with it.
        /// </remarks>
        [Test]
        public void TheVerdictTheLineEndsWithHasAPointToo()
        {

            var verdict = TimeSyncVerdict.From(
                              [ Answer("a.example", 10.2, 0.0005), Answer("b.example", 14.2, 0.0005), Answer("c.example", 32.4, 0.0005) ],
                              MinServers:    2,
                              MaxDeviation:  TimeSpan.FromMilliseconds(1)
                          );

            Assert.Multiple(() => {

                Assert.That(verdict.DeviationExceeded,  Is.True,  "the test's own premise");
                Assert.That(verdict.IsUsable,           Is.True,  "the test's own premise");

                Assert.That(WWCPNode.AnsweredLine("legal", 766, verdict),
                            Is.EqualTo("NTS: group 'legal' answered in 766 ms - " +
                                       "+12.2 ms from 3 server(s), spread 22.2 ms - beyond the agreed deviation, 2 agree, without c.example."));

            });

        }

        #endregion

        #region AServerThatIsNotBelievedIsNamed()

        /// <summary>
        /// Five seconds are far below the deviation that is written down, and far
        /// beyond what the servers admit: the round has a time, and the line beside
        /// it says whose word was not taken.
        /// </summary>
        [Test]
        public void AServerThatIsNotBelievedIsNamed()
        {

            var verdict = TimeSyncVerdict.From(
                              [ Answer("a.example", 1.0), Answer("b.example", 1.4), Answer("c.example", 5000) ],
                              MinServers:    2,
                              MaxDeviation:  TimeSpan.FromSeconds(60)
                          );

            Assert.Multiple(() => {

                Assert.That(verdict.IsUsable,           Is.True,   "the test's own premise");
                Assert.That(verdict.DeviationExceeded,  Is.False,  "the test's own premise");

                Assert.That(WWCPNode.SetAsideWarning("legal", verdict),
                            Is.EqualTo("NTS: group 'legal' does not believe c.example: " +
                                       "contradicted by the other servers, or possibly wrong by 1 s or more."));

            });

        }

        #endregion

        #region ARoundWithoutATimeSaysWhy()

        /// <summary>
        /// Nobody answered, too few answered, or enough answered and they
        /// contradict each other: three things to go and look at.
        /// </summary>
        [Test]
        public void ARoundWithoutATimeSaysWhy()
        {

            var oneMinute = TimeSpan.FromSeconds(60);

            Assert.Multiple(() => {

                Assert.That(WWCPNode.NoTimeReason(TimeSyncVerdict.From([], 2, oneMinute)),
                            Is.EqualTo("No time server answered."));

                Assert.That(WWCPNode.NoTimeReason(TimeSyncVerdict.From([ Answer("a.example", 1.0) ], 2, oneMinute)),
                            Is.EqualTo("Only 1 of 2 time server(s) answered."));

                Assert.That(WWCPNode.NoTimeReason(TimeSyncVerdict.From([ Answer("a.example", 0), Answer("b.example", 90_000) ], 2, oneMinute)),
                            Is.EqualTo("The time servers disagree: only 1 of the 2 that answered can be right at once."));

                Assert.That(WWCPNode.NoTimeReason(TimeSyncVerdict.From([ Answer("a.example", 0), Answer("b.example", 90_000) ], 2, oneMinute, TimeSourceAgreement.WithinMaxDeviation)),
                            Is.EqualTo("The time servers disagree: only 1 of the 2 that answered lie within the agreed deviation."));

                // They answered, and none of them knows the time well enough: not
                // the same as silence, and somewhere else to go and look.
                Assert.That(WWCPNode.NoTimeReason(TimeSyncVerdict.From([ Answer("a.example", 0, 2), Answer("b.example", 0, 2) ], 2, oneMinute)),
                            Is.EqualTo("No time server knows the time to within 1 s."));

                Assert.That(WWCPNode.NoTimeReason(TimeSyncVerdict.From([ Answer("a.example", 0), Answer("b.example", 0, 2) ], 2, oneMinute)),
                            Is.EqualTo("Only 1 of 2 time server(s) know the time to within 1 s."));

            });

        }

        #endregion

    }

}
