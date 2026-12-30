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

using System.Runtime.CompilerServices;

using org.GraphDefined.Vanaheimr.Hermod.HTTP;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.TestKit
{

    /// <summary>
    /// The rations of password guesses, for a test that spends one and then
    /// expects to be told to wait.
    /// </summary>
    /// <remarks>
    /// A ration is ten guesses and gives one back every six seconds. On a
    /// machine that is busy enough ten guesses take longer than that - each of
    /// them is a password hash, and made to be slow - and the eleventh, which
    /// was to be refused, gets through: 201 where 429 was expected.
    /// </remarks>
    public static class Rations
    {

        #region HoldStill(Node)

        /// <summary>
        /// Stop the clock the rations of the given node refill by, before the
        /// first guess: what is spent stays spent, however long the guesses take.
        /// </summary>
        /// <param name="Node">A started node.</param>
        public static void HoldStill(WWCPNode Node)

            => SetRationClock(Node.ExtAPI, new StoppedClock());

        #endregion


        #region (private static) SetRationClock(API, Clock)

        /// <summary>
        /// HTTPExtAPI.RationClock is there for tests, and internal: Hermod shows
        /// it to its own. Were it renamed, every test that holds a ration still
        /// would fail with a MissingMethodException that says so.
        /// </summary>
        [UnsafeAccessor(UnsafeAccessorKind.Method, Name = "set_RationClock")]
        private static extern void SetRationClock(HTTPExtAPI API, TimeProvider Clock);

        #endregion

        #region (private class) StoppedClock

        /// <summary>
        /// A clock that stands at the time it was made.
        /// </summary>
        private sealed class StoppedClock : TimeProvider
        {

            private readonly DateTimeOffset now = System.GetUtcNow();

            public override DateTimeOffset GetUtcNow()
                => now;

        }

        #endregion

    }

}
