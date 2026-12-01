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

using System.Diagnostics;
using System.Globalization;

using Newtonsoft.Json.Linq;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// What a connection test asks in the protocol of the connection once it
    /// is connected, and what came of it: the request as it was sent, the
    /// answer as it came, and how long that took.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Given by the protocol - see <see cref="ConnectingProtocol.Probe(Connections.ConnectionEntry)"/> -,
    /// as a request that asks nothing of the other end and changes nothing
    /// there. Written by hand, in the frames every protocol of a node's
    /// message lines has - a CALL, answered by a CALLRESULT or a CALLERROR -,
    /// and not through the networking nodes, as the test's connection does
    /// not go through them: nothing of a test reaches them.
    /// </para>
    /// <para>
    /// An error is an answer. The other end read a request and answered it in
    /// the protocol, which is what was asked; it may have reasons not to take
    /// it - OCPP's back end one that has not accepted this node yet.
    /// </para>
    /// <para>
    /// What is made of an answer is the protocol's: a probe that knows more of
    /// its answer says more of it, as the Heartbeat of OCPP says how far the
    /// clocks are apart (<see cref="HeartbeatProbe"/>).
    /// </para>
    /// </remarks>
    /// <param name="Action">The action of the request: "Heartbeat".</param>
    /// <param name="Payload">What it says; nothing where nothing is said.</param>
    public class ConnectionProbe(String    Action,
                                 JObject?  Payload   = null)
    {

        #region Data

        private readonly TaskCompletionSource<JArray> answer = new (TaskCreationOptions.RunContinuationsAsynchronously);

        private Stopwatch        clock         = Stopwatch.StartNew();
        private TimeProvider     timeProvider  = TimeProvider.System;

        private Int64?           sentAt_ms;
        private Int64?           answeredAt_ms;
        private DateTimeOffset?  answeredAt;
        private JArray?          answered;

        #endregion

        #region Properties

        /// <summary>The action of the request: "Heartbeat".</summary>
        public String   Action     { get; } = Action;

        /// <summary>What its answer is known by.</summary>
        public String   Id         { get; } = "test-" + Guid.NewGuid().ToString("N")[..12];

        /// <summary>The protocol it is asked in, as the steps of the test say it: "OCPP".</summary>
        public String   Protocol   { get; private set; } = "the protocol";

        /// <summary>What the node calls itself: "station".</summary>
        public String   NodeNoun   { get; private set; } = "node";

        /// <summary>The request as it is sent: a CALL.</summary>
        public JArray   Message
            => new (2, Id, Action, Payload?.DeepClone() ?? new JObject());

        /// <summary>Whether it was sent at all: not where the connection did not come that far.</summary>
        public Boolean  WasSent
            => sentAt_ms.HasValue;

        #endregion


        #region (internal) Start(Clock, TimeProvider, Protocol, NodeNoun)

        /// <summary>
        /// Made part of a test: its clock, which every step is timed by, and the
        /// words its steps are said in.
        /// </summary>
        internal ConnectionProbe Start(Stopwatch     Clock,
                                       TimeProvider  TimeProvider,
                                       String        Protocol,
                                       String        NodeNoun)
        {

            this.clock         = Clock;
            this.timeProvider  = TimeProvider;
            this.Protocol      = Protocol;
            this.NodeNoun      = NodeNoun;

            return this;

        }

        #endregion

        #region IsAnsweredBy(Text)

        /// <summary>
        /// Whether the given text is the answer to this request - a CALLRESULT
        /// or a CALLERROR with its id - which is then kept.
        /// </summary>
        public Boolean IsAnsweredBy(String Text)
        {

            try
            {

                if (JToken.Parse(Text) is JArray { Count: >= 2 } message &&
                    message[0].Type == JTokenType.Integer &&
                    message[0].Value<Int32>() is 3 or 4   &&
                    message[1].Type == JTokenType.String  &&
                    message[1].Value<String>() == Id)
                {

                    answeredAt_ms ??= clock.ElapsedMilliseconds;
                    answeredAt    ??= timeProvider.GetUtcNow();

                    return answer.TrySetResult(message);

                }

            }
            catch (Newtonsoft.Json.JsonException)
            { }

            return false;

        }

        #endregion

        #region Ask(Send, Step, Within, CancellationToken)

        /// <summary>
        /// Send it, wait for its answer, and say what came of it.
        /// </summary>
        /// <param name="Send">Sends a text over the connection, and says whether it left.</param>
        /// <param name="Step">Writes down what happened.</param>
        /// <param name="Within">How long the answer is waited for.</param>
        /// <param name="CancellationToken">Ends the waiting.</param>
        /// <returns>Whether it was answered, by a result or by an error.</returns>
        public async Task<Boolean> Ask(Func<String, Task<Boolean>>  Send,
                                       Action<String, String>       Step,
                                       TimeSpan                     Within,
                                       CancellationToken            CancellationToken)
        {

            var text = Message.ToString(Newtonsoft.Json.Formatting.None);

            Step("info", $"Asking in {Protocol}, to see whether it is spoken here: {text}");

            sentAt_ms = clock.ElapsedMilliseconds;

            if (!await Send(text))
            {
                Step("error", $"The {Action} could not be sent: the connection was gone.");
                return false;
            }

            try
            {
                answered = await answer.Task.WaitAsync(Within, CancellationToken);
            }
            catch (TimeoutException)
            {
                Step("error", $"No answer to the {Action} within {Within.TotalSeconds.ToString("0.#", CultureInfo.InvariantCulture)} second(s). Whatever is there took the " +
                              $"connection, and does not answer {Protocol} on it.");
                return false;
            }

            var took = answeredAt_ms!.Value - sentAt_ms.Value;
            var said = answered.ToString(Newtonsoft.Json.Formatting.None);

            if (said.Length > 400)
                said = said[..400] + " ...";

            if (answered[0].Value<Int32>() == 3)
                SayOfTheResult(answered, took, said, answeredAt!.Value, Step);

            else
                SayOfTheError (answered, took, said, Step);

            return true;

        }

        #endregion

        #region (protected virtual) SayOfTheResult(Answer, Took_ms, Said, AnsweredAt, Step)

        /// <summary>
        /// Say what the result the request was answered with tells: that it
        /// was answered, and how fast.
        /// </summary>
        /// <param name="Answer">The CALLRESULT.</param>
        /// <param name="Took_ms">How long the answer took.</param>
        /// <param name="Said">The answer as it is shown: cut after 400 characters.</param>
        /// <param name="AnsweredAt">When it came, by the clock of this node.</param>
        /// <param name="Step">Writes down what happened.</param>
        protected virtual void SayOfTheResult(JArray                  Answer,
                                              Int64                   Took_ms,
                                              String                  Said,
                                              DateTimeOffset          AnsweredAt,
                                              Action<String, String>  Step)

            => Step("notice", $"Answered after {Took_ms} ms: {Said}");

        #endregion

        #region (protected virtual) SayOfTheError(Answer, Took_ms, Said, Step)

        /// <summary>
        /// Say what the error the request was answered with tells: that the
        /// protocol is spoken there all the same.
        /// </summary>
        /// <param name="Answer">The CALLERROR.</param>
        /// <param name="Took_ms">How long the answer took.</param>
        /// <param name="Said">The answer as it is shown: cut after 400 characters.</param>
        /// <param name="Step">Writes down what happened.</param>
        protected virtual void SayOfTheError(JArray                  Answer,
                                             Int64                   Took_ms,
                                             String                  Said,
                                             Action<String, String>  Step)

            => Step("warning", $"Answered after {Took_ms} ms, with an error: {Said} {Protocol} is spoken here. The other end answers so " +
                               "where it does not take the request.");

        #endregion

        #region ToJSON()

        /// <summary>
        /// What was asked and what came of it, for the answer of the test.
        /// </summary>
        public JObject ToJSON()
        {

            var json = new JObject(
                           new JProperty("request",   Action),
                           new JProperty("sent",      Message),
                           new JProperty("sentAt_ms", sentAt_ms),
                           new JProperty("answered",  answered is not null)
                       );

            if (answered is not null)
            {
                json.Add(new JProperty("answer",        answered));
                json.Add(new JProperty("error",         answered[0].Value<Int32>() == 4));
                json.Add(new JProperty("roundTrip_ms",  answeredAt_ms!.Value - sentAt_ms!.Value));
            }

            return json;

        }

        #endregion

    }


    /// <summary>
    /// What a connection test asks in OCPP: a Heartbeat - the one request that
    /// is the same in OCPP 1.6 and 2.x, asks nothing of the back end but the
    /// time, and changes nothing there; a BootNotification would register a
    /// node that is only being tried.
    /// </summary>
    /// <remarks>
    /// Said of a connection of OCPP by <see cref="ConnectingProtocol.Probe(Connections.ConnectionEntry)"/>
    /// until the connecting of OCPP says its own.
    /// </remarks>
    public sealed class HeartbeatProbe() : ConnectionProbe("Heartbeat")
    {

        #region (protected override) SayOfTheResult(Answer, Took_ms, Said, AnsweredAt, Step)

        /// <summary>
        /// What a Heartbeat is answered with: the time of the back end, which
        /// says how far this node's clock is from it.
        /// </summary>
        protected override void SayOfTheResult(JArray                  Answer,
                                               Int64                   Took_ms,
                                               String                  Said,
                                               DateTimeOffset          AnsweredAt,
                                               Action<String, String>  Step)
        {

            var theirs = Answer.Count > 2 && Answer[2] is JObject payload &&
                         payload["currentTime"] is JValue { Value: not null } currentTime
                             ? currentTime.Type == JTokenType.Date
                                   ? new DateTimeOffset(currentTime.Value<DateTime>().ToUniversalTime())
                                   : DateTimeOffset.TryParse(currentTime.Value<String>(),
                                                             CultureInfo.InvariantCulture,
                                                             DateTimeStyles.AssumeUniversal |
                                                             DateTimeStyles.AdjustToUniversal,
                                                             out var parsed)
                                         ? parsed
                                         : (DateTimeOffset?) null
                             : null;

            Step("notice", $"Answered after {Took_ms} ms: {Said}" +
                           (theirs is { } time
                                ? $" Its clock says {time.UtcDateTime:yyyy-MM-ddTHH:mm:ss.fffZ}, " +
                                  $"{Math.Abs((Int64) (time - AnsweredAt).TotalMilliseconds)} ms " +
                                  $"{(time >= AnsweredAt ? "ahead of" : "behind")} this {NodeNoun}'s."
                                : ""));

        }

        #endregion

        #region (protected override) SayOfTheError(Answer, Took_ms, Said, Step)

        /// <summary>
        /// A back end that has not accepted a BootNotification of this node may
        /// answer anything else with a CALLERROR (OCPP 2.x: SecurityError).
        /// </summary>
        protected override void SayOfTheError(JArray                  Answer,
                                              Int64                   Took_ms,
                                              String                  Said,
                                              Action<String, String>  Step)

            => Step("warning", $"Answered after {Took_ms} ms, with an error: {Said} OCPP is spoken here. A back end answers so " +
                                "where it does not take the request - one that has not accepted a BootNotification of this " +
                               $"{NodeNoun} yet may.");

        #endregion

    }

}
