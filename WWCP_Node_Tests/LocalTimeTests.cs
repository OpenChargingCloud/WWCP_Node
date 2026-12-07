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

using System.Net;
using System.Net.Http.Headers;
using System.Text;

using Newtonsoft.Json.Linq;

using NUnit.Framework;

using cloud.charging.open.protocols.WWCP.Node.SecureShell;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.TestKit;
using cloud.charging.open.protocols.WWCP.Node.Web;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Tests
{

    /// <summary>
    /// The local time a node shows: the section "localTime", a time zone or
    /// the offsets by hand, worked out, changed, and passed on to the pages.
    /// </summary>
    [TestFixture]
    public class LocalTimeTests
    {

        #region Data

        private          String          directory  = "";
        private          String          password   = "";
        private readonly List<WWCPNode>  nodes      = [];

        /// <summary>
        /// Winter in Berlin: UTC+01:00 until the last Sunday of March 2027,
        /// 01:00 UTC.
        /// </summary>
        private static readonly DateTimeOffset  Winter          = new (2027, 1, 15, 12, 0, 0, TimeSpan.Zero);
        private static readonly DateTimeOffset  SpringForward   = new (2027, 3, 28,  1, 0, 0, TimeSpan.Zero);

        private sealed class PageAPI(WWCPNode TheNode)
            : NodeHTTPAPI(TheNode.HTTPServer, TheNode, TheNode.ExtAPI, TheNode.Log);

        #endregion

        #region (class) ClockWithTimersByHand

        /// <summary>
        /// A clock a test moves, whose timers fire when the test says so - each
        /// with when it was due.
        /// </summary>
        private sealed class ClockWithTimersByHand(DateTimeOffset Start) : TimeProvider
        {

            public DateTimeOffset                                        Now     { get; set; } = Start;
            public List<(TimerCallback Callback, DateTimeOffset Due)>   Timers  { get; }      = [];

            public override DateTimeOffset GetUtcNow()
                => Now;

            public override ITimer CreateTimer(TimerCallback Callback, Object? State, TimeSpan DueTime, TimeSpan Period)
            {

                var timer = (Callback, Now + (DueTime == Timeout.InfiniteTimeSpan ? TimeSpan.FromDays(36500) : DueTime));

                lock (Timers)
                    Timers.Add(timer);

                return new ByHand(() => { lock (Timers) Timers.Remove(timer); });

            }

            /// <summary>
            /// Fire every timer due by now.
            /// </summary>
            public void FireDue()
            {

                List<(TimerCallback Callback, DateTimeOffset Due)> due;

                lock (Timers)
                    due = [.. Timers.Where(timer => timer.Due <= Now)];

                foreach (var timer in due)
                    timer.Callback(null);

            }

            private sealed class ByHand(Action Gone) : ITimer
            {
                public Boolean    Change(TimeSpan DueTime, TimeSpan Period)  => true;
                public void       Dispose()                                    => Gone();
                public ValueTask  DisposeAsync()                               { Gone(); return ValueTask.CompletedTask; }
            }

        }

        #endregion

        #region Setup / TearDown

        [SetUp]
        public void Setup()
        {
            directory = TestNodes.TemporaryDirectory("localTime");
        }

        [TearDown]
        public async Task TearDown()
        {

            foreach (var node in nodes)
            {
                try
                {
                    await node.DisposeAsync();
                }
                catch (Exception)
                { }
            }

            nodes.Clear();

            TestNodes.Remove(directory);

        }

        #endregion

        #region (helpers) Node(LocalTime, Clock) / Section(Node) / Read(JSON)

        /// <summary>
        /// A node, built and not started, whose file says the given section "localTime", or none.
        /// </summary>
        private WWCPNode Node(JObject? LocalTime = null, TimeProvider? Clock = null)
        {

            var configuration = TestNodes.Offline;

            if (LocalTime is not null)
                configuration.Add(LocalTimeConfiguration.SectionName, LocalTime);

            var node = TestNodes.New(Path.Combine(directory, "node" + nodes.Count), configuration, Clock);

            nodes.Add(node);

            return node;

        }

        /// <summary>
        /// The section "localTime" as the node's file says it now.
        /// </summary>
        private static JToken? Section(WWCPNode Node)

            => JObject.Parse(File.ReadAllText(Node.ConfigFile.Path))[LocalTimeConfiguration.SectionName];

        private static LocalTimeConfiguration Read(String JSON)
        {
            Assert.That(LocalTimeConfiguration.TryParse(JObject.Parse(JSON), out var configuration, out var error), Is.True, error);
            return configuration!;
        }

        private static String? Refusal(String JSON)
        {
            Assert.That(LocalTimeConfiguration.TryParse(JObject.Parse(JSON), out _, out var error), Is.False, $"{JSON} was taken");
            return error;
        }

        #endregion


        #region ATimeZoneSaysTheOffsets_NowAndAfterItsNextTransition()

        /// <summary>
        /// A time zone by its IANA name says the offset now, the next one and
        /// when it comes, to the second - and a zone without transitions says
        /// no next one.
        /// </summary>
        [Test]
        public void ATimeZoneSaysTheOffsets_NowAndAfterItsNextTransition()
        {

            var berlin     = Read("""{ "timeZone": "Europe/Berlin" }""").At(Winter);
            var singapore  = Read("""{ "timeZone": "Asia/Singapore" }""").At(Winter);
            var justBefore = Read("""{ "timeZone": "Europe/Berlin" }""").At(SpringForward.AddSeconds(-1));
            var justAfter  = Read("""{ "timeZone": "Europe/Berlin" }""").At(SpringForward);

            Assert.Multiple(() => {

                Assert.That(berlin.TimeZone,            Is.EqualTo("Europe/Berlin"));
                Assert.That(berlin.Offset,              Is.EqualTo(TimeSpan.FromHours(1)));
                Assert.That(berlin.NextOffset,          Is.EqualTo(TimeSpan.FromHours(2)));
                Assert.That(berlin.NextTransition,      Is.EqualTo(SpringForward));

                Assert.That(justBefore.NextTransition,  Is.EqualTo(SpringForward), "a second before");
                Assert.That(justAfter. Offset,          Is.EqualTo(TimeSpan.FromHours(2)));
                Assert.That(justAfter. NextTransition,  Is.EqualTo(new DateTimeOffset(2027, 10, 31, 1, 0, 0, TimeSpan.Zero)), "the next one in autumn");

                Assert.That(singapore.Offset,           Is.EqualTo(TimeSpan.FromHours(8)));
                Assert.That(singapore.NextOffset,       Is.Null);
                Assert.That(singapore.NextTransition,   Is.Null);

                Assert.That(Read("""{ "timeZone": "UTC" }""").At(Winter).Offset, Is.EqualTo(TimeSpan.Zero), "UTC is an IANA name");

            });

        }

        #endregion

        #region OffsetsByHand_TheNextOneFromItsTransitionOn()

        /// <summary>
        /// Without a time zone the offsets are as set: the next one from its
        /// transition on, and settled into the offset once it has passed.
        /// </summary>
        [Test]
        public void OffsetsByHand_TheNextOneFromItsTransitionOn()
        {

            var byHand = Read("""{ "offset": "+01:00", "nextOffset": "+02:00", "nextTransition": "2027-03-28T01:00:00Z" }""");

            Assert.Multiple(() => {

                Assert.That(byHand.At(Winter),        Is.EqualTo(new LocalTimeState(null, TimeSpan.FromHours(1), TimeSpan.FromHours(2), SpringForward)));
                Assert.That(byHand.At(SpringForward), Is.EqualTo(new LocalTimeState(null, TimeSpan.FromHours(2), null, null)));

                Assert.That(byHand.Settled(Winter),        Is.Null, "settled before its transition");
                Assert.That(byHand.Settled(SpringForward), Is.EqualTo(new LocalTimeConfiguration(Offset: TimeSpan.FromHours(2))));

                Assert.That(byHand.ToJSON().ToString(Newtonsoft.Json.Formatting.None),
                            Is.EqualTo("""{"offset":"+01:00","nextOffset":"+02:00","nextTransition":"2027-03-28T01:00:00Z"}"""));

                Assert.That(Read("""{ "offset": "-05:30" }""").At(Winter).Offset, Is.EqualTo(new TimeSpan(-5, -30, 0)));
                Assert.That(new LocalTimeConfiguration().At(Winter),               Is.EqualTo(new LocalTimeState(null, null, null, null)));
                Assert.That(new LocalTimeConfiguration().At(Winter).ToJSON(),      Is.Null, "nothing set says nothing to the pages");

            });

        }

        #endregion

        #region WhatIsNoLocalTime_IsRefused()

        /// <summary>
        /// A zone the machine does not know, a Windows name - with the IANA one
        /// it means - offsets beside a zone, an offset out of range or in
        /// another shape, and a key the section does not have are refused.
        /// </summary>
        [Test]
        public void WhatIsNoLocalTime_IsRefused()
        {

            Assert.Multiple(() => {

                Assert.That(Refusal("""{ "timeZone": "Mars/Olympus_Mons" }"""),                    Does.Contain("no time zone this machine knows"));
                Assert.That(Refusal("""{ "timeZone": "W. Europe Standard Time" }"""),              Does.Contain("Windows name").And.Contain("Europe/Berlin"));
                Assert.That(Refusal("""{ "timeZone": "Europe/Berlin", "offset": "+01:00" }"""),     Does.Contain("leave out 'localTime.offset'"));
                Assert.That(Refusal("""{ "timeZone": "Europe/Berlin", "nextTransition": "2027-03-28T01:00:00Z" }"""),
                                                                                                     Does.Contain("localTime.nextTransition"));
                Assert.That(Refusal("""{ "offset": "+14:01" }"""),                                 Does.Contain("from \"-12:00\" to \"+14:00\""));
                Assert.That(Refusal("""{ "offset": "-12:30" }"""),                                 Does.Contain("localTime.offset"));
                Assert.That(Refusal("""{ "offset": "01:00" }"""),                                  Does.Contain("localTime.offset"));
                Assert.That(Refusal("""{ "offset": "+1:00" }"""),                                  Does.Contain("localTime.offset"));
                Assert.That(Refusal("""{ "nextOffset": "+01:60" }"""),                             Does.Contain("localTime.nextOffset"));
                Assert.That(Refusal("""{ "nextTransition": "next sunday" }"""),                    Does.Contain("localTime.nextTransition"));
                Assert.That(Refusal("""{ "zone": "Europe/Berlin" }"""),                            Does.Contain("'localTime.zone' is not a setting"));

            });

        }

        #endregion

        #region TheSectionTravelsInTheWholeDocument()

        [Test]
        public void TheSectionTravelsInTheWholeDocument()
        {

            var document = new WWCPConfiguration(LocalTime: new LocalTimeConfiguration("Europe/Berlin")).ToJSON();

            Assert.That(document[LocalTimeConfiguration.SectionName]?["timeZone"]?.Value<String>(), Is.EqualTo("Europe/Berlin"));

            Assert.That(WWCPConfiguration.TryParse(document, out var read, out var error), Is.True, error);
            Assert.That(read!.LocalTime?.TimeZone, Is.EqualTo("Europe/Berlin"));

            Assert.That(WWCPConfiguration.TryParse(new JObject(new JProperty(LocalTimeConfiguration.SectionName, "Europe/Berlin")), out _, out error), Is.False);
            Assert.That(error, Does.Contain("'localTime' must be a JSON object"));

        }

        #endregion


        #region ANodeShowsWhatItsFileSays_AndSavesAChange()

        /// <summary>
        /// A node starts with the local time its file says, converts a moment
        /// into it, and saves a change into its file - telling its listeners,
        /// and nothing for a change that changes nothing or is refused.
        /// </summary>
        [Test]
        public void ANodeShowsWhatItsFileSays_AndSavesAChange()
        {

            var clock  = new ClockWithTimersByHand(Winter);
            var node   = Node(new JObject(new JProperty("timeZone", "Europe/Berlin")), clock);
            var told   = new List<(LocalTimeConfiguration Configuration, String? Origin)>();

            node.OnLocalTimeChanged += (configuration, origin) => told.Add((configuration, origin));

            Assert.Multiple(() => {
                Assert.That(node.LocalTime.TimeZone,                          Is.EqualTo("Europe/Berlin"));
                Assert.That(node.LocalTimeNow.Offset,                         Is.EqualTo(TimeSpan.FromHours(1)));
                Assert.That(node.InLocalTime(Winter).ToString("HH:mm zzz"),    Is.EqualTo("13:00 +01:00"));
            });

            Assert.That(node.TryUpdateLocalTime(_ => new JObject(new JProperty("offset", "+05:30")), out var error, out var notSaved, ChangeOrigin.Web("root")),
                        Is.True, error);

            Assert.Multiple(() => {
                Assert.That(notSaved,                                          Is.False);
                Assert.That(node.LocalTime,                                    Is.EqualTo(new LocalTimeConfiguration(Offset: new TimeSpan(5, 30, 0))));
                Assert.That(Section(node)?.ToString(Newtonsoft.Json.Formatting.None), Is.EqualTo("""{"offset":"+05:30"}"""));
                Assert.That(node.InLocalTime(Winter).ToString("HH:mm"),        Is.EqualTo("17:30"));
                Assert.That(told.Select(one => one.Origin),                    Is.EqualTo(new[] { "web:root" }));
            });

            // Nothing changed, nothing told; refused, nothing changed.
            Assert.That(node.TryUpdateLocalTime(now => now, out error, out _), Is.True, error);

            Assert.That(node.TryUpdateLocalTime(_ => new JObject(new JProperty("timeZone", "Europe/Berlin"), new JProperty("offset", "+01:00")), out error, out notSaved),
                        Is.False);

            Assert.Multiple(() => {
                Assert.That(error,                Does.Contain("leave out"));
                Assert.That(notSaved,             Is.False);
                Assert.That(node.LocalTime.Offset, Is.EqualTo(new TimeSpan(5, 30, 0)));
                Assert.That(told,                 Has.Count.EqualTo(1));
            });

            // Back to the machine's own.
            Assert.That(node.TryUpdateLocalTime(_ => new JObject(), out error, out _), Is.True, error);

            Assert.Multiple(() => {
                Assert.That(node.LocalTime.IsEmpty,           Is.True);
                Assert.That(node.InLocalTime(Winter),         Is.EqualTo(Winter.ToLocalTime()));
                Assert.That(Section(node)?.ToString(),        Is.EqualTo("{}"));
            });

        }

        #endregion

        #region ATransitionByHand_IsSettledWhenItComes_AndAfterAStartBeyondIt()

        /// <summary>
        /// At the transition set by hand the next offset becomes the offset and
        /// the transition is gone - in the file too - and a node started after
        /// it settles it at once.
        /// </summary>
        [Test]
        public void ATransitionByHand_IsSettledWhenItComes_AndAfterAStartBeyondIt()
        {

            var byHand  = new JObject(new JProperty("offset",          "+01:00"),
                                      new JProperty("nextOffset",      "+02:00"),
                                      new JProperty("nextTransition",  "2027-03-28T01:00:00Z"));

            var clock   = new ClockWithTimersByHand(Winter);
            var node    = Node(byHand, clock);
            var told    = new List<String?>();

            node.OnLocalTimeChanged += (configuration, origin) => told.Add(origin);

            clock.FireDue();

            Assert.That(node.LocalTime.NextTransition, Is.EqualTo(SpringForward), "settled before its time");

            // A day at a time, the clock asked again after each.
            for (var day = 0; day < 80 && node.LocalTime.NextTransition.HasValue; day++)
            {
                clock.Now += TimeSpan.FromDays(1);
                clock.FireDue();
            }

            Assert.Multiple(() => {
                Assert.That(node.LocalTime,                                    Is.EqualTo(new LocalTimeConfiguration(Offset: TimeSpan.FromHours(2))));
                Assert.That(Section(node)?.ToString(Newtonsoft.Json.Formatting.None), Is.EqualTo("""{"offset":"+02:00"}"""));
                Assert.That(told,                                              Is.EqualTo(new String?[] { null }), "the transition was not told, by nobody");
            });

            // Started after it, settled at once.
            var later   = new ClockWithTimersByHand(SpringForward.AddDays(3));
            var started = Node(byHand, later);

            Assert.That(started.LocalTimeNow.Offset, Is.EqualTo(TimeSpan.FromHours(2)), "the next offset was not in effect before the settling");

            later.FireDue();

            Assert.That(started.LocalTime, Is.EqualTo(new LocalTimeConfiguration(Offset: TimeSpan.FromHours(2))));

        }

        #endregion


        #region ThePagesAreToldTheLocalTime_AndChangeIt()

        /// <summary>
        /// GET and PUT /api/v1/configuration/localTime: what is set, what is in
        /// effect and the machine's own zone; a PUT replaces the section, a
        /// refused one answers 400 and changes nothing. "me" and the clock say
        /// the local time to show, and nothing while none is set.
        /// </summary>
        [Test]
        public async Task ThePagesAreToldTheLocalTime_AndChangeIt()
        {

            var node   = await Started();
            using var http = Client(node);

            var me     = await Send(http, "GET", "api/v1/auth/me");
            var read   = await Send(http, "GET", "api/v1/configuration/localTime");

            Assert.Multiple(() => {
                Assert.That(me.Status,                           Is.EqualTo(HttpStatusCode.OK), me.Text);
                Assert.That(me.JSON?["localTime"],               Is.Null, "a node without a local time named one");
                Assert.That(read.Status,                         Is.EqualTo(HttpStatusCode.OK), read.Text);
                Assert.That(read.JSON?["timeZone"],              Is.Null);
                Assert.That(read.JSON?["inEffect"],              Is.Not.Null);
                Assert.That(node.ClockJSON()["localTime"]?.Type, Is.EqualTo(JTokenType.Null));
            });

            var saved  = await Send(http, "PUT", "api/v1/configuration/localTime",
                                    new JObject(new JProperty("timeZone", "Asia/Singapore"),
                                                // What the page was shown comes back, and is not set.
                                                new JProperty("inEffect", new JObject())));

            Assert.Multiple(() => {
                Assert.That(saved.Status,                               Is.EqualTo(HttpStatusCode.OK), saved.Text);
                Assert.That(saved.JSON?["timeZone"]?.Value<String>(),   Is.EqualTo("Asia/Singapore"));
                Assert.That(saved.JSON?["inEffect"]?["offset"]?.Value<String>(), Is.EqualTo("+08:00"));
                Assert.That(Section(node)?.ToString(Newtonsoft.Json.Formatting.None), Is.EqualTo("""{"timeZone":"Asia/Singapore"}"""));
            });

            me = await Send(http, "GET", "api/v1/auth/me");

            Assert.Multiple(() => {
                Assert.That(me.JSON?["localTime"]?.ToString(Newtonsoft.Json.Formatting.None),          Is.EqualTo("""{"timeZone":"Asia/Singapore"}"""));
                Assert.That(node.ClockJSON()["localTime"]?.ToString(Newtonsoft.Json.Formatting.None),  Is.EqualTo("""{"timeZone":"Asia/Singapore"}"""));
            });

            var refused = await Send(http, "PUT", "api/v1/configuration/localTime",
                                     new JObject(new JProperty("timeZone", "Asia/Singapore"), new JProperty("offset", "+08:00")));

            Assert.Multiple(() => {
                Assert.That(refused.Status,         Is.EqualTo(HttpStatusCode.BadRequest), refused.Text);
                Assert.That(refused.Text,           Does.Contain("leave out"));
                Assert.That(node.LocalTime.TimeZone, Is.EqualTo("Asia/Singapore"));
            });

        }

        #endregion


        #region (helpers) Started() / Client(Node) / Send(...)

        private async Task<WWCPNode> Started()
        {

            Directory.CreateDirectory(directory);

            var configFile = Path.Combine(directory, WWCPConfigFile.DefaultFileName);

            File.WriteAllText(configFile, """{ "nts": { "groups": { "legal": { "enabled": false } } } }""");

            var node = await TestPorts.StartedOnFreshPorts(() => {

                           var made = new WWCPNode(HTTPPort:          TestPorts.Free(),
                                                   AccountsPath:      Path.Combine(directory, "accounts"),
                                                   ConfigFile:        new WWCPConfigFile(configFile),
                                                   CertificatesPath:  Path.Combine(directory, "certificates"),
                                                   LogToConsole:      false,
                                                   BridgeDebugLog:    false,
                                                   SSH:               new SSHSettings(OnByDefault: false));

                           _ = new PageAPI(made);

                           return made;

                       });

            nodes.Add(node);

            if (node.GeneratedPassword is String generated)
                password = generated;

            return node;

        }

        private HttpClient Client(WWCPNode Node)
        {

            var client = new HttpClient { BaseAddress = new Uri(Node.WebInterfaceURL.ToString()), Timeout = TimeSpan.FromSeconds(20) };

            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue(
                                                             "Basic",
                                                             Convert.ToBase64String(Encoding.UTF8.GetBytes($"{WWCPNode.DefaultAdminUser}:{password}"))
                                                         );

            return client;

        }

        private static async Task<(HttpStatusCode Status, JToken? JSON, String Text)> Send(HttpClient  HTTP,
                                                                                         String      Method,
                                                                                         String      Path,
                                                                                         JToken?     JSON = null)
        {

            using var request = new HttpRequestMessage(new HttpMethod(Method), Path);

            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

            if (JSON is not null)
                request.Content = new StringContent(JSON.ToString(), Encoding.UTF8, "application/json");

            using var response  = await HTTP.SendAsync(request);
            var text            = await response.Content.ReadAsStringAsync();

            JToken? json = null;

            try
            {
                json = text.Length > 0 ? JToken.Parse(text) : null;
            }
            catch (Exception)
            { }

            return (response.StatusCode, json, text);

        }

        #endregion

    }

}
