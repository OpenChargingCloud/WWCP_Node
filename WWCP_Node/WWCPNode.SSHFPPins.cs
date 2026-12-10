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

using cloud.charging.open.protocols.WWCP.Node.Logging;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.SecureShell;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node
{

    /// <summary>
    /// The kinds of SSH clients of a node whose host keys may be pinned from
    /// SSHFP records, as a change of those pins names them.
    /// </summary>
    public enum SSHFPClient
    {

        /// <summary>
        /// A time server: its key exchange of NTS, or its NTP, over SSH.
        /// </summary>
        TimeServer,

        /// <summary>
        /// A name server asked over SSH.
        /// </summary>
        NameServer,

        /// <summary>
        /// A configured SSH peer, whose connection is shared.
        /// </summary>
        SSHPeer,

        /// <summary>
        /// A file server: an SSH peer that log files go to and firmware comes
        /// from, over SFTP.
        /// </summary>
        FileServer,

        /// <summary>
        /// An "ssh://" connection of OCPP to a CSMS or another next hop.
        /// </summary>
        Connection

    }


    /// <summary>
    /// A change of the host keys a client of the node is held to from SSHFP
    /// records: the first adoption, or a replacement where the client follows
    /// updates - what goes into the metrological log, and is told to whoever
    /// listens; told to the CSMS as a security event where
    /// <see cref="SSHFPJudgement.Report"/> says (white paper "SSH Host Key
    /// Fingerprints in the DNS", section 8).
    /// </summary>
    /// <param name="Client">The kind of client.</param>
    /// <param name="Name">The name of its entry: the host name of a time server or a name server, the id of a peer, a file server or a connection.</param>
    /// <param name="Host">The host the records were looked up for.</param>
    /// <param name="Judgement">What the rules made of the key shown.</param>
    /// <param name="Timestamp">When.</param>
    public sealed record SSHFPPinsChange(SSHFPClient     Client,
                                         String          Name,
                                         String          Host,
                                         SSHFPJudgement  Judgement,
                                         DateTimeOffset  Timestamp)
    {

        /// <summary>
        /// What a security event says about it: "SSHFP level old -> new", the
        /// old pins "-" where none were (Q3, 2026-12-10).
        /// </summary>
        public String TechInfo

            => $"SSHFP {Judgement.CountedAt?.AsText() ?? "-"} " +
               $"{(Judgement.Before.Count > 0 ? String.Join(",", Judgement.Before) : "-")} -> " +
               $"{String.Join(",", Judgement.AdoptedPins)}";

        /// <summary>
        /// The change as JSON.
        /// </summary>
        public JObject ToJSON()

            => new (
                   new JProperty("client",     Client.ToString()),
                   new JProperty("name",       Name),
                   new JProperty("host",       Host),
                   new JProperty("outcome",    Judgement.Outcome.ToString()),
                   new JProperty("before",     new JArray(Judgement.Before)),
                   new JProperty("now",        new JArray(Judgement.AdoptedPins)),
                   new JProperty("countedAt",  Judgement.CountedAt?.AsText()),
                   new JProperty("report",     Judgement.Report),
                   new JProperty("why",        Judgement.Why),
                   new JProperty("timestamp",  Timestamp.ToString("o"))
               );

    }


    /// <summary>
    /// What the SSH clients of the node share of SSHFP: the answer looked up
    /// before a connection is made, the host key judged by it at the key
    /// exchange, and the pins adopted from it written down and told.
    /// </summary>
    /// <remarks>
    /// The host key is judged inside the key exchange, which cannot wait for
    /// the DNS: the records are looked up before, and what they come to is
    /// written into the configuration once the connection is had - a key
    /// shown by a server that then did not let the node in is not adopted.
    /// </remarks>
    public partial class WWCPNode
    {

        #region Events

        /// <summary>
        /// Host keys were adopted from SSHFP records, or replaced by them: the
        /// configuration holds the client to them from now on.
        /// </summary>
        public event Action<SSHFPPinsChange>?  OnSSHFPPinsChanged;

        #endregion


        #region (protected) SSHFPAnswerBeforeConnecting(Host, SSH, NotThrough, CancellationToken)

        /// <summary>
        /// The SSHFP records of the given host, judged at the level its entry
        /// asks for, where they are to be looked up before it is connected to
        /// - see <see cref="NTSServerSSH.NeedsSSHFPLookup"/>; otherwise null.
        /// </summary>
        /// <remarks>
        /// A lookup that fails is an answer that does not count, never a
        /// connection that fails: what the client does without one is what it
        /// did before there were SSHFP records.
        /// </remarks>
        /// <param name="Host">The host as it is dialled.</param>
        /// <param name="SSH">Its entry.</param>
        /// <param name="NotThrough">The name server not to ask: the one the host key is looked up of.</param>
        /// <param name="CancellationToken">A cancellation token.</param>
        protected async Task<SSHFPAnswer?> SSHFPAnswerBeforeConnecting(String             Host,
                                                                       NTSServerSSH       SSH,
                                                                       DNSServerConfig?   NotThrough,
                                                                       CancellationToken  CancellationToken)
        {

            if (!SSH.NeedsSSHFPLookup)
                return null;

            try
            {
                return await LookUpSSHFPAsync(Host, SSH.SSHFP, NotThrough, CancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (CancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception e)
            {
                return SSHFPAnswer.None(Host, $"its SSHFP records could not be looked up: {e.Message}");
            }

        }

        #endregion

        #region (protected static) BelievesWithSSHFP(SSH, HostKeyBlob, Host, Now, Answer, out Shown, out Why, out Verdict, out SSHFP)

        /// <summary>
        /// Whether the host key a server showed is one its entry holds it to -
        /// see <see cref="NTSServerSSH.Believes(Byte[], String, DateTimeOffset, out String, out String, out SSHHostKeyVerdict)"/>
        /// -, or one the SSHFP rules believe by the given answer: where nothing
        /// is configured for it, the pins adopted before, or the key named by
        /// records that count.
        /// </summary>
        /// <param name="SSH">Its entry.</param>
        /// <param name="HostKeyBlob">The host key as the server sent it.</param>
        /// <param name="Host">The name it was asked under.</param>
        /// <param name="Now">The time a certificate has to be valid at.</param>
        /// <param name="Answer">The SSHFP answer looked up before, or null where none was.</param>
        /// <param name="Shown">The SHA-256 fingerprint of the key it showed.</param>
        /// <param name="Why">Why it is believed, or why not.</param>
        /// <param name="Verdict">What it was believed by, or which way it was not.</param>
        /// <param name="SSHFP">What the SSHFP rules made of it, where they had a say; null where they had none.</param>
        protected static Boolean BelievesWithSSHFP(NTSServerSSH           SSH,
                                                   Byte[]                 HostKeyBlob,
                                                   String                 Host,
                                                   DateTimeOffset         Now,
                                                   SSHFPAnswer?           Answer,
                                                   out String             Shown,
                                                   out String             Why,
                                                   out SSHHostKeyVerdict  Verdict,
                                                   out SSHFPJudgement?    SSHFP)
        {

            var matched = SSH.Believes(HostKeyBlob, Host, Now, out Shown, out Why, out Verdict);

            SSHFP = null;

            // Pins or CAs somebody configured always win, and a shared
            // connection is believed by what its peer is held to.
            if (SSH.IsShared || SSH.IsPinned || SSH.SSHFP == SSHFPLevel.Off)
                return matched;

            var judgement = SSHFPRules.Judge(Shown, SSH.SSHFP, SSH.SSHFPUpdates, false, SSH.AdoptedPins, Answer);

            SSHFP = judgement;

            if (judgement.Outcome == SSHFPOutcome.NoAnswer)
            {
                Why = $"it is held to no host key and no CA, and {judgement.Why}";
                return false;
            }

            Why = judgement.Why;

            if (judgement.Believed)
            {
                Verdict = SSHHostKeyVerdict.Pinned;
                return true;
            }

            return false;

        }

        #endregion

        #region (protected) SSHFPPinsAdopted(Client, Name, Host, Judgement, What, Tags)

        /// <summary>
        /// Say that host keys were adopted from SSHFP records, or replaced by
        /// them, once they are written into the configuration: in the
        /// metrological log, whoever made it being the DNS, and to whoever
        /// listens.
        /// </summary>
        /// <param name="Client">The kind of client.</param>
        /// <param name="Name">The name of its entry.</param>
        /// <param name="Host">The host the records were looked up for.</param>
        /// <param name="Judgement">What the rules made of the key shown.</param>
        /// <param name="What">The client as the log line names it, e.g. "The time server ntp.example".</param>
        /// <param name="Tags">The tags of the log line.</param>
        protected void SSHFPPinsAdopted(SSHFPClient      Client,
                                        String           Name,
                                        String           Host,
                                        SSHFPJudgement   Judgement,
                                        String           What,
                                        params String[]  Tags)
        {

            var change = new SSHFPPinsChange(Client, Name, Host, Judgement, TimeProvider.GetUtcNow());

            Log.Metrological(Judgement.Outcome == SSHFPOutcome.Followed ? LogLevel.Warning : LogLevel.Notice,
                             $"{What} is held to the SSH host key {String.Join(", ", Judgement.AdoptedPins)} from now on" +
                             (Judgement.Before.Count > 0 ? $", and no longer to {String.Join(", ", Judgement.Before)}" : "") +
                             $": {Judgement.Why}{ChangeOrigin.By(ChangeOrigin.SSHFP)}" +
                             (Judgement.Report ? " - told to the CSMS." : "."),
                             change.ToJSON(),
                             [ .. Tags, "sshfp", "security" ]);

            Tell(OnSSHFPPinsChanged, listener => listener(change), $"{What} is held to host keys from SSHFP records", "ssh");

        }

        #endregion

        #region (protected static) WithoutAdoptedPins(SSH)

        /// <summary>
        /// The entry as it is compared to tell whether a client's connection
        /// is another one now: without the pins adopted from SSHFP, which are
        /// written while that connection goes on - it is the one that showed
        /// the key they hold it to.
        /// </summary>
        protected static NTSServerSSH? WithoutAdoptedPins(NTSServerSSH? SSH)

            => SSH is null || SSH.AdoptedPins.Count == 0
                   ? SSH
                   : SSH.WithAdoptedPins([]);

        #endregion

        #region (internal static) SSHFPPinsChangeOf(Was, Now)

        /// <summary>
        /// How the host keys a server over SSH is held to from SSHFP changed by
        /// a save, as a sentence ends with it; null where they did not. The
        /// order they are written in is no change.
        /// </summary>
        internal static String? SSHFPPinsChangeOf(NTSServerSSH?  Was,
                                                  NTSServerSSH?  Now)
        {

            var was = (Was is { IsShared: false } ? Was.AdoptedPins : []).Order(StringComparer.Ordinal).ToArray();
            var now = (Now is { IsShared: false } ? Now.AdoptedPins : []).Order(StringComparer.Ordinal).ToArray();

            if (was.SequenceEqual(now, StringComparer.Ordinal))
                return null;

            return now.Length == 0
                       ? $"no longer held to the SSH host keys adopted from SSHFP ({String.Join(", ", was)})"
                 : was.Length == 0
                       ? $"held to the SSH host keys {String.Join(", ", now)} as adopted from SSHFP from now on"
                       : $"held to the SSH host keys {String.Join(", ", now)} as adopted from SSHFP from now on, and was to {String.Join(", ", was)} before";

        }

        #endregion

        #region (protected static) SameButForAdoptedPins(A, B)

        /// <summary>
        /// Whether two entries say the same but for the pins adopted from SSHFP:
        /// compared as JSON, as a record compares the lists it holds as
        /// references.
        /// </summary>
        protected static Boolean SameButForAdoptedPins(NTSServerSSH?  A,
                                                       NTSServerSSH?  B)

            => WithoutAdoptedPins(A)?.ToJSON().ToString(Newtonsoft.Json.Formatting.None) ==
               WithoutAdoptedPins(B)?.ToJSON().ToString(Newtonsoft.Json.Formatting.None);

        #endregion

        #region (protected static) KeepingAdoptedPins(Was, Now, Said)

        /// <summary>
        /// The entry a save sends, with the pins adopted from SSHFP it had before
        /// where the save does not say "sshfpHostKeyPins": a page or a tool that
        /// knows nothing of them does not take them away - an empty list does.
        /// </summary>
        /// <param name="Was">The entry before the save, or null.</param>
        /// <param name="Now">The entry the save sends.</param>
        /// <param name="Said">The "ssh" object the save sent, or null.</param>
        public static NTSServerSSH KeepingAdoptedPins(NTSServerSSH?  Was,
                                                      NTSServerSSH   Now,
                                                      JObject?       Said)

            => Was is not null                               &&
               Was.AdoptedPins.Count > 0                     &&
               Now.AdoptedPins.Count == 0                    &&
               Said?["sshfpHostKeyPins"] is null             &&
               !Now.IsShared                                 &&
               !Now.IsPinned                                 &&
               Now.SSHFP != SSHFPLevel.Off

                   ? Now.WithAdoptedPins(Was.AdoptedPins)
                   : Now;

        #endregion

        #region (protected static) KeepingAdoptedPins(Was, Servers, Now, Said)

        /// <summary>
        /// The name servers over SSH a save sends, each with the pins adopted
        /// from SSHFP it had before where the save does not say
        /// "sshfpHostKeyPins" for it - see <see cref="KeepingAdoptedPins(NTSServerSSH?, NTSServerSSH, JObject?)"/>.
        /// </summary>
        /// <param name="Was">How the name servers are asked over SSH before the save.</param>
        /// <param name="Servers">The name servers the save sends, in its order.</param>
        /// <param name="Now">How the save asks them over SSH.</param>
        /// <param name="Said">The "servers" the save sent, in the same order.</param>
        protected static IReadOnlyDictionary<DNSServerConfig, NTSServerSSH> KeepingAdoptedPins(IReadOnlyDictionary<DNSServerConfig, NTSServerSSH>  Was,
                                                                                               IReadOnlyList<DNSServerConfig>                      Servers,
                                                                                               IReadOnlyDictionary<DNSServerConfig, NTSServerSSH>  Now,
                                                                                               JArray                                              Said)
        {

            var kept = new Dictionary<DNSServerConfig, NTSServerSSH>(Now);

            for (var index = 0; index < Servers.Count; index++)
                if (Now.TryGetValue(Servers[index], out var ssh))
                    kept[Servers[index]] = KeepingAdoptedPins(Was.GetValueOrDefault(Servers[index]),
                                                              ssh,
                                                              (Said.ElementAtOrDefault(index) as JObject)?["ssh"] as JObject);

            return kept;

        }

        #endregion

    }

}
