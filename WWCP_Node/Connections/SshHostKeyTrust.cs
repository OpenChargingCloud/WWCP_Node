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

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.SSH;

using cloud.charging.open.protocols.WWCP.Node.SecureShell;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Connections
{

    /// <summary>
    /// Whether an ssh:// connection learns the host key of its server at the
    /// first handshake, where it pins none (white paper "OCPP-over-SSH",
    /// decision 4).
    /// </summary>
    public enum SshTrustOnFirstUse
    {

        /// <summary>
        /// Never: a connection without a pin is not connected.
        /// </summary>
        None,

        /// <summary>
        /// The host key of the first handshake is learned, on probation until
        /// a signed pin set confirms it.
        /// </summary>
        HostKey,

        /// <summary>
        /// The host key of the first handshake is written down and not
        /// believed: nothing goes over the connection until an admin confirmed
        /// it, or a signed pin set pins it (mDNS-Concept.md, B.4). What a
        /// connection to a host under ".local" does where it says nothing (Q2).
        /// </summary>
        Ask

    }


    /// <summary>
    /// What a host key that matches none of the pins leads to (white paper
    /// "OCPP-over-SSH", decision 15).
    /// </summary>
    public enum SshOnPinMismatch
    {

        /// <summary>
        /// The server is not believed. The default, and the only value for the
        /// field.
        /// </summary>
        Refuse,

        /// <summary>
        /// The server is believed, and the mismatch is reported to the CSMS
        /// and entered in the security log.
        /// </summary>
        Record,

        /// <summary>
        /// The server is believed, and the mismatch is entered in the security
        /// log only.
        /// </summary>
        Accept

    }


    /// <summary>
    /// How an ssh:// connection believes its server beyond its pins, as the
    /// page or the API sends it: each as written, checked by the connection.
    /// </summary>
    /// <param name="TrustOnFirstUse">"None" or "HostKey"; nothing for "None".</param>
    /// <param name="OnPinMismatch">"Refuse", "Record" or "Accept"; nothing for "Refuse".</param>
    /// <param name="ProbationSeconds">How long a learned host key waits for a signed pin set; nothing for 600 s.</param>
    public sealed record SshTrustSettings(String?  TrustOnFirstUse,
                                          String?  OnPinMismatch,
                                          Int64?   ProbationSeconds);


    /// <summary>
    /// How an ssh:// connection takes SSHFP records, as the page or the API
    /// sends it: what is not said stays as it is.
    /// </summary>
    /// <param name="Level">"off", "any", "resolver" or "dnssec"; nothing to keep it.</param>
    /// <param name="Updates">"keep", "follow" or "followAndReport"; nothing to keep it.</param>
    /// <param name="SaysAdoptedPins">Whether the host keys adopted from SSHFP records are said: a page or a tool that knows nothing of them keeps them.</param>
    /// <param name="AdoptedPins">The host keys adopted, where they are said; none to forget them.</param>
    public sealed record SshFPSettings(String?                 Level,
                                       String?                 Updates,
                                       Boolean                 SaysAdoptedPins,
                                       IReadOnlyList<String>?  AdoptedPins);


    /// <summary>
    /// Whether to believe the host key the server of an ssh:// connection
    /// shows: one of the keys pinned; or, where none is, one adopted from SSHFP
    /// records before or named by records that count now; or, where they say
    /// nothing, the one learned on first use and on probation; or, where trust
    /// on first use is configured and nothing was learned yet, the first one
    /// shown.
    /// </summary>
    /// <remarks>
    /// <para>
    /// One per connection this node makes, and handed to its client for every attempt
    /// it makes: the first connection, and every one after a drop. What it was
    /// shown is kept, so that the station can say which key it was - on the
    /// page, after a test, and when it learns one.
    /// </para>
    /// <para>
    /// A key that matches none of the pins is refused, unless the connection
    /// says to record or accept a mismatch - and never where a password may be
    /// sent: a password does not reach a server that is not believed. A host
    /// key pin is the only check of the server, so what a mismatch lets in is
    /// whoever answered.
    /// </para>
    /// </remarks>
    public sealed class SshHostKeyTrust
    {

        #region Data

        private          HostKeyPolicy?  policy;
        private readonly Object          lockObject  = new ();
        private          String?         learned;
        private          Byte[]?         lastShown;
        private          Boolean         refused;
        private          Boolean         mismatched;
        private          String?         awaiting;
        private          Boolean         isAwaiting;
        private          String?         certificateRefused;
        private          Boolean         certifiedLast;
        private readonly TimeProvider    clock;

        private          IReadOnlyList<String>  adoptedPins;
        private          SSHFPAnswer?           sshfpAnswer;
        private          SSHFPJudgement?        sshfpLast;
        private          SSHFPJudgement?        sshfpToAdopt;
        private          String?                sshfpNoPassword;
        private          String?                sshfpRefusalTold;

        #endregion

        #region Properties

        /// <summary>
        /// The host keys pinned - fingerprints or public-key lines - in the
        /// order they were written; none where nothing is pinned.
        /// </summary>
        public IReadOnlyList<String>  Pins                 { get; private set; }

        /// <summary>
        /// The host keys pinned, as one text for a sentence - or null where
        /// none is.
        /// </summary>
        public String?                Pinned

            => IsHeld
                   ? String.Join(", ", Pins.Concat(CAs.Select(ca => $"the CA {ca}")))
                   : null;

        /// <summary>
        /// The SSH CAs whose host certificates for the host are believed, by
        /// their SHA-256 fingerprints; none where none is.
        /// </summary>
        public IReadOnlyList<String>  CAs                  { get; private set; }

        /// <summary>
        /// Whether the server is held to a host key or a CA: nothing is learned
        /// on first use then.
        /// </summary>
        public Boolean                IsHeld

            => Pins.Count > 0 || CAs.Count > 0;

        /// <summary>
        /// Whether the host key of the first handshake is learned where
        /// nothing is pinned.
        /// </summary>
        public SshTrustOnFirstUse     TrustOnFirstUse      { get; }

        /// <summary>
        /// What a host key that matches none of the pins leads to.
        /// </summary>
        public SshOnPinMismatch       OnPinMismatch        { get; }

        /// <summary>
        /// Whether a password may be sent to this server: a mismatch is then
        /// always refused.
        /// </summary>
        public Boolean                PasswordMayBeSent      { get; }

        /// <summary>
        /// The server's host name, as the connection names it.
        /// </summary>
        public String                 Host                 { get; }

        /// <summary>
        /// The server's port.
        /// </summary>
        public IPPort                 Port                 { get; }

        /// <summary>
        /// The SHA-256 fingerprint of the host key learned on first use, which
        /// is on probation - or null.
        /// </summary>
        public String?                Learned
        {
            get
            {
                lock (lockObject)
                    return learned;
            }
        }

        /// <summary>
        /// Whether the server is believed by a key learned on first use that no
        /// signed pin set confirmed yet.
        /// </summary>
        public Boolean                OnProbation

            => !IsHeld && !HeldBySSHFP && Learned is not null;

        /// <summary>
        /// Which SSHFP answers may name the host key where no host key and no
        /// CA is configured (white paper "SSH Host Key Fingerprints in the
        /// DNS"); <see cref="SSHFPLevel.Off"/> where none may.
        /// </summary>
        public SSHFPLevel             SSHFP                { get; }

        /// <summary>
        /// What changed SSHFP records do to the host keys adopted from them.
        /// </summary>
        public SSHFPUpdates           SSHFPUpdates         { get; }

        /// <summary>
        /// The host keys adopted from SSHFP records, as SHA-256 fingerprints;
        /// none where none was.
        /// </summary>
        public IReadOnlyList<String>  AdoptedPins
        {
            get
            {
                lock (lockObject)
                    return adoptedPins;
            }
        }

        /// <summary>
        /// The SSHFP answer looked up before the next handshake, judged at
        /// <see cref="SSHFP"/>; null where none was looked up. Set by the node
        /// before it connects, and again after a drop, so that the client
        /// coming back by itself judges by records not older than the drop.
        /// </summary>
        public SSHFPAnswer?           SSHFPAnswer
        {
            get
            {
                lock (lockObject)
                    return sshfpAnswer;
            }
            set
            {
                lock (lockObject)
                    sshfpAnswer = value;
            }
        }

        /// <summary>
        /// Whether the SSHFP records of the server are to be looked up before
        /// it is connected to: where nothing is configured for it, its name
        /// can have records, and nothing was adopted yet or updates are
        /// followed.
        /// </summary>
        public Boolean                NeedsSSHFPLookup

            => !IsHeld &&
               SSHFPRules.HasRecords(Host) &&
               SSHFPRules.NeedsLookup(SSHFP, SSHFPUpdates, false, AdoptedPins);

        /// <summary>
        /// What the SSHFP rules made of the host key shown last; null where
        /// they had no say - pins or CAs are configured, or SSHFP is off.
        /// </summary>
        public SSHFPJudgement?        SSHFPJudged
        {
            get
            {
                lock (lockObject)
                    return sshfpLast;
            }
        }

        /// <summary>
        /// Whether the server was believed last by the SSHFP rules: by a host
        /// key adopted from SSHFP records, before or now. Nothing was learned
        /// then, and nothing is on probation.
        /// </summary>
        public Boolean                HeldBySSHFP
        {
            get
            {
                lock (lockObject)
                    return sshfpLast is { Believed: true };
            }
        }

        /// <summary>
        /// The SHA-256 fingerprint of the host key shown last - of the key a
        /// host certificate certifies, where it showed one -; null before any.
        /// </summary>
        public String?                Shown
        {
            get
            {
                lock (lockObject)
                    return lastShown is null ? null : SshFingerprint.Sha256(KeyOf(lastShown));
            }
        }

        /// <summary>
        /// Whether the host key shown last was believed by a host certificate
        /// of one of the CAs, rather than by a pinned key.
        /// </summary>
        public Boolean                Certified
        {
            get
            {
                lock (lockObject)
                    return certifiedLast;
            }
        }

        /// <summary>
        /// The host key shown last as it was shown - a certificate, where it
        /// showed one -; null before any.
        /// </summary>
        public Byte[]?                ShownBlob
        {
            get
            {
                lock (lockObject)
                    return lastShown;
            }
        }

        /// <summary>
        /// The kind of the host key shown last - "ssh-ed25519" - or null before
        /// any.
        /// </summary>
        public String?                ShownKind
        {
            get
            {
                lock (lockObject)
                    return lastShown is null ? null : new SshPublicKey(lastShown).Algorithm;
            }
        }

        /// <summary>
        /// The SHA-256 fingerprint of the host key that waits for an admin to
        /// confirm it, where the connection trusts on first use by asking - or
        /// null.
        /// </summary>
        public String?                Awaiting
        {
            get
            {
                lock (lockObject)
                    return awaiting;
            }
        }

        /// <summary>
        /// Whether the host key shown last was turned away because it waits
        /// for an admin to confirm it, rather than because it is the wrong one.
        /// </summary>
        public Boolean                IsAwaiting
        {
            get
            {
                lock (lockObject)
                    return isAwaiting;
            }
        }

        /// <summary>
        /// Whether the host key shown last was turned away.
        /// </summary>
        public Boolean                Refused
        {
            get
            {
                lock (lockObject)
                    return refused;
            }
        }

        /// <summary>
        /// Whether the host key shown last was turned away by the SSHFP rules
        /// while the connection follows its records: no final answer, as the
        /// records may name the key only later - a server whose key was
        /// rotated before its new records reached the name servers. The
        /// connection keeps trying, looks the records up again before every
        /// attempt, and adopts the key once records that count name it (Achim,
        /// 2026-12-11). With <see cref="SSHFPUpdates.Keep"/>, and where a
        /// password could be sent to a server only an answer at Any vouches
        /// for, the refusal stays final.
        /// </summary>
        public Boolean                WaitsForSSHFPRecords
        {
            get
            {
                lock (lockObject)
                    return WaitsForSSHFPRecordsLocked;
            }
        }

        private Boolean               WaitsForSSHFPRecordsLocked

            => refused                                          &&
               !IsHeld                                          &&
               sshfpNoPassword is null                          &&
               sshfpLast is { Outcome: SSHFPOutcome.Mismatch }  &&
               SSHFPUpdates != SSHFPUpdates.Keep;

        /// <summary>
        /// Whether the host key shown last was turned away for good: trying
        /// again would not change it - see <see cref="WaitsForSSHFPRecords"/>
        /// for the one refusal that is not.
        /// </summary>
        public Boolean                RefusalIsFinal
        {
            get
            {
                lock (lockObject)
                    return refused && !WaitsForSSHFPRecordsLocked;
            }
        }

        /// <summary>
        /// Whether the host key shown last matched none of the pins, and was
        /// believed all the same, as the connection's OnPinMismatch said.
        /// </summary>
        public Boolean                Mismatched
        {
            get
            {
                lock (lockObject)
                    return mismatched;
            }
        }

        #endregion

        #region Events

        /// <summary>
        /// A host key was turned away: none of the pins, not the one learned,
        /// or nothing to believe a server by at all.
        /// </summary>
        public event Action<String>?  OnRefused;

        /// <summary>
        /// A host key was learned on first use, by its SHA-256 fingerprint: it
        /// is on probation from now on.
        /// </summary>
        public event Action<String>?  OnLearned;

        /// <summary>
        /// A host key that matches none of the pins was believed all the same,
        /// as OnPinMismatch said: the sentence that says which.
        /// </summary>
        public event Action<String>?  OnMismatchTolerated;

        /// <summary>
        /// A host key was shown that waits for an admin to confirm it: its
        /// fingerprint, the one that waited before where it is another one
        /// (Q7), and whether it waits from now on rather than since an earlier
        /// handshake. At every handshake that shows one.
        /// </summary>
        public event Action<String, String?, Boolean>?  OnAwaiting;

        /// <summary>
        /// The server was believed by a host certificate of one of its CAs: the
        /// host key as it was shown, the certificate. At every handshake.
        /// </summary>
        public event Action<Byte[]>?  OnCertified;

        #endregion

        #region Constructor(s)

        /// <summary>
        /// The trust of one connection.
        /// </summary>
        /// <param name="Pins">The host keys pinned, as the connection was checked to have them; none where nothing is pinned.</param>
        /// <param name="Learned">The fingerprint of a host key learned on first use and still on probation; null for none.</param>
        /// <param name="TrustOnFirstUse">Whether to learn the first host key shown where nothing is pinned or learned.</param>
        /// <param name="OnPinMismatch">What a host key that matches none of the pins leads to.</param>
        /// <param name="PasswordMayBeSent">Whether a password may be sent to the server, so that a mismatch is always refused.</param>
        /// <param name="Host">The server's host name.</param>
        /// <param name="Port">The server's port.</param>
        /// <param name="Awaiting">The fingerprint of a host key that waits for an admin to confirm it; null for none.</param>
        /// <param name="CAs">The SHA-256 fingerprints of the SSH CAs whose host certificates for the host are believed; none for none.</param>
        /// <param name="Clock">The clock a host certificate has to be valid by; the system's for none.</param>
        /// <param name="SSHFP">Which SSHFP answers may name the host key where nothing is configured; off for none.</param>
        /// <param name="SSHFPUpdates">What changed SSHFP records do to the host keys adopted from them.</param>
        /// <param name="AdoptedPins">The host keys adopted from SSHFP records before; none for none.</param>
        public SshHostKeyTrust(IReadOnlyList<String>   Pins,
                               String?                 Learned,
                               SshTrustOnFirstUse      TrustOnFirstUse,
                               SshOnPinMismatch        OnPinMismatch,
                               Boolean                 PasswordMayBeSent,
                               String                  Host,
                               IPPort                  Port,
                               String?                 Awaiting      = null,
                               IReadOnlyList<String>?  CAs           = null,
                               TimeProvider?           Clock         = null,
                               SSHFPLevel              SSHFP         = SSHFPLevel.Off,
                               SSHFPUpdates            SSHFPUpdates  = SSHFPExtensions.DefaultUpdates,
                               IReadOnlyList<String>?  AdoptedPins   = null)
        {

            this.CAs              = CAs ?? [];
            this.clock            = Clock ?? TimeProvider.System;
            this.SSHFP            = SSHFP;
            this.SSHFPUpdates     = SSHFPUpdates;
            this.adoptedPins      = AdoptedPins ?? [];

            var held              = Pins.Count > 0 || this.CAs.Count > 0;

            this.awaiting         = held ? null : Awaiting;

            this.Pins             = Pins;
            this.learned          = held ? null : Learned;
            this.TrustOnFirstUse  = TrustOnFirstUse;
            this.OnPinMismatch    = OnPinMismatch;
            this.PasswordMayBeSent  = PasswordMayBeSent;
            this.Host             = Host;
            this.Port             = Port;
            this.policy           = Pins.Count > 0
                                        ? HostKeyPolicy.Pin([.. Pins])
                                        : null;

        }

        #endregion


        #region Verify(HostKeyBlob)

        /// <summary>
        /// Whether to believe the given host key: what the SSH client asks
        /// before it signs in.
        /// </summary>
        public Boolean Verify(Byte[] HostKeyBlob)
        {

            Boolean  believed;
            String?  learnedNow     = null;
            String?  tolerated      = null;
            String?  awaitingNow    = null;
            String?  awaitedBefore  = null;
            var      awaitingIsNew  = false;

            var certified = false;

            lock (lockObject)
            {

                lastShown           = HostKeyBlob;
                mismatched          = false;
                isAwaiting          = false;
                certificateRefused  = null;
                certifiedLast       = false;
                sshfpLast           = null;
                sshfpNoPassword     = null;

                // Pins and CAs somebody configured always win; where there are
                // none, SSHFP records come before what is learned on first use
                // (Achim, 2026-12-10). Of a certificate, the key it certifies.
                var sshfp = !IsHeld && SSHFP != SSHFPLevel.Off
                                ? SSHFPRules.Judge(SshFingerprint.Sha256(KeyOf(HostKeyBlob)), SSHFP, SSHFPUpdates, false, adoptedPins, sshfpAnswer)
                                : null;

                sshfpLast     = sshfp;

                // Only what the handshake judged last: an attempt that failed
                // after another one adopted a key leaves nothing to write.
                sshfpToAdopt  = sshfp is { Changed: true } ? sshfp : null;

                if (IsHeld)
                {

                    // A pinned key believes a server that shows it certified.
                    var key   = KeyOf(HostKeyBlob);

                    believed  = policy is not null &&
                                (policy.Verify(Host, Port, HostKeyBlob) ||
                                 (key != HostKeyBlob && policy.Verify(Host, Port, key)));

                    if (!believed && CAs.Count > 0)
                    {
                        believed       = IsCertified(HostKeyBlob, out certificateRefused);
                        certified      = believed;
                        certifiedLast  = believed;
                    }

                    if (!believed && OnPinMismatch != SshOnPinMismatch.Refuse && !PasswordMayBeSent)
                    {
                        believed    = true;
                        mismatched  = true;
                        tolerated   = $"its server showed the host key {new SshPublicKey(HostKeyBlob).Algorithm} {SshFingerprint.Sha256(HostKeyBlob)}, " +
                                      $"which is none of those pinned ({Pinned}), and it was believed all the same, as OnPinMismatch says " +
                                      $"'{OnPinMismatch}'; a host key pin is the only check of the server, so it may be anybody";
                    }

                }

                // What the SSHFP rules believe - a key adopted before, or one
                // records that count name - is believed as a pinned one: nothing
                // is learned, nothing waits. What they refuse is a mismatch, as
                // of a pinned key, and trust on first use is never tried then.
                // A key they adopt now is written down once the login worked.
                else if (sshfp is not null && sshfp.Outcome != SSHFPOutcome.NoAnswer)
                {

                    believed = sshfp.Believed;

                    // A password is never sent to a server that nothing but an
                    // answer counting at Any vouches for: whoever answered for
                    // the name would get it (white paper, section 4).
                    if (believed && sshfp.Changed && sshfp.CountedAt == SSHFPLevel.Any && PasswordMayBeSent)
                    {
                        believed         = false;
                        sshfpToAdopt     = null;
                        sshfpNoPassword  = $"{sshfp.Why}; but those records count only at Any, and a password is never sent to a server " +
                                            "that nothing more vouches for: pin its host key, or let the records count at Resolver or DNSSEC";
                    }

                    else if (believed)
                    {

                        learned   = null;
                        awaiting  = null;
                    }

                    else if (OnPinMismatch != SshOnPinMismatch.Refuse && !PasswordMayBeSent)
                    {
                        believed    = true;
                        mismatched  = true;
                        tolerated   = $"its server showed the host key {new SshPublicKey(HostKeyBlob).Algorithm} {SshFingerprint.Sha256(KeyOf(HostKeyBlob))}, " +
                                      $"which the SSHFP rules do not believe ({sshfp.Why}), and it was believed all the same, as OnPinMismatch says " +
                                      $"'{OnPinMismatch}'; a host key pin is the only check of the server, so it may be anybody";
                    }

                }

                else if (learned is not null)
                    believed = learned == SshFingerprint.Sha256(HostKeyBlob);

                // Written down and not believed, whichever key it is: the one
                // waiting, or another one, which takes its place (Q7).
                else if (TrustOnFirstUse == SshTrustOnFirstUse.Ask)
                {

                    var shown   = SshFingerprint.Sha256(HostKeyBlob);

                    awaitingIsNew  = awaiting != shown;
                    awaitedBefore  = awaitingIsNew ? awaiting : null;
                    awaiting       = shown;
                    awaitingNow    = shown;

                    isAwaiting  = true;
                    believed    = false;

                }

                else if (TrustOnFirstUse == SshTrustOnFirstUse.HostKey)
                {
                    learned     = SshFingerprint.Sha256(HostKeyBlob);
                    learnedNow  = learned;
                    believed    = true;
                }

                else
                    believed = false;

                refused = !believed;

                // A server believed again ends the run of refusals that were
                // told once: the next one is told again.
                if (believed)
                    sshfpRefusalTold = null;

            }

            if (certified)
                OnCertified?.Invoke(HostKeyBlob);

            if (learnedNow is not null)
                OnLearned?.Invoke(learnedNow);

            if (tolerated is not null)
                OnMismatchTolerated?.Invoke(tolerated);

            if (awaitingNow is not null)
                OnAwaiting?.Invoke(awaitingNow, awaitedBefore, awaitingIsNew);

            // Waiting is not a refusal of the server: it is a question to an
            // admin, and asked by OnAwaiting.
            if (!believed && !IsAwaiting)
                OnRefused?.Invoke(WhyRefused());

            return believed;

        }

        #endregion

        #region IsHeldTo(HostKeyBlob)

        /// <summary>
        /// Whether the given host key is one of those pinned, or certified by
        /// one of the CAs: not one that is tolerated, learned on first use or
        /// adopted from SSHFP records. Asks only, and judges nothing.
        /// </summary>
        public Boolean IsHeldTo(Byte[] HostKeyBlob)
        {
            lock (lockObject)
            {

                var key = KeyOf(HostKeyBlob);

                return (policy is not null &&
                        (policy.Verify(Host, Port, HostKeyBlob) ||
                         (key != HostKeyBlob && policy.Verify(Host, Port, key)))) ||
                       (CAs.Count > 0 && IsCertified(HostKeyBlob, out _));

            }
        }

        #endregion

        #region TakePins(Pins, CAs = null)

        /// <summary>
        /// Believe the server by the given pins and CAs from now on - those of a signed pin set - and forget what
        /// was learned: the next handshake is held to them.
        /// </summary>
        public void TakePins(IReadOnlyList<String>   Pins,
                             IReadOnlyList<String>?  CAs   = null)
        {
            lock (lockObject)
            {
                this.Pins      = Pins;
                this.CAs       = CAs ?? [];
                this.policy    = Pins.Count > 0 ? HostKeyPolicy.Pin([.. Pins]) : null;
                this.learned   = null;
                this.awaiting  = null;

                // Held to what was signed from now on: the SSHFP rules have no
                // say, and what they adopted stays as it is (Q4).
                this.sshfpLast     = null;
                this.sshfpToAdopt  = null;
            }
        }

        #endregion

        #region TellsRefusal()

        /// <summary>
        /// Whether the refusal of the host key shown last is to be told - in
        /// the security log, and to the CSMS: every final one; of those that
        /// wait for SSHFP records, the first of a run in which the server
        /// shows that key, not every attempt of a connection that keeps
        /// trying. A key believed in between, or another key shown, starts a
        /// run of its own.
        /// </summary>
        public Boolean TellsRefusal()
        {
            lock (lockObject)
            {

                if (!refused)
                    return false;

                if (!WaitsForSSHFPRecordsLocked)
                    return true;

                var shown = lastShown is not null
                                ? SshFingerprint.Sha256(KeyOf(lastShown))
                                : "";

                if (sshfpRefusalTold == shown)
                    return false;

                sshfpRefusalTold = shown;

                return true;

            }
        }

        #endregion

        #region TakeSSHFPAdoption()

        /// <summary>
        /// The host key the SSHFP rules adopted in the last handshake - first
        /// or in place of those adopted before -, to be written down now that
        /// the login worked; null where they adopted none. From now on it is
        /// the one adopted, so that the next handshake finds it there.
        /// </summary>
        public SSHFPJudgement? TakeSSHFPAdoption()
        {
            lock (lockObject)
            {

                var judgement = sshfpToAdopt;

                sshfpToAdopt = null;

                if (judgement is not null)
                    adoptedPins = judgement.AdoptedPins;

                return judgement;

            }
        }

        #endregion

        #region (private) IsCertified(HostKeyBlob, out Why) / (private static) KeyOf(HostKeyBlob)

        /// <summary>
        /// Whether the host key shown is a host certificate for the host, valid
        /// now, signed by one of the CAs - or why it is not one. Called under
        /// the lock.
        /// </summary>
        private Boolean IsCertified(Byte[] HostKeyBlob, out String? Why)
        {

            Why = null;

            if (!SshCertificate.TryParse(HostKeyBlob, out var certificate) || certificate is null)
                return false;

            var ca = certificate.CaFingerprint;

            if (!CAs.Any(trusted => String.Equals(trusted, ca, StringComparison.Ordinal)))
            {
                Why = $"its host certificate was signed by {ca}, which is none of its CAs";
                return false;
            }

            var validation = SshCertificateValidator.Validate(
                                 certificate,
                                 SshCertType.Host,
                                 Host,
                                 new SshCertificateAuthorityTrust().TrustCA(certificate.SignatureKey),
                                 clock.GetUtcNow()
                             );

            if (!validation.IsValid)
            {
                Why = $"its host certificate of {ca} is not valid for {Host} now: {validation.Reason}";
                return false;
            }

            return true;

        }

        /// <summary>
        /// The key a host certificate certifies, or the host key itself.
        /// </summary>
        private static Byte[] KeyOf(Byte[] HostKeyBlob)

            => SshCertificate.TryParse(HostKeyBlob, out var certificate) && certificate is not null
                   ? certificate.SubjectPublicKey
                   : HostKeyBlob;

        #endregion

        #region Forget()

        /// <summary>
        /// Forget the host key learned on first use: the next handshake learns
        /// again, as after a probation that ran out.
        /// </summary>
        public void Forget()
        {
            lock (lockObject)
            {
                if (!IsHeld)
                    learned = null;
            }
        }

        #endregion

        #region WhyRefused()

        /// <summary>
        /// The sentence that says which key was shown and which one was
        /// expected.
        /// </summary>
        public String WhyRefused()
        {

            lock (lockObject)
            {

                var shown = lastShown is null
                                ? "no host key"
                                : $"the host key {new SshPublicKey(lastShown).Algorithm} {SshFingerprint.Sha256(KeyOf(lastShown))}";

                if (IsHeld)
                    return $"its server showed {shown}, which is none of those it is held to ({Pinned})" +
                           (certificateRefused is not null
                                ? $": {certificateRefused}"
                                : "") +
                           (OnPinMismatch != SshOnPinMismatch.Refuse && PasswordMayBeSent
                                ? $"; OnPinMismatch says '{OnPinMismatch}', but a password is never sent to a server that is not believed"
                                : "");

                if (sshfpNoPassword is not null)
                    return sshfpNoPassword;

                // The reason names the key shown already.
                if (sshfpLast is { Outcome: SSHFPOutcome.Mismatch } sshfp)
                    return sshfp.Why +
                           (OnPinMismatch != SshOnPinMismatch.Refuse && PasswordMayBeSent
                                ? $"; OnPinMismatch says '{OnPinMismatch}', but a password is never sent to a server that is not believed"
                                : "");

                if (learned is not null)
                    return $"its server showed {shown}, which is not the one learned on its first connection ({learned}), " +
                            "still on probation";

                if (TrustOnFirstUse == SshTrustOnFirstUse.Ask)
                    return $"its server showed {shown}, which waits for an admin to confirm it - nothing goes over the connection until " +
                            "then";

                return $"its server showed {shown}, and nothing says which one to believe: no host key is pinned, " +
                       (sshfpLast is { Outcome: SSHFPOutcome.NoAnswer } none
                            ? $"{none.Why}, "
                            : "") +
                        "and trust on first use is off";

            }

        }

        #endregion

    }

}
