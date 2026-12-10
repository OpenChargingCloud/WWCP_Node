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

using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text.RegularExpressions;

using Newtonsoft.Json.Linq;

using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.X509;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.PKI;

using cloud.charging.open.protocols.WWCP.Node.Logging;

#endregion

namespace cloud.charging.open.protocols.WWCP.Node.Certificates
{

    /// <summary>
    /// The server keys of this node's listeners: keys made here that the
    /// clients of a listener may pin, each presented in a self-signed carrier
    /// certificate made from it, each with an optional start and end - and of
    /// those that are valid now, the newest one presented.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>Two, three or more keys, and nothing automatic</b> (Achim,
    /// 2026-12-07; Key Pins Specification, section 9, rule 1). A listener
    /// holds as many keys as its operator wants, each valid from its start -
    /// from when it was made, where it has none - until its end, none where it
    /// has none. A handshake presents the newest key that is already valid:
    /// the one with the latest start. A key whose start lies ahead is not
    /// presented before it, one whose end passed is not presented again and
    /// is kept until somebody takes it out; nothing is switched, ended or
    /// taken out because another key was made or is presented. Where no key of
    /// a listener is valid, it presents the key whose end passed last rather
    /// than stop speaking TLS because a date passed - and says so in the log,
    /// each hour, see <see cref="ListenerCertificate"/>.
    /// </para>
    /// <para>
    /// <b>A key pin vouches for a key, and not for a certificate.</b> A client
    /// that pinned a key checks the key it is shown and nothing else, so the
    /// key can be shown before any certificate authority has issued anything
    /// for it - in a carrier certificate that claims as little as it can - and
    /// goes on being shown in it after a certificate issued for it has run out.
    /// So the carrier is kept beside whatever is issued later, and both are TLS
    /// server identities of this store, told the listener, like any other: put
    /// in through <see cref="Import(Byte[], CertificateKind, String?, String?, IEnumerable{String}?, out CertificateEntry?, out String?, out Boolean)"/>,
    /// written as the store writes every identity, owner-only.
    /// </para>
    /// <para>
    /// <b>The rest is the index's.</b> Which listener a key is for, its start
    /// and its end, and which identity is its carrier are what no certificate
    /// says about itself, so they are kept in <c>index.json</c> under
    /// "serverKeys", keyed by key pin, beside the labels and switches: one file
    /// written whole and moved over, so that a key made, or a start or end
    /// changed, is in the index together with what it needs, or not at all. A
    /// lost index costs as little as it can: a carrier says in its own subject
    /// which key and which listener it is for, so it is told that listener
    /// again and taken back as a server key; where a listener had only the
    /// one, it is presented again, and where it had several, their starts and
    /// ends are what was lost - see <see cref="ReconcileServerKeys"/>. An index
    /// written before keys had a start and an end - with a current key and an
    /// announced next one - is read into starts and ends, see
    /// <see cref="ReadServerKeys"/>.
    /// </para>
    /// <para>
    /// <b>A certificate issued for a server key</b> arrives as any renewal of
    /// an identity that keeps its key does - see
    /// <see cref="TryAnswerRequest"/> - and is kept beside the carrier, told the
    /// same listener. It is recognised as that key's by its key pin, which is
    /// the one thing the two have in common - see <see cref="IssuedFor"/> -
    /// and nothing has to be written down for it.
    /// </para>
    /// <para>
    /// Which of a key's certificates a listener shows - the issued one while it
    /// is valid, the carrier otherwise - is decided elsewhere. What is kept
    /// from happening here is what would lock clients out by accident: a
    /// change of a start or an end that leaves a listener no valid key, and
    /// the key presented now, or whatever a listener is showing right now,
    /// being deleted.
    /// </para>
    /// <para>
    /// <b>The transition.</b> The calls of the model before - a key made "as
    /// the next one", and the switch to it - are kept for whoever still makes
    /// them: a next key is a key without a start yet
    /// (<see cref="ServerKey.NoStartYet"/>), and the switch gives it the start
    /// now.
    /// </para>
    /// </remarks>
    public sealed partial class CertificateStore
    {

        #region Data

        /// <summary>
        /// The property of the index the server keys are kept under.
        /// </summary>
        public const String  ServerKeysProperty  = "serverKeys";

        /// <summary>
        /// What a carrier certificate is valid from: far in the past, so that a
        /// client whose clock believes it is 1970 does not refuse it for its
        /// dates (EVQI Transport, key pins, section 4, B0).
        /// </summary>
        public static readonly DateTimeOffset CarrierNotBefore  = new (1970,  1,  1,  0,  0,  0, TimeSpan.Zero);

        /// <summary>
        /// What a carrier certificate is valid until: 99991231235959Z, which
        /// RFC 5280 4.1.2.5 says for a certificate without a well-defined end.
        /// Nobody who pinned the key looks at it, and nothing about it may run
        /// out under a client that does.
        /// </summary>
        /// <remarks>
        /// Past what a local time can hold east of Greenwich, where .NET hands
        /// it back an hour short; the store reads it from the certificate's own
        /// bytes instead - see <see cref="CertificateEntry.ValidityOf"/>.
        /// </remarks>
        public static readonly DateTimeOffset CarrierNotAfter   = new (9999, 12, 31, 23, 59, 59, TimeSpan.Zero);

        /// <summary>
        /// What every carrier says of itself, as an organisational unit of its
        /// subject: that nothing in it but the key is meant to be believed.
        /// </summary>
        public const String  CarrierMark  = "Checked by its key pin only";

        /// <summary>
        /// A carrier's subject as this store writes it, read back: the key it
        /// carries and the listener it was made for. In whichever order the
        /// runtime writes the parts of a name, which is not the order they are
        /// in.
        /// </summary>
        private static readonly Regex carrierKey       = new (@"(?:^|,\s*)CN=Key pin carrier ([0-9a-f]{16})(?:,|$)",            RegexOptions.CultureInvariant);
        private static readonly Regex carrierListener  = new (@"(?:^|,\s*)OU=Listener ([A-Za-z][A-Za-z0-9_-]*)(?:,|$)",         RegexOptions.CultureInvariant);

        /// <summary>
        /// Every server key, by its key pin.
        /// </summary>
        private readonly Dictionary<KeyPin, ServerKey>         serverKeys  = [];

        /// <summary>
        /// The keys being made, whose carrier is on its way into the store and
        /// whose state is not to be taken for one that lost its carrier.
        /// </summary>
        private readonly HashSet<KeyPin>                       makingKeys  = [];

        /// <summary>
        /// What each listener is showing right now, as whoever chooses it said.
        /// </summary>
        private readonly Dictionary<CertificateUsage, String>  served      = [];

        #endregion

        #region Events

        /// <summary>
        /// A change somebody made - a key made, a start or an end written, the
        /// switch of the transition - changed the server key a listener
        /// presents at once: the listener, the key pin of the key presented
        /// before, where there was one, and the key pin of the one presented
        /// from now on.
        /// </summary>
        /// <remarks>
        /// <para>
        /// Raised once the change is written, outside the lock: what it sets
        /// off may read this store again. Raised after <see cref="OnChanged"/>,
        /// so that whoever chooses what a listener shows has chosen again by
        /// then. A listener that throws is caught and complained about; the
        /// change has been made either way.
        /// </para>
        /// <para>
        /// Not raised when a key's start or end is simply reached: nothing
        /// happens then but that the next handshake presents another key.
        /// </para>
        /// </remarks>
        public event Action<CertificateUsage, KeyPin?, KeyPin>? OnServerKeySwitched;

        #endregion


        #region ServerKeyListeners / ServerKeys(Listener) / GetCurrentAndNextKey(Listener, out Next) / ServerKeyOf(...)

        /// <summary>
        /// Every listener that has a server key, in the order of their names.
        /// </summary>
        public IReadOnlyList<CertificateUsage> ServerKeyListeners
        {
            get
            {

                storeLock.Wait();

                try
                {
                    return [.. serverKeys.Values.Select (key => key.Listener).
                                                 Distinct().
                                                 OrderBy(listener => listener.ToString(), StringComparer.Ordinal)];
                }
                finally
                {
                    storeLock.Release();
                }

            }
        }

        /// <summary>
        /// Every server key of one listener, the newest first.
        /// </summary>
        /// <param name="Listener">The listener.</param>
        public IReadOnlyList<ServerKey> ServerKeys(CertificateUsage Listener)
        {

            storeLock.Wait();

            try
            {
                return [.. serverKeys.Values.Where            (key => key.Listener == Listener).
                                             OrderByDescending(key => key.CreatedAt).
                                             ThenBy           (key => key.Id, StringComparer.Ordinal)];
            }
            finally
            {
                storeLock.Release();
            }

        }

        /// <summary>
        /// The server key a listener presents now: of its keys that are valid
        /// now, the newest - the one with the latest start - or, where none is,
        /// the one whose end passed last; null where it has neither.
        /// </summary>
        /// <param name="Listener">The listener.</param>
        public ServerKey? PresentedServerKey(CertificateUsage Listener)

            => PresentableServerKeys(Listener, out _).FirstOrDefault();

        /// <summary>
        /// The server keys a listener may present now, the one it presents
        /// first: those valid now, the newest - the one with the latest start -
        /// first; where none is, the one whose end passed last alone; and none
        /// where it has neither.
        /// </summary>
        /// <remarks>
        /// More than one, because the newest one may be one this machine
        /// cannot present: the listener then presents the next one of them.
        /// </remarks>
        /// <param name="Listener">The listener.</param>
        /// <param name="PastTheirEnd">Whether no key is valid, and the one given is past its end.</param>
        public IReadOnlyList<ServerKey> PresentableServerKeys(CertificateUsage  Listener,
                                                              out Boolean       PastTheirEnd)
        {

            storeLock.Wait();

            try
            {
                return PresentableKeysOf(Listener, Clock.GetUtcNow(), out PastTheirEnd);
            }
            finally
            {
                storeLock.Release();
            }

        }

        /// <summary>
        /// The server keys of a listener whose end has not passed - those its
        /// clients are to have the key pins of, as the Key Pins Specification's
        /// <c>KeyPins</c> lists them: the one presented now first, then by
        /// their start, the latest first.
        /// </summary>
        /// <remarks>
        /// Where every key's end has passed, the one presented all the same
        /// alone.
        /// </remarks>
        /// <param name="Listener">The listener.</param>
        public IReadOnlyList<ServerKey> PinnedServerKeys(CertificateUsage Listener)
        {

            storeLock.Wait();

            try
            {

                var now        = Clock.GetUtcNow();
                var presented  = PresentableKeysOf(Listener, now, out _).FirstOrDefault();

                return [.. presented is not null ? [ presented ] : Array.Empty<ServerKey>(),
                        .. serverKeys.Values.Where            (key => key.Listener == Listener   &&
                                                                      key.KeyPin   != presented?.KeyPin &&
                                                                      !key.HasEndedAt(now)        &&
                                                                      HasCarrier(key)).
                                             OrderByDescending(key => key.Start).
                                             ThenByDescending (key => key.CreatedAt).
                                             ThenBy           (key => key.Id, StringComparer.Ordinal)];

            }
            finally
            {
                storeLock.Release();
            }

        }

        /// <summary>
        /// The key presented now and the key of the transition's "next key",
        /// as one pair: read together, so that a change in between cannot show
        /// the one without the other.
        /// </summary>
        /// <remarks>
        /// For whoever still speaks of a current and a next key. The "next" one
        /// is the key announced as that - made "as the next", with no start yet
        /// - or, where there is none, the key whose start lies ahead and comes
        /// first. A key with no start yet that nobody announced - one that waits
        /// for the certificate an enrollment asked for - is no next key.
        /// </remarks>
        /// <param name="Listener">The listener.</param>
        /// <param name="Next">The announced key, else the key whose start lies ahead and comes first, or null where there is neither.</param>
        /// <returns>The key presented now, or null where there is none.</returns>
        public ServerKey? GetCurrentAndNextKey(CertificateUsage    Listener,
                                               out ServerKey?      Next)
        {

            storeLock.Wait();

            try
            {
                var now = Clock.GetUtcNow();
                Next = NextKeyOf(Listener, now);
                return PresentableKeysOf(Listener, now, out _).FirstOrDefault();
            }
            finally
            {
                storeLock.Release();
            }

        }

        /// <summary>
        /// The server key with the given key pin, or null.
        /// </summary>
        /// <param name="KeyPin">A key pin.</param>
        public ServerKey? ServerKeyOf(KeyPin? KeyPin)
        {

            if (KeyPin is null)
                return null;

            storeLock.Wait();

            try
            {
                return serverKeys.GetValueOrDefault(KeyPin);
            }
            finally
            {
                storeLock.Release();
            }

        }

        /// <summary>
        /// The server key a TLS server identity of the store is a certificate
        /// of - its carrier, or one issued for it - or null for one that is not.
        /// </summary>
        /// <param name="Entry">An entry of the store.</param>
        public ServerKey? ServerKeyOf(CertificateEntry Entry)

            => Entry.Kind == CertificateKind.TLSServerIdentity
                   ? ServerKeyOf(Entry.KeyPin)
                   : null;

        #endregion

        #region CarrierOf(Key) / IssuedFor(Key)

        /// <summary>
        /// The carrier certificate of a server key, as the store holds it, or
        /// null where it is not in the store.
        /// </summary>
        /// <param name="Key">A server key.</param>
        public CertificateEntry? CarrierOf(ServerKey Key)

            => Get(Key.CarrierId, CertificateKind.TLSServerIdentity);

        /// <summary>
        /// Every certificate a certificate authority issued for a server key -
        /// every TLS server identity of the store with its key pin, but its
        /// carrier - the one that lasts longest first.
        /// </summary>
        /// <remarks>
        /// Found by the key pin rather than written down, because the key pin
        /// is what makes a certificate one of this key's: one that came in as
        /// a renewal, one somebody imported with the key, one put into the
        /// directory by hand - all of them are, and are found.
        /// </remarks>
        /// <param name="Key">A server key.</param>
        public IReadOnlyList<CertificateEntry> IssuedFor(ServerKey Key)

            => [.. ByKind(CertificateKind.TLSServerIdentity).
                   Where            (entry => entry.KeyPin == Key.KeyPin && entry.Id != Key.CarrierId).
                   OrderByDescending(entry => entry.NotAfter).
                   ThenBy           (entry => entry.Id, StringComparer.Ordinal)];

        #endregion

        #region TryCreateServerKeyRequest(KeyPin, Subject, Asks, out Request, out Error)

        /// <summary>
        /// A signing request for a server key this store holds, signed with the
        /// key itself: for a certificate authority to issue a certificate for
        /// the key the clients pinned, with the names it is reachable as.
        /// </summary>
        /// <remarks>
        /// <para>
        /// Built and handed out, and not kept: the key is here already, in its
        /// carrier, and its certificate comes back as a renewal that keeps its
        /// key - see <see cref="TryAnswerRequest"/> - told the key's listener
        /// and found by <see cref="IssuedFor"/>. A second copy of the key among
        /// the signing requests would be one more file to lose it from.
        /// </para>
        /// <para>
        /// Made to the template of a TLS server, so that it names what the
        /// server is reachable as - a request without would be issued a
        /// certificate nobody connecting believes.
        /// </para>
        /// </remarks>
        /// <param name="KeyPin">The key pin of the server key.</param>
        /// <param name="Subject">Who the server says it is - plain text is read as a common name.</param>
        /// <param name="Asks">The names it is reachable as, and the usages asked for beside the usual ones.</param>
        /// <param name="Request">The signing request, with the key's id as the id of a request made here.</param>
        /// <param name="Error">Why there is none.</param>
        public Boolean TryCreateServerKeyRequest(KeyPin                                    KeyPin,
                                                 String                                    Subject,
                                                 CertificateRequestAsks?                   Asks,
                                                 [NotNullWhen(true)]  out SigningRequest?  Request,
                                                 [NotNullWhen(false)] out String?          Error)
        {

            Request  = null;
            Error    = null;

            if (ServerKeyOf(KeyPin) is not ServerKey key)
            {
                Error = $"There is no server key with the key pin {KeyPin.ToHex()}.";
                return false;
            }

            if (CarrierOf(key) is not CertificateEntry carrier)
            {
                Error = $"The key of the server key '{key.Id}' could not be read: its carrier is not in the store.";
                return false;
            }

            if (!TryLoad(carrier, out var held, out var notRead))
            {
                Error = $"The key of the server key '{key.Id}' could not be read: {notRead}";
                return false;
            }

            AsymmetricCipherKeyPair? pair;

            using (held)
            {

                try
                {
                    pair = PrivateKeyPemOf(held) is String pem ? KeyPairOf(pem) : null;
                }
                catch (Exception e)
                {
                    Error = $"The key of the server key '{key.Id}' could not be read: {e.Message}";
                    return false;
                }

            }

            if (pair is null)
            {
                Error = $"The key of the server key '{key.Id}' cannot be written out to sign a request with.";
                return false;
            }

            var asks = Asks ?? new CertificateRequestAsks(null, null, null, null, null);

            return CreateRequest(CertificateKind.TLSServerIdentity,
                                 Subject,
                                 key.Algorithm,
                                 asks with { Template = asks.Template ?? CSRTemplate.DefaultFor(CertificateKind.TLSServerIdentity)?.Id },
                                 [ key.Listener.ToString() ],
                                 null,
                                 pair,
                                 Keep: false,
                                 out Request,
                                 out Error,
                                 out _);

        }

        #endregion

        #region Serving(Listener, Id) / ServedOn(Listener)

        /// <summary>
        /// Say which identity of the store a listener is showing from now on -
        /// or that it shows none, with null - so that it is not deleted from
        /// under it.
        /// </summary>
        /// <remarks>
        /// Said by whoever chooses what a listener shows, each time it chooses:
        /// this store keeps what it was told and refuses to delete it, the way
        /// a server that stopped speaking TLS by somebody deleting a file is not
        /// a decision anybody means to make.
        /// </remarks>
        /// <param name="Listener">The listener.</param>
        /// <param name="Id">The handle of the identity it shows, or null.</param>
        public void Serving(CertificateUsage  Listener,
                            String?           Id)
        {

            storeLock.Wait();

            try
            {
                if (Id is null)
                    served.Remove(Listener);
                else
                    served[Listener] = Id;
            }
            finally
            {
                storeLock.Release();
            }

        }

        /// <summary>
        /// The handle of the identity a listener is showing, as it was last
        /// said with <see cref="Serving"/>, or null.
        /// </summary>
        /// <param name="Listener">The listener.</param>
        public String? ServedOn(CertificateUsage Listener)
        {

            storeLock.Wait();

            try
            {
                return served.GetValueOrDefault(Listener);
            }
            finally
            {
                storeLock.Release();
            }

        }

        #endregion


        #region TryCreateServerKey(Listener, Algorithm, ValidFrom, ValidUntil, out Key, out Error [, out NotSaved])

        /// <summary>
        /// Generate a server key of a listener that its clients may pin,
        /// presented in a self-signed carrier certificate made from it, from
        /// its start until its end.
        /// </summary>
        /// <param name="Listener">The listener it is a server key of, e.g. "ocpp".</param>
        /// <param name="Algorithm">One of <see cref="KeyAlgorithm.All"/>; P-256 when nothing is said.</param>
        /// <param name="ValidFrom">From when it may be presented; null for from now.</param>
        /// <param name="ValidUntil">Until when it may be presented; null for no end.</param>
        /// <param name="Key">The server key that was made.</param>
        /// <param name="Error">Why none was.</param>
        public Boolean TryCreateServerKey(String                              Listener,
                                          String?                             Algorithm,
                                          DateTimeOffset?                     ValidFrom,
                                          DateTimeOffset?                     ValidUntil,
                                          [NotNullWhen(true)]  out ServerKey?  Key,
                                          [NotNullWhen(false)] out String?     Error)

            => CreateServerKey(Listener, Algorithm, ValidFrom, ValidUntil, AsNext: false, out Key, out Error, out _);

        /// <summary>
        /// Generate a server key of a listener that its clients may pin, from
        /// its start until its end - and say whether a refusal was the files'
        /// rather than the request's.
        /// </summary>
        /// <remarks>
        /// <para>
        /// <b>No signing request and no names.</b> A key pin vouches for the key
        /// alone, so nothing has to be known about what this node is reachable
        /// as, and no certificate authority has to be asked. The key is shown in
        /// a carrier certificate that says what it is and what it is not: not
        /// an authority (basicConstraints CA:FALSE, no keyCertSign), for TLS
        /// servers only, valid from 1970 to 9999. A client that installed it as
        /// a root could otherwise be made to trust whatever its key signs (EVQI
        /// Transport, key pins, section 4, B0).
        /// </para>
        /// <para>
        /// <b>Beside the keys there are.</b> The new key is added to the
        /// listener's keys and takes nothing's place: it is presented from its
        /// start on where it is the newest key valid then - from now, where it
        /// is given no start, and then clients that pinned only the keys
        /// before are refused from their next handshake on. A start ahead gives
        /// the clients time to learn its key pin first.
        /// </para>
        /// <para>
        /// <b>One write of the index.</b> The key is put into the index before
        /// its carrier goes in through the door every identity comes in by, so
        /// that the index written for the carrier carries the key as well: a
        /// node killed in between comes back with both or with neither. A
        /// carrier this machine turns out not to be able to hold up in a
        /// handshake is taken out again - unlike a certificate an authority
        /// issued, there is nothing in it worth keeping for the day the
        /// platform learns how. One the machine gave no answer about in time
        /// is kept, and said in the log: a busy machine is not a no, and the
        /// listener asks again at its next handshake.
        /// </para>
        /// </remarks>
        /// <param name="Listener">The listener it is a server key of, e.g. "ocpp".</param>
        /// <param name="Algorithm">One of <see cref="KeyAlgorithm.All"/>; P-256 when nothing is said.</param>
        /// <param name="ValidFrom">From when it may be presented; null for from now.</param>
        /// <param name="ValidUntil">Until when it may be presented; null for no end.</param>
        /// <param name="Key">The server key that was made.</param>
        /// <param name="Error">Why none was.</param>
        /// <param name="NotSaved">True where the carrier or the index could not be written: nothing about the request was wrong, and no key was made.</param>
        public Boolean TryCreateServerKey(String                              Listener,
                                          String?                             Algorithm,
                                          DateTimeOffset?                     ValidFrom,
                                          DateTimeOffset?                     ValidUntil,
                                          [NotNullWhen(true)]  out ServerKey?  Key,
                                          [NotNullWhen(false)] out String?     Error,
                                          out Boolean                         NotSaved)

            => CreateServerKey(Listener, Algorithm, ValidFrom, ValidUntil, AsNext: false, out Key, out Error, out NotSaved);

        #endregion

        #region TryCreateServerKey(Listener, Algorithm, AsNext, out Key, out Error [, out NotSaved])   (the transition)

        /// <summary>
        /// The call of the model before keys had a start and an end: a key from
        /// now, or - as the "next" key - one without a start yet, presented once
        /// somebody gives it one or switches to it.
        /// </summary>
        /// <param name="Listener">The listener it is a server key of, e.g. "ocpp".</param>
        /// <param name="Algorithm">One of <see cref="KeyAlgorithm.All"/>; P-256 when nothing is said.</param>
        /// <param name="AsNext">Whether it is made without a start yet.</param>
        /// <param name="Key">The server key that was made.</param>
        /// <param name="Error">Why none was.</param>
        public Boolean TryCreateServerKey(String                              Listener,
                                          String?                             Algorithm,
                                          Boolean                             AsNext,
                                          [NotNullWhen(true)]  out ServerKey?  Key,
                                          [NotNullWhen(false)] out String?     Error)

            => TryCreateServerKey(Listener, Algorithm, AsNext, out Key, out Error, out _);

        /// <summary>
        /// The call of the model before keys had a start and an end - and
        /// whether a refusal was the files' rather than the request's. One
        /// "next" key at a time, as before.
        /// </summary>
        /// <param name="Listener">The listener it is a server key of, e.g. "ocpp".</param>
        /// <param name="Algorithm">One of <see cref="KeyAlgorithm.All"/>; P-256 when nothing is said.</param>
        /// <param name="AsNext">Whether it is made without a start yet.</param>
        /// <param name="Key">The server key that was made.</param>
        /// <param name="Error">Why none was.</param>
        /// <param name="NotSaved">True where the carrier or the index could not be written.</param>
        public Boolean TryCreateServerKey(String                              Listener,
                                          String?                             Algorithm,
                                          Boolean                             AsNext,
                                          [NotNullWhen(true)]  out ServerKey?  Key,
                                          [NotNullWhen(false)] out String?     Error,
                                          out Boolean                         NotSaved)

            => CreateServerKey(Listener, Algorithm, AsNext ? ServerKey.NoStartYet : null, null, AsNext, out Key, out Error, out NotSaved);

        #endregion

        #region (private) CreateServerKey(Listener, Algorithm, ValidFrom, ValidUntil, AsNext, out Key, out Error, out NotSaved)

        private Boolean CreateServerKey(String                              Listener,
                                        String?                             Algorithm,
                                        DateTimeOffset?                     ValidFrom,
                                        DateTimeOffset?                     ValidUntil,
                                        Boolean                             AsNext,
                                        [NotNullWhen(true)]  out ServerKey?  Key,
                                        [NotNullWhen(false)] out String?     Error,
                                        out Boolean                         NotSaved)
        {

            Key       = null;
            Error     = null;
            NotSaved  = false;

            #region What was asked for

            if (!CertificateUsage.TryParse(Listener, out var listener))
            {
                Error = $"'{Listener}' is not a listener name: a letter, then letters, digits, '-' or '_', at most {CertificateUsages.MaxLength} characters.";
                return false;
            }

            if (!Keeps(CertificateKind.TLSServerIdentity))
            {
                Error = $"This {NodeName} keeps no TLS server identity, and a server key is shown as one.";
                return false;
            }

            var algorithm = KeyAlgorithm.Find(Algorithm ?? DefaultAlgorithm);

            if (algorithm is null)
            {
                Error = $"'{Algorithm}' is not a key this {NodeName} generates ({String.Join(", ", KeyAlgorithm.All.Select(one => one.Id))}).";
                return false;
            }

            storeLock.Wait();

            try
            {
                if (!MayCreate(listener, ValidFrom, ValidUntil, AsNext, Clock.GetUtcNow(), out Error))
                    return false;
            }
            finally
            {
                storeLock.Release();
            }

            #endregion

            #region The key, and its carrier

            AsymmetricCipherKeyPair pair;

            try
            {
                pair = algorithm.Generate();
            }
            catch (Exception e)
            {
                Error = $"No {algorithm.Name} key could be generated: {e.Message}";
                return false;
            }

            var publicKey  = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(pair.Public).GetDerEncoded();
            var keyPin     = KeyPin.FromSubjectPublicKeyInfo(publicKey);
            var keyId      = KeyId(publicKey);
            var createdAt  = Clock.GetUtcNow();

            Byte[] carrierDER;
            String content;

            try
            {

                carrierDER  = CreateCarrier(pair, algorithm, keyId, listener);

                content     = PemEncoding.WriteString("CERTIFICATE", carrierDER) + "\n" +
                              PemEncoding.WriteString("PRIVATE KEY", PrivateKeyInfoFactory.CreatePrivateKeyInfo(pair.Private).GetDerEncoded()) + "\n";

            }
            catch (Exception e)
            {
                Error = $"No carrier certificate could be made for the new key ({algorithm.Name}): {e.Message}";
                return false;
            }

            var key = new ServerKey(
                          keyPin,
                          listener,
                          algorithm.Id,
                          createdAt,
                          Convert.ToHexStringLower(SHA256.HashData(carrierDER))[..CertificateEntry.IdLength],
                          ValidFrom,
                          ValidUntil,
                          Announced: AsNext
                      );

            #endregion

            #region In the index first, then in through the door every identity comes in by

            ServerKey? before;

            storeLock.Wait();

            try
            {

                // Asked again under the lock that puts it in: two "next" keys
                // of the transition made at once must not both be made.
                if (!MayCreate(listener, ValidFrom, ValidUntil, AsNext, createdAt, out Error))
                    return false;

                before = PresentableKeysOf(listener, createdAt, out _).FirstOrDefault();

                serverKeys[keyPin] = key;
                makingKeys.Add(keyPin);

            }
            finally
            {
                storeLock.Release();
            }

            CertificateEntry? carrier;

            try
            {

                if (!Import(System.Text.Encoding.ASCII.GetBytes(content),
                            CertificateKind.TLSServerIdentity,
                            null,
                            null,
                            [ listener.ToString() ],
                            out carrier,
                            out var problem,
                            out NotSaved))
                {
                    Error = $"The carrier of the new key could not be put into the store: {problem}";
                }

            }
            finally
            {

                storeLock.Wait();

                try
                {

                    makingKeys.Remove(keyPin);

                    if (Error is not null)
                        serverKeys.Remove(keyPin);

                }
                finally
                {
                    storeLock.Release();
                }

            }

            if (Error is not null || carrier is null)
            {
                Error ??= "The carrier of the new key could not be put into the store.";
                return false;
            }

            #endregion

            #region Can this machine hold it up?

            // Read back the way a handshake reads it: a carrier that cannot be
            // loaded from its own file is a listener that would show nothing.
            String? cannot      = null;
            var     unanswered  = false;

            if (TryLoadForHandshake(carrier, out var loaded, out var chain, out var unreadable))
            {
                using (loaded)
                {

                    foreach (var certificate in chain)
                        certificate.Dispose();

                    // No answer in time is not a refusal: the key is kept, and a
                    // listener asks again at its next handshake, as it asks of
                    // every identity it got no answer for (Achim 2026-12-07).
                    switch (CanBePresented(algorithm.Id, loaded))
                    {

                        case false:
                            cannot = $"{algorithm.Name} keys cannot be presented over TLS by this machine - the handshake fails.";
                            break;

                        case null:
                            unanswered = true;
                            break;

                    }

                }
            }

            else
                cannot = $"The carrier of the new key cannot be read back the way a handshake reads it: {unreadable}";

            if (cannot is not null)
            {

                storeLock.Wait();

                try
                {
                    serverKeys.Remove(keyPin);
                }
                finally
                {
                    storeLock.Release();
                }

                if (!Remove(carrier.Id, CertificateKind.TLSServerIdentity, out var left, out _))
                    log.Warning($"Certificates: the carrier '{carrier.Id}' of a key this {NodeName} cannot hold up could not be taken out again - {left}",
                                "certificates");

                Error = cannot;
                return false;

            }

            #endregion

            var presented = PresentedServerKey(listener);

            log.Metrological(LogLevel.Notice,
                             $"Certificates: a new {algorithm.Name} key '{key.Id}' was generated as a server key of the listener '{listener}', " +
                             $"with the key pin {keyPin.ToHex()}, in the carrier '{carrier.Id}'" +
                             (ValidUntil is DateTimeOffset until ? $", valid until {until:o}" : "") +
                             (presented?.KeyPin == keyPin
                                  ? before is not null
                                        ? $". It is presented from now on, in place of the key pin {before.KeyPin.ToHex()}: clients that pinned only the keys before are refused from their next handshake on."
                                        : ". It is presented from now on."
                                  : key.HasNoStartYet
                                        ? ". It is presented once somebody gives it a start; until then, hand its key pin to the clients."
                                        : key.HasNotBegunAt(createdAt)
                                              ? $". It is presented from {key.Start:o} on, where no newer key is valid then; until then, hand its key pin to the clients."
                                              : ". A newer key is presented."),
                             "certificates", "security");

            if (unanswered)
                log.Warning($"Certificates: whether this machine can present {algorithm.Name} keys over TLS could not be found out in time, " +
                            $"so the new key '{key.Id}' of the listener '{listener}' was kept all the same. The listener asks again at its next " +
                             "handshake and shows the key once the answer is yes; a no is said then.",
                            "certificates", "security");

            if (presented?.KeyPin == keyPin)
                RaiseServerKeySwitched(listener, before?.KeyPin, keyPin);

            Key = key;
            return true;

        }

        #endregion

        #region TrySetServerKeyWindow(KeyPin, SetValidFrom, ValidFrom, SetValidUntil, ValidUntil, out Key, out Refusal, out Error)

        /// <summary>
        /// Give a server key another start, another end, or both: null for
        /// from when it was made, and for no end.
        /// </summary>
        /// <remarks>
        /// <para>
        /// Taken from the next handshake on; no connection is dropped. Nothing
        /// else moves: no other key's start or end changes with it.
        /// </para>
        /// <para>
        /// Refused where the end would not be after the start, and where the
        /// listener has a key valid now and would have none afterwards: a
        /// listener whose keys all end is one whose clients are all refused,
        /// which a date written by mistake is not to do. A listener that has
        /// none valid already - every key past its end - may be given any.
        /// Writing what a key has already is accepted and writes nothing.
        /// </para>
        /// </remarks>
        /// <param name="KeyPin">The key pin of the server key.</param>
        /// <param name="SetValidFrom">Whether its start is to be set.</param>
        /// <param name="ValidFrom">Its start; null for from when it was made.</param>
        /// <param name="SetValidUntil">Whether its end is to be set.</param>
        /// <param name="ValidUntil">Its end; null for none.</param>
        /// <param name="Key">The server key as it is now.</param>
        /// <param name="Refusal">Why nothing was changed, as a kind of reason.</param>
        /// <param name="Error">Why nothing was changed, in a sentence.</param>
        public Boolean TrySetServerKeyWindow(KeyPin                              KeyPin,
                                             Boolean                             SetValidFrom,
                                             DateTimeOffset?                     ValidFrom,
                                             Boolean                             SetValidUntil,
                                             DateTimeOffset?                     ValidUntil,
                                             [NotNullWhen(true)]  out ServerKey?  Key,
                                             out ServerKeyRefusal                Refusal,
                                             [NotNullWhen(false)] out String?     Error)
        {

            Key      = null;
            Refusal  = ServerKeyRefusal.None;
            Error    = null;

            ServerKey  before;
            ServerKey  changed;
            KeyPin?    presentedBefore;
            KeyPin?    presentedAfter;

            storeLock.Wait();

            try
            {

                if (!serverKeys.TryGetValue(KeyPin, out var key) ||
                    !(makingKeys.Contains(key.KeyPin) || entries.ContainsKey((key.CarrierId, CertificateKind.TLSServerIdentity))))
                {
                    Refusal  = ServerKeyRefusal.UnknownKey;
                    Error    = $"This {NodeName} has no server key with the key pin {KeyPin.ToHex()}.";
                    return false;
                }

                before   = key;
                changed  = key with {
                               ValidFrom   = SetValidFrom  ? ValidFrom  : key.ValidFrom,
                               ValidUntil  = SetValidUntil ? ValidUntil : key.ValidUntil
                           };

                if (!ServerKey.TryCheckWindow(changed.ValidFrom, changed.ValidUntil, changed.CreatedAt, out var wrong))
                {
                    Refusal  = ServerKeyRefusal.InvalidValue;
                    Error    = $"The server key '{key.Id}' of the listener '{key.Listener}' cannot be given that window: {wrong}";
                    return false;
                }

                if (changed == key)
                {
                    Key = key;
                    return true;
                }

                var now              = Clock.GetUtcNow();
                var presentableNow   = PresentableKeysOf(key.Listener, now, out var pastBefore);
                presentedBefore      = presentableNow.FirstOrDefault()?.KeyPin;

                serverKeys[KeyPin]   = changed;

                var presentableThen  = PresentableKeysOf(key.Listener, now, out var pastAfter);
                presentedAfter       = presentableThen.FirstOrDefault()?.KeyPin;

                if (presentableNow.Count > 0 && !pastBefore &&
                    (presentableThen.Count == 0 || pastAfter))
                {

                    serverKeys[KeyPin] = key;

                    Refusal  = ServerKeyRefusal.NoValidKey;
                    Error    = $"With that window the listener '{key.Listener}' would have no key valid now, and every client would be refused. " +
                                "Give another key a start that has come first, or this one a later end.";
                    return false;

                }

                if (!TryWriteIndex(PutBack: true, out var problem))
                {

                    serverKeys[KeyPin] = key;

                    Refusal  = ServerKeyRefusal.NotSaved;
                    Error    = $"The new window of the server key '{key.Id}' could not be written: {problem}";
                    return false;

                }

            }
            finally
            {
                storeLock.Release();
            }

            log.Metrological(LogLevel.Notice,
                             $"Certificates: the server key '{changed.Id}' of the listener '{changed.Listener}', key pin {changed.KeyPin.ToHex()}, " +
                             $"is valid {WindowText(changed)} now, {WindowText(before)} before" +
                             (presentedAfter != presentedBefore && presentedAfter is not null
                                  ? $". The listener presents the key pin {presentedAfter.ToHex()} from its next handshake on" +
                                    (presentedBefore is not null ? $", in place of {presentedBefore.ToHex()}" : "") + "."
                                  : "."),
                             "certificates", "security");

            Changed();

            if (presentedAfter is not null && presentedAfter != presentedBefore)
                RaiseServerKeySwitched(changed.Listener, presentedBefore, presentedAfter);

            Key = changed;
            return true;

        }

        /// <summary>
        /// A key's window as a sentence says it.
        /// </summary>
        public static String WindowText(ServerKey Key)

            => (Key.HasNoStartYet        ? "with no start yet"
                : Key.ValidFrom.HasValue ? $"from {Key.ValidFrom.Value:o}"
                                         : "from when it was made") +
               (Key.ValidUntil.HasValue  ? $" until {Key.ValidUntil.Value:o}"
                                         : " with no end");

        #endregion

        #region TrySwitchToNextKey(Listener, IfNextKeyPinIs, out Key, out Error [, out NotSaved])   (the transition)

        /// <summary>
        /// The switch of the model before keys had a start and an end: give the
        /// key whose start lies ahead - the one with the given key pin, or the
        /// next one (<see cref="GetCurrentAndNextKey"/>) - the start now, so
        /// that it is the newest key valid and presented from the next
        /// handshake on.
        /// </summary>
        /// <param name="Listener">The listener.</param>
        /// <param name="IfNextKeyPinIs">The key pin the key has to have; the next one where null.</param>
        /// <param name="Key">The key presented now.</param>
        /// <param name="Error">Why nothing was switched.</param>
        public Boolean TrySwitchToNextKey(String                              Listener,
                                          KeyPin?                             IfNextKeyPinIs,
                                          [NotNullWhen(true)]  out ServerKey?  Key,
                                          [NotNullWhen(false)] out String?     Error)

            => TrySwitchToNextKey(Listener, IfNextKeyPinIs, out Key, out Error, out _);

        /// <summary>
        /// The switch of the model before keys had a start and an end - and
        /// whether a refusal was the index's rather than the request's.
        /// </summary>
        /// <remarks>
        /// <para>
        /// <b>Compare and switch.</b> Whoever names the pin - the CSMS, which
        /// handed exactly that pin to its stations - gets that key or nothing:
        /// the key is looked up under the same lock that gives it its start.
        /// </para>
        /// <para>
        /// The start given is now. The key before keeps its window: it is
        /// valid still, and no longer the newest - where it began at the very
        /// same moment, the key made later is the newer one.
        /// </para>
        /// <para>
        /// A key with a start planned keeps it where another one is announced:
        /// without a key pin the announced key is switched to, and only where
        /// there is none the one that begins soonest. A key with no start yet
        /// that nobody announced - one that waits for the certificate an
        /// enrollment asked for - is never switched to: it is given its start
        /// when its certificate has come.
        /// </para>
        /// </remarks>
        /// <param name="Listener">The listener.</param>
        /// <param name="IfNextKeyPinIs">The key pin the key has to have; the next one where null.</param>
        /// <param name="Key">The key presented now.</param>
        /// <param name="Error">Why nothing was switched.</param>
        /// <param name="NotSaved">True where the index could not be written: nothing was switched.</param>
        public Boolean TrySwitchToNextKey(String                              Listener,
                                          KeyPin?                             IfNextKeyPinIs,
                                          [NotNullWhen(true)]  out ServerKey?  Key,
                                          [NotNullWhen(false)] out String?     Error,
                                          out Boolean                         NotSaved)
        {

            Key       = null;
            Error     = null;
            NotSaved  = false;

            if (!CertificateUsage.TryParse(Listener, out var listener))
            {
                Error = $"'{Listener}' is not a listener name: a letter, then letters, digits, '-' or '_', at most {CertificateUsages.MaxLength} characters.";
                return false;
            }

            KeyPin?    before;
            ServerKey  switched;

            storeLock.Wait();

            try
            {

                var now   = Clock.GetUtcNow();
                var theNext = NextKeyOf(listener, now);
                var next  = IfNextKeyPinIs is null
                                ? theNext
                                : serverKeys.GetValueOrDefault(IfNextKeyPinIs) is ServerKey named &&
                                  named.Listener == listener &&
                                  IsSwitchable(named, now)
                                      ? named
                                      : null;

                if (theNext is null)
                {
                    Error = $"No server key of the listener '{listener}' has a start ahead, so there is nothing to switch to.";
                    return false;
                }

                if (next is null)
                {
                    Error = $"The next key of the listener '{listener}' is '{theNext.Id}' with the key pin {theNext.KeyPin.ToHex()}, " +
                            $"and no key with the key pin {IfNextKeyPinIs!.ToHex()} has a start ahead, or waits for one as the announced next key.";
                    return false;
                }

                if (!entries.ContainsKey((next.CarrierId, CertificateKind.TLSServerIdentity)))
                {
                    Error = $"The next key '{next.Id}' has lost its carrier '{next.CarrierId}' and cannot be shown.";
                    return false;
                }

                var current  = PresentableKeysOf(listener, now, out _).FirstOrDefault();
                var start    = now;

                if (next.ValidUntil is DateTimeOffset end && end <= start)
                {
                    Error = $"The key '{next.Id}' ends at {end:o}, and would not be valid from now on.";
                    return false;
                }

                before    = current?.KeyPin;
                switched  = next with { ValidFrom = start, Announced = false };

                serverKeys[next.KeyPin] = switched;

                if (!TryWriteIndex(PutBack: true, out var problem))
                {

                    serverKeys[next.KeyPin] = next;

                    Error     = $"The switch to '{next.Id}' could not be written: {problem}";
                    NotSaved  = true;
                    return false;

                }

            }
            finally
            {
                storeLock.Release();
            }

            log.Metrological(LogLevel.Notice,
                             $"Certificates: the listener '{listener}' switched to the server key '{switched.Id}' with the key pin {switched.KeyPin.ToHex()}, " +
                             $"which is valid from now on" +
                             (before is not null ? $" and taken in place of the key pin {before.ToHex()}" : "") +
                              ". Clients that pinned only the keys before are refused from their next handshake on.",
                             "certificates", "security");

            Changed();

            RaiseServerKeySwitched(listener, before, switched.KeyPin);

            Key = switched;
            return true;

        }

        #endregion


        #region (private) PresentableKeysOf(Listener, Now, out PastTheirEnd) / NextKeyOf(Listener, Now) / MayCreate(...) / RaiseServerKeySwitched(...)

        /// <summary>
        /// Whether a server key has its carrier, or is being made. Called under
        /// the lock.
        /// </summary>
        private Boolean HasCarrier(ServerKey Key)

            => makingKeys.Contains(Key.KeyPin) ||
               entries.ContainsKey((Key.CarrierId, CertificateKind.TLSServerIdentity));

        /// <summary>
        /// The server keys a listener may present at the given moment, the one
        /// it presents first - see <see cref="PresentableServerKeys"/>. Called
        /// under the lock.
        /// </summary>
        private IReadOnlyList<ServerKey> PresentableKeysOf(CertificateUsage  Listener,
                                                           DateTimeOffset    Now,
                                                           out Boolean       PastTheirEnd)
        {

            var keys   = serverKeys.Values.Where(key => key.Listener == Listener && HasCarrier(key)).ToList();

            var valid  = keys.Where            (key => key.IsValidAt(Now)).
                              OrderByDescending(key => key.Start).
                              ThenByDescending (key => key.CreatedAt).
                              ThenBy           (key => key.Id, StringComparer.Ordinal).
                              ToList();

            if (valid.Count > 0)
            {
                PastTheirEnd = false;
                return valid;
            }

            var ended  = keys.Where            (key => key.HasEndedAt(Now)).
                              OrderByDescending(key => key.ValidUntil!.Value).
                              ThenByDescending (key => key.Start).
                              ThenBy           (key => key.Id, StringComparer.Ordinal).
                              FirstOrDefault();

            PastTheirEnd = ended is not null;

            return ended is not null
                       ? [ ended ]
                       : [];

        }

        /// <summary>
        /// The "next" key of the transition of a listener: the one announced as
        /// that - made "as the next", with no start yet - or, where there is
        /// none, of the keys whose start lies ahead the one that begins soonest;
        /// or null. A key with no start yet that nobody announced is none of
        /// them. Called under the lock.
        /// </summary>
        private ServerKey? NextKeyOf(CertificateUsage  Listener,
                                     DateTimeOffset    Now)

            => serverKeys.Values.Where            (key => key.Listener == Listener && key.IsAnnouncedNext && HasCarrier(key)).
                                 OrderByDescending(key => key.CreatedAt).
                                 ThenBy           (key => key.Id, StringComparer.Ordinal).
                                 FirstOrDefault()

               ?? serverKeys.Values.Where            (key => key.Listener == Listener && IsSwitchable(key, Now) && HasCarrier(key)).
                                    OrderBy          (key => key.Start).
                                    ThenByDescending (key => key.CreatedAt).
                                    ThenBy           (key => key.Id, StringComparer.Ordinal).
                                    FirstOrDefault();

        /// <summary>
        /// Whether the switch of the transition may give a key the start now:
        /// one whose start lies ahead - planned, or announced with none yet -
        /// and not one with no start yet that nobody announced.
        /// </summary>
        private static Boolean IsSwitchable(ServerKey       Key,
                                            DateTimeOffset  Now)

            => Key.HasNotBegunAt(Now) &&
               (!Key.HasNoStartYet || Key.Announced);

        /// <summary>
        /// Whether a server key of a listener may be made now with the given
        /// start and end - or why not. Called under the lock.
        /// </summary>
        private Boolean MayCreate(CertificateUsage                  Listener,
                                  DateTimeOffset?                   ValidFrom,
                                  DateTimeOffset?                   ValidUntil,
                                  Boolean                           AsNext,
                                  DateTimeOffset                    Now,
                                  [NotNullWhen(false)] out String?  Error)
        {

            if (!ServerKey.TryCheckWindow(ValidFrom, ValidUntil, Now, out Error))
                return false;

            if (ValidUntil is DateTimeOffset end && end <= Now)
            {
                Error = $"The end {end:o} has passed already: the new key would never be presented.";
                return false;
            }

            if (AsNext && serverKeys.Values.FirstOrDefault(key => key.Listener == Listener && key.IsAnnouncedNext && HasCarrier(key)) is ServerKey next)
            {
                Error = $"'{next.Id}' is announced as the next server key of the listener '{Listener}' already. Switch to it, or remove its carrier, before announcing another.";
                return false;
            }

            return true;

        }

        /// <summary>
        /// Tell whoever follows the server keys that a listener presents another
        /// key from now on. Called outside the lock.
        /// </summary>
        private void RaiseServerKeySwitched(CertificateUsage  Listener,
                                            KeyPin?           Before,
                                            KeyPin            After)
        {
            try
            {
                OnServerKeySwitched?.Invoke(Listener, Before, After);
            }
            catch (Exception e)
            {
                log.Warning($"Certificates: whoever follows the server keys failed at the change of the listener '{Listener}' - {e.Message}",
                            "certificates");
            }
        }

        #endregion

        #region (private) MayRemove(Targets, Doing, out Error) / MayRetell(Entry, Usages, out Error) / ForgetServerKeysWithoutCarrier()

        /// <summary>
        /// Whether the given registrations may be taken out of the store - or
        /// switched off, or moved to another kind, which takes them out of what
        /// a listener may show just the same - or why not. Called under the
        /// lock, by everything that does one of the three.
        /// </summary>
        /// <remarks>
        /// Two things stay. What a listener is showing right now: a listener
        /// without its certificate stops speaking TLS, and doing that by
        /// deleting a file is not a decision anybody means to make. And the
        /// carrier of the server key a listener presents now, whether or not it
        /// is shown right now: it is what the next handshake shows once a
        /// certificate issued for the key has run out, and taking it away would
        /// hand the clients that pinned the key another one. A key is taken out
        /// once its end has passed, or another key is newer.
        /// </remarks>
        /// <param name="Targets">What is to be taken out.</param>
        /// <param name="Doing">What is done to it, as the sentence says it: "removed", "switched off", "moved".</param>
        /// <param name="Error">Why not.</param>
        private Boolean MayRemove(IEnumerable<CertificateEntry>     Targets,
                                  String                            Doing,
                                  [NotNullWhen(false)] out String?  Error)
        {

            Error = null;

            foreach (var target in Targets.Where(entry => entry.Kind == CertificateKind.TLSServerIdentity))
            {

                if (served.FirstOrDefault(pair => pair.Value == target.Id) is { Value: not null } showing)
                {
                    Error = $"'{target.Label}' is what the listener '{showing.Key}' is showing right now, and is not {Doing}. " +
                             "Put the one that is to replace it in first, then try again.";
                    return false;
                }

                if (CarriedKey(target) is ServerKey key &&
                    PresentableKeysOf(key.Listener, Clock.GetUtcNow(), out _).FirstOrDefault()?.KeyPin == key.KeyPin)
                {
                    Error = $"'{target.Label}' carries the server key '{key.Id}' the listener '{key.Listener}' presents now, which its clients pinned, and is not {Doing}. " +
                             "Give it an end that has passed, or another key a start that has come, then try again.";
                    return false;
                }

            }

            return true;

        }

        /// <summary>
        /// Whether an identity may be told other usages - or why not. Called
        /// under the lock.
        /// </summary>
        /// <remarks>
        /// A carrier is its listener's, and told that listener alone: told
        /// another, it would no longer be shown where its clients pinned it,
        /// and told nothing - every listener - it would be shown where nobody
        /// pinned anything, by a web interface whose browsers would call it a
        /// certificate of nobody's. And what a listener is showing right now
        /// is not told something that leaves that listener out: it would stop
        /// being shown with nothing chosen in its place.
        /// </remarks>
        /// <param name="Entry">The identity.</param>
        /// <param name="Usages">What it would be told; null for every listener.</param>
        /// <param name="Error">Why not.</param>
        private Boolean MayRetell(CertificateEntry                  Entry,
                                  IReadOnlyList<CertificateUsage>?  Usages,
                                  [NotNullWhen(false)] out String?  Error)
        {

            Error = null;

            if (Entry.Kind != CertificateKind.TLSServerIdentity)
                return true;

            if (CarriedKey(Entry) is ServerKey key &&
                (Usages is null || !Usages.Contains(key.Listener)))
            {
                Error = $"'{Entry.Label}' carries the server key '{key.Id}' of the listener '{key.Listener}', and is shown there alone: it is not told " +
                        $"{(Usages is null ? "every listener" : "a list without it")}.";
                return false;
            }

            foreach (var showing in served.Where(pair => pair.Value == Entry.Id))
            {
                if (Usages is not null && !Usages.Contains(showing.Key))
                {
                    Error = $"'{Entry.Label}' is what the listener '{showing.Key}' is showing right now, and is not told a list without it. " +
                             "Put the one that is to replace it in first, then try again.";
                    return false;
                }
            }

            return true;

        }

        /// <summary>
        /// The server key an identity is the carrier of, or null. Called under
        /// the lock.
        /// </summary>
        private ServerKey? CarriedKey(CertificateEntry Entry)

            => Entry.Kind == CertificateKind.TLSServerIdentity
                   ? serverKeys.Values.FirstOrDefault(key => key.CarrierId == Entry.Id)
                   : null;

        /// <summary>
        /// The key pins whose certificates no generic choice may show: those of
        /// every server key that is not the one its listener presents now - one
        /// whose start lies ahead, one past its end, and one that is valid and
        /// not the newest.
        /// </summary>
        /// <remarks>
        /// Asked by <see cref="UsableByKind"/> and <see cref="UsableFor"/>, so
        /// that whatever chooses by them - the web interface, a kind of node's
        /// own listener - cannot be the thing that switches the clients of a
        /// listener over before anybody asked for it. The carriers stay switched
        /// on: which of them is shown is the server keys' to say, and somebody
        /// switching a carrier off means the carrier, not the key.
        /// </remarks>
        private HashSet<KeyPin> PinsNotShown()
        {

            storeLock.Wait();

            try
            {
                var now = Clock.GetUtcNow();

                return [.. serverKeys.Values.Where (key => PresentableKeysOf(key.Listener, now, out _).FirstOrDefault()?.KeyPin != key.KeyPin).
                                             Select(key => key.KeyPin)];
            }
            finally
            {
                storeLock.Release();
            }

        }

        /// <summary>
        /// Whether an entry is a certificate of one of the given key pins, and
        /// so not to be shown by a generic choice - see <see cref="PinsNotShown"/>.
        /// </summary>
        private static Boolean NotShown(CertificateEntry  Entry,
                                        HashSet<KeyPin>   Pins)

            => Entry.Kind   == CertificateKind.TLSServerIdentity &&
               Entry.KeyPin is not null                        &&
               Pins.Contains(Entry.KeyPin);

        /// <summary>
        /// Forget every server key whose carrier is no longer in the store: it
        /// is a server key no more, and whatever was issued for it is an
        /// identity like any other. Called under the lock, before the index is
        /// written.
        /// </summary>
        private void ForgetServerKeysWithoutCarrier()
        {

            foreach (var key in serverKeys.Values.ToList())
            {

                if (makingKeys.Contains(key.KeyPin)                                                  ||
                    entries. ContainsKey((key.CarrierId, CertificateKind.TLSServerIdentity))         ||
                    setAside.ContainsKey((key.CarrierId, CertificateKind.TLSServerIdentity)))
                {
                    continue;
                }

                serverKeys.Remove(key.KeyPin);

                log.Metrological(LogLevel.Notice,
                                 $"Certificates: the server key '{key.Id}' of the listener '{key.Listener}' went with its carrier '{key.CarrierId}'.",
                                 "certificates", "security");

            }

        }

        #endregion

        #region (private) ReadServerKeys(Index) / ServerKeysToJSON() / ReconcileServerKeys()

        /// <summary>
        /// The server keys the index remembers. Called under the lock, while
        /// the index is read.
        /// </summary>
        /// <remarks>
        /// <para>
        /// One that cannot be read is named and skipped: its carrier is still
        /// in the store, and comes back as a server key from its own subject -
        /// see <see cref="ReconcileServerKeys"/>.
        /// </para>
        /// <para>
        /// <b>An index of the model before</b> - a current key, an announced
        /// next key, and keys that were current once - is read into starts and
        /// ends that present the same key as before: the current key is valid
        /// from when it became current; the next key has no start yet, and is
        /// presented once somebody gives it one; a key that was current once
        /// ended when the key after it became current - or, where that is not
        /// known, when the current one did. Written in the new form with the
        /// next change of the index.
        /// </para>
        /// </remarks>
        private void ReadServerKeys(JObject Index)
        {

            if (Index[ServerKeysProperty] is not JObject keys)
                return;

            var old = new List<(ServerKey Key, Boolean WasNext, DateTimeOffset? CurrentSince)>();

            foreach (var property in keys.Properties())
            {

                ServerKey? key    = null;
                String?    error  = "it is no object.";

                if (property.Value is not JObject json ||
                    !ServerKey.TryParse(property.Name, json, out key, out error))
                {
                    log.Warning($"Certificates: the index has a server key this {NodeName} could not read - {error}",
                                "certificates");
                    continue;
                }

                if (ServerKey.IsOfAnOldIndex(json, out var wasNext, out var currentSince))
                    old.Add((key, wasNext, currentSince));

                serverKeys[key.KeyPin] = key;

            }

            foreach (var listener in old.GroupBy(one => one.Key.Listener))
            {

                // Those that were current, in the order they became current.
                var wereCurrent  = listener.Where  (one => !one.WasNext && one.CurrentSince.HasValue).
                                            OrderBy(one => one.CurrentSince!.Value).
                                            ToList();

                var current      = wereCurrent.Count > 0 ? wereCurrent[^1].CurrentSince : null;

                for (var i = 0; i < wereCurrent.Count; i++)
                {

                    var (key, _, since) = wereCurrent[i];

                    serverKeys[key.KeyPin] = key with {
                                                 ValidFrom   = since,
                                                 ValidUntil  = i < wereCurrent.Count - 1
                                                                   ? wereCurrent[i + 1].CurrentSince
                                                                   : null
                                             };

                }

                foreach (var (key, wasNext, since) in listener.Where(one => one.WasNext || !one.CurrentSince.HasValue))
                {

                    serverKeys[key.KeyPin] = wasNext
                                                 ? key with { ValidFrom = ServerKey.NoStartYet, Announced = true }
                                                 : key with { ValidUntil = current is DateTimeOffset end && end > key.CreatedAt
                                                                               ? end
                                                                               : key.CreatedAt.AddTicks(1) };

                }

                log.Notice($"Certificates: the server keys of the listener '{listener.Key}' were written before keys had a start and an end, with a current and a next key; " +
                           $"they are read as keys with a start and an end that present the same key as before.",
                           "certificates");

            }

        }

        /// <summary>
        /// The server keys as the index holds them: by key pin, those of one
        /// listener together, the oldest first. Called under the lock.
        /// </summary>
        private JObject ServerKeysToJSON()

            => new (serverKeys.Values.OrderBy(key => key.Listener.ToString(), StringComparer.Ordinal).
                                      ThenBy (key => key.CreatedAt).
                                      ThenBy (key => key.Id, StringComparer.Ordinal).
                                      Select (key => new JProperty(key.KeyPin.ToHex(), key.ToJSON())));

        /// <summary>
        /// The server keys the index remembers, against the carriers the
        /// directory holds - and the carriers it does not remember, taken back
        /// as server keys from their own subjects. Called under the lock, from
        /// <see cref="Reload"/>, before the index is written.
        /// </summary>
        /// <remarks>
        /// <para>
        /// A key whose carrier is gone, or is now some other key's, is
        /// forgotten and said so: nothing could show it.
        /// </para>
        /// <para>
        /// A carrier nobody remembers - the index was lost, or it was copied in
        /// from a backup - says in its subject which key it carries and which
        /// listener it was made for, so it is told that listener again where
        /// it came back told nothing, and is a server key again. What its
        /// subject cannot say is its start and its end: where the listener has
        /// no other key and this is the only one taken back for it, it is
        /// valid from when it was made, because a listener with one key showed
        /// that one; where several are, none of them has a start yet, because
        /// guessing would hand the clients a key that may not be the one they
        /// pinned - and that is said in the log, with every key pin, for
        /// somebody who knows.
        /// </para>
        /// </remarks>
        private void ReconcileServerKeys()
        {

            #region Remembered, against what was found

            foreach (var key in serverKeys.Values.ToList())
            {

                if (setAside.ContainsKey((key.CarrierId, CertificateKind.TLSServerIdentity)))
                    continue;

                if (entries.TryGetValue((key.CarrierId, CertificateKind.TLSServerIdentity), out var carrier) &&
                    carrier.KeyPin == key.KeyPin)
                {
                    continue;
                }

                serverKeys.Remove(key.KeyPin);

                log.Metrological(LogLevel.Notice,
                                 $"Certificates: the server key '{key.Id}' of the listener '{key.Listener}' was dropped from the index - " +
                                 $"its carrier '{key.CarrierId}' is no longer there.",
                                 "certificates", "security");

            }

            #endregion

            #region Found, and remembered by nobody

            var takenBack = new List<(CertificateEntry Carrier, CertificateUsage Listener)>();

            foreach (var entry in entries.Values.Where(entry => entry.Kind == CertificateKind.TLSServerIdentity &&
                                                                entry.HasPrivateKey                             &&
                                                                entry.KeyPin is not null                        &&
                                                                entry.Subject == entry.Issuer                   &&
                                                                entry.Subject.Contains("OU=" + CarrierMark, StringComparison.Ordinal) &&
                                                                !serverKeys.ContainsKey(entry.KeyPin)).
                                                  OrderBy(entry => entry.Id, StringComparer.Ordinal).
                                                  ToList())
            {

                var keyId     = carrierKey.     Match(entry.Subject);
                var listener  = carrierListener.Match(entry.Subject);

                if (!keyId.Success || !listener.Success ||
                    keyId.Groups[1].Value != entry.KeyPin!.ToHex()[..CertificateEntry.IdLength] ||
                    !CertificateUsage.TryParse(listener.Groups[1].Value, out var usage))
                {
                    continue;
                }

                // Told nothing is every listener - which a carrier is not.
                if (entry.Usages is null)
                    entries[(entry.Id, entry.Kind)] = entry with { Usages = [ usage ] };

                takenBack.Add((entries[(entry.Id, entry.Kind)], usage));

            }

            foreach (var group in takenBack.GroupBy(found => found.Listener))
            {

                var current = group.Count() == 1 &&
                              PresentableKeysOf(group.Key, Clock.GetUtcNow(), out _).Count == 0 &&
                              !serverKeys.Values.Any(key => key.Listener == group.Key && key.KeyPin != group.First().Carrier.KeyPin);

                foreach (var (carrier, listener) in group)
                {

                    var key = new ServerKey(
                                  carrier.KeyPin!,
                                  listener,
                                  KeyAlgorithm.All.FirstOrDefault(algorithm => algorithm.Name == carrier.KeyAlgorithm)?.Id ?? carrier.KeyAlgorithm,
                                  carrier.ImportedAt,
                                  carrier.Id,
                                  ValidFrom:     current ? null : ServerKey.NoStartYet
                              );

                    serverKeys[key.KeyPin] = key;

                    log.Metrological(LogLevel.Warning,
                                     $"Certificates: the carrier '{carrier.Id}' was not in the index and was taken back as the server key '{key.Id}' " +
                                     $"of the listener '{listener}', with the key pin {key.KeyPin.ToHex()}" +
                                     (current
                                          ? ", presented: it is the only one of that listener."
                                          : ", with no start yet: the starts and ends of the listener's keys are not in the index any more. " +
                                            "Give the one the clients pinned a start."),
                                     "certificates", "security");

                }

            }

            #endregion

        }

        #endregion

        #region (private static) CreateCarrier(KeyPair, Algorithm, KeyId, Listener)

        /// <summary>
        /// The self-signed carrier certificate of a server key, DER encoded.
        /// </summary>
        /// <remarks>
        /// <para>
        /// <b>Built to be harmless when it is misused.</b> Nothing in it but the
        /// key is meant to be believed, so it claims as little as it can: no
        /// authority (basicConstraints CA:FALSE, critical), no keyCertSign, a
        /// digital signature for a TLS server and nothing else. A client that
        /// installed it as a root rather than pinning its key cannot be made by
        /// its key to trust a certificate it "issued" - provided the client's
        /// TLS stack honours what is written here (EVQI Transport, key pins,
        /// section 4, B0).
        /// </para>
        /// <para>
        /// A name that says what it is - the key it carries, the listener it
        /// was made for, and that it is checked by its key pin only - and no
        /// subject alternative name: there is no name it could be valid for
        /// that a client would check, and one that looked like this node's
        /// would invite checking it. The key and the listener are in it for
        /// the day the index is lost, when they are all that is left to say
        /// what it was. Dated from 1970 to 9999, for the same reason it names
        /// nothing.
        /// </para>
        /// <para>
        /// Built by Bouncy Castle, as the signing requests are, so that every
        /// kind of key in <see cref="KeyAlgorithm.All"/> gets one.
        /// </para>
        /// </remarks>
        private static Byte[] CreateCarrier(AsymmetricCipherKeyPair  KeyPair,
                                            KeyAlgorithm             Algorithm,
                                            String                   KeyId,
                                            CertificateUsage         Listener)
        {

            var name       = new X509Name($"CN=Key pin carrier {KeyId},OU={CarrierMark},OU=Listener {Listener}");
            var generator  = new X509V3CertificateGenerator();

            generator.SetSerialNumber(PKIFactory.RandomSerial());
            generator.SetIssuerDN    (name);
            generator.SetSubjectDN   (name);
            generator.SetNotBefore   (CarrierNotBefore.UtcDateTime);
            generator.SetNotAfter    (CarrierNotAfter. UtcDateTime);
            generator.SetPublicKey   (KeyPair.Public);

            generator.AddExtension(X509Extensions.BasicConstraints,  true,   new BasicConstraints(false));
            generator.AddExtension(X509Extensions.KeyUsage,          true,   new KeyUsage(KeyUsage.DigitalSignature));
            generator.AddExtension(X509Extensions.ExtendedKeyUsage,  false,  new ExtendedKeyUsage(KeyPurposeID.id_kp_serverAuth));

            return generator.Generate(new Asn1SignatureFactory(Algorithm.SignatureAlgorithm, KeyPair.Private)).GetEncoded();

        }

        #endregion

    }

}
