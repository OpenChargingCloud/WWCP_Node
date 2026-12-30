import { afterAsking,
         request,
         type PinKeys,
         type ServerJudgement }  from '../../api/client';
import type { I18NString }      from './i18n';
import type { SSHFPLevel, SSHFPUpdates } from '../../pages/sshfp';

export { inEnglish, textOf, type I18NString } from './i18n';


// What a node that connects to its back ends keeps for it, and how it is asked: the
// credentials it proves itself with, and the connections it makes and where
// each of them stands. A charging station and a
// local controller keep them alike, and serve them by the same routes -
// OCPPConnectingHTTPAPI's - so the types and the calls are here, for the pages
// of both. A kind of node names them in its own api/client.ts as well, and
// spreads the calls into its own api.


/**
 * One set of credentials this station can prove itself with.
 *
 * The secret half is never in here. `hasSecret` is what takes its place, so a
 * page can tell "not configured yet" from "configured, and you are not being
 * shown it".
 */
export interface StationLogin {
    id:                  string;
    /** What somebody wrote down that it is for, e.g. "CSMS login". */
    description:         I18NString;
    kind:                'basic' | 'totp';
    /** The name the other end knows this station by. */
    login:               string;
    createdAt:           string;
    hasSecret:           boolean;
    /** Whether the one-time password is bound to the TLS session. TOTP only. */
    tlsChannelBinding?:  boolean;
    validitySeconds?:    number;
    length?:             number;
    alphabet?:           string;
    hashAlgorithm?:      string;
}

/** What goes in when credentials are written down or changed. */
export interface LoginToSave {
    id?:                 string;
    description?:        I18NString;
    kind:                'basic' | 'totp';
    login:               string;
    /** Empty means "keep whatever is already there". */
    secret:              string;
    validitySeconds?:    number;
    length?:             number;
    alphabet?:           string;
    hashAlgorithm?:      string;
    tlsChannelBinding?:  boolean;
}

/** One place this station connects to. */
export interface StationConnection {
    id:                  string;
    description:         I18NString;
    url:                 string;
    connectionType:      string;
    /** Which OCPP is spoken here, and so which of this station's two nodes connects. */
    ocppVersion:         string;
    autoConnect:  boolean;
    /** Whether the other end connects: it comes to this node's OCPP server, under the name its URL ends with. */
    inbound?:     boolean;
    /** The name the other end of an inbound connection comes under. */
    inboundName?: string;
    /** The node at its other end, by the name it is spoken to: where this node connects downwards, and so routes by it. */
    remoteNodeId?: string;
    /** Which OCPI is spoken here: of a connection to an EMSP or a charge point operator only. */
    ocpiVersion?:     string;
    /** How OpenADR goes over it: of a connection to a grid operator or of a VEN only. */
    openADRBinding?:  'messages' | 'rest';
    /** The VEN a local controller that connects to this grid operator is taken as. */
    ven?:             string;
    /** Whether the URL makes a TLS connection, which decides what the rest can mean. */
    secure:              boolean;
    /** Over an HTTP WebSocket, or over the SSH subsystem ocpp@open.charging.cloud. */
    transport?:          'websocket' | 'ssh';
    createdAt:           string;
    authenticationId?:   string;
    /** The first identity it names, where it is a wss:// connection: what it was before it could name several. */
    certificateId?:      string;
    /**
     * The identities it proves itself with, in the order written: TLS
     * identities on a wss:// connection, SSH keys on an ssh:// one - none
     * there for the node's own key. Each from when on, where it says.
     */
    identities?:         ConnectionIdentity[];
    /**
     * The host keys the server of an ssh:// connection may show, separated by
     * commas, and the SSH CAs whose host certificates for its host it is
     * believed by, written among them as OpenSSH writes one in known_hosts:
     * "@cert-authority SHA256:..."; none where nothing is pinned.
     */
    sshHostKey?:         string;
    /** Whether an ssh:// connection that pins nothing learns the first host key shown, on probation. */
    sshTrustOnFirstUse?: 'None' | 'HostKey' | 'Ask';
    /** What a host key that matches no pin leads to. */
    sshOnPinMismatch?:   'Refuse' | 'Record' | 'Accept';
    /** How long a learned host key waits for a signed pin set, in seconds. */
    sshProbationTime?:   number;
    /** The version of the signed pin set the pins came from. */
    sshHostKeysVersion?: number;
    /** How far the SSHFP records of its host are believed; left out, "dnssec". */
    sshfp?:              SSHFPLevel;
    /** What a change of those records comes to; left out, "follow". */
    sshfpUpdates?:       SSHFPUpdates;
    /** The host keys adopted from those records, where nothing else is pinned. */
    sshfpHostKeyPins?:   string[];
    /** The host key learned on the first connection, while it is on probation. */
    sshLearnedHostKey?:  string;
    sshLearnedAt?:       string;
    /** The host key its server showed, which waits for an admin to confirm it (trust on first use "Ask"). */
    sshAwaitingHostKey?:  string;
    sshAwaitingSince?:    string;
    /** How it trusts on first use in effect, where that is not what it says: "Ask" for a host under .local. */
    sshTrustOnFirstUseInEffect?:  'None' | 'HostKey' | 'Ask';
    /** Who confirmed the key of its server that it asked about, and when. */
    keyConfirmedBy?:     string;
    keyConfirmedAt?:     string;
    /** The key an admin turned down, by whom and when: the connection is not made until it is saved again. */
    keyRejected?:        string;
    keyRejectedBy?:      string;
    keyRejectedAt?:      string;
    /**
     * Whether the server of a TLS connection is known by the key pin of its key
     * rather than by a CA: it has key pins, or learns one on first use. Only
     * for wss:// and https://.
     */
    keyPinned?:                  boolean;
    /** The key pins of the keys its server may show: 64 lowercase hexadecimal digits each, at most four. */
    serverKeyPins?:              string[];
    /** The version of the signed pin set the key pins came from. */
    serverKeyPinsVersion?:       number;
    /** Where the key pins come from: written down, learned and on probation, or learned and confirmed since. */
    serverKeyPinState?:          'Configured' | 'Learned' | 'Confirmed';
    /** Whether raw public keys (RFC 7250) are offered; this station's TLS stack cannot offer them yet. */
    rawPublicKeys?:              'Off' | 'Prefer' | 'Require';
    /** Whether a wss:// connection that pins no key learns the key pin of the first one shown, on probation. */
    trustOnFirstUse?:            'None' | 'Key' | 'Ask';
    /** How long a learned key pin waits for a signed pin set, in seconds. */
    serverKeyPinProbationTime?:  number;
    /** The key pin learned on the first connection, while it is on probation. */
    serverKeyPinLearned?:        string;
    serverKeyPinLearnedAt?:      string;
    /** The key pin of the key its server showed, which waits for an admin to confirm it (trust on first use "Ask"). */
    serverKeyPinAwaiting?:       string;
    serverKeyPinAwaitingSince?:  string;
    /** How it trusts on first use in effect, where that is not what it says: "Ask" for a host under .local. */
    trustOnFirstUseInEffect?:    'None' | 'Key' | 'Ask';
    /**
     * What the server of a wss:// connection checked by its CA is held to
     * beside that, in the keys a time server, a name server and a meter are
     * held to something with. Never beside key pins.
     */
    pins?:                       PinKeys;
    /** The version of the signed pin set the roots came from. */
    pinsVersion?:                number;
    /** What the station made of the certificate its server showed last, where it is checked by its CA. */
    judgement?:                  ServerJudgement | null;
    /**
     * The version of HTTP its WebSocket is opened over, where it names one:
     * "1.1", "2" or "3", and that alone. Left out, it is "auto": the station
     * offers HTTP/2 and HTTP/1.1 and the server chooses, and goes over
     * HTTP/3 once the server said it is reached over it.
     */
    httpVersion?:                HTTPVersionOfAConnection;
    /** The version of HTTP the WebSocket it has now was opened over. */
    httpVersionInUse?:           '1.1' | '2' | '3';
    /**
     * How its OCPP messages are written, where it is not JSON: "cbor" offers
     * the CBOR subprotocol of its OCPP version and nothing else, "auto"
     * offers it first and takes what the back end chooses. Left out, it is "json".
     */
    encoding?:                   EncodingOfAConnection;
    /** The subprotocol the connection it has now agreed on, over a WebSocket or over ssh://: "ocpp2.1", "ocpp2.1cbor". */
    subprotocolInUse?:           string;
    /**
     * Which signatures the messages the station signs for it get: "jws",
     * "cose" or "both". Left out, the signature policy of the station decides.
     */
    signatureFormats?:           SignatureFormatsOfAConnection;
    warnings?:           string[];
}

/**
 * How many of the charging stations a node serves one of its peers gets,
 * counted by their logins - those switched off left out. Said only by a
 * node that forwards them.
 */
export interface PeerStations {
    /** Those whose forwarding target names the peer first. */
    first:          number;
    /** Those whose forwarding target names it after another peer. */
    inReserve:      number;
    /** Those that name no target, where the peer is the back end in charge; none otherwise. */
    withoutTarget:  number;
    /** Those whose messages go to it now. */
    now:            number;
    /**
     * The stations connected to the node whose messages go to it now, by their
     * names - where it is turned away or is on its way back, where they are
     * and not where their target says -, where the node knows it and any are.
     */
    at?:            string[];
    /** How many messages of its stations the node holds back for it, to be sent in the order they came while it is connected. */
    heldBack?:      number;
    /** When the oldest of them came, where any are held back. */
    heldBackSince?: string;
    /** How many charging sessions that have not ended belong to it: those that began at it. */
    sessions?:      number;
}

/** A peer of the node: the endpoints it holds, and the stations it gets, where those are said. */
export interface ConnectionPeer {
    id:                string;
    description:       I18NString;
    endpoints:         string[];
    stations?:         PeerStations;
    /** What it is: "CSMS", "LocalController", ... - a label. */
    kind?:             string;
    /** Its role: "Primary", "Successor", "Observer", "EnergyManager", "Service", "Custom". */
    role?:             string;
    /** What its endpoints carry: "OCPP 2.1", "OCPI 2.2.1". */
    protocol?:         string;
    /** Its rights as they are written: left out for the preset of its role, the id of a profile, or lists of its own. */
    rights?:           string | PeerOwnRights;
    /** What it may do, whatever form its rights are written in. */
    effectiveRights?:  PeerEffectiveRights;
    /** How its connections follow DNS changes, as it is written: what is left out is the default. */
    dnsChanges?:          PeerDNSChanges;
    /** What its connections do on a change where it says nothing: the default of its kind. */
    onDNSChangeDefault?:  string;
    /** What its connection now was dialled through, and what became of the changes of it; left out where it has none. */
    dnsChangeStatus?:     PeerDNSChangeStatus;
    /** What the node has to say of it beside: a station, where it was told copies of transactions and said otherwise of a token than their owner. Left out where nothing. */
    notes?:               PeerNote[];
}

/**
 * Something a node has to say of one of its peers beside its role and rights,
 * shown under it (Node-Connections-Concept.md, section 3.6.10, point 9).
 */
export interface PeerNote {
    /** What it is about: "tokenStatusDifferences". */
    kind:     string;
    /** What the page says, in a sentence. */
    text:     string;
    /** The lines below it, the newest first. */
    details:  string[];
    /** Where the API says all of it, below its version: "/transactions/...". */
    link?:    string;
}

/**
 * How the connections of a peer follow the changes of what they were dialled
 * through ("dnsChanges", white paper "DNS Push in Operation", section 6.1):
 * each left out is the default - of its kind, of the DNS client, 300 s, 3.
 */
export interface PeerDNSChanges {
    /** "Ignore", "MoveOnRemoval", "MoveToBetter" or "Reconnect". */
    onDNSChange?:      string;
    /** Within how many seconds it moves, drawn per change. */
    moveSpread?:       number;
    /** How long a better target must stay before it moves to it. */
    settle?:           number;
    /** How often it moves within an hour at most; 0 never. */
    maxMovesPerHour?:  number;
}

/** What a peer's connection was dialled through, and what became of the changes of it. */
export interface PeerDNSChangeStatus {
    /** What it does on a change, as written or by default. */
    onDNSChange:         string;
    /** False while a change concerns it. */
    current:             boolean;
    movesInTheLastHour:  number;
    /** The name, then the address it connected to. */
    dialledThrough?:     string;
    /** When it moves, where a move is pending - ISO 8601. */
    moveAt?:             string;
    /** Why it moves, where a move is pending. */
    pending?:            string;
    lastMoveAt?:         string;
}

/** The rights of a peer as lists of its own. */
export interface PeerOwnRights {
    inbound:   string[];
    outbound:  string[];
}

/**
 * What a peer may do (section 3.6 of Node-Connections-Concept.md): the profile
 * it is held to - "own" for lists of its own, "full" for the primary -, what it
 * may ask and is sent, and what the rule of the primary takes from a secondary.
 */
export interface PeerEffectiveRights {
    profile:      string;
    inbound:      string[];
    outbound:     string[];
    primaryOnly:  string[];
}

/** A rights profile of peers, as peers.json keeps it. */
export interface PeerRightsProfile {
    id:            string;
    name:          string;
    protocol:      string;
    inbound:       string[];
    outbound:      string[];
    description?:  I18NString;
}

/** What a peer is changed to: what is left out stays; rights null are the preset of its role again. */
export interface PeerToSave {
    id:            string;
    role?:         string;
    rights?:       string | PeerOwnRights | null;
    /** How its connections follow DNS changes; null, or an empty object, for the defaults. */
    dnsChanges?:   PeerDNSChanges | null;
}

/**
 * One of the identities a connection proves itself with, and from when on.
 * Of those whose time has come the one that came last goes first: over TLS
 * the first that can be shown is, over SSH all are offered in that order.
 */
export interface ConnectionIdentity {
    id:     string;
    /** From when on it is shown, as ISO 8601; left out for from the start. */
    from?:  string;
}

/** The version of HTTP a ws:// or wss:// connection opens its WebSocket over. */
export type HTTPVersionOfAConnection = 'auto' | '1.1' | '2' | '3';

/** How the OCPP messages of a connection are written. */
export type EncodingOfAConnection = 'json' | 'cbor' | 'auto';

/** Which signatures a connection writes; "policy" is what the signature policy of the station says. */
export type SignatureFormatsOfAConnection = 'policy' | 'jws' | 'cose' | 'both';

/** What goes in when a connection is written down or changed. */
export interface ConnectionToSave {
    /** The version of HTTP its WebSocket is opened over; left out, the station keeps the one it has. */
    httpVersion?:        HTTPVersionOfAConnection;
    /** How its OCPP messages are written; left out, the station keeps what it says. */
    encoding?:           EncodingOfAConnection;
    /** Which signatures it writes; left out, the station keeps what it says, and "policy" is saying nothing. */
    signatureFormats?:   SignatureFormatsOfAConnection;
    id?:                 string;
    description?:        I18NString;
    url:                 string;
    connectionType:      string;
    ocppVersion:         string;
    autoConnect:  boolean;
    /** Whether the other end connects; left out, it stays as it is. */
    inbound?:     boolean;
    /** The node at its other end; left out, it stays as it is. */
    remoteNodeId?: string;
    /** Which OCPI: for an EMSP or a charge point operator, and sent for nothing else. */
    ocpiVersion?:     string;
    /** How OpenADR goes over it: for a grid operator or a VEN, and sent for nothing else. */
    openADRBinding?:  'messages' | 'rest';
    /** Which VEN a local controller that connects here is: sent for that alone. */
    ven?:             string;
    authenticationId:    string | null;
    certificateId:       string | null;
    /** The identities it names; where they are sent, they go before "certificateId". */
    identities?:         ConnectionIdentity[];
    /** The host keys typed, separated by commas, and the CAs typed among them as "@cert-authority SHA256:...": "" for none. */
    sshHostKey?:         string;
    sshTrustOnFirstUse?: 'None' | 'HostKey' | 'Ask';
    sshOnPinMismatch?:   'Refuse' | 'Record' | 'Accept';
    sshProbationTime?:   number;
    /** Left out, as it is - unlike what an "ssh" block of a time server says. */
    sshfp?:              SSHFPLevel;
    sshfpUpdates?:       SSHFPUpdates;
    /** Sent only as [], to forget the host keys adopted from SSHFP records; left out, they are kept. */
    sshfpHostKeyPins?:   string[];
    /**
     * The host keys the page showed when it was drawn: where those typed are
     * still those, the station keeps the ones it has now - taken from a signed
     * pin set meanwhile, perhaps.
     */
    sshHostKeyAsShown?:  string;
    /** The key pins typed, one each: none for none. */
    serverKeyPins?:              string[];
    /** The key pins the page showed when it was drawn, as for the host keys. */
    serverKeyPinsAsShown?:       string[];
    rawPublicKeys?:              'Off' | 'Prefer' | 'Require';
    trustOnFirstUse?:            'None' | 'Key' | 'Ask';
    serverKeyPinProbationTime?:  number;
    /** What its server is to be held to; nothing in it for nothing. */
    pins?:                       PinKeys;
    /** What the page showed it held to when it was drawn: what was learned since, or taken from a signed pin set, stays. */
    pinsAsShown?:                PinKeys;
}

/** A key a signed pin set is believed of: the point of an elliptic curve, in base64, as an OCPP signature's keyId carries it. */
export interface PinSetSigner {
    publicKey:    string;
    description:  string;
    createdAt:    string;
}

/** One of the keys a node signs in with over SSH: its own, or one somebody made beside it. */
export interface SshKey {
    /** What a connection names it by; "own" for the node's own. */
    id:           string;
    label:        string;
    /** Whether it is the node's own: what a connection that names none signs in with. */
    own:          boolean;
    /** Whether there is a key yet: the node's own is made when it is first needed. */
    made:         boolean;
    /** Its public half, as a line of authorized_keys; null where it is not made yet. */
    publicKey:    string | null;
    fingerprint:  string | null;
    path:         string;
    createdAt:    string | null;
}

/** The key this station signs in with over SSH. */
export interface StationSshKey {
    /** Its public half, as a line of authorized_keys. */
    publicKey:    string;
    fingerprint:  string;
    path:         string;
}

/** One line of what happened while a connection was being tested. */
export interface ConnectionTestStep {
    /** Milliseconds since the test started. */
    at_ms:  number;
    level:  'info' | 'notice' | 'warning' | 'error';
    text:   string;
}

/**
 * What a connection test asks its back end in OCPP once it is connected: a
 * Heartbeat, or nothing - everything up to the handshake and no further.
 */
export type ConnectionTestAsks = 'heartbeat' | 'none';

/** How long the station waits for the answer to what a connection test asked, in seconds. */
export const connectionTestAnswerWithin = 10;

/** What came of testing one connection. */
export interface ConnectionTest {
    description?: I18NString;
    url:          string;
    ok:           boolean;
    runtime_ms:   number;
    steps:        ConnectionTestStep[];
    /** The key pin of the key the server of a wss:// connection showed, believed or not: what it would be pinned to. */
    serverKeyPin?: string;
    /** What the test asked in OCPP once it was connected, and what came of it; absent where it did not come that far, or asked nothing. */
    ocpp?: {
        request:        string;
        sent:           unknown[];
        sentAt_ms:      number;
        answered:       boolean;
        answer?:        unknown[];
        /** Whether the answer is a CALLERROR: an answer in OCPP all the same. */
        error?:         boolean;
        roundTrip_ms?:  number;
    };
}

/**
 * Where a connection this station made stands.
 *
 * Three kinds of "not connected", because they ask three different things of
 * whoever is looking: lost and trying are waited out, the station comes back by
 * itself; refused needs the other end fixed; not connected and failed need this
 * end fixed. And one that is not connected on purpose: standby, an endpoint of
 * a back end that has more than one, connected to when the one connected to now cannot be
 * reached.
 */
/** A back end a host on the link announces by DNS-SD (mDNS-Concept.md, B.6). */
export interface FoundService {
    serviceType:  string;
    instance:     string;
    host:         string | null;
    port:         number | null;
    text:         string[];
    addresses:    string[];
    /** The URL a connection to it is made with, where it says enough. */
    url:          string | null;
}

/** What a search of the link found, and whether Multicast DNS is on at all. */
export interface FoundServices {
    multicast:  boolean;
    services:   FoundService[];
}

export type ConnectionStatus = 'connected' | 'lost' | 'trying' | 'refused' | 'notConnected' | 'failed' | 'standby' | 'waiting' | 'awaitingConfirmation';

/**
 * What the far end of a connection last said of another connection of this
 * node's identity (white paper "EVQI Transport", section 12.6): that it took
 * the place of this one, or that this one was refused again and again while it
 * is alive.
 */
export interface AnotherConnection {
    signal:          'superseded' | 'refused';
    /** When it said so, the last time. */
    at:              string;
    /** How many attempts in a row it refused, where it refused. */
    refusalsInARow:  number;
    /** How the transport refuses: "409", "HELLO refused with "connection-exists"". */
    refused:         string;
}

/** What became of one connection this station made, and since when. */
export interface ConnectionState {
    status:          ConnectionStatus;
    since:           string;
    /** The sentence the station logged when it came to stand there. */
    said:            string;
    /** What was connected to - which is what is written down now only until something is changed. */
    description:     I18NString;
    url:             string;
    ocppVersion:     string;
    /** While it is tried again: which attempt comes next, and when. */
    attempt?:        number;
    nextAttemptAt?:  string;
    /** What its far end last said of another connection of this node's identity, where it is worth a warning. */
    anotherConnection?:  AnotherConnection;
}

/** Where every connection this station made stands, and what time it is there. */
export interface ConnectionStates {
    /** The station's own clock, which is what "since" and "next" are counted from. */
    timestamp:  string;
    states:     Record<string, ConnectionState>;
}

/** An identity of the node's certificate store, as far as a connection is concerned: what it may show when it is made. */
export interface ConnectionCertificate {
    /** The handle of the identity in the certificate store. */
    id:                  string;
    /** What it is called there. */
    label?:              string;
    subject:             string;
    algorithm:           string;
    notAfter?:           string;
    /** Whether it is switched on. */
    active?:             boolean;
    hasCertificate:      boolean;
    /** Whether it can be shown right now: switched on, in its window, and with its key. */
    canBeHeldUp:         boolean;
}

/**
 * Everything the two pages work from.
 *
 * One shape for both, from one handler on the station: the Connections page
 * needs the credentials in order to offer them, and the Authentication page
 * needs the connections in order to say which ones a removal would break.
 */
export interface StationConnections extends ConnectionStates {
    directory:             string;
    authentications:       StationLogin[];
    connections:           StationConnection[];
    /** The peers the connections are endpoints of: each the endpoints it holds, by id. */
    peers?:                ConnectionPeer[];
    /** The roles a peer may have. */
    peerRoles?:            string[];
    /** The rights profiles of peers, of every protocol - but "full", which every protocol has. */
    peerRightsProfiles?:   PeerRightsProfile[];
    certificates:          ConnectionCertificate[];
    /** Null until the first ssh:// connection made it. */
    sshClientKey?:         StationSshKey | null;
    /** Every key it signs in with over SSH: its own first, then the ones somebody made. */
    sshKeys?:              SshKey[];
    /** The keys a pin set for a connection over SSH is believed of. */
    pinSetSigners?:        PinSetSigner[];
    connectionTypes:       string[];
    ocppVersions:          string[];
    /** What this kind of node writes down as a connection; left out, everything a node that connects to its back end does. */
    rules?: {
        /** Whether a connection may be one the other end makes. */
        inbound:                boolean;
        /** Whether a connection may go over ssh://. */
        ssh:                    boolean;
        /** Whether a connection names the node at its other end, and has to. */
        namesTheNodeItLeadsTo:  boolean;
        /** The protocols over which nothing is routed, and that may name who is there all the same: "OCPI", its party. */
        namesWhoIsThereOver?:   string[];
    };
    maxDescriptionLength:  number;
    minSharedSecretLength: number;
    /** Always false, and said out loud: a secret is written here and never read back. */
    secretsAreReadable:    boolean;
    totpDefaults: {
        validitySeconds:   number;
        length:            number;
        alphabet:          string;
        hashAlgorithm:     string;
    };
}

/**
 * The routes of the credentials and the connections, as a kind of node has
 * them in its own api: api.authentications and api.connections. Who the node
 * is when it connects - the identity a connection shows - is its certificate
 * store's, and every node's: see "@node/api/client".
 */
export const connectionsAPI = {

    authentications: {

        get:     ()                  => request<StationConnections>('GET', '/configuration/authentications'),

        add:     (entry: LoginToSave) =>
                     request<{ id: string; connections: StationConnections }>(
                         'POST', '/configuration/authentications', entry),

        /** A secret left empty keeps the one already there. */
        update:  (entry: LoginToSave) =>
                     request<StationConnections>('POST', '/configuration/authentications/update', entry),

        /** Refused while a connection is using it, and the refusal names it. */
        remove:  (id: string) =>
                     request<StationConnections>('POST', '/configuration/authentications/remove', { id })

    },

    /** What a peer is, and the rights profiles of peers (section 3.6 of Node-Connections-Concept.md). */
    peers: {

        /** Refused, and the refusal says why, where a secondary would get what is the primary's alone. */
        update:         (peer: PeerToSave) =>
                            request<StationConnections>('POST', '/configuration/peers/update', peer),

        /** Made or changed; refused where it would give a peer of it what is the primary's alone. */
        saveProfile:    (profile: PeerRightsProfile) =>
                            request<StationConnections>('POST', '/configuration/peers/rightsProfiles', profile),

        /** Refused while a peer has it, by its name or as the preset of its role. */
        removeProfile:  (protocol: string, id: string) =>
                            request<StationConnections>('POST', '/configuration/peers/rightsProfiles/remove', { protocol, id })

    },

    /** The keys the node signs in with over SSH, beside its own: made and removed at what making a key of the certificate store asks. */
    sshKeys: {

        make:    (label: string) =>
                     request<{ id: string; connections: StationConnections }>('POST', '/configuration/sshKeys', { label }),

        /** Refused while a connection signs in with it, and for the node's own. */
        remove:  (id: string) =>
                     request<StationConnections>('POST', '/configuration/sshKeys/remove', { id })

    },

    connections: {

        get:     ()                       => request<StationConnections>('GET', '/configuration/connections'),

        add:     (entry: ConnectionToSave) =>
                     request<{ id: string; connections: StationConnections }>(
                         'POST', '/configuration/connections', entry),

        update:  (entry: ConnectionToSave) =>
                     request<StationConnections>('POST', '/configuration/connections/update', entry),

        remove:  (id: string) =>
                     request<StationConnections>('POST', '/configuration/connections/remove', { id }),

        /** A key a pin set for a connection over SSH is believed of - the CSMS's signing anchor. */
        addPinSetSigner:     (publicKey: string, description: string) =>
                                 request<StationConnections>('POST', '/configuration/connections/pinSetSigners', { publicKey, description }),

        removePinSetSigner:  (publicKey: string) =>
                                 request<StationConnections>('POST', '/configuration/connections/pinSetSigners/remove', { publicKey }),

        /**
         * Confirm the key of a server that waits for an admin - or one learned
         * on probation: pinned from now on. The key shown goes with it, so that
         * another one waiting meanwhile is not confirmed unseen.
         */
        confirmKey:          (id: string, key: string) =>
                                 request<StationConnections>('POST', '/configuration/connections/confirmKey', { id, key }),

        /** The back ends the hosts on the link announce by DNS-SD; slow on purpose - it listens for three seconds. */
        discover:            () =>
                                 request<FoundServices>('POST', '/configuration/connections/discover', {}),

        /** Turn the key of a server that waits for an admin down: the connection is not made until it is saved again. */
        rejectKey:           (id: string) =>
                                 request<StationConnections>('POST', '/configuration/connections/rejectKey', { id }),

        /**
         * Where each connection this station made stands - asked again and
         * again while the page is open, and therefore only that, rather than
         * everything the page was drawn from.
         */
        states:  ()  => request<ConnectionStates>('GET', '/status/connections'),

        /**
         * Make this connection once, and say everything that happened.
         *
         * Takes the fields rather than an identification, because the page
         * offers this beside a connection being written down for the first
         * time as well as beside one that exists - and both times what
         * somebody means is "test what is on the screen". Nothing is stored.
         *
         * Slower than the other writes on purpose: the station stays connected
         * for about two seconds to see whether anything is said, so the
         * deadline has to cover the connection plus that - and, where the
         * back end is asked something, the time the station waits for an
         * answer that may never come.
         */
        test:    (entry: ConnectionToSave, asks: ConnectionTestAsks = 'heartbeat') =>
                     request<ConnectionTest>('POST', '/configuration/connections/test', { ...entry, ocppRequest: asks },
                                             afterAsking(asks === 'none' ? [ 2 ] : [ connectionTestAnswerWithin, 2 ]))

    }

};

/** What marks an SSH CA among the host keys of a connection, as OpenSSH marks one in known_hosts. */
export const certAuthorityMarker = '@cert-authority';

/** The entries of a set of host keys as it is written: separated by commas or line breaks. */
function entriesOf(text: string | undefined): string[] {
    return (text ?? '').split(/[,\r\n]+/).map(entry => entry.trim()).filter(entry => entry !== '');
}

/** Whether an entry of a set of host keys is an SSH CA. */
function isCertAuthority(entry: string): boolean {
    return entry.toLowerCase().startsWith(certAuthorityMarker) &&
           (entry.length === certAuthorityMarker.length || /\s/.test(entry[certAuthorityMarker.length]!));
}

/** The host keys of a set as it is written, without its CAs. */
export function sshHostKeysOf(text: string | undefined): string[] {
    return entriesOf(text).filter(entry => !isCertAuthority(entry));
}

/** The SSH CAs of a set of host keys as it is written, without their marker. */
export function sshHostCAsOf(text: string | undefined): string[] {
    return entriesOf(text).filter(isCertAuthority).map(entry => entry.slice(certAuthorityMarker.length).trim());
}

/**
 * The host keys of a connection as they are sent: the keys as they were
 * typed, then each CA typed - with or without its marker - behind
 * "@cert-authority"; "" for none.
 */
export function sshHostKeysWith(keys: string, cas: string): string {
    const typedCAs = entriesOf(cas).map(ca => isCertAuthority(ca) ? ca.slice(certAuthorityMarker.length).trim() : ca).
                                    filter(ca => ca !== '');
    return [ keys.trim(), ...typedCAs.map(ca => `${certAuthorityMarker} ${ca}`) ].filter(part => part !== '').join(', ');
}
