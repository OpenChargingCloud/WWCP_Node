import { config } from '../config';
import type { SSHFPSettings } from '../pages/sshfp';


// What the JSON API every node has answers: the routes WWCP_Node's NodeHTTPAPI
// serves below /api/v1, whatever the kind of node. Everything but the sign-in
// needs the session cookie, which the browser sends by itself because every
// request here is same-origin.
//
// A kind of node builds its own client on this: its own resources, status,
// configuration and kinds of certificate, named in nodeAPI() at the end, and
// its own routes on top, which go through the same request().


// ---------------------------------------------------------------------------
// The log
// ---------------------------------------------------------------------------

/** How loudly a log entry asks to be read. */
export type LogLevel = 'debug' | 'info' | 'notice' | 'warning' | 'error' | 'critical';

/** The levels in the order the node defines them, quietest first. */
export const logLevels: LogLevel[] = ['debug', 'info', 'notice', 'warning', 'error', 'critical'];

/** One thing that happened inside the node. */
export interface LogEntry {
    /** A number that only ever grows, so the page can tell what it has seen. */
    id:             number;
    timestamp:      string;
    level:          LogLevel;
    /** What it is about: "http", "dns", "nts", ... - without the level. */
    tags:           string[];
    message:        string;
    /** Whatever else belongs to it, when there is more than one line to say. */
    data?:          unknown;
    /** Bears on the time or the trust, and was signed into the metrological log as well. */
    metrological?:  true;
}

/** What a page of the log brings back. */
export interface LogPage {
    /** The newest id of the whole log, whatever this page was filtered by. */
    lastId:    number;
    capacity:  number;
    tags:      string[];
    entries:   LogEntry[];
}


// ---------------------------------------------------------------------------
// Who may do what
// ---------------------------------------------------------------------------

/**
 * What a role may be allowed to touch on every node, as the node's
 * NodeResources name it. A kind of node adds its own.
 */
export type NodeResource = 'configuration' | 'dns' | 'nts' | 'certificates' | 'ssh' | 'log'
                         | 'node' | 'reset' | 'reset-immediate' | 'state' | 'firmware' | 'signatures';

/** How a resource may be touched. */
export type Operation = 'read' | 'edit' | 'run';

/**
 * What somebody signed in may do: an operation on a resource, written
 * "dns:edit".
 *
 * A copy of what the node enforces, not the enforcement: it is here so a page
 * can grey out what this person may not do instead of offering it and letting
 * them find out by being refused. Every request is checked again on arrival,
 * so editing this list in a browser buys a button that answers 403. Spelt out
 * resource by resource by the node, so "*" never arrives here.
 */
export type Permission<R extends string = NodeResource> = `${R}:${Operation}`;

/** Who is signed in to the web interface, as every node says it. A kind of node may say more. */
export interface NodeMe<R extends string = NodeResource> {
    username:       string;
    /**
     * The local time the pages show their times in, where the node has one
     * set: its time zone, or the offsets set by hand. Nothing for the
     * browser's own.
     */
    localTime?:     LocalTime;
    roles:          string[];
    permissions:    Permission<R>[];
    /**
     * Whether the log is for them: what the log itself would answer. A kind
     * of node decides what it takes - a sign-in, or a permission its drivers
     * do not have - and the pages follow the log, and offer its page, as this
     * says rather than working the rule out for themselves.
     */
    mayReadTheLog:  boolean;
    /**
     * The pages of certificates the store keeps kinds for, so that the menu
     * offers no page that would say it looks after nothing - "Server
     * identities" on a node whose web interface is not served from the store,
     * say. Nothing from a node too old to say it.
     */
    certificatePages?:  CertificatePageName[];
    /**
     * What the node says above every page to them: the warning that its web
     * interface is served over plain HTTP beyond its machine, to an
     * administrator. Nothing where it has nothing to say - and nothing from a
     * node too old to say anything.
     */
    notices?:       string[];
}


// ---------------------------------------------------------------------------
// The node
// ---------------------------------------------------------------------------

/** How the node is doing right now, as every node says it. A kind of node may say more. */
export interface NodeStatus {
    service:    string;
    version:    string;
    hermod:     string | null;
    timestamp:  string;
    startedAt:  string;
    uptime:     string;
    sessions:   number;
    log:        { entries: number; capacity: number; lastId: number; tags: string[] };
}

/**
 * What the node is made of. Only the shape a page relies on is named here.
 * The fields of a section are rendered from whatever the node sends, so a
 * field added on the server needs no change here or on a page; a section
 * added there shows once a page has a card for it. A kind of node adds its
 * own sections.
 */
export interface NodeConfiguration {
    http:        Record<string, unknown>;
    web:         Record<string, unknown>;
    log:         Record<string, unknown>;
    time:        Record<string, unknown>;
    /** One line per repository the node was built from: name, version and commit, and the assembly where two lines share a name - see librariesCard(). */
    assemblies:  Record<string, unknown>[];
}


// ---------------------------------------------------------------------------
// What a server is held to
// ---------------------------------------------------------------------------

/** What a certificate other than the one a server is held to comes to. */
export type PinMismatch = 'refuse' | 'record' | 'accept';

/** What a server is held to from the first time it is believed. */
export type TrustOnFirstUse = 'root' | 'certificate';

/**
 * What one server is held to beyond what every server is held to, as the
 * node reads it back: the certificates it may show and the roots its chain
 * may end at - any one of them - what a mismatch comes to, and what it learns
 * the first time it is believed. Every fingerprint is a SHA-256 one, in the
 * 64 lower-case digits the node keeps.
 */
export interface ServerPins {
    /** The first certificate and root once more, as they were read when there could be only one of each. */
    certificate:      string | null;
    root:             string | null;
    certificates:     string[];
    roots:            string[];
    onMismatch:       PinMismatch;
    trustOnFirstUse:  TrustOnFirstUse | null;
    /** The group of roots its chain has to end at: the TLS roots of the store marked for it. Absent from a node that knows no groups. */
    rootGroup?:       string | null;
}

/**
 * What a server is held to, in the keys its entry is written with: one of a
 * kind under the singular key, several under the plural - the way the
 * configuration file says it, and the way the node takes it back.
 */
export interface PinKeys {
    certificateFingerprint?:   string;
    certificateFingerprints?:  string[];
    rootFingerprint?:          string;
    rootFingerprints?:         string[];
    onMismatch?:               PinMismatch;
    trustOnFirstUse?:          TrustOnFirstUse;
    rootGroup?:                string;
}

/** What a server was last believed with - pinned or not, another one is noticed. */
export interface KnownServer {
    certificate:  string;
    root:         string | null;
    since:        string;
}

/** What the node made of a server's certificate, in one word. */
export type JudgementOutcome = 'accepted' | 'recorded' | 'tolerated'
                             | 'pinMismatch' | 'untrusted' | 'wrongName' | 'noCertificate';

/** What the node made of the certificate a server showed, the last time it showed one. */
export interface ServerJudgement {
    server:       string;
    service:      string;
    at:           string;
    /** Whether the server was used: "recorded" and "tolerated" are, although a fingerprint did not match. */
    accepted:     boolean;
    outcome:      JudgementOutcome;
    certificate:  string | null;
    root:         string | null;
    /** The node's own root it was validated by, where this machine knows none. */
    anchoredBy:   string | null;
    heldTo:       Pick<ServerPins, 'certificate' | 'root' | 'certificates' | 'roots' | 'rootGroup'> | null;
    /** What it was held to from this connection on, trusted on first use. */
    learned:      TrustOnFirstUse | null;
    /** What it had been believed with before, where this was another certificate. */
    previously:   KnownServer | null;
    /** Only in the answer to a test: what was found, one step after another. */
    steps?:       { level: 'info' | 'notice' | 'warning' | 'error'; text: string }[];
}


// ---------------------------------------------------------------------------
// Name resolution
// ---------------------------------------------------------------------------

/**
 * One name server as the node is told it: what its configuration keeps, with
 * what it is held to where it is asked over TLS or HTTPS.
 */
/**
 * How a name server over an OCPP connection of the node is asked (white paper
 * "DNS over OCPP", section 7.6): the connection, and the timeout of its
 * requests. Such a server has no address and no port of its own.
 */
export interface DNSOverOCPPEntry {
    /** The id of the connection on the Connections page, or "CentralSystem". */
    connection:       string;
    /** 1 to 30 seconds; none for 10. */
    timeoutSeconds?:  number | null;
}

export interface DNSServerEntry extends PinKeys {
    /**
     * What a CSMS knows the server by, whatever its address becomes: the node
     * names every server it has with one, and keeps the ones sent back. None
     * for a server added on the page, which the node gives the next free one.
     */
    id?:                  string;
    /** An IP address or a host name. */
    address:              string;
    port:                 number;
    transport:            string;
    queryTimeoutSeconds:  number | null;
    /** Over an OCPP connection: which one - and then no address and no port are sent. */
    ocpp?:                DNSOverOCPPEntry;
    /** Over SSH: how, and what its host key is held to - only where its transport is SSH. */
    ssh?:                 NTSServerSSH;
    /**
     * Over TLS: the id of the TLS identity it is shown as the node's client
     * certificate. Left out of what is sent, the node keeps the one it has;
     * null takes it away.
     */
    certificateId?:       string | null;
    /**
     * What the page showed the server held to, in the keys above: the node
     * changes only what was changed on the page, and keeps what the server
     * learned while the page was open. Only on a server the page loaded, and
     * never read back.
     */
    pinsAsShown?:         PinKeys;
}

/**
 * One name server the node asks, and what the node says about it: what it is
 * held to once more, the way the NTS answer has it, what was made of its
 * certificate last, and what it was last believed with. Those three are read
 * and never sent back.
 */
export interface DNSServer extends DNSServerEntry {
    /** Over an OCPP connection: what its last request came to (Accepted, NotConnected, ...), none before the first. */
    ocppStatus?:      string | null;
    /** Over an OCPP connection: the connection it is asked over now, none where there is none. */
    ocppConnection?:  string | null;
    /** Over SSH: what its last attempt came to (Accepted, PinMismatch, Untrusted, ...), none before the first. */
    sshStatus?:       string | null;
    /** Over SSH: the SHA-256 fingerprint of the host key it showed last - the certified key, where it showed a certificate. */
    sshHostKey?:      string | null;
    /** Over SSH: what the host key it showed last came to. */
    sshJudgement?:    { at: string; status: string; hostKey: string; matched: boolean; accepted: boolean; why: string;
                        hostCertificate?: SSHHostCertificateChange } | null;
    /** Over TLS: why it is not shown the client certificate its entry names, where it is not. */
    certificateProblem?:  string;
    heldTo?:     ServerPins | null;
    judgement?:  ServerJudgement | null;
    known?:      KnownServer | null;
}

/** What may be changed about the name resolution while the node runs. */
export interface DNSSettings {
    queryTimeoutSeconds:  number;
    /** null leaves it to the server's own default. */
    recursionDesired:     boolean | null;
    useCache:             boolean;
    dnssecOK:             boolean;
    followCNAMEs:         boolean;
    maxCNAMEFollows:      number;
    maxRetries:           number;
    /**
     * Whether only the servers reached over TLS or HTTPS are asked: those in
     * clear text stay in the list and are not asked, and none can be added.
     */
    encryptedOnly:        boolean;
}

/** How the node resolves names. */
/**
 * What the time server of the SSH logins says about its clock (RFC 5905 § 7.3),
 * from the check of this node's clock against its legal group.
 */
export interface SSHTimeServerClock {
    /** The stratum it reports: one below the server the check rests on, 16 where it is not synchronised. */
    stratum:       number;
    /** The server the check rests on, "LOCL" where the clock is not checked, or null where none was found yet. */
    reference:     string | null;
    /** Whether a station takes its time from it. */
    synchronised:  boolean;
    /** Whether the clock is checked against NTS at all. */
    checked:       boolean;
    /** Why it is not synchronised: "neverChecked", "stale" or "offBy" - or null. */
    why:           string | null;
}

/** The SSH server the command line is served over, as its page shows it. */
export interface SSHConfiguration {
    /** Whether it runs, on which port, whether passwords open it, and whether it serves SFTP - as it is now. */
    enabled:        boolean;
    port:           number | null;
    passwords:      boolean;
    /** Whether a client must signal strict KEX (Terrapin), or is turned away before it signs in. */
    strictKex:      boolean;
    sftp:           boolean;
    /** Whether this kind serves SFTP where the file does not say: off, except where the program says so. */
    sftpByDefault:  boolean;
    /** Names for the logins of the kind - its stations - over their SSH connection, passed on to this node's name servers. */
    dns:            { enabled: boolean; served: boolean; subsystem: string; upstream: string };
    /** Time for the logins of the kind: NTS-KE over their SSH connection, NTP with NTS on a UDP port of this node. */
    nts:            { enabled: boolean; served: boolean; subsystem: string; ntpPort: number; ntpHost: string | null; plainNTP: boolean; masterKeys: string;
                      /** What its time server says about its clock while it runs, or null. */
                      clock: SSHTimeServerClock | null };
    /** Why names or time are not served as the file says - a port that is taken, say - or null. */
    namesAndTimeProblem: string | null;
    listenAddress:  string;
    url:            string | null;
    /** The port it takes where nobody says: 20000 above the web interface's. */
    defaultPort:    number | null;
    /** The configuration file it is saved to. */
    file:           string;
    /** What the file's "ssh" section says. */
    configured:     { enabled?: boolean; port?: number; passwords?: boolean; strictKex?: boolean; sftp?: boolean; accessRules?: SSHAccessRule[];
                      maxConnections?: Record<string, number>;
                      dns?: { enabled?: boolean }; nts?: { enabled?: boolean; ntpPort?: number; ntpHost?: string; plainNTP?: boolean } };
    /** The SSH access rules in effect, the first that matches deciding. */
    accessRules:    SSHAccessRule[];
    /** What a switch on the command line said, which wins over the file: --no-ssh, --ssh-port. */
    commandLine:    { enabled?: boolean; port?: number };
    limits:         { loginGraceTime: number; maxAuthTries: number; maxSessions: number; maxConnections: number;
                      maxUnauthenticated: number; maxUnauthenticatedPerAddress: number;
                      clientAliveInterval: number | null; clientAliveCountMax: number;
                      /** Each kind that signs in - "account", and what the kind of node lets in besides: "station" -
                       *  with how many connections it may have open at once, and how many it has. */
                      byKind?: Record<string, { maxConnections: number; connections: number }> };
    hostKeys:       { algorithm: string; fingerprint: string; publicKey: string; file: string; knownHosts: string }[];
    /** What it offers, in the order it prefers them. */
    algorithms:     { keyExchange: string[]; hostKey: string[]; cipher: string[]; mac: string[]; compression: string[] };
    /** The folders SFTP shows, served or not, and what reading and writing each needs: null to read is anybody signed in, null to write is nobody. */
    sftpAreas:      { path: string; read: string | null; write: string | null }[];
    /** Connections open now, signed in or not. */
    connections:    number;
    /** The sessions over SSH - at the command line, of SFTP, or of a subsystem the kind serves - the oldest first.
     *  "principal" is what signed in: "account", or what a kind lets in besides ("station"), whose name is then in "account". */
    sessions:       { id: string; kind: 'cli' | 'sftp' | 'subsystem'; account: string; principal?: string;
                      subsystem?: string | null; label?: string | null; from: string; key: string | null; since: string }[];
    /** Every account, with the keys it may sign in with. */
    accounts:       { account: string; keys: { fingerprint: string; algorithm: string; comment: string; label: string | null;
                                               created: string; createdBy: string | null; isDisabled: boolean }[] }[];
    /** Said beside a change: a switch on the command line that wins over what was saved. */
    notice?:        string;
}

/**
 * One SSH access rule: an action, and what it applies to - every condition left
 * out matching everything. Rules can only restrict what the accounts, their
 * roles and keys let in anyway.
 */
export interface SSHAccessRule {
    action:         'allow' | 'deny';
    /** "account:<name>", "station:<id>", "group:<name>" - * and ? as wildcards. */
    principal?:     string;
    /** "shell", "sftp", "subsystem:<name>"; left out for everything, signing in included. */
    service?:       string;
    /** The client addresses or networks it applies to. */
    source?:        string[];
    /** This node's addresses it applies to: which network the client came in on. */
    localAddress?:  string[];
    /** "publickey", "password", "keyboard-interactive". */
    authMethod?:    string[];
    comment?:       string;
}

/** What may be changed of the SSH server: each saved and made at once. */
export interface SSHUpdate {
    enabled?:      boolean;
    port?:         number;
    passwords?:    boolean;
    strictKex?:    boolean;
    sftp?:         boolean;
    /** Names for the logins of the kind over their SSH connection. */
    dns?:          { enabled?: boolean };
    /** Time for the logins of the kind; a host sent empty takes the host away. */
    nts?:          { enabled?: boolean; ntpPort?: number; ntpHost?: string; plainNTP?: boolean };
    /** The access rules, replacing those there are: objects, or lines as the command line writes them. */
    accessRules?:  (SSHAccessRule | string)[];
}


// ---------------------------------------------------------------------------
// The account signed in, as the HTTPExt API keeps it
// ---------------------------------------------------------------------------

/** Words in one or more languages, as the HTTPExt API writes them: { "en": "Alice" }. */
export type I18NText = Record<string, string>;

/**
 * An account, as the HTTPExt API has it. What the account page shows and
 * changes is named; the rest is carried through untouched, because a SET of
 * an account takes the whole of it, and a field left out would be emptied.
 */
export interface Account {
    '@id':          string;
    '@context':     string;
    name:           I18NText;
    description?:   I18NText;
    email:          string;
    telephone?:     string;
    mobilePhone?:   string;
    homepage?:      string;
    language?:      string;
    createdAt?:     string;
    lastLoginAt?:   string;
    /** Said by GET: whether the one asking may change it. Not part of the account. */
    youCanEdit?:    boolean;
    [more: string]: unknown;
}

/** An organization an account belongs to, with the ones below it. */
export interface AccountOrganization {
    '@id':          string;
    name?:          I18NText;
    _childs?:       AccountOrganization[];
    [more: string]: unknown;
}

/**
 * An API key of an account, as it is kept: its "@id" is the SHA-256 of the
 * key, what removing or switching it names, and its hint the first characters
 * of the key. The key itself, what a request carries in its API-Key header, is
 * kept nowhere: it is shown once, when it is made (apiKeyName).
 */
export interface AccountAPIKey {
    '@id':          string;
    /** The first characters of the key, to tell it apart. */
    hint?:          string;
    userId:         string;
    description?:   I18NText;
    accessRights:   'readOnly' | 'readWrite' | 'readWriteNew';
    created:        string;
    notBefore?:     string;
    notAfter?:      string;
    isDisabled?:    boolean;
    /** The only addresses the key opens the door from; from anywhere where there are none. */
    validRemoteIPAddresses?: string[];
}

/**
 * How a list and the log name an API key: by its hint and the beginning of the
 * hash it is kept under, "alices... #41WyMKor", as the command line does.
 */
export function apiKeyName(Key: AccountAPIKey): string {
    return `${Key.hint !== undefined ? Key.hint + '... ' : ''}#${Key['@id'].slice(0, 8)}`;
}

/** A new API key: the key itself is the account's own, or made in the browser. */
export interface NewAPIKey {
    key:            string;
    description:    string;
    accessRights:   'readOnly' | 'readWrite';
    /** ISO 8601, or nothing for a key that does not run out. */
    notAfter?:      string;
    /** The only addresses it opens the door from; from anywhere where none are given. */
    from?:          string[];
}

/** An SSH key of an account, as its authorized_keys line was handed in. */
export interface AccountSSHKey {
    /** "SHA256:...", as OpenSSH writes it. */
    fingerprint:    string;
    line:           string;
    label?:         string;
    created:        string;
    createdBy?:     string;
    isDisabled?:    boolean;
}

export interface DNSConfiguration {
    enabled:    boolean;
    servers:    DNSServer[];
    /**
     * Where the servers are from: the file, or whoever made the node - the
     * operating system, for a client that looked for them - which a save of
     * "servers": null goes back to.
     */
    serversFrom:  'file' | 'start';
    settings:   DNSSettings;
    /** Names under ".local", asked for by Multicast DNS, and this node's own name answered there. */
    multicast?: MulticastDNS;
    /**
     * The zones whose pushed changes are validated with DNSSEC before a connection
     * moves, and the trust anchors of the node's own beside the root's ("DNS Push in
     * Operation", sections 4.7 and 6.2).
     */
    dnssec?: DNSSECSettings;
    /** Off, Validating, NoTime (the clock is not set by its time servers yet) or NoTrustAnchor. */
    dnssecStatus?: string;
    /** "dns.tls" as the file has it: what it was told, and only that. */
    tls?: Partial<DNSOverTLSSettings>;
    /** DNS over TLS as it is in effect and served now ("DNS Push for OCPP", section 7.5). */
    tlsStatus?: DNSOverTLSStatus;
    /** What was decided when the client was made, and is not on offer. */
    fixed:      Record<string, unknown>;
    /** The OCPP connections this node dials, which a name server over OCPP may name. */
    ocppConnections?:  string[];
    limits: {
        maxServers:       number;
        maxQueryTimeout:  number;
        transports:       string[];
        recordTypes:      string[];
        /** The longest stale answers may be served, in seconds. */
        maxServeStale?:   number;
    };
    file:       string;
}

/** "dns.tls": DNS over TLS for the nodes below this one. */
export interface DNSOverTLSSettings {
    enabled:            boolean;
    port:               number;
    /** required: every client names its login; optional: one without a certificate resolves names and subscribes to none. */
    clientCertificate:  'required' | 'optional';
}

/** A connection of DNS over TLS: the login its certificate named, or null for none. */
export interface DNSOverTLSConnection {
    login:           string | null;
    from:            string;
    since:           string;
    /** The subscriptions of its login over DNS over TLS (DNS Push), on all its connections. */
    subscriptions?:  number;
}

/** DNS over TLS as it is in effect, and what is served now. */
export interface DNSOverTLSStatus extends DNSOverTLSSettings {
    served:       boolean;
    /** The listener whose TLS server identity is shown: "dns-tls". */
    listener:     string;
    /** The identity shown now, by its id in the store, or null. */
    certificate:  string | null;
    /** What a login's group has to give it: "dns@open.charging.cloud". */
    channel:      string;
    /** The name servers the names are passed on to. */
    upstream:     string;
    /** Why it is not served as the file says, or null. */
    problem:      string | null;
    /** Whether a login may subscribe to names on it: "dns.push" is on. */
    push?:        boolean;
    connections:  DNSOverTLSConnection[];
}

/** "dns.dnssec": the zones validated before a move, and the trust anchors as DS records. */
export interface DNSSECSettings {
    validateZones:  string[];
    trustAnchors:   string[];
}

/** A network interface of the machine Multicast DNS may use. */
export interface MulticastInterface {
    name:       string;
    addresses:  string[];
}

/** A name Multicast DNS answered - or did not - lately. */
export interface MulticastAnswer {
    at:         string;
    name:       string;
    addresses:  string[];
    answered:   boolean;
    timedOut:   boolean;
}

/** Multicast DNS as the node has it set (mDNS-Concept.md, B.1 to B.3 and B.5). */
export interface MulticastDNS {
    enabled:     boolean;
    /** By name; none is every interface that is up and can multicast. */
    interfaces:  string[];
    ipv4:        boolean;
    ipv6:        boolean;
    /** Whether the client of Multicast DNS is made yet. */
    asking:      boolean;
    answers:     MulticastAnswer[];
    responder: {
        enabled:    boolean;
        hostName:   string;
        name:       string;
        state:      string;
        addresses:  string[];
        problem:    string | null;
    };
    /** The interfaces of this machine that are up and can multicast. */
    available?:  MulticastInterface[];
}

/** What a save of Multicast DNS may carry; everything is optional. */
export interface MulticastDNSUpdate {
    enabled?:     boolean;
    interfaces?:  string[];
    ipv4?:        boolean;
    ipv6?:        boolean;
    responder?: {
        enabled?:   boolean;
        hostName?:  string;
    };
}

/** What a PUT to the DNS configuration may carry; everything is optional. */
/**
 * A name server as the page sends it: with its address and port - or, over an
 * OCPP connection, with the connection instead, which the node refuses beside
 * an address or a port.
 */
export type SentDNSServer = DNSServerEntry | (Omit<DNSServerEntry, 'address' | 'port'> & { ocpp: DNSOverOCPPEntry });

export interface DNSUpdate {
    multicast?:            MulticastDNSUpdate;
    dnssec?:               Partial<DNSSECSettings>;
    tls?:                  Partial<DNSOverTLSSettings>;
    enabled?:              boolean;
    /** null: out of the file, and back to the servers the node was started with. */
    servers?:              SentDNSServer[] | null;
    queryTimeoutSeconds?:  number;
    recursionDesired?:     boolean | null;
    useCache?:             boolean;
    dnssecOK?:             boolean;
    followCNAMEs?:         boolean;
    maxCNAMEFollows?:      number;
    maxRetries?:           number;
    encryptedOnly?:        boolean;
}

/** One resource record a test query brought back. */
export interface DNSRecord {
    name:        string;
    type:        string;
    timeToLive:  number;
    value:       string;
}

/**
 * One subscription of the node's at a name server ("DNS Push in Operation",
 * section 5.2): where it is held, since when, and how often it was pushed.
 */
export interface DNSPushSubscription {
    name:        string;
    type:        string;
    /** The name server by its place in the list, counted from 0 - none for a push server that is not in it. */
    server?:     number;
    serverId?:   string;
    transport?:  string;
    /** Subscribed, Pending, Refused, NotSupported, RetryLater or Ended. */
    state:       string;
    since?:      string;
    lastPush?:   string;
    pushes?:     number;
    /** The connections dialled through this name. */
    usedBy?:     string[];
    /** Secure, Insecure, Bogus or Indeterminate - where its zone is validated. */
    dnssec?:     string;
}

/** A connection dialled by name, and how it follows a change of it. */
export interface DNSFollowingConnection {
    connectionId:    string;
    peerId:          string;
    onDNSChange:     string;
    /** The chain of its last dial: the name, then the record and the address. */
    dialledThrough:  string[];
    /** False while a change concerns it. */
    current:         boolean;
    pendingMove?:    string;
    lastMove?:       string;
    movesThisHour:   number;
}

/** A name a push proxy holds upstream for those who subscribe at it. */
export interface DNSProxiedSubscription {
    name:         string;
    type:         string;
    /** Subscribed, Polling or Unreachable. */
    upstream:     string;
    subscribers:  number;
    serverId?:    string;
    lastChange?:  string;
}

/**
 * The node's DNS Push subscriptions, as GetDNSSubscriptions has them - or why
 * it holds none ("refused": Disabled).
 */
export interface DNSPushInventory {
    refused?:        string;
    error?:          string;
    subscriptions?:  DNSPushSubscription[];
    connections?:    DNSFollowingConnection[];
    /** Only of a node with a push proxy. */
    proxied?:        DNSProxiedSubscription[];
    /** How many more subscriptions there are than were listed. */
    more?:           number;
}

/** What a test query brought back. */
export interface DNSQueryResult {
    name:           string;
    /** Which single name server was asked, or null when all of them were. */
    asked?:         string | null;
    /** Set when an address was typed and a reverse name was asked for instead. */
    turnedAround?:  string | null;
    recordTypes:    string[];
    ok:             boolean;
    error?:         string;
    responseCode?:  string;
    server?:        string;
    runtime_ms?:    number;
    authoritative?: boolean;
    truncated?:     boolean;
    dnssec?:        string | null;
    timedOut?:      boolean;
    answers:        DNSRecord[];
    more?:          number;
    /** What was made of the certificate of every server this asked over TLS or HTTPS, step by step. */
    certificates?:  ServerJudgement[];
}


// ---------------------------------------------------------------------------
// The certificate store
// ---------------------------------------------------------------------------

/** Which of the three things a node does with a certificate a kind is. */
export type CertificateGroup = 'trustAnchor' | 'credential' | 'recognised';

/**
 * One certificate in the store as one of the kinds K the node keeps it as - a
 * certificate kept as several kinds is one of these per kind, under one id and
 * one label. Everything but label, active and usages is read out of the file.
 */
export interface Certificate<K extends string = string> {
    /** The handle it is addressed by: the first 16 digits of its fingerprint, the same for every kind it is kept as. */
    id:             string;
    kind:           K;
    /** Which of the three things the node does with it as this kind. */
    group?:         CertificateGroup;
    /** Whether the kind is one somebody made up: a mark the node acts on by itself not at all. */
    custom?:        boolean;
    /** Every kind it is kept as, where the node says so - one certificate asked for by its id. */
    kinds?:         K[];
    fileName:       string;
    label:          string;
    subject:        string;
    issuer:         string;
    serialNumber:   string;
    /** Its SHA-256 fingerprint in full, for comparing against what a CA said. */
    thumbprint:     string;
    notBefore:      string;
    notAfter:       string;
    keyAlgorithm:   string;
    hasPrivateKey:  boolean;
    /** How many further certificates travel with it, e.g. its sub-CAs. */
    chainLength:    number;
    /** Whether the node is using it. Somebody switches this; time does not. */
    active:         boolean;
    importedAt:     string;
    expired:        boolean;
    notYetValid:    boolean;
    /** Active, and inside its own validity. */
    usable:         boolean;
    description:    string;
    /**
     * What it is marked for - "dns", "nts", a listener, or a usage somebody
     * made up - and null for every use.
     */
    usages?:        string[] | null;
}

/**
 * The page a kind is looked after on: the certificates alone, who the node is
 * as a client, or who a server of it is - each with its private key but the
 * first.
 */
export type CertificatePageName = 'certificates' | 'identities' | 'serverIdentities';

/** What the store says about one kind it keeps. */
export interface CertificateKindInfo {
    description:      string;
    /** How a sentence names one of it: "a TLS root". */
    withArticle?:     string;
    /** Which of the three things the node does with one of this kind. */
    group?:           CertificateGroup;
    /** The page it is looked after on. */
    page?:            CertificatePageName;
    /** Whether somebody made the kind up where a certificate was imported. */
    custom?:          boolean;
    trustAnchor:      boolean;
    needsPrivateKey:  boolean;
    /** Whether one of this kind may be told what it is for: every kind may. */
    hasUsages:        boolean;
    /** What one of this kind is offered: what the node offers it, then every usage a certificate kept as this kind is marked with. */
    usages:           string[];
}

/** A certificate a kind of node has chosen: its handle, as every kind it is kept as, or as one kind alone. */
export type ChosenCertificate = string | { id: string; kind: string };

/** The whole store, grouped the way it is shown. */
export interface CertificateStore<K extends string = string> {
    directory:     string;
    /** The kinds that are trust anchors, in the order they are shown. */
    trustAnchors:  K[];
    /** The kinds that are presented, in the order they are shown. */
    credentials:   K[];
    /** The kinds that are neither: kept to recognise a server by its fingerprint. */
    recognised:    K[];
    kinds:         Record<K, CertificateKindInfo>;
    /** What a TLS root or a server certificate may be told it is for, as it was said before every kind said its own. */
    usages:        string[];
    /** Every usage the store knows: the node's, its listeners, and what certificates are marked with. */
    knownUsages?:  string[];
    certificates:  Record<K, Certificate<K>[]>;
    /** Whether anything in the store carries a private key, which is kept unencrypted. */
    keysAreUnencrypted: boolean;
    /**
     * What a kind of node has chosen of the store, by name - the certificate
     * a local controller signs in to its CSMS with, the four a vehicle's
     * charging session takes - each the handle of one certificate, or null.
     * A certificate chosen is not deleted until another one is: the node
     * answers that with a 409. A handle is the certificate as every kind it
     * is kept as; { id, kind } is it as that kind alone - a vehicle's
     * certificate chosen as its contract certificate, not as its vehicle
     * certificate.
     */
    chosen?:       Record<string, ChosenCertificate | null>;
    /** The keys the node makes for itself, where it makes any: the ones that wait for their certificate, and what a request may be made to. */
    requests?:     CertificateRequests<K>;
}

/** One kind of key a node will make for itself. */
export interface KeyAlgorithm {
    /** How it is written in the API, e.g. "ed448". */
    id:            string;
    /** How it is written on a page, e.g. "Ed448". */
    name:          string;
    /** What somebody choosing it should know. */
    remark:        string;
    /** Whether the platform is known to be able to present one; left out while nobody has tried. */
    presentable?:  boolean;
}

/** One key usage a signing request may ask for beside the ones the kind of key brings by itself. */
export interface RequestKeyUsage {
    /** How it is written in the API and in X.509, e.g. "keyAgreement". */
    id:          string;
    name:        string;
    remark:      string;
    /** The kinds of key that can be used that way, by their id. */
    algorithms:  string[];
}

/** One extended key usage a signing request may ask for beside the one its template is for. */
export interface RequestPurpose {
    /** How it is written in the API and in X.509, e.g. "serverAuth". */
    id:      string;
    name:    string;
    remark:  string;
    oid:     string;
}

/** A profile a signing request is made to: "tls-client", "modbus-tls", "tls-server". */
export interface RequestTemplate {
    id:                 string;
    name:               string;
    remark:             string;
    /** What it is for, which a request made to it asks for whatever else it does: "clientAuth", or "serverAuth". */
    purpose:            string;
    /** Whether it asks what its holder is reachable as: a server's does. */
    asksForNames:       boolean;
    /** The page its certificates are looked after on. */
    page:               CertificatePageName;
    /** What it asks for by itself, beside what every request asks for. */
    keyUsages:          string[];
    extendedKeyUsages:  string[];
    /** The role it asks for, where it asks for one: what the profile names, though any may be typed. */
    role?: {
        label:      string;
        roles:      string[];
        maxLength:  number;
    };
}

/** A key the node made for itself, and the signing request that waits to be answered with its certificate. */
export interface SigningRequest<K extends string = string> {
    /** Where its public key hashes to. */
    id:                 string;
    /** The kind of certificate it is made for, and is kept as once it has come. */
    kind:               K;
    algorithm:          string;
    algorithmName:      string;
    createdAt:          string;
    subject:            string;
    /** What its certificate is to be called; its common name where this is null. */
    label:              string | null;
    /** What its certificate is to be for; null for every use. */
    usages:             string[] | null;
    template:           string;
    templateName:       string;
    role:               string | null;
    /** All of them, what its kind of key brings by itself included; empty where that was not written down. */
    keyUsages:          string[];
    extendedKeyUsages:  string[];
    reachableAs:        string[];
    /** The request itself, as PEM: no secret, and meant to be handed to somebody. */
    csr:                string;
    /** A certificate that came back and is kept beside the key, because this runtime cannot hold it up. */
    certificate?: {
        subject:         string;
        issuer:          string;
        notAfter:        string;
        cannotBeHeldUp:  string;
    };
    /** When it was sent to the CSMS, while its certificate has not come: a charging station's. */
    sentToCSMSAt?:      string;
}

/** The keys a node makes for itself, and what a request may be made to and ask for. */
export interface CertificateRequests<K extends string = string> {
    directory:          string;
    /** The kinds of certificate the node makes keys for. */
    kinds:              K[];
    /** The keys that wait for their certificate, newest first. */
    entries:            SigningRequest<K>[];
    algorithms:         KeyAlgorithm[];
    defaultAlgorithm:   string;
    maxSubjectLength:   number;
    templates:          RequestTemplate[];
    keyUsages:          RequestKeyUsage[];
    extendedKeyUsages:  RequestPurpose[];
    /** Whether a request can be sent to the CSMS from here, in SignCertificate: a charging station's. */
    canBeSentToCSMS?:   boolean;
    /** The kinds whose requests can be: every kind the node makes keys for, where it does not say. */
    csmsKinds?:         K[];
}

/**
 * One server key of a listener: a key the node made that the listener's
 * clients may pin, shown in a self-signed carrier certificate made from it
 * where no certificate an authority issued for it is valid - valid from its
 * start until its end. A listener holds one or more and presents the newest
 * one already valid (Achim, 2026-12-07).
 */
export interface ServerKey<K extends string = string> {
    /** The first sixteen hexadecimal digits of its key pin. */
    id:             string;
    /** SHA-256 over its SubjectPublicKeyInfo, in 64 hexadecimal digits: what is handed to the clients. */
    keyPin:         string;
    /** The same, as curl writes it: "sha256//" and base64. */
    keyPinCurl:     string;
    algorithm:      string;
    createdAt:      string;
    /**
     * What it is now: the one presented - the newest key valid, or the one
     * past its end presented because none is - one valid and not the newest,
     * one whose start lies ahead, or one whose end has passed.
     */
    state:          'presented' | 'valid' | 'ahead' | 'ended';
    /** Its start, or null for from when it was made. */
    validFrom:      string | null;
    /** Its end, or null for none. */
    validUntil:     string | null;
    /** From when it may be presented: its start, or when it was made. */
    start:          string;
    /** Whether it waits for a start somebody has yet to give it - a "next key" of the switch before. */
    noStartYet:     boolean;
    /** The carrier, as the store says it - null where it is gone. */
    carrier:        Certificate<K> | null;
    /** Every certificate issued for the key, the one that lasts longest first. */
    issued:         Certificate<K>[];
}

/** The server keys of one listener, and what it shows now. */
export interface ListenerServerKeys<K extends string = string> {
    listener:          string;
    /** Whether the listener goes on showing the last certificate it showed where nothing is valid. */
    keepsServingLast:  boolean;
    /** The key pin of the key presented now, or null. */
    presented:         string | null;
    /** Whether no key is valid, and the one presented is past its end. */
    pastTheirEnd:      boolean;
    /** The key pins of the keys whose end has not passed - the one presented first: what the clients are to have. */
    keyPins:           string[];
    /** The key pin of the key presented now, as the switch before called it. */
    current:           string | null;
    /** The key pin of the key whose start lies ahead and comes first, as the switch before called it. */
    next:              string | null;
    /** What the listener shows now: an identity of the store, and whether it is a key's carrier or kept on although nothing is valid. */
    shown:             { id: string; label: string; presentedAs: 'certificate' | 'carrier'; keptOn: boolean } | null;
    /** Its keys, the newest first. */
    keys:              ServerKey<K>[];
}

/** What a new key is made with; everything but the subject may be left out. */
export interface SigningRequestToMake {
    /** The kind of certificate it is for; left out where the node makes keys for one kind alone. */
    kind?:               string;
    subject:             string;
    algorithm?:          string;
    template?:           string;
    role?:               string;
    /** Beside a signature, and enciphering a key where the key can. */
    keyUsages?:          string[];
    /** Beside what its template is for; a name, or an object identifier in dots. */
    extendedKeyUsages?:  string[];
    /** The names and addresses it is reachable as, for a server's. */
    reachableAs?:        string[];
    /** What its certificate is to be for; left out for every use. */
    usages?:             string[];
    label?:              string;
}

/** What an import sends: the file, base64-encoded, and what to make of it. */
export interface CertificateImport<K extends string = string> {
    kind:       K;
    /** The file's bytes, base64-encoded. PEM, DER or PKCS#12. */
    content:    string;
    /** What opens it, where it is a protected PKCS#12. Used once and not kept. */
    password?:  string;
    /** What to call it; its common name where this is left out. */
    label?:     string;
    /** What it is for, where its kind has usages; left out for every use. */
    usages?:    string[];
}

/** What a change to a stored certificate may say. Everything else is read from the file. */
export interface CertificateUpdate {
    /** The kind it is changed as, where it is kept as several; left out for every kind it is kept as. */
    kind?:    string;
    active?:  boolean;
    label?:   string | null;
    /** What it is for; null for every use again, and left out to leave it alone. */
    usages?:  string[] | null;
}

/** One kind an upload keeps its certificates as: a kind of the store's, or one made up, with its group. */
export interface CertificateRegistration {
    kind:     string;
    /** The group of a kind made up; left out for a kind the store keeps. */
    group?:   CertificateGroup;
    /** What it is for as that kind; left out for every use. */
    usages?:  string[] | null;
}

/** What an upload sends: a text or a file, and the kinds every certificate in it is kept as. */
export interface CertificatesUpload {
    kinds:      CertificateRegistration[];
    /** The text, as pasted: PEM, any number of certificates and keys. */
    pem?:       string;
    /** A file's bytes, base64-encoded: PEM, DER or PKCS#12. */
    content?:   string;
    /** What opens a protected PKCS#12 or an encrypted key. Used once and not kept. */
    password?:  string;
    /** What to call it, where the text holds one certificate. */
    label?:     string;
}

/** What an upload did, certificate by certificate. */
export interface CertificatesUploaded<K extends string = string> {
    /** Every certificate that went in, once per kind. */
    imported:  Certificate<K>[];
    /** Every certificate that did not, and why. */
    refused:   { id: string; label: string; error: string }[];
    /** Where nothing went in: why, in one sentence. */
    error?:    string;
}

/** One certificate found in a file or a text, as it would be imported. */
export interface InspectedCertificate {
    /** The certificate, the ones above it that came with it, and its private key where it came with one. */
    pem:            string;
    id:             string;
    thumbprint:     string;
    label:          string;
    subject:        string;
    issuer:         string;
    notBefore:      string;
    notAfter:       string;
    keyAlgorithm:   string;
    hasPrivateKey:  boolean;
    chainLength:    number;
    isCA:           boolean;
    selfSigned:     boolean;
    /** The kinds the store keeps it as already. */
    inStoreAs:      string[];
    /** For each kind of the store it cannot be kept as, why not. */
    unsuitable:     Record<string, string>;
}

/** What a file or a text holds, certificate by certificate, and the whole as PEM. */
export interface CertificateInspection {
    certificates:  InspectedCertificate[];
    pem:           string;
}


// ---------------------------------------------------------------------------
// The time
// ---------------------------------------------------------------------------

/** One line of what happened while a time server was being asked. */
export interface TimeServerTestStep {
    at_ms:  number;
    level:  'info' | 'notice' | 'warning' | 'error';
    text:   string;
}

/** What came of asking one time server everything. */
export interface TimeServerTest {
    host:        string;
    ok:          boolean;
    runtime_ms:  number;
    steps:       TimeServerTestStep[];
}

/**
 * What may be changed about the time servers while the node runs. What is
 * left out stays as it is; the list of servers is one value and replaces the
 * node's whole.
 */
export interface NTSUpdate {
    enabled?:                    boolean;
    servers?:                    NTSServerEntry[];
    minServers?:                 number;
    maxDeviationSeconds?:        number;
    checkEverySeconds?:          number;
    timeoutSeconds?:             number;
    /** Who the operator says stands behind the time; null takes the claim back. */
    legalTimeAuthority?:         string | null;
    legalTimeToleranceSeconds?:  number;
    legalTimeMaxAgeSeconds?:     number;
    /** How far off a check of the legal group may find the clock before that is reported; false for never. */
    offsetReportingThresholdSeconds?:  number | false;
    /** How many checks in a row may produce no time before that is written down. */
    errorLogging?:               number;
    /** How many checks in a row may produce no time before what rests on the group is limited. */
    maxErrors?:                  number;
    /** After how long without a round the servers are first sent a query whose answer is ignored; false for never. */
    preflightSeconds?:           number | false;
}

/**
 * One time server as the configuration names it. Whatever is left out is the
 * usual: priority 0, the usual ports, switched on, held to no fingerprint.
 */
export interface NTSServerEntry extends PinKeys {
    /**
     * What names the server across every group of the node, whatever its
     * host name becomes: the id the node showed it with, sent back so that
     * it stays. Left out for a new server, which the node gives one.
     */
    id?:            string;
    hostname:       string;
    priority?:      number;
    ntsKEPort?:     number;
    ntpPort?:       number;
    enabled?:       boolean;
    /**
     * The one AEAD algorithm the server's key exchange offers, by its name:
     * "AES-SIV-CMAC-256". Left out, it is offered every one the node offers
     * (limits.aeadAlgorithms), and the server chooses.
     */
    aead?:          string;
    /**
     * When its key exchange is made again: at a random time between these
     * two numbers of seconds after the last one. Left out, 12 and 24 hours
     * (limits.defaultMinRefresh and defaultMaxRefresh).
     */
    minRefreshSeconds?: number;
    maxRefreshSeconds?: number;
    /**
     * How the offsets measured with it are corrected: by this many
     * milliseconds, and for where a hold-up of the delays is, from -0.5 (on
     * the way there) to +0.5 (on the way back). Left out, not at all.
     */
    delayAsymmetryMs?:  number;
    delayVarAsymmetry?: number;
    /** The key exchange server its keys come from, where it is another than the server itself. */
    ntsKEHostname?:     string;
    /** Whether it is asked for a signed response after every measurement, which goes into the metrological log. */
    signedResponses?:   boolean;
    /**
     * Whether the validity of its certificate goes unasked until the legal
     * time has found a time since the node started, and is asked at the time
     * found from then on - over TLS alone. Left out, by the node's clock.
     */
    noCertTimeCheckAfterReboot?: boolean;
    /**
     * The versions of NTP it is asked in, the preferred one first: "v5", "v4".
     * Left out, NTPv4 alone.
     */
    versions?:          string[];
    /**
     * How its time is protected where it is not by NTS: NTPTLS, NTPSSH or NTP,
     * as the white paper "Secure Time Synchronization" names the modes. Left
     * out, NTS - over SSH where it has "ssh".
     */
    mode?:              NTSServerMode;
    /**
     * Its key exchange over SSH instead of TLS - NTSSSH of the OCPP Device
     * Model - or in mode NTPSSH its NTP, and the host key it is held to. Left
     * out, over TLS.
     */
    ssh?:               NTSServerSSH;
    /**
     * What the page showed the server held to, in the keys above: the node
     * changes only what was changed on the page, and keeps what the server
     * learned while the page was open. Only on a server the page loaded.
     */
    pinsAsShown?:   PinKeys;
}

/**
 * How a time server's key exchange goes over SSH: the subsystem
 * "ntske/1@open.charging.cloud" on its SSH port, signed in under a user name
 * with the node's own key, the server held to its host key.
 */
/**
 * The modes of a time server, as the white paper "Secure Time Synchronization"
 * names them (section 3.2.4): how its time is protected.
 */
export type NTSServerMode = 'NTS' | 'NTSSSH' | 'NTPTLS' | 'NTPSSH' | 'NTP';

export interface NTSServerSSH extends SSHFPSettings {
    /** Its SSH port; left out, 22. */
    port?:         number;
    /** The user name signed in under; left out, "ntske". */
    user?:         string;
    /** The SHA-256 fingerprints of the host keys it may show, "SHA256:..." as ssh-keygen -l writes them. */
    hostKeyPins?:  string[];
    /** The SHA-256 fingerprints of the SSH CA keys that may sign its host certificate. */
    hostCAs?:      string[];
    /** What a host key that is none of them comes to; left out, "refuse". */
    onMismatch?:   'refuse' | 'record' | 'accept';
    /** "shared": the key exchange goes over the SSH connection the node shares with the server's host, with its login and the host key it is held to: none of the above then. Left out, "dedicated". */
    connection?:   'dedicated' | 'shared';
}

/**
 * A host certificate an SSH server was believed with by one of its CAs, where
 * it is another than before: the certificate, and the one before with its CA.
 */
export interface SSHHostCertificateChange {
    certificate:  { fingerprint: string; ca: string; serial: string; keyId: string; validBefore: string };
    previously?:  string;
    previousCA?:  string;
}

/** What the host key a time server showed over SSH came to. */
export interface NTSHostKeyJudgement {
    at:        string;
    /** The SHA-256 fingerprint of the key it showed. */
    hostKey:   string;
    /** Whether it is pinned, or certified by one of its CAs. */
    matched:   boolean;
    /** Whether the connection went on. */
    accepted:  boolean;
    why:       string;
}

/**
 * An SSH peer as "ssh.peers" of the configuration file has it: a host the
 * node keeps one SSH connection to, which everything that goes there over SSH
 * and says "connection": "shared" is a channel of. Held to a host key, a CA or
 * the SSHFP records of its name - a peer nobody could believe is never stored.
 */
export interface SSHPeerEntry extends SSHFPSettings {
    /** Its name: letters, digits, ".", "_" and "-". */
    id:            string;
    /** Its host name or address. */
    address:       string;
    /** Its SSH port; left out, 22. */
    port?:         number;
    /** The login the node signs in under; left out, the node's own. */
    user?:         string;
    hostKeyPins?:  string[];
    hostCAs?:      string[];
    /** What a host key that is none of them comes to; left out, "refuse". */
    onMismatch?:   'refuse' | 'record' | 'accept';
}

/** What an SSH peer may be used for as a file server: "fileTransfers" of its entry. */
export interface SSHFileTransfers {
    directions:      ('upload' | 'download')[];
    /** The logins a request may name; left out, the peer's own. */
    users?:          string[];
    uploadPaths?:    string[];
    downloadPaths?:  string[];
    /** "shared": a transfer under the peer's login is a channel of the node's connection to it. Left out, "dedicated". */
    connection?:     'dedicated' | 'shared';
}

/**
 * The key a node signs in with under one login at a file server: made by the
 * node, used once somebody confirmed that the server holds it - "None" before
 * it is made, "Rotating" while a next key waits to be confirmed in turn.
 */
export interface FileTransferLogin {
    login:            string;
    /** As a line of authorized_keys; null before it is made. */
    publicKey:        string | null;
    fingerprint:      string | null;
    state:            'None' | 'Unconfirmed' | 'Confirmed' | 'Rotating';
    nextPublicKey:    string | null;
    nextFingerprint:  string | null;
}

/** An SSH peer as its pages show it. */
export interface SSHPeer extends SSHPeerEntry {
    port:              number;
    /** Whether the node keeps a connection to it - not where its host is a peer already as something else. */
    inUse:             boolean;
    /** Whether that connection lasts now. */
    connected:         boolean;
    /** What the host key it showed last came to; null before it showed one. */
    hostKeyJudgement:  NTSHostKeyJudgement | null;
    fileTransfers?:    SSHFileTransfers;
    /** Where it is a file server: why it is none a node may hold, or its logins. */
    fileServer?:       { problem: string | null; logins: FileTransferLogin[] };
}

/** The SSH peers, and the key the node signs in with at them. */
export interface SSHPeers {
    peers:            SSHPeer[];
    /** The key this node signs in with at its peers, as a line of authorized_keys; null where there is no peer yet. */
    clientPublicKey:  string | null;
    /** The login it signs in under where a peer names none, and what "{id}" in a path stands for. */
    defaultUser:      string;
    maxPeers:         number;
    file:             string;
    /** What else there is to say of a change. */
    notice?:          string;
}

/** How one synchronisation of the group went. */
export interface NTSSyncResult {
    ok:           boolean;
    server:       string;
    at:           string;
    error?:       string;
    runtime_ms?:  number;
    offset_ms?:   number | null;

    /** What the group concluded: the median, how many answered, how many of them agree, how far apart. */
    group?:       {
        name:               string;
        answered:           number;

        /** How many of those that answered can be right at once. All of them, as a rule. */
        agreeing:           number;

        /** The servers that answered and were not believed. A node before December 2026 does not say. */
        setAside?:          string[];
        required:           number;
        offset_ms:          number | null;
        spread_ms:          number | null;
        deviationExceeded:  boolean;
    };

    /** One entry per server asked, answered or not. */
    servers?:     NTSServerResult[];
}

/** What one time server of a group said. */
export interface NTSServerResult {
    hostname:       string;
    ok:             boolean;
    offset_ms?:     number | null;
    roundTrip_ms?:  number | null;
    authenticated?: boolean | null;
    keyExchange?:   string;
    error?:         string | null;
}

/** One server of the node's group, and what its key exchange is doing. */
export interface NTSTimeSource {
    /**
     * What names it across every group of the node - to a CSMS, the instance
     * of its NTPClientController: the one the file gives it, or
     * "<group>-<n>" by its place until a save writes that down.
     */
    id?:            string | null;
    hostname:       string;
    priority:       number;
    ntsKEPort:      number;
    ntpPort:        number;
    enabled:        boolean;
    /**
     * The one AEAD algorithm its own entry offers, or null where the server
     * chooses: what the page sends back with it. Not what another group's
     * entry for the same host makes it offer.
     */
    aead?:          string | null;
    /**
     * When its own entry has its key exchange made again, in seconds, or null
     * where it leaves that to the defaults: what the page sends back with it.
     */
    minRefreshSeconds?: number | null;
    maxRefreshSeconds?: number | null;
    /** How its own entry corrects its offsets, or null where it does not. */
    delayAsymmetryMs?:  number | null;
    delayVarAsymmetry?: number | null;
    /** The key exchange server its own entry names, or null where it is the server. */
    ntsKEHostname?:     string | null;
    /** Whether its own entry asks for signed responses. */
    signedResponses?:   boolean;
    /** Whether its own entry has the validity of its certificate wait for a time found. */
    noCertTimeCheckAfterReboot?: boolean;
    /** The versions of NTP its own entry asks it in, or null for NTPv4 alone: what the page sends back with it. */
    versions?:          string[] | null;
    /** The version of NTP it is asked in after its last key exchange, "v5" or "v4", or null before one. */
    ntpVersion?:        string | null;
    /** Its mode, as the first entry naming it says: NTS, NTSSSH, NTPTLS, NTPSSH or NTP - what the page sends back with it. */
    mode?:              NTSServerMode;
    /** How its own entry has its key exchange go over SSH, or null where it goes over TLS: what the page sends back with it. */
    ssh?:               NTSServerSSH | null;
    /** The SHA-256 fingerprint of the SSH host key it showed last. */
    sshHostKey?:        string | null;
    /** What that host key came to. */
    hostKeyJudgement?:  NTSHostKeyJudgement | null;
    cookies?:       number | null;
    lastExchange?:  string | null;
    /** When its next key exchange is due. */
    nextExchange?:  string | null;
    /** The AEAD algorithm the last key exchange agreed on. */
    aeadAlgorithm?: string | null;

    /**
     * The root CA the certificate chain of the last key exchange ended at -
     * the chain the node built, so the root it judged the certificate by - or
     * null before the first exchange.
     */
    rootCA?:        NTSRootCA | null;

    /** The SHA-256 fingerprint of the certificate the last key exchange showed, which a pin is written down from. */
    certificate?:   string | null;

    /**
     * What it is held to beyond what every server is held to, or null where
     * that is nothing: what the page has to send back with it, as the list it
     * sends replaces the node's whole.
     */
    heldTo?:        ServerPins | null;
    judgement?:     ServerJudgement | null;
    known?:         KnownServer | null;
}

/** A root CA, by a name to call it, its subject, and its SHA-256 fingerprint. */
export interface NTSRootCA {
    name:         string;
    subject:      string;
    fingerprint:  string;
}

/**
 * What a group of time servers is called on a page: one text for every
 * language, or one by language - "en", "de", "de-at".
 */
export type NTSDisplayName = string | Record<string, string>;

/** One group of time servers in a few words, as the list of groups and the clock say it. */
export interface NTSGroupSummary {
    id:            string;
    displayName:   NTSDisplayName | null;
    /** Whether legal time rests on it: the group "legal", and no other. */
    legal:         boolean;
    enabled:       boolean;
    /** Whether the clock is checked against it on a timer, which a running node does while it is switched on. */
    checking:      boolean;
    servers:       string[];
    minServers:    number;
    everySeconds:  number;
    checkedAt:     string | null;
    ageSeconds:    number | null;
    offset_ms:     number | null;
    asked:         number | null;
    answered:      number | null;
    /** The checks in a row that produced no time, and what they are written down and limited after. */
    errorsInARow?: number;
    errorLogging?: number;
    maxErrors?:    number;
    /** Whether that many in a row limit what rests on the group's time. */
    limited?:      boolean;
}

/** Every group of time servers of the node, and the names left to suggest for one more. */
export interface NTSGroups {
    groups:     NTSGroupSummary[];
    suggested:  string[];
    limits:     { maxIdLength: number; maxDisplayNameLength: number };
    file:       string;
}

/** Where the node gets the time of one group from, and the rules for believing it. */
export interface NTSConfiguration {
    /** Which group, as the list of groups names it. */
    id:           string;
    /**
     * In the answer to a save of the legal group alone: which of its servers
     * would not resolve after it, where its quorum is kept all the same.
     */
    timeServersLost?: string;
    displayName:  NTSDisplayName | null;
    /** Whether legal time rests on it. */
    legal:        boolean;
    enabled:      boolean;

    /**
     * Every server the node has, switched on or not, in the order they were
     * configured - the list a page edits and sends back whole - and the rules
     * for believing them. Both are always there.
     */
    timeSources:  NTSTimeSource[];
    group:        { name: string; minServers: number; maxDeviationSeconds: number };

    /**
     * What may be changed about the group, the test and what legal time rests
     * on. The quorum is the one wanted; the group's own can be lower while it
     * has fewer servers on.
     */
    settings:     {
        timeoutSeconds:             number | null;
        checkEverySeconds:          number;
        minServers:                 number;
        maxDeviationSeconds:        number;
        legalTimeAuthority:         string | null;
        legalTimeToleranceSeconds:  number;
        legalTimeMaxAgeSeconds:     number;
        /** How far off a check may find the clock before that is reported - false where it is not: in every group but the legal one, and where it says never. */
        offsetReportingThresholdSeconds?:  number | false;
        /** How many checks in a row may produce no time before that is written down, and before what rests on the group is limited. */
        errorLogging?:              number;
        maxErrors?:                 number;
        /** After how long without a round the servers are first sent a query whose answer is ignored - false for never. */
        preflightSeconds?:          number | false;
    };
    /** How the count of checks in a row that produced no time stands. */
    errors?:      { inARow: number; limited: boolean };
    /** What any new client starts with. */
    policy:       Record<string, unknown>;
    lastSync:     NTSSyncResult | null;
    limits:       {
        maxTimeout:          number;
        minCheckEvery:       number;
        maxCheckEvery:       number;
        minDeviation:        number;
        maxDeviation:        number;
        minTolerance:        number;
        maxTolerance:        number;
        minMaxAge:           number;
        maxMaxAge:           number;
        maxAuthorityLength:  number;
        minOffsetReportingThreshold?:  number;
        maxOffsetReportingThreshold?:  number;
        minErrorCount?:      number;
        maxErrorCount?:      number;
        defaultNTSKEPort:    number;
        defaultNTPPort:      number;
        /** What a server's entry may name as its AEAD algorithm, and what it is offered where it names none, in order. */
        aeadAlgorithms?:     string[];
        /** What a server's entry may set as its refresh, and what it is where it sets none, in seconds. */
        minRefresh?:         number;
        maxRefresh?:         number;
        defaultMinRefresh?:  number;
        defaultMaxRefresh?:  number;
        /** How far either way the offsets of a server may be corrected, and its hold-ups put on one way. */
        maxDelayAsymmetryMs?:   number;
        maxDelayVarAsymmetry?:  number;
    };
    file:         string;
    /** Only on the answer to a synchronisation, which carries both. */
    result?:      NTSSyncResult;
}

/**
 * What time it is here, and what that is worth.
 *
 * Two different questions the node keeps apart: `now` is its own system
 * clock, and everything under `nts` is what happened when it last asked the
 * servers that know. The clock is not set from that answer - see the C# side
 * - so `offset_ms` is the whole of the result.
 *
 * `legal` is decided by the node and never by a page: whether a time may be
 * called legal depends on a claim the operator made, on the check being
 * recent and on the difference being small, and `why` names whichever of
 * those is missing.
 */
/**
 * The local time the node shows its times in: its time zone by its IANA name,
 * or the offsets set by hand - the next one from its transition on.
 */
export interface LocalTime {
    timeZone?:        string;
    offset?:          string;
    nextOffset?:      string;
    nextTransition?:  string;
}

/**
 * The section "localTime", for its card: what is set - nothing for the
 * machine's own time zone - and what is in effect now.
 */
export interface LocalTimeSetting extends LocalTime {
    /** The time zone, or the offsets, in effect now - worked out from the zone. */
    inEffect:          LocalTime;
    /** The IANA name of the machine's own time zone, which is in effect where nothing is set. */
    machineTimeZone?:  string;
}

export interface Clock {
    now:        string;
    /** The local time to show it in; nothing for the screen's own. */
    localTime?: LocalTime | null;
    /** Always "system": said out loud, because the check below did not set it. */
    source:     string;
    nts: {
        enabled:       boolean;
        /** The group the clock is checked against, its servers and its quorum; null while switched off. */
        group:         string | null;
        /** The one server by name when the group has only one. */
        server:        string | null;
        servers:       string[] | null;
        minServers:    number | null;
        lastServer:    string | null;
        /** How many servers the last check asked, and how many of them answered: numbers, for a screen to say in its own words. */
        asked:         number | null;
        answered:      number | null;
        checkedAt:     string | null;
        ageSeconds:    number | null;
        offset_ms:     number | null;
        everySeconds:  number;
        /** The checks in a row that produced no time, what limits legal time, and whether it is limited. */
        errorsInARow?: number;
        maxErrors?:    number;
        limited?:      boolean;
    };
    legal:            boolean;
    authority:        string | null;
    /** null while legal; otherwise "notClaimed", "ntsOff", "neverChecked", "stale", "offBy" or "unknown". */
    why:              string | null;
    toleranceSeconds: number;
    maxAgeSeconds:    number;
    /** What every group was last found to say about this clock; only the legal one decides "legal" above. */
    groups:           NTSGroupSummary[];
}


// ---------------------------------------------------------------------------
// Asking the node
// ---------------------------------------------------------------------------

export class ApiError extends Error {

    readonly status:  number;
    readonly body?:   unknown;

    constructor(status:   number,
                message:  string,
                body?:    unknown) {

        super(message);

        this.name    = 'ApiError';
        this.status  = status;
        this.body    = body;

    }

    /** The session is gone: somebody has to sign in again. */
    get isUnauthorized(): boolean {
        return this.status === 401;
    }

    /** Signed in, and not allowed: signing in again changes nothing. */
    get isForbidden(): boolean {
        return this.status === 403;
    }

}


/**
 * Nothing came back at all.
 *
 * Not an ApiError, because the two are different things to be told: an
 * ApiError is the node answering and saying no, with a sentence of its own
 * about why. This is the node saying nothing - and a page that can tell the
 * two apart can say so, instead of repeating a status that was never sent.
 */
export class NoAnswer extends Error {

    readonly reason:  'ran out of time' | 'could not be reached';

    constructor(reason:   'ran out of time' | 'could not be reached',
                message:  string) {

        super(message);

        this.name    = 'NoAnswer';
        this.reason  = reason;

    }

}


/**
 * How long the web interface waits for the node to answer about itself.
 *
 * Measured on the vehicle's web interface, against a vehicle that had gone
 * quiet rather than away - the case a refused connection does not cover, and
 * the one a car park's network actually produces: 98 seconds after Save, the
 * request was still open, both buttons of the form were still greyed out, and
 * the page said nothing at all. Seven pages clicked through in that state left
 * nine requests hanging, more than the browser will even keep connections open
 * for.
 *
 * Fifteen seconds is more than two orders of magnitude more than a node
 * needs: every read and write of the local controller's own configuration
 * measured between 1 and 30 milliseconds, and the slowest thing it does outside
 * a key - a station's login, made up and stored - under 100. That is the
 * point. The deadline is here to notice silence and not slowness, so it can
 * be generous enough that a slow link never trips it.
 */
export const answerWithin = 15_000;

/**
 * And how long for the node to do something and then answer.
 *
 * Longer, because a write is a file and sometimes more than one, and because
 * giving up on a write is the worse mistake of the two to make: the node may
 * have carried it out and only been slow to say so.
 */
export const actWithin = 30_000;

/**
 * How long a question the node has to put to somebody else may take: the
 * timeouts of the steps it takes one after another, added up, and the usual
 * allowance on top - so that what the page gives up on is silence from the
 * node rather than patience it was told to have.
 */
export function afterAsking(Timeouts: number[]): number {
    return Timeouts.reduce((total, seconds) => total + seconds * 1000, 0) + answerWithin;
}


let unauthorizedHandler: (() => void) | null = null;

/** Called whenever the API answers 401, i.e. the session is gone. */
export function onUnauthorized(handler: () => void): void {
    unauthorizedHandler = handler;
}


/**
 * A request to the HTTPExt API about the account signed in - unlike a
 * sign-in, where a 401 is a password somebody got wrong, a 401 here is a
 * session that is gone, and goes the way every other one goes.
 */
async function ofTheAccount<T>(method:  string,
                               path:    string,
                               body?:   unknown): Promise<T> {

    try
    {
        return await extRequest<T>(method, path, body, method === 'GET' ? answerWithin : actWithin);
    }
    catch (problem)
    {

        if (problem instanceof ApiError && problem.isUnauthorized)
            unauthorizedHandler?.();

        throw problem;

    }

}


/** A fingerprint as it goes into a URL: without "SHA256:", in the URL-safe Base64 alphabet. */
export function fingerprintInURL(Fingerprint: string): string {

    return Fingerprint.replace(/^SHA256:/, '').replace(/\+/g, '-').replace(/\//g, '_');

}


/**
 * The characters an API key of one's own may have: those that go into an
 * API-Key header and into the path of .../APIKeys/{key} as they are.
 */
export const apiKeyCharacters = /^[A-Za-z0-9._~-]+$/;

/** The fewest characters the HTTPExt API takes for an API key (its MinAPIKeyLength). */
export const leastAPIKeyLength = 20;

/** What is wrong with an API key of one's own, or null where nothing is. */
export function apiKeyProblem(Key: string): string | null {

    if (!apiKeyCharacters.test(Key))
        return 'An API key is letters, digits and . _ ~ - only.';

    if (Key.length < leastAPIKeyLength)
        return `An API key has at least ${leastAPIKeyLength} characters; this one has ${Key.length}.`;

    return null;

}

/**
 * The addresses an API key is to open the door from, as they were typed:
 * separated by commas or spaces, none for a key that opens it from anywhere.
 */
export function boundAddresses(Text: string): string[] {
    return [ ...new Set(Text.split(/[\s,]+/).filter(one => one.length > 0)) ];
}

/**
 * What is wrong with the addresses an API key is to be bound to, or null
 * where nothing is - as the command line says it. Addresses one by one, as
 * the HTTPExt API compares them: not a network, which it would never match,
 * and not with a zone, which it leaves out; an IPv4 address in its four
 * parts, for "192.7" would be 192.0.0.7.
 */
export function boundAddressesProblem(Addresses: string[]): string | null {

    for (const address of Addresses) {

        if (address.includes('/'))
            return `'${address}' is a network; an API key is bound to addresses, one by one.`;

        if (address.includes('%'))
            return `'${address}' names a zone; an API key is bound to the address without it.`;

        if (!isIPv4(address) && !isIPv6(address))
            return `'${address}' is no IP address.`;

    }

    return null;

}

/**
 * An address as people write it: the HTTPExt API writes an IPv6 address with
 * every one of its zeros, and some in brackets - "2001:0db8:0000:...", "[::1]".
 */
export function shownAddress(Address: string): string {

    const bare = Address.replace(/^\[(.*)\]$/, '$1');

    if (!bare.includes(':'))
        return bare;

    try {
        return new URL(`http://[${bare}]/`).hostname.replace(/^\[(.*)\]$/, '$1');
    }
    catch {
        return Address;
    }

}

function isIPv4(Text: string): boolean {
    const parts = Text.split('.');
    return parts.length === 4 && parts.every(part => /^\d{1,3}$/.test(part) && Number(part) <= 255);
}

function isIPv6(Text: string): boolean {

    // What the browser takes between the brackets of a URL is an IPv6 address.
    if (!Text.includes(':'))
        return false;

    try {
        new URL(`http://[${Text}]/`);
        return true;
    }
    catch {
        return false;
    }

}

/**
 * An API key, made here: 40 characters of 62, some 238 bits - as the command
 * line makes them - drawn by the browser's own random source, without the
 * bias of a remainder: a byte of 248 or more is drawn again.
 */
export function newAPIKey(Length: number = 40): string {

    const alphabet  = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
    let   key       = '';

    while (key.length < Length)
        for (const byte of crypto.getRandomValues(new Uint8Array(Length)))
            if (byte < 248 && key.length < Length)
                key += alphabet[byte % 62];

    return key;

}


/** Where a route of the node's API is, for what is not asked with request(): a download, a stream. */
export function apiURL(Path: string): string {
    return config.apiBase + Path;
}


/**
 * The sentence a refusal came with, in the first of the keys that carries
 * one - and the status line where none does.
 *
 * The node says no with "error". A kind's routes that report on somebody
 * else - an OCPI partner that did not register - say it with "message", and
 * Hermod's own with "description": all three are shown to somebody who asked
 * for something and was refused, so all three are read, in the order given.
 */
function refusalOf(Json:      unknown,
                   Response:  Response,
                   Keys:      string[]): string {

    if (typeof Json === 'object' && Json !== null)
        for (const key of Keys) {
            const said = (Json as Record<string, unknown>)[key];
            if (typeof said === 'string')
                return said;
        }

    return `${Response.status} ${Response.statusText}`;

}


/**
 * Sign in at the HTTPExt API and answer with who is now signed in.
 *
 * Two requests rather than one, and that is not a detour. The HTTPExt API is
 * the only place that can check a password - the store it reads is private to
 * it - but it answers in its own shape and knows nothing of the node's roles.
 * So it sets the session cookie, and "me" is asked afterwards for the roles
 * and permissions the pages actually work from.
 *
 * Form-urlencoded because that is what its sign-in route accepts, and the
 * field is called "login" rather than "username".
 */
export async function signIn<M = NodeMe>(username: string, password: string): Promise<M> {

    await extRequest('POST', '/login', new URLSearchParams({ login: username, password }));

    return request<M>('GET', '/auth/me');

}


/**
 * One request to the HTTPExt API, where Hermod keeps the accounts - a sign-in,
 * a sign-up, a change of one's own password - with what request() gives every
 * request to the node's own API: a deadline over the whole answer, body and
 * all, words about the node for silence, and a refusal's own sentence.
 *
 * Three copies of this stood in the pages - the sign-in every node shares, the
 * e-mobility provider's sign-up and the meter's change of password - and the
 * first two let their deadline go once the headers had come: an answer that
 * stopped halfway through was waited for as long as the browser was willing
 * to wait.
 *
 * A body of URLSearchParams goes form-urlencoded, as the sign-in's form takes
 * it, and any other as JSON. The HTTPExt API refuses with a "description",
 * which is read first. A 401 here is a password somebody got wrong, and not a
 * session that is gone: no page is sent to sign in again. What an answer that
 * was not a refusal says is only given back where it is JSON - a sign-in's is
 * not needed.
 */
export async function extRequest<T = void>(method:  string,
                                           path:    string,
                                           body?:   unknown,
                                           within:  number = actWithin): Promise<T> {

    const headers: Record<string, string> = { 'Accept': 'application/json' };

    if (body !== undefined)
        headers['Content-Type'] = body instanceof URLSearchParams
                                      ? 'application/x-www-form-urlencoded'
                                      : 'application/json';

    const giveUp = new AbortController();
    const timer  = setTimeout(() => giveUp.abort(), within);

    let response:  Response;
    let text:      string;

    try
    {

        // Same origin, so the session cookie travels with it, and comes back
        // with the answer to a sign-in.
        response = await fetch(config.extBase + path, {
                             method,
                             headers,
                             credentials:  'same-origin',
                             signal:       giveUp.signal,
                             body:         body === undefined               ? undefined
                                         : body instanceof URLSearchParams  ? body.toString()
                                         :                                    JSON.stringify(body)
                         });

        // Read to its end within the deadline, needed or not - which also lets
        // the browser finish this request cleanly before the next goes out.
        text = response.status === 204 ? '' : await response.text();

    }
    catch (problem)
    {
        throw nothingCameBack(problem, method, within, giveUp.signal.aborted);
    }
    finally
    {
        clearTimeout(timer);
    }

    let json: unknown = null;

    try {
        json = text.length > 0 ? JSON.parse(text) : null;
    }
    catch { /* not JSON: the status line says enough */ }

    if (!response.ok)
        throw new ApiError(response.status, refusalOf(json, response, ['description', 'error', 'message']), json);

    return (json ?? undefined) as T;

}


/**
 * One request to the node, with a deadline.
 *
 * The deadline covers reading the body as well as opening the connection: a
 * node that sends its headers and then stops mid-answer hangs exactly as
 * thoroughly as one that never starts.
 *
 * What a kind of node asks beyond what every node has goes through here too.
 */
export async function request<T>(method:  string,
                                 path:    string,
                                 body?:   unknown,
                                 within:  number = method === 'GET' ? answerWithin : actWithin): Promise<T> {

    const headers: Record<string, string> = { 'Accept': 'application/json' };

    if (body !== undefined)
        headers['Content-Type'] = 'application/json';

    const giveUp = new AbortController();
    const timer  = setTimeout(() => giveUp.abort(), within);

    let response:  Response;
    let text:      string;

    try
    {

        // Same origin, so the session cookie travels with every request.
        response = await fetch(config.apiBase + path, {
                             method,
                             headers,
                             credentials: 'same-origin',
                             signal:      giveUp.signal,
                             body:        body !== undefined ? JSON.stringify(body) : undefined
                         });

        if (response.status === 401)
            unauthorizedHandler?.();

        if (response.status === 204) {
            // Nothing to read, but reading it lets the browser finish the
            // request cleanly instead of aborting an unconsumed body.
            await response.arrayBuffer();
            return undefined as T;
        }

        text = await response.text();

    }
    catch (problem)
    {
        throw nothingCameBack(problem, method, within, giveUp.signal.aborted);
    }
    finally
    {
        clearTimeout(timer);
    }

    let json: unknown = null;

    try {
        json = text.length > 0 ? JSON.parse(text) : null;
    }
    catch {
        if (response.ok)
            throw new ApiError(response.status, `Invalid JSON in the response of ${method} ${path}`, text);
    }

    if (!response.ok)
        throw new ApiError(response.status, refusalOf(json, response, ['error', 'message', 'description']), json);

    return json as T;

}


/**
 * What to say when nothing came back, in words somebody can act on.
 *
 * A read that runs out of time changed nothing, and can be told so. A write
 * that runs out of time is the honest awkward case: the page stopped waiting,
 * but the node may well have done the thing and been slow to say so, and
 * telling somebody that it did not work would invite them to do it twice. So
 * it says what is actually known - that the waiting stopped - and where to
 * look for the rest.
 */
function nothingCameBack(Problem:  unknown,
                         Method:   string,
                         Within:   number,
                         GaveUp:   boolean): unknown {

    const seconds  = Math.round(Within / 1000);
    const node     = `The ${config.nodeName}`;

    if (GaveUp)
        return new NoAnswer(
                   'ran out of time',
                   Method === 'GET'
                       ? `${node} did not answer within ${seconds} seconds. ` +
                         'It may be busy, restarting, or no longer reachable from here.'
                       : `${node} did not answer within ${seconds} seconds, so this page ` +
                         'stopped waiting. It may still have carried this out - reload to see ' +
                         'what it now says.'
               );

    // The browser's own word for this is "Failed to fetch", which on a page
    // about a node names neither the node nor what to do next.
    if (Problem instanceof TypeError)
        return new NoAnswer(
                   'could not be reached',
                   `${node} could not be reached. It may be switched off, restarting, ` +
                   'or on the other side of a network that is down.'
               );

    return Problem;

}


// ---------------------------------------------------------------------------
// The routes every node has
// ---------------------------------------------------------------------------

/** What a kind of node says its own of these are. */
export interface NodeTypes {
    me:             NodeMe<string>;
    status:         NodeStatus;
    configuration:  NodeConfiguration;
    /** The kinds of certificate its store keeps. */
    kind:           string;
    store:          CertificateStore<string>;
}

/**
 * The routes every node has, typed with what a kind of node says its own of
 * them are. A kind builds its `api` from this and its own routes:
 *
 *     export const api = { ...nodeAPI<{ me: Me; ... }>(), csms: { ... } };
 */
export function nodeAPI<T extends NodeTypes = NodeTypes>() {

    return {

        /** The Server-Sent Events stream; the browser sends the session cookie along. */
        eventsURL: apiURL('/events'),

        auth: {
            me:      ()                                    => request<T['me']>('GET',  '/auth/me'),
            login:   (username: string, password: string)  => signIn<T['me']>(username, password),
            logout:  ()                                    => request<void>   ('POST', '/auth/logout')
        },

        status:         () => request<T['status']>       ('GET', '/status'),
        configuration:  () => request<T['configuration']>('GET', '/configuration'),

        /** What time it is here and what that is worth; cheap, and safe to poll. */
        clock:          () => request<Clock>             ('GET', '/clock'),

        /**
         * The account signed in: kept by the HTTPExt API, which lets everybody
         * at their own and nobody at anybody else's.
         */
        account: {
            get:            (id: string)                     => ofTheAccount<Account>('GET', `/users/${encodeURIComponent(id)}`),
            /** The whole account goes back: SET replaces it. */
            save:           (account: Account)               => {
                                                                    const { youCanEdit: _, ...stored } = account;
                                                                    return ofTheAccount<Account>('SET', `/users/${encodeURIComponent(account['@id'])}`, stored);
                                                                },
            organizations:  (id: string)                     => ofTheAccount<AccountOrganization[]>('GET', `/users/${encodeURIComponent(id)}/organizations`),

            apiKeys: {
                list:       (id: string)                     => ofTheAccount<AccountAPIKey[]>('GET', `/users/${encodeURIComponent(id)}/APIKeys`),
                add:        (id: string, key: NewAPIKey)     => ofTheAccount<AccountAPIKey>('ADD', `/users/${encodeURIComponent(id)}/APIKeys`, {
                                                                    '@id':           key.key,
                                                                    '@context':      'https://opendata.social/contexts/UsersAPI/APIKey',
                                                                    userId:          id,
                                                                    description:     { en: key.description },
                                                                    accessRights:    key.accessRights,
                                                                    created:         new Date().toISOString(),
                                                                    ...(key.notAfter !== undefined ? { notAfter: key.notAfter } : {}),
                                                                    ...(key.from !== undefined && key.from.length > 0 ? { validRemoteIPAddresses: key.from } : {})
                                                                }),
                switchTo:   (id: string, key: string, disabled: boolean) => ofTheAccount<AccountAPIKey>('SET', `/users/${encodeURIComponent(id)}/APIKeys/${encodeURIComponent(key)}`, { isDisabled: disabled }),
                remove:     (id: string, key: string)        => ofTheAccount<AccountAPIKey>('DELETE', `/users/${encodeURIComponent(id)}/APIKeys/${encodeURIComponent(key)}`)
            },

            sshKeys: {
                list:       (id: string)                     => ofTheAccount<AccountSSHKey[]>('GET', `/users/${encodeURIComponent(id)}/SSHKeys`),
                add:        (id: string, line: string, label: string) => ofTheAccount<AccountSSHKey>('ADD', `/users/${encodeURIComponent(id)}/SSHKeys`, { line, label }),
                switchTo:   (id: string, fingerprint: string, disabled: boolean) => ofTheAccount<AccountSSHKey>('SET', `/users/${encodeURIComponent(id)}/SSHKeys/${fingerprintInURL(fingerprint)}`, { isDisabled: disabled }),
                remove:     (id: string, fingerprint: string) => ofTheAccount<{ fingerprint: string }>('DELETE', `/users/${encodeURIComponent(id)}/SSHKeys/${fingerprintInURL(fingerprint)}`)
            }
        },

        ssh: {
            get:   ()                    => request<SSHConfiguration>('GET', '/configuration/ssh'),
            /**
             * Saved and made at once; the answer is the server as it now
             * stands, with a "notice" where a switch on the command line wins.
             * A port that is taken is a 409, and the server goes on where it was.
             */
            save:  (update: SSHUpdate)   => request<SSHConfiguration>('PUT', '/configuration/ssh', update)
        },

        /**
         * The SSH peers, one at a time by name: what a page sends of one is
         * all of it but what it may be used for as a file server, and the host
         * keys it adopted from SSHFP records unless they are to be forgotten.
         * Every answer is the peers as they now stand.
         */
        sshPeers: {
            get:            ()                                         => request<SSHPeers>('GET',  '/configuration/sshPeers'),
            save:           (peer: SSHPeerEntry, isNew: boolean)       => request<SSHPeers>('POST', '/configuration/sshPeers', isNew ? { ...peer, new: true } : peer),
            remove:         (id: string)                               => request<SSHPeers>('POST', '/configuration/sshPeers/remove', { id }),
            /** What it may be used for as a file server, or null: none. */
            fileTransfers:  (id: string, fileTransfers: SSHFileTransfers | null) =>
                                request<SSHPeers>('POST', '/configuration/sshPeers/fileTransfers', { id, fileTransfers }),
            /** The key for a login at a file server: made, confirmed as entered there - the key or its next one, as shown -, or rotated. */
            fileTransferKey: (id: string, login: string, action: 'make' | 'confirm' | 'rotate', publicKey?: string) =>
                                request<SSHPeers>('POST', '/configuration/sshPeers/fileTransferKeys', { id, login, action, publicKey })
        },

        dns: {
            get:   ()                    => request<DNSConfiguration>('GET', '/configuration/dns'),
            /** Only the fields given are changed; the answer is the whole configuration as it now stands. */
            save:  (update: DNSUpdate)   => request<DNSConfiguration>('PUT', '/configuration/dns', update),
            /**
             * Make the node look a name up. A POST because it sends traffic.
             *
             * @param seconds  how long the name servers asked may take.
             * @param server   which configured name server to ask, by its
             *                 place in the list - or undefined to resolve the
             *                 way the node resolves anything else, asking all
             *                 of them at once.
             */
            query: (name: string, recordTypes: string[], seconds: number, server?: number) =>
                       request<DNSQueryResult>('POST', '/configuration/dns/query', { name, recordTypes, server },
                                               afterAsking([ seconds ])),
            /** What the node holds at its name servers, and what it holds for others. */
            subscriptions: ()            => request<DNSPushInventory>('GET', '/configuration/dns/subscriptions')
        },

        /** The local time the node shows: on a display and on these pages. */
        localTime: {
            get:   ()                    => request<LocalTimeSetting>('GET', '/configuration/localTime'),
            /** The whole section: {} for the machine's own time zone. */
            save:  (setting: LocalTime)  => request<LocalTimeSetting>('PUT', '/configuration/localTime', setting)
        },

        nts: {
            get:   ()                    => request<NTSConfiguration>('GET', '/configuration/nts'),
            save:  (update: NTSUpdate)   => request<NTSConfiguration>('PUT', '/configuration/nts', update),
            /**
             * Ask one time server everything: the name, the key exchange, the
             * authenticated NTP request, each one written down as it happens.
             *
             * @param timeoutSeconds  what the node allows each of the two steps.
             * @param host            which server, on the ports it is
             *                        configured with, or undefined for the
             *                        configured one.
             */
            test:  (timeoutSeconds: number, host?: string) => request<TimeServerTest>(
                                                   'POST', '/configuration/nts/test', { host },
                                                   afterAsking([timeoutSeconds, timeoutSeconds])),
            /**
             * Ask every server of the group, with every step in the log - two
             * steps over the network per server, so two of the node's own
             * timeouts before the page stops believing in it. The answer is the
             * whole NTS configuration, with the synchronisation's under
             * `result`: the exchange moves the cookies and the key material the
             * page is showing.
             *
             * @param timeoutSeconds  what the node allows each of the two steps.
             */
            sync:  (timeoutSeconds: number) => request<NTSConfiguration>(
                                                   'POST', '/configuration/nts/sync', {},
                                                   afterAsking([timeoutSeconds, timeoutSeconds])
                                               )
        },

        /**
         * The groups of time servers one by one, each at its name. What /nts
         * above says of the legal group, these say of any - and of the legal
         * one as well, which the NTS page asks this way.
         */
        ntsGroups: {
            list:    ()                                    => request<NTSGroups>       ('GET',    '/configuration/nts/groups'),
            /** A group switched off and naming no server; the answer is the group. */
            add:     (id: string, displayName?: NTSDisplayName) =>
                                                              request<NTSConfiguration>('POST',   '/configuration/nts/groups', { id, displayName }),
            get:     (id: string)                          => request<NTSConfiguration>('GET',    `/configuration/nts/groups/${encodeURIComponent(id)}`),
            save:    (id: string, update: NTSUpdate)       => request<NTSConfiguration>('PUT',    `/configuration/nts/groups/${encodeURIComponent(id)}`, update),
            /** Only a group switched off; the answer is the groups that are left. */
            remove:  (id: string)                          => request<NTSGroups>       ('DELETE', `/configuration/nts/groups/${encodeURIComponent(id)}`),
            /** As nts.test, of a server of this group. */
            test:    (id: string, timeoutSeconds: number, host?: string) =>
                         request<TimeServerTest>('POST', `/configuration/nts/groups/${encodeURIComponent(id)}/test`, { host },
                                                 afterAsking([timeoutSeconds, timeoutSeconds])),
            /** As nts.sync, of this group. */
            sync:    (id: string, timeoutSeconds: number) =>
                         request<NTSConfiguration>('POST', `/configuration/nts/groups/${encodeURIComponent(id)}/sync`, {},
                                                   afterAsking([timeoutSeconds, timeoutSeconds]))
        },

        certificates: {

            /** The whole store, grouped by kind. */
            get:     ()  => request<T['store']>('GET', '/certificates'),

            /**
             * Put a certificate into the store.
             *
             * Importing the same file twice is the same entry - the handle is
             * its fingerprint - so this is safe to repeat.
             */
            import:  (certificate: CertificateImport<T['kind']>) =>
                         request<Certificate<T['kind']>>('POST', '/certificates', certificate),

            /**
             * Put every certificate of a text or a file in as every kind
             * given - kinds made up among them - each answered on its own.
             */
            upload:  (upload: CertificatesUpload) =>
                         request<CertificatesUploaded<T['kind']>>('POST', '/certificates', upload),

            /**
             * What a text or a file holds, certificate by certificate - as
             * PEM, keys and chains included - without putting anything in.
             */
            inspect: (what: { pem?: string; content?: string; password?: string }) =>
                         request<CertificateInspection>('POST', '/certificates/inspect', what),

            /** Switch one on or off, rename it, or say what it is for - as the kind given, or as every kind it is kept as. */
            update:  (id: string, update: CertificateUpdate) =>
                         request<Certificate<T['kind']>>('PATCH', `/certificates/${encodeURIComponent(id)}`, update),

            /** Take one out of the store as the kind given, or as every kind it is kept as, and delete those files of it. */
            remove:  (id: string, kind?: string) =>
                         request<T['store']>('DELETE', `/certificates/${encodeURIComponent(id)}` +
                                                       (kind === undefined ? '' : `?kind=${encodeURIComponent(kind)}`)),

            /** The server keys of the node's listeners, which their clients may pin - see ServerKey. */
            serverKeys: {

                /** Every listener that has a server key, or keeps serving the last. */
                all:       () =>
                               request<{ listeners: ListenerServerKeys<T['kind']>[] }>('GET', '/certificates/serverKeys'),

                /** The server keys of one listener. */
                get:       (listener: string) =>
                               request<ListenerServerKeys<T['kind']>>('GET', `/certificates/serverKeys/${encodeURIComponent(listener)}`),

                /**
                 * A new server key beside those the listener has, valid from
                 * its start - from now, without one - until its end, none
                 * without one; "asNext" makes one without a start yet.
                 */
                create:    (listener: string, make: { algorithm?: string; validFrom?: string | null; validUntil?: string | null; asNext?: boolean }) =>
                               request<{ key: ServerKey<T['kind']>; serverKeys: ListenerServerKeys<T['kind']> }>(
                                   'POST', `/certificates/serverKeys/${encodeURIComponent(listener)}`, make),

                /**
                 * Another start, another end, or both, for one key - by its id
                 * or key pin; left out is left as it is, null is from when it
                 * was made and no end. Refused (409) where the listener would
                 * have no key valid now.
                 */
                setWindow: (listener: string, key: string, window: { validFrom?: string | null; validUntil?: string | null }) =>
                               request<{ key: ServerKey<T['kind']>; serverKeys: ListenerServerKeys<T['kind']> }>(
                                   'PATCH', `/certificates/serverKeys/${encodeURIComponent(listener)}/${encodeURIComponent(key)}`, window),

                /** The switch before keys had a start and an end: give the key with that key pin, whose start lies ahead, the start now. */
                switchTo:  (listener: string, ifNextKeyPinIs?: string) =>
                               request<{ key: ServerKey<T['kind']>; before: string | null; serverKeys: ListenerServerKeys<T['kind']> }>(
                                   'POST', `/certificates/serverKeys/${encodeURIComponent(listener)}/switch`,
                                   ifNextKeyPinIs === undefined ? {} : { ifNextKeyPinIs })

            },

            /** The keys a node makes for itself - where it makes any, see the store's "requests". */
            requests: {

                /**
                 * A new key, and the signing request to be handed to whoever
                 * issues certificates. Slower than the other writes by a wide
                 * margin - an RSA 4096 or an SLH-DSA key takes seconds to
                 * generate, and the deadline for a write covers it.
                 */
                create:  (asks: SigningRequestToMake) =>
                             request<{ request: SigningRequest<T['kind']>; store: T['store'] }>('POST', '/certificates/requests', asks),

                /**
                 * The certificate that came back, and whatever intermediates
                 * came with it: matched to the key whose request it answers.
                 * "entry" is null where it is kept beside its key because
                 * this runtime cannot hold it up - the warnings say so.
                 */
                answer:  (pem: string) =>
                             request<{ entry: Certificate<T['kind']> | null; requestId: string | null; warnings: string[]; store: T['store'] }>(
                                 'POST', '/certificates/requests/answer', { pem }),

                /** Take a key that waits for its certificate away, for good. */
                remove:  (id: string) =>
                             request<T['store']>('DELETE', `/certificates/requests/${encodeURIComponent(id)}`),

                /**
                 * Send the request of a key to the CSMS, in SignCertificate -
                 * where the node says it can, see canBeSentToCSMS. Answered
                 * once the CSMS has, which is why the deadline covers the
                 * time a node waits for an answer over OCPP.
                 */
                sendToCSMS:  (id: string) =>
                                 request<{ said: string; store: T['store'] }>(
                                     'POST', `/certificates/requests/${encodeURIComponent(id)}/sign`, {}, afterAsking([ 30 ]))

            },

            /**
             * Read the store directory again.
             *
             * For certificates somebody copied in rather than uploaded - which
             * is a perfectly good way to install one on a machine you already
             * have a shell on.
             */
            reload:  ()  => request<T['store']>('POST', '/certificates/reload', {})

        },

        /**
         * A page of the log, oldest of the returned entries first.
         *
         * @param limit  at most this many entries
         * @param after  only what is newer than this id
         * @param tag    only entries carrying this tag - a level counting as one
         */
        logs: (limit?: number, after?: number, tag?: string) => {

            const query = new URLSearchParams();

            if (limit !== undefined)  query.set('limit', String(limit));
            if (after !== undefined)  query.set('after', String(after));
            if (tag)                  query.set('tag',   tag);

            const suffix = query.size > 0 ? `?${query}` : '';

            return request<LogPage>('GET', `/logs${suffix}`);

        }

    };

}
