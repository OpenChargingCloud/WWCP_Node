import { request } from '../../api/client';
import type { ClientAuthentication } from './webSocketLogins';
import { loginServer } from '../settings';

/** What of a message server ends up in the event log. */
export interface MessageServerLogging {
    connections:     boolean;
    authentication:  boolean;
    messages:        boolean;
    payloads:        boolean;
    /** When the contents stop being logged again; null while they are not. */
    payloadsUntil:   string | null;
    /** Whether they are being logged at this moment - the switch and the window together. */
    payloadsNow:     boolean;
    pings:           boolean;
}

/** The protocol over the node's SSH server, as the subsystem beside the WebSocket port. */
export interface MessageServerSSH {
    enabled:           boolean;
    /** Null where the WebSocket port's are offered. */
    subprotocols:      string[] | null;
    maxMessageSize:    number;
    pingEverySeconds?: number | null;
    subsystem:         string;
    state: {
        /** Whether a client can connect over SSH right now. */
        served:     boolean;
        /** Whether the node's SSH server is on at all. */
        sshServer:  boolean;
        port?:      number | null;
        /** "ssh-ed25519 SHA256:...", what a client pins. */
        hostKey?:   string | null;
    };
}

/**
 * A message server of the node, as GET of its root answers - the WebSocket
 * server, and the SSH subsystem beside it, that whoever speaks a protocol of
 * messages with the node connects to: OCPI at a roaming hub or an EMSP, OCPP
 * at a local controller. Its section as it is saved, every field filled in -
 * the shape OCPP's charging station server has always answered in -, its
 * state, what may be chosen, and who is connected.
 */
export interface MessageServer {
    /** What the protocol is called: "OCPI". */
    protocol:                    string;
    /** The versions it serves, one WebSocket server each. */
    versions:                    string[];
    /** The SSH subsystem it goes over: "ocpi@open.charging.cloud". */
    sshSubsystem:                string;
    /** Its section of the configuration file. */
    section:                     string;
    /** The listener its certificate is told: "ocpi". */
    listener?:                   string;

    enabled:                     boolean;
    address:                     string | null;
    port:                        number;
    /** How a client may authenticate - what OCPP calls its security profiles 1, 2 and 3. */
    clientAuthentication:        ClientAuthentication[];
    subprotocols:                string[];
    /** The names and addresses the clients connect to; what a certificate must cover. */
    reachableAs:                 string[];
    minTLSVersion:               string;
    checkCertificateRevocation:  boolean;
    /** Null where the transport's own limit stands. */
    maxConnections:              number | null;
    /** Null where the transport's own interval stands. */
    pingEverySeconds:            number | null;
    /** Whether WebSockets are taken over HTTP/3 as well, on the UDP port of the same number. */
    http3:                       boolean;
    ssh:                         MessageServerSSH;
    logging:                     MessageServerLogging;

    state: {
        running:             boolean;
        tls:                 boolean;
        url:                 string;
        /** The UDP port WebSockets are taken over HTTP/3 on, or null while none are. */
        http3Port?:          number | null;
        /** Why none are, although they were asked for. */
        http3Problem?:       string | null;
        connections:         number;
        webSocketLogins:     number;
        trustedChains:       number;
        hasCertificate:      boolean;
        /** What a client pins to reach this port: 64 hexadecimal digits, or null on an unencrypted one. */
        keyPin?:             string | null;
        /** The key pins of the port's keys whose end has not passed, the one presented first: what its clients are to have pinned. */
        keyPins?:            string[];
        /** The key pin of the key whose start lies ahead and comes first. */
        nextKeyPin?:         string | null;
        ssh:                 boolean;
        sshPort?:            number | null;
        /** The fields saved and not in effect: decided when the port opens. Empty where everything saved is in effect. */
        waitingForARestart:  string[];
        [ more: string ]:    unknown;
    };

    limits: {
        subprotocols:                   string[];
        clientAuthentication:           ClientAuthentication[];
        tlsVersions:                    string[];
        maxConnections:                 number;
        maxReachableAs:                 number;
        minPingEverySeconds?:           number;
        maxPingEverySeconds?:           number;
        minMaxMessageSize?:             number;
        maxMaxMessageSize?:             number;
        suggestedPayloadWindowSeconds:  number;
    };

    /** The names of those connected now, in order. */
    connected:                   string[];
    /** The protocol of the server whose port it is served on, where it is hosted on another's. */
    hostedOn?:                   string;
    /** The protocols of the servers hosted on its port. */
    hosts?:                      string[];
    /** The configuration file it is written to. */
    file?:                       string;
}

/** What a PUT to a message server may carry; everything is optional, and only what is given is changed. */
export interface MessageServerUpdate {
    enabled?:                     boolean;
    address?:                     string;
    port?:                        number;
    clientAuthentication?:        ClientAuthentication[];
    subprotocols?:                string[];
    reachableAs?:                 string[];
    minTLSVersion?:               string;
    checkCertificateRevocation?:  boolean;
    maxConnections?:              number;
    pingEverySeconds?:            number;
    http3?:                       boolean;
    ssh?: {
        enabled?:  boolean;
    };
    logging?: {
        connections?:     boolean;
        authentication?:  boolean;
        messages?:        boolean;
        payloads?:        boolean;
        payloadsUntil?:   string | null;
        pings?:           boolean;
    };
}

/**
 * A message server of the node - at the root a page passes, or the one
 * loginServer() names where none is given.
 */
export const messageServerAPI = {
    get:   (root: string = loginServer().root)                             => request<MessageServer>('GET', root),
    /** Only the fields given are changed; the answer is the whole server as it now stands. */
    save:  (update: MessageServerUpdate, root: string = loginServer().root)  => request<MessageServer>('PUT', root, update)
};
