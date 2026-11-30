import { request } from '../../api/client';
import type { ClientAuthentication } from './webSocketLogins';
import { loginServer } from '../settings';

/**
 * A message server of the node, as GET of its root answers - the WebSocket
 * server, and the SSH subsystem beside it, that whoever speaks a protocol of
 * messages with the node connects to: OCPI at a roaming hub or an EMSP.
 */
export interface MessageServer {
    /** What the protocol is called: "OCPI". */
    protocol:       string;
    /** The versions it serves, one WebSocket server each. */
    versions:       string[];
    /** The SSH subsystem it goes over: "ocpi@open.charging.cloud". */
    sshSubsystem:   string;
    /** Its section of the configuration file, and what the section is called there. */
    section:        string;
    configuration: {
        enabled?:                     boolean;
        address?:                     string;
        port?:                        number;
        clientAuthentication?:        ClientAuthentication[];
        checkCertificateRevocation?:  boolean;
        ssh?:                         { enabled?: boolean };
    };
    state: {
        running:   boolean;
        tls:       boolean;
        ssh:       boolean;
        sshPort?:  number | null;
    };
    /** The names of those connected now, in order. */
    connected:      string[];
}

/** The message server the pages of the logins are about - at the root loginServer() names. */
export const messageServerAPI = {
    get: () => request<MessageServer>('GET', loginServer().root)
};
