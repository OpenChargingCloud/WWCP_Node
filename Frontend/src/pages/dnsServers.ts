import type { DNSConfiguration, DNSServer, DNSServerEntry, SentDNSServer } from '../api/client';
import { pinsIn, withAsShown, withPins } from './pins';
import { withoutAdoptedPins } from './sshfp';

/**
 * How long the DNS page waits for the node to look something up,
 * and what it tells the node about a name server.
 *
 * Apart from the page, because these are the parts that decide when the page
 * stops believing in the node and what the node is
 * told - and the first was wrong in a way nobody sees until a name server does
 * not answer: it added the servers' timeouts up, as if the node
 * asked them one after another, when it asks all of them at once.
 */


/**
 * Whether a name server asked over this transport shows a certificate: over
 * TLS and over HTTPS, in all its forms, and over nothing else.
 */
export function isEncrypted(transport: string): boolean {

    const name = transport.toUpperCase();

    return name === 'TLS' || name.startsWith('HTTPS');

}


/**
 * Whether a name server is asked over an OCPP connection of the node (white
 * paper "DNS over OCPP"): it has the connection in place of an address and a
 * port, and is held to what the connection is held to.
 */
export function isOverOCPP(server: { transport: string }): boolean {
    return server.transport.toUpperCase() === 'OCPP';
}


/**
 * Whether a name server may be shown a client certificate: over TLS, and over
 * nothing else - the node refuses one beside any other transport, HTTPS with
 * them.
 */
export function takesClientCertificate(server: { transport: string }): boolean {
    return server.transport.toUpperCase() === 'TLS';
}


/** A name server on the page, with where it was and which client certificate it was shown when it was loaded. */
export interface ListedDNSServer extends DNSServer {
    /** None for a server added on the page. Never sent. */
    loadedAs?:  { address: string; port: number; transport: string; certificateId: string | null };
}


/**
 * A name server as the page keeps it: one over an OCPP connection, which the
 * node sends without an address and a port, with an empty address and the
 * port of DNS - for the rows that switch it to another transport.
 */
export function onThePage(server: DNSServer): ListedDNSServer {

    const address  = server.address ?? '';
    const port     = server.port    ?? 53;

    return {
        ...server,
        address,
        port,
        loadedAs:  { address, port, transport: server.transport, certificateId: server.certificateId ?? null }
    };

}


/** Whether a name server is asked over SSH. */
export function isOverSSH(server: Pick<DNSServerEntry, 'transport'>): boolean {
    return server.transport.toUpperCase() === 'SSH';
}


/**
 * Whether a row of the page is a name server: one with an address, or one over
 * an OCPP connection. An empty row is not sent.
 */
export function isListed(server: DNSServerEntry): boolean {
    return isOverOCPP(server) || server.address.trim().length > 0;
}


/**
 * A name server as the node is told it: what its configuration
 * keeps, in the order the file keeps it, and none of what the node only
 * says about it - what was made of its certificate, what it was last believed
 * with.
 *
 * Its id where it has one, which the node then writes into the file: a server
 * without one is named by its place, and would be another server to a CSMS
 * once one before it is taken away.
 *
 * What it is held to only where it is asked over TLS or HTTPS. The node
 * refuses a pin on a server that shows no certificate, rightly: somebody would
 * believe it held to something it is never compared with. So a server switched
 * to UDP lets go of its pins when it is saved, and keeps them on the page until
 * then, for whoever switches it back. Measured the other way round: sent as
 * the page had it, 1.1.1.1 switched from TLS to UDP was refused with the
 * whole save, and nothing on the page could take its pins off.
 */
export function entryOf(server: DNSServerEntry): SentDNSServer {

    // Over an OCPP connection: the connection, and neither an address nor a
    // port, nor anything it would be held to - the connection is.
    if (isOverOCPP(server))
        return {
            ...(server.id !== undefined ? { id: server.id } : {}),
            transport:            server.transport,
            ocpp:                 { connection: server.ocpp?.connection ?? 'CentralSystem',
                                    ...(server.ocpp?.timeoutSeconds != null ? { timeoutSeconds: server.ocpp.timeoutSeconds } : {}) },
            queryTimeoutSeconds:  server.queryTimeoutSeconds
        };

    const entry: DNSServerEntry = {
        ...(server.id !== undefined ? { id: server.id } : {}),
        address:              server.address,
        port:                 server.port,
        transport:            server.transport,
        queryTimeoutSeconds:  server.queryTimeoutSeconds
    };

    // Over SSH, how and what its host key is held to: left out, the node
    // would hold it to nothing from then on. Only over SSH, which the node
    // refuses it on anything else. Without the host keys adopted from SSHFP
    // records, which the node keeps where an entry says nothing of them.
    if (isOverSSH(server) && server.ssh !== undefined)
        entry.ssh = withoutAdoptedPins({ ...server.ssh, ...(server.ssh.hostKeyPins ? { hostKeyPins: [ ...server.ssh.hostKeyPins ] } : {}),
                                     ...(server.ssh.hostCAs     ? { hostCAs:     [ ...server.ssh.hostCAs ] }     : {}) });

    // Over TLS alone, for the same reason: the node refuses it on anything else.
    if (takesClientCertificate(server) && server.certificateId)
        entry.certificateId = server.certificateId;

    return isEncrypted(server.transport)
               ? withPins(entry, pinsIn(server))
               : entry;

}


/**
 * A name server as the page sends it: its entry, and - for a server the page
 * loaded - what the page showed it held to, so that the node changes
 * only what was changed on the page and keeps a root the server learned while
 * the page was open; see asShown.
 *
 * Not for a server added on the page, which the node has nothing of,
 * and not in what the page compares to say whether anything was changed: what
 * a server was shown held to is never a change.
 */
export function sentOf(server: ListedDNSServer): SentDNSServer {

    return withClientCertificateAsChosen(server.heldTo === undefined || isOverOCPP(server)
                                             ? entryOf(server)
                                             : withAsShown(entryOf(server) as DNSServerEntry, server.heldTo),
                                         server);

}


/**
 * The entry with the client certificate only where it was chosen on the page.
 *
 * The node moves a name server to the certificate that follows by itself when
 * its identity is renewed: a page that was open meanwhile and sent the one it
 * had loaded would move it back, with a save of something else. Left out, the
 * node keeps the one it has - for the same address, port and transport. For
 * another it has none to keep, so a server that moved takes its own along; and
 * one that is shown none says so, as the node may have had one there before.
 */
function withClientCertificateAsChosen(entry: SentDNSServer, server: ListedDNSServer): SentDNSServer {

    if (!takesClientCertificate(server))
        return entry;

    const chosen  = server.certificateId || null;
    const loaded  = server.loadedAs;
    const asIs    = loaded !== undefined                   &&
                    loaded.address       === server.address   &&
                    loaded.port          === server.port      &&
                    loaded.transport     === server.transport &&
                    loaded.certificateId === chosen;

    const { certificateId: _, ...rest } = entry as DNSServerEntry;

    return asIs ? rest : { ...rest, certificateId: chosen };

}


/**
 * The longest one name server can honestly take, in seconds.
 *
 * Its own timeout where it has one and the client's where it has not, times
 * the number of attempts - and the attempts are the part that is easy to
 * forget: measured against a name server that does not answer at all, a query
 * with a ten second timeout came back after twenty, because the node tries
 * again. A deadline of ten would have given up on a node that was still
 * doing what it was told.
 *
 * @param configuration  what the node said about its name resolution.
 * @param index          the server's place in the list.
 */
export function oneServerTakes(configuration: DNSConfiguration | null, index: number): number {

    const timeout = configuration?.servers[index]?.queryTimeoutSeconds ??
                    configuration?.settings.queryTimeoutSeconds ?? 0;

    return timeout * ((configuration?.settings.maxRetries ?? 0) + 1);

}


/**
 * The longest all of them can honestly take, in seconds: the longest any one
 * of them can.
 *
 * Not their sum. The node asks every server at once and takes the first
 * usable answer, so a lookup that nobody answers ends when the slowest of them
 * gives up - measured on a WWCP node, two name servers that never answer, at
 * three seconds each, took 3.0 seconds, and not 6.
 *
 * @param configuration  what the node said about its name resolution.
 */
export function allServersTake(configuration: DNSConfiguration | null): number {
    return Math.max(0, ...(configuration?.servers ?? []).map((_, index) => oneServerTakes(configuration, index)));
}
