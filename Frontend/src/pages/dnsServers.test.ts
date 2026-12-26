/**
 * How long the DNS page waits for the node to look something up, and
 * what it tells the node about a name server, asked directly.
 *
 * Run with `npm test`. What is pinned is what was wrong: the page added the
 * servers' timeouts up, as if the node asked them one after another, when
 * it asks all of them at once - and it is what a server asked again takes
 * that the page has to be willing to wait for, not what it takes once. And
 * that a name server goes back to the node with what it is held
 * to, where it shows a certificate to hold it to, and with nothing the
 * node only said about it.
 */

import { strict as assert }  from 'node:assert';
import { readFileSync }      from 'node:fs';
import { describe, it }      from 'node:test';

import type { DNSConfiguration, DNSServer } from '../api/client';


const { allServersTake, entryOf, isEncrypted, isListed, isOverOCPP, onThePage, oneServerTakes, sentOf, takesClientCertificate } = await import('./dnsServers.ts');


/** A name server as the node shows it, with a timeout of its own or none. */
const server = (queryTimeoutSeconds: number | null = null): DNSServer =>
    ({ address: '192.0.2.1', port: 53, transport: 'UDP', queryTimeoutSeconds });

/** What the node says about its name resolution, with these servers. */
const configuration = (servers: DNSServer[], queryTimeoutSeconds = 10, maxRetries = 1): DNSConfiguration =>
    ({
        enabled:   true,
        servers,
        serversFrom:  'file',
        settings:  { queryTimeoutSeconds, recursionDesired: null, useCache: true, dnssecOK: false,
                     followCNAMEs: true, maxCNAMEFollows: 8, maxRetries, encryptedOnly: false },
        fixed:     {},
        limits:    { maxServers: 16, maxQueryTimeout: 120, transports: [ 'UDP' ], recordTypes: [ 'A' ] },
        file:      'configuration.json'
    });


describe('one name server', () => {

    it('takes its own timeout for every time it is asked', () => {

        assert.equal(oneServerTakes(configuration([ server(3) ], 10, 1), 0), 6);
        assert.equal(oneServerTakes(configuration([ server(3) ], 10, 0), 0), 3);

    });

    it('and the client\'s where it has none of its own', () => {

        assert.equal(oneServerTakes(configuration([ server() ], 10, 1), 0), 20);

    });

});


describe('all of them', () => {

    it('take as long as the slowest of them and not their sum, because they are asked at once', () => {

        // One after another, these three would take 16 seconds.
        assert.equal(allServersTake(configuration([ server(3), server(3), server(10) ], 5, 0)), 10);

    });

    it('each for every time it is asked', () => {

        assert.equal(allServersTake(configuration([ server(3), server() ], 5, 1)), 10);

    });

    it('take nothing when there are none', () => {

        assert.equal(allServersTake(configuration([])), 0);
        assert.equal(allServersTake(null),              0);

    });

});


describe('a name server told to the node', () => {

    const root = 'a'.repeat(64);

    /** A name server over TLS as the node shows it: held to a root, judged, and known. */
    const overTLS = (): DNSServer => ({
        address: '1.1.1.1', port: 853, transport: 'TLS', queryTimeoutSeconds: null,
        rootFingerprint: root, trustOnFirstUse: 'root',
        heldTo:    { certificate: null, root, certificates: [], roots: [ root ], onMismatch: 'refuse', trustOnFirstUse: 'root' },
        judgement: null,
        known:     { certificate: 'b'.repeat(64), root, since: '2026-09-27T10:00:00.0000000+00:00' }
    });

    it('goes with what it is held to, and without what the node only said about it', () => {

        assert.deepEqual(entryOf(overTLS()),
                         { address: '1.1.1.1', port: 853, transport: 'TLS', queryTimeoutSeconds: null,
                           rootFingerprint: root, trustOnFirstUse: 'root' });

    });

    it('lets go of its pins once it is asked over a transport that shows no certificate, which the node would refuse', () => {

        // What was measured: 1.1.1.1 over TLS had learned its root, was
        // switched to UDP on the page and saved, and the node
        // refused the whole save - "'dns.servers[0]' is held to a certificate
        // and asked over UDP, which shows none" - with no way on the page to
        // take the pins off.
        assert.deepEqual(entryOf({ ...overTLS(), transport: 'UDP', port: 53 }),
                         { address: '1.1.1.1', port: 53, transport: 'UDP', queryTimeoutSeconds: null });

    });

    it('goes back with its id, so that it stays the server a CSMS knows, and without one where it was added on the page', () => {

        // Without it, the node names a server by its place: take the first
        // of two away, and the second is dns-1 from then on, the server a
        // CSMS knew as dns-1 with another address.
        assert.deepEqual(entryOf({ ...server(), id: 'dns-2' }),
                         { id: 'dns-2', address: '192.0.2.1', port: 53, transport: 'UDP', queryTimeoutSeconds: null });

        assert.deepEqual(sentOf(onThePage({ ...overTLS(), id: 'office' })),
                         { id: 'office', address: '1.1.1.1', port: 853, transport: 'TLS', queryTimeoutSeconds: null,
                           rootFingerprint: root, trustOnFirstUse: 'root',
                           pinsAsShown: { rootFingerprint: root, trustOnFirstUse: 'root' } });

        assert.equal('id' in entryOf(server()), false, 'a server added on the page has no id to send');

    });

    it('is asked over TLS or HTTPS in all its forms, and over nothing else, for a certificate', () => {

        assert.deepEqual([ 'TLS', 'HTTPS', 'HTTPS_Binary', 'HTTPS_JSON', 'HTTPS_GET' ].map(isEncrypted), [ true, true, true, true, true ]);
        assert.deepEqual([ 'UDP', 'TCP', 'HTTP', 'HTTP_Binary', 'HTTP_JSON' ].map(isEncrypted),          [ false, false, false, false, false ]);

    });

    it('goes back with what the page showed it held to, so that a root it learned while the page was open is kept', () => {

        // 1.1.1.1 over TLS, still to learn its root when the page was loaded.
        const learning: DNSServer = {
            address: '1.1.1.1', port: 853, transport: 'TLS', queryTimeoutSeconds: null,
            trustOnFirstUse: 'root',
            heldTo:    { certificate: null, root: null, certificates: [], roots: [], onMismatch: 'refuse', trustOnFirstUse: 'root' },
            judgement: null,
            known:     null
        };

        assert.deepEqual(sentOf(onThePage(learning)),
                         { address: '1.1.1.1', port: 853, transport: 'TLS', queryTimeoutSeconds: null,
                           trustOnFirstUse: 'root', pinsAsShown: { trustOnFirstUse: 'root' } });

        // And the server it was made from is left alone - it is what the page
        // goes on editing (the meter's test).
        assert.equal('pinsAsShown' in learning, false);
        assert.notEqual(learning.heldTo, null);

    });

    it('says a server shown held to nothing was shown so, and says nothing of one added on the page', () => {

        assert.deepEqual(sentOf({ ...server(2), heldTo: null }),
                         { address: '192.0.2.1', port: 53, transport: 'UDP', queryTimeoutSeconds: 2, pinsAsShown: {} });

        assert.deepEqual(sentOf(server(2)),
                         { address: '192.0.2.1', port: 53, transport: 'UDP', queryTimeoutSeconds: 2 },
                         'the node has nothing of a server added on the page');

    });

    it('is what the DNS page saves - and compares without what it showed, which is never a change', () => {

        // Asked of the page's source, as Node has no browser to open it in.
        const page = readFileSync(new URL('./dns.ts', import.meta.url), 'utf-8');

        assert.match(page, /servers:\s+servers\.filter\(.*\)\.map\(sentOf\),/,
                     'the DNS page sends its name servers as it has them, pins on UDP and all, or without what it showed');

        assert.match(page, /JSON\.stringify\(servers\.map\(entryOf\)\)/,
                     'the DNS page says whether its name servers were changed from what it would not send');

    });

});


describe('what the DNS page does with what a name server is held to', () => {

    // Asked of the page's source, as Node has no browser to open it in, and
    // the views it draws with cannot be loaded here.
    const page = readFileSync(new URL('./dns.ts', import.meta.url), 'utf-8');

    it('takes it from the server\'s dialog into the list on screen, which Save sends', () => {

        assert.match(page, /const held = withPins\(server, pins\.draft\);[\s\S]{0,280}servers\[index\] = held;/,
                     'the DNS page does not take a server\'s pins from its dialog into the list');

    });

    it('says of a server asked over a transport that shows no certificate that it lets go of its pins once saved', () => {

        assert.match(page, /: !overOCPP && saysAnything\(pinsIn\(server\)\)/,
                     'the DNS page lets a server go of its pins without saying so first');

    });

});


describe('the client certificate a name server is shown', () => {

    const id  = '0123456789abcdef';
    const now = 'fedcba9876543210';

    /** A name server over TLS as the node shows it, shown a client certificate. */
    const shown = (more: Partial<DNSServer> = {}): DNSServer =>
        ({ id: 'above', address: '192.0.2.1', port: 853, transport: 'TLS', queryTimeoutSeconds: null, certificateId: id, heldTo: null, ...more });

    const sent = (more: object = {}) =>
        ({ id: 'above', address: '192.0.2.1', port: 853, transport: 'TLS', queryTimeoutSeconds: null, pinsAsShown: {}, ...more });

    it('is taken over TLS, and over nothing else, which the node would refuse', () => {

        assert.deepEqual([ 'TLS', 'UDP', 'TCP', 'HTTPS', 'HTTPS_JSON', 'SSH', 'OCPP' ].filter(transport => takesClientCertificate({ transport })), [ 'TLS' ]);

        assert.equal('certificateId' in sentOf({ ...onThePage(shown()), transport: 'UDP', port: 53 }), false);

    });

    it('is not sent where it was not chosen on the page, so that one renewed while the page was open is not taken back', () => {

        assert.deepEqual(sentOf(onThePage(shown())), sent());

        // And none is not said either, where it was shown none: somebody else may have chosen one meanwhile.
        assert.deepEqual(sentOf(onThePage(shown({ certificateId: undefined }))), sent());

    });

    it('is sent where it was chosen, and null where it was taken away', () => {

        assert.deepEqual(sentOf({ ...onThePage(shown()), certificateId: now  }), sent({ certificateId: now }));
        assert.deepEqual(sentOf({ ...onThePage(shown()), certificateId: null }), sent({ certificateId: null }));

    });

    it('goes along with a server that got another address or port, of which the node has nothing to keep', () => {

        assert.deepEqual(sentOf({ ...onThePage(shown()), port: 8853 }),             sent({ port: 8853, certificateId: id }));
        assert.deepEqual(sentOf({ ...onThePage(shown()), address: '192.0.2.2' }),   sent({ address: '192.0.2.2', certificateId: id }));

    });

    it('is said to be none for a server added on the page, as the node may have had one at that address', () => {

        assert.deepEqual(sentOf({ address: '192.0.2.1', port: 853, transport: 'TLS', queryTimeoutSeconds: null }),
                         { address: '192.0.2.1', port: 853, transport: 'TLS', queryTimeoutSeconds: null, certificateId: null });

    });

    it('is a change to the list, once another is chosen', () => {

        assert.notDeepEqual(entryOf({ ...shown(), certificateId: now }), entryOf(shown()));
        assert.deepEqual   (entryOf(shown({ certificateId: null })),     entryOf(shown({ certificateId: undefined })));

    });

});


describe('a name server over an OCPP connection', () => {

    /** As the node shows one: the connection, and no address and no port. */
    const overOCPP = (): DNSServer =>
        ({ id: 'up', transport: 'OCPP', ocpp: { connection: 'CentralSystem' }, queryTimeoutSeconds: null,
           ocppStatus: 'Accepted', ocppConnection: 'csms1' } as unknown as DNSServer);

    it('is kept on the page with an empty address, for a row switched to another transport', () => {

        const kept = onThePage(overOCPP());

        assert.equal(kept.address, '');
        assert.equal(kept.port,    53);
        assert.equal(isOverOCPP(kept), true);
        assert.equal(isListed(kept),   true, 'it is sent, address or not');
        assert.equal(isListed({ address: ' ', port: 53, transport: 'UDP', queryTimeoutSeconds: null }), false);

    });

    it('goes back with its connection and without an address, a port or what the node only said about it', () => {

        // The node refuses an address or a port beside "ocpp": "does not
        // apply to a name server asked over OCPP".
        assert.deepEqual(sentOf(onThePage(overOCPP())),
                         { id: 'up', transport: 'OCPP', ocpp: { connection: 'CentralSystem' }, queryTimeoutSeconds: null });

        assert.deepEqual(entryOf({ ...onThePage(overOCPP()), ocpp: { connection: 'lc1', timeoutSeconds: 5 } }),
                         { id: 'up', transport: 'OCPP', ocpp: { connection: 'lc1', timeoutSeconds: 5 }, queryTimeoutSeconds: null });

    });

    it('shows no certificate of its own: the connection is held to what it is held to', () => {

        assert.equal(isEncrypted('OCPP'), false);

    });

});

describe('a name server over SSH', () => {

    it('is sent back with how it takes the SSHFP records of its name, and without the host keys adopted from them, which the node keeps', () => {

        const adopted = 'SHA256:' + 'F'.repeat(43);

        assert.deepEqual(entryOf({ address: 'ns.example', port: 22, transport: 'SSH', queryTimeoutSeconds: null,
                                   ssh: { sshfp: 'resolver', sshfpUpdates: 'followAndReport', sshfpHostKeyPins: [ adopted ] } }),
                         { address: 'ns.example', port: 22, transport: 'SSH', queryTimeoutSeconds: null,
                           ssh: { sshfp: 'resolver', sshfpUpdates: 'followAndReport' } });

    });

});
