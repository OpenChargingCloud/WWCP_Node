/**
 * The page of a message server drawn, in a document of happy-dom, against a
 * stand-in node: the WebSocket server of OCPI a roaming hub's partners connect
 * to - as it is and who is connected, changed card by card, what waits for the
 * next start said, a refusal said and the page as the node has it again, and
 * of a server hosted on the port of another only its versions. Which server,
 * and what signs in at it, is what the kind says by setLoginServer() - or, for
 * a server a node has beside it, what it gives messageServerPageOf().
 */

import { asked, change, field, open, refused, submit, until, type Asked } from '../../../test/loginServer.ts';

import { strict as assert }  from 'node:assert';
import { describe, it }      from 'node:test';

import { loginServer, setLoginServer, setStationsResource } from '../settings.ts';

const { messageServerPage, messageServerPageOf, extendMessageServerPage } = await import('./messageServer.ts');
const { html }                                       = await import('../../view.ts');


setStationsResource('partners');

setLoginServer({
    root:              '/configuration/ocpi-server',
    page:              '/configuration/ocpi-server',
    loginsPage:        '/configuration/ocpi-server/logins',
    trustPage:         '/configuration/ocpi-server/trust',
    login:             'roaming partner',
    logins:            'roaming partners',
    protocol:          'OCPI',
    securityProfiles:  false
});


function server(connected: string[], running = true, more: Record<string, unknown> = {}): Record<string, unknown> {
    return {
        protocol:                    'OCPI',
        versions:                    [ '2.2.1', '2.3.0' ],
        sshSubsystem:                'ocpi@open.charging.cloud',
        section:                     'webSocketServer',
        listener:                    'ocpi',
        enabled:                     true,
        address:                     null,
        port:                        2357,
        clientAuthentication:        [ 'httpAuthOverTLS', 'tlsClientCertificate' ],
        subprotocols:                [ 'ocpi2.2.1', 'ocpi2.3.0' ],
        reachableAs:                 [ 'hub.example.org' ],
        minTLSVersion:               '1.2',
        checkCertificateRevocation:  false,
        maxConnections:              null,
        pingEverySeconds:            null,
        http3:                       false,
        ssh:                         { enabled: true, subprotocols: null, maxMessageSize: 65536, subsystem: 'ocpi@open.charging.cloud',
                                       state: { served: running, sshServer: true, port: 22, hostKey: 'ssh-ed25519 SHA256:abc' } },
        logging:                     { connections: true, authentication: true, messages: false, payloads: false, payloadsUntil: null, payloadsNow: false, pings: false },
        state:                       { running, tls: true, url: 'wss://hub.example.org:2357', connections: connected.length, webSocketLogins: 2,
                                       trustedChains: 1, hasCertificate: true, ssh: running, sshPort: 22, waitingForARestart: [] },
        limits:                      { subprotocols: [ 'ocpi2.2.1', 'ocpi2.3.0' ], clientAuthentication: [ 'httpAuthWithoutTLS', 'httpAuthOverTLS', 'tlsClientCertificate' ],
                                       tlsVersions: [ '1.2', '1.3' ], maxConnections: 10000, maxReachableAs: 32, suggestedPayloadWindowSeconds: 3600 },
        connected,
        file:                        'C:\\hub\\roaminghub.json',
        ...more
    };
}

const logins = { enabled: 2, logins: [ {}, {}, {} ], groups: [ {} ] };

/** A node that answers GET with the given server, PUT with what it is given laid over it - or with the given refusal. */
function answering(Server: Record<string, unknown>, Put?: (asked: Asked) => unknown) {
    return (asked: Asked) =>
        asked.path === '/configuration/ocpi-server/logins'
            ? logins
            : asked.path === '/configuration/ocpi-server'
                  ? asked.method === 'PUT'
                        ? (Put?.(asked) ?? { ...Server, ...(asked.body as object) })
                        : Server
                  : undefined;
}

const drawn = (root: HTMLElement) => root.querySelector('#message-server-connected') !== null;


describe('the page of a message server', () => {

    it('says the server is listening, over which subsystem, and who is connected', async () => {

        await open(messageServerPage, '/configuration/ocpi-server', [ 'partners:read' ], answering(server([ 'cpo-01', 'emsp-02' ])), drawn);

        assert.match(document.querySelector('#message-server-protocol')?.textContent  ?? '', /OCPI 2\.2\.1, 2\.3\.0/);
        assert.match(document.querySelector('#message-server-websocket')?.textContent ?? '', /listening on port 2357, over TLS/);
        assert.match(document.querySelector('#message-server-ssh')?.textContent       ?? '', /served on port 22, as the subsystem ocpi@open\.charging\.cloud/);
        assert.match(document.querySelector('#message-server-url')?.textContent       ?? '', /wss:\/\/hub\.example\.org:2357/);

        const connected = [ ...document.querySelectorAll('#message-server-connected li') ].map(item => item.textContent?.trim());

        assert.deepEqual(connected, [ 'cpo-01', 'emsp-02' ]);

    });

    it('says so, in the words of the kind, where the server does not listen and nobody is connected', async () => {

        await open(messageServerPage, '/configuration/ocpi-server', [ 'partners:read' ], answering(server([], false)), drawn);

        assert.match(document.querySelector('#message-server-websocket')?.textContent ?? '', /switched on, not listening/);
        assert.match(document.querySelector('#message-server-ssh')?.textContent       ?? '', /not served/);
        assert.match(document.querySelector('#message-server-connected')?.textContent ?? '', /No roaming partner is connected/);
        assert.match(document.body.textContent ?? '',                                       /Roaming partners that connect/);
        assert.match(document.body.textContent ?? '',                                       /webSocketServer/);

    });

    it('may be looked at, and not changed, without the right to change it', async () => {

        const root = await open(messageServerPage, '/configuration/ocpi-server', [ 'partners:read' ], answering(server([])), drawn);

        assert.equal(root.querySelector<HTMLInputElement>('#enabled')?.disabled, true);
        assert.equal(field(root, '#socket-form', 'port').disabled,               true);
        assert.match(root.textContent ?? '',                                     /change it/);

    });

    it('saves what a card says, and nothing else, and says what waits for the next start', async () => {

        const root = await open(messageServerPage, '/configuration/ocpi-server', [ 'partners:read', 'partners:edit' ],
                                answering(server([]), asked => ({ ...server([]), ...(asked.body as object),
                                                                  state: { ...(server([]).state as object), waitingForARestart: [ 'port' ] } })),
                                drawn);

        field(root, '#socket-form', 'port').value = '4712';
        change(field(root, '#socket-form', 'subprotocol'), false);

        submit(root, '#socket-form');

        await until(() => root.querySelector('#message-server-waiting') !== null, 'what waits for the next start is not said');

        const put = asked.find(one => one.method === 'PUT');

        assert.deepEqual(put?.body, { port: 4712, subprotocols: [ 'ocpi2.3.0' ], minTLSVersion: '1.2' });
        assert.match(root.querySelector('#message-server-waiting')?.textContent ?? '', /waiting for the next start:\s*port/);

    });

    it('switches the server off by its switch, at once', async () => {

        const root = await open(messageServerPage, '/configuration/ocpi-server', [ 'partners:edit' ], answering(server([])), drawn);

        change(root.querySelector<HTMLInputElement>('#enabled')!, false);

        await until(() => asked.some(one => one.method === 'PUT'), 'the switch did not save');

        assert.deepEqual(asked.find(one => one.method === 'PUT')?.body, { enabled: false });

    });

    it('says why a change was refused, and what the node has again', async () => {

        const root = await open(messageServerPage, '/configuration/ocpi-server', [ 'partners:edit' ],
                                answering(server([]), () => refused(400, 'Every way in that is left needs TLS, and OCPI has no server certificate yet.')),
                                drawn);

        change(field(root, '#profiles-form', 'authentication'), true);
        submit(root, '#profiles-form');

        await until(() => (root.querySelector('#profiles-error')?.textContent ?? '') !== '', 'the refusal is not said');

        assert.match(root.querySelector('#profiles-error')?.textContent ?? '', /needs TLS/);
        assert.ok(asked.filter(one => one.method === 'GET' && one.path === '/configuration/ocpi-server').length >= 2, 'the page was not loaded again');

    });

    it('speaks of OCPP\'s security profiles only for a server that says it has them', async () => {

        const root = await open(messageServerPage, '/configuration/ocpi-server', [ 'partners:read' ], answering(server([])), drawn);

        assert.doesNotMatch(root.querySelector('#profiles-form')?.textContent ?? '', /security profile/);

        setLoginServer({ securityProfiles: true });

        try {
            const again = await open(messageServerPage, '/configuration/ocpi-server', [ 'partners:read' ], answering(server([])), drawn);
            assert.match(again.querySelector('#profiles-form')?.textContent ?? '', /security profile 3/);
        }
        finally {
            setLoginServer({ securityProfiles: false });
        }

    });

    it('changes of a server hosted on the port of another only the versions it offers', async () => {

        const root = await open(messageServerPage, '/configuration/ocpi-server', [ 'partners:edit' ],
                                answering(server([], true, { hostedOn: 'OCPP' })), drawn);

        assert.match(root.querySelector('#message-server-hosted')?.textContent ?? '', /served on the port of\s*OCPP/);
        assert.equal(root.querySelector('#enabled'),        null, 'the host\'s switch is drawn on the page of a hosted server');
        assert.equal(root.querySelector('#profiles-form'),  null, 'the host\'s ways in are drawn on the page of a hosted server');
        assert.equal(root.querySelector('#socket-form [name="port"]'), null);

        change(field(root, '#socket-form', 'subprotocol'), false);
        submit(root, '#socket-form');

        await until(() => asked.some(one => one.method === 'PUT'), 'the versions were not saved');

        assert.deepEqual(asked.find(one => one.method === 'PUT')?.body, { subprotocols: [ 'ocpi2.3.0' ] });

    });

    it('draws what the protocol adds, and saves what it says through the page', async () => {

        extendMessageServerPage({
            cards: (Server, Context) => [
                html`<section class="card" id="extra"><button id="extra-save" @click=${() => void Context.save({ deviceModel: true }, 'extra', null)}>${Server.protocol}</button></section>`
            ]
        });

        try {

            const root = await open(messageServerPage, '/configuration/ocpi-server', [ 'partners:edit' ], answering(server([])), drawn);

            assert.match(root.querySelector('#extra')?.textContent ?? '', /OCPI/);

            root.querySelector<HTMLButtonElement>('#extra-save')!.click();

            await until(() => asked.some(one => one.method === 'PUT'), 'what the protocol added did not save');

            assert.deepEqual(asked.find(one => one.method === 'PUT')?.body, { deviceModel: true });

        }
        finally {
            extendMessageServerPage({});
        }

    });

    it('is the page of another server where it is given one, its logins asked of its host', async () => {

        // The OCPI server of a CSMS, hosted on the port of its charging stations.
        const page = messageServerPageOf(() => ({ ...loginServer(),
                                                  root:        '/configuration/emsp-server',
                                                  page:        '/configuration/emsp-server',
                                                  loginsRoot:  '/configuration/ocpp-server',
                                                  login:       'EMSP',
                                                  logins:      'EMSPs' }));

        const node = (one: Asked) =>
            one.path === '/configuration/ocpp-server/logins'
                ? logins
                : one.path === '/configuration/emsp-server'
                      ? one.method === 'PUT' ? { ...server([]), ...(one.body as object) } : server([])
                      : undefined;

        const root = await open(page, '/configuration/emsp-server', [ 'partners:read', 'partners:edit' ], node, drawn);

        assert.match(document.body.textContent ?? '',                                        /EMSPs that connect/);
        assert.match(root.querySelector('#message-server-logins')?.textContent ?? '',        /2 of 3 EMSP\(s\) could sign in/);
        assert.ok(asked.some(one => one.path === '/configuration/ocpp-server/logins'),        'the logins were not asked of the host');
        assert.ok(!asked.some(one => one.path.startsWith('/configuration/ocpi-server')),      'the server of loginServer() was asked');

        change(field(root, '#socket-form', 'subprotocol'), false);
        submit(root, '#socket-form');

        await until(() => asked.some(one => one.method === 'PUT'), 'the versions were not saved');

        assert.equal(asked.find(one => one.method === 'PUT')?.path, '/configuration/emsp-server');

    });

    it('asks the rights of the resource the server names, where it names one', async () => {

        const page = messageServerPageOf(() => ({ ...loginServer(), resource: 'roaming' }));

        const changes = await open(page, '/configuration/ocpi-server', [ 'roaming:edit' ], answering(server([])), drawn);
        assert.equal(field(changes, '#socket-form', 'port').disabled, false, 'roaming:edit may not change the server');

        const looks   = await open(page, '/configuration/ocpi-server', [ 'roaming:read', 'partners:edit' ], answering(server([])), drawn);
        assert.equal(field(looks,   '#socket-form', 'port').disabled, true,  'partners:edit may change a server of roaming');

    });

    it('says so where the logins are not told it, and draws the rest', async () => {

        const node = (one: Asked) =>
            one.path === '/configuration/ocpi-server/logins'
                ? refused(403, 'Not allowed.')
                : answering(server([ 'cpo-01' ]))(one);

        const root = await open(messageServerPage, '/configuration/ocpi-server', [ 'partners:read' ], node, drawn);

        assert.match(root.querySelector('#message-server-logins-unknown')?.textContent ?? '', /How many roaming partners could sign in/);
        assert.equal(root.querySelector('#message-server-logins'),                         null);
        assert.deepEqual([ ...root.querySelectorAll('#message-server-connected li') ].map(item => item.textContent?.trim()), [ 'cpo-01' ]);

    });

});
