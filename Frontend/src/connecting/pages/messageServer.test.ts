/**
 * The page of a message server drawn, in a document of happy-dom, against a
 * stand-in node: the WebSocket server of OCPI a roaming hub's partners connect
 * to, as it is and who is connected - and nobody, where nobody connected yet.
 * Which server, and what signs in at it, is what the kind says by
 * setLoginServer().
 */

import { open, type Asked } from '../../../test/loginServer.ts';

import { strict as assert }  from 'node:assert';
import { describe, it }      from 'node:test';

import { setLoginServer } from '../settings.ts';

const { messageServerPage } = await import('./messageServer.ts');


setLoginServer({
    root:        '/configuration/ocpi-server',
    page:        '/configuration/ocpi-server',
    loginsPage:  '/configuration/ocpi-server/logins',
    trustPage:   '/configuration/ocpi-server/trust',
    login:       'roaming partner',
    logins:      'roaming partners',
    protocol:    'OCPI'
});


function server(connected: string[], running = true): Record<string, unknown> {
    return {
        protocol:       'OCPI',
        versions:       [ '2.2.1', '2.3.0' ],
        sshSubsystem:   'ocpi@open.charging.cloud',
        section:        'webSocketServer',
        configuration:  { enabled: true, port: 2357, clientAuthentication: [ 'httpAuthOverTLS', 'tlsClientCertificate' ], ssh: { enabled: true } },
        state:          { running, tls: true, ssh: running, sshPort: 22 },
        connected
    };
}

function answering(Server: Record<string, unknown>) {
    return (asked: Asked) => asked.path === '/configuration/ocpi-server' ? Server : undefined;
}


describe('the page of a message server', () => {

    it('says the server is listening, over which subsystem, and who is connected', async () => {

        await open(messageServerPage, '/configuration/ocpi-server', [ 'partners:read' ],
                   answering(server([ 'cpo-01', 'emsp-02' ])), root => root.querySelector('#message-server-connected') !== null);

        assert.match(document.querySelector('#message-server-protocol')?.textContent  ?? '', /OCPI 2\.2\.1, 2\.3\.0/);
        assert.match(document.querySelector('#message-server-websocket')?.textContent ?? '', /listening on port 2357, over TLS/);
        assert.match(document.querySelector('#message-server-ssh')?.textContent       ?? '', /served on port 22, as the subsystem ocpi@open\.charging\.cloud/);

        const connected = [ ...document.querySelectorAll('#message-server-connected li') ].map(item => item.textContent?.trim());

        assert.deepEqual(connected, [ 'cpo-01', 'emsp-02' ]);

    });

    it('says so, in the words of the kind, where the server does not listen and nobody is connected', async () => {

        await open(messageServerPage, '/configuration/ocpi-server', [ 'partners:read' ],
                   answering(server([], false)), root => root.querySelector('#message-server-connected') !== null);

        assert.match(document.querySelector('#message-server-websocket')?.textContent ?? '', /switched on, not listening/);
        assert.match(document.querySelector('#message-server-ssh')?.textContent       ?? '', /not served/);
        assert.match(document.querySelector('#message-server-connected')?.textContent ?? '', /No roaming partner is connected/);
        assert.match(document.body.textContent ?? '',                                       /Roaming partners that connect/);
        assert.match(document.body.textContent ?? '',                                       /webSocketServer/);

    });

});
