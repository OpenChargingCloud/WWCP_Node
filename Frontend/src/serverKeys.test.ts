/**
 * The server keys on the "Server identities" page, drawn in a document of
 * happy-dom against a node that is a stand-in for fetch: keys made beside each
 * other, with a start and an end or without (Achim, 2026-12-07), the key pins
 * the clients are to have, a key's start and end written, a refusal said -
 * and nothing to press for whoever may only read.
 */

import '../test/dom.ts';
import type { Asked } from '../test/node.ts';

import { strict as assert }  from 'node:assert';
import { describe, it }      from 'node:test';

import type { CertificateStore, ListenerServerKeys, ServerKey } from './api/client.ts';

document.head.innerHTML = '<meta name="node-name" content="gateway">';

const { asked, open, refused, until } = await import('../test/node.ts');

const { serverIdentitiesPage }                    = await import('./pages/certificates.ts');
const { groupedKeyPin, shownText, windowText }    = await import('./serverKeys.ts');
const { momentOfInput }                           = await import('./ui.ts');


const pinA = 'a1'.repeat(32);
const pinB = 'b2'.repeat(32);

const aKey = (KeyPin: string, State: ServerKey['state'], ValidFrom: string | null = null, ValidUntil: string | null = null): ServerKey => ({
    id:          KeyPin.slice(0, 16),
    keyPin:      KeyPin,
    keyPinCurl:  'sha256//' + KeyPin.slice(0, 8),
    algorithm:   'ecdsa-p256',
    createdAt:   '2026-11-18T10:00:00Z',
    state:       State,
    validFrom:   ValidFrom,
    validUntil:  ValidUntil,
    start:       ValidFrom ?? '2026-11-18T10:00:00Z',
    noStartYet:  false,
    carrier:     null,
    issued:      []
});

const listenerOf = (Keys: ServerKey[]): ListenerServerKeys => ({
    listener:          'ocpp',
    keepsServingLast:  true,
    presented:         Keys.find(key => key.state === 'presented')?.keyPin ?? null,
    pastTheirEnd:      false,
    keyPins:           Keys.filter(key => key.state !== 'ended').map(key => key.keyPin),
    current:           Keys.find(key => key.state === 'presented')?.keyPin ?? null,
    next:              Keys.find(key => key.state === 'ahead')?.keyPin ?? null,
    shown:             { id: 'c'.repeat(16), label: 'Key pin carrier a1a1a1a1', presentedAs: 'carrier', keptOn: false },
    keys:              Keys
});

const aStore = (): CertificateStore => ({
    directory:     'certs',
    trustAnchors:  [],
    credentials:   [ 'tlsServerIdentity' ],
    recognised:    [],
    kinds:         { tlsServerIdentity: { description: 'TLS server identities', withArticle: 'a TLS server identity', group: 'credential', page: 'serverIdentities', usages: [ 'web' ], needsPrivateKey: true } },
    usages:        [],
    certificates:  { tlsServerIdentity: [] }
} as unknown as CertificateStore);


describe('what the server keys say', () => {

    it('reads a key pin out in groups of eight', () => {
        assert.equal(groupedKeyPin('0123456789abcdef0123456789abcdef'), '01234567 89abcdef 01234567 89abcdef');
    });

    it('says what a listener shows: nothing, a carrier, one kept on, or one past its end', () => {
        const keys: ListenerServerKeys = { ...listenerOf([]), shown: null };
        assert.match(shownText(keys), /refused/);
        assert.match(shownText({ ...keys, shown: { id: 'x', label: 'Key pin carrier x', presentedAs: 'carrier',     keptOn: false } }), /carrier of the key it presents/);
        assert.match(shownText({ ...keys, shown: { id: 'y', label: 'gw.example.org',    presentedAs: 'certificate', keptOn: true  } }), /not valid/);
        assert.match(shownText({ ...keys, pastTheirEnd: true, shown: { id: 'x', label: 'Key pin carrier x', presentedAs: 'carrier', keptOn: false } }), /no key is valid/);
    });

    it('says from when until when a key is valid', () => {
        assert.match(windowText(aKey(pinA, 'presented')),                                       /when it was made, no end/);
        assert.match(windowText(aKey(pinA, 'ahead', '2027-01-01T00:00:00Z', '2028-01-01T00:00:00Z')), /^from .*, until /);
        assert.match(windowText({ ...aKey(pinA, 'ahead', '9999-12-31T23:59:59Z'), noStartYet: true }), /^no start yet/);
    });

});


describe('the server keys on the "Server identities" page', () => {

    /** What the stand-in holds of the listener "ocpp". */
    let ocpp: ListenerServerKeys | null = null;

    function node({ method, path, body }: Asked): unknown {

        if (method === 'GET' && path === '/certificates')
            return aStore();

        if (method === 'GET' && path === '/certificates/serverKeys')
            return { listeners: ocpp === null ? [] : [ ocpp ] };

        if (method === 'POST' && path === '/certificates/serverKeys/ocpp') {
            const { validFrom, validUntil } = body as { validFrom: string | null; validUntil: string | null };
            const made = validFrom === null
                             ? aKey(pinA, 'presented', null, validUntil)
                             : aKey(pinB, 'ahead',     validFrom, validUntil);
            ocpp = listenerOf([ made, ...(ocpp?.keys ?? []) ]);
            return { key: made, serverKeys: ocpp };
        }

        if (method === 'PATCH' && path === `/certificates/serverKeys/ocpp/${pinB}`) {
            const { validFrom, validUntil } = body as { validFrom: string | null; validUntil: string | null };
            ocpp = listenerOf(ocpp!.keys.map(key => key.keyPin === pinB ? { ...key, validFrom, validUntil } : key));
            return { key: ocpp.keys.find(key => key.keyPin === pinB), serverKeys: ocpp };
        }

        if (method === 'PATCH' && path === `/certificates/serverKeys/ocpp/${pinA}`)
            return refused(409, "With that window the listener 'ocpp' would have no key valid now, and every client would be refused.");

        return undefined;

    }

    const opened = (permissions: string[], listeners: string[] = [ 'ocpp' ]) =>
        open(serverIdentitiesPage({ serverKeyListeners: listeners, usageNames: { ocpp: 'the station port' } }),
             '/configuration/server-identities', permissions, node,
             root => root.querySelector('#kinds') !== null || root.querySelector('.error-box') !== null);

    const card = (root: HTMLElement) => root.querySelector<HTMLElement>('[data-server-keys="ocpp"]');

    const type = (input: HTMLInputElement | null, value: string) => {
        assert.ok(input !== null, 'an input is missing');
        input.value = value;
        input.dispatchEvent(new Event('input'));
    };

    it('makes keys beside each other, with a start or without, and writes a key\'s start and end', async () => {

        ocpp = null;

        const root = await opened([ 'certificates:read', 'certificates:edit' ]);

        assert.ok(card(root) !== null, 'the listener the kind offers has no card');
        assert.match(card(root)!.querySelector('h2')!.textContent!, /the station port/);

        card(root)!.querySelector<HTMLButtonElement>('[data-make-server-key]')!.click();
        await until(() => card(root)?.querySelector('[data-presented-pin]') !== null, 'the key that was made is not shown');

        assert.equal(card(root)!.querySelector('[data-presented-pin]')!.textContent, groupedKeyPin(pinA));
        assert.match(card(root)!.querySelector('[data-shown]')!.textContent!, /carrier/);

        type(card(root)!.querySelector<HTMLInputElement>('[data-new-valid-from]'),  '2027-01-01T10:00');
        type(card(root)!.querySelector<HTMLInputElement>('[data-new-valid-until]'), '2028-01-01T10:00');

        card(root)!.querySelector<HTMLButtonElement>('[data-make-server-key]')!.click();
        await until(() => card(root)?.querySelectorAll('[data-server-key]').length === 2, 'the key with a start is not shown');

        const from  = momentOfInput('2027-01-01T10:00')!.toISOString();
        const until_ = momentOfInput('2028-01-01T10:00')!.toISOString();

        assert.deepEqual(asked.filter(one => one.method === 'POST').map(one => one.body),
                         [ { validFrom: null, validUntil: null }, { validFrom: from, validUntil: until_ } ]);

        assert.equal(card(root)!.querySelector('[data-presented-pin]')!.textContent, groupedKeyPin(pinA), 'a key with a start ahead took over');
        assert.equal(card(root)!.querySelectorAll('[data-key-pins] code').length, 2, 'the new key pin is not among those for the clients');
        assert.equal(card(root)!.querySelector(`[data-server-key="${pinB.slice(0, 16)}"]`)?.getAttribute('data-state'), 'ahead');

        const rowB = () => card(root)!.querySelector<HTMLElement>(`[data-server-key="${pinB.slice(0, 16)}"]`)!;

        type(rowB().querySelector<HTMLInputElement>('[data-valid-until]'), '');
        rowB().querySelector<HTMLButtonElement>('[data-save-window]')!.click();
        await until(() => /were written/.test(card(root)?.querySelector('[data-server-keys-note]')?.textContent ?? ''), 'the window was not written');

        assert.deepEqual(asked.find(one => one.method === 'PATCH')!.body, { validFrom: from, validUntil: null });

        const rowA = card(root)!.querySelector<HTMLElement>(`[data-server-key="${pinA.slice(0, 16)}"]`)!;

        type(rowA.querySelector<HTMLInputElement>('[data-valid-until]'), '2026-11-18T10:00');
        rowA.querySelector<HTMLButtonElement>('[data-save-window]')!.click();
        await until(() => (card(root)?.querySelector('[data-server-keys-error]')?.textContent ?? '').length > 0, 'the refusal is not said');

        assert.match(card(root)!.querySelector('[data-server-keys-error]')!.textContent!, /no key valid now/);

    });

    it('lets whoever may only read see the key pins and press nothing', async () => {

        ocpp = listenerOf([ aKey(pinB, 'ahead', '2027-01-01T00:00:00Z'), aKey(pinA, 'presented') ]);

        const root   = await opened([ 'certificates:read' ]);
        const button = card(root)!.querySelector<HTMLButtonElement>('[data-make-server-key]')!;

        assert.equal(card(root)!.querySelector('[data-presented-pin]')!.textContent, groupedKeyPin(pinA));
        assert.equal(card(root)!.querySelectorAll('[data-key-pins] code').length, 2);
        assert.ok(button.disabled, 'a reader may make a key');
        assert.equal(card(root)!.querySelectorAll('[data-save-window]').length, 0, 'a reader is offered to write a start or an end');

    });

    it('shows no card where no listener has a key and the kind offers none', async () => {

        ocpp = null;

        const root = await opened([ 'certificates:read', 'certificates:edit' ], []);

        assert.equal(card(root), null);
        assert.match(root.querySelector('#kinds')!.textContent!, /TLS server identities|keeps nothing/);

    });

});
