/**
 * The DNS page drawn, in a document of happy-dom, against a node that is a
 * stand-in for fetch: what somebody typed and has not saved is still there
 * after something else on the page was saved, and what was saved shows what
 * the node took.
 */

import { open, refused, said, until, type Asked } from '../../test/node.ts';
import { chromeTakesTheFocus }           from '../../test/dom.ts';

import { strict as assert }  from 'node:assert';
import { describe, it }      from 'node:test';

import type { DNSConfiguration, DNSPushInventory, DNSUpdate } from '../api/client.ts';

const { dnsPage } = await import('./dns.ts');


/** What the stand-in node has, and what it was told. */
let held: DNSConfiguration;
const told: DNSUpdate[] = [];

/** What the stand-in node holds at its name servers, where it says; nothing known - 404 - where not. */
let inventory: DNSPushInventory | undefined;

/** Why the stand-in node would not go back to the servers it was started with, where it would not. */
let refusing: string | null = null;

/** The servers the stand-in node was started with. */
const startedWith = (): DNSConfiguration['servers'] =>
    [ { address: '10.0.0.53', port: 53, transport: 'UDP', queryTimeoutSeconds: null } ] as DNSConfiguration['servers'];

function aConfiguration(): DNSConfiguration {
    return {
        enabled:   true,
        servers:   [ { address: '192.0.2.53', port: 53, transport: 'UDP', queryTimeoutSeconds: null } ],
        serversFrom:  'file',
        settings:  { useCache: true, dnssecOK: false, followCNAMEs: true, recursionDesired: null,
                     queryTimeoutSeconds: 2, maxCNAMEFollows: 8, maxRetries: 2, encryptedOnly: false },
        fixed:     { cacheSize: 1000 },
        limits:    { maxServers: 4, maxQueryTimeout: 30, transports: [ 'UDP', 'TCP', 'TLS', 'HTTPS' ], recordTypes: [ 'A', 'AAAA' ] },
        file:      'dns.json'
    } as unknown as DNSConfiguration;
}

/** How the stand-in node answers. */
function node({ method, path, body }: Asked): unknown {

    if (path === '/configuration/dns' && method === 'PUT') {
        const update = body as DNSUpdate;
        told.push(update);
        if (update.servers === null && refusing !== null)
            return refused(400, refusing);
        // A node takes what it takes: no more than five retries.
        if (update.maxRetries !== undefined)
            update.maxRetries = Math.min(update.maxRetries, 5);
        if (update.dnssec !== undefined && held.dnssec !== undefined)
            held = { ...held, dnssec: { ...held.dnssec, ...update.dnssec }, dnssecStatus: (update.dnssec.validateZones ?? held.dnssec.validateZones).length > 0 ? 'NoTime' : 'Off' };
        if (update.tls !== undefined && held.tlsStatus !== undefined)
            held = { ...held, tls: { ...held.tls, ...update.tls },
                              tlsStatus: { ...held.tlsStatus, ...update.tls, served: update.tls.enabled ?? held.tlsStatus.enabled } };
        if (update.multicast !== undefined && held.multicast !== undefined)
            held = { ...held, multicast: { ...held.multicast, ...update.multicast,
                                           responder: { ...held.multicast.responder, ...(update.multicast.responder ?? {}),
                                                        name: `${update.multicast.responder?.hostName ?? held.multicast.responder.hostName}.local` } } };

        held = { ...held, ...(update.enabled !== undefined ? { enabled: update.enabled } : {}),
                          ...(update.servers === null      ? { servers: startedWith(), serversFrom: 'start' as const } :
                              update.servers !== undefined ? { servers: update.servers as DNSConfiguration['servers'], serversFrom: 'file' as const } : {}),
                          settings: { ...held.settings,
                                      ...Object.fromEntries(Object.entries(update).filter(([ key ]) => key in held.settings)) } };
    }

    if (path === '/configuration/dns')
        return held;

    if (path === '/configuration/dns/subscriptions' && method === 'GET')
        return inventory;

    return undefined;

}

const wait = (ms = 0) => new Promise(resolve => setTimeout(resolve, ms));

/**
 * The DNS page, drawn and loaded, for somebody who may change and test it.
 *
 * @param given  what to change about the configuration the node has first.
 */
async function opened(given?: (configuration: DNSConfiguration) => void): Promise<HTMLElement> {

    held        = aConfiguration();
    told.length = 0;
    refusing    = null;
    inventory   = undefined;

    given?.(held);

    return open(dnsPage, '/configuration/dns', [ 'dns:edit', 'dns:run' ], node, root => root.querySelector('#dns-form') !== null);

}

const field   = (root: HTMLElement, name: string) => root.querySelector<HTMLInputElement>(`#dns-form [name="${name}"]`)!;
const address = (root: HTMLElement) => root.querySelector<HTMLInputElement>('[data-field="address"]')!;


describe('the DNS page', () => {

    it('keeps what is typed into the settings and into the list when name resolution is switched off', async () => {

        const root = await opened();

        const retries = field(root, 'maxRetries');
        retries.value = '7';
        retries.dispatchEvent(new Event('input', { bubbles: true }));

        address(root).value = '198.51.100.1';
        address(root).dispatchEvent(new Event('input', { bubbles: true }));

        const enabled = root.querySelector<HTMLInputElement>('#enabled')!;
        enabled.checked = false;
        enabled.dispatchEvent(new Event('change', { bubbles: true }));

        await until(() => root.querySelector('label.switch span')?.textContent === 'switched off', 'the switch was not saved');

        assert.deepEqual(told, [ { enabled: false } ], 'the switch saves only itself');
        assert.equal(field(root, 'maxRetries').value, '7',            'what was typed into the settings is gone');
        assert.equal(address(root).value,             '198.51.100.1', 'what was typed into the list of servers is gone');

    });

    it('gives the focus back to the field typed into once name resolution is switched, as a browser takes it away', async () => {

        const root    = await opened();
        const retries = field(root, 'maxRetries');

        const browser = chromeTakesTheFocus(root);

        retries.value = '7';
        retries.focus();

        const enabled = root.querySelector<HTMLInputElement>('#enabled')!;
        enabled.checked = false;
        enabled.dispatchEvent(new Event('change', { bubbles: true }));

        await until(() => root.querySelector('label.switch span')?.textContent === 'switched off', 'the switch was not saved');
        browser.disconnect();

        // ok() and not equal(): a message of equal() would print the two
        // elements, and with them all of happy-dom's window.
        assert.ok(field(root, 'maxRetries') === retries,  'the field was made anew');
        assert.ok(document.activeElement === retries,     'the focus went, and was not given back');

    });

    it('keeps the field that has the focus, where it is, when a server is added above it', async () => {

        const root    = await opened();
        const retries = field(root, 'maxRetries');

        retries.value = '7';
        retries.focus();

        root.querySelector<HTMLButtonElement>('#add-server')!.click();
        await wait();

        assert.equal(root.querySelectorAll('[data-field="address"]').length, 2, 'no server was added');
        assert.ok(field(root, 'maxRetries') === retries, 'the field was made anew');
        assert.ok(document.activeElement === retries, 'the focus went');
        assert.equal(retries.value,             '7');

    });

    it('keeps what is typed into a row with its row, when a row above it is removed', async () => {

        const root = await opened();

        root.querySelector<HTMLButtonElement>('#add-server')!.click();
        await wait();

        const [ first, second ] = [ ...root.querySelectorAll<HTMLInputElement>('[data-field="address"]') ];
        first!.value = '198.51.100.1';
        first!.dispatchEvent(new Event('input', { bubbles: true }));
        second!.value = '203.0.113.9';
        second!.dispatchEvent(new Event('input', { bubbles: true }));

        root.querySelector<HTMLButtonElement>('[data-remove="0"]')!.click();
        await wait();

        const rows = root.querySelectorAll<HTMLInputElement>('[data-field="address"]');

        assert.equal(rows.length,     1);
        assert.equal(rows[0]!.value,  '203.0.113.9', 'what was typed into the second row went with the first');
        assert.ok(rows[0] === second, 'the second row was not kept, but the first given its values');

    });

    it('shows the settings as the node took them once they are saved, with nothing left to save', async () => {

        const root = await opened();

        const retries = field(root, 'maxRetries');
        retries.value = '7';
        retries.dispatchEvent(new Event('input', { bubbles: true }));

        // Sent as the browser sends it once the form is valid: happy-dom finds
        // 2 a step mismatch for min 0.1 and step 0.1, which a browser, which
        // counts the steps in decimals, does not - and then sends nothing.
        root.querySelector<HTMLFormElement>('#dns-form')!.dispatchEvent(new SubmitEvent('submit', { bubbles: true, cancelable: true }));

        await until(() => root.querySelector('#form-note')?.textContent === 'Saved, and in effect.', 'the settings were not saved');

        assert.equal(told.length, 1);
        assert.equal(told[0]!.maxRetries, 5, 'the stand-in node took five, not the seven typed');
        assert.equal(field(root, 'maxRetries').value,         '5', 'the field says what was typed, not what the node took');
        assert.equal(field(root, 'maxRetries').defaultValue,  '5', 'the field still counts as typed into, as if not saved');

    });


    it('shows a name server over SSH by what it is held to and its host certificate, keeps its SSH block, and edits it in a dialog', async () => {

        const pinA = 'SHA256:' + 'A'.repeat(43);
        const caC  = 'SHA256:' + 'C'.repeat(43);
        const caD  = 'SHA256:' + 'D'.repeat(43);
        const root = await opened(configuration => {
            configuration.limits.transports = [ 'UDP', 'TCP', 'TLS', 'HTTPS', 'SSH' ];
            configuration.servers = [ { id: 'ns1', address: '192.0.2.54', port: 22, transport: 'SSH', queryTimeoutSeconds: null,
                                        ssh: { hostKeyPins: [ pinA ], hostCAs: [ caC ] },
                                        sshStatus: 'Accepted', sshHostKey: pinA,
                                        sshJudgement: { at: '2026-12-09T12:00:00Z', status: 'Accepted', hostKey: pinA, matched: true, accepted: true,
                                                        why: 'its host certificate for 192.0.2.54 was signed by its CA',
                                                        hostCertificate: { certificate: { fingerprint: 'SHA256:' + 'N'.repeat(43), ca: caC, serial: '7',
                                                                                          keyId: 'resolver', validBefore: '2027-01-08T12:00:00Z' },
                                                                           previously: 'SHA256:' + 'E'.repeat(43), previousCA: caD } } } ] as DNSConfiguration['servers'];
        });

        const state = root.querySelector('[data-ssh-state="0"]')!.textContent!.replace(/\s+/g, ' ');

        assert.match(state, new RegExp(`held to ${pinA}, the CA ${caC}`));
        assert.match(state, /Accepted/);
        assert.match(state, new RegExp(`host certificate SHA256:N{43} of the CA ${caC}, serial 7`));
        assert.match(state, new RegExp(`before SHA256:E{43} of the CA ${caD}`));

        // Saved with the settings, it keeps how it is reached over SSH.
        root.querySelector<HTMLFormElement>('#dns-form')!.dispatchEvent(new SubmitEvent('submit', { bubbles: true, cancelable: true }));
        await until(() => told.some(update => update.servers !== undefined), 'the servers were not saved');

        assert.deepEqual((told.find(update => update.servers !== undefined)!.servers![0] as { ssh?: unknown }).ssh,
                         { hostKeyPins: [ pinA ], hostCAs: [ caC ] }, 'the save would have held it to nothing');

        told.length = 0;
        await until(() => root.querySelector('#form-note')?.textContent === 'Saved, and in effect.', 'the save was not said');

        // Another CA beside it, and no key: into the list, then saved.
        root.querySelector<HTMLButtonElement>('[data-ssh="0"]')!.click();
        await until(() => document.querySelector('dialog #ssh-form') !== null, 'the SSH dialog did not open');

        const dialog = document.querySelector('dialog')!;

        dialog.querySelector<HTMLTextAreaElement>('[name="sshHostKeyPins"]')!.value = '';
        dialog.querySelector<HTMLTextAreaElement>('[name="sshHostCAs"]')!.value     = `${caC}, ${caD}`;
        dialog.querySelector<HTMLFormElement>('#ssh-form')!.dispatchEvent(new SubmitEvent('submit', { bubbles: true, cancelable: true }));

        await until(() => document.querySelector('dialog #ssh-form') === null, 'the SSH dialog did not close');

        assert.match(root.querySelector('[data-ssh-held="0"]')!.textContent!, new RegExp(`the CA ${caC}, the CA ${caD}`), 'the list does not show what was taken into it');

        root.querySelector<HTMLFormElement>('#dns-form')!.dispatchEvent(new SubmitEvent('submit', { bubbles: true, cancelable: true }));
        await until(() => told.some(update => update.servers !== undefined), 'the servers were not saved again');

        assert.deepEqual((told.find(update => update.servers !== undefined)!.servers![0] as { ssh?: unknown }).ssh, { hostCAs: [ caC, caD ] });

    });

    describe('the client certificate of a name server over TLS', () => {

        const old      = { id: '0123456789abcdef', thumbprint: '0123456789abcdef' + '0'.repeat(48), label: 'station', subject: 'CN=cs001',
                           notBefore: '2026-01-01T00:00:00Z', notAfter: '2027-01-01T00:00:00Z', active: true, usable: true, expired: false, notYetValid: false };
        const renewed  = { ...old, id: 'fedcba9876543210', thumbprint: 'fedcba9876543210' + '0'.repeat(48), label: 'station, renewed', notAfter: '2028-01-01T00:00:00Z' };
        const off      = { ...old, id: 'aaaaaaaaaaaaaaaa', thumbprint: 'a'.repeat(64), label: 'switched off', active: false, usable: false };

        /** The page with one name server over TLS, against a node that keeps these TLS identities - or lets nobody read its store. */
        async function overTLS(server: object, identities: object[] | null): Promise<HTMLElement> {

            held            = aConfiguration();
            held.servers    = [ { id: 'above', address: '192.0.2.54', port: 853, transport: 'TLS', queryTimeoutSeconds: null, heldTo: null, ...server } ] as DNSConfiguration['servers'];
            told.length     = 0;
            refusing        = null;
            inventory       = undefined;

            return open(dnsPage, '/configuration/dns', [ 'dns:edit', 'dns:run', ...(identities === null ? [] : [ 'certificates:read' ]) ],
                        asked => asked.path === '/certificates' && identities !== null ? { certificates: { tlsIdentity: identities } } : node(asked),
                        root => root.querySelector('#dns-form') !== null);

        }

        const row     = (root: HTMLElement) => root.querySelector('[data-client-certificate="0"]')?.textContent?.replace(/\s+/g, ' ').trim();
        const choice  = () => document.querySelector<HTMLSelectElement>('dialog [name="clientCertificate"]');

        async function choosing(root: HTMLElement): Promise<HTMLSelectElement> {
            root.querySelector<HTMLButtonElement>('[data-pins="0"]')!.click();
            await until(() => choice() !== null, 'the dialog offers no client certificate');
            return choice()!;
        }

        async function take(value: string): Promise<void> {
            choice()!.value = value;
            document.querySelector('dialog #pins-form')!.dispatchEvent(new SubmitEvent('submit', { bubbles: true, cancelable: true }));
            await until(() => document.querySelector('dialog #pins-form') === null, 'the dialog did not close');
        }

        async function save(root: HTMLElement): Promise<Record<string, unknown>> {
            told.length = 0;
            root.querySelector<HTMLFormElement>('#dns-form')!.dispatchEvent(new SubmitEvent('submit', { bubbles: true, cancelable: true }));
            await until(() => told.length > 0, 'the servers were not saved');
            await until(() => root.querySelector('#form-note')?.textContent === 'Saved, and in effect.', 'the save was not said');
            return told[0]!.servers![0] as unknown as Record<string, unknown>;
        }

        it('is chosen from the TLS identities in the dialog of its row, shown there, and sent with the list', async () => {

            const root = await overTLS({}, [ old, renewed, off ]);

            assert.equal(row(root), undefined, 'a server shown none says something of it');

            const select = await choosing(root);

            assert.deepEqual([ ...select.options ].map(option => option.value), [ '', old.id, renewed.id ], 'not offered: the ones that can be shown, and none');
            assert.equal(select.value, '');

            await take(renewed.id);

            assert.equal(row(root), 'Shown the client certificate station, renewed once saved');
            assert.equal((await save(root))['certificateId'], renewed.id);
            assert.equal(row(root), 'Shown the client certificate station, renewed');

        });

        it('is left out of a save of something else, and taken away by choosing none', async () => {

            const root = await overTLS({ certificateId: old.id }, [ old, renewed ]);

            assert.equal(row(root), 'Shown the client certificate station');
            assert.equal('certificateId' in await save(root), false, 'a save of the settings would undo a renewal the page has not seen');

            const again   = await overTLS({ certificateId: old.id }, [ old, renewed ]);
            const select  = await choosing(again);

            assert.equal(select.value, old.id, 'the one it is shown is not the one chosen');

            await take('');

            assert.equal(row(again), 'shown no client certificate once saved');
            assert.equal((await save(again))['certificateId'], null);

        });

        it('stays chosen where it cannot be shown, and the row says why it is not', async () => {

            const root    = await overTLS({ certificateId: off.id, certificateProblem: "the TLS identity 'switched off' is switched off" }, [ old, off ]);

            assert.match(row(root)!, /^Shown the client certificate switched off not shown the TLS identity 'switched off' is switched off$/);

            const select  = await choosing(root);

            // By its mark: with the second of several marked, happy-dom selects
            // the first after "none", where a browser selects the marked one.
            const marked  = select.querySelector<HTMLOptionElement>('option[selected]')!;

            assert.equal(marked.value, off.id);
            assert.match(marked.textContent!, /switched off \(a{16}, switched off\)/);

            await take(off.id);
            assert.equal('certificateId' in await save(root), false);

        });

        it('is kept by its id where the certificate store may not be read', async () => {

            const root    = await overTLS({ certificateId: old.id }, null);

            assert.equal(row(root), `Shown the client certificate ${old.id}`);

            const select  = await choosing(root);

            assert.deepEqual([ ...select.options ].map(option => option.value), [ '', old.id ]);
            assert.equal(select.value, old.id);
            assert.ok(document.querySelector('[data-client-certificate-unread]') !== null, 'it does not say why there is nothing to choose');

            await take(old.id);

        });

        it('goes with the transport: over HTTPS there is none to choose, and the row says it is let go of', async () => {

            const root       = await overTLS({ certificateId: old.id }, [ old ]);
            const transport  = root.querySelector<HTMLSelectElement>('[data-field="transport"]')!;

            transport.value = 'HTTPS';
            transport.dispatchEvent(new Event('change', { bubbles: true }));
            await wait();

            assert.equal(row(root), undefined);
            assert.match(root.querySelector('[data-client-certificate-goes="0"]')?.textContent ?? '', /saved, it lets go of that/);

            root.querySelector<HTMLButtonElement>('[data-pins="0"]')!.click();
            await until(() => document.querySelector('dialog #pins-form') !== null, 'the dialog did not open');
            assert.equal(choice(), null);
            document.querySelector<HTMLButtonElement>('dialog #pins-cancel')!.click();

            assert.equal('certificateId' in await save(root), false, 'the node would refuse the whole save');

        });

    });

    it('sends with the settings whether only encrypted name servers are asked', async () => {

        const root = await opened();

        field(root, 'encryptedOnly').checked = true;

        root.querySelector<HTMLFormElement>('#dns-form')!.dispatchEvent(new SubmitEvent('submit', { bubbles: true, cancelable: true }));

        await until(() => root.querySelector('#form-note')?.textContent === 'Saved, and in effect.', 'the settings were not saved');

        assert.equal(told.length,                         1);
        assert.equal(told[0]!.encryptedOnly,              true,  'the switch was not sent');
        assert.equal(field(root, 'encryptedOnly').checked, true, 'the switch does not show what the node took');

    });

    it('warns of a server in clear text beside encrypted ones, and says it is not asked where only encrypted ones are', async () => {

        const servers = (configuration: DNSConfiguration) => {
            configuration.servers = [ { address: '192.0.2.53', port: 53,  transport: 'UDP', queryTimeoutSeconds: null },
                                      { address: '192.0.2.54', port: 853, transport: 'TLS', queryTimeoutSeconds: null } ] as DNSConfiguration['servers'];
        };

        const mixed = await opened(servers);

        assert.match(mixed.querySelector('#mixed-transports')?.textContent ?? '', /192\.0\.2\.53\s+is asked in clear text/,
                     'a server in clear text beside an encrypted one was not warned about');
        assert.equal(mixed.querySelector('[data-not-asked]'), null, 'a server is said not to be asked, which is');

        const encryptedOnly = await opened(configuration => { servers(configuration); configuration.settings.encryptedOnly = true; });

        assert.equal(encryptedOnly.querySelector('#mixed-transports'), null, 'warned about a server that is not asked');
        assert.ok   (encryptedOnly.querySelector('[data-not-asked="0"]') !== null, 'the server in clear text is not said to be not asked');
        assert.equal(encryptedOnly.querySelector('[data-not-asked="1"]'), null, 'the encrypted server is said not to be asked');

    });

    it('goes back to the servers the node was started with, after asking, and keeps what is typed into the settings', async () => {

        const root = await opened();

        const retries = field(root, 'maxRetries');
        retries.value = '7';
        retries.dispatchEvent(new Event('input', { bubbles: true }));

        address(root).value = '198.51.100.1';
        address(root).dispatchEvent(new Event('input', { bubbles: true }));

        root.querySelector<HTMLButtonElement>('#back-to-start')!.click();

        await until(() => root.querySelector('#servers-note')?.textContent === 'Saved, and in effect.', 'going back was not saved, or not said under the servers');

        assert.equal(said.length, 1, 'the list went without a question');
        assert.match(said[0]!, /held to no certificate/, 'the question does not say what goes with the list');
        assert.deepEqual(told, [ { servers: null } ], 'not only the way back was sent');

        const rows = root.querySelectorAll<HTMLInputElement>('[data-field="address"]');
        assert.equal(rows.length,     1);
        assert.equal(rows[0]!.value,  '10.0.0.53', 'the list does not show the servers the node was started with');

        // ok() and not equal(): a message of equal() would print the button,
        // and with it all of happy-dom's window.
        assert.ok(root.querySelector('#back-to-start') === null, 'there is a way back to where the servers are');
        assert.match(root.querySelector('#servers-from')?.textContent ?? '', /These are the ones .* was started with/,
                     'it is not said where the servers are from');
        assert.equal(field(root, 'maxRetries').value, '7', 'what was typed into the settings is gone');
        assert.equal(root.querySelector('#form-note')?.textContent, '', 'said under the settings, which were not saved');

    });

    it('sends nothing, and keeps the list, where going back is not wanted', async () => {

        const root = await opened();

        address(root).value = '198.51.100.1';
        address(root).dispatchEvent(new Event('input', { bubbles: true }));

        const yes = window.confirm;
        window.confirm = (text?: string) => { said.push(String(text)); return false; };

        try
        {
            root.querySelector<HTMLButtonElement>('#back-to-start')!.click();
            await wait(20);
        }
        finally
        {
            window.confirm = yes;
        }

        assert.equal(said.length, 1, 'nothing was asked');
        assert.deepEqual(told, [], 'went back all the same');
        assert.equal(address(root).value, '198.51.100.1', 'what was typed into the list is gone');

    });

    it('says the servers are the ones the node was started with, with no way back to where they are', async () => {

        const root = await opened(configuration => { configuration.serversFrom = 'start'; });

        assert.ok(root.querySelector('#back-to-start') === null, 'there is a way back to where the servers are');
        assert.match(root.querySelector('#servers-from')?.textContent ?? '', /These are the ones .* was started with/,
                     'it is not said where the servers are from');

    });

    it('says under the servers why the node would not go back, and keeps the list', async () => {

        const root = await opened();

        refusing = "'dns.servers': the name servers this node was started with are asked in clear text";

        root.querySelector<HTMLButtonElement>('#back-to-start')!.click();

        await until(() => /in clear text/.test(root.querySelector('#servers-error')?.textContent ?? ''), 'the refusal was not said under the servers');

        assert.equal(root.querySelector('#form-error')?.textContent, '', 'the refusal was said under the settings');
        assert.equal(address(root).value, '192.0.2.53', 'the list is not the one the node still has');
        assert.ok(root.querySelector('#back-to-start') !== null, 'the way back went, which was not taken');

    });

    it('reloads what the node has with the Reload beside its heading, once it has asked about what is typed', async () => {

        const root = await opened();

        const retries = field(root, 'maxRetries');
        retries.value = '7';
        retries.dispatchEvent(new Event('input', { bubbles: true }));

        // Changed on the node meanwhile.
        held = { ...held, settings: { ...held.settings, maxRetries: 4 } };

        root.querySelector<HTMLButtonElement>('.page-actions #reload')!.click();

        await until(() => field(root, 'maxRetries').value === '4', 'the page did not reload what the node has');

        assert.equal(said.length, 1, 'what was typed was thrown away without a question');

    });


    it('offers the interfaces of the machine for Multicast DNS, keeps one it does not have, and saves what is ticked with the responder', async () => {

        const root = await opened(configuration => {
            configuration.multicast = {
                enabled:     false,
                interfaces:  [ 'eth9' ],
                ipv4:        true,
                ipv6:        true,
                asking:      false,
                answers:     [ { at: '2026-11-26T10:00:00Z', name: 'lc1.local.', addresses: [ '192.168.1.20' ], answered: true, timedOut: false } ],
                responder:   { enabled: false, hostName: 'cs1', name: 'cs1.local', state: 'off', addresses: [], problem: null },
                available:   [ { name: 'eth0', addresses: [ '192.168.1.10' ] }, { name: 'wlan0', addresses: [] } ]
            };
        });

        const boxes = [ ...root.querySelectorAll<HTMLInputElement>('#multicast-form [name="mdnsInterface"]') ];

        assert.deepEqual(boxes.map(box => [ box.value, box.checked ]), [ [ 'eth0', false ], [ 'wlan0', false ], [ 'eth9', true ] ],
                         'the interfaces are not those of the machine and the file');
        assert.match(root.querySelector('#multicast')?.textContent ?? '', /eth9\s+not present on this machine/, 'one the machine does not have is not said to be missing');
        assert.match(root.querySelector('#multicast-answers')?.textContent ?? '', /lc1\.local\.\s+192\.168\.1\.20/, 'what was asked lately is not shown');

        boxes[0]!.checked = true;
        boxes[2]!.checked = false;

        const form = root.querySelector<HTMLFormElement>('#multicast-form')!;
        form.querySelector<HTMLInputElement>('[name="mdnsEnabled"]')!.checked   = true;
        form.querySelector<HTMLInputElement>('[name="mdnsIPv6"]')!.checked      = false;
        form.querySelector<HTMLInputElement>('[name="mdnsResponder"]')!.checked = true;
        form.querySelector<HTMLInputElement>('[name="mdnsHostName"]')!.value    = 'lc1';

        form.requestSubmit();

        await until(() => /Saved/.test(root.querySelector('#multicast-note')?.textContent ?? ''), 'Multicast DNS was not saved');

        assert.deepEqual(told, [ { multicast: { enabled: true, interfaces: [ 'eth0' ], ipv4: true, ipv6: false,
                                                responder: { enabled: true, hostName: 'lc1' } } } ],
                         'not what was ticked was saved');
        assert.match(root.querySelector('#multicast-state')?.textContent ?? '', /lc1\.local/, 'the name answered for is not the one saved');

    });

    it('shows no card of Multicast DNS where the node says nothing of it', async () => {

        const root = await opened();

        assert.equal(root.querySelector('#multicast'), null);

    });

    it('shows what the node holds at its name servers, the connections dialled by name and what it holds for others', async () => {

        const root = await opened(() => {
            inventory = {
                subscriptions: [ { name: 'csms.example.org', type: 'A', server: 0, serverId: 'dns-1', transport: 'SSH', state: 'Subscribed',
                                   since: '2026-12-12T08:00:00.000Z', lastPush: '2026-12-12T08:05:00.000Z', pushes: 3, usedBy: [ 'csms-1' ] } ],
                connections:   [ { connectionId: 'csms-1', peerId: 'csms', onDNSChange: 'MoveOnRemoval',
                                   dialledThrough: [ 'csms.example.org A 192.0.2.10' ], current: false, movesThisHour: 1 } ],
                proxied:       [ { name: 'csms.example.org', type: 'A', upstream: 'Subscribed', subscribers: 4, serverId: 'dns-1' } ]
            };
        });

        await until(() => root.querySelector('#dns-push') !== null, 'no card of DNS Push');

        const cells = (id: string) => [ ...root.querySelectorAll(`#${id} tbody td`) ].map(cell => cell.textContent?.replace(/\s+/g, ' ').trim());

        assert.deepEqual(cells('push-subscriptions').filter((_, index) => [ 0, 1, 2, 3, 5, 7 ].includes(index)),
                         [ 'csms.example.org', 'A', 'dns-1 over SSH', 'Subscribed', '3', 'csms-1' ], 'not the subscription the node holds');
        assert.deepEqual(cells('push-connections').slice(0, 5),
                         [ 'csms-1', 'MoveOnRemoval', 'csms.example.org A 192.0.2.10', 'no - a change concerns it', '1' ], 'not the connection dialled by name');
        assert.deepEqual(cells('push-proxied').slice(0, 5),
                         [ 'csms.example.org', 'A', 'Subscribed', 'dns-1', '4' ], 'not what the proxy holds for others');
        assert.equal(root.querySelectorAll('#dns-push input, #dns-push button').length, 0, 'the inventory is to be read, not changed');

    });

    it('saves the zones validated and the trust anchors, a line each, and shows what the node took', async () => {

        const root = await opened(() => {
            held = { ...held, dnssec: { validateZones: [], trustAnchors: [] }, dnssecStatus: 'Off' };
        });

        assert.match(root.querySelector('#dnssec-state')?.textContent ?? '', /off - no zone is validated/);

        const form = root.querySelector<HTMLFormElement>('#dnssec-form')!;
        form.querySelector<HTMLTextAreaElement>('[name="validateZones"]')!.value = ' csms.cpo.example \n\ncpo.example\n';
        form.querySelector<HTMLTextAreaElement>('[name="trustAnchors"]')!.value  = 'cpo.example. IN DS 12345 13 2 ABCD';

        form.requestSubmit();

        await until(() => /Saved/.test(root.querySelector('#dnssec-note')?.textContent ?? ''), 'DNSSEC was not saved');

        assert.deepEqual(told, [ { dnssec: { validateZones: [ 'csms.cpo.example', 'cpo.example' ], trustAnchors: [ 'cpo.example. IN DS 12345 13 2 ABCD' ] } } ],
                         'not a line each was saved');
        assert.match(root.querySelector('#dnssec-state')?.textContent ?? '', /waiting for the clock/, 'not what the node said of its status');
        assert.equal(root.querySelector<HTMLTextAreaElement>('#dnssec-form [name="validateZones"]')!.value, 'csms.cpo.example\ncpo.example');

    });

    it('shows whether DNS over TLS is served, who is connected, and saves it on its port with the rule for certificates', async () => {

        const root = await opened(() => {
            held = { ...held, tls: { enabled: true, port: 853 },
                              tlsStatus: { enabled: true, served: true, port: 853, clientCertificate: 'required', listener: 'dns-tls', certificate: 'lc-1',
                                           channel: 'dns@open.charging.cloud', upstream: '192.0.2.53', problem: null, push: true,
                                           connections: [ { login: 'cs001', from: '10.0.0.7:50123', since: '2026-12-17T10:00:00Z', subscriptions: 2 },
                                                          { login: null,    from: '10.0.0.8:50124', since: '2026-12-17T10:01:00Z', subscriptions: 0 } ] } };
        });

        const state = root.querySelector('#tls-state')?.textContent ?? '';
        const rows  = [ ...root.querySelectorAll('#tls-connections tbody tr') ].map(row => [ ...row.querySelectorAll('td') ].map(cell => cell.textContent?.trim()).join(' '));

        assert.match(state, /served on port 853/);
        assert.match(root.querySelector('#dns-tls')?.textContent ?? '', /dns@open\.charging\.cloud/, 'not what a group has to give');
        assert.match(root.querySelector('#dns-tls')?.textContent ?? '', /dns-tls/,                       'not which listener shows the certificate');
        assert.deepEqual(rows, [ 'cs001 10.0.0.7:50123 2026-12-17T10:00:00Z 2', 'without a certificate 10.0.0.8:50124 2026-12-17T10:01:00Z none possible' ]);
        assert.match(root.querySelector('#tls-push')?.textContent ?? '', /a login may subscribe to names: dns\.push is on/, 'not that a login may subscribe');

        const form = root.querySelector<HTMLFormElement>('#tls-form')!;
        form.querySelector<HTMLInputElement>('[name="tlsPort"]')!.value               = '8853';
        form.querySelector<HTMLSelectElement>('[name="tlsClientCertificate"]')!.value = 'optional';

        form.requestSubmit();

        await until(() => /Saved/.test(root.querySelector('#tls-note')?.textContent ?? ''), 'DNS over TLS was not saved');

        assert.deepEqual(told, [ { tls: { enabled: true, port: 8853, clientCertificate: 'optional' } } ]);
        assert.match(root.querySelector('#tls-state')?.textContent ?? '', /served on port 8853/, 'not what the node took');
        assert.equal(root.querySelector<HTMLSelectElement>('#tls-form [name="tlsClientCertificate"]')!.value, 'optional');

    });

    it('says why DNS over TLS is not served, and shows no card where the node says nothing of it', async () => {

        const root = await opened(() => {
            held = { ...held, tls: { enabled: true },
                              tlsStatus: { enabled: true, served: false, port: 853, clientCertificate: 'required', listener: 'dns-tls', certificate: null,
                                           channel: 'dns@open.charging.cloud', upstream: '192.0.2.53',
                                           problem: "DNS over TLS is not served: this local controller has no TLS server identity for the listener 'dns-tls'.",
                                           connections: [] } };
        });

        assert.match(root.querySelector('#tls-state')?.textContent ?? '', /not served/);
        assert.match(root.querySelector('#tls-problem')?.textContent ?? '', /no TLS server identity for the listener 'dns-tls'/);
        assert.ok(root.querySelector('#tls-none') !== null, 'not said that nobody is connected');
        assert.match(root.querySelector('#tls-push')?.textContent ?? '', /nobody subscribes: dns\.push is off/, 'not that nobody subscribes where the node does not say push');

        const without = await opened();

        assert.equal(without.querySelector('#dns-tls'), null);

    });

    it('says what a subscription of a validated zone validates as', async () => {

        const root = await opened(() => {
            inventory = {
                subscriptions: [ { name: 'csms.cpo.example', type: 'A', server: 0, serverId: 'dns-1', transport: 'SSH', state: 'Subscribed', pushes: 1, dnssec: 'Bogus' },
                                 { name: 'other.example',    type: 'A', server: 0, serverId: 'dns-1', transport: 'SSH', state: 'Subscribed', pushes: 1 } ],
                connections:   [],
                proxied:       []
            };
        });

        await until(() => root.querySelector('#push-subscriptions') !== null, 'no subscriptions');

        const rows = [ ...root.querySelectorAll('#push-subscriptions tbody tr') ].map(row => row.querySelectorAll('td')[8]?.textContent?.trim());

        assert.deepEqual(rows, [ 'Bogus', '-' ]);

    });

    it('says why the node holds no subscriptions', async () => {

        const root = await opened(() => {
            inventory = { refused: 'Disabled', error: 'This node subscribes to nothing: none of its name servers takes subscriptions.' };
        });

        await until(() => root.querySelector('#push-refused') !== null, 'no word why nothing is held');

        assert.match(root.querySelector('#push-refused')!.textContent ?? '', /none of its name servers takes subscriptions/);
        assert.equal(root.querySelector('#push-subscriptions'), null);

    });

    it('shows the rest of the page where the node cannot say its subscriptions', async () => {

        const root = await opened();

        assert.equal(root.querySelector('#dns-push'), null);
        assert.notEqual(root.querySelector('#name-servers'), null);

    });

});
