/**
 * The SSH peers page drawn, in a document of happy-dom, against a node that
 * is a stand-in for fetch: what it shows of each peer and of the key the node
 * signs in with; that a peer is added, changed and taken out one at a time,
 * by its name, without what is the File servers page's and without the host
 * keys adopted from SSHFP records unless they are to be forgotten; and that
 * a refusal leaves the dialog open with what was typed.
 */

import { asked, open, refused, settled, until, type Asked } from '../../test/node.ts';

import { strict as assert }  from 'node:assert';
import { afterEach, describe, it } from 'node:test';

import type { SSHPeer, SSHPeerEntry, SSHPeers } from '../api/client.ts';

const { heldToText, peerOf, sshPeersPage } = await import('./sshPeers.ts');


const Pin1 = 'SHA256:N09YbIseXi6qHT4L2l3MQ1bXfYFg8SSZmtmYTdOfsUI';
const Pin2 = 'SHA256:Y1QyhbfIVpbkUFovZIJF5bz5aHw1V0VHYdJrhLsQBj0';

/** What the node refuses a peer nobody could believe with, as WWCP_Node's SSHPeerConfiguration says it. */
const NobodyCouldBelieve = '\'ssh.peers[1]\': the peer \'p2\' is held to no host key, no CA and no SSHFP records: say which in "hostKeyPins", "hostCAs" or "sshfp". A peer nobody could believe is never stored.';

function aPeer(Changes: Partial<SSHPeer> = {}): SSHPeer {
    return {
        id:                'csms',
        address:           'csms.example.test',
        port:              2222,
        user:              'cs001',
        hostKeyPins:       [ Pin1 ],
        inUse:             true,
        connected:         true,
        hostKeyJudgement:  { at: '2026-12-11T08:15:00Z', hostKey: Pin1, matched: true, accepted: true, why: 'a pinned key' },
        ...Changes
    };
}

let held:    SSHPeers;
let answer:  ((asked: Asked) => Response | SSHPeers) | null = null;

function peers(Peers: SSHPeer[]): SSHPeers {
    return { peers: Peers, clientPublicKey: 'ssh-ed25519 AAAAC3peer node@machine', defaultUser: 'node', maxPeers: 16, file: 'configuration.json' };
}

/** How the stand-in node answers: a peer saved is taken as sent, without what a node adds. */
function node(question: Asked): unknown {

    const { method, path, body } = question;

    if (method === 'POST' && answer !== null)
        return answer(question);

    if (path === '/configuration/sshPeers' && method === 'POST') {
        const { new: _, ...entry } = body as SSHPeerEntry & { new?: boolean };
        const was = held.peers.find(peer => peer.id === entry.id);
        // As the node: what it may be used for as a file server, and the keys
        // it adopted where the save does not say them, stay.
        const now: SSHPeer = { inUse: true, connected: false, hostKeyJudgement: null, ...entry, port: entry.port ?? 22,
                               ...(was?.fileTransfers ? { fileTransfers: was.fileTransfers } : {}),
                               ...(entry.sshfpHostKeyPins === undefined && was?.sshfpHostKeyPins ? { sshfpHostKeyPins: was.sshfpHostKeyPins } : {}) };
        held = { ...held, peers: was ? held.peers.map(peer => peer === was ? now : peer) : [ ...held.peers, now ] };
        return held;
    }

    if (path === '/configuration/sshPeers/remove' && method === 'POST') {
        held = { ...held, peers: held.peers.filter(peer => peer.id !== (body as { id: string }).id) };
        return held;
    }

    if (path === '/configuration/sshPeers')
        return held;

    return undefined;

}

async function opened(Peers: SSHPeer[], Permissions = [ 'ssh:read', 'ssh:edit' ]): Promise<HTMLElement> {
    held   = peers(Peers);
    answer = null;
    return open(sshPeersPage, '/configuration/ssh-peers', Permissions, node, root => root.querySelector('#ssh-peers-list') !== null);
}

/** The dialog open now. */
function dialog(): HTMLDialogElement {
    const found = document.body.querySelector<HTMLDialogElement>('dialog');
    assert.ok(found, 'no dialog is open');
    return found;
}

function fill(Form: HTMLElement, Name: string, Value: string): void {
    const field = Form.querySelector<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>(`[name="${Name}"]`);
    assert.ok(field, `no field ${Name}`);
    field.value = Value;
}

function send(): void {
    dialog().querySelector('#peer-form')!.dispatchEvent(new SubmitEvent('submit', { bubbles: true, cancelable: true }));
}

const posted = (): Asked[] => asked.filter(question => question.method === 'POST');

afterEach(() => { document.body.querySelectorAll('dialog').forEach(open => open.remove()); });


describe('the SSH peers page', () => {

    it('shows each peer - where it is, its login, what its host key is held to and how its connection stands - and the key the node signs in with', async () => {

        const root = await opened([ aPeer(), aPeer({ id: 'time', address: 'time.example.test', port: 22, user: undefined, hostKeyPins: undefined,
                                                     sshfp: 'resolver', sshfpHostKeyPins: [ Pin2 ], connected: false, hostKeyJudgement: null,
                                                     fileTransfers: { directions: [ 'upload' ], uploadPaths: [ '/upload/' ] } }) ]);

        const csms = root.querySelector('[data-peer="csms"]')!;
        const time = root.querySelector('[data-peer="time"]')!;

        assert.match(csms.textContent!, /csms\.example\.test, port 2222/);
        assert.match(csms.textContent!, /cs001/);
        assert.match(csms.querySelector('.held-to')!.textContent!, new RegExp(`held to ${Pin1}; any other is refused`));
        assert.match(csms.querySelector('.connection')!.textContent!, /Up/);
        assert.match(csms.querySelector('.judgement')!.textContent!, /believed.*a pinned key/s);
        assert.match(csms.querySelector('.file-server')!.textContent!, /No/);

        assert.match(time.textContent!, /node - this node's own/);
        assert.match(time.querySelector('.held-to')!.textContent!, new RegExp(`held to ${Pin2} from its SSHFP records \\(signed, as its name server says\\), or one they name later; any other is refused`));
        assert.match(time.querySelector('.connection')!.textContent!, /Not up now/);
        assert.match(time.querySelector('.file-server')!.textContent!, /files sent there/);

        assert.equal(root.querySelector('#client-public-key')!.textContent, 'ssh-ed25519 AAAAC3peer node@machine');

    });

    it('says a peer that follows its records takes a key they name later, and one that keeps what it adopted does not', () => {
        assert.equal(heldToText(aPeer({ hostKeyPins: undefined, sshfp: 'any', sshfpHostKeyPins: [ Pin2 ] })),
                     `held to ${Pin2} from its SSHFP records (any answer), or one they name later`);
        assert.equal(heldToText(aPeer({ hostKeyPins: undefined, sshfp: 'any', sshfpHostKeyPins: [ Pin2 ], sshfpUpdates: 'keep' })),
                     `held to ${Pin2} from its SSHFP records (any answer)`);
    });

    it('says a peer is held to the records of its name, refused until one names its key, where it adopted none yet', () => {
        assert.equal(heldToText(aPeer({ hostKeyPins: undefined })),
                     'held to the SSHFP records of its name (signed, checked by DNSSEC): refused until one names its key');
    });

    it('adds a peer under a name of its own, with only what is not the usual', async () => {

        const root = await opened([ aPeer() ]);

        root.querySelector<HTMLButtonElement>('#add-peer')!.click();

        const form = dialog().querySelector<HTMLFormElement>('#peer-form')!;

        fill(form, 'id',          'time');
        fill(form, 'address',     'time.example.test');
        fill(form, 'port',        '22');
        fill(form, 'hostKeyPins', `${Pin2}\n`);
        send();

        await until(() => root.querySelector('[data-peer="time"]') !== null, 'the peer added is not shown');

        assert.deepEqual(posted().map(question => [ question.path, question.body ]),
                         [ [ '/configuration/sshPeers', { id: 'time', address: 'time.example.test', hostKeyPins: [ Pin2 ], new: true } ] ]);
        assert.equal(document.body.querySelector('dialog'), null, 'the dialog closes');
        assert.equal(root.querySelector('#peers-note')!.textContent, 'Added, and in effect.');

    });

    it('changes a peer by its name, sending nothing of the file server it is nor the keys it adopted - unless they are to be forgotten', async () => {

        const peer = aPeer({ hostKeyPins: undefined, sshfp: 'any', sshfpHostKeyPins: [ Pin2 ],
                             fileTransfers: { directions: [ 'download' ], downloadPaths: [ '/firmware/' ] } });
        const root = await opened([ peer ]);

        root.querySelector<HTMLButtonElement>('[data-edit="csms"]')!.click();

        let form = dialog().querySelector<HTMLFormElement>('#peer-form')!;

        assert.equal(form.querySelector<HTMLInputElement>('[name="id"]')!.readOnly, true, 'a peer keeps its name');
        assert.equal(form.querySelector<HTMLInputElement>('[name="port"]')!.value, '2222');

        fill(form, 'user', 'cs002');
        send();

        await until(() => posted().length === 1, 'nothing was sent');

        assert.deepEqual(posted()[0]!.body, { id: 'csms', address: 'csms.example.test', port: 2222, user: 'cs002', sshfp: 'any' });

        await settled();

        root.querySelector<HTMLButtonElement>('[data-edit="csms"]')!.click();

        form = dialog().querySelector<HTMLFormElement>('#peer-form')!;
        form.querySelector<HTMLInputElement>('[name="sshfpForget"]')!.checked = true;
        send();

        await until(() => posted().length === 2, 'nothing was sent');

        assert.deepEqual(posted()[1]!.body, { id: 'csms', address: 'csms.example.test', port: 2222, user: 'cs002', sshfp: 'any', sshfpHostKeyPins: [] });

    });

    it('keeps the dialog open with what was typed where the node refuses the peer, and says why in its words', async () => {

        const root = await opened([ aPeer() ]);

        answer = () => refused(400, NobodyCouldBelieve);

        root.querySelector<HTMLButtonElement>('#add-peer')!.click();

        const form = dialog().querySelector<HTMLFormElement>('#peer-form')!;

        fill(form, 'id',      'p2');
        fill(form, 'address', '192.0.2.7');
        send();

        await until(() => dialog().querySelector('#peer-form-error')!.textContent !== '', 'the refusal is not said');

        assert.equal(dialog().querySelector('#peer-form-error')!.textContent, NobodyCouldBelieve);
        assert.equal(form.querySelector<HTMLInputElement>('[name="address"]')!.value, '192.0.2.7');
        assert.equal(root.querySelector('[data-peer="p2"]'), null);

    });

    it('takes a peer out once asked, and not when the question is answered no', async () => {

        const root = await opened([ aPeer(), aPeer({ id: 'time', address: 'time.example.test' }) ]);
        const questions: string[] = [];

        globalThis.confirm = (question?: string) => { questions.push(question ?? ''); return questions.length > 1; };

        root.querySelector<HTMLButtonElement>('[data-remove="time"]')!.click();
        await settled();

        assert.equal(posted().length, 0, 'taken out though the answer was no');

        root.querySelector<HTMLButtonElement>('[data-remove="time"]')!.click();

        await until(() => root.querySelector('[data-peer="time"]') === null, 'the peer is still shown');

        assert.deepEqual(posted().map(question => [ question.path, question.body ]), [ [ '/configuration/sshPeers/remove', { id: 'time' } ] ]);
        assert.match(questions[0]!, /Take out the SSH peer time \(time\.example\.test\)\?/);
        assert.match(root.querySelector('#peers-note')!.textContent!, /time is taken out\./);

    });

    it('offers nothing to change to whoever may only look, and says so', async () => {

        const root = await opened([ aPeer() ], [ 'ssh:read' ]);

        assert.equal(root.querySelector('#add-peer'),          null);
        assert.equal(root.querySelector('[data-edit="csms"]'), null);
        assert.match(root.querySelector('.notice')!.textContent!, /look at the SSH peers/);

    });

});


describe('a peer as the dialog says it', () => {

    function form(Fields: Record<string, string>): HTMLFormElement {
        const made = document.createElement('form');
        for (const [ name, value ] of Object.entries(Fields)) {
            const input = document.createElement(name === 'hostKeyPins' || name === 'hostCAs' ? 'textarea' : 'input');
            input.setAttribute('name', name);
            input.value = value;
            made.appendChild(input);
        }
        return made;
    }

    it('leaves out what is the usual: port 22, no login, refused on a mismatch, DNSSEC and following', () => {
        assert.deepEqual(peerOf(form({ id: 'p1', address: ' peer.example.test ', port: '22', user: '', hostKeyPins: `${Pin1}, ${Pin2}`, onMismatch: 'refuse' })),
                         { id: 'p1', address: 'peer.example.test', hostKeyPins: [ Pin1, Pin2 ] });
    });

    it('refuses a port that is none, and says nothing of an emptied one', () => {
        assert.equal(peerOf(form({ id: 'p1', address: 'peer.example.test', port: '70000' })), 'A port is a whole number from 1 to 65535.');
        assert.equal(peerOf(form({ id: 'p1', address: 'peer.example.test', port: '1.5'   })), 'A port is a whole number from 1 to 65535.');
        assert.deepEqual(peerOf(form({ id: 'p1', address: 'peer.example.test', port: '' })), { id: 'p1', address: 'peer.example.test' });
    });

    it('asks for a name and an address', () => {
        assert.equal(peerOf(form({ id: '',   address: 'peer.example.test' })), 'A peer has a name.');
        assert.equal(peerOf(form({ id: 'p1', address: ' ' })),                 'A peer has a host name or an address.');
    });

});
