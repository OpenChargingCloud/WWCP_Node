/**
 * The File servers page drawn, in a document of happy-dom, against a node
 * that is a stand-in for fetch: which peers it shows and what of them; the
 * key of each login, with what can be done with it in each of its states;
 * that a confirmation sends the key it showed - the next one of a rotation
 * where one waits - and is asked first; and that what a peer may be used for
 * is sent on its own, by the peer's name.
 */

import { asked, open, refused, settled, until, type Asked } from '../../test/node.ts';

import { strict as assert }  from 'node:assert';
import { afterEach, describe, it } from 'node:test';

import type { FileTransferLogin, SSHPeer, SSHPeers } from '../api/client.ts';

const { fileServersPage, fileTransfersOf, keyStateText } = await import('./fileServers.ts');


const Key1 = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOne cs001@files';
const Key2 = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITwo cs001@files';

/** What the node says of a key that is not the one for that login, as WWCPNode.ConfirmFileTransferKey says it. */
const NotTheKey = 'The key that was enrolled is not the key for \'cs001\' at the file server \'files\', which is SHA256:abc.';

function aLogin(Changes: Partial<FileTransferLogin> = {}): FileTransferLogin {
    return { login: 'cs001', publicKey: Key1, fingerprint: 'SHA256:one', state: 'Unconfirmed', nextPublicKey: null, nextFingerprint: null, ...Changes };
}

function aFileServer(Login: FileTransferLogin = aLogin(), Changes: Partial<SSHPeer> = {}): SSHPeer {
    return {
        id:                'files',
        address:           'files.example.test',
        port:              2222,
        user:              'cs001',
        hostKeyPins:       [ 'SHA256:N09YbIseXi6qHT4L2l3MQ1bXfYFg8SSZmtmYTdOfsUI' ],
        inUse:             true,
        connected:         false,
        hostKeyJudgement:  null,
        fileTransfers:     { directions: [ 'upload' ], uploadPaths: [ '/upload/{id}/' ] },
        fileServer:        { problem: null, logins: [ Login ] },
        ...Changes
    };
}

const plainPeer: SSHPeer = { id: 'time', address: 'time.example.test', port: 22, hostKeyPins: [ 'SHA256:Y1QyhbfIVpbkUFovZIJF5bz5aHw1V0VHYdJrhLsQBj0' ],
                             inUse: true, connected: true, hostKeyJudgement: null };

let held:    SSHPeers;
let answer:  ((asked: Asked) => Response | SSHPeers) | null = null;

function node(question: Asked): unknown {

    if (question.method === 'POST')
        return answer !== null ? answer(question) : held;

    if (question.path === '/configuration/sshPeers')
        return held;

    return undefined;

}

async function opened(Peers: SSHPeer[], Permissions = [ 'ssh:read', 'ssh:edit' ]): Promise<HTMLElement> {
    held   = { peers: Peers, clientPublicKey: 'ssh-ed25519 AAAAC3peer node@machine', defaultUser: 'node', maxPeers: 16, file: 'configuration.json' };
    answer = null;
    return open(fileServersPage, '/configuration/file-servers', Permissions, node, root => root.querySelector('#file-servers-list') !== null);
}

function dialog(): HTMLDialogElement {
    const found = document.body.querySelector<HTMLDialogElement>('dialog');
    assert.ok(found, 'no dialog is open');
    return found;
}

const posted = (): Asked[] => asked.filter(question => question.method === 'POST');

/** Every question answered as given, and remembered. */
function answering(Yes: boolean): string[] {
    const questions: string[] = [];
    globalThis.confirm = (question?: string) => { questions.push(question ?? ''); return Yes; };
    return questions;
}

afterEach(() => { document.body.querySelectorAll('dialog').forEach(open => open.remove()); });


describe('the File servers page', () => {

    it('shows the peers that are file servers - what they take and give, and below where - and offers to make the others one', async () => {

        const root   = await opened([ aFileServer(), plainPeer ]);
        const server = root.querySelector('[data-file-server="files"]')!;

        assert.match(server.textContent!, /sftp:\/\/files\.example\.test:2222/);
        assert.match(server.textContent!, /sent there/);
        assert.match(server.textContent!, /\/upload\/\{id\}\//);
        assert.match(server.textContent!, /One of its own for every transfer/);
        assert.equal(root.querySelector('[data-file-server="time"]'), null);
        assert.ok(root.querySelector('[data-make="time"]'), 'no offer to make the peer a file server');
        assert.equal(root.querySelector('[data-make="files"]'), null);
        assert.match(root.querySelector('#file-servers-list')!.textContent!, /\{id\}\s+stands for\s+node/);

    });

    it('says where there is no peer to make one of', async () => {
        const root = await opened([]);
        assert.match(root.querySelector('#no-file-servers')!.textContent!, /None of the SSH peers is a file server\./);
        assert.match(root.querySelector('#no-other-peers')!.textContent!, /add one on the\s+SSH peers\s+page first/);
    });

    it('says why a file server is not used, where the node says it is none it may hold', async () => {
        const root = await opened([ aFileServer(aLogin(), { fileServer: { problem: '\'files\' is held to no host key, no CA and no SSHFP records: a file server nobody could believe is none', logins: [] } }) ]);
        assert.match(root.querySelector('[data-problem="files"]')!.textContent!, /Not used: 'files' is held to no host key/);
    });

    it('offers to make a key where there is none, and sends nothing else for it', async () => {

        const root = await opened([ aFileServer(aLogin({ publicKey: null, fingerprint: null, state: 'None' })) ]);
        const at   = root.querySelector('[data-login="files/cs001"]')!;

        assert.match(at.textContent!, /No key yet/);
        assert.deepEqual([ ...at.querySelectorAll('[data-key]') ].map(button => button.getAttribute('data-key')), [ 'make' ]);

        at.querySelector<HTMLButtonElement>('[data-key="make"]')!.click();

        await until(() => posted().length === 1, 'nothing was sent');

        assert.deepEqual(posted()[0]!.body, { id: 'files', login: 'cs001', action: 'make' });

    });

    it('confirms the key it shows, once asked - and not where the answer is no', async () => {

        const root = await opened([ aFileServer() ]);

        let questions = answering(false);
        root.querySelector<HTMLButtonElement>('[data-key="confirm"]')!.click();
        await settled();

        assert.equal(posted().length, 0);
        assert.match(questions[0]!, /Is this key in the authorized_keys of cs001 at files\.example\.test\?/);
        assert.ok(questions[0]!.includes(Key1));

        questions = answering(true);
        root.querySelector<HTMLButtonElement>('[data-key="confirm"]')!.click();

        await until(() => posted().length === 1, 'nothing was sent');

        assert.deepEqual(posted()[0]!.body, { id: 'files', login: 'cs001', action: 'confirm', publicKey: Key1 });

    });

    it('confirms the new key of a rotation, not the one in use, and offers no second rotation meanwhile', async () => {

        const root = await opened([ aFileServer(aLogin({ state: 'Rotating', nextPublicKey: Key2, nextFingerprint: 'SHA256:two' })) ]);
        const at   = root.querySelector('[data-login="files/cs001"]')!;

        assert.match(at.textContent!, /In use; a new key waits to be confirmed/);
        assert.ok(at.textContent!.includes(Key1) && at.textContent!.includes(Key2));
        assert.deepEqual([ ...at.querySelectorAll('[data-key]') ].map(button => button.getAttribute('data-key')), [ 'confirm-next' ]);

        answering(true);
        at.querySelector<HTMLButtonElement>('[data-key="confirm-next"]')!.click();

        await until(() => posted().length === 1, 'nothing was sent');

        assert.deepEqual(posted()[0]!.body, { id: 'files', login: 'cs001', action: 'confirm', publicKey: Key2 });

    });

    it('says why the node did not confirm a key, in its words', async () => {

        const root = await opened([ aFileServer() ]);

        answer = () => refused(400, NotTheKey);
        answering(true);

        root.querySelector<HTMLButtonElement>('[data-key="confirm"]')!.click();

        await until(() => root.querySelector('#file-servers-error')!.textContent !== '', 'the refusal is not said');

        assert.equal(root.querySelector('#file-servers-error')!.textContent, NotTheKey);

    });

    it('asks for a new key of one in use, saying the one in use stays until the new one is confirmed', async () => {

        const root      = await opened([ aFileServer(aLogin({ state: 'Confirmed' })) ]);
        const questions = answering(true);

        root.querySelector<HTMLButtonElement>('[data-key="rotate"]')!.click();

        await until(() => posted().length === 1, 'nothing was sent');

        assert.deepEqual(posted()[0]!.body, { id: 'files', login: 'cs001', action: 'rotate' });
        assert.match(questions[0]!, /The key in use stays in use until the new one is entered there and confirmed\./);

    });

    it('makes a peer a file server by its name, sending what it may be used for and nothing else of it', async () => {

        const root = await opened([ aFileServer(), plainPeer ]);

        root.querySelector<HTMLButtonElement>('[data-make="time"]')!.click();

        const form = dialog().querySelector<HTMLFormElement>('#file-server-form')!;

        assert.equal(form.querySelector<HTMLInputElement>('[name="upload"]')!.checked,   true,  'a new file server takes files, as a rule');
        assert.equal(form.querySelector<HTMLInputElement>('[name="download"]')!.checked, false);

        form.querySelector<HTMLInputElement>('[name="download"]')!.checked = true;
        form.querySelector<HTMLTextAreaElement>('[name="uploadPaths"]')!.value   = '/upload/{id}/\n\n';
        form.querySelector<HTMLTextAreaElement>('[name="downloadPaths"]')!.value = '/firmware/';
        form.querySelector<HTMLSelectElement>('[name="connection"]')!.value      = 'shared';
        form.dispatchEvent(new SubmitEvent('submit', { bubbles: true, cancelable: true }));

        await until(() => posted().length === 1, 'nothing was sent');

        assert.deepEqual(posted()[0]!.body, { id: 'time', fileTransfers: { directions: [ 'upload', 'download' ], uploadPaths: [ '/upload/{id}/' ],
                                                                          downloadPaths: [ '/firmware/' ], connection: 'shared' } });

        await until(() => document.body.querySelector('dialog') === null, 'the dialog stays open');

    });

    it('says a peer is no file server any more once asked, by its name', async () => {

        const root      = await opened([ aFileServer() ]);
        const questions = answering(true);

        root.querySelector<HTMLButtonElement>('[data-none="files"]')!.click();

        await until(() => posted().length === 1, 'nothing was sent');

        assert.deepEqual(posted()[0]!.body, { id: 'files', fileTransfers: null });
        assert.match(questions[0]!, /the keys this .* signs in with there are deleted\. The peer itself stays\./);

    });

    it('offers nothing to change to whoever may only look, and says so', async () => {

        const root = await opened([ aFileServer(), plainPeer ], [ 'ssh:read' ]);

        assert.equal(root.querySelector('[data-key]'),        null);
        assert.equal(root.querySelector('[data-make="time"]'), null);
        assert.equal(root.querySelector('[data-edit="files"]'), null);
        assert.match(root.querySelector('.notice')!.textContent!, /look at the file servers/);

    });

});


describe('what the dialog says a file server may be used for', () => {

    function form(Fields: Record<string, string | boolean>): HTMLFormElement {
        const made = document.createElement('form');
        for (const [ name, value ] of Object.entries(Fields)) {
            const input = document.createElement(typeof value === 'boolean' ? 'input' : 'textarea') as HTMLInputElement;
            input.setAttribute('name', name);
            if (typeof value === 'boolean') { input.type = 'checkbox'; input.checked = value; }
            else input.value = value;
            made.appendChild(input);
        }
        return made;
    }

    it('is at least one direction, each with a directory', () => {
        assert.match(fileTransfersOf(form({ upload: false, download: false })) as string, /tick at least one/);
        assert.match(fileTransfersOf(form({ upload: true,  uploadPaths: ' ' })) as string, /Files sent there go below a directory/);
        assert.match(fileTransfersOf(form({ download: true, downloadPaths: '' })) as string, /Files fetched from there come from below a directory/);
    });

    it('leaves out the logins where none is named, and the directories of a direction not ticked', () => {
        assert.deepEqual(fileTransfersOf(form({ upload: true, uploadPaths: '/upload/', download: false, downloadPaths: '/firmware/', users: '\n' })),
                         { directions: [ 'upload' ], uploadPaths: [ '/upload/' ] });
        assert.deepEqual(fileTransfersOf(form({ upload: false, download: true, downloadPaths: '/fw/', users: ' cs001 \ncs001-fw' })),
                         { directions: [ 'download' ], users: [ 'cs001', 'cs001-fw' ], downloadPaths: [ '/fw/' ] });
    });

});


describe('the state of a key as the page says it', () => {
    it('says whether it is used', () => {
        assert.equal(keyStateText(aLogin({ state: 'None' })),        'No key yet');
        assert.match(keyStateText(aLogin({ state: 'Unconfirmed' })), /Not used yet/);
        assert.equal(keyStateText(aLogin({ state: 'Confirmed' })),   'In use');
    });
});
