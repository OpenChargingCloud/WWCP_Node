import { nodeAPI, type SSHPeer, type SSHPeerEntry, type SSHPeers } from '../api/client';
import { auth } from '../auth';
import { toURL } from '../basePath';
import { config } from '../config';
import type { Page } from '../router';
import { mayButNot, reloadButton, shell } from '../shell';
import { typedSinceDrawn, unsaved } from '../unsaved';
import { copyText, errorMessage, numberFrom, whileSaving } from '../ui';
import { html, nothing, render, repeat, type TemplateResult } from '../view';
import { entriesOf } from './sshBlock';
import { defaultSSHFPUpdates, readSSHFPFields, sshfpFields, sshfpHeldToText } from './sshfp';
import { when } from './ssh';

/**
 * The SSH peers of a node: the hosts it keeps one SSH connection to each,
 * which everything that goes there over SSH and says "shared" is a channel
 * of - the key exchange of a time server, name resolution, OCPP, a file
 * transfer. "ssh.peers" of the configuration file.
 *
 * A peer is added, changed and taken out one at a time, by its name, and in
 * effect at once: a peer that changed or went has its connection closed, for
 * everything that shared it. A page that saves one sends nothing of the
 * others, so that it takes back nothing the CSMS or the node changed of them
 * meanwhile.
 *
 * What a peer's host key is held to is said as for a time server over SSH:
 * pinned keys, SSH CAs, and - where neither is set - the SSHFP records of its
 * name, as far as they are believed (white paper "SSH Host Key Fingerprints
 * in the DNS", section 9). The host keys adopted from those records are the
 * node's to write: the dialog shows them and can only forget them; another
 * host or port forgets them by itself. A peer nobody could believe is
 * refused by the node.
 *
 * What a peer may be used for as a file server is the File servers page's,
 * and a save here leaves it as it is.
 */

const api = nodeAPI();

/** The peer as the dialog's form says it, or what is wrong with it. */
export function peerOf(Form: HTMLFormElement): SSHPeerEntry | string {

    const value      = (name: string): string => Form.querySelector<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>(`[name="${name}"]`)?.value.trim() ?? '';

    const id         = value('id');
    const address    = value('address');
    const typedPort  = value('port');
    const port       = numberFrom(typedPort);
    const user       = value('user');
    const pins       = entriesOf(value('hostKeyPins'));
    const cas        = entriesOf(value('hostCAs'));
    const onMismatch = value('onMismatch');

    if (id === '')
        return 'A peer has a name.';

    if (address === '')
        return 'A peer has a host name or an address.';

    if (typedPort !== '' && !(Number.isInteger(port) && port >= 1 && port <= 65535))
        return 'A port is a whole number from 1 to 65535.';

    const peer: SSHPeerEntry = { id, address };

    if (typedPort !== '' && port !== 22)           peer.port         = port;
    if (user.length > 0)                           peer.user         = user;
    if (pins.length > 0)                           peer.hostKeyPins  = pins;
    if (cas.length  > 0)                           peer.hostCAs      = cas;
    if (onMismatch === 'record' || onMismatch === 'accept')
                                                   peer.onMismatch   = onMismatch;

    return { ...peer, ...readSSHFPFields(Form) };

}

/** What a peer's host key is held to, as a sentence. */
export function heldToText(Peer: SSHPeer): string {

    const said = [
        ...(Peer.hostKeyPins ?? []).map(pin => pin),
        ...(Peer.hostCAs     ?? []).map(ca  => `the CA ${ca}`)
    ];

    if (said.length > 0)
        return `held to ${said.join(', ')}`;

    const sshfp = sshfpHeldToText(Peer, Peer.address);

    if (sshfp === null)
        return 'held to nothing';

    // Unless kept, a key its records name later counts as one it is held
    // to: the node looks them up again and follows them.
    return (Peer.sshfpHostKeyPins ?? []).length > 0 && (Peer.sshfpUpdates ?? defaultSSHFPUpdates) !== 'keep'
               ? `${sshfp}, or one they name later`
               : sshfp;

}

/** What a host key that is none of them comes to, as the page says it. */
export function onMismatchText(Peer: SSHPeer): string {
    switch (Peer.onMismatch) {
        case 'record':  return 'used, and recorded';
        case 'accept':  return 'used';
        default:        return 'refused';
    }
}


export const sshPeersPage: Page = {

    title: 'SSH peers',

    render({ root }) {

        const content = shell(root, {
            active:    '/configuration/ssh-peers',
            title:     'SSH peers',
            subtitle:  `The hosts this ${config.nodeName} keeps one SSH connection to, for everything that goes there over SSH.`,
            actions:   reloadButton(() => load())
        });

        render(content, html`<div class="loading">Loading ...</div>`);

        const mayChange = auth.can('ssh', 'edit');

        let cancelled = false;
        let current: SSHPeers | null = null;


        function draw(): void {

            if (current === null)
                return;

            const peers = current;

            render(content, html`

                ${mayChange ? nothing : html`
                    <div class="notice">
                        ${mayButNot('look at the SSH peers', 'change them')}
                    </div>
                `}

                <div class="cards stacked">

                    <section class="card" id="ssh-peers-key">

                        <h2><i class="fa-solid fa-key"></i> The key it signs in with</h2>

                        ${peers.clientPublicKey === null
                              ? html`<p class="hint">Made with the first peer: this ${config.nodeName} signs in at every peer with one key of its own.</p>`
                              : html`
                                <p class="hint">
                                    This ${config.nodeName} signs in at every peer with this key, under the login its entry names -
                                    <code>${peers.defaultUser}</code> where it names none. Enter it in that login's
                                    <code>authorized_keys</code> at each peer.
                                </p>
                                <p>
                                    <code class="public-key wrap" id="client-public-key">${peers.clientPublicKey}</code>
                                    <button type="button" class="btn small" data-copy="client-public-key"
                                            @click=${(event: Event) => void copy(peers.clientPublicKey!, event.currentTarget as HTMLElement)}>Copy</button>
                                </p>
                              `}

                    </section>

                    <section class="card" id="ssh-peers-list">

                        <h2><i class="fa-solid fa-network-wired"></i> Peers</h2>

                        <p class="hint">
                            One SSH connection to each, made when something needs it first and shared by everything that
                            goes there over SSH and says so: a time server's key exchange, a name server, OCPP, a file
                            transfer. A peer that is changed or taken out has its connection closed for all of them.
                            Saved in <span class="path">${peers.file}</span>, at most ${peers.maxPeers} of them.
                        </p>

                        <p class="form-error" role="alert" id="peers-error"></p>
                        <p class="hint" id="peers-note"></p>

                        ${peers.peers.length === 0
                              ? html`<p class="hint" id="no-peers">There is none yet.</p>`
                              : repeat(peers.peers, peer => peer.id, peer => peerView(peer))}

                        ${mayChange ? html`
                            <div class="form-actions">
                                <button type="button" class="btn primary" id="add-peer"
                                        ?disabled=${peers.peers.length >= peers.maxPeers}
                                        @click=${() => edit(null)}>Add a peer</button>
                            </div>
                        ` : nothing}

                    </section>

                </div>

            `);

        }


        /** One peer: where it is, what it is held to, how its connection stands. */
        function peerView(peer: SSHPeer): TemplateResult {

            const judgement = peer.hostKeyJudgement;

            return html`
                <div class="ssh-peer" data-peer="${peer.id}">

                    <h3><i class="fa-solid fa-server"></i> ${peer.id}</h3>

                    <dl class="facts">
                        <dt>Address</dt>      <dd><code>${peer.address}</code>, port ${peer.port}</dd>
                        <dt>Login</dt>        <dd><code>${peer.user ?? current!.defaultUser}</code>${peer.user === undefined ? ' - this node\'s own' : ''}</dd>
                        <dt>Host key</dt>     <dd class="held-to">${heldToText(peer)}; any other is ${onMismatchText(peer)}</dd>
                        <dt>Connection</dt>
                        <dd class="connection">
                            ${!peer.inUse
                                  ? `Not kept: its host is a peer of this ${config.nodeName} already, as something else.`
                                  : peer.connected ? 'Up' : 'Not up now - made when something needs it'}
                        </dd>
                        ${judgement !== null ? html`
                            <dt>Host key shown</dt>
                            <dd class="judgement">
                                <code class="fingerprint">${judgement.hostKey}</code>
                                ${judgement.matched ? 'believed' : judgement.accepted ? 'used, though nothing vouches for it' : 'refused'},
                                ${when(judgement.at)}: ${judgement.why}
                            </dd>
                        ` : nothing}
                        <dt>File server</dt>
                        <dd class="file-server">
                            ${peer.fileTransfers === undefined
                                  ? 'No'
                                  : html`${peer.fileTransfers.directions.map(direction => direction === 'upload' ? 'files sent there' : 'files fetched from there').join(' and ')}`}
                            - <a href="${toURL('/configuration/file-servers')}">File servers</a>
                        </dd>
                    </dl>

                    ${mayChange ? html`
                        <div class="form-actions">
                            <button type="button" class="btn small" data-edit="${peer.id}"   @click=${() => edit(peer)}>Change</button>
                            <button type="button" class="btn small danger" data-remove="${peer.id}" @click=${() => void remove(peer)}>Take it out</button>
                        </div>
                    ` : nothing}

                </div>
            `;

        }


        /** Add a peer, or change one, in a dialog: saved and in effect once its form is sent. */
        function edit(peer: SSHPeer | null): void {

            const dialog = document.createElement('dialog');

            dialog.className = 'test-dialog server-dialog';

            document.body.appendChild(dialog);

            /** Shut it and take it away - both, as not every browser fires "close". */
            const dismiss = (): void => { dialog.close(); dialog.remove(); };

            async function send(event: SubmitEvent): Promise<void> {

                event.preventDefault();

                const form   = event.currentTarget as HTMLFormElement;
                const entry  = peerOf(form);
                const error  = dialog.querySelector<HTMLElement>('#peer-form-error')!;

                if (typeof entry === 'string') {
                    error.textContent = entry;
                    return;
                }

                error.textContent = '';

                try
                {
                    current = await whileSaving(dialog, dialog.querySelector<HTMLElement>('#peer-form-note'), () => api.sshPeers.save(entry, peer === null));
                    dismiss();
                    draw();
                    say(current.notice ?? `${peer === null ? 'Added' : 'Saved'}, and in effect.`, '');
                }
                catch (failure)
                {
                    error.textContent = errorMessage(failure);
                }

            }

            render(dialog, html`

                <h2><i class="fa-solid fa-server"></i> ${peer === null ? 'A new SSH peer' : `The SSH peer ${peer.id}`}</h2>

                <form id="peer-form" class="form-stack" @submit=${(event: SubmitEvent) => void send(event)}>

                    <div class="form-row">
                        <label>Name
                            <input type="text" name="id" required spellcheck="false" autocomplete="off" maxlength="32"
                                   pattern="[A-Za-z0-9][A-Za-z0-9._\\-]*" ?readonly=${peer !== null}
                                   value="${peer?.id ?? ''}" />
                        </label>
                        <label>Login
                            <input type="text" name="user" spellcheck="false" autocomplete="off"
                                   placeholder="${current!.defaultUser}" value="${peer?.user ?? ''}" />
                        </label>
                    </div>

                    <div class="form-row">
                        <label>Host name or address
                            <input type="text" name="address" required spellcheck="false" autocomplete="off"
                                   value="${peer?.address ?? ''}" />
                        </label>
                        <label>Port
                            <input type="number" name="port" min="1" max="65535" placeholder="22"
                                   value="${peer === null || peer.port === 22 ? '' : peer.port}" />
                        </label>
                    </div>

                    <span class="hint">
                        One connection to a host: a time server or a name server at the same host that says "shared" goes
                        over it. Another host or port forgets the host keys adopted from SSHFP records.
                    </span>

                    <label>Host keys it may show
                        <textarea name="hostKeyPins" rows="2" spellcheck="false" autocomplete="off"
                                  placeholder="SHA256:... as ssh-keygen -l writes it, one to a line"
                                  .defaultValue=${(peer?.hostKeyPins ?? []).join('\n')}></textarea>
                        <span class="hint">Any one of them: a second one is a change of its key written down before it happens.</span>
                    </label>

                    <label>SSH CAs of its host certificate
                        <textarea name="hostCAs" rows="2" spellcheck="false" autocomplete="off"
                                  placeholder="SHA256:... of the CA's key, one to a line"
                                  .defaultValue=${(peer?.hostCAs ?? []).join('\n')}></textarea>
                        <span class="hint">
                            A host certificate for its name, valid now and signed by one of these CAs, believes it as a
                            pinned key does. A change of the keys or CAs here goes into the metrological log.
                        </span>
                    </label>

                    ${sshfpFields(peer ?? undefined)}

                    <label>Where the host key is none of them
                        <select name="onMismatch">
                            <option value="refuse" ?selected=${(peer?.onMismatch ?? 'refuse') === 'refuse'}>Refuse the peer</option>
                            <option value="record" ?selected=${peer?.onMismatch === 'record'}>Use it, and record it</option>
                            <option value="accept" ?selected=${peer?.onMismatch === 'accept'}>Use it</option>
                        </select>
                    </label>

                    <p class="form-error" role="alert" id="peer-form-error"></p>
                    <p class="hint"  id="peer-form-note"></p>

                    <div class="form-actions">
                        <button type="submit" class="btn primary">${peer === null ? 'Add it' : 'Save'}</button>
                        <button type="button" class="btn" id="peer-cancel" @click=${dismiss}>Cancel</button>
                    </div>

                </form>

            `);

            dialog.addEventListener('close',  dismiss);
            dialog.addEventListener('cancel', dismiss);

            dialog.showModal();

        }


        /** Take a peer out, once asked: its connection closes for everything that shared it. */
        async function remove(peer: SSHPeer): Promise<void> {

            if (!confirm(`Take out the SSH peer ${peer.id} (${peer.address})?\n\n` +
                         `Its connection closes, for everything that goes over it` +
                         (peer.fileTransfers !== undefined ? ', and the keys this node signs in with as a file server there are deleted' : '') +
                         '.'))
                return;

            say('', '');

            try
            {
                current = await whileSaving(content, content.querySelector<HTMLElement>('#peers-note'), () => api.sshPeers.remove(peer.id));
                draw();
                say(current.notice ?? `${peer.id} is taken out.`, '');
            }
            catch (failure)
            {
                say('', errorMessage(failure));
            }

        }


        /** What came of a change, below the list: lines of their own, which no draw writes into. */
        function say(Note: string, Problem: string): void {

            const note    = content.querySelector<HTMLElement>('#peers-note');
            const problem = content.querySelector<HTMLElement>('#peers-error');

            if (note    !== null) note.textContent    = Note;
            if (problem !== null) problem.textContent = Problem;

        }


        async function copy(Text: string, Button: HTMLElement): Promise<void> {
            const said = await copyText(Text);
            Button.textContent = said === 'Copied.' ? 'Copied' : 'Copy';
            Button.title       = said;
        }


        async function load(): Promise<void> {

            try
            {

                const loaded = await api.sshPeers.get();

                if (cancelled)
                    return;

                current = loaded;

                draw();
                say('', '');

            }
            catch (failure)
            {
                if (!cancelled)
                    render(content, html`
                        <div class="error-box">The SSH peers could not be loaded: ${errorMessage(failure)}</div>
                    `);
            }

        }

        // What is typed into the dialog and not sent yet: the page's forms
        // are the dialog's. Left, the page takes its dialog with it.
        const release = unsaved.heldBy(() => typedSinceDrawn(document.querySelector('#peer-form')));

        void load();

        return () => {
            cancelled = true;
            release();
            document.querySelector('#peer-form')?.closest('dialog')?.remove();
        };

    }

};
