import { nodeAPI, type FileTransferLogin, type SSHFileTransfers, type SSHPeer, type SSHPeers } from '../api/client';
import { auth } from '../auth';
import { toURL } from '../basePath';
import { config } from '../config';
import type { Page } from '../router';
import { mayButNot, reloadButton, shell } from '../shell';
import { typedSinceDrawn, unsaved } from '../unsaved';
import { copyText, errorMessage, whileSaving } from '../ui';
import { html, nothing, render, repeat, type TemplateResult } from '../view';

/**
 * The file servers of a node: those of its SSH peers that files may be sent
 * to and fetched from over "sftp://" - an OCPP GetLog, GetDiagnostics or
 * UpdateFirmware names one by host, port, login and path, and a request that
 * names anything else is refused (white paper "SFTP for Logfile Uploads and
 * Firmware Downloads"). "fileTransfers" of the peer's entry.
 *
 * What a peer may be used for is said here and nowhere else: in which
 * directions, under which logins, below which directories, and whether a
 * transfer under the peer's login is a channel of the node's connection to
 * it. Where and how the peer is reached, and what its host key is held to,
 * is the SSH peers page's.
 *
 * The node signs in at a file server with a key of its own per login, and
 * uses it only once somebody confirmed that the server holds it - a CSMS
 * that enrolled it, or an account here that entered it there. A look at the
 * page makes no key; a peer made a file server has its keys made at once, to
 * be entered there. A new key waits beside the one in use until it is
 * confirmed in turn.
 */

const api = nodeAPI();

/** The lines of a field: one entry to a line, empty lines left out. */
export function linesOf(Text: string): string[] {
    return Text.split(/\r?\n/).map(line => line.trim()).filter(line => line.length > 0);
}

/** What the dialog's form says the peer may be used for, or what is wrong with it. */
export function fileTransfersOf(Form: HTMLFormElement): SSHFileTransfers | string {

    const checked  = (name: string): boolean => Form.querySelector<HTMLInputElement>(`[name="${name}"]`)?.checked === true;
    const value    = (name: string): string  => Form.querySelector<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>(`[name="${name}"]`)?.value ?? '';

    const directions: SSHFileTransfers['directions'] = [
        ...(checked('upload')   ? [ 'upload'   as const ] : []),
        ...(checked('download') ? [ 'download' as const ] : [])
    ];

    if (directions.length === 0)
        return 'A file server takes files, gives them, or both: tick at least one.';

    const users          = linesOf(value('users'));
    const uploadPaths    = linesOf(value('uploadPaths'));
    const downloadPaths  = linesOf(value('downloadPaths'));

    if (directions.includes('upload')   && uploadPaths.length   === 0)
        return 'Files sent there go below a directory: name at least one.';

    if (directions.includes('download') && downloadPaths.length === 0)
        return 'Files fetched from there come from below a directory: name at least one.';

    return {
        directions,
        ...(users.length > 0                                       ? { users }          : {}),
        ...(directions.includes('upload')   ? { uploadPaths }   : {}),
        ...(directions.includes('download') ? { downloadPaths } : {}),
        ...(value('connection') === 'shared'                       ? { connection: 'shared' as const } : {})
    };

}

/** What the state of a key says, as the page says it. */
export function keyStateText(Login: FileTransferLogin): string {
    switch (Login.state) {
        case 'None':         return 'No key yet';
        case 'Unconfirmed':  return 'Not used yet: nobody confirmed that the file server holds it';
        case 'Rotating':     return 'In use; a new key waits to be confirmed';
        default:             return 'In use';
    }
}


export const fileServersPage: Page = {

    title: 'File servers',

    render({ root }) {

        const content = shell(root, {
            active:    '/configuration/file-servers',
            title:     'File servers',
            subtitle:  `The SSH peers this ${config.nodeName} sends files to and fetches them from over sftp://.`,
            actions:   reloadButton(() => load())
        });

        render(content, html`<div class="loading">Loading ...</div>`);

        const mayChange = auth.can('ssh', 'edit');

        let cancelled = false;
        let current: SSHPeers | null = null;


        function draw(): void {

            if (current === null)
                return;

            const servers = current.peers.filter(peer => peer.fileTransfers !== undefined);
            const others  = current.peers.filter(peer => peer.fileTransfers === undefined);

            render(content, html`

                ${mayChange ? nothing : html`
                    <div class="notice">
                        ${mayButNot('look at the file servers', 'change them')}
                    </div>
                `}

                <div class="cards stacked">

                    <section class="card" id="file-servers-list">

                        <h2><i class="fa-solid fa-folder-tree"></i> File servers</h2>

                        <p class="hint">
                            An <code>sftp://</code> URL in a request names a file server by its host and port, a login and a
                            path; one that names anything else is refused, and the host key is always the one the peer is
                            held to on the <a href="${toURL('/configuration/ssh-peers')}">SSH peers</a> page - never the
                            first one shown. In a directory, <code>{id}</code> stands for
                            <code>${current.defaultUser}</code>.
                        </p>

                        <p class="form-error" role="alert" id="file-servers-error"></p>
                        <p class="hint"  id="file-servers-note"></p>

                        ${servers.length === 0
                              ? html`<p class="hint" id="no-file-servers">None of the SSH peers is a file server.</p>`
                              : repeat(servers, peer => peer.id, peer => serverView(peer))}

                        ${mayChange ? html`
                            <div class="form-actions">
                                ${others.length === 0
                                      ? html`<span class="hint" id="no-other-peers">
                                                 A file server is an SSH peer: add one on the
                                                 <a href="${toURL('/configuration/ssh-peers')}">SSH peers</a> page first.
                                             </span>`
                                      : others.map(peer => html`
                                            <button type="button" class="btn small" data-make="${peer.id}"
                                                    @click=${() => edit(peer)}>Make ${peer.id} a file server</button>
                                        `)}
                            </div>
                        ` : nothing}

                    </section>

                </div>

            `);

        }


        /** One file server: what it may be used for, and the key for each of its logins. */
        function serverView(peer: SSHPeer): TemplateResult {

            const transfers = peer.fileTransfers!;
            const server    = peer.fileServer;

            return html`
                <div class="file-server" data-file-server="${peer.id}">

                    <h3><i class="fa-solid fa-server"></i> ${peer.id}</h3>

                    <dl class="facts">
                        <dt>Address</dt>        <dd><code>sftp://${peer.address}${peer.port === 22 ? '' : `:${peer.port}`}</code></dd>
                        <dt>Files</dt>          <dd>${transfers.directions.map(direction => direction === 'upload' ? 'sent there' : 'fetched from there').join(' and ')}</dd>
                        ${transfers.directions.includes('upload') ? html`
                            <dt>Sent below</dt>     <dd>${(transfers.uploadPaths   ?? []).map(path => html`<code>${path}</code> `)}</dd>
                        ` : nothing}
                        ${transfers.directions.includes('download') ? html`
                            <dt>Fetched from below</dt> <dd>${(transfers.downloadPaths ?? []).map(path => html`<code>${path}</code> `)}</dd>
                        ` : nothing}
                        <dt>Connection</dt>
                        <dd>${transfers.connection === 'shared'
                                  ? 'A transfer under the peer\'s login is a channel of the connection to the peer; under another login, one of its own'
                                  : 'One of its own for every transfer'}</dd>
                    </dl>

                    ${server?.problem
                          ? html`<div class="error-box" data-problem="${peer.id}">Not used: ${server.problem}.</div>`
                          : repeat(server?.logins ?? [], login => login.login, login => loginView(peer, login))}

                    ${mayChange ? html`
                        <div class="form-actions">
                            <button type="button" class="btn small" data-edit="${peer.id}" @click=${() => edit(peer)}>Change</button>
                            <button type="button" class="btn small danger" data-none="${peer.id}" @click=${() => void noFileServer(peer)}>No file server any more</button>
                        </div>
                    ` : nothing}

                </div>
            `;

        }


        /** The key for one login: to be entered at the file server, and confirmed once it is. */
        function loginView(peer: SSHPeer, login: FileTransferLogin): TemplateResult {

            return html`
                <div class="file-transfer-login" data-login="${peer.id}/${login.login}">

                    <h4><i class="fa-solid fa-user"></i> ${login.login}</h4>

                    <p class="key-state">${keyStateText(login)}</p>

                    ${login.publicKey !== null ? html`
                        <p>
                            <code class="public-key wrap">${login.publicKey}</code>
                            <button type="button" class="btn small" data-copy="key"
                                    @click=${(event: Event) => void copy(login.publicKey!, event.currentTarget as HTMLElement)}>Copy</button>
                        </p>
                        <p class="hint"><code class="fingerprint">${login.fingerprint}</code></p>
                    ` : nothing}

                    ${login.nextPublicKey !== null ? html`
                        <p class="hint">The new key, to be entered beside the one in use:</p>
                        <p>
                            <code class="public-key wrap">${login.nextPublicKey}</code>
                            <button type="button" class="btn small" data-copy="next-key"
                                    @click=${(event: Event) => void copy(login.nextPublicKey!, event.currentTarget as HTMLElement)}>Copy</button>
                        </p>
                        <p class="hint"><code class="fingerprint">${login.nextFingerprint}</code></p>
                    ` : nothing}

                    ${mayChange ? html`
                        <div class="form-actions">
                            ${login.state === 'None' ? html`
                                <button type="button" class="btn small" data-key="make"
                                        @click=${() => void key(peer, login, 'make')}>Make its key</button>
                            ` : nothing}
                            ${login.state === 'Unconfirmed' ? html`
                                <button type="button" class="btn small primary" data-key="confirm"
                                        @click=${() => void key(peer, login, 'confirm', login.publicKey!)}>It is entered there</button>
                            ` : nothing}
                            ${login.state === 'Rotating' ? html`
                                <button type="button" class="btn small primary" data-key="confirm-next"
                                        @click=${() => void key(peer, login, 'confirm', login.nextPublicKey!)}>The new key is entered there</button>
                            ` : nothing}
                            ${login.state === 'Unconfirmed' || login.state === 'Confirmed' ? html`
                                <button type="button" class="btn small" data-key="rotate"
                                        @click=${() => void key(peer, login, 'rotate')}>A new key</button>
                            ` : nothing}
                        </div>
                    ` : nothing}

                </div>
            `;

        }


        /** Make, confirm or rotate the key for a login - asked first where it changes what is used. */
        async function key(peer: SSHPeer, login: FileTransferLogin, action: 'make' | 'confirm' | 'rotate', publicKey?: string): Promise<void> {

            if (action === 'confirm' &&
                !confirm(`Is this key in the authorized_keys of ${login.login} at ${peer.address}?\n\n${publicKey}\n\n` +
                         `From now on it is used for every transfer there${login.state === 'Rotating' ? ', in the place of the key before' : ''}.`))
                return;

            if (action === 'rotate' &&
                !confirm(login.state === 'Confirmed'
                             ? `A new key for ${login.login} at ${peer.id}? The key in use stays in use until the new one is entered there and confirmed.`
                             : `A new key for ${login.login} at ${peer.id}? The key shown now is thrown away: nothing uses it yet.`))
                return;

            await change(() => api.sshPeers.fileTransferKey(peer.id, login.login, action, publicKey),
                         action === 'make'    ? `A key for ${login.login} at ${peer.id} is made: enter it there, then confirm it.`
                       : action === 'confirm' ? `The key for ${login.login} at ${peer.id} is in use.`
                       :                        `A new key for ${login.login} at ${peer.id} is made: enter it there, then confirm it.`);

        }


        /** Say that a peer is no file server any more, once asked: its keys go with it. */
        async function noFileServer(peer: SSHPeer): Promise<void> {

            if (!confirm(`${peer.id} is no file server any more?\n\nA request that names it is refused, and the keys this ${config.nodeName} signs in with there are deleted. The peer itself stays.`))
                return;

            await change(() => api.sshPeers.fileTransfers(peer.id, null), `${peer.id} is no file server any more.`);

        }


        /** Send a change, and say what came of it below the list. */
        async function change(Doing: () => Promise<SSHPeers>, Done: string): Promise<void> {

            say('', '');

            try
            {
                current = await whileSaving(content, content.querySelector<HTMLElement>('#file-servers-note'), Doing);
                draw();
                say(current.notice ?? Done, '');
            }
            catch (failure)
            {
                say('', errorMessage(failure));
            }

        }


        /** What a peer may be used for as a file server, in a dialog: saved and in effect once its form is sent. */
        function edit(peer: SSHPeer): void {

            const transfers = peer.fileTransfers;
            const dialog    = document.createElement('dialog');

            dialog.className = 'test-dialog server-dialog';

            document.body.appendChild(dialog);

            /** Shut it and take it away - both, as not every browser fires "close". */
            const dismiss = (): void => { dialog.close(); dialog.remove(); };

            async function send(event: SubmitEvent): Promise<void> {

                event.preventDefault();

                const said   = fileTransfersOf(event.currentTarget as HTMLFormElement);
                const error  = dialog.querySelector<HTMLElement>('#file-server-form-error')!;

                if (typeof said === 'string') {
                    error.textContent = said;
                    return;
                }

                error.textContent = '';

                try
                {
                    current = await whileSaving(dialog, dialog.querySelector<HTMLElement>('#file-server-form-note'), () => api.sshPeers.fileTransfers(peer.id, said));
                    dismiss();
                    draw();
                    say(current.notice ?? (transfers === undefined
                                               ? `${peer.id} is a file server: enter the key of each login there, then confirm it.`
                                               : 'Saved, and in effect.'), '');
                }
                catch (failure)
                {
                    error.textContent = errorMessage(failure);
                }

            }

            render(dialog, html`

                <h2><i class="fa-solid fa-folder-tree"></i> ${peer.id} as a file server</h2>

                <form id="file-server-form" class="form-stack" @submit=${(event: SubmitEvent) => void send(event)}>

                    <label class="checkbox">
                        <input type="checkbox" name="upload" ?checked=${transfers?.directions.includes('upload') ?? true} />
                        Files of this ${config.nodeName} may be sent there - logs, diagnostics
                    </label>

                    <label>Below these directories
                        <textarea name="uploadPaths" rows="2" spellcheck="false" autocomplete="off"
                                  placeholder="/upload/{id}/ - one to a line"
                                  .defaultValue=${(transfers?.uploadPaths ?? []).join('\n')}></textarea>
                    </label>

                    <label class="checkbox">
                        <input type="checkbox" name="download" ?checked=${transfers?.directions.includes('download') ?? false} />
                        Files may be fetched from there - firmware images
                    </label>

                    <label>Below these directories
                        <textarea name="downloadPaths" rows="2" spellcheck="false" autocomplete="off"
                                  placeholder="/firmware/ - one to a line"
                                  .defaultValue=${(transfers?.downloadPaths ?? []).join('\n')}></textarea>
                        <span class="hint">
                            Each with everything below it. A directory starts with <code>/</code>, or with <code>~/</code>
                            below the home directory of the login; <code>{id}</code> stands for
                            <code>${current!.defaultUser}</code>.
                        </span>
                    </label>

                    <label>Logins a request may name
                        <textarea name="users" rows="2" spellcheck="false" autocomplete="off"
                                  placeholder="${peer.user ?? current!.defaultUser} - one to a line"
                                  .defaultValue=${(transfers?.users ?? []).join('\n')}></textarea>
                        <span class="hint">None: only the peer's own. This ${config.nodeName} has a key of its own for each.</span>
                    </label>

                    <label>Connection
                        <select name="connection">
                            <option value="dedicated" ?selected=${transfers?.connection !== 'shared'}>One of its own for every transfer</option>
                            <option value="shared"    ?selected=${transfers?.connection === 'shared'}>Under the peer's login, a channel of the connection to the peer</option>
                        </select>
                    </label>

                    <p class="form-error" role="alert" id="file-server-form-error"></p>
                    <p class="hint"  id="file-server-form-note"></p>

                    <div class="form-actions">
                        <button type="submit" class="btn primary">Save</button>
                        <button type="button" class="btn" id="file-server-cancel" @click=${dismiss}>Cancel</button>
                    </div>

                </form>

            `);

            dialog.addEventListener('close',  dismiss);
            dialog.addEventListener('cancel', dismiss);

            dialog.showModal();

        }


        /** What came of a change, below the list: lines of their own, which no draw writes into. */
        function say(Note: string, Problem: string): void {

            const note    = content.querySelector<HTMLElement>('#file-servers-note');
            const problem = content.querySelector<HTMLElement>('#file-servers-error');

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
                        <div class="error-box">The file servers could not be loaded: ${errorMessage(failure)}</div>
                    `);
            }

        }

        // What is typed into the dialog and not sent yet: the page's forms
        // are the dialog's. Left, the page takes its dialog with it.
        const release = unsaved.heldBy(() => typedSinceDrawn(document.querySelector('#file-server-form')));

        void load();

        return () => {
            cancelled = true;
            release();
            document.querySelector('#file-server-form')?.closest('dialog')?.remove();
        };

    }

};
