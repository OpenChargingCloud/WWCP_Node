import type { NTSServerSSH } from '../api/client';
import { config } from '../config';
import { html, nothing, type TemplateResult } from '../view';
import { readSSHFPFields, sshfpFields } from './sshfp';

/**
 * The "ssh" block of a time server or a name server, as a dialog shows it
 * and reads it back: how it is reached over SSH, and what its host key is
 * held to - pinned keys, and SSH CAs whose host certificates for its name
 * believe it (Achim, 2026-12-09). A change of the keys or CAs goes into the
 * metrological log, by whoever made it; so do the host certificate a server
 * is believed by first, every other one after it, and another CA. Where
 * neither is set, the SSHFP records of its name may name its host key, as far
 * as they are believed (Achim, 2026-12-10); the keys adopted from them are
 * shown, and can only be forgotten.
 */

/** What the fieldset is drawn for. */
export interface SSHBlockContext {
    /** "time server" or "name server", as the hints say it. */
    what:          string;
    /** The user name signed in under where none is written; null where it is the node's name. */
    usualUser:     string | null;
    /** Whether "not over SSH" is offered: for a time server, whose mode says it; not for a name server, whose transport does. */
    offerNone:     boolean;
    /** What goes over SSH, as the hint says it: "its key exchange". */
    goesOverSSH:   string;
}

/** The entries of a field of fingerprints: separated by commas, semicolons, spaces or line breaks. */
export function entriesOf(text: string): string[] {
    return text.split(/[\s,;]+/).filter(entry => entry !== '');
}

/** The fieldset, filled from the block the server has: none for a server not over SSH. */
export function sshFieldset(ssh: NTSServerSSH | null | undefined, context: SSHBlockContext): TemplateResult {

    const connection = ssh == null ? (context.offerNone ? '' : 'dedicated') : ssh.connection ?? 'dedicated';

    return html`
        <fieldset class="ssh-block">

            <legend>Over SSH</legend>

            <label>Connection
                <select name="sshConnection">
                    ${context.offerNone
                          ? html`<option value="" ?selected=${connection === ''}>Not over SSH</option>`
                          : nothing}
                    <option value="dedicated" ?selected=${connection === 'dedicated'}>An SSH connection of its own</option>
                    <option value="shared"    ?selected=${connection === 'shared'}>The connection shared with the SSH peer of its host</option>
                </select>
                <span class="hint">
                    Over SSH ${context.goesOverSSH} goes in an SSH session of the ${context.what}'s host. Shared, it goes
                    over the connection this ${config.nodeName} keeps to that host as its SSH peer, with the peer's login and the host
                    keys the peer is held to - and none of the fields below counts.
                </span>
            </label>

            <div class="form-row">
                <label>Port
                    <input type="number" name="sshPort" min="1" max="65535" placeholder="22"
                           value="${ssh?.port ?? ''}" />
                </label>
                <label>User
                    <input type="text" name="sshUser" spellcheck="false" autocomplete="off"
                           placeholder="${context.usualUser ?? 'the name of this node'}" value="${ssh?.user ?? ''}" />
                </label>
            </div>

            <label>Host keys it may show
                <textarea name="sshHostKeyPins" rows="2" spellcheck="false" autocomplete="off"
                          placeholder="SHA256:... as ssh-keygen -l writes it, one to a line"
                          .defaultValue=${(ssh?.hostKeyPins ?? []).join('\n')}></textarea>
                <span class="hint">Any one of them: a second one is a change of its key written down before it happens.</span>
            </label>

            <label>SSH CAs of its host certificate
                <textarea name="sshHostCAs" rows="2" spellcheck="false" autocomplete="off"
                          placeholder="SHA256:... of the CA's key, one to a line"
                          .defaultValue=${(ssh?.hostCAs ?? []).join('\n')}></textarea>
                <span class="hint">
                    A host certificate (an OpenSSH certificate) for its name, valid now and signed by one of these CAs,
                    believes it as a pinned key does - beside the keys above. The first certificate it is believed with,
                    every other one after it and another CA go into the metrological log; another certificate than before
                    is told to a CSMS. A change of the keys or CAs here goes into the metrological log too.
                </span>
            </label>

            ${sshfpFields(ssh ?? undefined)}

            <label>Where the host key is none of them
                <select name="sshOnMismatch">
                    <option value="refuse" ?selected=${(ssh?.onMismatch ?? 'refuse') === 'refuse'}>Refuse the server</option>
                    <option value="record" ?selected=${ssh?.onMismatch === 'record'}>Use it, and record it</option>
                    <option value="accept" ?selected=${ssh?.onMismatch === 'accept'}>Use it</option>
                </select>
            </label>

        </fieldset>
    `;

}

/**
 * The block as the fieldset of the form says it: undefined where the server is
 * not over SSH, { connection: "shared" } where it goes over the shared
 * connection, and otherwise what is written, without what says the usual -
 * and without the host keys adopted from SSHFP records, which the node keeps,
 * unless they are to be forgotten.
 */
export function readSSHFieldset(form: HTMLFormElement): NTSServerSSH | undefined {

    const value      = (name: string) => form.querySelector<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>(`[name="${name}"]`)?.value ?? '';

    const connection = value('sshConnection');

    if (connection === '')
        return undefined;

    if (connection === 'shared')
        return { connection: 'shared' };

    const ssh: NTSServerSSH = {};

    const port       = value('sshPort').trim();
    const user       = value('sshUser').trim();
    const pins       = entriesOf(value('sshHostKeyPins'));
    const cas        = entriesOf(value('sshHostCAs'));
    const onMismatch = value('sshOnMismatch');

    if (port.length > 0 && Number(port) !== 22)    ssh.port         = Number(port);
    if (user.length > 0)                           ssh.user         = user;
    if (pins.length > 0)                           ssh.hostKeyPins  = pins;
    if (cas.length  > 0)                           ssh.hostCAs      = cas;
    if (onMismatch === 'record' || onMismatch === 'accept')
                                                   ssh.onMismatch   = onMismatch;

    return { ...ssh, ...readSSHFPFields(form) };

}
