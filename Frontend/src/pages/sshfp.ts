import { html, nothing, type TemplateResult } from '../view';

/**
 * SSH host keys from SSHFP records (RFC 4255), as the pages show them and
 * read them back (white paper "SSH Host Key Fingerprints in the DNS", Achim,
 * 2026-12-10): where an SSH server is held to no pinned key and no CA, the
 * node looks up the SSHFP records of the name it dials and pins the host key
 * the server shows once one of them names it - only as far as the level says
 * it may believe them.
 *
 * The pins it adopted so are the node's to write: a page shows them, and can
 * only forget them. It never sends them back as it read them - the node keeps
 * them where a save says nothing of them, and a page loaded before the
 * records changed would put the old ones back.
 */

/** How far SSHFP records are believed: left out, "dnssec". */
export type SSHFPLevel   = 'off' | 'any' | 'resolver' | 'dnssec';

/** What a change of the records comes to: left out, "follow". */
export type SSHFPUpdates = 'keep' | 'follow' | 'followAndReport';

export const defaultSSHFPLevel:   SSHFPLevel   = 'dnssec';
export const defaultSSHFPUpdates: SSHFPUpdates = 'follow';

/** The SSHFP settings of an SSH client, as the node writes them. */
export interface SSHFPSettings {
    sshfp?:             SSHFPLevel;
    sshfpUpdates?:      SSHFPUpdates;
    /** The host keys adopted from the records; the node's to write. */
    sshfpHostKeyPins?:  string[];
}

/** The level as a page says it. */
export function sshfpLevelText(level: SSHFPLevel | undefined): string {
    switch (level ?? defaultSSHFPLevel) {
        case 'off':       return 'not asked';
        case 'any':       return 'any answer';
        case 'resolver':  return 'signed, as its name server says';
        default:          return 'signed, checked by DNSSEC';
    }
}

/**
 * Whether a server dialled by this name or address can have SSHFP records, as
 * the node says it: a name has; an address has not, nor a name of Multicast
 * DNS, nor "localhost" and "invalid" and the names below them (RFC 6761).
 */
export function sshfpMayName(host: string | undefined | null): boolean {

    const name = (host ?? '').trim().replace(/\.$/, '').toLowerCase();

    if (name === '' || name.startsWith('[') || /^[0-9.]+$/.test(name) || name.includes(':'))
        return false;

    return ![ 'local', 'localhost', 'invalid' ].some(top => name === top || name.endsWith(`.${top}`));

}

/** Whether SSHFP records can name the host key of a server dialled so. */
export function sshfpCanName(settings: SSHFPSettings | undefined, host: string | undefined | null): boolean {
    return (settings?.sshfp ?? defaultSSHFPLevel) !== 'off' && sshfpMayName(host);
}

/**
 * What a server held to no pinned key and no CA is held to, as a sentence
 * says it: the SSHFP records of its name and the host keys adopted from them,
 * or null where they can name none.
 */
export function sshfpHeldToText(settings: SSHFPSettings | undefined, host: string | undefined | null): string | null {

    if (!sshfpCanName(settings, host))
        return null;

    const adopted = settings?.sshfpHostKeyPins ?? [];

    return adopted.length > 0
               ? `held to ${adopted.join(', ')} from its SSHFP records (${sshfpLevelText(settings?.sshfp)})`
               : `held to the SSHFP records of its name (${sshfpLevelText(settings?.sshfp)}): refused until one names its key`;

}

/** The settings without the adopted host keys, as a page sends an entry back. */
export function withoutAdoptedPins<T extends SSHFPSettings>(settings: T): T {
    const { sshfpHostKeyPins: _, ...rest } = settings;
    return rest as T;
}

/** What the fields are drawn for. */
export interface SSHFPFieldsContext {
    /** Whether the fields can be changed. */
    mayChange?:  boolean;
    /** What a replaced key is reported to: "the CSMS". */
    reportedTo?: string;
    /** What the hint begins with, where the fields count for some entries only. */
    onlyFor?:    TemplateResult;
}

/**
 * The fields of the SSHFP settings: how far the records are believed, what a
 * change of them comes to, and the host keys adopted from them, which can only
 * be forgotten.
 */
export function sshfpFields(settings: SSHFPSettings | undefined, context: SSHFPFieldsContext = {}): TemplateResult {

    const level    = settings?.sshfp        ?? defaultSSHFPLevel;
    const updates  = settings?.sshfpUpdates ?? defaultSSHFPUpdates;
    const adopted  = settings?.sshfpHostKeyPins ?? [];
    const disabled = context.mayChange === false;
    const csms     = context.reportedTo ?? 'the CSMS';

    return html`
        <label>SSHFP records of its name
            <select name="sshfp" ?disabled=${disabled}>
                <option value="dnssec"   ?selected=${level === 'dnssec'}>Believed where DNSSEC checks them</option>
                <option value="resolver" ?selected=${level === 'resolver'}>Believed where its name server says they are signed</option>
                <option value="any"      ?selected=${level === 'any'}>Believed as they come - test benches only</option>
                <option value="off"      ?selected=${level === 'off'}>Not asked</option>
            </select>
            <span class="hint">
                ${context.onlyFor ? html`${context.onlyFor} ` : nothing}Where no host key is pinned and no CA is set,
                the SSHFP records of the name dialled (RFC 4255) are looked up, and the key its server shows is pinned
                once a record names it. A believed answer counts as a pinned key - so believe only what is checked:
                with DNSSEC, the signatures are checked here, up to the root; with its name server, an encrypted name
                server's word that it checked them is taken; as they come, any answer is, which anybody on the way can
                forge. Never asked for an address, <code>localhost</code>, <code>.local</code> or <code>.invalid</code>;
                a name server's own records only through the other name servers.
            </span>
        </label>

        <label>Where they change
            <select name="sshfpUpdates" ?disabled=${disabled}>
                <option value="follow"          ?selected=${updates === 'follow'}>Follow them, in the metrological log</option>
                <option value="followAndReport" ?selected=${updates === 'followAndReport'}>Follow them, and tell ${csms}</option>
                <option value="keep"            ?selected=${updates === 'keep'}>Keep the key adopted</option>
            </select>
            <span class="hint">
                Only a key adopted from the records is followed, never one pinned here. A key followed from records
                not checked by DNSSEC is always told to ${csms}.
            </span>
        </label>

        ${adopted.length > 0 ? html`
            <label class="checkbox">
                <input type="checkbox" name="sshfpForget" ?disabled=${disabled} />
                Forget the host keys adopted from its SSHFP records
                <span class="hint">
                    <code class="wrap" data-sshfp-adopted>${adopted.join(', ')}</code> - the next connection looks the
                    records up again.
                </span>
            </label>
        ` : nothing}
    `;

}

/**
 * The settings as the fields of the form say them: what is not the usual -
 * or, where the node keeps what a save leaves out, as an ssh:// connection
 * does, everything - and the adopted host keys as an empty list where they
 * are to be forgotten, and not at all otherwise, so that the node keeps them.
 * Undefined where the form has no such fields.
 */
export function readSSHFPFields(form: HTMLFormElement, everything = false): SSHFPSettings | undefined {

    const level   = form.querySelector<HTMLSelectElement>('[name="sshfp"]');
    const updates = form.querySelector<HTMLSelectElement>('[name="sshfpUpdates"]');

    if (level === null && updates === null)
        return undefined;

    const settings: SSHFPSettings = {};

    if (level   !== null && (everything || level.value   !== defaultSSHFPLevel))    settings.sshfp        = level.value   as SSHFPLevel;
    if (updates !== null && (everything || updates.value !== defaultSSHFPUpdates))  settings.sshfpUpdates = updates.value as SSHFPUpdates;

    if (form.querySelector<HTMLInputElement>('[name="sshfpForget"]')?.checked === true)
        settings.sshfpHostKeyPins = [];

    return settings;

}
