
import { nodeAPI, type CertificateStore, type ListenerServerKeys, type ServerKey } from './api/client';
import { config } from './config';
import { errorMessage, formatTimestamp, inputValueOf, momentOfInput, whileSaving } from './ui';
import { html, nothing, repeat, type TemplateResult } from './view';
import type { CertificatesSection, SectionContext } from './pages/certificates';

/** The section, and whether it has anything to show: a page that keeps nothing says so, rather than show an empty card. */
export type ServerKeysSection<S extends CertificateStore = CertificateStore> = CertificatesSection<S> & { shows(): boolean };

const api = nodeAPI();

/**
 * The server keys of a node's listeners, on the "Server identities" page of
 * its store: keys the node made that a listener's clients may pin, each shown
 * in a self-signed carrier certificate made from it until - and after - a
 * certificate authority issues one for it.
 *
 * One card per listener (Achim, 2026-12-07): two, three or more keys, each
 * with an optional start and end, of which the newest one already valid is
 * presented. Nothing switches by itself: a key made with a start ahead gives
 * the clients time to learn its key pin, and is presented from then on; a key
 * whose end has passed is not presented again. The card lists the key pins
 * the clients are to have - those of every key that has not ended - and lets
 * whoever may change the certificates make a key and write a key's start and
 * end. What was issued for a key stands among the identities of the page like
 * every other, and here under its key as well.
 *
 * A listener is shown where it has a server key, or goes on serving the last
 * certificate it showed, or where the kind of node offers it one - its station
 * port, say, by "listeners".
 */


/** What the section is told by the page. */
export interface ServerKeysOptions {
    /** The listeners a key may be made for although none has been - a gateway's "ocpp". */
    listeners?:  readonly string[];
    /** What a listener is called on the page: the service, see usageName. */
    name?(listener: string):  string;
}


/** The key pin as it is read out: in groups of eight, so that two of them can be compared by eye. */
export function groupedKeyPin(KeyPin: string): string {
    return KeyPin.replace(/(.{8})(?=.)/g, '$1 ');
}

/** What a listener's card says it shows now. */
export function shownText(Keys: ListenerServerKeys): string {

    if (Keys.shown === null)
        return 'Nothing: every connection to it is refused.';

    return `'${Keys.shown.label}'` +
           (Keys.shown.presentedAs === 'carrier' ? ', the carrier of the key it presents' : '') +
           (Keys.pastTheirEnd                    ? ' - its end has passed, and it is presented all the same: no key is valid' : '') +
           (Keys.shown.keptOn                    ? ' - not valid, and shown all the same: nothing else is' : '') +
           '.';

}

/** From when until when a key is valid, as its row says it. */
export function windowText(Key: ServerKey): string {

    const from  = Key.noStartYet         ? 'no start yet'
                : Key.validFrom !== null ? `from ${formatTimestamp(Key.validFrom)}`
                :                          `from ${formatTimestamp(Key.createdAt)}, when it was made`;

    const until = Key.validUntil !== null ? `until ${formatTimestamp(Key.validUntil)}` : 'no end';

    return `${from}, ${until}`;

}

/** A listener with no key, as the node would say it. */
function none(Listener: string): ListenerServerKeys {
    return { listener: Listener, keepsServingLast: false, presented: null, pastTheirEnd: false, keyPins: [], current: null, next: null, shown: null, keys: [] };
}

/**
 * What an input of type datetime-local means as the node is sent it: a moment
 * in ISO 8601, null where it is empty - or undefined where it means nothing.
 */
function momentOf(Input: HTMLInputElement | null): string | null | undefined {

    const text = Input?.value.trim() ?? '';

    if (text.length === 0)
        return null;

    return momentOfInput(text)?.toISOString();

}

const chipOf: Record<ServerKey['state'], string> = {
    presented:  'on',
    valid:      '',
    ahead:      'warn',
    ended:      'off'
};


/**
 * The section the "Server identities" page draws for the server keys - see
 * pages/certificates.ts, which adds it to that page of every node.
 */
export function serverKeysSection<S extends CertificateStore = CertificateStore>(Context:  SectionContext<S>,
                                                                                  Options:  ServerKeysOptions = {}): ServerKeysSection<S> {

    /** What the node said last, by listener; null where it could not be asked. */
    let known: ListenerServerKeys[] | null = null;

    const nameOf = (listener: string) => Options.name?.(listener) ?? listener;

    /** Every listener there is a card for, in the order of their names. */
    function listeners(): ListenerServerKeys[] {

        const byName = new Map((known ?? []).map(keys => [ keys.listener, keys ] as const));

        for (const offered of Options.listeners ?? [])
            if (!byName.has(offered))
                byName.set(offered, none(offered));

        return [ ...byName.values() ].sort((a, b) => a.listener.localeCompare(b.listener));

    }

    function say(Listener: string, Error: string): void {
        Context.page.querySelector<HTMLElement>(`[data-server-keys="${Listener}"] [data-server-keys-error]`)?.replaceChildren(Error);
    }

    async function act(Listener: string, Doing: () => Promise<unknown>, Done: string): Promise<void> {

        const card   = Context.page.querySelector<HTMLElement>(`[data-server-keys="${Listener}"]`);
        const note   = card?.querySelector<HTMLElement>('[data-server-keys-note]') ?? null;
        const error  = card?.querySelector<HTMLElement>('[data-server-keys-error]') ?? null;

        if (error !== null)
            error.textContent = '';

        try
        {
            await whileSaving(Context.page, note, Doing);
            await Context.reload();
            Context.page.querySelector<HTMLElement>(`[data-server-keys="${Listener}"] [data-server-keys-note]`)?.replaceChildren(Done);
        }
        catch (e)
        {
            say(Listener, errorMessage(e));
        }

    }

    /** Make a key with the start and the end the card's form says. */
    function make(Listener: string): void {

        const card   = Context.page.querySelector<HTMLElement>(`[data-server-keys="${Listener}"]`);
        const from   = momentOf(card?.querySelector<HTMLInputElement>('[data-new-valid-from]')  ?? null);
        const until  = momentOf(card?.querySelector<HTMLInputElement>('[data-new-valid-until]') ?? null);

        if (from === undefined || until === undefined)
            return say(Listener, 'A start and an end are a date and a time of day, or nothing.');

        void act(Listener,
                 () => api.certificates.serverKeys.create(Listener, { validFrom: from, validUntil: until }),
                 from === null
                     ? 'The key was made and is presented from now on: hand its key pin to the clients that have not got it.'
                     : 'The key was made: hand its key pin to the clients before its start.');

    }

    /** Write the start and the end a key's row says. */
    function saveWindow(Listener: string, Key: ServerKey): void {

        const row    = Context.page.querySelector<HTMLElement>(`[data-server-keys="${Listener}"] [data-server-key="${Key.id}"]`);
        const from   = momentOf(row?.querySelector<HTMLInputElement>('[data-valid-from]')  ?? null);
        const until  = momentOf(row?.querySelector<HTMLInputElement>('[data-valid-until]') ?? null);

        if (from === undefined || until === undefined)
            return say(Listener, 'A start and an end are a date and a time of day, or nothing.');

        void act(Listener,
                 () => api.certificates.serverKeys.setWindow(Listener, Key.keyPin, { validFrom: from, validUntil: until }),
                 `The start and the end of the key ${Key.id} were written.`);

    }

    function keyRow(Listener: string, Key: ServerKey, May: boolean): TemplateResult {

        const valid = Key.issued.filter(entry => entry.active && !entry.expired && !entry.notYetValid);

        return html`
            <tr data-server-key="${Key.id}" data-state="${Key.state}">
                <td>
                    <span class="chip ${chipOf[Key.state]}">${Key.state}</span>
                </td>
                <td>
                    <code class="mono" data-key-pin="${Key.keyPin}" title="${Key.keyPinCurl}">${groupedKeyPin(Key.keyPin)}</code>
                    <div class="muted small">${Key.algorithm}, made ${formatTimestamp(Key.createdAt)}</div>
                </td>
                <td data-window>
                    <div class="small">${windowText(Key)}</div>
                    ${May ? html`
                        <div class="inline-form">
                            <label class="small">Start <input type="datetime-local" data-valid-from  .value=${Key.noStartYet ? '' : inputValueOf(Key.validFrom ?? undefined)}></label>
                            <label class="small">End   <input type="datetime-local" data-valid-until .value=${inputValueOf(Key.validUntil ?? undefined)}></label>
                            <button type="button" class="btn small" data-save-window
                                    @click=${() => saveWindow(Listener, Key)}>Save</button>
                        </div>
                    ` : nothing}
                </td>
                <td data-issued="${Key.issued.length}">
                    ${Key.issued.length === 0
                          ? html`<span class="muted">none issued: shown in its carrier</span>`
                          : html`${Key.issued.length} issued, ${valid.length} valid now`}
                </td>
            </tr>
        `;

    }

    function card(Keys: ListenerServerKeys): TemplateResult {

        const may = Context.mayChange;

        return html`
            <section class="card" data-server-keys="${Keys.listener}">

                <h2><i class="fa-solid fa-key"></i> Server keys of ${nameOf(Keys.listener)}</h2>

                <p class="hint">
                    Keys its clients may pin, each shown in a certificate made from it where no certificate issued for
                    it is valid, and each valid from its start until its end. Of the keys valid now, the newest one is
                    presented; nothing switches by itself. Give a new key a start ahead, and hand its key pin to the
                    clients before then; a key made without a start is presented at once. Where no key is valid, the one
                    whose end passed last is presented.
                    ${Keys.keepsServingLast ? html`Where nothing is valid, it goes on showing what it showed last.` : nothing}
                </p>

                <dl class="kv">
                    <dt>Shows</dt>
                    <dd data-shown>${shownText(Keys)}</dd>
                    <dt>Presented key</dt>
                    <dd>${Keys.presented !== null ? html`<code class="mono" data-presented-pin>${groupedKeyPin(Keys.presented)}</code>` : html`<span class="muted">none</span>`}</dd>
                    <dt>Key pins for its clients</dt>
                    <dd data-key-pins>${Keys.keyPins.length > 0
                            ? Keys.keyPins.map(pin => html`<div><code class="mono">${groupedKeyPin(pin)}</code></div>`)
                            : html`<span class="muted">none</span>`}</dd>
                </dl>

                ${Keys.keys.length > 0 ? html`
                    <table class="table">
                        <thead><tr><th>State</th><th>Key pin</th><th>Valid</th><th>Certificates</th></tr></thead>
                        <tbody>${repeat(Keys.keys, key => key.id, key => keyRow(Keys.listener, key, may))}</tbody>
                    </table>
                ` : nothing}

                <div class="form-actions">
                    ${may ? html`
                        <label class="small">Start <input type="datetime-local" data-new-valid-from></label>
                        <label class="small">End   <input type="datetime-local" data-new-valid-until></label>
                    ` : nothing}
                    <button type="button" class="btn small" data-make-server-key ?disabled=${!may}
                            title="Without a start, the new key is presented at once: clients that pinned only the keys before are refused from their next connection on"
                            @click=${() => make(Keys.listener)}>
                        Make a key
                    </button>
                    <span class="form-notice" role="status" data-server-keys-note></span>
                    <span class="form-error"  role="alert"  data-server-keys-error></span>
                </div>

                ${may ? nothing : html`<p class="hint">Making a key and writing its start and end are for whoever may change the certificates of this ${config.nodeName}.</p>`}

            </section>
        `;

    }

    return {

        below:  'presents',
        page:   'serverIdentities',

        shows:  () => listeners().length > 0,

        // A node that cannot say - an older one, or a refusal - is shown no
        // server keys, and the rest of the page all the same.
        load:   async () => {
                    try         { known = (await api.certificates.serverKeys.all()).listeners; }
                    catch (_)   { known = null; }
                },

        draw:   () => {

                    const all = listeners();

                    return all.length === 0
                               ? html``
                               : html`<div data-server-keys-section>${repeat(all, keys => keys.listener, keys => card(keys))}</div>`;

                }

    };

}
