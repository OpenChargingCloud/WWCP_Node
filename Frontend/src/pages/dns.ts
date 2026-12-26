import { nodeAPI, type Certificate, type DNSConfiguration, type DNSOverTLSStatus, type DNSPushInventory, type DNSQueryResult, type DNSSECSettings, type DNSServer, type DNSUpdate, type MulticastDNS } from '../api/client';
import { auth } from '../auth';
import { toURL } from '../basePath';
import { config } from '../config';
import { must } from '../html';
import type { Page } from '../router';
import { mayButNot, reloadButton, shell } from '../shell';
import { errorMessage, formatTimestamp, formatValue, humanizeKey, numberField, numberFrom, whileSaving } from '../ui';
import { typedSinceDrawn, unsaved } from '../unsaved';
import { html, live, nothing, render, repeat, type TemplateResult } from '../view';
import { allServersTake, entryOf, isEncrypted, isListed, isOverOCPP, isOverSSH, onThePage, oneServerTakes, sentOf, takesClientCertificate, type ListedDNSServer } from './dnsServers';
import { sshHeldToText } from './ntsServers';
import { readSSHFieldset, sshFieldset } from './sshBlock';
import { keysOf, pinsIn, saysAnything, withPins, type StoreOffers } from './pins';
import { certificateVerdictView, heldToView, judgementView, pinsFieldset, readPinsFieldset, shownView, storeOffers } from './pinViews';

/**
 * How this node resolves names.
 *
 * Everything on this page takes effect the moment it is saved, for everything
 * inside the node that resolves anything - the name servers included, which
 * are exchanged in the client rather than in a copy of it. Nothing here waits
 * for a restart.
 *
 * Switching name resolution off takes the servers away from the client, which
 * is what off means: a query then fails at once instead of quietly going to
 * whatever the machine happens to have configured.
 *
 * A name server asked over TLS or HTTPS shows a certificate, and its row says
 * what the node made of it and what it is held to; a dialog changes the
 * latter in the list on screen, which is saved with everything else. Over TLS
 * the same dialog chooses the client certificate the server is shown.
 *
 * The servers are the file's once a list was saved, and otherwise the ones
 * the node was started with - the operating system's, where it looked for
 * them. A button under the list goes back to those, and takes the list out of
 * the file.
 *
 * Drawn by view.ts: a draw changes only what differs, so what is typed into
 * the settings stays while the list of servers is edited above them, and the
 * other way round.
 */

const api = nodeAPI();

export const dnsPage: Page = {

    title: 'DNS client',

    render({ root }) {

        const content = shell(root, {
            active:    '/configuration/dns',
            title:     'DNS client',
            subtitle:  `How this ${config.nodeName} resolves names.`,
            actions:   reloadButton(() => load())
        });

        render(content, html`<div class="loading">Loading ...</div>`);

        const mayChange  = auth.can('dns', 'edit');
        const mayTest    = auth.can('dns', 'run');

        let cancelled    = false;
        let current: DNSConfiguration | null = null;

        /** The servers on screen; edited as a list and sent as one value. */
        let servers: ListedDNSServer[] = [];

        /**
         * Which row is which server's: a row keeps its server across a draw,
         * so that removing the one above does not leave what was typed into
         * this one in the row of the next.
         */
        const keys    = new WeakMap<DNSServer, number>();
        let   nextKey = 0;

        function keyOf(server: DNSServer): number {
            let key = keys.get(server);
            if (key === undefined)
                keys.set(server, key = nextKey++);
            return key;
        }

        /**
         * The roots and server certificates the store keeps for the name
         * servers, to be picked in a server's dialog and to name a pinned
         * fingerprint by - or null where this person may not read the store.
         */
        let offers: StoreOffers | null = null;

        /**
         * What was last typed into the test, and which record types are
         * picked: the dialog is made anew for every lookup, and these carry
         * from one to the next.
         */
        let testName: string = '';
        let testTypes: string[] = ['A', 'AAAA'];

        /**
         * What the node holds at its name servers, loaded beside the
         * configuration - or null where it could not be read: the page is the
         * configuration's, and this is shown, never changed, here.
         */
        let inventory: DNSPushInventory | null = null;


        function draw(): void {

            if (current === null)
                return;

            const configuration = current;

            render(content, html`

                ${mayChange ? nothing : html`
                    <div class="notice">
                        ${mayButNot('look at the name resolution', 'change it')}
                    </div>
                `}

                <div class="cards stacked">

                    <section class="card">

                        <h2><i class="fa-solid fa-power-off"></i> Name resolution</h2>

                        <label class="switch">
                            <input type="checkbox" id="enabled"
                                   .checked=${live(configuration.enabled)}
                                   ?disabled=${!mayChange}
                                   @change=${(event: Event) => void save({ enabled: (event.target as HTMLInputElement).checked })} />
                            <span>${configuration.enabled ? 'switched on' : 'switched off'}</span>
                        </label>

                        <p class="hint">
                            Switched off, this ${config.nodeName} asks nobody: the name servers are taken away from
                            the client, so anything that tries to resolve a name fails at once and says
                            why, instead of falling back to whatever this machine has configured.
                        </p>

                    </section>

                    <section class="card" id="name-servers">
                        ${serversView(configuration)}
                    </section>

                    <section class="card">

                        <h2><i class="fa-solid fa-sliders"></i> Settings</h2>

                        <form id="dns-form" class="form-stack" @submit=${onSave}>

                            <label class="checkbox">
                                <input type="checkbox" name="encryptedOnly" ?checked=${configuration.settings.encryptedOnly} ?disabled=${!mayChange} />
                                Only encrypted name servers
                                <span class="hint">
                                    Ask only the servers reached over TLS or HTTPS. Those in clear text stay in the list
                                    and are not asked, and none can be added.
                                </span>
                            </label>

                            <label class="checkbox">
                                <input type="checkbox" name="useCache" ?checked=${configuration.settings.useCache} ?disabled=${!mayChange} />
                                Use the cache
                                <span class="hint">Answer from what was already asked, for as long as its time to live says.</span>
                            </label>

                            <label class="checkbox">
                                <input type="checkbox" name="dnssecOK" ?checked=${configuration.settings.dnssecOK} ?disabled=${!mayChange} />
                                DNSSEC OK
                                <span class="hint">Ask the server for the signatures, by setting the DO bit.</span>
                            </label>

                            <label class="checkbox">
                                <input type="checkbox" name="followCNAMEs" ?checked=${configuration.settings.followCNAMEs} ?disabled=${!mayChange} />
                                Follow CNAMEs
                            </label>

                            <label>Recursion desired
                                <select name="recursionDesired" ?disabled=${!mayChange}>
                                    <option value=""      ?selected=${configuration.settings.recursionDesired === null}>leave it to the server</option>
                                    <option value="true"  ?selected=${configuration.settings.recursionDesired === true}>yes</option>
                                    <option value="false" ?selected=${configuration.settings.recursionDesired === false}>no</option>
                                </select>
                            </label>

                            <label>Query timeout in seconds
                                <input type="number" name="queryTimeoutSeconds" min="0.1" max="${configuration.limits.maxQueryTimeout}"
                                       step="0.1" value="${configuration.settings.queryTimeoutSeconds}" ?disabled=${!mayChange} />
                            </label>

                            <label>Maximum CNAME follows
                                <input type="number" name="maxCNAMEFollows" min="0" max="255" value="${configuration.settings.maxCNAMEFollows}" ?disabled=${!mayChange} />
                            </label>

                            <label>Maximum retries
                                <input type="number" name="maxRetries" min="0" max="255" value="${configuration.settings.maxRetries}" ?disabled=${!mayChange} />
                            </label>

                            <div class="form-actions">
                                <button type="submit" class="btn primary" ?disabled=${!mayChange}>Save</button>
                                <span id="form-note"  class="form-notice" role="status"></span>
                                <span id="form-error" class="form-error"  role="alert"></span>
                            </div>

                            <span class="hint">Saved to <span class="path">${configuration.file}</span>, and in effect at once.</span>

                        </form>

                    </section>

                    ${inventory !== null ? html`
                        <section class="card" id="dns-push">
                            ${pushView(inventory)}
                        </section>
                    ` : nothing}

                    ${configuration.tlsStatus !== undefined ? html`
                        <section class="card" id="dns-tls">
                            ${tlsView(configuration.tlsStatus)}
                        </section>
                    ` : nothing}

                    ${configuration.dnssec !== undefined ? html`
                        <section class="card" id="dnssec">
                            ${dnssecView(configuration.dnssec, configuration.dnssecStatus ?? 'Off')}
                        </section>
                    ` : nothing}

                    ${configuration.multicast !== undefined ? html`
                        <section class="card" id="multicast">
                            ${multicastView(configuration.multicast)}
                        </section>
                    ` : nothing}

                    <section class="card">

                        <h2><i class="fa-solid fa-vial"></i> Test</h2>

                        <p class="hint">
                            Ask for a name - or an address, which is turned around and asked as a reverse
                            lookup. Every step is written to the log, so the Logs page of anybody watching
                            shows it too.
                        </p>

                        <div class="form-actions">
                            <button type="button" class="btn primary" id="look-up" ?disabled=${!mayTest} @click=${() => lookUp(null)}>
                                Look something up
                            </button>
                        </div>

                        <p class="hint">
                            ${mayTest
                                  ? html`
                                        This asks the way the ${config.nodeName} asks for anything: all of the servers
                                        above at once, and the first usable answer wins. To find out what one
                                        particular server says, use the button on its own row.
                                    `
                                  : html`Looking something up needs a role that may run queries.`}
                        </p>

                    </section>

                    <section class="card">
                        <h2><i class="fa-solid fa-circle-info"></i> Fixed when the client was made</h2>
                        <div class="kv-list">
                            ${Object.entries(configuration.fixed).map(([key, value]) => html`
                                <div class="kv">
                                    <span class="k">${humanizeKey(key)}</span>
                                    <span class="v">${formatValue(value)}</span>
                                </div>
                            `)}
                        </div>
                        <p class="hint">Changing these means making another client, which means restarting the ${config.nodeName}.</p>
                    </section>

                </div>

            `);

        }


        /** The name servers, one row each - and under a row over TLS or HTTPS, its certificate. */
        function serversView(configuration: DNSConfiguration): TemplateResult {

            // All of them are asked at once, and the first answer wins: beside
            // one reached over TLS, one asked in clear text is where whoever is
            // on the path answers first (Secure DNS paper, section 2.4).
            // One over an OCPP connection is as encrypted as its connection,
            // which the Connections page says: neither here nor there.
            const listed       = servers.filter(server => isListed(server) && !isOverOCPP(server));
            const inClearText  = listed.filter(server => !isEncrypted(server.transport));
            const mixed        = !configuration.settings.encryptedOnly && inClearText.length > 0 && inClearText.length < listed.length;

            return html`

                <h2><i class="fa-solid fa-server"></i> Name servers</h2>

                ${mixed
                      ? html`<div class="notice" id="mixed-transports">
                                 ${inClearText.map(server => server.address).join(', ')}
                                 ${inClearText.length === 1 ? 'is' : 'are'} asked in clear text beside servers reached
                                 over TLS or HTTPS. All of them are asked at once, so whoever answers first on the
                                 path answers for all of them: tick <em>Only encrypted name servers</em> below, or
                                 reach every server encrypted.
                             </div>`
                      : nothing}

                <div class="server-list" id="servers">
                    ${servers.length === 0
                          ? html`<p class="muted small">No name server configured.</p>`
                          : repeat(servers, keyOf, (server, index) => serverView(server, index))}
                </div>

                <div class="form-actions">
                    <button type="button" id="add-server" class="btn"
                            ?disabled=${!mayChange || servers.length >= configuration.limits.maxServers}
                            @click=${addServer}>
                        Add a server
                    </button>
                    <span class="hint">At most ${configuration.limits.maxServers}. They are asked in parallel; the first usable answer wins.</span>
                </div>

                <div class="form-actions">
                    ${configuration.serversFrom === 'file'
                          ? html`<button type="button" id="back-to-start" class="btn" ?disabled=${!mayChange} @click=${backToStart}>
                                     Back to the servers it was started with
                                 </button>`
                          : nothing}
                    <span id="servers-note"  class="form-notice" role="status"></span>
                    <span id="servers-error" class="form-error"  role="alert"></span>
                </div>

                ${configuration.serversFrom === 'file'
                      ? html`<p class="hint" id="servers-from">
                                 Saved in <span class="path">${configuration.file}</span>. Going back takes them out of it,
                                 and asks the ones this ${config.nodeName} was started with again - the operating
                                 system's, where it looked for them - held to no certificate.
                             </p>`
                      : configuration.serversFrom === 'start'
                            ? html`<p class="hint" id="servers-from">
                                       These are the ones this ${config.nodeName} was started with - the operating
                                       system's, where it looked for them. Saved, they are written into
                                       <span class="path">${configuration.file}</span>.
                                   </p>`
                            : nothing}

            `;

        }


        /** One name server: its address, port and transport, and what can be done with it. */
        function serverView(server: DNSServer, index: number): TemplateResult {

            const configuration  = current!;
            const encrypted      = isEncrypted(server.transport);
            const overOCPP       = isOverOCPP(server);

            return html`
                <div class="server-entry">

                    <div class="server-row" data-index="${index}">
                        ${overOCPP ? ocppConnectionView(server, index, configuration) : nothing}
                        <input type="text" data-field="address" ?hidden=${overOCPP} data-index="${index}"
                               value="${server.address}" placeholder="address or host name"
                               title="${server.id !== undefined ? `Its id is ${server.id}, which a CSMS knows it by, whatever its address becomes.` : 'A new name server'}"
                               ?disabled=${!mayChange}
                               @input=${(event: Event) => { server.address = (event.target as HTMLInputElement).value; }} />
                        <input type="number" data-field="port" data-index="${index}" ?hidden=${overOCPP}
                               value="${server.port ?? ''}" min="1" max="65535" class="port"
                               ?disabled=${!mayChange}
                               @input=${(event: Event) => { server.port = numberFrom((event.target as HTMLInputElement).value); }} />
                        <select data-field="transport" data-index="${index}" ?disabled=${!mayChange}
                                @change=${(event: Event) => changeTransport(server, (event.target as HTMLSelectElement).value)}>
                            ${configuration.limits.transports.map(transport => html`
                                <option value="${transport}" ?selected=${transport === server.transport}>${transport}</option>
                            `)}
                        </select>
                        ${encrypted
                              ? html`<button type="button" class="btn small" data-pins="${index}"
                                             title="${certificatesTitle(server)}" aria-label="${certificatesTitle(server)}"
                                             ?disabled=${!mayChange}
                                             @click=${() => editPins(server)}>
                                         <i class="fa-solid fa-certificate"></i>
                                     </button>`
                              : nothing}
                        ${isOverSSH(server)
                              ? html`<button type="button" class="btn small" data-ssh="${index}"
                                             title="How it is reached over SSH, and what its host key is held to"
                                             aria-label="How it is reached over SSH, and what its host key is held to"
                                             ?disabled=${!mayChange}
                                             @click=${() => editSSH(server)}>
                                         <i class="fa-solid fa-key"></i>
                                     </button>`
                              : nothing}
                        <button type="button" class="btn small" data-ask="${index}"
                                title="Ask this server, and only this one"
                                ?disabled=${!mayTest}
                                @click=${() => lookUp(servers.indexOf(server))}>Test</button>
                        <button type="button" class="btn small danger" data-remove="${index}"
                                ?disabled=${!mayChange}
                                @click=${() => removeServer(server)}>Remove</button>
                    </div>

                    ${overOCPP
                          ? ocppStatusView(server)
                          : nothing}

                    ${isOverSSH(server)
                          ? sshStatusView(server, index)
                          : nothing}

                    ${!encrypted && !overOCPP && configuration.settings.encryptedOnly
                          ? html`<div class="server-certificate small">
                                     <span class="chip warn" data-not-asked="${index}">
                                         not asked: only name servers reached over TLS or HTTPS are
                                     </span>
                                 </div>`
                          : nothing}

                    ${encrypted
                          ? certificateView(server)
                          : !overOCPP && saysAnything(pinsIn(server))
                                ? html`<div class="server-certificate small">
                                           <span class="chip warn">
                                               held to a certificate, which ${server.transport} does not show: saved, it lets go of that
                                           </span>
                                       </div>`
                                : nothing}

                    ${takesClientCertificate(server)
                          ? clientCertificateView(server, index)
                          : server.certificateId
                                ? html`<div class="server-certificate small" data-client-certificate-goes="${index}">
                                           <span class="chip warn">no client certificate</span>
                                           <span>only a name server over TLS is shown one: saved, it lets go of that</span>
                                       </div>`
                                : nothing}

                </div>
            `;

        }

        /** What the dialog behind the certificate button of a row is about. */
        function certificatesTitle(server: DNSServer): string {
            return takesClientCertificate(server)
                       ? 'What its certificate is held to, and the client certificate it is shown'
                       : 'What its certificate is held to';
        }

        /** What the store calls a TLS identity, or its id where it is not there or may not be read. */
        function identityName(id: string): string {
            const identity = identityOf(id);
            return identity !== undefined ? (identity.label || identity.subject || identity.id) : id;
        }

        function identityOf(id: string): Certificate | undefined {
            return offers?.identities.find(one => one.id.toLowerCase() === id.toLowerCase());
        }

        /**
         * The client certificate a name server over TLS is shown, as the list on
         * screen has it, and why it is not where the node says so - or nothing,
         * where it is shown none and was not before.
         */
        function clientCertificateView(server: DNSServer, index: number): TemplateResult | typeof nothing {

            const saved    = asTheNodeHasIt(server);
            const chosen   = server.certificateId || null;
            const changed  = saved !== undefined && (saved.certificateId || null) !== chosen;

            if (chosen === null && !changed)
                return nothing;

            return html`
                <div class="server-certificate small" data-client-certificate="${index}">
                    ${chosen === null
                          ? html`<span class="muted">shown no client certificate <em>once saved</em></span>`
                          : html`<span class="held-to">Shown the client certificate ${identityName(chosen)}${changed ? html` <em>once saved</em>` : nothing}</span>`}
                    ${chosen !== null && !changed && saved?.certificateProblem
                          ? html`<span class="chip warn">not shown</span>
                                     <span data-client-certificate-problem="${index}">${saved.certificateProblem}</span>`
                          : nothing}
                </div>
            `;

        }

        /**
         * The choice of the client certificate, in the dialog of a name server
         * over TLS: the TLS identities that can be shown, and the one it names
         * now whatever became of that.
         */
        function clientCertificateFieldset(server: DNSServer): TemplateResult {

            const chosen   = server.certificateId || null;
            const isChosen = (one: Certificate) => chosen !== null && one.id.toLowerCase() === chosen.toLowerCase();
            const offered  = (offers?.identities ?? []).filter(one => one.usable || isChosen(one));
            const state    = (one: Certificate) => !one.active      ? ', switched off'
                                                 :  one.expired     ? `, expired ${formatTimestamp(one.notAfter)}`
                                                 :  one.notYetValid ? `, not valid before ${formatTimestamp(one.notBefore)}`
                                                 :                    `, until ${formatTimestamp(one.notAfter)}`;

            return html`
                <fieldset class="pins" data-client-certificate-choice>

                    <legend>The client certificate it is shown</legend>

                    <label>TLS identity
                        <select name="clientCertificate">
                            <option value="" ?selected=${chosen === null}>none</option>
                            ${offered.map(one => html`
                                <option value="${one.id}" ?selected=${isChosen(one)}>${identityName(one.id)} (${one.id}${state(one)})</option>
                            `)}
                            ${chosen !== null && !offered.some(isChosen)
                                  ? html`<option value="${chosen}" selected>${chosen}${offers === null ? '' : ' (no longer here)'}</option>`
                                  : nothing}
                        </select>
                        <span class="hint">
                            For a name server that asks who this ${config.nodeName} is, as the DNS over TLS of a Local
                            Controller or a CSMS does before it lets it subscribe to names. Where the identity is
                            renewed over OCPP, the certificate that follows is shown here as well.
                        </span>
                    </label>

                    ${offers === null
                          ? html`<span class="hint" data-client-certificate-unread>The certificate store cannot be read, so there is none to choose from.</span>`
                          : offered.length === 0
                                ? html`<span class="hint">
                                           This ${config.nodeName} has no TLS identity that could be shown: one is made on the
                                           <a href="${toURL('/configuration/client-identities')}?tab=request">Client identities</a> page.
                                       </span>`
                                : nothing}

                </fieldset>
            `;

        }


        /**
         * The connection a name server over OCPP is asked over: one of those
         * this node dials, or "CentralSystem" for the first to a CSMS.
         */
        function ocppConnectionView(server: DNSServer, index: number, configuration: DNSConfiguration): TemplateResult {

            const chosen   = server.ocpp?.connection ?? 'CentralSystem';
            const offered  = [ 'CentralSystem', ...(configuration.ocppConnections ?? []) ];

            if (!offered.includes(chosen))
                offered.push(chosen);

            return html`
                <select data-field="ocpp-connection" data-index="${index}" ?disabled=${!mayChange}
                        title="The OCPP connection its queries are sent over, upwards, as ResolveDNS"
                        @change=${(event: Event) => { server.ocpp = { ...server.ocpp, connection: (event.target as HTMLSelectElement).value }; }}>
                    ${offered.map(connection => html`
                        <option value="${connection}" ?selected=${connection === chosen}>${connection === 'CentralSystem' ? 'the CSMS (CentralSystem)' : connection}</option>
                    `)}
                </select>
            `;

        }

        /**
         * What a name server over SSH is held to - as the list on screen has it
         * -, and what its last attempt came to: its status, the host key it
         * showed, and the host certificate it was believed with where that was
         * another one than before.
         */
        function sshStatusView(server: DNSServer, index: number): TemplateResult {

            const saved        = asTheNodeHasIt(server);
            const certificate  = saved?.sshJudgement?.hostCertificate;

            return html`
                <div class="server-certificate small" data-ssh-state="${index}">
                    <span data-ssh-held="${index}">${sshHeldToText(server.ssh ?? {}, server.address)}</span>
                    ${saved === undefined
                          ? html`<span class="muted">not saved yet</span>`
                          : saved.sshStatus
                                ? html`<span class="chip ${saved.sshStatus === 'Accepted' ? 'ok' : 'warn'}">${saved.sshStatus}</span>`
                                : html`<span class="muted">not asked yet</span>`}
                    ${saved?.sshHostKey
                          ? html`<span class="fingerprint" title="SHA-256 fingerprint of the host key it showed last">${saved.sshHostKey}</span>`
                          : nothing}
                    ${certificate
                          ? html`<span data-ssh-certificate="${index}">
                                     host certificate ${certificate.certificate.fingerprint} of the CA ${certificate.certificate.ca},
                                     serial ${certificate.certificate.serial}, valid until ${formatTimestamp(certificate.certificate.validBefore)}${certificate.previously
                                         ? `, before ${certificate.previously}${certificate.previousCA && certificate.previousCA !== certificate.certificate.ca ? ` of the CA ${certificate.previousCA}` : ''}`
                                         : ''}
                                 </span>`
                          : nothing}
                </div>
            `;

        }

        /**
         * Say how one name server is reached over SSH and what its host key is
         * held to - its host keys and SSH CAs -, in a dialog: into the list on
         * screen, which "Save" below sends with everything else.
         */
        function editSSH(server: DNSServer): void {

            const name    = server.address.includes(':') ? `[${server.address}]:${server.port}` : `${server.address}:${server.port}`;
            const dialog  = document.createElement('dialog');

            dialog.className = 'test-dialog server-dialog';

            document.body.appendChild(dialog);

            /** Shut it and take it away - both, as not every browser fires "close". */
            const dismiss = (): void => { dialog.close(); dialog.remove(); };

            function take(event: SubmitEvent): void {

                event.preventDefault();

                const index = servers.indexOf(server);

                if (index >= 0) {
                    const ssh   = readSSHFieldset(event.currentTarget as HTMLFormElement) ?? {};
                    const held  = { ...server, ssh };
                    keys.set(held, keyOf(server));
                    servers[index] = held;
                }

                dismiss();
                draw();

            }

            render(dialog, html`

                <h2><i class="fa-solid fa-key"></i> ${name} over SSH</h2>

                <form id="ssh-form" class="form-stack" @submit=${take}>

                    ${sshFieldset(server.ssh, {
                          what:         'name server',
                          usualUser:    null,
                          offerNone:    false,
                          goesOverSSH:  'every query'
                      })}

                    <div class="form-actions">
                        <button type="submit" class="btn primary">Take it into the list</button>
                        <button type="button" class="btn" id="ssh-cancel" @click=${dismiss}>Cancel</button>
                    </div>

                    <span class="hint">The ${config.nodeName} is told when the list is saved, with "Save" under the settings.</span>

                </form>

            `);

            dialog.addEventListener('close',  dismiss);
            dialog.addEventListener('cancel', dismiss);

            dialog.showModal();

        }

        /** What the last request to a name server over OCPP came to, and the connection it goes over now. */
        function ocppStatusView(server: DNSServer): TemplateResult {

            const saved = asTheNodeHasIt(server);

            if (saved === undefined)
                return html`<div class="server-certificate small"><span class="muted">not saved yet</span></div>`;

            return html`
                <div class="server-certificate small" data-ocpp-status="${saved.ocppStatus ?? ''}">
                    ${saved.ocppConnection
                          ? html`<span class="chip">over ${saved.ocppConnection}</span>`
                          : html`<span class="chip warn">no such OCPP connection: not asked</span>`}
                    ${saved.ocppStatus
                          ? html`<span class="chip ${saved.ocppStatus === 'Accepted' ? 'ok' : 'warn'}">${saved.ocppStatus}</span>`
                          : html`<span class="muted">not asked yet</span>`}
                </div>
            `;

        }


        function addServer(): void {
            servers.push({ address: '', port: 53, transport: 'UDP', queryTimeoutSeconds: null });
            draw();
        }

        function removeServer(server: DNSServer): void {
            const index = servers.indexOf(server);
            if (index >= 0) {
                servers.splice(index, 1);
                draw();
            }
        }

        /**
         * Take the list out of the file, and go back to the servers this node
         * was started with - after asking, because what goes with the list is
         * what each server was held to, and whatever was typed into it and not
         * saved. What is typed into the settings stays where it is, as it does
         * when name resolution is switched.
         */
        function backToStart(): void {

            if (!confirm(`Go back to the name servers this ${config.nodeName} was started with?\n\n` +
                         `The list is taken out of ${current?.file ?? 'the file'}, with what each server in it is held to, ` +
                         `and the ones it was started with are asked again, held to no certificate.`))
                return;

            void save({ servers: null }, undefined, 'servers');

        }

        /** Drawn again, because whether a row has a certificate to show depends on it. */
        function changeTransport(server: DNSServer, transport: string): void {
            server.transport = transport;
            if (isOverOCPP(server))
                server.ocpp ??= { connection: 'CentralSystem' };
            else
                delete server.ocpp;
            draw();
        }


        /**
         * What the node made of a server's certificate, and what the list on
         * screen holds it to.
         *
         * The node's word only for the server as the node has it: a row
         * whose address, port or transport was changed and not saved is
         * another server, whose certificate nobody has looked at yet.
         */
        function certificateView(server: DNSServer): TemplateResult {

            const saved    = asTheNodeHasIt(server);
            const pins     = pinsIn(server);
            const changed  = JSON.stringify(keysOf(pins)) !== JSON.stringify(keysOf(pinsIn(saved ?? {})));

            return html`
                <div class="server-certificate small">
                    ${saved === undefined
                          ? html`<span class="muted">not saved yet</span>`
                          : html`${certificateVerdictView(saved.judgement, saved.known)}
                                 ${shownView(saved.judgement, saved.known, offers?.nameOf)}`}
                    ${heldToView(pins, offers?.nameOf, changed)}
                </div>
            `;

        }


        /** The server as the node has it, where it has one at that address, port and transport. */
        function asTheNodeHasIt(server: DNSServer): DNSServer | undefined {

            return isOverOCPP(server)
                       ? current?.servers.find(other => isOverOCPP(other) &&
                                                        other.ocpp?.connection === server.ocpp?.connection)
                       : current?.servers.find(other => other.address   === server.address &&
                                                        other.port      === server.port    &&
                                                        other.transport === server.transport);

        }


        /**
         * Say what one server's certificate is held to, and over TLS which client
         * certificate it is shown, in a dialog - into the
         * list on screen, which "Save" below sends with everything else: the
         * list is one value to the node, and this is one more change to it.
         */
        function editPins(server: DNSServer): void {

            const saved   = asTheNodeHasIt(server);
            const name    = server.address.includes(':') ? `[${server.address}]:${server.port}` : `${server.address}:${server.port}`;
            const dialog  = document.createElement('dialog');

            dialog.className = 'test-dialog server-dialog';

            document.body.appendChild(dialog);

            /** Shut it and take it away - both, as not every browser fires "close". */
            const dismiss = (): void => { dialog.close(); dialog.remove(); };

            function take(event: SubmitEvent): void {

                event.preventDefault();

                const form = event.currentTarget as HTMLFormElement;
                const pins = readPinsFieldset(form);

                if (pins.error !== undefined) {
                    must<HTMLElement>(dialog, '#pins-error').textContent = pins.error;
                    return;
                }

                const index = servers.indexOf(server);

                if (index >= 0) {
                    const held = withPins(server, pins.draft);
                    if (takesClientCertificate(server))
                        held.certificateId = must<HTMLSelectElement>(form, 'select[name="clientCertificate"]').value || null;
                    keys.set(held, keyOf(server));
                    servers[index] = held;
                }

                dismiss();
                draw();

            }

            render(dialog, html`

                <h2><i class="fa-solid fa-certificate"></i> ${name} over ${server.transport}</h2>

                <form id="pins-form" class="form-stack" @submit=${take}>

                    ${pinsFieldset(pinsIn(server), {
                          service:  'dns',
                          shown:    saved === undefined
                                        ? null
                                        : {
                                              name,
                                              certificate:  saved.judgement?.certificate ?? saved.known?.certificate ?? null,
                                              root:         saved.judgement?.root        ?? saved.known?.root        ?? null
                                          },
                          offers
                      })}

                    ${takesClientCertificate(server) ? clientCertificateFieldset(server) : nothing}

                    <div class="form-actions">
                        <button type="submit" class="btn primary">Take it into the list</button>
                        <button type="button" class="btn" id="pins-cancel" @click=${dismiss}>Cancel</button>
                        <span id="pins-error" class="form-error" role="alert"></span>
                    </div>

                    <span class="hint">The ${config.nodeName} is told when the list is saved, with "Save" under the settings.</span>

                </form>

            `);


            dialog.addEventListener('close',  dismiss);
            dialog.addEventListener('cancel', dismiss);

            dialog.showModal();

        }


        function onSave(event: SubmitEvent): void {

            event.preventDefault();

            const form = event.currentTarget as HTMLFormElement;
            const data = new FormData(form);
            const tri  = String(data.get('recursionDesired') ?? '');

            void save({
                // The servers travel with the settings, because the form is
                // where somebody presses Save after editing either - each
                // with what it is held to and what the page showed it held
                // to, and with nothing else of what the node
                // only said about it.
                servers:              servers.filter(isListed).map(sentOf),
                encryptedOnly:        data.get('encryptedOnly') !== null,
                useCache:             data.get('useCache')     !== null,
                dnssecOK:             data.get('dnssecOK')     !== null,
                followCNAMEs:         data.get('followCNAMEs') !== null,
                recursionDesired:     tri === '' ? null : tri === 'true',
                // An emptied field is not given, which the node reads as
                // "keep what you have" - not 0, which it refuses for the
                // timeout, the whole save with it (the energy meter's).
                queryTimeoutSeconds:  numberField(form, 'queryTimeoutSeconds'),
                maxCNAMEFollows:      numberField(form, 'maxCNAMEFollows'),
                maxRetries:           numberField(form, 'maxRetries')
            }, form);

        }


        /**
         * Tell the node, and show what it took.
         *
         * @param form  the settings, where they were what was saved: drawn as
         *              the node now has them. The switch above them saves only
         *              itself, and leaves what is typed into the settings - and
         *              the list of servers as it is being edited - where it is.
         * @param at    where to say how it went: under the settings, or under
         *              the name servers, for what was pressed there.
         */
        async function save(update: DNSUpdate, form?: HTMLFormElement, at: 'form' | 'servers' | 'multicast' | 'dnssec' | 'tls' = 'form'): Promise<void> {

            const note = must<HTMLElement>(content, `#${at}-note`);

            // What a save before said is over, wherever it was said.
            for (const said of [ '#form-note', '#form-error', '#servers-note', '#servers-error', '#multicast-note', '#multicast-error', '#dnssec-note', '#dnssec-error', '#tls-note', '#tls-error' ])
                content.querySelector<HTMLElement>(said)?.replaceChildren();

            try
            {
                // The answer is the whole configuration as it now stands, so
                // the page shows what the node took rather than what the
                // form sent.
                current = await whileSaving(content, note, () => api.dns.save(update));

                // The list as the node now has it, where the list was saved:
                // with the settings, or given back to the servers the node
                // was started with.
                if (form !== undefined || update.servers === null)
                    servers = current.servers.map(onThePage);

                draw();

                // A draw leaves a form as it is typed into; this one was saved,
                // so it goes back to what it says now - the node's answer.
                form?.reset();

                must<HTMLElement>(content, `#${at}-note`).textContent = 'Saved, and in effect.';
            }
            catch (problem)
            {
                must<HTMLElement>(content, `#${at}-error`).textContent = errorMessage(problem);

                // A switch the node did not take shows what the node has.
                draw();
            }

        }


        /**
         * DNS Push ("DNS Push in Operation", section 5.2): what this node holds at
         * its name servers - where, since when, how often pushed -, the connections
         * dialled through a name and how each follows a change, and what its push
         * proxy holds upstream for others. Read-only: the names come from the
         * connections and "Push names", the servers from their entries above.
         */
        function pushView(inventory: DNSPushInventory): TemplateResult {

            const subscriptions  = inventory.subscriptions ?? [];
            const connections    = inventory.connections   ?? [];
            const when           = (iso?: string) => iso ? formatTimestamp(iso) : '-';

            return html`

                <h2><i class="fa-solid fa-satellite-dish"></i> DNS Push</h2>

                ${inventory.refused !== undefined
                      ? html`<p class="muted small" id="push-refused">${inventory.error ?? inventory.refused}</p>`
                      : html`

                    <h3>Subscriptions</h3>

                    ${subscriptions.length === 0
                          ? html`<p class="muted small">None held now.</p>`
                          : html`
                              <div class="table-scroll">
                                  <table class="records" id="push-subscriptions">
                                      <thead>
                                          <tr><th>Name</th><th>Type</th><th>At</th><th>State</th><th>Since</th><th>Pushes</th><th>Last push</th><th>Used by</th><th>DNSSEC</th></tr>
                                      </thead>
                                      <tbody>
                                          ${subscriptions.map(subscription => html`
                                              <tr>
                                                  <td>${subscription.name}</td>
                                                  <td>${subscription.type}</td>
                                                  <td>${subscription.serverId ?? '-'}${subscription.transport ? html` <span class="muted">over ${subscription.transport}</span>` : nothing}</td>
                                                  <td>${subscription.state}</td>
                                                  <td>${when(subscription.since)}</td>
                                                  <td>${subscription.pushes ?? 0}</td>
                                                  <td>${when(subscription.lastPush)}</td>
                                                  <td>${(subscription.usedBy ?? []).join(', ') || '-'}</td>
                                                  <td>${subscription.dnssec ?? '-'}</td>
                                              </tr>
                                          `)}
                                      </tbody>
                                  </table>
                              </div>
                              ${inventory.more ? html`<p class="muted small">and ${inventory.more} more.</p>` : nothing}
                          `}

                    <h3>Connections dialled by name</h3>

                    ${connections.length === 0
                          ? html`<p class="muted small">None.</p>`
                          : html`
                              <div class="table-scroll">
                                  <table class="records" id="push-connections">
                                      <thead>
                                          <tr><th>Connection</th><th>On a change</th><th>Dialled through</th><th>Current</th><th>Moves this hour</th><th>Last move</th><th>Pending move</th></tr>
                                      </thead>
                                      <tbody>
                                          ${connections.map(connection => html`
                                              <tr>
                                                  <td>${connection.connectionId}</td>
                                                  <td>${connection.onDNSChange}</td>
                                                  <td class="value">${connection.dialledThrough.join(' → ')}</td>
                                                  <td>${connection.current ? 'yes' : 'no - a change concerns it'}</td>
                                                  <td>${connection.movesThisHour}</td>
                                                  <td>${when(connection.lastMove)}</td>
                                                  <td>${when(connection.pendingMove)}</td>
                                              </tr>
                                          `)}
                                      </tbody>
                                  </table>
                              </div>
                          `}

                    ${inventory.proxied === undefined ? nothing : html`

                        <h3>Held upstream for others</h3>

                        ${inventory.proxied.length === 0
                              ? html`<p class="muted small">Nothing.</p>`
                              : html`
                                  <div class="table-scroll">
                                      <table class="records" id="push-proxied">
                                          <thead>
                                              <tr><th>Name</th><th>Type</th><th>Upstream</th><th>At</th><th>Subscribers</th><th>Last change</th></tr>
                                          </thead>
                                          <tbody>
                                              ${inventory.proxied.map(upstream => html`
                                                  <tr>
                                                      <td>${upstream.name}</td>
                                                      <td>${upstream.type}</td>
                                                      <td>${upstream.upstream}</td>
                                                      <td>${upstream.serverId ?? '-'}</td>
                                                      <td>${upstream.subscribers}</td>
                                                      <td>${when(upstream.lastChange)}</td>
                                                  </tr>
                                              `)}
                                          </tbody>
                                      </table>
                                  </div>
                              `}

                    `}

                `}

            `;

        }


        /**
         * Multicast DNS (mDNS-Concept.md, B.5): names under ".local" asked for
         * on the interfaces ticked - none ticked is all of them -, this node's
         * own name answered there, and what it is doing. Off unless switched on.
         */
        /**
         * DNSSEC for pushed changes ("DNS Push in Operation", chapter 4): a push for a
         * name of these zones is no reason to move by itself - the node asks again with
         * the DO bit, and moves only where the answer validates, and only to its
         * addresses. The root's trust anchors are always there; these are a CPO's own,
         * for private zones, and are set here or in the file, never over OCPP.
         */
        /**
         * DNS over TLS for the nodes below this one ("DNS Push for OCPP", section 7.5):
         * whether it is served, on which port, whether a client shows a certificate,
         * and who is connected.
         */
        function tlsView(tls: DNSOverTLSStatus): TemplateResult {

            const state = tls.served
                              ? `served on port ${tls.port}`
                              : tls.enabled
                                    ? 'not served'
                                    : 'off';

            return html`

                <h2><i class="fa-solid fa-lock"></i> DNS over TLS for the nodes below</h2>

                <p class="hint">
                    This ${config.nodeName} passes the names it is asked for over TLS on to its own name servers,
                    and answers none itself. A client certificate names a login as at the WebSocket port: by a
                    key pinned for it, or by a certificate that leads to an accepted chain. Its login group has
                    to give it <code>${tls.channel}</code>, as for names over SSH. The certificate shown is the
                    TLS server identity chosen for the listener <code>${tls.listener}</code> on the Certificates page.
                </p>

                <div class="kv-list" id="tls-state">
                    <div class="kv"><span class="k">Status</span><span class="v">${state}</span></div>
                    ${tls.problem ? html`<div class="kv"><span class="k">Why not</span><span class="v form-error" id="tls-problem">${tls.problem}</span></div>` : nothing}
                    ${tls.certificate ? html`<div class="kv"><span class="k">Certificate</span><span class="v">${tls.certificate}</span></div>` : nothing}
                    <div class="kv"><span class="k">Names from</span><span class="v">${tls.upstream}</span></div>
                    <div class="kv"><span class="k">DNS Push</span><span class="v" id="tls-push">${tls.push
                        ? html`a login may subscribe to names: <code>dns.push</code> is on`
                        : html`nobody subscribes: <code>dns.push</code> is off`}</span></div>
                </div>

                <form id="tls-form" class="form-stack" @submit=${onSaveTLS}>

                    <label class="checkbox">
                        <input type="checkbox" name="tlsEnabled" ?checked=${tls.enabled} ?disabled=${!mayChange} />
                        Serve DNS over TLS
                    </label>

                    <label>Port
                        <input type="number" name="tlsPort" min="1" max="65535" value="${tls.port}" ?disabled=${!mayChange} />
                    </label>

                    <label>Client certificate
                        <select name="tlsClientCertificate" ?disabled=${!mayChange}>
                            <option value="required" ?selected=${tls.clientCertificate === 'required'}>required: every client names its login</option>
                            <option value="optional" ?selected=${tls.clientCertificate === 'optional'}>optional: a client without one resolves names and subscribes to none</option>
                        </select>
                    </label>

                    <div class="form-actions">
                        <button type="submit" class="btn primary" ?disabled=${!mayChange}>Save</button>
                        <span id="tls-note"  class="form-notice" role="status"></span>
                        <span id="tls-error" class="form-error"  role="alert"></span>
                    </div>

                </form>

                ${tls.connections.length > 0
                      ? html`
                            <div class="table-scroll">
                                <table class="records" id="tls-connections">
                                    <thead><tr><th>Login</th><th>From</th><th>Since</th><th>Subscriptions</th></tr></thead>
                                    <tbody>
                                        ${tls.connections.map(connection => html`
                                            <tr><td>${connection.login ?? html`<span class="muted">without a certificate</span>`}</td><td>${connection.from}</td><td>${connection.since}</td><td>${connection.login === null ? html`<span class="muted">none possible</span>` : connection.subscriptions ?? 0}</td></tr>
                                        `)}
                                    </tbody>
                                </table>
                            </div>
                        `
                      : html`<p class="muted small" id="tls-none">Nobody is connected.</p>`}
            `;

        }

        async function onSaveTLS(event: SubmitEvent): Promise<void> {

            event.preventDefault();

            const form  = event.target as HTMLFormElement;
            const data  = new FormData(form);

            await save({
                tls: {
                    enabled:            data.get('tlsEnabled') !== null,
                    port:               numberField(form, 'tlsPort'),
                    clientCertificate:  String(data.get('tlsClientCertificate')) === 'optional' ? 'optional' : 'required'
                }
            }, form, 'tls');

        }

        function dnssecView(dnssec: DNSSECSettings, status: string): TemplateResult {

            const said = status === 'Off'      ? 'off - no zone is validated'
                       : status === 'NoTime'   ? 'waiting for the clock: no signature is judged before the time servers have set it, and nothing of these zones moves'
                       : status === 'Validating' ? 'validating'
                       : status;

            return html`

                <h2><i class="fa-solid fa-signature"></i> DNSSEC for pushed changes</h2>

                <p class="hint">
                    A pushed change of a name in these zones moves no connection by itself: this ${config.nodeName}
                    asks its name servers again with the DO bit, and moves only where the answer validates - and
                    only to its addresses. A change that does not validate is reported, and the connection stays.
                </p>

                <div class="kv-list" id="dnssec-state">
                    <div class="kv"><span class="k">Status</span><span class="v">${said}</span></div>
                </div>

                <form id="dnssec-form" class="form-stack" @submit=${onSaveDNSSEC}>

                    <label>
                        <span>Zones validated</span>
                        <textarea name="validateZones" rows="3" spellcheck="false" ?disabled=${!mayChange}
                                  .defaultValue=${dnssec.validateZones.join('\n')}
                                  placeholder="csms.cpo.example"></textarea>
                        <span class="hint">One zone a line, at most 16: the endpoint zone of the CSMS, and those of the records this ${config.nodeName} trusts for security.</span>
                    </label>

                    <label>
                        <span>Trust anchors of its own</span>
                        <textarea name="trustAnchors" rows="3" spellcheck="false" ?disabled=${!mayChange}
                                  .defaultValue=${dnssec.trustAnchors.join('\n')}
                                  placeholder="cpo.example. IN DS 12345 13 2 0123..."></textarea>
                        <span class="hint">One DS record a line, for zones signed under an anchor of the CPO's own. The root's keys are always trusted.</span>
                    </label>

                    <div class="form-actions">
                        <button type="submit" class="btn primary" ?disabled=${!mayChange}>Save</button>
                        <span id="dnssec-note"  class="form-notice" role="status"></span>
                        <span id="dnssec-error" class="form-error"  role="alert"></span>
                    </div>

                </form>
            `;

        }

        async function onSaveDNSSEC(event: SubmitEvent): Promise<void> {

            event.preventDefault();

            const form   = event.target as HTMLFormElement;
            const data   = new FormData(form);
            const lines  = (name: string) => String(data.get(name) ?? '').split(/\r?\n/).map(line => line.trim()).filter(line => line.length > 0);

            await save({
                dnssec: {
                    validateZones:  lines('validateZones'),
                    trustAnchors:   lines('trustAnchors')
                }
            }, form, 'dnssec');

        }

        function multicastView(multicast: MulticastDNS): TemplateResult {

            const available  = multicast.available ?? [];
            const ticked     = new Set(multicast.interfaces);
            // Named in the file and not on this machine: kept, and shown as such (Q4).
            const missing    = multicast.interfaces.filter(name => !available.some(present => present.name === name));
            const responder  = multicast.responder;

            return html`

                <h2><i class="fa-solid fa-tower-broadcast"></i> Multicast DNS</h2>

                <p class="hint">
                    Names under <code>.local</code> - <code>lc1.local</code> - asked for on the local network
                    rather than of the name servers above, and this ${config.nodeName}'s own name answered there.
                    Nobody vouches for who answers: a connection to such a host asks an admin to confirm the key
                    its server shows.
                </p>

                <form id="multicast-form" class="form-stack" @submit=${onSaveMulticast}>

                    <label class="checkbox">
                        <input type="checkbox" name="mdnsEnabled" ?checked=${multicast.enabled} ?disabled=${!mayChange} />
                        Ask for names under .local
                    </label>

                    <fieldset class="interfaces">
                        <legend>Network interfaces</legend>
                        ${available.map(present => html`
                            <label class="checkbox">
                                <input type="checkbox" name="mdnsInterface" value="${present.name}"
                                       ?checked=${ticked.has(present.name)} ?disabled=${!mayChange} />
                                ${present.name}
                                <span class="hint">${present.addresses.join(', ') || 'no address'}</span>
                            </label>
                        `)}
                        ${missing.map(name => html`
                            <label class="checkbox">
                                <input type="checkbox" name="mdnsInterface" value="${name}" checked ?disabled=${!mayChange} />
                                ${name}
                                <span class="hint">not present on this machine</span>
                            </label>
                        `)}
                        <span class="hint">None ticked: every interface that is up and can multicast, the loopback interface left out.</span>
                    </fieldset>

                    <label class="checkbox">
                        <input type="checkbox" name="mdnsIPv4" ?checked=${multicast.ipv4} ?disabled=${!mayChange} />
                        IPv4 (224.0.0.251)
                    </label>

                    <label class="checkbox">
                        <input type="checkbox" name="mdnsIPv6" ?checked=${multicast.ipv6} ?disabled=${!mayChange} />
                        IPv6 (ff02::fb)
                    </label>

                    <label class="checkbox">
                        <input type="checkbox" name="mdnsResponder" ?checked=${responder.enabled} ?disabled=${!mayChange} />
                        Answer for this ${config.nodeName}'s own name
                    </label>

                    <label>Host name
                        <span class="input-with-suffix">
                            <input type="text" name="mdnsHostName" value="${responder.hostName}" maxlength="63"
                                   pattern="[A-Za-z0-9]([A-Za-z0-9\-]*[A-Za-z0-9])?" ?disabled=${!mayChange} />
                            <span>.local</span>
                        </span>
                    </label>

                    <div class="form-actions">
                        <button type="submit" class="btn primary" ?disabled=${!mayChange}>Save</button>
                        <span id="multicast-note"  class="form-notice" role="status"></span>
                        <span id="multicast-error" class="form-error"  role="alert"></span>
                    </div>

                </form>

                <div class="kv-list" id="multicast-state">
                    <div class="kv"><span class="k">Asking</span>
                        <span class="v">${multicast.enabled ? (multicast.asking ? 'yes' : 'at the first name under .local') : 'no'}</span></div>
                    <div class="kv"><span class="k">${responder.name}</span>
                        <span class="v">${responder.enabled
                            ? `${responder.state}${responder.addresses.length > 0 ? ` - ${responder.addresses.join(', ')}` : ''}`
                            : 'not answered for'}</span></div>
                </div>

                ${responder.problem ? html`<div class="notice" role="alert">${responder.problem}</div>` : nothing}

                ${multicast.answers.length > 0 ? html`
                    <h3>Lately asked</h3>
                    <div class="kv-list" id="multicast-answers">
                        ${multicast.answers.map(answer => html`
                            <div class="kv">
                                <span class="k">${answer.name}</span>
                                <span class="v">${answer.answered ? answer.addresses.join(', ') : answer.timedOut ? 'nobody answered' : 'no address'}</span>
                            </div>
                        `)}
                    </div>
                ` : nothing}
            `;

        }

        async function onSaveMulticast(event: SubmitEvent): Promise<void> {

            event.preventDefault();

            const form  = event.target as HTMLFormElement;
            const data  = new FormData(form);

            await save({
                multicast: {
                    enabled:     data.get('mdnsEnabled')   !== null,
                    interfaces:  data.getAll('mdnsInterface').map(String),
                    ipv4:        data.get('mdnsIPv4')      !== null,
                    ipv6:        data.get('mdnsIPv6')      !== null,
                    responder: {
                        enabled:   data.get('mdnsResponder') !== null,
                        hostName:  String(data.get('mdnsHostName') ?? '').trim()
                    }
                }
            }, form, 'multicast');

        }


        /**
         * What came back, as it was shown on the page before this moved into a
         * dialog.
         *
         * A function rather than a block inside the dialog, because it is the
         * one part of this that is worth reading on its own: it is what
         * somebody actually looks at, and the dialog around it is plumbing.
         */
        function resultView(result: DNSQueryResult): TemplateResult {

            return html`
                <div class="query-result ${result.ok ? 'ok' : 'bad'}">

                    ${result.turnedAround ? html`<div class="notice">${result.turnedAround}</div>` : nothing}

                    <div class="kv-list">
                        <div class="kv"><span class="k">Asked for</span><span class="v">${result.name}</span></div>
                        <div class="kv"><span class="k">Record types</span><span class="v">${result.recordTypes.join(', ')}</span></div>
                        ${result.asked
                              ? html`<div class="kv"><span class="k">Asked of</span><span class="v">${result.asked}</span></div>`
                              : nothing}
                        ${result.error
                              ? html`<div class="kv"><span class="k">Error</span><span class="v">${result.error}</span></div>`
                              : html`
                                  <div class="kv"><span class="k">Response code</span><span class="v">${result.responseCode ?? '-'}</span></div>
                                  <div class="kv"><span class="k">Answered by</span><span class="v">${result.server ?? '-'}</span></div>
                                  <div class="kv"><span class="k">Took</span><span class="v">${result.runtime_ms ?? '-'} ms</span></div>
                                  ${result.dnssec ? html`<div class="kv"><span class="k">DNSSEC</span><span class="v">${result.dnssec}</span></div>` : nothing}
                              `}
                    </div>

                    ${result.answers.length === 0
                          ? html`<p class="muted small">No records came back.</p>`
                          : html`
                              <div class="table-scroll">
                                  <table class="records">
                                      <thead>
                                          <tr><th>Name</th><th>Type</th><th>TTL</th><th>Value</th></tr>
                                      </thead>
                                      <tbody>
                                          ${result.answers.map(record => html`
                                              <tr>
                                                  <td>${record.name}</td>
                                                  <td>${record.type}</td>
                                                  <td>${record.timeToLive}s</td>
                                                  <td class="value">${record.value}</td>
                                              </tr>
                                          `)}
                                      </tbody>
                                  </table>
                              </div>
                              ${result.more ? html`<p class="muted small">and ${result.more} more.</p>` : nothing}
                          `}

                    ${certificatesView(result)}

                </div>
            `;

        }

        /**
         * What was made of the certificate of every server the test reached
         * over TLS or HTTPS - the most likely reason such a server answered
         * nothing, and the one most worth seeing.
         *
         * A test of all servers asks over the connections the node keeps
         * open, and a certificate is looked at when a connection is made: where
         * none was, that is said rather than nothing.
         */
        function certificatesView(result: DNSQueryResult): TemplateResult | typeof nothing {

            const judged = result.certificates ?? [];

            if (judged.length > 0)
                return html`
                    <h3>Certificates</h3>
                    ${judged.map(judgement => judgementView(judgement, offers?.nameOf))}
                `;

            if (result.certificates !== undefined && !result.asked &&
                (current?.servers ?? []).some(server => isEncrypted(server.transport)))
                return html`
                    <p class="muted small">
                        No certificate was looked at: the connections to the name servers over TLS or HTTPS
                        were open already, and a certificate is looked at when a connection is made. The
                        Test of a server's own row makes a new one.
                    </p>
                `;

            return nothing;

        }

        /**
         * The lookup dialog, for all the servers at once or for one of them.
         *
         * A dialog rather than a card on the page, because a lookup is a
         * question somebody asks several times in a row with small changes -
         * another type, another name, the next server - and each answer is a
         * table. On the page that pushed the settings out of sight every time;
         * here the settings stay where they were and the answers replace each
         * other in one place.
         *
         * @param server  the place in the list of the one server to ask, or
         *                null to ask the way the node asks for anything.
         */
        function lookUp(server: number | null): void {

            if (current === null)
                return;

            const configuration = current;
            const asking        = server === null ? null : servers[server];

            if (server !== null && asking === undefined)
                return;

            const dialog = document.createElement('dialog');

            dialog.className = 'test-dialog';

            document.body.appendChild(dialog);

            /** Shut it and take it away - both, as not every browser fires "close". */
            const dismiss = (): void => { dialog.close(); dialog.remove(); };

            let asked: DNSQueryResult | null = null;
            let busy = false;

            function toggleType(recordType: string): void {

                testTypes = testTypes.includes(recordType)
                                ? testTypes.filter(other => other !== recordType)
                                : [...testTypes, recordType];

                paint();

            }

            function paint(): void {

                render(dialog, html`

                    <h2><i class="fa-solid fa-vial"></i> Look something up</h2>

                    <p class="hint">
                        ${asking === null
                              ? html`
                                    Asked the way this ${config.nodeName} asks for anything: all of the configured
                                    servers at once, and the first usable answer wins. If none of them
                                    answers at all, that takes ${allServersTake(current)} seconds to say so.
                                `
                              : html`
                                    Asked of <code>${isOverOCPP(asking!)
                                                          ? asking!.ocpp?.connection ?? 'CentralSystem'
                                                          : asking!.address.includes(':')
                                                                ? `[${asking!.address}]:${asking!.port}`
                                                                : `${asking!.address}:${asking!.port}`}</code> over
                                    ${asking!.transport} and of nothing else, and without the cache - an
                                    answer somebody else already fetched says nothing about this server.
                                    One that does not answer at all takes
                                    ${oneServerTakes(current, server!)} seconds to say so.
                                `}
                    </p>

                    <form id="query-form" class="form-stack" @submit=${(event: SubmitEvent) => { event.preventDefault(); void ask(); }}>

                        <label>Name or address
                            <input type="text" name="name" placeholder="example.org" value="${testName}"
                                   ?disabled=${busy}
                                   @input=${(event: Event) => { testName = (event.target as HTMLInputElement).value; }} />
                            <span class="hint">
                                An address is turned around and asked as a reverse lookup, which is what
                                somebody typing one into this box means.
                            </span>
                        </label>

                        <div class="record-types">
                            <span class="k">Record types</span>
                            <div class="chips" id="record-types">
                                ${configuration.limits.recordTypes.map((recordType: string) => html`
                                    <button type="button" class="chip tag-button ${testTypes.includes(recordType) ? 'on' : ''}"
                                            data-type="${recordType}" aria-pressed="${testTypes.includes(recordType)}"
                                            ?disabled=${busy}
                                            @click=${() => toggleType(recordType)}>${recordType}</button>
                                `)}
                            </div>
                        </div>

                        <div class="form-actions">
                            <button type="submit" class="btn primary" ?disabled=${busy}>
                                ${busy ? 'Asking ...' : 'Ask'}
                            </button>
                            <button type="button" class="btn" id="query-close" @click=${dismiss}>Close</button>
                            <span id="query-error" class="form-error" role="alert"></span>
                        </div>

                    </form>

                    ${asked === null ? nothing : resultView(asked)}

                `);

            }

            async function ask(): Promise<void> {

                testName = must<HTMLInputElement>(dialog, 'input[name="name"]').value.trim();

                if (testName.length === 0) {
                    must<HTMLElement>(dialog, '#query-error').textContent = 'A name or an address is needed.';
                    return;
                }

                must<HTMLElement>(dialog, '#query-error').textContent = '';

                // The last answer goes the moment the next question is asked.
                // Left standing under "Asking ...", it read as the answer to
                // the new one - and when that one never came back, it went on
                // reading that way.
                asked = null;
                busy  = true;
                paint();

                try
                {
                    // One server's patience when one is asked, and the
                    // longest of them when all are: they are asked at once,
                    // so it does not add up.
                    asked = await api.dns.query(testName,
                                                testTypes,
                                                server === null
                                                    ? allServersTake(current)
                                                    : oneServerTakes(current, server),
                                                server ?? undefined);
                }
                catch (problem)
                {
                    asked = null;
                    busy  = false;
                    paint();
                    must<HTMLElement>(dialog, '#query-error').textContent = errorMessage(problem);
                    return;
                }

                busy = false;
                paint();

            }

            dialog.addEventListener('close',  dismiss);
            dialog.addEventListener('cancel', dismiss);

            paint();
            dialog.showModal();

            must<HTMLInputElement>(dialog, 'input[name="name"]').focus();

        }


        async function load(): Promise<void> {

            try
            {
                // The store beside the configuration and not after it: it only
                // names fingerprints and offers them in a server's dialog, and
                // a store this person may not read is no reason to show no page.
                // The subscriptions beside them, and as little a reason to show
                // no page: a node that cannot say them shows the rest.
                const [ loaded, kept, held ] = await Promise.all([ api.dns.get(),
                                                                   storeOffers('dns'),
                                                                   api.dns.subscriptions().catch(() => null) ]);

                if (cancelled)
                    return;

                current    = loaded;
                offers     = kept;
                inventory  = held ?? null;
                servers = loaded.servers.map(onThePage);

                // Loaded anew - Reload - is what the node has, everywhere: the
                // settings too, which a draw on its own would leave as typed.
                draw();
                content.querySelector<HTMLFormElement>('#dns-form')?.reset();
            }
            catch (problem)
            {
                if (!cancelled)
                    render(content, html`
                        <div class="error-box">The DNS configuration could not be loaded: ${errorMessage(problem)}</div>
                    `);
            }

        }

        // The settings are a form and answer for themselves; the name servers
        // are a list, kept in the page rather than in a form - so it is
        // compared with what the node last said, both as the node would be
        // told them: a pin changed in a dialog and changed back is no change,
        // whichever order its keys came in.
        const release = unsaved.heldBy(
                            () => typedSinceDrawn(content.querySelector('#dns-form')) ||
                                  typedSinceDrawn(content.querySelector('#multicast-form')) ||
                                  typedSinceDrawn(content.querySelector('#dnssec-form')) ||
                                  typedSinceDrawn(content.querySelector('#tls-form')) ||
                                  JSON.stringify(servers.map(entryOf)) !== JSON.stringify((current?.servers ?? []).map(entryOf))
                        );

        void load();

        return () => { cancelled = true; release(); };

    }

};
