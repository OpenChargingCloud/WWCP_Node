import { messageServerAPI as api, type MessageServer, type MessageServerUpdate } from '../api/messageServer';
import { webSocketLoginsAPI, type ClientAuthentication, type WebSocketLogins } from '../api/webSocketLogins';
import { auth } from '../auth';
import { loginServer, nodeNoun, stationsResource, type LoginServer } from '../settings';
import { toURL } from '../../basePath';
import type { Page } from '../../router';
import { mayButNot, reloadButton, shell } from '../../shell';
import { errorMessage, field, formatTimestamp, isChecked, numberField } from '../../ui';
import { anyFormTypedSinceDrawn, unsaved } from '../../unsaved';
import { html, live, nothing, render, repeat, type TemplateResult } from '../../view';


/**
 * What a protocol draws on the page of its server beside what every server
 * has: OCPP its Device Model, say. Given the server as it stands, whether it
 * may be changed, and how a card saves what it says - the fields of the
 * section it changes, the name of the card ("#name-note", "#name-error"), and
 * its form, which goes back to what the server says once it is saved.
 */
export interface MessageServerPageExtension {
    cards?: (Server: MessageServer, Context: MessageServerCardContext) => TemplateResult[];
}

export interface MessageServerCardContext {
    mayChange:  boolean;
    save:       (Update: MessageServerUpdate & Record<string, unknown>, Where: string, Form: HTMLFormElement | null) => Promise<void>;
}

let extension: MessageServerPageExtension = {};

/** Say what a protocol draws on the page of its server beside what every server has. */
export function extendMessageServerPage(Extension: MessageServerPageExtension): void {
    extension = Extension;
}


/** How a client may authenticate, in a few words, and what it needs. */
const WAYS_IN: Record<string, [ string, string ]> = {
    httpAuthWithoutTLS:    [ 'HTTP authentication without TLS', 'a password over an unencrypted connection. Only usable on a network nobody else is on.' ],
    httpAuthOverTLS:       [ 'HTTP authentication over TLS',    'a password over TLS. Needs a server certificate; without one this port does not encrypt at all.' ],
    tlsClientCertificate:  [ 'TLS client certificate',          'a certificate on both sides, and no password. Needs the client to hold a certificate from an authority named under Accepted chains.' ]
};

/** What OCPP calls them: its security profiles 1, 2 and 3. */
const SECURITY_PROFILES: Record<string, string> = {
    httpAuthWithoutTLS:    'security profile 1',
    httpAuthOverTLS:       'security profile 2',
    tlsClientCertificate:  'security profile 3'
};

/** "partner" and "partners", where a page says it at the start of a sentence: "Partners". */
function capitalised(Text: string): string {
    return Text.length > 0 ? Text[0].toUpperCase() + Text.slice(1) : Text;
}


/**
 * A message server of the node - the WebSocket server whoever speaks a
 * protocol of messages with the node connects to, over a WebSocket or SSH -
 * and who is connected: OCPI at a roaming hub or an EMSP, OCPP at a local
 * controller. Which server, and what signs in at it, is what the given
 * server says - loginServer() for the page of the logins' own server, another
 * for a server a node has beside it: the OCPI server of a CSMS, hosted on the
 * port of its charging stations.
 *
 * Changed here, card by card: written to its section of the configuration
 * file, and in effect at once where that can be done while it runs. What is
 * decided when the socket opens cannot be changed under a running server, so
 * the page says which of the fields it just saved wait for the next start,
 * rather than letting somebody find out from a client.
 *
 * Who may connect is changed on the pages beside it - the logins, the
 * accepted chains and the connections, which are every WebSocket server's
 * pages. A server hosted on the port of another has that one's port, door
 * and ways in: of its own only the subprotocols it offers.
 *
 * Drawn by view.ts: a draw changes only what differs, so that what is typed
 * into one card - and its focus - outlives another card being saved or the
 * server being switched on or off.
 */
export function messageServerPageOf(Server: () => LoginServer): Page {

    return {

        title: () => `${capitalised(Server().logins)} that connect`,

        render({ root }) {

            const ws      = Server();

            const content = shell(root, {
                active:    ws.page,
                title:     `${capitalised(ws.logins)} that connect`,
                subtitle:  `The WebSocket server of ${ws.protocol} the ${ws.logins} connect to, and who is connected.`,
                actions:   reloadButton(() => reload())
            });

            render(content, html`<div class="loading">Loading ...</div>`);

            const mayChange = auth.can(ws.resource ?? stationsResource(), 'edit');

            let cancelled = false;
            let server:   MessageServer   | null = null;
            let logins:   WebSocketLogins | null = null;


            function draw(): void {

                if (server === null)
                    return;

                const configuration = server;
                const waiting       = configuration.state.waitingForARestart;
                const hosted        = configuration.hostedOn !== undefined && configuration.hostedOn !== null;

                render(content, html`

                    ${mayChange ? nothing : html`
                        <div class="notice">
                            ${mayButNot(`look at the server of the ${ws.logins}`, 'change it')}
                        </div>
                    `}

                    ${waiting.length === 0 ? nothing : html`
                        <div class="notice warn" id="message-server-waiting">
                            <strong>Saved, and waiting for the next start:</strong> ${waiting.join(', ')}.
                            The socket is opened once, when the server is built - so these are in the configuration
                            file but not in effect. Everything else on this page took effect at once.
                        </div>
                    `}

                    ${hosted ? html`
                        <div class="notice" id="message-server-hosted">
                            ${ws.protocol} is served on the port of <strong>${configuration.hostedOn}</strong>: its port, who may come
                            in and how are that server's, and changed there. Of its own, only the versions it offers are
                            changed here.
                        </div>
                    ` : nothing}

                    <div class="cards">

                        ${stateCard(configuration)}
                        ${hosted ? nothing : serverCard(configuration)}
                        ${hosted ? nothing : sshCard(configuration)}
                        ${socketCard(configuration, hosted)}
                        ${hosted ? nothing : waysInCard(configuration)}
                        ${hosted ? nothing : reachableCard(configuration)}
                        ${hosted ? nothing : loggingCard(configuration)}
                        ${(extension.cards?.(configuration, { mayChange, save }) ?? [])}
                        ${loginsCard()}
                        ${connectedCard(configuration)}

                    </div>
                `);

            }


            // Right now: whether it listens, where, and what a client pins.
            function stateCard(configuration: MessageServer): TemplateResult {

                const state = configuration.state;

                return html`
                    <section class="card">

                        <h2><i class="fa-solid fa-circle-info"></i> Right now</h2>

                        ${state.http3Problem ? html`
                            <div class="notice warn" id="http3-problem">
                                No WebSockets over HTTP/3: ${state.http3Problem}
                            </div>
                        ` : nothing}

                        <dl class="kv">

                            <dt>Protocol</dt>
                            <dd id="message-server-protocol">${configuration.protocol} ${configuration.versions.join(', ')}</dd>

                            <dt>WebSocket</dt>
                            <dd id="message-server-websocket">
                                ${state.running
                                      ? html`<span class="badge ok">listening</span> on port ${configuration.port}${state.tls ? ', over TLS' : ', without TLS'}`
                                      : configuration.enabled
                                            ? html`<span class="badge warn">switched on, not listening</span>`
                                            : html`<span class="badge">switched off</span>`}
                            </dd>

                            <dt>SSH</dt>
                            <dd id="message-server-ssh">
                                ${state.ssh
                                      ? html`<span class="badge ok">served</span> on port ${state.sshPort ?? '-'}, as the subsystem <code>${configuration.sshSubsystem}</code>`
                                      : html`<span class="badge">not served</span>`}
                            </dd>

                            <dt>Encrypted</dt>
                            <dd class="${state.tls ? 'ok' : 'warn'}" id="message-server-tls">
                                ${state.tls ? 'TLS' : ws.securityProfiles ? 'no - security profile 1 only' : 'no - a password without TLS only'}
                            </dd>

                            <dt>${capitalised(ws.logins)} connect to</dt>
                            <dd><code id="message-server-url">${state.url}</code></dd>

                            <dt>HTTP/3</dt>
                            <dd id="state-http3">${!configuration.http3
                                    ? 'not taken'
                                    : typeof state.http3Port === 'number'
                                          ? `on UDP port ${state.http3Port}`
                                          : 'asked for, and not taken now'}</dd>

                            ${state.keyPin ? html`
                                <dt>Key pin</dt>
                                <dd><code class="keypin" id="state-keypin">${state.keyPin}</code></dd>
                            ` : nothing}

                            ${state.keyPin && (state.keyPins ?? []).some(pin => pin !== state.keyPin) ? html`
                                <dt>Other key pins</dt>
                                <dd id="state-other-keypins">${(state.keyPins ?? []).filter(pin => pin !== state.keyPin).map(pin => html`<div><code class="keypin">${pin}</code></div>`)}</dd>
                            ` : nothing}

                            <dt>Connected</dt>
                            <dd>${state.connections}</dd>

                            <dt>${capitalised(ws.logins)} that may sign in</dt>
                            <dd>${state.webSocketLogins}</dd>

                            <dt>Accepted chains</dt>
                            <dd>${state.trustedChains}</dd>

                            ${configuration.hosts && configuration.hosts.length > 0 ? html`
                                <dt>On this port as well</dt>
                                <dd id="message-server-hosts">${configuration.hosts.join(', ')}</dd>
                            ` : nothing}

                        </dl>

                        ${configuration.file ? html`
                            <p class="hint">Written to the <code>${configuration.section}</code> section of <code>${configuration.file}</code>.</p>
                        ` : nothing}

                    </section>
                `;

            }


            // Switched on or off, and HTTP/3: in effect the moment they are flipped.
            function serverCard(configuration: MessageServer): TemplateResult {

                return html`
                    <section class="card">

                        <h2><i class="fa-solid fa-power-off"></i> The server</h2>

                        <label class="switch">
                            <input type="checkbox" id="enabled"
                                   .checked=${live(configuration.enabled)}
                                   ?disabled=${!mayChange}
                                   @change=${(event: Event) => void save({ enabled: (event.target as HTMLInputElement).checked }, 'socket', null)} />
                            <span>${configuration.enabled ? 'switched on' : 'switched off'}</span>
                        </label>

                        <p class="hint">
                            Switched off, no ${ws.login} can connect at all. This is a setting of this ${nodeNoun()} that
                            opens a port to a network rather than reaching out to one, so it starts switched off and stays
                            that way until somebody says otherwise.
                        </p>

                        <label class="switch">
                            <input type="checkbox" id="http3"
                                   .checked=${live(configuration.http3)}
                                   ?disabled=${!mayChange}
                                   @change=${(event: Event) => void save({ http3: (event.target as HTMLInputElement).checked }, 'http3', null)} />
                            <span>Take WebSockets over HTTP/3 as well</span>
                        </label>

                        <p class="hint">
                            HTTP/3 opens a UDP port of the same number beside the TCP port, and needs TLS. It is what
                            a one-time password bound to its TLS session is checked over; without it, such a connection
                            is not let in. Taken or not from the moment it is saved, without a restart.
                        </p>

                        <div class="form-actions">
                            <span id="http3-note"  class="form-notice" role="status"></span>
                            <span id="http3-error" class="form-error"  role="alert"></span>
                        </div>

                    </section>
                `;

            }


            // The protocol over the node's SSH server, beside the socket below,
            // switched on and off without a restart.
            function sshCard(configuration: MessageServer): TemplateResult {

                const ssh = configuration.ssh;

                return html`
                    <section class="card" id="ssh-card">

                        <h2><i class="fa-solid fa-terminal"></i> ${ws.protocol} over SSH</h2>

                        <label class="switch">
                            <input type="checkbox" id="ssh-enabled"
                                   .checked=${live(ssh.enabled)}
                                   ?disabled=${!mayChange}
                                   @change=${(event: Event) => void save({ ssh: { enabled: (event.target as HTMLInputElement).checked } }, 'ssh', null)} />
                            <span>${ssh.enabled ? 'switched on' : 'switched off'}</span>
                        </label>

                        ${ssh.enabled && !ssh.state.sshServer ? html`
                            <p class="warn" id="ssh-no-server">
                                The SSH server of this ${nodeNoun()} is off, so no ${ws.login} can reach it over SSH.
                                Switch SSH on under Configuration.
                            </p>
                        ` : nothing}

                        <dl class="kv">
                            <dt>Served</dt>
                            <dd class="${ssh.state.served ? 'ok' : 'muted'}">${ssh.state.served ? 'yes' : 'no'}</dd>

                            <dt>Subsystem</dt>
                            <dd><code>${ssh.subsystem}</code>${ssh.state.port ? html`, on port ${ssh.state.port}` : nothing}</dd>

                            ${ssh.state.hostKey ? html`
                                <dt>Host key</dt>
                                <dd><code id="ssh-host-key">${ssh.state.hostKey}</code></dd>
                            ` : nothing}
                        </dl>

                        <p class="hint">
                            A ${ws.login} signs in to the SSH server under its login with an SSH key it was given under
                            WebSocket logins, and gets ${ws.protocol} and nothing else. It pins the host key above, as it
                            would a certificate. Switching this off ends every session of ${ws.protocol} over SSH.
                        </p>

                        <span id="ssh-error" class="form-error" role="alert"></span>

                    </section>
                `;

            }


            // What is decided when the socket opens - and, of a hosted server,
            // the versions it offers, which is all of it that is its own.
            function socketCard(configuration: MessageServer, hosted: boolean): TemplateResult {

                return html`
                    <section class="card">

                        <h2><i class="fa-solid fa-network-wired"></i> ${hosted ? 'Versions' : 'Socket'}</h2>

                        <form id="socket-form" class="form-stack" @submit=${(event: SubmitEvent) => saveSocket(event, hosted)}>

                            ${hosted ? nothing : html`
                                <label>Listen on
                                    <input type="text" name="address" value="${configuration.address ?? ''}"
                                           placeholder="0.0.0.0" ?disabled=${!mayChange} />
                                </label>

                                <label>TCP port
                                    <input type="number" name="port" min="1" max="65535"
                                           value="${configuration.port}" ?disabled=${!mayChange} />
                                </label>
                            `}

                            <fieldset class="checks">
                                <legend>${ws.protocol} versions offered</legend>
                                ${configuration.limits.subprotocols.map(subprotocol => html`
                                    <label class="check">
                                        <input type="checkbox" name="subprotocol" value="${subprotocol}"
                                               ?checked=${configuration.subprotocols.includes(subprotocol)}
                                               ?disabled=${!mayChange} />
                                        <span>${subprotocol}</span>
                                    </label>
                                `)}
                            </fieldset>

                            ${hosted ? nothing : html`
                                <label>Oldest TLS version accepted
                                    <select name="minTLSVersion" ?disabled=${!mayChange}>
                                        ${configuration.limits.tlsVersions.map(version => html`
                                            <option value="${version}"
                                                    ?selected=${version === configuration.minTLSVersion}>
                                                TLS ${version}
                                            </option>
                                        `)}
                                    </select>
                                </label>

                                <label>At most this many connected at once
                                    <input type="number" name="maxConnections" min="1" max="${configuration.limits.maxConnections}"
                                           value="${configuration.maxConnections ?? ''}" placeholder="as many as the transport takes"
                                           ?disabled=${!mayChange} />
                                </label>

                                <label>Ping a silent connection every ... seconds
                                    <input type="number" name="pingEverySeconds"
                                           min="${configuration.limits.minPingEverySeconds ?? 5}" max="${configuration.limits.maxPingEverySeconds ?? 3600}"
                                           value="${configuration.pingEverySeconds ?? ''}" placeholder="as the transport does"
                                           ?disabled=${!mayChange} />
                                </label>

                                <span class="hint">
                                    This is how a ${ws.login} that went away without closing its connection is noticed, so it
                                    has to be shorter than the idle timeout of whatever is in between - over mobile networks
                                    and behind NAT, frequently a minute or two.
                                </span>
                            `}

                            <div class="form-actions">
                                <button type="submit" class="btn primary" ?disabled=${!mayChange}>Save</button>
                                <span id="socket-note"  class="form-notice" role="status"></span>
                                <span id="socket-error" class="form-error"  role="alert"></span>
                            </div>

                            <span class="hint">
                                Everything here is decided when the socket opens, so saving it writes the file and the next
                                start puts it into effect. Every ${ws.login} connects again then.
                            </span>

                        </form>

                    </section>
                `;

            }


            // How a client may authenticate - OCPP's security profiles, where the
            // server is OCPP's.
            function waysInCard(configuration: MessageServer): TemplateResult {

                return html`
                    <section class="card">

                        <h2><i class="fa-solid fa-shield-halved"></i> Client authentication</h2>

                        <form id="profiles-form" class="form-stack" @submit=${saveWaysIn}>

                            <fieldset class="checks">
                                <legend>A ${ws.login} may authenticate by</legend>
                                ${configuration.limits.clientAuthentication.map(way => html`
                                    <label class="check">
                                        <input type="checkbox" name="authentication" value="${way}"
                                               ?checked=${configuration.clientAuthentication.includes(way)}
                                               ?disabled=${!mayChange} />
                                        <span><strong>${WAYS_IN[way]?.[0] ?? way}</strong> &mdash;
                                              ${ws.securityProfiles && SECURITY_PROFILES[way] ? `${SECURITY_PROFILES[way]}: ` : ''}${WAYS_IN[way]?.[1] ?? ''}</span>
                                    </label>
                                `)}
                            </fieldset>

                            <label class="check">
                                <input type="checkbox" name="checkCertificateRevocation"
                                       ?checked=${configuration.checkCertificateRevocation}
                                       ?disabled=${!mayChange} />
                                <span>Check a client certificate against its issuer's revocation list</span>
                            </label>

                            <span class="hint">
                                Off by default: a ${nodeNoun()} without a route to the list turns every client away on the
                                day the network changes, if it checks.
                            </span>

                            <div class="form-actions">
                                <button type="submit" class="btn primary" ?disabled=${!mayChange}>Save</button>
                                <span id="profiles-note"  class="form-notice" role="status"></span>
                                <span id="profiles-error" class="form-error"  role="alert"></span>
                            </div>

                            ${configuration.clientAuthentication.some(way => way !== 'httpAuthWithoutTLS') && !configuration.state.hasCertificate
                                  ? html`
                                      <div class="notice warn" id="no-certificate">
                                          HTTP authentication over TLS or a TLS client certificate is allowed, but there is no
                                          server certificate - so this port is <strong>not encrypted</strong> and only HTTP
                                          authentication without TLS can be used on it.
                                          <a href="${toURL('/configuration/server-identities')}">Make a TLS server identity for the listener
                                          "${configuration.listener ?? ws.protocol.toLowerCase()}", or a server key of it for the clients to pin</a>.
                                      </div>
                                  `
                                  : nothing}

                            ${configuration.clientAuthentication.includes('tlsClientCertificate') && configuration.state.trustedChains === 0
                                  ? html`
                                      <div class="notice warn" id="no-chains">
                                          A TLS client certificate is allowed, but no certificate authority has been named to accept
                                          ${ws.logins} from, so none can connect with a certificate - unless it is let in by a key
                                          pin listed for it. An empty list is "nobody", not "everybody" &mdash;
                                          <a href="${toURL(ws.trustPage)}">name one</a>.
                                      </div>
                                  `
                                  : nothing}

                        </form>

                    </section>
                `;

            }


            // The names a certificate has to carry.
            function reachableCard(configuration: MessageServer): TemplateResult {

                return html`
                    <section class="card">

                        <h2><i class="fa-solid fa-location-dot"></i> Reachable as</h2>

                        <form id="reachable-form" class="form-stack" @submit=${saveReachable}>

                            <label>One name or address per line
                                <textarea name="reachableAs" rows="4"
                                          placeholder="node.example.org&#10;192.168.1.10"
                                          .defaultValue=${configuration.reachableAs.join('\n')}
                                          ?disabled=${!mayChange}></textarea>
                            </label>

                            <span class="hint">
                                What the ${ws.logins} connect to. A certificate that does not carry these names is a
                                certificate they refuse, whatever else is right about it - so this list is what goes into a
                                signing request, and what an uploaded certificate is held against.
                            </span>

                            <div class="form-actions">
                                <button type="submit" class="btn primary" ?disabled=${!mayChange}>Save</button>
                                <span id="reachable-note"  class="form-notice" role="status"></span>
                                <span id="reachable-error" class="form-error"  role="alert"></span>
                            </div>

                        </form>

                    </section>
                `;

            }


            // What of this server ends up in the log.
            function loggingCard(configuration: MessageServer): TemplateResult {

                const logging = configuration.logging;
                const window  = Math.round(configuration.limits.suggestedPayloadWindowSeconds / 60);

                return html`
                    <section class="card">

                        <h2><i class="fa-solid fa-list-check"></i> What goes into the log</h2>

                        <form id="logging-form" class="form-stack" @submit=${saveLogging}>

                            <label class="check">
                                <input type="checkbox" name="connections" ?checked=${logging.connections}
                                       ?disabled=${!mayChange} />
                                <span>${capitalised(ws.logins)} connecting and disconnecting</span>
                            </label>

                            <label class="check">
                                <input type="checkbox" name="authentication" ?checked=${logging.authentication}
                                       ?disabled=${!mayChange} />
                                <span>Refused sign-ins and failed TLS handshakes</span>
                            </label>

                            <span class="hint">
                                The switch to leave alone: it is the only record of somebody trying.
                            </span>

                            <label class="check">
                                <input type="checkbox" name="messages" ?checked=${logging.messages}
                                       ?disabled=${!mayChange} />
                                <span>Every ${ws.protocol} message, by name and identification</span>
                            </label>

                            <label class="check">
                                <input type="checkbox" name="pings" ?checked=${logging.pings}
                                       ?disabled=${!mayChange} />
                                <span>The WebSocket pings that keep a connection open</span>
                            </label>

                            <hr />

                            <label class="check">
                                <input type="checkbox" name="payloads" ?checked=${logging.payloads}
                                       ?disabled=${!mayChange} />
                                <span>...and what those messages carry, for the next ${window} minutes</span>
                            </label>

                            <div class="notice">
                                What a message carries may be personal data: who charged, where and how much. This is a
                                decision about personal data and not a verbosity setting, so it cannot be switched on
                                without saying when it goes off again - and it goes off by itself at that moment, whether
                                or not anybody remembered.
                                ${logging.payloadsUntil !== null
                                      ? html`<br /><strong>${logging.payloadsNow ? 'On until' : 'The window ended at'}
                                             ${formatTimestamp(logging.payloadsUntil)}.</strong>`
                                      : nothing}
                            </div>

                            <div class="form-actions">
                                <button type="submit" class="btn primary" ?disabled=${!mayChange}>Save</button>
                                <span id="logging-note"  class="form-notice" role="status"></span>
                                <span id="logging-error" class="form-error"  role="alert"></span>
                            </div>

                        </form>

                    </section>
                `;

            }


            // Who may sign in is on its own page: groups, one-time tokens and two
            // kinds of credential per login, none of which belongs beside the socket.
            function loginsCard(): TemplateResult {

                return html`
                    <section class="card">

                        <h2><i class="fa-solid fa-users-gear"></i> Who may sign in</h2>

                        ${logins === null
                            ? html`
                                <p class="hint" id="message-server-logins-unknown">
                                    How many ${ws.logins} could sign in right now is not said here: the node did not
                                    tell this page.
                                </p>`
                            : html`
                                <p id="message-server-logins">
                                    <strong>${logins.enabled}</strong> of ${logins.logins.length} ${ws.login}(s) could sign in
                                    right now, in ${logins.groups.length} group(s).
                                </p>
                            `}

                        <p class="hint">
                            Which those are, what each of them signs in with, and what their group allows them is managed on
                            its own page; whom a client certificate is believed of, on the page of the accepted chains. A
                            ${ws.login} is written down as both a <a href="${toURL('/configuration/connections')}">connection</a>
                            that lets it in and a login it signs in with.
                        </p>

                        <div class="form-actions">
                            <a class="btn" href="${toURL(ws.loginsPage)}">Logins and groups</a>
                            <a class="btn" href="${toURL(ws.trustPage)}">Accepted chains</a>
                        </div>

                    </section>
                `;

            }


            function connectedCard(configuration: MessageServer): TemplateResult {

                return html`
                    <section class="card">

                        <h2><i class="fa-solid fa-plug"></i> Connected now</h2>

                        ${configuration.connected.length === 0
                              ? html`<p class="muted" id="message-server-connected">No ${ws.login} is connected.</p>`
                              : html`<ul id="message-server-connected">${repeat(configuration.connected, login => login, login => html`<li><code>${login}</code></li>`)}</ul>`}

                    </section>
                `;

            }


            function saveSocket(event: SubmitEvent, hosted: boolean): void {

                event.preventDefault();

                const form = event.currentTarget as HTMLFormElement;

                if (hosted) {
                    void save({ subprotocols: checked(form, 'subprotocol') }, 'socket', form);
                    return;
                }

                const maxConnections    = field(form, 'maxConnections');
                const pingEverySeconds  = field(form, 'pingEverySeconds');

                void save({
                    address:           field(form, 'address') || undefined,
                    port:              numberField(form, 'port'),
                    subprotocols:      checked(form, 'subprotocol'),
                    minTLSVersion:     field(form, 'minTLSVersion'),
                    maxConnections:    maxConnections   === '' ? undefined : numberField(form, 'maxConnections'),
                    pingEverySeconds:  pingEverySeconds === '' ? undefined : numberField(form, 'pingEverySeconds')
                }, 'socket', form);

            }


            function saveWaysIn(event: SubmitEvent): void {

                event.preventDefault();

                const form = event.currentTarget as HTMLFormElement;

                void save({
                    clientAuthentication:        checked(form, 'authentication') as ClientAuthentication[],
                    checkCertificateRevocation:  isChecked(form, 'checkCertificateRevocation')
                }, 'profiles', form);

            }


            function saveReachable(event: SubmitEvent): void {

                event.preventDefault();

                const form  = event.currentTarget as HTMLFormElement;
                const lines = field(form, 'reachableAs', false).
                                  split('\n').
                                  map(line => line.trim()).
                                  filter(line => line.length > 0);

                void save({ reachableAs: lines }, 'reachable', form);

            }


            function saveLogging(event: SubmitEvent): void {

                event.preventDefault();

                const form     = event.currentTarget as HTMLFormElement;
                const payloads = isChecked(form, 'payloads');

                // The window is computed here rather than typed: what somebody is
                // agreeing to is "for the next hour", and a date field would invite
                // "until 2099" without anybody meaning it.
                const until = payloads
                                  ? new Date(Date.now() + (server?.limits.suggestedPayloadWindowSeconds ?? 3600) * 1000).toISOString()
                                  : null;

                void save({
                    logging: {
                        connections:     isChecked(form, 'connections'),
                        authentication:  isChecked(form, 'authentication'),
                        messages:        isChecked(form, 'messages'),
                        pings:           isChecked(form, 'pings'),
                        payloads,
                        payloadsUntil:   until
                    }
                }, 'logging', form);

            }


            /**
             * Tell the node what one card says, and show what it took.
             *
             * @param form  the form saved, which then says what the node took -
             *              or null for a switch, which is in none.
             */
            async function save(update: MessageServerUpdate & Record<string, unknown>, where: string, form: HTMLFormElement | null): Promise<void> {

                const note  = content.querySelector<HTMLElement>(`#${where}-note`);
                const error = content.querySelector<HTMLElement>(`#${where}-error`);

                if (note)   note.textContent  = 'Saving ...';
                if (error)  error.textContent = '';

                try
                {

                    server = await api.save(update, ws.root);

                    if (cancelled)
                        return;

                    if (note)
                        note.textContent = '';

                    draw();

                    // A draw leaves a form as it is typed into; the one saved goes
                    // back to what it says now - the node's answer.
                    form?.reset();

                }
                catch (problem)
                {

                    if (cancelled)
                        return;

                    if (note)   note.textContent  = '';
                    if (error)  error.textContent = errorMessage(problem);

                    // What the node refused is not what it is running, so the page
                    // goes back to saying what is true - a switch flipped back with
                    // it, what is typed into the forms kept, to be put right, and why
                    // it was refused as well.
                    await load();

                }

            }


            /**
             * The page as the node has it now, drawn over the page as it is - what
             * is typed into its forms kept, as a draw keeps it. Reload empties them
             * itself. The logins are only counted, and a page without the right to
             * read them goes without.
             */
            async function load(): Promise<void> {

                try
                {

                    const [ configuration, those ] = await Promise.all([
                        api.get(ws.root),
                        webSocketLoginsAPI.logins.get(ws.loginsRoot ?? ws.root).catch(() => null)
                    ]);

                    if (cancelled)
                        return;

                    server  = configuration;
                    logins  = those;

                    draw();

                }
                catch (problem)
                {
                    if (!cancelled)
                        render(content, html`<div class="error-box">${errorMessage(problem)}</div>`);
                }

            }


            /**
             * Loaded anew - Reload - is what the node has, the forms too, which a
             * draw on its own would leave as typed.
             */
            async function reload(): Promise<void> {

                await load();

                if (!cancelled)
                    content.querySelectorAll('form').forEach(form => form.reset());

            }


            // Every card with a Save button is a draft until it is saved. The
            // switches are in no form: they take effect the moment they are flipped.
            const release = unsaved.heldBy(() => anyFormTypedSinceDrawn(content));

            void load();

            return () => { cancelled = true; release(); };

        }

    };

}

/** The page of the server loginServer() names. */
export const messageServerPage: Page = messageServerPageOf(loginServer);


/** The values of every checked box of one name. */
function checked(form: HTMLFormElement, name: string): string[] {
    return new FormData(form).getAll(name).map(String);
}
