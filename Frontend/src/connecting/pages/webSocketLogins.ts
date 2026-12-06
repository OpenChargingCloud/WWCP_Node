import { webSocketLoginsAPI as api, type AuthMethod, type ClientAuthentication, type Forwarding, type ForwardingTarget, type LoginGroup, type NodePeer, type RightsProfile, type WebSocketLogin, type WebSocketLogins, type I18NString, inEnglish, textOf } from '../api/webSocketLogins';
import { auth } from '../auth';
import { loginServer, nodeNoun, stationsResource } from '../settings';
import { must } from '../../html';
import { toURL } from '../../basePath';
import type { Page } from '../../router';
import { mayButNot, reloadButton, shell } from '../../shell';
import { errorMessage, field, formatTimestamp } from '../../ui';
import { anyFormTypedSinceDrawn, unsaved } from '../../unsaved';
import { limitsFrom, limitsText } from './resolveDNSLimits';
import { html, keyed, live, nothing, render, repeat, type TemplateResult } from '../../view';


/** How a client may authenticate, by OCPP's security profile 1, 2 and 3. */
const BY_PROFILE: ClientAuthentication[] = [ 'httpAuthWithoutTLS', 'httpAuthOverTLS', 'tlsClientCertificate' ];

/** OCPP's security profile of each way a client may authenticate. */
const PROFILE_OF: Record<ClientAuthentication, number> = { httpAuthWithoutTLS: 1, httpAuthOverTLS: 2, tlsClientCertificate: 3 };

/** NTS key establishment over SSH: a station's time over the connection it has anyway. */
const channelNTSKE = 'ntske/1@open.charging.cloud';

/** DNS-over-SSH: a station's names over the connection it has anyway. */
const channelDNS   = 'dns@open.charging.cloud';

/** What a channel is called where there is little room. */
function channelName(channel: string): string {
    return channel === channelNTSKE ? 'time (NTS-KE)'
         : channel === channelDNS   ? 'names (DNS)'
         :                            channel;
}

/** A way a client may authenticate, in a few words - where the server does not speak of OCPP's profiles. */
const IN_WORDS: Record<ClientAuthentication, string> = {
    httpAuthWithoutTLS:    'HTTP authentication without TLS',
    httpAuthOverTLS:       'HTTP authentication over TLS',
    tlsClientCertificate:  'a TLS client certificate'
};

/** A way a client may authenticate where there is little room: OCPP's profile, or a word. */
function badgeOf(authentication: ClientAuthentication): string | number {
    return loginServer().securityProfiles
               ? PROFILE_OF[authentication]
               : { httpAuthWithoutTLS: 'HTTP', httpAuthOverTLS: 'HTTPS', tlsClientCertificate: 'certificate' }[authentication];
}

/**
 * Who may sign in to a WebSocket server of this node - the charging station
 * server, the server of the registration authorities of a PKI: see
 * loginServer() -, with what, and under which group's rules.
 *
 * The page is built around one thing being true: a credential can be shown
 * exactly once. A password is kept as a hash and cannot be read back at all; a
 * TOTP shared secret has to stay readable for the controller to compute tokens
 * from, but it is still never put into the list this page reads. So both are
 * handed out at the moment they are set and never again, and the page says so
 * where somebody would otherwise go looking for them.
 *
 * Drawn by view.ts: a draw changes only what differs, so that a station half
 * typed into the form below the list outlives a group being saved, or a
 * station switched off, moved or removed - and so does its focus.
 */
export const webSocketLoginsPage: Page = {

    title: 'WebSocket logins',

    render({ root }) {

        const server  = loginServer();

        const content = shell(root, {
            active:    server.loginsPage,
            title:     'WebSocket logins',
            subtitle:  `Who may sign in at the WebSocket server - ${server.who} - with what, and what their group allows them.`,
            actions:   reloadButton(() => reload())
        });

        render(content, html`<div class="loading">Loading ...</div>`);

        const mayChange = auth.can(stationsResource(), 'edit');

        let cancelled = false;
        let store: WebSocketLogins | null = null;

        /** The credential that was just set, offered once and then gone. */
        let justMade: { login: string; what: string; secret: string } | null = null;

        /** The group whose settings are open, or null while none is. */
        let editing: string | null = null;

        /** Where the logins are forwarded: the peers a target may name - null where they could not be read -, and the switch. */
        let peers:       NodePeer[] | null = null;
        let forwarding:  Forwarding | null = null;

        /** The target being written - '' for a new one - and its peers in order so far; null while none is. */
        let targeting:   string | null = null;
        let draftPeers:  string[]      = [];

        /** The rights profile being written - "protocol/id", '' for a new one -, or null while none is. */
        let profiling:   string | null = null;


        function draw(): void {

            if (store === null)
                return;

            const logins = store;

            render(content, html`

                ${mayChange ? nothing : html`
                    <div class="notice">
                        ${mayButNot('look at the logins', 'change them')}
                    </div>
                `}

                ${justMade === null ? nothing : html`
                    <div class="notice ok">
                        <strong>The ${justMade.what} of '${justMade.login}' is</strong>
                        <code class="password">${justMade.secret}</code><br />
                        Write it down or type it into the ${server.login} now. This is the only place it is
                        handed out - the list below never carries it.
                    </div>
                `}

                <div class="cards">
                    ${groupsCard(logins)}
                    ${logins.rightsProfiles === undefined ? nothing : rightsCard(logins, logins.rightsProfiles)}
                    ${loginsCard(logins)}
                    ${logins.targets === undefined ? nothing : targetsCard(logins, logins.targets)}
                </div>
            `);

        }


        // What a group allows its members, said once for a whole site.
        function groupsCard(logins: WebSocketLogins): TemplateResult {

            return html`
                <section class="card wide">

                    <h2><i class="fa-solid fa-layer-group"></i> Login groups</h2>

                    <p class="hint">
                        A group says how its members may prove who they are and how they may authenticate at the
                        server${server.securityProfiles ? ` - OCPP's security profiles` : ''}. It can only narrow what
                        <a href="${toURL(server.page)}">the server itself</a> allows, never widen it - and a
                        group with nothing ticked lets nobody in, which is how a whole site is stopped in one move.
                    </p>

                    <div class="table-scroll">
                        <table class="table">
                            <thead>
                                <tr>
                                    <th>Group</th>
                                    <th>Accepts</th>
                                    <th>${server.securityProfiles ? 'Profiles' : 'Authenticates by'}</th>
                                    <th>Members</th>
                                    ${logins.rightsProfiles === undefined ? nothing : html`<th>Rights</th>`}
                                    <th>On</th>
                                    <th></th>
                                </tr>
                            </thead>
                            <tbody>
                                ${repeat(logins.groups, group => group.id, group => groupRow(group, logins))}
                            </tbody>
                        </table>
                    </div>

                    ${editing === null
                          ? nothing
                          : keyed(editing, groupForm(logins.groups.find(group => group.id === editing) ?? null))}

                    ${editing !== null || !mayChange ? nothing : html`
                        <div class="form-actions">
                            <button type="button" id="group-new" class="btn"
                                    ?disabled=${logins.groups.length >= logins.maxGroups} @click=${() => openGroup('')}>
                                Make a group
                            </button>
                        </div>
                    `}

                </section>
            `;

        }


        function groupRow(group: LoginGroup, logins: WebSocketLogins): TemplateResult {

            return html`
                <tr class="${group.enabled ? '' : 'dimmed'}">

                    <td>
                        <code>${group.id}</code>
                        ${group.builtIn ? html`<span class="badge">built in</span>` : nothing}
                        <div class="small muted">${group.name}${group.description ? ` - ${textOf(group.description)}` : ''}</div>
                    </td>

                    <td>
                        ${group.authMethods.length === 0
                              ? html`<span class="badge warn">nothing</span>`
                              : group.authMethods.map(method => html`<span class="badge">${method}</span> `)}
                        ${(group.sshChannels ?? []).length === 0 ? nothing : html`
                            <div class="small muted">over SSH besides ${server.protocol}: ${(group.sshChannels ?? []).map(channelName).join(', ')}</div>
                        `}
                    </td>

                    <td>
                        ${group.clientAuthentication.length === 0
                              ? html`<span class="badge warn">none</span>`
                              : group.clientAuthentication.map(authentication => html`<span class="badge" title="${authentication}">${badgeOf(authentication)}</span> `)}
                    </td>

                    <td>${group.members}</td>

                    ${logins.rightsProfiles === undefined ? nothing : html`<td>${rightsCell('group', group.id, group.protocols, group.rights, logins)}</td>`}

                    <td>${group.enabled ? 'yes' : html`<span class="warn">no</span>`}</td>

                    <td class="right">
                        <button type="button" class="btn small group-edit" data-id="${group.id}"
                                ?disabled=${!mayChange} @click=${() => openGroup(group.id)}>
                            Settings
                        </button>
                        <button type="button" class="btn small danger group-remove" data-id="${group.id}"
                                ?disabled=${!mayChange || group.builtIn || group.members !== 0}
                                @click=${() => void removeGroup(group.id)}>
                            Remove
                        </button>
                    </td>

                </tr>
            `;

        }


        // Making a group and changing one are the same form; a new one simply
        // starts empty and lets the identification be typed.
        function groupForm(group: LoginGroup | null): TemplateResult {

            const ticked = (method: AuthMethod) => group?.authMethods.includes(method) ?? true;

            // A grant of its own: a new group gives neither until somebody says so.
            const given  = (channel: string) => group?.sshChannels?.includes(channel) ?? false;
            const onProfile = (profile: number) => group?.clientAuthentication.includes(BY_PROFILE[profile - 1]!) ?? true;

            return html`
                <form id="group-form" class="form-stack" data-id="${group?.id ?? ''}" @submit=${saveGroup}>

                    <h3>${group === null ? 'A new group' : `The group '${group.id}'`}</h3>

                    ${group !== null ? nothing : html`
                        <label>Identification
                            <input type="text" name="id" placeholder="field-test" maxlength="32" required
                                   pattern="[a-z0-9\\-]+" />
                            <span class="hint">Lower-case letters, digits and hyphens.</span>
                        </label>
                    `}

                    <label>Name
                        <input type="text" name="name" maxlength="60" value="${group?.name ?? ''}"
                               placeholder="Field test" />
                    </label>

                    <label>What it is
                        <input type="text" name="description" maxlength="200" value="${textOf(group?.description) ?? ''}" />
                    </label>

                    <fieldset>
                        <legend>Ways in it accepts</legend>
                        <label class="check">
                            <input type="checkbox" name="basic" ?checked=${ticked('basic')} />
                            <span>A password (HTTP Basic Authentication)</span>
                        </label>
                        <label class="check">
                            <input type="checkbox" name="totp" ?checked=${ticked('totp')} />
                            <span>A one-time token (HTTP TOTP Authentication)</span>
                        </label>
                        <label class="check">
                            <input type="checkbox" name="certificate" ?checked=${ticked('certificate')} />
                            <span>A TLS client certificate</span>
                        </label>
                        <label class="check">
                            <input type="checkbox" name="sshkey" ?checked=${ticked('sshkey')} />
                            <span>${server.securityProfiles
                                        ? `An SSH key (${server.protocol}-over-SSH - no security profile, so the profiles below are not asked)`
                                        : `An SSH key (${server.protocol} over SSH - the ways below are not asked)`}</span>
                        </label>
                        <label class="check">
                            <input type="checkbox" name="keypin" ?checked=${ticked('keypin')} />
                            <span>${server.securityProfiles
                                        ? 'A key pin of a TLS client key (security profile 3, without a certificate authority)'
                                        : 'A key pin of a TLS client key (a TLS client certificate, without a certificate authority)'}</span>
                        </label>
                    </fieldset>

                    ${!server.sshChannels ? nothing : html`<fieldset>
                        <legend>What its stations have over their SSH connection besides OCPP</legend>
                        <label class="check">
                            <input type="checkbox" name="channelNTSKE" ?checked=${given(channelNTSKE)} />
                            <span>Their time (NTS key establishment, <code>${channelNTSKE}</code>)</span>
                        </label>
                        <label class="check">
                            <input type="checkbox" name="channelDNS" ?checked=${given(channelDNS)} />
                            <span>Their names (DNS, <code>${channelDNS}</code>)</span>
                        </label>
                        <span class="hint">For stations that sign in with an SSH key, and only where this ${nodeNoun()} serves it. A key for OCPP has neither by itself.</span>
                    </fieldset>`}

                    <fieldset>
                        <legend>${server.securityProfiles ? `How its members may authenticate (OCPP's security profiles)` : 'How its members may authenticate'}</legend>
                        <label class="check">
                            <input type="checkbox" name="profile1" ?checked=${onProfile(1)} />
                            <span>${server.securityProfiles ? '1 - ' : ''}HTTP authentication without TLS: a password on an unencrypted port</span>
                        </label>
                        <label class="check">
                            <input type="checkbox" name="profile2" ?checked=${onProfile(2)} />
                            <span>${server.securityProfiles ? '2 - ' : ''}HTTP authentication over TLS: a password over TLS</span>
                        </label>
                        <label class="check">
                            <input type="checkbox" name="profile3" ?checked=${onProfile(3)} />
                            <span>${server.securityProfiles ? '3 - a' : 'A'} TLS client certificate</span>
                        </label>
                    </fieldset>

                    <label class="switch">
                        <input type="checkbox" name="enabled" ?checked=${group?.enabled ?? true} />
                        <span>Its members may sign in</span>
                    </label>

                    <div class="form-actions">
                        <button type="submit" class="btn primary">Save the group</button>
                        <button type="button" id="group-cancel" class="btn" @click=${() => { editing = null; draw(); }}>Cancel</button>
                        <span id="group-error" class="form-error" role="alert"></span>
                    </div>

                </form>
            `;

        }


        // Who may sign in, and with what.
        function loginsCard(logins: WebSocketLogins): TemplateResult {

            return html`
                <section class="card wide">

                    <h2><i class="fa-solid ${server.icon}"></i> WebSocket logins</h2>

                    <p class="hint">
                        A ${server.login} that is not in this list cannot sign in with a password or a token,
                        whatever it calls itself. One that comes in on a client certificate does not need to
                        be listed - but listing it puts it into a group, which is the only way to say anything
                        about it. Kept in ${logins.file}.
                    </p>

                    ${logins.logins.length === 0
                          ? html`<p class="muted">No ${server.login} may sign in yet.</p>`
                          : html`
                              <div class="table-scroll">
                                  <table class="table">
                                      <thead>
                                          <tr>
                                              <th>Identification</th>
                                              <th>What it is</th>
                                              <th>Group</th>
                                              ${logins.rightsProfiles === undefined ? nothing : html`<th>Rights</th>`}
                                              <th>Signs in with</th>
                                              <th>Added</th>
                                              <th>May sign in</th>
                                              <th></th>
                                          </tr>
                                      </thead>
                                      <tbody>
                                          ${repeat(logins.logins, station => station.login, station => loginRow(station, logins))}
                                      </tbody>
                                  </table>
                              </div>
                          `}

                    <form id="station-form" class="form-row" @submit=${addStation}>

                        <label>Identification
                            <input type="text" name="id" placeholder="${server.example}" maxlength="48"
                                   ?disabled=${!mayChange} required />
                        </label>

                        <label>What it is
                            <input type="text" name="description" placeholder="${server.describedAs}" maxlength="200"
                                   ?disabled=${!mayChange} />
                        </label>

                        <label>Group
                            <select name="group" ?disabled=${!mayChange}>
                                ${logins.groups.map(group => html`
                                    <option value="${group.id}"
                                            ?selected=${group.id === logins.defaultGroup}>
                                        ${group.name}
                                    </option>
                                `)}
                            </select>
                        </label>

                        <label>Password
                            <input type="text" name="password" placeholder="leave empty to make one up"
                                   minlength="${logins.minPasswordLength}" maxlength="64"
                                   ?disabled=${!mayChange} />
                        </label>

                        <div class="form-actions">
                            <button type="submit" class="btn primary" ?disabled=${!mayChange}>
                                Add or change
                            </button>
                            <span id="station-error" class="form-error" role="alert"></span>
                        </div>

                    </form>

                    <h3>An SSH key, for ${server.protocol}-over-SSH</h3>

                    <p class="hint">
                        Its public key, as one line of an authorized_keys file - options such as
                        <code>from="10.10.0.0/16"</code> in front where wanted. It signs in to this ${nodeNoun()}'s SSH
                        server under its identification, and gets ${server.protocol} and nothing else. A ${server.login} that is not listed
                        yet is added with it. One key is one ${server.login}.
                    </p>

                    <form id="sshkey-form" class="form-row" @submit=${addSSHKey}>

                        <label>Identification
                            <input type="text" name="id" placeholder="${server.example}" maxlength="48"
                                   ?disabled=${!mayChange} required />
                        </label>

                        <label>Its public key
                            <input type="text" name="line" placeholder="ssh-ed25519 AAAA... ${server.example}"
                                   ?disabled=${!mayChange} required />
                        </label>

                        <label>Called
                            <input type="text" name="label" placeholder="bay 1" maxlength="200"
                                   ?disabled=${!mayChange} />
                        </label>

                        <div class="form-actions">
                            <button type="submit" class="btn primary" ?disabled=${!mayChange}>
                                Give it the key
                            </button>
                            <span id="sshkey-error" class="form-error" role="alert"></span>
                        </div>

                    </form>

                    <h3>A key pin, for a TLS client key</h3>

                    <p class="hint">
                        SHA-256 over its public key${server.securityProfiles ? ', as the station shows it at commissioning' : ''}: 64 hexadecimal
                        digits, with or without colons, or <code>sha256//</code> and base64. It is let in by
                        that key alone, in whatever certificate it wraps it - only on its own path, and as nobody the
                        certificate names. A ${server.login} with key pins is not let in by a certificate authority's
                        certificate in its name. A ${server.login} that is not listed yet is added with it. One key is one
                        ${server.login}.
                    </p>

                    <form id="keypin-form" class="form-row" @submit=${addKeyPin}>

                        <label>Identification
                            <input type="text" name="id" placeholder="${server.example}" maxlength="48"
                                   ?disabled=${!mayChange} required />
                        </label>

                        <label>Its key pin
                            <input type="text" name="pin" placeholder="64 hexadecimal digits" maxlength="200"
                                   ?disabled=${!mayChange} required />
                        </label>

                        <label>Called
                            <input type="text" name="label" placeholder="bay 1" maxlength="200"
                                   ?disabled=${!mayChange} />
                        </label>

                        <div class="form-actions">
                            <button type="submit" class="btn primary" ?disabled=${!mayChange}>
                                Let it in by the pin
                            </button>
                            <span id="keypin-error" class="form-error" role="alert"></span>
                        </div>

                    </form>

                </section>
            `;

        }


        function loginRow(station: WebSocketLogin, logins: WebSocketLogins): TemplateResult {

            const group = logins.groups.find(one => one.id === station.group);

            // What the station carries is one thing; what its group still
            // accepts is another. Showing only the first would be a page that
            // says "password" beside a station that cannot use one.
            const usable = (method: AuthMethod) => group?.enabled === true && group.authMethods.includes(method);

            return html`
                <tr class="${station.enabled && group?.enabled !== false ? '' : 'dimmed'}">

                    <td><code>${station.login}</code></td>

                    <td>${textOf(station.description) ?? '-'}</td>

                    <td>
                        <select class="station-group" data-id="${station.login}" ?disabled=${!mayChange}
                                .value=${live(station.group)}
                                @change=${(event: Event) => void move(station.login, (event.target as HTMLSelectElement).value)}>
                            ${repeat(logins.groups, one => one.id, one => html`
                                <option value="${one.id}" ?selected=${one.id === station.group}>
                                    ${one.name}
                                </option>
                            `)}
                        </select>
                        ${group?.enabled === false ? html`<div class="small warn">the group is switched off</div>` : nothing}
                        ${logins.targets === undefined ? nothing : html`
                            <div class="small muted">forwarded to</div>
                            <select class="station-target" data-id="${station.login}" ?disabled=${!mayChange}
                                    .value=${live(station.target ?? '')}
                                    @change=${(event: Event) => void forward(station.login, (event.target as HTMLSelectElement).value)}>
                                <option value="" ?selected=${station.target === undefined}>the back end in charge</option>
                                ${repeat(logins.targets, one => one.id, one => html`
                                    <option value="${one.id}" ?selected=${one.id === station.target}>${one.id}</option>
                                `)}
                            </select>
                        `}
                    </td>

                    ${logins.rightsProfiles === undefined ? nothing : html`<td>${rightsCell('login', station.login, station.protocols, station.rights, logins)}</td>`}

                    <td>
                        ${station.hasPassword
                              ? html`<span class="badge ${usable('basic') ? '' : 'warn'}">password</span> `
                              : nothing}
                        ${station.hasTOTP
                              ? html`<span class="badge ${usable('totp') ? '' : 'warn'}">token</span> `
                              : nothing}
                        ${station.hasSSHKey
                              ? html`<span class="badge ${usable('sshkey') ? '' : 'warn'}">SSH key</span> `
                              : nothing}
                        ${station.hasKeyPin
                              ? html`<span class="badge ${usable('keypin') ? '' : 'warn'}">key pin</span> `
                              : nothing}
                        ${!station.hasPassword && !station.hasTOTP && !station.hasSSHKey && !station.hasKeyPin
                              ? html`<span class="badge">certificate only</span>`
                              : nothing}
                        ${station.totp
                              ? html`<div class="small muted">
                                         ${station.totp.length} characters of ${station.totp.hashAlgorithm},
                                         every ${station.totp.validitySeconds}s${station.totp.tlsChannelBinding
                                             ? html`, <span class="station-totp-bound">bound to its connection: over HTTP/3 only</span>`
                                             : nothing}
                                     </div>`
                              : nothing}
                        ${(station.sshKeys ?? []).map(key => html`
                              <div class="small muted station-sshkey" data-id="${station.login}" data-fingerprint="${key.fingerprint}">
                                  <code>${key.fingerprint}</code>${key.label ? ` - ${key.label}` : ''}
                                  ${key.isDisabled ? html`<span class="warn">switched off</span>` : nothing}
                                  <button type="button" class="btn small station-sshkey-remove"
                                          data-id="${station.login}" data-fingerprint="${key.fingerprint}"
                                          ?disabled=${!mayChange} @click=${() => void dropSSHKey(station.login, key.fingerprint)}>
                                      Take away
                                  </button>
                              </div>
                          `)}
                        ${station.hasSSHKey && !usable('sshkey')
                              ? html`<div class="small warn">its group does not accept SSH keys</div>`
                              : nothing}
                        ${(station.keyPins ?? []).map(keyPin => html`
                              <div class="small muted station-keypin" data-id="${station.login}" data-pin="${keyPin.pin}">
                                  <code class="keypin">${keyPin.pin}</code>${keyPin.label ? ` - ${keyPin.label}` : ''}
                                  <button type="button" class="btn small station-keypin-remove"
                                          data-id="${station.login}" data-pin="${keyPin.pin}"
                                          ?disabled=${!mayChange} @click=${() => void dropKeyPin(station.login, keyPin.pin)}>
                                      Take away
                                  </button>
                              </div>
                          `)}
                        ${station.hasKeyPin && !usable('keypin')
                              ? html`<div class="small warn">its group does not accept key pins</div>`
                              : nothing}
                        ${station.hasKeyPin && usable('keypin') && group?.clientAuthentication.includes('tlsClientCertificate') === false
                              ? html`<div class="small warn">${server.securityProfiles ? 'its group does not accept security profile 3, which a client key is' : 'its group does not accept a TLS client certificate, which a client key is'}</div>`
                              : nothing}
                    </td>

                    <td class="small muted">${formatTimestamp(station.addedAt)}</td>

                    <td>
                        <label class="switch small">
                            <input type="checkbox" class="station-enabled" data-id="${station.login}"
                                   .checked=${live(station.enabled)}
                                   ?disabled=${!mayChange}
                                   @change=${(event: Event) => void enable(station.login, (event.target as HTMLInputElement).checked)} />
                            <span>${station.enabled ? 'yes' : 'no'}</span>
                        </label>
                    </td>

                    <td class="right">
                        <button type="button" class="btn small station-totp" data-id="${station.login}"
                                ?disabled=${!mayChange} @click=${() => void giveAToken(station.login)}>
                            ${station.hasTOTP ? 'New token secret' : 'Give it a token'}
                        </button>
                        ${station.hasTOTP ? html`
                            <button type="button" class="btn small station-totp-binding" data-id="${station.login}"
                                    title=${station.totp?.tlsChannelBinding
                                                ? 'Take a raw token again, which can be replayed while it stands.'
                                                : 'Take only a token bound to the TLS session of its connection. It then has to come over HTTP/3, and a token read off its connection is no use on another.'}
                                    ?disabled=${!mayChange}
                                    @click=${() => void bindToken(station.login, !station.totp?.tlsChannelBinding)}>
                                ${station.totp?.tlsChannelBinding ? 'Unbind token' : 'Bind token'}
                            </button>
                            <button type="button" class="btn small station-totp-remove" data-id="${station.login}"
                                    ?disabled=${!mayChange} @click=${() => void dropToken(station.login)}>
                                Drop token
                            </button>
                        ` : nothing}
                        ${station.hasPassword ? html`
                            <button type="button" class="btn small station-password-remove" data-id="${station.login}"
                                    ?disabled=${!mayChange} @click=${() => void dropPassword(station.login)}>
                                Drop password
                            </button>
                        ` : nothing}
                        <button type="button" class="btn small danger station-remove" data-id="${station.login}"
                                ?disabled=${!mayChange} @click=${() => void removeStation(station.login)}>
                            Remove
                        </button>
                    </td>

                </tr>
            `;

        }


        /**
         * What a login or a group may come in over, and the rights profile it
         * has over each protocol of the port: a chooser each, which takes effect
         * the moment it is touched - with the next message.
         */
        function rightsCell(kind:       'login' | 'group',
                            id:         string,
                            protocols:  string[] | undefined,
                            rights:     Record<string, string> | undefined,
                            logins:     WebSocketLogins): TemplateResult {

            const ofThePort = logins.protocols ?? [];
            const profiles  = logins.rightsProfiles ?? [];

            if (ofThePort.length === 0)
                return html`<span class="muted">-</span>`;

            return html`${ofThePort.map(protocol => {

                const chosen  = rights?.[protocol] ?? 'full';
                const known   = profiles.some(profile => profile.protocol === protocol && profile.id === chosen);
                const over    = protocols === undefined || protocols.includes(protocol);

                return html`
                    <div class="rights-of">
                        ${ofThePort.length > 1
                              ? html`<label class="check small">
                                         <input type="checkbox" class="${kind}-protocol" data-id="${id}" data-protocol="${protocol}"
                                                .checked=${live(over)} ?disabled=${!mayChange}
                                                @change=${(event: Event) => void comeInOver(kind, id, protocol, (event.target as HTMLInputElement).checked)} />
                                         <span>${protocol}</span>
                                     </label>`
                              : html`<span class="small muted">${protocol}</span>`}
                        <select class="${kind}-rights" data-id="${id}" data-protocol="${protocol}"
                                ?disabled=${!mayChange || !over} .value=${live(chosen)}
                                @change=${(event: Event) => void giveRights(kind, id, protocol, (event.target as HTMLSelectElement).value)}>
                            ${profiles.filter(profile => profile.protocol === protocol).map(profile => html`
                                <option value="${profile.id}" ?selected=${profile.id === chosen}>${profile.name}</option>
                            `)}
                            ${known ? nothing : html`<option value="${chosen}" selected>${chosen} - missing, nothing allowed</option>`}
                        </select>
                    </div>
                `;

            })}`;

        }


        // What a login may ask of the node once it is in, and what it is sent:
        // the profiles of the node, per protocol.
        function rightsCard(logins: WebSocketLogins, profiles: RightsProfile[]): TemplateResult {

            const editable = profiles.filter(profile => !profile.builtIn).length;

            return html`
                <section class="card wide" id="rights">

                    <h2><i class="fa-solid fa-user-shield"></i> Rights profiles</h2>

                    <p class="hint">
                        What a ${server.login} may ask of this ${nodeNoun()} once it is in, and what it is sent - per
                        protocol, by the profile its login has and the one its group has, both. An entry is the name
                        of an action ("Reset"), a permission as <code>resource:operation</code> with read, edit or run
                        (<code>*:read</code> for reading anything), or <code>*</code> for everything. "Full" is
                        everything, and what a login has where nothing is chosen. A change takes effect with the
                        next message.
                    </p>

                    <div class="table-scroll">
                        <table class="table">
                            <thead>
                                <tr>
                                    <th>Protocol</th>
                                    <th>Profile</th>
                                    <th>May ask</th>
                                    <th>Is sent</th>
                                    <th></th>
                                </tr>
                            </thead>
                            <tbody>
                                ${repeat(profiles, profile => `${profile.protocol}/${profile.id}`, profile => html`
                                    <tr>
                                        <td>${profile.protocol}</td>
                                        <td>
                                            <code>${profile.id}</code>
                                            ${profile.builtIn ? html`<span class="badge">built in</span>` : nothing}
                                            <div class="small muted">${profile.name}${profile.description ? ` - ${textOf(profile.description)}` : ''}</div>
                                        </td>
                                        <td>
                                            ${entriesOf(profile.inbound)}
                                            ${profile.resolveDNS
                                                  ? html`<div class="small muted resolve-dns">ResolveDNS: ${limitsText(profile.resolveDNS)}</div>`
                                                  : nothing}
                                        </td>
                                        <td>${entriesOf(profile.outbound)}</td>
                                        <td class="right">
                                            ${profile.builtIn ? nothing : html`
                                                <button type="button" class="btn small profile-edit" data-id="${profile.protocol}/${profile.id}"
                                                        ?disabled=${!mayChange} @click=${() => { profiling = `${profile.protocol}/${profile.id}`; draw(); }}>
                                                    Settings
                                                </button>
                                                <button type="button" class="btn small danger profile-remove" data-id="${profile.protocol}/${profile.id}"
                                                        ?disabled=${!mayChange} @click=${() => void removeProfile(profile)}>
                                                    Remove
                                                </button>
                                            `}
                                        </td>
                                    </tr>
                                `)}
                            </tbody>
                        </table>
                    </div>

                    ${profiling === null
                          ? nothing
                          : keyed(profiling, profileForm(logins, profiles.find(profile => `${profile.protocol}/${profile.id}` === profiling) ?? null))}

                    ${profiling !== null || !mayChange ? nothing : html`
                        <div class="form-actions">
                            <button type="button" id="profile-new" class="btn"
                                    ?disabled=${editable >= (logins.maxRightsProfiles ?? 100)}
                                    @click=${() => { profiling = ''; draw(); }}>
                                Make a rights profile
                            </button>
                        </div>
                    `}

                </section>
            `;

        }


        function entriesOf(entries: string[]): TemplateResult {

            return entries.length === 0
                       ? html`<span class="badge warn">nothing</span>`
                       : html`${entries.map(entry => html`<code>${entry}</code> `)}`;

        }


        function profileForm(logins: WebSocketLogins, profile: RightsProfile | null): TemplateResult {

            return html`
                <form id="profile-form" class="form-stack" data-id="${profile === null ? '' : `${profile.protocol}/${profile.id}`}" @submit=${saveProfile}>

                    <h3>${profile === null ? 'A new rights profile' : `The rights profile '${profile.id}' of ${profile.protocol}`}</h3>

                    ${profile !== null ? nothing : html`
                        <label>Identification
                            <input type="text" name="id" placeholder="readOnly" maxlength="32" required
                                   pattern="[A-Za-z][A-Za-z0-9_\-]*" />
                        </label>
                        <label>Protocol
                            <select name="protocol">
                                ${(logins.protocols ?? []).map(protocol => html`<option value="${protocol}">${protocol}</option>`)}
                            </select>
                        </label>
                    `}

                    <label>Name
                        <input type="text" name="name" maxlength="60" value="${profile?.name ?? ''}" placeholder="Read only" />
                    </label>

                    <label>What it is
                        <input type="text" name="description" maxlength="200" value="${textOf(profile?.description) ?? ''}" />
                    </label>

                    <label>What a login of it may ask
                        <textarea name="inbound" rows="3" placeholder="*:read GetVariables" .defaultValue=${(profile?.inbound ?? []).join(' ')}></textarea>
                    </label>

                    <fieldset class="resolve-dns">
                        <legend>Beside ResolveDNS (DNS over OCPP)</legend>
                        <label>Names its logins may ask for
                            <textarea name="resolveDNSNames" rows="2" placeholder="station.internal *.cpo.example"
                                      .defaultValue=${(profile?.resolveDNS?.names ?? []).join(' ')}></textarea>
                            <span class="hint">A name for it and every name below it, "*." and a name for the names below alone; none for any.</span>
                        </label>
                        <label>Record types
                            <input type="text" name="resolveDNSTypes" placeholder="A AAAA SRV HTTPS"
                                   value="${(profile?.resolveDNS?.types ?? []).join(' ')}" />
                        </label>
                        <label>Requests a second
                            <input type="number" name="resolveDNSRate" min="0.01" max="10000" step="any" placeholder="10"
                                   value="${profile?.resolveDNS?.requestsPerSecond ?? ''}" />
                        </label>
                        <label>At once
                            <input type="number" name="resolveDNSBurst" min="1" max="100000" step="1" placeholder="20"
                                   value="${profile?.resolveDNS?.burst ?? ''}" />
                        </label>
                    </fieldset>

                    <label>What it is sent
                        <textarea name="outbound" rows="3" placeholder="*" .defaultValue=${(profile?.outbound ?? []).join(' ')}></textarea>
                        <span class="hint">Entries apart by spaces or commas; none is nothing.</span>
                    </label>

                    <div class="form-actions">
                        <button type="submit" class="btn primary">Save the profile</button>
                        <button type="button" id="profile-cancel" class="btn" @click=${() => { profiling = null; draw(); }}>Cancel</button>
                        <span id="profile-error" class="form-error" role="alert"></span>
                    </div>

                </form>
            `;

        }


        function saveProfile(event: SubmitEvent): void {
            event.preventDefault();
            void tellProfile(event.currentTarget as HTMLFormElement);
        }


        async function tellProfile(form: HTMLFormElement): Promise<void> {

            const error    = content.querySelector<HTMLElement>('#profile-error');

            if (error)
                error.textContent = '';

            const existing = form.dataset.id ?? '';
            const entries  = (name: string) => field(form, name, false).split(/[\s,]+/).filter(entry => entry.length > 0);
            const [ protocol, id ] = existing.length > 0
                                         ? [ existing.slice(0, existing.indexOf('/')), existing.slice(existing.indexOf('/') + 1) ]
                                         : [ field(form, 'protocol'), field(form, 'id') ];

            // Sent with the rest: a profile saved without them lost them.
            const resolveDNS = limitsFrom(field(form, 'resolveDNSNames', false),
                                          field(form, 'resolveDNSTypes', false),
                                          field(form, 'resolveDNSRate'),
                                          field(form, 'resolveDNSBurst'));

            try
            {

                store = await api.rights.save({
                            id:           id!,
                            name:         field(form, 'name') || id!,
                            protocol:     protocol!,
                            inbound:      entries('inbound'),
                            outbound:     entries('outbound'),
                            description:  inEnglish(field(form, 'description', false)),
                            ...(resolveDNS ? { resolveDNS } : {})
                        },
                        existing.length === 0);

                if (cancelled)
                    return;

                profiling = null;
                draw();

            }
            catch (problem)
            {
                if (error && !cancelled)
                    error.textContent = errorMessage(problem);
            }

        }


        async function removeProfile(profile: RightsProfile): Promise<void> {

            if (!window.confirm(`Remove the rights profile '${profile.id}' of ${profile.protocol}?`))
                return;

            await change(() => api.rights.remove(profile.protocol, profile.id));

        }


        /** Over a protocol, or not: every protocol of the port ticked is "every one", which a protocol hosted later is as well. */
        function comeInOver(kind: 'login' | 'group', id: string, protocol: string, over: boolean): Promise<void> {

            const ofThePort = store?.protocols ?? [];
            const before    = (kind === 'login'
                                   ? store?.logins.find(one => one.login === id)?.protocols
                                   : store?.groups.find(one => one.id    === id)?.protocols) ?? ofThePort;
            const after     = over
                                  ? [ ...new Set([ ...before, protocol ]) ]
                                  : before.filter(one => one !== protocol);
            const every     = ofThePort.every(one => after.includes(one));

            return change(() => kind === 'login'
                                    ? api.logins.setProtocols(id, every ? null : after)
                                    : api.groups.setProtocols(id, every ? null : after));

        }


        /** The profile over one protocol; the others stay as they are. */
        function giveRights(kind: 'login' | 'group', id: string, protocol: string, profile: string): Promise<void> {

            const before = (kind === 'login'
                                ? store?.logins.find(one => one.login === id)?.rights
                                : store?.groups.find(one => one.id    === id)?.rights) ?? {};
            const after  = { ...before };

            if (profile === 'full')
                delete after[protocol];
            else
                after[protocol] = profile;

            return change(() => kind === 'login'
                                    ? api.logins.setRights(id, after)
                                    : api.groups.setRights(id, after));

        }


        /** What a peer is called on the page: its description, or its id where it is not known (any more). */
        function peerName(id: string): TemplateResult {

            const peer = peers?.find(one => one.id === id);

            return peer === undefined
                       ? html`<code>${id}</code>${peers === null ? nothing : html` <span class="badge warn">gone</span>`}`
                       : html`${textOf(peer.description) ?? id} <span class="small muted">${peer.kind}, ${peer.role}</span>`;

        }


        // Where what a station sends up goes: a priority list of the node's
        // back ends each, named by a login - and the switch above them all.
        function targetsCard(logins: WebSocketLogins, targets: ForwardingTarget[]): TemplateResult {

            return html`
                <section class="card wide" id="targets">

                    <h2><i class="fa-solid fa-route"></i> Forwarding targets</h2>

                    <p class="hint">
                        What a ${server.login} sends up goes to the first connected back end of its target, in the
                        order the target names them - and where none of them is connected, the ${server.login} is
                        told so, and nothing goes to another back end. A ${server.login} without a target goes to
                        the back end in charge of this ${nodeNoun()}. A back end reaches the ${server.logins} whose
                        target names it, and the back end in charge those without one.
                    </p>

                    ${forwarding === null ? nothing : html`
                        <div class="notice ${forwarding.enabled ? '' : 'warn'}" id="forwarding-state">
                            ${forwarding.enabled
                                  ? html`This ${nodeNoun()} forwards${forwarding.configured === null ? ', as its kind does' : ''}.`
                                  : html`This ${nodeNoun()} forwards nothing: what is not for itself is refused.`}
                            <button type="button" class="btn small" id="forwarding-switch" ?disabled=${!mayChange}
                                    @click=${() => void switchForwarding(!forwarding!.enabled)}>
                                ${forwarding.enabled ? 'Switch off' : 'Switch on'}
                            </button>
                        </div>
                    `}

                    ${targets.length === 0
                          ? html`<p class="muted">No target yet: every ${server.login} goes to the back end in charge.</p>`
                          : html`
                              <div class="table-scroll">
                                  <table class="table">
                                      <thead>
                                          <tr>
                                              <th>Target</th>
                                              <th>Tries, in this order</th>
                                              <th>Logins</th>
                                              <th></th>
                                          </tr>
                                      </thead>
                                      <tbody>
                                          ${repeat(targets, target => target.id, target => html`
                                              <tr>
                                                  <td>
                                                      <code>${target.id}</code>
                                                      ${target.description ? html`<div class="small muted">${textOf(target.description)}</div>` : nothing}
                                                  </td>
                                                  <td>
                                                      <ol class="target-peers">
                                                          ${target.peers.map(peer => html`<li>${peerName(peer)}</li>`)}
                                                      </ol>
                                                  </td>
                                                  <td>${target.logins}</td>
                                                  <td class="right">
                                                      <button type="button" class="btn small target-edit" data-id="${target.id}"
                                                              ?disabled=${!mayChange} @click=${() => openTarget(target)}>
                                                          Change
                                                      </button>
                                                      <button type="button" class="btn small danger target-remove" data-id="${target.id}"
                                                              ?disabled=${!mayChange || target.logins !== 0}
                                                              @click=${() => void removeTarget(target.id)}>
                                                          Remove
                                                      </button>
                                                  </td>
                                              </tr>
                                          `)}
                                      </tbody>
                                  </table>
                              </div>
                          `}

                    ${targeting === null
                          ? (!mayChange ? nothing : html`
                                <div class="form-actions">
                                    <button type="button" id="target-new" class="btn"
                                            ?disabled=${targets.length >= (logins.maxTargets ?? 0)} @click=${() => openTarget(null)}>
                                        Make a target
                                    </button>
                                </div>
                            `)
                          : keyed(targeting, targetForm(logins, targets.find(target => target.id === targeting) ?? null))}

                </section>
            `;

        }


        // Its peers chosen one after the other: a chooser for each, and one
        // more for the next, until the target holds as many as it may.
        function targetForm(logins: WebSocketLogins, target: ForwardingTarget | null): TemplateResult {

            const choosers = draftPeers.length < (logins.maxTargetPeers ?? 1) ? [ ...draftPeers, '' ] : draftPeers;

            return html`
                <form id="target-form" class="form-stack" data-id="${target?.id ?? ''}" @submit=${saveTarget}>

                    <h3>${target === null ? 'A new target' : `The target '${target.id}'`}</h3>

                    ${target !== null ? nothing : html`
                        <label>Identification
                            <input type="text" name="id" placeholder="site-1" maxlength="32" required
                                   pattern="[a-zA-Z0-9][a-zA-Z0-9_\-]*" />
                            <span class="hint">Letters, digits, '-' and '_'.</span>
                        </label>
                    `}

                    <label>What it is
                        <input type="text" name="description" maxlength="200" value="${textOf(target?.description) ?? ''}" />
                    </label>

                    <fieldset>
                        <legend>Back ends, in the order they are tried</legend>
                        ${choosers.map((chosen, index) => html`
                            <label>${index === 0 ? 'First' : 'Then'}
                                <select class="target-peer" data-index="${index}"
                                        .value=${live(chosen)}
                                        @change=${(event: Event) => choosePeer(index, (event.target as HTMLSelectElement).value)}>
                                    <option value="" ?selected=${chosen === ''}>${index === 0 ? 'choose a back end' : 'no further one'}</option>
                                    ${(peers ?? []).map(peer => html`
                                        <option value="${peer.id}" ?selected=${peer.id === chosen}
                                                ?disabled=${peer.id !== chosen && draftPeers.includes(peer.id)}>
                                            ${textOf(peer.description) ?? peer.id} (${peer.kind}, ${peer.role})
                                        </option>
                                    `)}
                                    ${chosen !== '' && !(peers ?? []).some(peer => peer.id === chosen)
                                          ? html`<option value="${chosen}" selected>${chosen}</option>`
                                          : nothing}
                                </select>
                            </label>
                        `)}
                        ${peers === null ? html`<span class="hint warn">The back ends could not be read: the connections are not yours to look at.</span>` : nothing}
                    </fieldset>

                    <div class="form-actions">
                        <button type="submit" class="btn primary" ?disabled=${draftPeers.length === 0}>Save</button>
                        <button type="button" class="btn" @click=${closeTarget}>Cancel</button>
                        <span id="target-error" class="form-error" role="alert"></span>
                    </div>

                </form>
            `;

        }


        function openTarget(target: ForwardingTarget | null): void {
            targeting   = target?.id ?? '';
            draftPeers  = [ ...(target?.peers ?? []) ];
            draw();
        }

        function closeTarget(): void {
            targeting   = null;
            draftPeers  = [];
            draw();
        }

        /** A peer chosen at a place of the list; none there drops it and those after it move up. */
        function choosePeer(index: number, peer: string): void {

            if (peer === '')
                draftPeers = draftPeers.filter((_, at) => at !== index);
            else if (index < draftPeers.length)
                draftPeers = draftPeers.map((one, at) => at === index ? peer : one);
            else
                draftPeers = [ ...draftPeers, peer ];

            draw();

        }

        function saveTarget(event: SubmitEvent): void {
            event.preventDefault();
            void tellTarget(event.target as HTMLFormElement);
        }

        async function tellTarget(form: HTMLFormElement): Promise<void> {

            const isNew        = targeting === '';
            const id           = isNew ? field(form, 'id').trim() : targeting!;
            const description  = field(form, 'description').trim();
            const error        = must<HTMLElement>(form, '#target-error');

            error.textContent = '';

            try
            {

                const answer = await api.targets.save(id, draftPeers, isNew, description === '' ? undefined : inEnglish(description));

                if (cancelled)
                    return;

                store       = answer;
                targeting   = null;
                draftPeers  = [];

                draw();

            }
            catch (problem)
            {
                if (!cancelled)
                    error.textContent = errorMessage(problem);
            }

        }

        async function removeTarget(id: string): Promise<void> {

            if (!window.confirm(`Remove the target '${id}'?`))
                return;

            await change(() => api.targets.remove(id));

        }

        async function switchForwarding(on: boolean): Promise<void> {

            if (!on && !window.confirm(`Switch forwarding off? Nothing a ${server.login} sends up reaches a back end any more, and nothing a back end asks of one reaches it.`))
                return;

            try
            {

                const answer = await api.forwarding.set(on);

                if (cancelled)
                    return;

                forwarding = answer;

                draw();

            }
            catch (problem)
            {
                if (!cancelled)
                    window.alert(errorMessage(problem));
            }

        }


        /**
         * Open a group's settings - or a new group's, for ''. Drawn with
         * keyed(), the form for another group is another form, and does not
         * keep what was typed into the one open before.
         */
        function openGroup(id: string): void {
            editing = id;
            draw();
        }


        function saveGroup(event: SubmitEvent): void {
            event.preventDefault();
            void tellGroup(event.currentTarget as HTMLFormElement);
        }


        async function tellGroup(form: HTMLFormElement): Promise<void> {

            const error = content.querySelector<HTMLElement>('#group-error');

            if (error)
                error.textContent = '';

            const existing = form.dataset.id ?? '';
            const ticked   = (name: string) => form.querySelector<HTMLInputElement>(`[name="${name}"]`)?.checked === true;

            const methods: AuthMethod[] = [];

            if (ticked('basic'))        methods.push('basic');
            if (ticked('totp'))         methods.push('totp');
            if (ticked('certificate'))  methods.push('certificate');
            if (ticked('sshkey'))       methods.push('sshkey');
            if (ticked('keypin'))       methods.push('keypin');

            const channels: string[] = [];

            if (ticked('channelNTSKE'))  channels.push(channelNTSKE);
            if (ticked('channelDNS'))    channels.push(channelDNS);

            const profiles: number[] = [];

            if (ticked('profile1'))  profiles.push(1);
            if (ticked('profile2'))  profiles.push(2);
            if (ticked('profile3'))  profiles.push(3);

            try
            {

                store = await api.groups.save({
                    id:                existing.length > 0 ? existing : field(form, 'id'),
                    name:              field(form, 'name', false),
                    enabled:           ticked('enabled'),
                    authMethods:       methods,
                    clientAuthentication:  profiles.map(profile => BY_PROFILE[profile - 1]!),
                    sshChannels:       channels,
                    description:       inEnglish(field(form, 'description', false))
                });

                if (cancelled)
                    return;

                editing = null;
                draw();

            }
            catch (problem)
            {
                if (error && !cancelled)
                    error.textContent = errorMessage(problem);
            }

        }


        async function removeGroup(id: string): Promise<void> {

            if (!window.confirm(`Remove the login group '${id}'?`))
                return;

            await change(() => api.groups.remove(id));

        }


        function addStation(event: SubmitEvent): void {

            event.preventDefault();

            const form = event.currentTarget as HTMLFormElement;

            void tellStation(form, field(form, 'id'), field(form, 'password', false),
                             field(form, 'group'), inEnglish(field(form, 'description', false)));

        }


        async function tellStation(form: HTMLFormElement, id: string, password: string, group: string, description?: I18NString): Promise<void> {

            const error = must<HTMLElement>(content, '#station-error');
            error.textContent = '';

            try
            {

                const answer = await api.logins.save(id, password, group, description);

                if (cancelled)
                    return;

                store     = answer.logins;
                justMade  = answer.password === undefined
                                ? null
                                : { login: id, what: 'password', secret: answer.password };

                draw();

                // A draw leaves a form as it is typed into; this station was
                // added, so the form is emptied for the next.
                form.reset();

            }
            catch (problem)
            {
                if (!cancelled)
                    error.textContent = errorMessage(problem);
            }

        }


        function addSSHKey(event: SubmitEvent): void {

            event.preventDefault();

            void tellSSHKey(event.currentTarget as HTMLFormElement);

        }


        async function tellSSHKey(form: HTMLFormElement): Promise<void> {

            const error = must<HTMLElement>(content, '#sshkey-error');
            error.textContent = '';

            try
            {

                // The group and the description are the station form's business; a key
                // is given to a station as it is.
                const answer = await api.logins.addSSHKey(
                                   field(form, 'id'), field(form, 'line'), field(form, 'label', false), '');

                if (cancelled)
                    return;

                store     = answer.logins;
                justMade  = null;

                draw();

                form.reset();

            }
            catch (problem)
            {
                if (!cancelled)
                    error.textContent = errorMessage(problem);
            }

        }


        function addKeyPin(event: SubmitEvent): void {

            event.preventDefault();

            void tellKeyPin(event.currentTarget as HTMLFormElement);

        }


        async function tellKeyPin(form: HTMLFormElement): Promise<void> {

            const error = must<HTMLElement>(content, '#keypin-error');
            error.textContent = '';

            try
            {

                // As for an SSH key: the group and the description are the station
                // form's business.
                const answer = await api.logins.addKeyPin(
                                   field(form, 'id'), field(form, 'pin'), field(form, 'label', false), '');

                if (cancelled)
                    return;

                store     = answer.logins;
                justMade  = null;

                draw();

                form.reset();

            }
            catch (problem)
            {
                if (!cancelled)
                    error.textContent = errorMessage(problem);
            }

        }


        async function dropKeyPin(id: string, pin: string): Promise<void> {

            if (!window.confirm(`Take the key pin ${pin} away from '${id}'?\n\nA connection it let in stays open; the next one is refused.`))
                return;

            await change(() => api.logins.removeKeyPin(id, pin));

        }


        async function dropSSHKey(id: string, fingerprint: string): Promise<void> {

            if (!window.confirm(`Take the SSH key ${fingerprint} away from '${id}'?\n\nA session it opened ends now.`))
                return;

            await change(() => api.logins.removeSSHKey(id, fingerprint));

        }


        async function giveAToken(id: string): Promise<void> {

            if (!window.confirm(
                    `Give '${id}' a new shared secret for one-time tokens?\n\n` +
                    'Any secret it has now stops working the moment this is saved.'))
                return;

            try
            {

                // Everything but the secret is left at what both ends already
                // agree on. A page that asked for the alphabet before it asked
                // for anything else would be a page nobody gets through.
                const answer = await api.logins.saveTOTP(id, {});

                if (cancelled)
                    return;

                store     = answer.logins;
                justMade  = answer.sharedSecret === undefined
                                ? null
                                : { login: id, what: 'TOTP shared secret', secret: answer.sharedSecret };

                draw();

            }
            catch (problem)
            {
                if (!cancelled)
                    window.alert(errorMessage(problem));
            }

        }


        async function bindToken(id: string, bound: boolean): Promise<void> {

            if (bound && !window.confirm(`Take only a one-time token bound to its connection from '${id}'?\n\n` +
                                         `The ${server.login} then signs in over HTTP/3 only, and has to bind its token. ` +
                                         'One that does not is turned away.'))
                return;

            await change(() => api.logins.bindTOTP(id, bound));

        }

        async function dropToken(id: string): Promise<void> {

            if (!window.confirm(`Stop letting '${id}' in with a one-time token?`))
                return;

            await change(() => api.logins.removeTOTP(id));

        }


        async function dropPassword(id: string): Promise<void> {

            if (!window.confirm(`Stop letting '${id}' in with a password?`))
                return;

            await change(() => api.logins.removePassword(id));

        }


        async function removeStation(id: string): Promise<void> {

            if (!window.confirm(`Remove the ${server.login} '${id}'? It will no longer be able to sign in.`))
                return;

            await change(() => api.logins.remove(id));

        }


        const enable = (id: string, wanted: boolean) =>
            change(() => api.logins.enable(id, wanted));

        const move = (id: string, group: string) =>
            change(() => api.logins.move(id, group));

        const forward = (id: string, target: string) =>
            change(() => api.logins.forward(id, target === '' ? null : target));


        /** Every change that answers with the whole list and has nothing to hand out. */
        async function change(what: () => Promise<WebSocketLogins>): Promise<void> {

            try
            {

                const answer = await what();

                if (cancelled)
                    return;

                store     = answer;
                justMade  = null;

                draw();

            }
            catch (problem)
            {
                if (!cancelled)
                {
                    window.alert(errorMessage(problem));
                    // A switch or a chooser goes back to what the controller
                    // has, which a draw puts right.
                    void load();
                }
            }

        }


        /**
         * The logins as the local controller has them now, drawn over the page
         * as it is - what is typed into its forms kept, as a draw keeps it.
         * Reload empties them itself.
         */
        async function load(): Promise<void> {

            try
            {

                const logins = await api.logins.get();

                // Where the logins are forwarded: the peers a target names,
                // and whether the node forwards at all. Neither is the page's
                // to fail over - a user who may not look at the connections
                // sees the peers by their ids.
                if (logins.targets !== undefined)
                {
                    [ peers, forwarding ] = await Promise.all([
                        api.peers().catch(() => null),
                        api.forwarding.get().catch(() => null)
                    ]);
                }

                if (cancelled)
                    return;

                store = logins;

                draw();

            }
            catch (problem)
            {
                if (!cancelled)
                    render(content, html`<div class="error-box">${errorMessage(problem)}</div>`);
            }

        }


        /**
         * Loaded anew - Reload - is what the controller has, the forms too,
         * which a draw on its own would leave as typed.
         */
        async function reload(): Promise<void> {

            await load();

            if (!cancelled)
                content.querySelectorAll('form').forEach(form => form.reset());

        }


        // The group being edited, the station and the key being added are drafts. The
        // switches and choosers in the list are in no form: they take effect
        // the moment they are touched.
        const release = unsaved.heldBy(() => anyFormTypedSinceDrawn(content));

        void load();

        return () => { cancelled = true; release(); };

    }

};
