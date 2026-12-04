import { connectionsAPI as api, type ConnectionPeer, type PeerOwnRights, type PeerRightsProfile, type StationConnections, inEnglish, textOf } from '../api/connections';
import { auth } from '../auth';
import { connectionsResource, nodeNoun } from '../settings';
import { mayButNot } from '../../shell';
import { errorMessage, field } from '../../ui';
import { anyFormTypedSinceDrawn, unsaved } from '../../unsaved';
import { html, keyed, nothing, render, repeat, type TemplateResult } from '../../view';


/**
 * The peers of a node and what each may do (section 3.6 of
 * Node-Connections-Concept.md), drawn into a tab of the connections: each
 * peer with its role, its rights as they are written - the preset of its
 * role, a rights profile by its name, or lists of its own - and what it may
 * ask and is sent; and the rights profiles of peers, as peers.json keeps
 * them. Every node gets it without code of its own.
 */
export interface PeersPanel {
    /** Let go of the page: nothing is said to it afterwards. */
    release():  void;
    /** The peers as the page was just handed them: drawn over what is here, what is typed kept. */
    took(store: StationConnections):  void;
}

/** What a page tells the panel it draws the peers into. */
export interface PeersHost {
    /** The peers or their profiles changed here: for the page, which shows the connections they hold. */
    changed?(store: StationConnections):  void;
}

/** What a peer's rights are called in the chooser, by what is picked: "preset", "own", or "profile:<id>". */
type RightsChoice = string;

/** The protocol a peer's endpoints carry, as a rights profile names it: "OCPP" of "OCPP 2.1". */
export function protocolOfPeer(peer: ConnectionPeer): string {
    return (peer.protocol ?? 'OCPP').split(' ')[0] ?? 'OCPP';
}

/** What the rights of a peer are, as they are written, in a few words. */
export function rightsWritten(peer: ConnectionPeer): string {

    if (peer.role === 'Primary')
        return 'every right, as the primary';

    if (peer.rights === undefined || peer.rights === null)
        return peer.role === 'Custom' ? 'none - a Custom peer needs rights' : 'the preset of its role';

    return typeof peer.rights === 'string'
               ? `the profile '${peer.rights}'`
               : 'lists of its own';

}


export function peersPanel(content: HTMLElement, host: PeersHost = {}): PeersPanel {

    render(content, html`<div class="loading">Loading ...</div>`);

    const mayManage = auth.can(connectionsResource(), 'edit');

    let released = false;
    let store: StationConnections | null = null;

    /** The peer whose rights are being written, or null while none is. */
    let writing: string | null = null;

    /** What is picked in the chooser of the rights of the peer being written, until it is saved. */
    let picked: RightsChoice | null = null;

    /** The rights profile of peers being written - "protocol/id", '' for a new one -, or null while none is. */
    let profiling: string | null = null;


    function draw(): void {

        if (store === null || released)
            return;

        const peers     = store.peers ?? [];
        const profiles  = store.peerRightsProfiles ?? [];

        render(content, html`

            ${mayManage ? nothing : html`
                <div class="notice">${mayButNot('look at the peers and what they may do', 'change it')}</div>
            `}

            <section class="card wide" id="peers">

                <h2><i class="fa-solid fa-users"></i> Peers</h2>

                <p class="hint">
                    Whom this ${nodeNoun()} connects to - each reached by one of its connections -, and what each may ask
                    of it and is sent. The primary of a protocol has every right. Any other peer is held to the preset
                    of its role, to a rights profile by its name, or to lists of its own; what only the primary does
                    stays the primary's, whatever they say. A change takes effect with the next message.
                </p>

                ${peers.length === 0 ? html`<p class="muted">No peers yet: a connection written down is one.</p>` : html`
                    <div class="table-scroll">
                        <table class="table">
                            <thead>
                                <tr>
                                    <th>Peer</th>
                                    <th>Protocol</th>
                                    <th>Role</th>
                                    <th>Rights</th>
                                    <th>May ask</th>
                                    <th>Is sent</th>
                                    <th></th>
                                </tr>
                            </thead>
                            <tbody>
                                ${repeat(peers, peer => peer.id, peer => html`
                                    <tr data-peer="${peer.id}">
                                        <td>
                                            ${textOf(peer.description) || peer.id}
                                            <div class="small muted"><code>${peer.id}</code></div>
                                        </td>
                                        <td>${peer.protocol ?? protocolOfPeer(peer)}</td>
                                        <td><span class="badge">${peer.role ?? ''}</span></td>
                                        <td data-rights="${peer.id}">
                                            ${rightsWritten(peer)}
                                            ${peer.effectiveRights === undefined ? nothing : html`
                                                <div class="small muted">held to <code>${peer.effectiveRights.profile}</code></div>
                                            `}
                                        </td>
                                        <td data-asks="${peer.id}">
                                            ${entriesOf(peer.effectiveRights?.inbound)}
                                            ${(peer.effectiveRights?.primaryOnly.length ?? 0) === 0 ? nothing : html`
                                                <div class="small warn" data-primary-only="${peer.id}">
                                                    but not, being no primary: ${peer.effectiveRights!.primaryOnly.map(action => html`<code>${action}</code> `)}
                                                </div>
                                            `}
                                        </td>
                                        <td data-sent="${peer.id}">${entriesOf(peer.effectiveRights?.outbound)}</td>
                                        <td class="right">
                                            ${peer.role === 'Primary' ? nothing : html`
                                                <button type="button" class="btn small peer-rights" data-id="${peer.id}"
                                                        ?disabled=${!mayManage}
                                                        @click=${() => { writing = peer.id; picked = null; draw(); }}>
                                                    Rights
                                                </button>
                                            `}
                                        </td>
                                    </tr>
                                `)}
                            </tbody>
                        </table>
                    </div>
                `}

                ${writing === null || !peers.some(peer => peer.id === writing)
                      ? nothing
                      : keyed(writing, rightsForm(peers.find(peer => peer.id === writing)!, profiles))}

            </section>

            ${profilesCard(peers, profiles)}

        `);

    }


    function entriesOf(entries: string[] | undefined): TemplateResult {

        if (entries === undefined)
            return html`<span class="muted">-</span>`;

        return entries.length === 0
                   ? html`<span class="badge warn">nothing</span>`
                   : html`${entries.map(entry => html`<code>${entryOf(entry)}</code> `)}`;

    }


    /**
     * An entry that may break after its colon, and nowhere else: code in a
     * table keeps to one piece, and "SetChargingProfile:ChargingStationExternalConstraints"
     * of the energy manager's preset made the profiles table 1015 pixels wide
     * in a card of 937 at 1280, its buttons reached only by scrolling sideways.
     */
    function entryOf(entry: string): TemplateResult | string {
        const colon = entry.indexOf(':');
        return colon < 0 ? entry : html`${entry.slice(0, colon + 1)}<wbr>${entry.slice(colon + 1)}`;
    }


    /** The choice of what a peer is held to: the preset of its role, a profile of its protocol, "full", or lists of its own. */
    function rightsForm(peer: ConnectionPeer, profiles: PeerRightsProfile[]): TemplateResult {

        const protocol  = protocolOfPeer(peer);
        const written   = peer.rights === undefined || peer.rights === null
                              ? 'preset'
                              : typeof peer.rights === 'string'
                                    ? `profile:${peer.rights}`
                                    : 'own';
        const choice    = picked ?? written;
        const own       = typeof peer.rights === 'object' && peer.rights !== null ? peer.rights : null;
        const preset    = peer.role === 'Custom' ? null : `peer.${(peer.role ?? '').charAt(0).toLowerCase()}${(peer.role ?? '').slice(1)}`;

        return html`
            <form id="peer-rights-form" class="form-stack" data-peer="${peer.id}" @submit=${saveRights}>

                <h3>What '${textOf(peer.description) || peer.id}', ${aOrAn(peer.role ?? '')} ${peer.role}, may do</h3>

                <label>Held to
                    <select name="rights" @change=${(event: Event) => { picked = (event.target as HTMLSelectElement).value; draw(); }}>
                        ${preset === null ? nothing : html`
                            <option value="preset" ?selected=${choice === 'preset'}>The preset of its role (${preset})</option>
                        `}
                        <option value="profile:full" ?selected=${choice === 'profile:full'}>full - everything but what is the primary's alone</option>
                        ${profiles.filter(profile => profile.protocol === protocol).map(profile => html`
                            <option value="profile:${profile.id}" ?selected=${choice === `profile:${profile.id}`}>${profile.id} - ${profile.name}</option>
                        `)}
                        <option value="own" ?selected=${choice === 'own'}>Lists of its own</option>
                    </select>
                </label>

                ${choice !== 'own' ? nothing : html`
                    <label>What it may ask
                        <textarea name="inbound" rows="3" placeholder="*:read GetVariables" .defaultValue=${(own?.inbound ?? []).join(' ')}></textarea>
                    </label>
                    <label>What it is sent
                        <textarea name="outbound" rows="3" placeholder="StatusNotification" .defaultValue=${(own?.outbound ?? []).join(' ')}></textarea>
                        <span class="hint">
                            Entries apart by spaces or commas; none is nothing. An entry is the name of an action
                            ("GetVariables"), one with a variant ("SetChargingProfile:ChargingStationExternalConstraints"),
                            a permission as <code>resource:operation</code>, or <code>*</code>.
                        </span>
                    </label>
                `}

                <div class="form-actions">
                    <button type="submit" class="btn primary">Save the rights</button>
                    <button type="button" id="peer-rights-cancel" class="btn" @click=${() => { writing = null; picked = null; draw(); }}>Cancel</button>
                    <span id="peer-rights-error" class="form-error" role="alert"></span>
                </div>

            </form>
        `;

    }


    function saveRights(event: SubmitEvent): void {
        event.preventDefault();
        void tellRights(event.currentTarget as HTMLFormElement);
    }


    async function tellRights(form: HTMLFormElement): Promise<void> {

        const error   = content.querySelector<HTMLElement>('#peer-rights-error');
        const id      = form.dataset.peer ?? '';
        const choice  = field(form, 'rights');
        const entries = (name: string) => field(form, name, false).split(/[\s,]+/).filter(entry => entry.length > 0);

        if (error)
            error.textContent = '';

        const rights: string | PeerOwnRights | null = choice === 'preset'
                                                          ? null
                                                          : choice === 'own'
                                                                ? { inbound: entries('inbound'), outbound: entries('outbound') }
                                                                : choice.slice('profile:'.length);

        try
        {

            const saved = await api.peers.update({ id, rights });

            if (released)
                return;

            writing  = null;
            picked   = null;

            took(saved);
            host.changed?.(saved);

        }
        catch (problem)
        {
            if (error && !released)
                error.textContent = errorMessage(problem);
        }

    }


    // The rights profiles of peers, per protocol: what the protocols bring,
    // written once, and what somebody made.
    function profilesCard(peers: ConnectionPeer[], profiles: PeerRightsProfile[]): TemplateResult {

        return html`
            <section class="card wide" id="peer-rights-profiles">

                <h2><i class="fa-solid fa-user-shield"></i> Rights profiles of peers</h2>

                <p class="hint">
                    What a peer of a profile may ask of this ${nodeNoun()}, and what it is sent. What a protocol brings -
                    a preset for each role, "peer.observer" and the like - is written here once, and is this
                    ${nodeNoun()}'s then. "full" is everything, and is not changed. A profile a peer has is not removed.
                </p>

                ${profiles.length === 0 ? html`<p class="muted">None: the protocols of this ${nodeNoun()} bring none, and nobody made one.</p>` : html`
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
                                    <tr data-profile="${profile.protocol}/${profile.id}">
                                        <td>${profile.protocol}</td>
                                        <td>
                                            <code>${profile.id}</code>
                                            <div class="small muted">${profile.name}${profile.description ? ` - ${textOf(profile.description)}` : ''}</div>
                                        </td>
                                        <td>${entriesOf(profile.inbound)}</td>
                                        <td>${entriesOf(profile.outbound)}</td>
                                        <td class="right">
                                            <button type="button" class="btn small peer-profile-edit" data-id="${profile.protocol}/${profile.id}"
                                                    ?disabled=${!mayManage} @click=${() => { profiling = `${profile.protocol}/${profile.id}`; draw(); }}>
                                                Settings
                                            </button>
                                            <button type="button" class="btn small danger peer-profile-remove" data-id="${profile.protocol}/${profile.id}"
                                                    ?disabled=${!mayManage} @click=${() => void removeProfile(profile)}>
                                                Remove
                                            </button>
                                        </td>
                                    </tr>
                                `)}
                            </tbody>
                        </table>
                    </div>
                `}

                ${profiling === null
                      ? nothing
                      : keyed(profiling, profileForm(peers, profiles, profiles.find(profile => `${profile.protocol}/${profile.id}` === profiling) ?? null))}

                ${profiling !== null || !mayManage ? nothing : html`
                    <div class="form-actions">
                        <button type="button" id="peer-profile-new" class="btn" @click=${() => { profiling = ''; draw(); }}>
                            Make a rights profile of peers
                        </button>
                        <span id="peer-profile-remove-error" class="form-error" role="alert"></span>
                    </div>
                `}

            </section>
        `;

    }


    function profileForm(peers: ConnectionPeer[], profiles: PeerRightsProfile[], profile: PeerRightsProfile | null): TemplateResult {

        const protocols = [ ...new Set([ ...peers.map(protocolOfPeer), ...profiles.map(one => one.protocol) ]) ].sort();

        return html`
            <form id="peer-profile-form" class="form-stack" data-id="${profile === null ? '' : `${profile.protocol}/${profile.id}`}" @submit=${saveProfile}>

                <h3>${profile === null ? 'A new rights profile of peers' : `The rights profile '${profile.id}' of ${profile.protocol}`}</h3>

                ${profile !== null ? nothing : html`
                    <label>Identification
                        <input type="text" name="id" placeholder="partners" maxlength="32" required
                               pattern="[A-Za-z][A-Za-z0-9_.\\-]*" />
                    </label>
                    <label>Protocol
                        <select name="protocol">
                            ${(protocols.length > 0 ? protocols : [ 'OCPP' ]).map(protocol => html`<option value="${protocol}">${protocol}</option>`)}
                        </select>
                    </label>
                `}

                <label>Name
                    <input type="text" name="name" maxlength="60" value="${profile?.name ?? ''}" placeholder="Partners" />
                </label>

                <label>What it is
                    <input type="text" name="description" maxlength="200" value="${textOf(profile?.description) ?? ''}" />
                </label>

                <label>What a peer of it may ask
                    <textarea name="inbound" rows="3" placeholder="*:read GetVariables" .defaultValue=${(profile?.inbound ?? []).join(' ')}></textarea>
                </label>

                <label>What it is sent
                    <textarea name="outbound" rows="3" placeholder="StatusNotification" .defaultValue=${(profile?.outbound ?? []).join(' ')}></textarea>
                    <span class="hint">Entries apart by spaces or commas; none is nothing.</span>
                </label>

                <div class="form-actions">
                    <button type="submit" class="btn primary">Save the profile</button>
                    <button type="button" id="peer-profile-cancel" class="btn" @click=${() => { profiling = null; draw(); }}>Cancel</button>
                    <span id="peer-profile-error" class="form-error" role="alert"></span>
                </div>

            </form>
        `;

    }


    function saveProfile(event: SubmitEvent): void {
        event.preventDefault();
        void tellProfile(event.currentTarget as HTMLFormElement);
    }


    async function tellProfile(form: HTMLFormElement): Promise<void> {

        const error    = content.querySelector<HTMLElement>('#peer-profile-error');

        if (error)
            error.textContent = '';

        const existing = form.dataset.id ?? '';
        const entries  = (name: string) => field(form, name, false).split(/[\s,]+/).filter(entry => entry.length > 0);
        const [ protocol, id ] = existing.length > 0
                                     ? [ existing.slice(0, existing.indexOf('/')), existing.slice(existing.indexOf('/') + 1) ]
                                     : [ field(form, 'protocol'), field(form, 'id') ];

        try
        {

            const saved = await api.peers.saveProfile({
                              id:           id!,
                              name:         field(form, 'name') || id!,
                              protocol:     protocol!,
                              inbound:      entries('inbound'),
                              outbound:     entries('outbound'),
                              description:  inEnglish(field(form, 'description', false))
                          });

            if (released)
                return;

            profiling = null;

            took(saved);
            host.changed?.(saved);

        }
        catch (problem)
        {
            if (error && !released)
                error.textContent = errorMessage(problem);
        }

    }


    async function removeProfile(profile: PeerRightsProfile): Promise<void> {

        if (!window.confirm(`Remove the rights profile of peers '${profile.id}' of ${profile.protocol}?`))
            return;

        const error = content.querySelector<HTMLElement>('#peer-profile-remove-error');

        if (error)
            error.textContent = '';

        try
        {

            const saved = await api.peers.removeProfile(profile.protocol, profile.id);

            if (released)
                return;

            took(saved);
            host.changed?.(saved);

        }
        catch (problem)
        {
            if (error && !released)
                error.textContent = errorMessage(problem);
        }

    }


    function took(given: StationConnections): void {
        store = given;
        draw();
    }


    // What is typed into the rights of a peer or a profile is held: leaving
    // the page asks first.
    const release = unsaved.heldBy(() => anyFormTypedSinceDrawn(content));

    return {
        release: () => { released = true; release(); },
        took
    };

}


/** "an" before a word that begins with a vowel - an Observer, an EnergyManager -, "a" before the others. */
export function aOrAn(word: string): string {
    return /^[aeiou]/i.test(word) ? 'an' : 'a';
}
