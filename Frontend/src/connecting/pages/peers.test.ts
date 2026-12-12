/**
 * The Peers tab of the Connections page, in a document of happy-dom, against
 * a stand-in node (section 3.6 of Node-Connections-Concept.md): each peer with
 * its role, its rights as written and what it may do, the primary without a
 * chooser; the rights given by a profile's name, as lists of its own and back
 * to the preset; a refusal said with why, what was typed kept; the rights
 * profiles of peers made and removed; "an" before a role of a vowel, and a long
 * entry that may break after its colon; how each peer follows DNS changes, with
 * what its connection was dialled through and a pending move, written and
 * given back to the defaults; what the node has to say of a peer beside, under
 * it.
 *
 * Run with `npm test`.
 */

import { field, leave, open, refused, submit, until, type Asked } from '../../../test/node.ts';

import { strict as assert }     from 'node:assert';
import { after, describe, it }  from 'node:test';

import type { ConnectionPeer, PeerRightsProfile, PeerToSave, StationConnections } from '../api/connections.ts';

const { connectionsPage } = await import('./connections.ts');


let held: StationConnections;

/** What the page last asked to change of a peer. */
let changed: PeerToSave | undefined;

const presets: PeerRightsProfile[] = [
    { id: 'peer.observer',   name: 'Observer',   protocol: 'OCPP', inbound: [],                       outbound: [ 'state:read' ] },
    { id: 'peer.successor',  name: 'Successor',  protocol: 'OCPP', inbound: [ '*:read', 'SetChargingProfile:ChargingStationExternalConstraints' ],
                                                                    outbound: [ '*:read' ] },
    { id: 'readOnly',        name: 'Read only',  protocol: 'OCPP', inbound: [ '*:read' ],             outbound: [ '*:read' ] }
];

function aPeer(id: string, role: string, more: Partial<ConnectionPeer> = {}): ConnectionPeer {
    return { id, description: { en: `peer ${id}` }, endpoints: [ `c-${id}` ], kind: 'CSMS', role, protocol: 'OCPP 2.1', ...more };
}

/** The rights the node would say a peer has, as WWCPNode.EffectiveRightsJSON does. */
function effective(peer: ConnectionPeer): ConnectionPeer {

    if (peer.role === 'Primary')
        return { ...peer, effectiveRights: { profile: 'full', inbound: [ '*' ], outbound: [ '*' ], primaryOnly: [] } };

    if (peer.rights !== undefined && peer.rights !== null && typeof peer.rights === 'object')
        return { ...peer, effectiveRights: { profile: 'own', ...peer.rights, primaryOnly: peer.rights.inbound.includes('*') ? [ 'Reset' ] : [] } };

    const id      = typeof peer.rights === 'string' ? peer.rights : `peer.${peer.role!.charAt(0).toLowerCase()}${peer.role!.slice(1)}`;
    const profile = held.peerRightsProfiles!.find(one => one.id === id)!;

    return { ...peer, effectiveRights: { profile: id, inbound: profile.inbound, outbound: profile.outbound, primaryOnly: [] } };

}

function aNode(): StationConnections {
    const node: StationConnections = {
        directory:              'connections',
        authentications:        [],
        connections:            [],
        certificates:           [],
        connectionTypes:        [ 'CSMS' ],
        ocppVersions:           [ 'OCPP2.1' ],
        maxDescriptionLength:   120,
        minSharedSecretLength:  16,
        secretsAreReadable:     false,
        totpDefaults:           { validitySeconds: 30, length: 12, alphabet: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', hashAlgorithm: 'SHA256' },
        timestamp:              '2026-12-02T12:00:00Z',
        states:                 {},
        peerRoles:              [ 'Primary', 'Successor', 'Observer', 'EnergyManager', 'Service', 'Custom' ],
        peerRightsProfiles:     [ ...presets ],
        peers:                  []
    };
    held = node;
    node.peers = [ aPeer('csms', 'Primary', {
                       onDNSChangeDefault:  'MoveOnRemoval',
                       dnsChangeStatus:     { onDNSChange: 'MoveOnRemoval', current: false, movesInTheLastHour: 1,
                                              dialledThrough: 'csms.example, 192.0.2.10', pending: '192.0.2.10 was removed from csms.example',
                                              moveAt: '2026-12-02T12:05:00Z' }
                   }),
                   aPeer('watcher', 'Observer', {
                       onDNSChangeDefault:  'MoveOnRemoval',
                       notes:               [ { kind:    'tokenStatusDifferences',
                                                text:    '2 times in the last 30 days, it said otherwise of a token than the owner of the transaction. That changed nothing.',
                                                details: [ '2026-12-02 11:00:00 UTC, EVSE 1, token AABBCCDD: Invalid, where \'csms\' said Accepted',
                                                           '2026-12-01 09:00:00 UTC, EVSE 2, token <b>11223344</b>: Blocked, where \'csms\' said Accepted' ],
                                                link:    '/transactions/tokenStatusDifferences?peer=watcher' } ]
                   }),
                   aPeer('heir', 'Successor') ].map(effective);
    return node;
}

function node({ method, path, body }: Asked): unknown {

    if (path === '/configuration/peers/update') {
        const asked = body as PeerToSave;
        changed = asked;
        // How it follows DNS changes, alone: its rights stay as they are.
        if (asked.dnsChanges !== undefined) {
            held = { ...held, peers: held.peers!.map(peer => peer.id === asked.id
                                                                ? { ...peer, dnsChanges: asked.dnsChanges && Object.keys(asked.dnsChanges).length > 0 ? asked.dnsChanges : undefined }
                                                                : peer) };
            return held;
        }
        // WWCPNode.CheckPeerRights
        if (typeof asked.rights === 'object' && asked.rights !== null && asked.rights.inbound.includes('Reset'))
            return refused(400, "Reset is the primary's alone, and the rights profile 'own' names it for what peer watcher 'peer watcher', an Observer, may ask.");
        held = { ...held, peers: held.peers!.map(peer => peer.id === asked.id
                                                            ? effective({ ...peer, rights: asked.rights === null ? undefined : asked.rights })
                                                            : peer) };
        return held;
    }

    if (path === '/configuration/peers/rightsProfiles') {
        const profile = body as PeerRightsProfile;
        held = { ...held, peerRightsProfiles: [ ...held.peerRightsProfiles!.filter(one => one.id !== profile.id), profile ] };
        return held;
    }

    if (path === '/configuration/peers/rightsProfiles/remove') {
        const { id } = body as { id: string };
        if (id === 'peer.observer')
            return refused(400, "The rights profile of peers 'peer.observer' of OCPP is had by peer watcher 'peer watcher': give them another first.");
        held = { ...held, peerRightsProfiles: held.peerRightsProfiles!.filter(one => one.id !== id) };
        return held;
    }

    if (path === '/status/connections')
        return { timestamp: held.timestamp, states: {} };

    if (path === '/configuration/connections' && method === 'GET')
        return held;

    return undefined;

}

async function opened(permissions = [ 'connections:read', 'connections:edit' ]): Promise<HTMLElement> {
    aNode();
    changed = undefined;
    return open(connectionsPage, '/configuration/connections?tab=peers', permissions,
                node, root => root.querySelector('#peers tbody') !== null);
}

const rowOf     = (root: HTMLElement, id: string) => root.querySelector<HTMLElement>(`#peers tr[data-peer="${id}"]`);
const rightsOf  = (root: HTMLElement, id: string) => root.querySelector(`[data-rights="${id}"]`)?.textContent?.replace(/\s+/g, ' ').trim();
const asksOf    = (root: HTMLElement, id: string) => root.querySelector(`[data-asks="${id}"]`)?.textContent?.replace(/\s+/g, ' ').trim();
const rightsButtonOf = (root: HTMLElement, id: string) => rowOf(root, id)?.querySelector<HTMLButtonElement>('button.peer-rights');
const dnsOf     = (root: HTMLElement, id: string) => root.querySelector(`[data-dns="${id}"]`)?.textContent?.replace(/\s+/g, ' ').trim();

/** What an element holds, as markup to compare: no comments of lit. */
const markupOf  = (element: Element) => element.innerHTML.replace(/<!--[\s\S]*?-->/g, '');

function pick(root: HTMLElement, value: string): void {
    const select = root.querySelector<HTMLSelectElement>('#peer-rights-form select[name="rights"]')!;
    select.value = value;
    select.dispatchEvent(new Event('change', { bubbles: true }));
}


describe('the Peers tab of the Connections page', () => {

    after(() => leave());

    it('shows each peer with its role, its rights and what it may do, and the primary without a chooser', async () => {

        const root = await opened();

        assert.match(rightsOf(root, 'csms') ?? '',     /every right, as the primary/);
        assert.match(rightsOf(root, 'watcher') ?? '',  /the preset of its role held to peer\.observer/);
        assert.equal(rightsButtonOf(root, 'csms'),     null, 'the primary has a chooser');
        assert.ok(rightsButtonOf(root, 'watcher'),     'the observer has no chooser');
        assert.deepEqual([ ...root.querySelectorAll('#peer-rights-profiles tr[data-profile]') ].map(row => (row as HTMLElement).dataset.profile),
                         [ 'OCPP/peer.observer', 'OCPP/peer.successor', 'OCPP/readOnly' ]);

    });

    it('gives a peer a profile by its name, lists of its own, and the preset again', async () => {

        const root = await opened();

        rightsButtonOf(root, 'watcher')!.click();
        await until(() => root.querySelector('#peer-rights-form') !== null, 'the chooser did not open');

        pick(root, 'profile:readOnly');
        submit(root, '#peer-rights-form');
        await until(() => /the profile 'readOnly'/.test(rightsOf(root, 'watcher') ?? ''), 'the profile was not given');
        assert.deepEqual(changed, { id: 'watcher', rights: 'readOnly' });
        assert.equal(root.querySelector('#peer-rights-form'), null, 'the chooser stayed open');

        rightsButtonOf(root, 'watcher')!.click();
        await until(() => root.querySelector('#peer-rights-form') !== null, 'the chooser did not open again');
        pick(root, 'own');
        await until(() => root.querySelector('#peer-rights-form textarea[name="inbound"]') !== null, 'the lists were not offered');

        field(root, '#peer-rights-form', 'inbound').value  = 'GetVariables, *:read';
        field(root, '#peer-rights-form', 'outbound').value = 'StatusNotification';
        submit(root, '#peer-rights-form');
        await until(() => /lists of its own/.test(rightsOf(root, 'watcher') ?? ''), 'the lists were not given');
        assert.deepEqual(changed, { id: 'watcher', rights: { inbound: [ 'GetVariables', '*:read' ], outbound: [ 'StatusNotification' ] } });
        assert.match(asksOf(root, 'watcher') ?? '', /GetVariables \*:read/);

        rightsButtonOf(root, 'watcher')!.click();
        await until(() => root.querySelector('#peer-rights-form') !== null, 'the chooser did not open a third time');
        pick(root, 'preset');
        submit(root, '#peer-rights-form');
        await until(() => /the preset of its role/.test(rightsOf(root, 'watcher') ?? ''), 'the preset was not given back');
        assert.deepEqual(changed, { id: 'watcher', rights: null });

    });

    it('says why the rights were refused, and keeps what was typed', async () => {

        const root = await opened();

        rightsButtonOf(root, 'watcher')!.click();
        await until(() => root.querySelector('#peer-rights-form') !== null, 'the chooser did not open');
        pick(root, 'own');
        await until(() => root.querySelector('#peer-rights-form textarea[name="inbound"]') !== null, 'the lists were not offered');

        field(root, '#peer-rights-form', 'inbound').value = 'Reset';
        submit(root, '#peer-rights-form');

        await until(() => (root.querySelector('#peer-rights-error')?.textContent ?? '') !== '', 'nothing was said');

        assert.match(root.querySelector('#peer-rights-error')!.textContent!, /Reset is the primary's alone/);
        assert.equal(field(root, '#peer-rights-form', 'inbound').value, 'Reset', 'what was typed went');
        assert.match(rightsOf(root, 'watcher') ?? '', /the preset of its role/);

    });

    it('shows how each peer follows DNS changes, what its connection was dialled through and a pending move, and writes it', async () => {

        const root = await opened();

        assert.match(dnsOf(root, 'csms') ?? '', /MoveOnRemoval \(default\)/);
        assert.match(dnsOf(root, 'csms') ?? '', /dialled through csms\.example, 192\.0\.2\.10/);
        assert.match(dnsOf(root, 'csms') ?? '', /changed: 192\.0\.2\.10 was removed from csms\.example; moves at/);
        assert.match(dnsOf(root, 'csms') ?? '', /1 move\(s\) within the hour/);
        assert.equal(dnsOf(root, 'watcher'), 'MoveOnRemoval (default)');

        rowOf(root, 'watcher')!.querySelector<HTMLButtonElement>('button.peer-dns')!.click();
        await until(() => root.querySelector('#peer-dns-form') !== null, 'the form did not open');

        field<HTMLSelectElement>(root, '#peer-dns-form', 'onDNSChange').value = 'Reconnect';
        field(root, '#peer-dns-form', 'maxMovesPerHour').value = '1';
        submit(root, '#peer-dns-form');

        await until(() => dnsOf(root, 'watcher') === 'Reconnect', 'the setting was not written');
        assert.deepEqual(changed, { id: 'watcher', dnsChanges: { onDNSChange: 'Reconnect', maxMovesPerHour: 1 } });
        assert.equal(root.querySelector('#peer-dns-form'), null, 'the form stayed open');
        assert.match(rightsOf(root, 'watcher') ?? '', /the preset of its role/, 'its rights went with it');

        rowOf(root, 'watcher')!.querySelector<HTMLButtonElement>('button.peer-dns')!.click();
        await until(() => root.querySelector('#peer-dns-form') !== null, 'the form did not open again');
        // As the markup says it: happy-dom picks the first option where lit sets a later one selected.
        assert.ok(root.querySelector('#peer-dns-form option[value="Reconnect"][selected]'), 'what is written is not picked');
        assert.equal(field(root, '#peer-dns-form', 'maxMovesPerHour').value, '1');

        field<HTMLSelectElement>(root, '#peer-dns-form', 'onDNSChange').value = '';
        field(root, '#peer-dns-form', 'maxMovesPerHour').value = '';
        submit(root, '#peer-dns-form');

        await until(() => dnsOf(root, 'watcher') === 'MoveOnRemoval (default)', 'the defaults were not given back');
        assert.deepEqual(changed, { id: 'watcher', dnsChanges: {} });

    });

    it('says what the node has to say of a peer under it - where a back end told copies said otherwise of a token -, and nothing under the others', async () => {

        const root  = await opened();
        const notes = root.querySelector<HTMLElement>('#peers tr[data-notes="watcher"]');

        assert.ok(notes, 'nothing is said under the peer');
        assert.equal(rowOf(root, 'watcher')!.nextElementSibling, notes, 'what is said is not under its peer');
        assert.match(notes.textContent?.replace(/\s+/g, ' ') ?? '', /2 times in the last 30 days, it said otherwise of a token than the owner of the transaction\. That changed nothing\./);
        assert.deepEqual([ ...notes.querySelectorAll('li') ].map(item => item.textContent),
                         [ '2026-12-02 11:00:00 UTC, EVSE 1, token AABBCCDD: Invalid, where \'csms\' said Accepted',
                           '2026-12-01 09:00:00 UTC, EVSE 2, token <b>11223344</b>: Blocked, where \'csms\' said Accepted' ]);
        assert.equal(notes.querySelector('b'), null, 'a line of the node is taken as markup');
        assert.equal(notes.querySelector('a')?.getAttribute('href'), '/api/v1/transactions/tokenStatusDifferences?peer=watcher');
        assert.equal(notes.querySelector('td')?.getAttribute('colspan'), String(rowOf(root, 'watcher')!.children.length), 'it does not span the row');

        assert.equal(root.querySelector('#peers tr[data-notes="csms"]'), null);
        assert.equal(root.querySelector('#peers tr[data-notes="heir"]'), null);

    });

    it('makes a rights profile of peers, and removes one no peer has, but not one a peer has', async () => {

        const root = await opened();

        root.querySelector<HTMLButtonElement>('#peer-profile-new')!.click();
        await until(() => root.querySelector('#peer-profile-form') !== null, 'the form did not open');

        field(root, '#peer-profile-form', 'id').value       = 'partners.read';
        field(root, '#peer-profile-form', 'inbound').value  = 'GetVariables';
        field(root, '#peer-profile-form', 'outbound').value = '';
        submit(root, '#peer-profile-form');

        await until(() => root.querySelector('#peer-rights-profiles tr[data-profile="OCPP/partners.read"]') !== null, 'the profile was not made');

        root.querySelector<HTMLButtonElement>('#peer-rights-profiles tr[data-profile="OCPP/peer.observer"] button.peer-profile-remove')!.click();
        await until(() => (root.querySelector('#peer-profile-remove-error')?.textContent ?? '') !== '', 'the refusal was not said');
        assert.match(root.querySelector('#peer-profile-remove-error')!.textContent!, /is had by peer watcher/);

        root.querySelector<HTMLButtonElement>('#peer-rights-profiles tr[data-profile="OCPP/partners.read"] button.peer-profile-remove')!.click();
        await until(() => root.querySelector('#peer-rights-profiles tr[data-profile="OCPP/partners.read"]') === null, 'the profile was not removed');

    });

    it('says "an" before a role that begins with a vowel, and "a" before the others', async () => {

        const root = await opened();

        rightsButtonOf(root, 'watcher')!.click();
        await until(() => root.querySelector('#peer-rights-form') !== null, 'the chooser did not open');
        assert.equal(root.querySelector('#peer-rights-form h3')!.textContent!.replace(/\s+/g, ' ').trim(),
                     "What 'peer watcher', an Observer, may do");

        rightsButtonOf(root, 'heir')!.click();
        await until(() => root.querySelector('#peer-rights-form[data-peer="heir"]') !== null, 'the chooser of the successor did not open');
        assert.equal(root.querySelector('#peer-rights-form h3')!.textContent!.replace(/\s+/g, ' ').trim(),
                     "What 'peer heir', a Successor, may do");

    });

    it('lets an entry break after its colon, so that a long one does not widen its table past the card', async () => {

        // SetChargingProfile:ChargingStationExternalConstraints of the energy
        // manager's preset made the profiles table 1015 pixels wide in a card
        // of 937 at 1280: its buttons were reached only by scrolling sideways.
        const root  = await opened();
        const long  = 'SetChargingProfile:ChargingStationExternalConstraints';

        for (const where of [ '#peer-rights-profiles tr[data-profile="OCPP/peer.successor"]', '#peers [data-asks="heir"]' ]) {
            const code = [ ...root.querySelectorAll(`${where} code`) ].find(one => one.textContent === long);
            assert.ok(code, `${where}: the entry is not shown whole`);
            assert.equal(markupOf(code!), 'SetChargingProfile:<wbr>ChargingStationExternalConstraints', `${where}: it may not break after its colon`);
        }

        const plain = [ ...root.querySelectorAll('#peers [data-asks="heir"] code') ].find(one => one.textContent === '*:read');
        assert.equal(markupOf(plain!), '*:<wbr>read');

    });

    it('shows the peers to somebody who may only read, and lets them change nothing', async () => {

        const root = await opened([ 'connections:read' ]);

        assert.ok(rightsButtonOf(root, 'watcher')?.disabled,                     'the chooser can be opened');
        assert.equal(root.querySelector('#peer-profile-new'), null,              'a profile can be made');
        assert.match(rightsOf(root, 'watcher') ?? '', /the preset of its role/);

    });

});
