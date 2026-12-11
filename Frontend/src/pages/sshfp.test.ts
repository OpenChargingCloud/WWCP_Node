/*
 * The SSHFP settings of an SSH client as the pages draw them and read them
 * back: how far the records of its name are believed, what a change of them
 * comes to, and the host keys adopted from them - which a page shows, may
 * forget, and never sends back as it read them, or it would put back old ones
 * the node replaced since.
 */

import '../../test/dom.ts';

import { strict as assert } from 'node:assert';
import { describe, it }      from 'node:test';

import { readSSHFPFields, sshfpCanName, sshfpFields, sshfpHeldToText, sshfpMayName, withoutAdoptedPins, type SSHFPSettings } from './sshfp.ts';
import { html, render }      from '../view.ts';


const adopted = 'SHA256:' + 'F'.repeat(43);

/** A form with the fields, drawn from the settings. */
function formOf(settings: SSHFPSettings | undefined, mayChange = true): HTMLFormElement {
    const form = document.createElement('form');
    render(form, html`${sshfpFields(settings, { mayChange })}`);
    return form;
}

function set(form: HTMLFormElement, name: string, value: string): void {
    form.querySelector<HTMLSelectElement>(`[name="${name}"]`)!.value = value;
}


describe('SSHFP records of an SSH server\'s name', () => {

    it('are asked for a name, as the node asks them, and not for an address, localhost, .local or .invalid', () => {

        for (const name of [ 'csms.example.org', 'time.example.', 'NS1.Example.COM' ])
            assert.ok(sshfpMayName(name), `${name} would not be asked`);

        for (const notAName of [ '', '192.0.2.1', '[2001:db8::1]', '2001:db8::1', 'localhost', 'a.localhost', 'lc1.local', 'local',
                                 'time3.example.invalid', 'invalid', 'meter.invalid.' ])
            assert.ok(!sshfpMayName(notAName), `${notAName} would be asked`);

        assert.ok(sshfpCanName({}, 'csms.example.org'),                    'the default, DNSSEC, asks them');
        assert.ok(!sshfpCanName({ sshfp: 'off' }, 'csms.example.org'),     'switched off, they are asked');

    });

    it('say what a server held to nothing else is held to', () => {

        assert.equal(sshfpHeldToText({}, 'time.example'),
                     'held to the SSHFP records of its name (signed, checked by DNSSEC): refused until one names its key');
        assert.equal(sshfpHeldToText({ sshfp: 'resolver', sshfpHostKeyPins: [ adopted ] }, 'time.example'),
                     `held to ${adopted} from its SSHFP records (signed, as its name server says)`);
        assert.equal(sshfpHeldToText({ sshfp: 'any' }, 'time.example'),
                     'held to the SSHFP records of its name (any answer): refused until one names its key');
        assert.equal(sshfpHeldToText({ sshfp: 'off', sshfpHostKeyPins: [ adopted ] }, 'time.example'), null);
        assert.equal(sshfpHeldToText({}, '192.0.2.1'), null);

    });

    it('leave the adopted host keys out of what is sent back', () => {

        assert.deepEqual(withoutAdoptedPins({ sshfp: 'any', sshfpUpdates: 'keep', sshfpHostKeyPins: [ adopted ] }),
                         { sshfp: 'any', sshfpUpdates: 'keep' });

    });

});


describe('the SSHFP fields', () => {

    it('show the usual - DNSSEC, followed - and send nothing for it, or everything where the node keeps what is left out', () => {

        const form = formOf(undefined);

        assert.equal(form.querySelector<HTMLSelectElement>('[name="sshfp"]')!.value,        'dnssec');
        assert.equal(form.querySelector<HTMLSelectElement>('[name="sshfpUpdates"]')!.value, 'follow');
        assert.equal(form.querySelector('[name="sshfpForget"]'), null, 'nothing adopted, and yet something to forget');

        assert.deepEqual(readSSHFPFields(form),       {});
        assert.deepEqual(readSSHFPFields(form, true), { sshfp: 'dnssec', sshfpUpdates: 'follow' });

    });

    it('send what was chosen, and the adopted host keys only as forgotten', () => {

        const form = formOf({ sshfp: 'resolver', sshfpUpdates: 'followAndReport', sshfpHostKeyPins: [ adopted ] });

        assert.equal(form.querySelector<HTMLSelectElement>('[name="sshfp"]')!.value,        'resolver');
        assert.equal(form.querySelector<HTMLSelectElement>('[name="sshfpUpdates"]')!.value, 'followAndReport');
        assert.equal(form.querySelector('[data-sshfp-adopted]')!.textContent, adopted);

        assert.deepEqual(readSSHFPFields(form), { sshfp: 'resolver', sshfpUpdates: 'followAndReport' }, 'the adopted keys were sent back');

        set(form, 'sshfp',        'off');
        set(form, 'sshfpUpdates', 'keep');
        form.querySelector<HTMLInputElement>('[name="sshfpForget"]')!.checked = true;

        assert.deepEqual(readSSHFPFields(form), { sshfp: 'off', sshfpUpdates: 'keep', sshfpHostKeyPins: [] });

    });

    it('cannot be changed by whoever may not', () => {

        const form = formOf({ sshfpHostKeyPins: [ adopted ] }, false);

        for (const name of [ 'sshfp', 'sshfpUpdates', 'sshfpForget' ])
            assert.ok(form.querySelector<HTMLInputElement>(`[name="${name}"]`)!.disabled, `${name} can be changed`);

    });

    it('say that a believed answer counts as a pinned key, and which answers are believed', () => {

        const text = formOf(undefined).textContent!.replace(/\s+/g, ' ');

        assert.match(text, /A believed answer counts as a pinned key/);
        assert.match(text, /anybody on the way can forge/);
        assert.match(text, /not checked by DNSSEC is always told to the CSMS/);

    });

    it('say nothing for a form without them', () => {
        assert.equal(readSSHFPFields(document.createElement('form')), undefined);
    });

});
