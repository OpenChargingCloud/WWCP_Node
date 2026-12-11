/*
 * The views every kind of node's Meters page draws alike: what is typed into
 * a write, when a reading no longer counts, and whose certificate a
 * QueryModbus says was shown.
 */

import { strict as assert } from 'node:assert';
import { describe, it }      from 'node:test';

import { numberOrNull, registerValues, staleSince, type MeterState } from './meters.ts';


describe('registerValues', () => {

    it('takes decimal and hexadecimal values, separated by commas or blanks', () => {
        assert.deepEqual(registerValues('1, 0xCAFE 65535;0x0'), [ 1, 0xCAFE, 65535, 0 ]);
    });

    it('says what is no register value, and that something has to be written', () => {
        assert.match(registerValues('1, 65536') as string, /'65536' is no register value/);
        assert.match(registerValues('-1')       as string, /'-1' is no register value/);
        assert.match(registerValues('  ')       as string, /Say what is written/);
        assert.match(registerValues(Array(124).fill('1').join(',')) as string, /at most 123 registers/);
    });

});


describe('staleSince', () => {

    const state = (State: string, Since: string, ReadAt: string): MeterState => ({
        endpoint:  { host: '10.0.0.5', port: 802, unit: 1 },
        state:     State,
        since:     Since,
        reading:   { at: ReadAt, manufacturer: 'm', model: 'm', version: '1', serialNumber: 's',
                     power_W:   { all: 1, L1: null, L2: null, L3: null },
                     current_A: { all: 1, L1: null, L2: null, L3: null },
                     voltage_V: { all: 1, L1: null, L2: null, L3: null },
                     frequency_Hz: null, imported_Wh: 1, exported_Wh: 0 }
    });

    it('is true only for a meter unreachable because its last reading no longer counts', () => {
        assert.equal(staleSince(state('unreachable', '2026-12-11T10:00:00Z', '2026-12-11T10:00:05Z')), true);
        assert.equal(staleSince(state('unreachable', '2026-12-11T10:00:10Z', '2026-12-11T10:00:05Z')), false);
        assert.equal(staleSince(state('reading',     '2026-12-11T10:00:00Z', '2026-12-11T10:00:05Z')), false);
    });

});


describe('numberOrNull', () => {

    it('takes a number not typed as none', () => {
        assert.equal(numberOrNull(Number.NaN), null);
        assert.equal(numberOrNull(802), 802);
    });

});
