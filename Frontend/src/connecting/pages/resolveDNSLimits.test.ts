import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { limitsFrom, limitsText } from './resolveDNSLimits';

describe('what a rights profile may ask with ResolveDNS', () => {

    it('is said in a line, the defaults as such', () => {

        assert.equal(limitsText({}), 'any name; any type; 10 a second, 20 at once');
        assert.equal(limitsText({ names: [ '*.cpo.example' ], types: [ 'SRV' ], requestsPerSecond: 0.5, burst: 3 }),
                     'names *.cpo.example; types SRV; 0.5 a second, 3 at once');

    });

    it('is read from the form, and is nothing where the form says nothing', () => {

        assert.equal(limitsFrom('', ' ', '', ''), undefined);
        assert.deepEqual(limitsFrom('station.internal,  *.cpo.example', 'a aaaa,srv', ' 2.5 ', '5'),
                         { names: [ 'station.internal', '*.cpo.example' ], types: [ 'A', 'AAAA', 'SRV' ], requestsPerSecond: 2.5, burst: 5 });
        assert.deepEqual(limitsFrom('', '', '', '7'), { burst: 7 });

    });

    it('leaves out what is no number, as an empty field', () => {

        assert.equal(limitsFrom('', '', 'often', 'Infinity'), undefined);

    });

});
