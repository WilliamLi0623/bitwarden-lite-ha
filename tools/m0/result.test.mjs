import assert from 'node:assert/strict';
import { appendFailureSample } from './result.mjs';

const samples = [{ outcome: 'PASS', kind: 'freeze', usable_s: 46.7 }];
appendFailureSample(samples, new Error('vault is not usable'));

assert.deepEqual(samples, [
  { outcome: 'PASS', kind: 'freeze', usable_s: 46.7 },
  { outcome: 'FAIL', failure: 'Error: vault is not usable' },
]);

// What was measured before the failure stays in the sample.
const slow = [];
appendFailureSample(slow, Object.assign(new Error('too slow'), { sample: { kind: 'kill', usable_s: 185.4 } }));
assert.deepEqual(slow, [{ outcome: 'FAIL', kind: 'kill', usable_s: 185.4, failure: 'Error: too slow' }]);
