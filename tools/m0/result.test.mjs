import assert from 'node:assert/strict';
import { appendFailureSample } from './result.mjs';

const samples = [{ outcome: 'PASS', kind: 'freeze', usable_s: 46.7 }];
appendFailureSample(samples, new Error('vault is not usable'));

assert.deepEqual(samples, [
  { outcome: 'PASS', kind: 'freeze', usable_s: 46.7 },
  { outcome: 'FAIL', failure: 'Error: vault is not usable' },
]);
