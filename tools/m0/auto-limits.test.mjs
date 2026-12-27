import assert from 'node:assert/strict';
import { limitErrors, p95 } from './auto-limits.mjs';

const run = (times, extra = []) => ({ outcome: 'PASS',
  samples: [...times.map((usable_s) => ({ outcome: 'PASS', kind: 'kill', usable_s })), ...extra] });
const twenty = (slow) => [...Array(20 - slow.length).fill(50), ...slow];

assert.equal(p95([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]), 10);
assert.equal(p95(twenty([170])), 50);
assert.equal(p95(twenty([130, 170])), 130);

assert.deepEqual(limitErrors([run([40, 62.3])]), []);
// One of twenty may be slow, up to 180 s.
assert.deepEqual(limitErrors([run(twenty([180]))]), []);
assert.match(limitErrors([run(twenty([180.1]))]).join(), /took 180.1 s, the limit is 180 s/);
// Two of twenty above 120 s break the p95, though each is within 180 s.
assert.match(limitErrors([run(twenty([130, 170]))]).join(), /p95 over 20 takeovers is 130 s/);
// The samples of all results count together.
assert.match(limitErrors([run(Array(10).fill(50)), run([...Array(8).fill(50), 130, 170])]).join(), /p95 over 20 takeovers/);
// A planned handover is not a takeover and is not measured against the limits.
assert.deepEqual(limitErrors([run([40], [{ outcome: 'PASS', kind: 'planned', usable_s: 500 }])]), []);
// Nothing measured must not pass.
assert.match(limitErrors([{ outcome: 'PASS', samples: [] }]).join(), /no takeover was measured/);
assert.match(limitErrors([run([], [{ outcome: 'PASS', kind: 'planned', usable_s: 3 }])]).join(), /no takeover was measured/);
assert.match(limitErrors([{ outcome: 'FAIL', samples: [{ outcome: 'FAIL', failure: 'x' }] }]).join(), /outcome is FAIL/);
assert.match(limitErrors([run([], [{ outcome: 'PASS', kind: 'kill' }])]).join(), /no usable time/);
// A takeover that failed for being too slow keeps its time: it counts in the p95 and is named.
const slow = { outcome: 'FAIL', samples: [...Array(19).fill({ outcome: 'PASS', kind: 'kill', usable_s: 50 }),
  { outcome: 'FAIL', kind: 'freeze', usable_s: 185.4, failure: 'x' }, { outcome: 'FAIL', kind: 'kill', usable_s: 130, failure: 'y' }] };
assert.match(limitErrors([slow]).join(), /freeze took 185.4 s, the limit is 180 s/);
assert.match(limitErrors([slow]).join(), /p95 over 21 takeovers is 130 s/);
assert.match(limitErrors([slow]).join(), /a kill sample is FAIL/);
