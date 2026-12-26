// Checks the takeover times of one or more auto.mjs results against the plan:
// every unplanned takeover usable within 180 s, and 95 % of them within 120 s.
import fs from 'node:fs';
import { pathToFileURL } from 'node:url';

export const EACH_S = 180;
export const P95_S = 120;

// Nearest rank: the smallest value that at least 95 % of the samples do not exceed.
export function p95(values) {
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.ceil(sorted.length * 0.95) - 1];
}

/** Returns what is wrong with these results, as text. Nothing wrong: an empty list. */
export function limitErrors(results) {
  const errors = [];
  const times = [];
  for (const [index, result] of results.entries()) {
    const name = result.name ?? `result ${index + 1}`;
    if (result.outcome !== 'PASS') errors.push(`${name}: outcome is ${result.outcome}`);
    const unplanned = (result.samples ?? []).filter((s) => s.kind !== 'planned');
    if (!unplanned.length) errors.push(`${name}: no takeover was measured`);
    for (const sample of unplanned) {
      // A failed sample that was measured counts with its time, it is not left out.
      if (!Number.isFinite(sample.usable_s)) {
        errors.push(`${name}: a ${sample.kind ?? 'takeover'} sample has no usable time`);
      } else {
        times.push(sample.usable_s);
        if (sample.usable_s > EACH_S) errors.push(`${name}: ${sample.kind} took ${sample.usable_s} s, the limit is ${EACH_S} s`);
        else if (sample.outcome !== 'PASS') errors.push(`${name}: a ${sample.kind ?? 'takeover'} sample is ${sample.outcome}`);
      }
    }
  }
  if (times.length && p95(times) > P95_S) errors.push(`p95 over ${times.length} takeovers is ${p95(times)} s, the limit is ${P95_S} s`);
  return errors;
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const files = process.argv.slice(2);
  if (!files.length) {
    console.error('usage: auto-limits.mjs RESULT.json...');
    process.exit(2);
  }
  const results = files.map((file) => ({ name: file, ...JSON.parse(fs.readFileSync(file, 'utf8')) }));
  const times = results.flatMap((r) => (r.samples ?? []).filter((s) => s.kind !== 'planned' && Number.isFinite(s.usable_s)).map((s) => s.usable_s));
  console.log(`${times.length} takeovers in ${files.length} results: p95 ${times.length ? p95(times) : '-'} s, max ${times.length ? Math.max(...times) : '-'} s`);
  const errors = limitErrors(results);
  for (const error of errors) console.error(`FAIL ${error}`);
  if (errors.length) process.exit(1);
  console.log(`PASS every takeover within ${EACH_S} s, p95 within ${P95_S} s`);
}
