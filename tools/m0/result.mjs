// A failure may carry what was measured before it, as error.sample, so that a
// takeover that was too slow keeps its time in the result.
export function appendFailureSample(samples, error) {
  samples.push({ outcome: 'FAIL', ...error?.sample, failure: String(error) });
}
