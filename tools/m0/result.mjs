export function appendFailureSample(samples, error) {
  samples.push({ outcome: 'FAIL', failure: String(error) });
}
