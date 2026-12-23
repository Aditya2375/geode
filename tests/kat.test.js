import test from 'node:test';
import assert from 'node:assert/strict';
import { runVectors, summarise } from '../scripts/vectors.mjs';

test('every official NIST ACVP vector for FIPS 203 passes', () => {
  const rows = runVectors();
  const failures = rows.filter((r) => !r.ok);
  assert.deepEqual(failures.map((f) => `${f.kind} ${f.parameterSet} ${f.label}: ${f.detail}`), []);
  assert.equal(rows.length, 240);

  const summary = summarise(rows);
  for (const [, counts] of summary) assert.equal(counts.fail, 0);
});
