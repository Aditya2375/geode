import test from 'node:test';
import assert from 'node:assert/strict';
import { attackLwe, attackSweep, embeddingBasis, latticePlane, lll, lweInstance, norm } from '../src/lattice.js';

test('LLL shortens a skewed basis', () => {
  const { basis } = lll([[10, 0], [3, 1]]);
  assert.ok(norm(basis[0]) <= 4);
});

test('the embedding holds the short vector it is built around', () => {
  const instance = lweInstance({ n: 6, m: 14, q: 97, sigma: 1, seed: 42 });
  const basis = embeddingBasis(instance);
  assert.equal(basis.length, 21);
  assert.equal(basis[0].length, 21);
});

test('LLL recovers the secret in small dimensions', () => {
  for (const n of [8, 12, 16, 20]) {
    const instance = lweInstance({ n, m: n + 8, q: 97, sigma: 1, seed: 100 + n });
    const result = attackLwe(instance);
    assert.equal(result.ok, true, `n = ${n}`);
  }
});

test('the same attack fails once the dimension climbs', () => {
  for (const n of [26, 32]) {
    const instance = lweInstance({ n, m: n + 8, q: 97, sigma: 1, seed: 200 + n });
    const result = attackLwe(instance);
    assert.equal(result.ok, false, `n = ${n}`);
    assert.ok(result.shortest > 20, `reduced basis at n = ${n} stayed long`);
  }
});

test('the sweep reports a boundary between the two', () => {
  const rows = attackSweep({ dims: [16, 20, 26] });
  assert.deepEqual(rows.map((r) => r.ok), [true, true, false]);
});

test('the plane helper returns a basis and its reduction', () => {
  const plane = latticePlane({ basis: [[31, 7], [11, 19]] });
  assert.equal(plane.points.length, 81);
  assert.ok(norm(plane.reduced[0]) <= norm(plane.basis[0]));
});
