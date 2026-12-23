import test from 'node:test';
import assert from 'node:assert/strict';
import {
  GAMMAS,
  Q,
  ZETAS,
  add,
  byteDecode,
  byteEncode,
  compress,
  decompress,
  multiplyNtts,
  ntt,
  nttInv,
  sampleNTT,
  samplePolyCBD,
  seedWithIndices,
  sub,
} from '../src/poly.js';
import { makeRng } from '../src/lattice.js';

const rnd = makeRng(1234);
const randomPoly = () => Int32Array.from({ length: 256 }, () => Math.floor(rnd() * Q));

function schoolbookMultiply(a, b) {
  const out = new Int32Array(256);
  for (let i = 0; i < 256; i++) {
    for (let j = 0; j < 256; j++) {
      const k = i + j;
      const term = (a[i] * b[j]) % Q;
      if (k < 256) out[k] = (out[k] + term) % Q;
      else out[k - 256] = (out[k - 256] - term + Q) % Q;
    }
  }
  return out;
}

test('zeta table matches FIPS 203 Appendix A', () => {
  assert.deepEqual(Array.from(ZETAS.slice(0, 8)), [1, 1729, 2580, 3289, 2642, 630, 1897, 848]);
  assert.deepEqual(Array.from(GAMMAS.slice(0, 8)), [17, Q - 17, 2761, Q - 2761, 583, Q - 583, 2649, Q - 2649]);
});

test('the transform round trips', () => {
  for (let trial = 0; trial < 5; trial++) {
    const f = randomPoly();
    assert.deepEqual(Array.from(nttInv(ntt(f))), Array.from(f));
  }
});

test('NTT multiplication equals schoolbook multiplication in R_q', () => {
  for (let trial = 0; trial < 5; trial++) {
    const a = randomPoly();
    const b = randomPoly();
    assert.deepEqual(Array.from(nttInv(multiplyNtts(ntt(a), ntt(b)))), Array.from(schoolbookMultiply(a, b)));
  }
});

test('addition and subtraction stay inside the field', () => {
  const a = randomPoly();
  const b = randomPoly();
  assert.deepEqual(Array.from(sub(add(a, b), b)), Array.from(a));
});

test('byte encoding round trips for every width', () => {
  for (let d = 1; d <= 12; d++) {
    const limit = d === 12 ? Q : 1 << d;
    const poly = Int32Array.from({ length: 256 }, () => Math.floor(rnd() * limit));
    const encoded = byteEncode(d, poly);
    assert.equal(encoded.length, 32 * d);
    assert.deepEqual(Array.from(byteDecode(d, encoded)), Array.from(poly), `d = ${d}`);
  }
});

test('compression is lossless in the direction the standard promises', () => {
  for (let d = 1; d <= 11; d++) {
    for (let y = 0; y < 1 << d; y++) {
      assert.equal(compress(d, decompress(d, y)), y, `d = ${d}, y = ${y}`);
    }
  }
});

test('noise sampling stays inside the centered binomial range', () => {
  const bytes = new Uint8Array(64 * 2).map(() => Math.floor(rnd() * 256));
  const poly = samplePolyCBD(2, bytes);
  for (const v of poly) {
    const centered = v > Q / 2 ? v - Q : v;
    assert.ok(centered >= -2 && centered <= 2, `coefficient ${v} outside the CBD_2 range`);
  }
  const zeros = samplePolyCBD(2, new Uint8Array(128));
  assert.ok(Array.from(zeros).every((v) => v === 0));
});

test('uniform sampling is deterministic in its seed and index pair', () => {
  const seed = new Uint8Array(32).map(() => Math.floor(rnd() * 256));
  const a = sampleNTT(seedWithIndices(seed, 0, 0));
  const b = sampleNTT(seedWithIndices(seed, 0, 0));
  const c = sampleNTT(seedWithIndices(seed, 1, 0));
  assert.deepEqual(Array.from(a), Array.from(b));
  assert.notDeepEqual(Array.from(a), Array.from(c));
  assert.ok(Array.from(a).every((v) => v >= 0 && v < Q));
});
