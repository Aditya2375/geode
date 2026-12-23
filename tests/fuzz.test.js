import test from 'node:test';
import assert from 'node:assert/strict';
import { PARAMS, PARAM_SETS, decaps, encaps, keyGen } from '../src/mlkem.js';
import { randomBytes } from '../src/random.js';
import { makeRng } from '../src/lattice.js';

const hex = (b) => Buffer.from(b).toString('hex');
const rnd = makeRng(2024);
const randomBytesFrom = (n) => Uint8Array.from({ length: n }, () => Math.floor(rnd() * 256));

test('random ciphertexts never crash decapsulation and never repeat', () => {
  for (const name of PARAM_SETS) {
    const { dk } = keyGen(name, randomBytes);
    const seen = new Set();
    for (let i = 0; i < 40; i++) {
      const K = decaps(name, dk, randomBytesFrom(PARAMS[name].ctBytes));
      assert.equal(K.length, 32);
      seen.add(hex(K));
    }
    assert.equal(seen.size, 40, `${name} produced a repeated key for different ciphertexts`);
  }
});

test('decapsulation is deterministic', () => {
  const name = 'ML-KEM-768';
  const { dk } = keyGen(name, randomBytes);
  const c = randomBytesFrom(PARAMS[name].ctBytes);
  assert.equal(hex(decaps(name, dk, c)), hex(decaps(name, dk, c)));
});

test('a private key whose embedded public half was altered is refused', () => {
  // The check in section 7.3 covers the length and the hash of the embedded
  // encapsulation key. The secret half is not covered by it, which is why this
  // test flips a byte inside the public half.
  for (const name of PARAM_SETS) {
    const { dk } = keyGen(name, randomBytes);
    const broken = Uint8Array.from(dk);
    const offset = 384 * PARAMS[name].k + 5;
    broken[offset] ^= 0xff;
    assert.throws(() => decaps(name, broken, randomBytesFrom(PARAMS[name].ctBytes)), (err) => err.code === 'DECAPS_KEY');
  }
});

test('an altered secret half degrades to a wrong key, as the standard intends', () => {
  for (const name of PARAM_SETS) {
    const { ek, dk } = keyGen(name, randomBytes);
    const { K, c } = encaps(name, ek, randomBytes);
    const broken = Uint8Array.from(dk);
    broken[7] ^= 0xff;
    const K2 = decaps(name, broken, c);
    assert.equal(K2.length, 32);
    assert.notEqual(hex(K2), hex(K));
  }
});

test('a key from one parameter set is refused by another', () => {
  const a = keyGen('ML-KEM-1024', randomBytes);
  const b = keyGen('ML-KEM-512', randomBytes);
  assert.throws(() => decaps('ML-KEM-512', a.dk, randomBytesFrom(PARAMS['ML-KEM-512'].ctBytes)), (err) => err.code === 'DECAPS_KEY');
  assert.throws(() => encaps('ML-KEM-1024', b.ek, randomBytes), (err) => err.code === 'ENCAPS_KEY');
});
