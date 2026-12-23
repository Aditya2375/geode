import test from 'node:test';
import assert from 'node:assert/strict';
import {
  MlKemError,
  PARAMS,
  PARAM_SETS,
  checkDecapsulationKey,
  checkEncapsulationKey,
  decaps,
  encaps,
  keyGen,
  keyGenInternal,
} from '../src/mlkem.js';
import { randomBytes } from '../src/random.js';

const hex = (b) => Buffer.from(b).toString('hex');

test('key sizes match FIPS 203 Table 2', () => {
  for (const name of PARAM_SETS) {
    const { ek, dk } = keyGen(name, randomBytes);
    const p = PARAMS[name];
    assert.equal(ek.length, p.ekBytes, `${name} ek`);
    assert.equal(dk.length, p.dkBytes, `${name} dk`);
    assert.equal(p.ekBytes, 384 * p.k + 32);
    assert.equal(p.dkBytes, 768 * p.k + 96);
  }
});

test('encapsulation and decapsulation agree', () => {
  for (const name of PARAM_SETS) {
    for (let i = 0; i < 20; i++) {
      const { ek, dk } = keyGen(name, randomBytes);
      const { K, c } = encaps(name, ek, randomBytes);
      assert.equal(c.length, PARAMS[name].ctBytes);
      assert.equal(K.length, 32);
      assert.equal(hex(decaps(name, dk, c)), hex(K), `${name} iteration ${i}`);
    }
  }
});

test('a modified ciphertext yields a different key instead of an error', () => {
  const name = 'ML-KEM-1024';
  const { ek, dk } = keyGen(name, randomBytes);
  const { K, c } = encaps(name, ek, randomBytes);
  const tampered = Uint8Array.from(c);
  tampered[7] ^= 0x40;
  const rejected = decaps(name, dk, tampered);
  assert.notEqual(hex(rejected), hex(K));
  assert.equal(rejected.length, 32);
});

test('implicit rejection is bound to the ciphertext it saw', () => {
  const name = 'ML-KEM-768';
  const { ek, dk } = keyGen(name, randomBytes);
  const { c } = encaps(name, ek, randomBytes);
  const a = Uint8Array.from(c);
  const b = Uint8Array.from(c);
  a[3] ^= 1;
  b[3] ^= 2;
  assert.notEqual(hex(decaps(name, dk, a)), hex(decaps(name, dk, b)));
});

test('deterministic key generation reproduces the same key pair', () => {
  const d = randomBytes(32);
  const z = randomBytes(32);
  const first = keyGenInternal('ML-KEM-512', d, z);
  const second = keyGenInternal('ML-KEM-512', d, z);
  assert.equal(hex(first.ek), hex(second.ek));
  assert.equal(hex(first.dk), hex(second.dk));
});

test('parameter sets are domain separated', () => {
  const d = randomBytes(32);
  const z = randomBytes(32);
  const a = keyGenInternal('ML-KEM-512', d, z).ek;
  const b = keyGenInternal('ML-KEM-768', d, z).ek;
  assert.notEqual(hex(a.subarray(0, 64)), hex(b.subarray(0, 64)));
});

test('bad encapsulation keys are refused', () => {
  const { ek } = keyGen('ML-KEM-512', randomBytes);
  assert.equal(checkEncapsulationKey(ek, 'ML-KEM-512'), true);
  assert.equal(checkEncapsulationKey(ek.subarray(0, ek.length - 1), 'ML-KEM-512'), false);

  const outOfRange = Uint8Array.from(ek);
  outOfRange[0] = 0xff;
  outOfRange[1] = 0x0f;
  assert.equal(checkEncapsulationKey(outOfRange, 'ML-KEM-512'), false);
  assert.throws(() => encaps('ML-KEM-512', outOfRange, randomBytes), (err) => err instanceof MlKemError && err.code === 'ENCAPS_KEY');
});

test('a decapsulation key with a broken hash is refused', () => {
  const { dk } = keyGen('ML-KEM-768', randomBytes);
  const broken = Uint8Array.from(dk);
  broken[768 * 3 + 40] ^= 0x01;
  assert.equal(checkDecapsulationKey(broken, 'ML-KEM-768'), false);
  assert.throws(() => decaps('ML-KEM-768', broken, new Uint8Array(PARAMS['ML-KEM-768'].ctBytes)), (err) => err.code === 'DECAPS_KEY');
});

test('wrong length inputs are refused', () => {
  const { ek, dk } = keyGen('ML-KEM-1024', randomBytes);
  const { c } = encaps('ML-KEM-1024', ek, randomBytes);
  assert.throws(() => decaps('ML-KEM-1024', dk, c.subarray(0, 100)), (err) => err.code === 'CIPHERTEXT');
  assert.throws(() => keyGen('ML-KEM-9999', randomBytes), (err) => err.code === 'PARAMETER_SET');
});

test('a swapped parameter set is caught by the length check', () => {
  const { ek } = keyGen('ML-KEM-512', randomBytes);
  assert.throws(() => encaps('ML-KEM-768', ek, randomBytes), (err) => err.code === 'ENCAPS_KEY');
});
