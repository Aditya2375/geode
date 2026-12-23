/**
 * ML-KEM (FIPS 203): key generation, encapsulation, decapsulation, and the
 * input checks §7 requires before either operation runs.
 *
 * The three parameter sets differ only in k, the noise widths and the
 * ciphertext compression widths. At ML-KEM-1024, k = 4 and each ring element
 * has 256 coefficients, which is where the "1024-dimensional lattice" comes
 * from: the secret is four polynomials, 1024 integers in total.
 */

import { sha3_256, sha3_512, shake256 } from './keccak.js';
import * as kpke from './kpke.js';
import { byteDecode, byteEncode } from './poly.js';

export const PARAMS = {
  'ML-KEM-512': { k: 2, eta1: 3, eta2: 2, du: 10, dv: 4, ekBytes: 800, dkBytes: 1632, ctBytes: 768 },
  'ML-KEM-768': { k: 3, eta1: 2, eta2: 2, du: 10, dv: 4, ekBytes: 1184, dkBytes: 2400, ctBytes: 1088 },
  'ML-KEM-1024': { k: 4, eta1: 2, eta2: 2, du: 11, dv: 5, ekBytes: 1568, dkBytes: 3168, ctBytes: 1568 },
};

export const PARAM_SETS = Object.keys(PARAMS);

export class MlKemError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'MlKemError';
    this.code = code;
  }
}

function paramsFor(name) {
  const p = PARAMS[name];
  if (!p) throw new MlKemError('PARAMETER_SET', `unknown parameter set: ${name}`);
  return p;
}

export function hashH(bytes) {
  return sha3_256(bytes);
}

export function hashG(bytes) {
  return sha3_512(bytes);
}

export function hashJ(bytes) {
  return shake256(bytes, 32);
}

function concat(...parts) {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

/**
 * §7.2: an encapsulation key is well formed only if it has the right length
 * and every 12-bit coefficient decodes back to itself, which is how a key with
 * coefficients outside [0, q-1] gets caught.
 */
export function checkEncapsulationKey(ek, paramsOrName) {
  const params = typeof paramsOrName === 'string' ? paramsFor(paramsOrName) : paramsOrName;
  if (!(ek instanceof Uint8Array) || ek.length !== params.ekBytes) return false;
  const body = ek.subarray(0, 384 * params.k);
  for (let i = 0; i < params.k; i++) {
    const chunk = body.subarray(i * 384, (i + 1) * 384);
    const reencoded = byteEncode(12, byteDecode(12, chunk));
    for (let j = 0; j < 384; j++) if (chunk[j] !== reencoded[j]) return false;
  }
  return true;
}

/** §7.3: length checks on both inputs plus the stored hash of the public key. */
export function checkDecapsulationKey(dk, paramsOrName, ciphertext) {
  const params = typeof paramsOrName === 'string' ? paramsFor(paramsOrName) : paramsOrName;
  if (!(dk instanceof Uint8Array) || dk.length !== params.dkBytes) return false;
  if (ciphertext !== undefined && (!(ciphertext instanceof Uint8Array) || ciphertext.length !== params.ctBytes)) return false;
  const embeddedEk = dk.subarray(384 * params.k, 768 * params.k + 32);
  const storedHash = dk.subarray(768 * params.k + 32, 768 * params.k + 64);
  const actual = hashH(embeddedEk);
  for (let i = 0; i < 32; i++) if (actual[i] !== storedHash[i]) return false;
  return true;
}

/** Algorithm 16. Deterministic in (d, z); this is the CAVP entry point. */
export function keyGenInternal(name, d, z) {
  const params = paramsFor(name);
  const { ek, dk: dkPke } = kpke.keyGen(params, d);
  const dk = concat(dkPke, ek, hashH(ek), z);
  return { ek, dk };
}

/** Algorithm 17. Deterministic in (ek, m). */
export function encapsInternal(name, ek, m) {
  const params = paramsFor(name);
  const kr = hashG(concat(m, hashH(ek)));
  const K = kr.subarray(0, 32);
  const r = kr.subarray(32, 64);
  const c = kpke.encrypt(params, ek, m, r);
  return { K: Uint8Array.from(K), c };
}

/**
 * Algorithm 18. The re-encryption step is the whole trick: if the ciphertext
 * does not come back byte for byte, the shared secret is replaced by J(z || c)
 * instead of failing loudly, so an attacker learns nothing from the failure.
 */
export function decapsInternal(name, dk, c) {
  const params = paramsFor(name);
  const { k } = params;
  const dkPke = dk.subarray(0, 384 * k);
  const ekPke = dk.subarray(384 * k, 768 * k + 32);
  const h = dk.subarray(768 * k + 32, 768 * k + 64);
  const z = dk.subarray(768 * k + 64, 768 * k + 96);

  const mPrime = kpke.decrypt(params, dkPke, c);
  const kr = hashG(concat(mPrime, h));
  const K = kr.subarray(0, 32);
  const r = kr.subarray(32, 64);
  const cPrime = kpke.encrypt(params, ekPke, mPrime, r);

  let equal = cPrime.length === c.length;
  if (equal) {
    let diff = 0;
    for (let i = 0; i < c.length; i++) diff |= cPrime[i] ^ c[i];
    equal = diff === 0;
  }
  return equal ? Uint8Array.from(K) : hashJ(concat(z, c));
}

/** Algorithm 19. */
export function keyGen(name, randomBytes) {
  const d = randomBytes(32);
  const z = randomBytes(32);
  if (!d || !z || d.length !== 32 || z.length !== 32) {
    throw new MlKemError('RANDOMNESS', 'random number generation failed');
  }
  const { ek, dk } = keyGenInternal(name, d, z);
  return { ek, dk, seed: { d: Uint8Array.from(d), z: Uint8Array.from(z) } };
}

/** Algorithm 20. */
export function encaps(name, ek, randomBytes) {
  if (!checkEncapsulationKey(ek, name)) {
    throw new MlKemError('ENCAPS_KEY', 'encapsulation key failed its input check');
  }
  const m = randomBytes(32);
  if (!m || m.length !== 32) throw new MlKemError('RANDOMNESS', 'random number generation failed');
  const { K, c } = encapsInternal(name, ek, m);
  return { K, c };
}

/** Algorithm 21. */
export function decaps(name, dk, c) {
  const params = paramsFor(name);
  if (!(c instanceof Uint8Array) || c.length !== params.ctBytes) {
    throw new MlKemError('CIPHERTEXT', 'ciphertext has the wrong length for this parameter set');
  }
  if (!checkDecapsulationKey(dk, params, c)) {
    throw new MlKemError('DECAPS_KEY', 'decapsulation key failed its input check');
  }
  return decapsInternal(name, dk, c);
}
