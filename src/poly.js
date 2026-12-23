/**
 * Polynomial arithmetic in R_q = Z_q[X]/(X^256 + 1), q = 3329.
 *
 * Coefficients are kept as plain integers in [0, q). JS numbers hold them
 * exactly, and every product is reduced immediately, so nothing here needs
 * BigInt or modular-exponentiation tricks.
 */

import { shake128Stream, shake256 } from './keccak.js';

export const N = 256;
export const Q = 3329;
export const Q_HALF = 1664;

/**
 * zeta^BitRev7(i) mod q for i = 0..127, straight from FIPS 203 Appendix A.
 * Index 0 is never read by the transform, it is kept so the table matches the
 * standard line for line.
 */
export const ZETAS = new Int32Array([
  1, 1729, 2580, 3289, 2642, 630, 1897, 848, 1062, 1919, 193, 797, 2786, 3260, 569, 1746,
  296, 2447, 1339, 1476, 3046, 56, 2240, 1333, 1426, 2094, 535, 2882, 2393, 2879, 1974, 821,
  289, 331, 3253, 1756, 1197, 2304, 2277, 2055, 650, 1977, 2513, 632, 2865, 33, 1320, 1915,
  2319, 1435, 807, 452, 1438, 2868, 1534, 2402, 2647, 2617, 1481, 648, 2474, 3110, 1227, 910,
  17, 2761, 583, 2649, 1637, 723, 2288, 1100, 1409, 2662, 3281, 233, 756, 2156, 3015, 3050,
  1703, 1651, 2789, 1789, 1847, 952, 1461, 2687, 939, 2308, 2437, 2388, 733, 2337, 268, 641,
  1584, 2298, 2037, 3220, 375, 2549, 2090, 1645, 1063, 319, 2773, 757, 2099, 561, 2466, 2594,
  2804, 1092, 403, 1026, 1143, 2150, 2775, 886, 1722, 1212, 1874, 1029, 2110, 2935, 885, 2154,
]);

/**
 * The multiplication constants: zeta^(2*BitRev7(i)+1). Since ZETAS[i] is
 * zeta^BitRev7(i), squaring it and multiplying by zeta = 17 gives exactly the
 * value Appendix A tabulates, without a 128-entry literal to mistype.
 */
export const GAMMAS = (() => {
  const out = new Int32Array(128);
  for (let i = 0; i < 128; i++) out[i] = (((ZETAS[i] * ZETAS[i]) % Q) * 17) % Q;
  return out;
})();

const bitRev7 = (i) => {
  let r = 0;
  for (let b = 0; b < 7; b++) r |= ((i >> b) & 1) << (6 - b);
  return r;
};

/** Algorithm 9. Returns a new array; the input is left alone. */
export function ntt(f) {
  const a = Int32Array.from(f);
  let i = 1;
  for (let len = 128; len >= 2; len >>= 1) {
    for (let start = 0; start < N; start += 2 * len) {
      const zeta = ZETAS[i++];
      for (let j = start; j < start + len; j++) {
        const t = (zeta * a[j + len]) % Q;
        a[j + len] = a[j] - t < 0 ? a[j] - t + Q : a[j] - t;
        a[j] = a[j] + t >= Q ? a[j] + t - Q : a[j] + t;
      }
    }
  }
  return a;
}

/** Algorithm 10, including the final multiply by 128^-1 = 3303. */
export function nttInv(f) {
  const a = Int32Array.from(f);
  let i = 127;
  for (let len = 2; len <= 128; len <<= 1) {
    for (let start = 0; start < N; start += 2 * len) {
      const zeta = ZETAS[i--];
      for (let j = start; j < start + len; j++) {
        const t = a[j];
        const sum = t + a[j + len];
        a[j] = sum >= Q ? sum - Q : sum;
        const diff = a[j + len] - t;
        a[j + len] = (zeta * (diff < 0 ? diff + Q : diff)) % Q;
      }
    }
  }
  for (let j = 0; j < N; j++) a[j] = (a[j] * 3303) % Q;
  return a;
}

/** Algorithm 12. */
export function baseCaseMultiply(a0, a1, b0, b1, gamma) {
  const c0 = (a0 * b0 + ((a1 * b1) % Q) * gamma) % Q;
  const c1 = (a0 * b1 + a1 * b0) % Q;
  return [c0, c1];
}

/** Algorithm 11. */
export function multiplyNtts(f, g) {
  const h = new Int32Array(N);
  for (let i = 0; i < 128; i++) {
    const gamma = GAMMAS[i];
    const a0 = f[2 * i];
    const a1 = f[2 * i + 1];
    const b0 = g[2 * i];
    const b1 = g[2 * i + 1];
    h[2 * i] = (a0 * b0 + ((a1 * b1) % Q) * gamma) % Q;
    h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q;
  }
  return h;
}

export function add(a, b) {
  const out = new Int32Array(N);
  for (let i = 0; i < N; i++) {
    const s = a[i] + b[i];
    out[i] = s >= Q ? s - Q : s;
  }
  return out;
}

export function sub(a, b) {
  const out = new Int32Array(N);
  for (let i = 0; i < N; i++) {
    const d = a[i] - b[i];
    out[i] = d < 0 ? d + Q : d;
  }
  return out;
}

/** Compress_d(x) = round(2^d / q * x) mod 2^d, in integers only. */
export function compress(d, x) {
  return (((x << d) + (Q >> 1)) / Q | 0) & ((1 << d) - 1);
}

/** Decompress_d(y) = round(q / 2^d * y). */
export function decompress(d, y) {
  return (((y * Q) + (1 << (d - 1))) >> d) % Q;
}

/** Algorithm 5: 256 d-bit integers to 32d bytes, little-endian bit order. */
export function byteEncode(d, f) {
  const out = new Uint8Array(32 * d);
  let acc = 0;
  let bits = 0;
  let o = 0;
  for (let i = 0; i < N; i++) {
    acc |= f[i] << bits;
    bits += d;
    while (bits >= 8) {
      out[o++] = acc & 0xff;
      acc >>>= 8;
      bits -= 8;
    }
  }
  return out;
}

/** Algorithm 6. For d = 12 the result is reduced mod q, as the standard says. */
export function byteDecode(d, bytes) {
  const out = new Int32Array(N);
  const mask = (1 << d) - 1;
  const modulus = d === 12 ? Q : 1 << d;
  let acc = 0;
  let bits = 0;
  let o = 0;
  for (let i = 0; i < N; i++) {
    while (bits < d) {
      acc |= bytes[o++] << bits;
      bits += 8;
    }
    out[i] = (acc & mask) % modulus;
    acc >>>= d;
    bits -= d;
  }
  return out;
}

/** Algorithm 7. The seed arrives with the two index bytes already appended. */
export function sampleNTT(seed34) {
  const xof = shake128Stream(seed34);
  const a = new Int32Array(N);
  let j = 0;
  while (j < N) {
    const c = xof.squeeze(3);
    const d1 = c[0] + 256 * (c[1] & 0x0f);
    const d2 = (c[1] >> 4) + 16 * c[2];
    if (d1 < Q) a[j++] = d1;
    if (d2 < Q && j < N) a[j++] = d2;
  }
  return a;
}

/** Algorithm 8. Input is 64*eta bytes of PRF output. */
export function samplePolyCBD(eta, bytes) {
  const f = new Int32Array(N);
  for (let i = 0; i < N; i++) {
    let x = 0;
    let y = 0;
    const base = 2 * i * eta;
    for (let j = 0; j < eta; j++) {
      const bitX = base + j;
      x += (bytes[bitX >> 3] >> (bitX & 7)) & 1;
      const bitY = base + eta + j;
      y += (bytes[bitY >> 3] >> (bitY & 7)) & 1;
    }
    const v = x - y;
    f[i] = v < 0 ? v + Q : v;
  }
  return f;
}

/** PRF_eta(seed, nonce) = SHAKE256(seed || nonce, 64 * eta). */
export function prf(eta, seed, nonce) {
  const input = new Uint8Array(seed.length + 1);
  input.set(seed, 0);
  input[seed.length] = nonce;
  return shake256(input, 64 * eta);
}

/** seed || j || i, the 34-byte input to SampleNTT. */
export function seedWithIndices(seed, j, i) {
  const out = new Uint8Array(seed.length + 2);
  out.set(seed, 0);
  out[seed.length] = j;
  out[seed.length + 1] = i;
  return out;
}

export function zeroPoly() {
  return new Int32Array(N);
}

export function polyFrom(values) {
  const out = new Int32Array(N);
  for (let i = 0; i < values.length && i < N; i++) out[i] = ((values[i] % Q) + Q) % Q;
  return out;
}

export { bitRev7 };
