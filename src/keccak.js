/**
 * Keccak-f[1600] and the four sponge functions FIPS 203 uses:
 * SHA3-256 (H), SHA3-512 (G), SHAKE256 (J and the PRF), SHAKE128 (the XOF).
 *
 * JS bitwise operators work on 32 bits, so every 64-bit lane is kept as two
 * 32-bit halves. That is the only reason this file looks busier than the
 * permutation actually is.
 */

const ROUND_CONSTANTS = new Uint32Array([
  0x00000001, 0x00000000, 0x00008082, 0x00000000, 0x0000808a, 0x80000000, 0x80008000, 0x80000000,
  0x0000808b, 0x00000000, 0x80000001, 0x00000000, 0x80008081, 0x80000000, 0x00008009, 0x80000000,
  0x0000008a, 0x00000000, 0x00000088, 0x00000000, 0x80008009, 0x00000000, 0x8000000a, 0x00000000,
  0x8000808b, 0x00000000, 0x0000008b, 0x80000000, 0x00008089, 0x80000000, 0x00008003, 0x80000000,
  0x00008002, 0x80000000, 0x00000080, 0x80000000, 0x0000800a, 0x00000000, 0x8000000a, 0x80000000,
  0x80008081, 0x80000000, 0x00008080, 0x80000000, 0x80000001, 0x00000000, 0x80008008, 0x80000000,
]);

// Rotation offsets and the lane walk for the rho and pi steps.
const RHO = [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44];
const PI = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1];

const RATE_SHA3_256 = 136;
const RATE_SHA3_512 = 72;
const RATE_SHAKE128 = 168;
const RATE_SHAKE256 = 136;
const DOMAIN_SHA3 = 0x06;
const DOMAIN_SHAKE = 0x1f;

function keccakF(lo, hi) {
  const cLo = new Uint32Array(5);
  const cHi = new Uint32Array(5);

  for (let round = 0; round < 24; round++) {
    // theta
    for (let i = 0; i < 5; i++) {
      cLo[i] = lo[i] ^ lo[i + 5] ^ lo[i + 10] ^ lo[i + 15] ^ lo[i + 20];
      cHi[i] = hi[i] ^ hi[i + 5] ^ hi[i + 10] ^ hi[i + 15] ^ hi[i + 20];
    }
    for (let i = 0; i < 5; i++) {
      const pLo = cLo[(i + 4) % 5];
      const pHi = cHi[(i + 4) % 5];
      const nLo = cLo[(i + 1) % 5];
      const nHi = cHi[(i + 1) % 5];
      const dLo = pLo ^ ((nLo << 1) | (nHi >>> 31));
      const dHi = pHi ^ ((nHi << 1) | (nLo >>> 31));
      for (let j = 0; j < 25; j += 5) {
        lo[j + i] ^= dLo;
        hi[j + i] ^= dHi;
      }
    }

    // rho and pi together: walk the 24 lanes, each rotated by its own amount
    let tLo = lo[1];
    let tHi = hi[1];
    for (let i = 0; i < 24; i++) {
      const lane = PI[i];
      const r = RHO[i];
      const keepLo = lo[lane];
      const keepHi = hi[lane];
      if (r < 32) {
        lo[lane] = (tLo << r) | (tHi >>> (32 - r));
        hi[lane] = (tHi << r) | (tLo >>> (32 - r));
      } else {
        const s = r - 32;
        lo[lane] = (tHi << s) | (tLo >>> (32 - s));
        hi[lane] = (tLo << s) | (tHi >>> (32 - s));
      }
      tLo = keepLo;
      tHi = keepHi;
    }

    // chi
    for (let j = 0; j < 25; j += 5) {
      for (let i = 0; i < 5; i++) {
        cLo[i] = lo[j + i];
        cHi[i] = hi[j + i];
      }
      for (let i = 0; i < 5; i++) {
        lo[j + i] ^= ~cLo[(i + 1) % 5] & cLo[(i + 2) % 5];
        hi[j + i] ^= ~cHi[(i + 1) % 5] & cHi[(i + 2) % 5];
      }
    }

    // iota
    lo[0] ^= ROUND_CONSTANTS[round * 2];
    hi[0] ^= ROUND_CONSTANTS[round * 2 + 1];
  }
}

/**
 * A sponge with absorb/squeeze kept separate, because SampleNTT pulls three
 * bytes at a time and has to continue from where it left off.
 */
export class Sponge {
  constructor(rate, domain) {
    this.rate = rate;
    this.domain = domain;
    this.lo = new Uint32Array(25);
    this.hi = new Uint32Array(25);
    this.pos = 0;
    this.squeezing = false;
  }

  absorb(bytes) {
    if (this.squeezing) throw new Error('absorb after squeeze');
    for (let i = 0; i < bytes.length; i++) {
      this._xorByte(this.pos, bytes[i]);
      this.pos++;
      if (this.pos === this.rate) {
        keccakF(this.lo, this.hi);
        this.pos = 0;
      }
    }
    return this;
  }

  squeeze(length) {
    if (!this.squeezing) {
      this._xorByte(this.pos, this.domain);
      this._xorByte(this.rate - 1, 0x80);
      keccakF(this.lo, this.hi);
      this.pos = 0;
      this.squeezing = true;
    }
    const out = new Uint8Array(length);
    for (let i = 0; i < length; i++) {
      if (this.pos === this.rate) {
        keccakF(this.lo, this.hi);
        this.pos = 0;
      }
      out[i] = this._getByte(this.pos);
      this.pos++;
    }
    return out;
  }

  _xorByte(offset, value) {
    const lane = offset >>> 3;
    const within = offset & 7;
    if (within < 4) this.lo[lane] ^= value << (8 * within);
    else this.hi[lane] ^= value << (8 * (within - 4));
  }

  _getByte(offset) {
    const lane = offset >>> 3;
    const within = offset & 7;
    return within < 4 ? (this.lo[lane] >>> (8 * within)) & 0xff : (this.hi[lane] >>> (8 * (within - 4))) & 0xff;
  }
}

export function sha3_256(input) {
  return new Sponge(RATE_SHA3_256, DOMAIN_SHA3).absorb(input).squeeze(32);
}

export function sha3_512(input) {
  return new Sponge(RATE_SHA3_512, DOMAIN_SHA3).absorb(input).squeeze(64);
}

export function shake256(input, length) {
  return new Sponge(RATE_SHAKE256, DOMAIN_SHAKE).absorb(input).squeeze(length);
}

export function shake128(input, length) {
  return new Sponge(RATE_SHAKE128, DOMAIN_SHAKE).absorb(input).squeeze(length);
}

export function shake128Stream(input) {
  return new Sponge(RATE_SHAKE128, DOMAIN_SHAKE).absorb(input);
}

export function shake256Stream(input) {
  return new Sponge(RATE_SHAKE256, DOMAIN_SHAKE).absorb(input);
}
