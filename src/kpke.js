/**
 * K-PKE, the public-key encryption scheme ML-KEM is built on (FIPS 203 §5).
 *
 * This is not a standalone encryption scheme and must never be used as one:
 * it is deterministic given its randomness input, has no integrity on its own,
 * and the standard only approves it as a subroutine of ML-KEM.
 */

import { sha3_512 } from './keccak.js';
import {
  N,
  Q,
  add,
  byteDecode,
  byteEncode,
  compress,
  decompress,
  multiplyNtts,
  ntt,
  nttInv,
  prf,
  sampleNTT,
  samplePolyCBD,
  seedWithIndices,
  sub,
} from './poly.js';

function encodeVec(polys, d) {
  const out = new Uint8Array(polys.length * 32 * d);
  polys.forEach((p, i) => out.set(byteEncode(d, p), i * 32 * d));
  return out;
}

function decodeVec(bytes, d, k) {
  const polys = [];
  for (let i = 0; i < k; i++) polys.push(byteDecode(d, bytes.subarray(i * 32 * d, (i + 1) * 32 * d)));
  return polys;
}

function compressPoly(d, p) {
  const out = new Int32Array(N);
  for (let i = 0; i < N; i++) out[i] = compress(d, p[i]);
  return out;
}

function decompressPoly(d, p) {
  const out = new Int32Array(N);
  for (let i = 0; i < N; i++) out[i] = decompress(d, p[i]);
  return out;
}

/**
 * The k x k matrix A-hat, expanded from the public seed. In key generation the
 * entry at (i, j) is SampleNTT(rho || j || i); encryption needs the transpose,
 * which is why the two index bytes swap rather than the loops.
 */
function expandMatrix(rho, k, transpose) {
  const matrix = [];
  for (let i = 0; i < k; i++) {
    const row = [];
    for (let j = 0; j < k; j++) {
      row.push(sampleNTT(seedWithIndices(rho, transpose ? i : j, transpose ? j : i)));
    }
    matrix.push(row);
  }
  return matrix;
}

/** Algorithm 13. */
export function keyGen(params, d) {
  const { k, eta1 } = params;

  const seed = new Uint8Array(33);
  seed.set(d, 0);
  seed[32] = k;
  const expanded = sha3_512(seed);
  const rho = expanded.subarray(0, 32);
  const sigma = expanded.subarray(32, 64);

  const matrix = expandMatrix(rho, k, false);

  let nonce = 0;
  const s = [];
  const e = [];
  for (let i = 0; i < k; i++) s.push(samplePolyCBD(eta1, prf(eta1, sigma, nonce++)));
  for (let i = 0; i < k; i++) e.push(samplePolyCBD(eta1, prf(eta1, sigma, nonce++)));

  const sHat = s.map(ntt);
  const eHat = e.map(ntt);

  const tHat = [];
  for (let i = 0; i < k; i++) {
    let acc = eHat[i];
    for (let j = 0; j < k; j++) acc = add(acc, multiplyNtts(matrix[i][j], sHat[j]));
    tHat.push(acc);
  }

  const ek = new Uint8Array(384 * k + 32);
  ek.set(encodeVec(tHat, 12), 0);
  ek.set(rho, 384 * k);

  const dk = encodeVec(sHat, 12);
  return { ek, dk };
}

/** Algorithm 14. */
export function encrypt(params, ek, m, r) {
  const { k, eta1, eta2, du, dv } = params;

  const tHat = decodeVec(ek.subarray(0, 384 * k), 12, k);
  const rho = ek.subarray(384 * k, 384 * k + 32);
  const matrixT = expandMatrix(rho, k, true);

  let nonce = 0;
  const y = [];
  const e1 = [];
  for (let i = 0; i < k; i++) y.push(samplePolyCBD(eta1, prf(eta1, r, nonce++)));
  for (let i = 0; i < k; i++) e1.push(samplePolyCBD(eta2, prf(eta2, r, nonce++)));
  const e2 = samplePolyCBD(eta2, prf(eta2, r, nonce++));

  const yHat = y.map(ntt);

  const u = [];
  for (let i = 0; i < k; i++) {
    let acc = null;
    for (let j = 0; j < k; j++) {
      const term = multiplyNtts(matrixT[i][j], yHat[j]);
      acc = acc === null ? term : add(acc, term);
    }
    u.push(add(nttInv(acc), e1[i]));
  }

  const mu = decompressPoly(1, byteDecode(1, m));

  let v = null;
  for (let i = 0; i < k; i++) {
    const term = multiplyNtts(tHat[i], yHat[i]);
    v = v === null ? term : add(v, term);
  }
  v = add(add(nttInv(v), e2), mu);

  const c1 = encodeVec(u.map((p) => compressPoly(du, p)), du);
  const c2 = byteEncode(dv, compressPoly(dv, v));

  const c = new Uint8Array(c1.length + c2.length);
  c.set(c1, 0);
  c.set(c2, c1.length);
  return c;
}

/** Algorithm 15. */
export function decrypt(params, dkPke, c) {
  const { k, du, dv } = params;

  const c1 = c.subarray(0, 32 * du * k);
  const c2 = c.subarray(32 * du * k, 32 * (du * k + dv));

  const u = decodeVec(c1, du, k).map((p) => decompressPoly(du, p));
  const v = decompressPoly(dv, byteDecode(dv, c2));
  const sHat = decodeVec(dkPke, 12, k);

  let acc = null;
  for (let i = 0; i < k; i++) {
    const term = multiplyNtts(sHat[i], ntt(u[i]));
    acc = acc === null ? term : add(acc, term);
  }
  const w = sub(v, nttInv(acc));
  return byteEncode(1, compressPoly(1, w));
}

export { Q };
