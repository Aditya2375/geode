/**
 * The attack side of the story.
 *
 * ML-KEM's security rests on the hardness of finding a short vector in a
 * lattice whose dimension is the number of secret coefficients: 1024 at
 * ML-KEM-1024. This module builds those lattices for small instances, runs the
 * classic reduction (LLL) against them, and reports honestly how far it gets.
 * It is the measuring instrument for the claim, not a break.
 */

/** Deterministic xorshift128+ so every visitor sees the same instance. */
export function makeRng(seed) {
  let a = seed >>> 0 || 1;
  let b = 0x9e3779b9;
  let c = 0x243f6a88;
  let d = 0xb7e15162;
  return function next() {
    const t = a ^ (a << 11);
    a = b;
    b = c;
    c = d;
    d = (d ^ (d >>> 19)) ^ (t ^ (t >>> 8));
    return (d >>> 0) / 4294967296;
  };
}

const dot = (u, v) => {
  let s = 0;
  for (let i = 0; i < u.length; i++) s += u[i] * v[i];
  return s;
};

const norm = (v) => Math.sqrt(dot(v, v));

/**
 * Gram-Schmidt with one round of re-orthogonalisation. The extra pass costs
 * little and keeps the floating-point coefficients usable at these sizes.
 */
function gramSchmidt(basis) {
  const n = basis.length;
  const dim = basis[0].length;
  const ortho = [];
  const mu = Array.from({ length: n }, () => new Array(n).fill(0));
  for (let i = 0; i < n; i++) {
    const v = basis[i].slice();
    for (let j = 0; j < i; j++) {
      const denom = dot(ortho[j], ortho[j]);
      if (denom === 0) continue;
      const c = dot(basis[i], ortho[j]) / denom;
      mu[i][j] = c;
      for (let t = 0; t < dim; t++) v[t] -= c * ortho[j][t];
    }
    // Second pass over what is left, to clean up the rounding the first pass left behind.
    for (let j = 0; j < i; j++) {
      const denom = dot(ortho[j], ortho[j]);
      if (denom === 0) continue;
      const c = dot(v, ortho[j]) / denom;
      for (let t = 0; t < dim; t++) v[t] -= c * ortho[j][t];
    }
    ortho.push(v);
  }
  return { ortho, mu };
}

/**
 * LLL, with the Gram-Schmidt data kept up to date row by row instead of being
 * rebuilt from scratch. Rows below the working index are always valid; rows
 * above it are recomputed the first time the walk reaches them.
 */
export function lll(basis, { delta = 0.75, maxSwaps = 100000 } = {}) {
  const B = basis.map((row) => row.slice());
  const n = B.length;
  const dim = B[0].length;
  const ortho = new Array(n).fill(null);
  const mu = Array.from({ length: n }, () => new Array(n).fill(0));
  let valid = 0;

  const computeRow = (i) => {
    const v = B[i].slice();
    for (let j = 0; j < i; j++) {
      const denom = dot(ortho[j], ortho[j]);
      const c = denom === 0 ? 0 : dot(B[i], ortho[j]) / denom;
      mu[i][j] = c;
      for (let t = 0; t < dim; t++) v[t] -= c * ortho[j][t];
    }
    for (let j = 0; j < i; j++) {
      const denom = dot(ortho[j], ortho[j]);
      if (denom === 0) continue;
      const c = dot(v, ortho[j]) / denom;
      for (let t = 0; t < dim; t++) v[t] -= c * ortho[j][t];
    }
    ortho[i] = v;
  };

  const ensure = (i) => {
    if (i >= valid) {
      for (let t = valid; t <= i; t++) computeRow(t);
      valid = i + 1;
    }
  };

  ensure(0);
  let k = 1;
  let swaps = 0;
  while (k < n) {
    ensure(k);
    for (let j = k - 1; j >= 0; j--) {
      const round = Math.round(mu[k][j]);
      if (round !== 0) {
        for (let t = 0; t < dim; t++) B[k][t] -= round * B[j][t];
        valid = k;
        ensure(k);
      }
    }
    const left = dot(ortho[k], ortho[k]);
    const right = (delta - mu[k][k - 1] * mu[k][k - 1]) * dot(ortho[k - 1], ortho[k - 1]);
    if (left >= right) {
      k++;
    } else {
      const tmp = B[k];
      B[k] = B[k - 1];
      B[k - 1] = tmp;
      valid = Math.min(valid, k - 1);
      k = Math.max(k - 1, 1);
      swaps++;
      if (swaps > maxSwaps) throw new Error('LLL did not converge');
    }
  }
  return { basis: B, swaps };
}

/** An LWE instance: b = A s + e (mod q), with small s and e. */
export function lweInstance({ n, m = n + 8, q = 97, sigma = 1, seed = 1 }) {
  const rnd = makeRng(seed);
  const centered = (width) => Math.floor(rnd() * (2 * width + 1)) - width;
  const A = Array.from({ length: m }, () => Array.from({ length: n }, () => Math.floor(rnd() * q)));
  const s = Array.from({ length: n }, () => centered(sigma));
  const e = Array.from({ length: m }, () => centered(sigma));
  const b = A.map((row, i) => {
    let acc = 0;
    for (let j = 0; j < n; j++) acc += row[j] * s[j];
    return (((acc + e[i]) % q) + q) % q;
  });
  return { A, s, e, b, n, m, q, sigma };
}

/**
 * Kannan embedding. One row per sample holding q*I, one row per secret
 * coordinate, and a final row carrying b with a 1 in the last slot, so that
 * the combination (-s, 1) lands on (e, s, 1), a short vector.
 */
export function embeddingBasis(instance) {
  const { A, b, n, m, q } = instance;
  const dim = m + n + 1;
  const rows = [];
  for (let i = 0; i < m; i++) {
    const row = new Array(dim).fill(0);
    row[i] = q;
    rows.push(row);
  }
  for (let j = 0; j < n; j++) {
    const row = new Array(dim).fill(0);
    for (let i = 0; i < m; i++) row[i] = A[i][j];
    row[m + j] = 1;
    rows.push(row);
  }
  const last = new Array(dim).fill(0);
  for (let i = 0; i < m; i++) last[i] = b[i];
  last[dim - 1] = 1;
  rows.push(last);
  return rows;
}

/**
 * Runs LLL on the embedding and looks for a row whose last coordinate is +-1.
 * That row carries a candidate secret in the middle block.
 */
export function attackLwe(instance, options = {}) {
  const started = Date.now();
  const basis = embeddingBasis(instance);
  let reduced;
  try {
    reduced = lll(basis, options);
  } catch (err) {
    return { ok: false, reason: err.message, ms: Date.now() - started, swaps: null, secret: instance.s };
  }
  const { m, n, q } = instance;
  for (const row of reduced.basis) {
    if (Math.abs(row[m + n]) !== 1) continue;
    // The short vector is (e, -s, 1); flip the sign of the last coordinate
    // back onto the middle block to read the secret.
    const sign = row[m + n];
    const candidate = row.slice(m, m + n).map((v) => (((-sign * v) % q) + q) % q);
    const normalized = candidate.map((v) => (v > q / 2 ? v - q : v));
    const matches = normalized.every((v, i) => v === instance.s[i]);
    if (matches) {
      return { ok: true, ms: Date.now() - started, swaps: reduced.swaps, secret: instance.s, recovered: normalized };
    }
  }
  const shortest = Math.min(...reduced.basis.map(norm));
  return { ok: false, reason: 'no row carried the secret', ms: Date.now() - started, swaps: reduced.swaps, shortest, secret: instance.s };
}

/**
 * The sweep the lab plots: run the same attack at increasing dimension and
 * record where it stops working. Everything here is measured, not modelled.
 */
export function attackSweep({ dims = [8, 12, 16, 20, 24, 28, 32], q = 97, sigma = 1, seed = 7 } = {}) {
  return dims.map((n) => {
    const instance = lweInstance({ n, m: n + 8, q, sigma, seed: seed + n });
    const result = attackLwe(instance);
    return {
      n,
      latticeDimension: 2 * n + 9,
      ok: result.ok,
      ms: result.ms,
      swaps: result.swaps,
      shortest: result.shortest ?? null,
    };
  });
}

/** The 2D picture: a basis, its reduction, and the points it generates. */
export function latticePlane({ basis = [[31, 7], [11, 19]], seed = 3, radius = 4 } = {}) {
  const rnd = makeRng(seed);
  const b1 = basis[0];
  const b2 = basis[1];
  const points = [];
  for (let i = -radius; i <= radius; i++) {
    for (let j = -radius; j <= radius; j++) {
      points.push([i * b1[0] + j * b2[0], i * b1[1] + j * b2[1]]);
    }
  }
  const { basis: reduced } = lll([b1.slice(), b2.slice()]);
  return { basis: [b1, b2], reduced, points, seed: Math.floor(rnd() * 1000) };
}

export { dot, norm, gramSchmidt };
