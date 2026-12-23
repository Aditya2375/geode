#!/usr/bin/env node
/**
 * Command line front end.
 *
 *   geode keygen   [--param ML-KEM-1024] [--out DIR] [--with-seed]
 *   geode encaps   --ek FILE [--param ...] [--out DIR]
 *   geode decaps   --dk FILE --ct FILE [--param ...]
 *   geode kat      [--quiet]
 *   geode bench    [--iterations N]
 *   geode attack   [--n 20]
 *   geode selftest
 */

import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { PARAM_SETS, decaps, encaps, keyGen } from '../src/mlkem.js';
import { randomBytes } from '../src/random.js';
import { attackSweep } from '../src/lattice.js';

const args = process.argv.slice(2);
const command = args[0];

function option(name, fallback) {
  const i = args.indexOf(`--${name}`);
  return i === -1 ? fallback : args[i + 1];
}

const hex = (bytes) => Buffer.from(bytes).toString('hex');
const param = option('param', 'ML-KEM-1024');

function checkParam() {
  if (!PARAM_SETS.includes(param)) {
    console.error(`unknown parameter set ${param}; pick one of ${PARAM_SETS.join(', ')}`);
    process.exit(2);
  }
}

function read(path) {
  try {
    return new Uint8Array(readFileSync(path));
  } catch {
    console.error(`cannot read ${path}`);
    process.exit(2);
  }
}

function write(dir, name, bytes) {
  mkdirSync(dir, { recursive: true });
  const path = join(dir, name);
  writeFileSync(path, bytes);
  return path;
}

function keygen() {
  checkParam();
  const { ek, dk, seed } = keyGen(param, randomBytes);
  const out = option('out');
  if (out) {
    console.log(write(out, 'ek.bin', ek));
    console.log(write(out, 'dk.bin', dk));
    // The seed regenerates the private key, so it is only written when asked for.
    if (args.includes('--with-seed')) console.log(write(out, 'seed.bin', new Uint8Array([...seed.d, ...seed.z])));
    console.error(`${param}: ek ${ek.length} bytes, dk ${dk.length} bytes`);
  } else {
    console.log(JSON.stringify({ parameterSet: param, ek: hex(ek), dk: hex(dk) }));
  }
}

function encapsulate() {
  checkParam();
  const ekPath = option('ek');
  if (!ekPath) {
    console.error('encaps needs --ek FILE');
    process.exit(2);
  }
  const ek = read(ekPath);
  const { K, c } = encaps(param, ek, randomBytes);
  const out = option('out');
  if (out) {
    console.log(write(out, 'ct.bin', c));
    console.log(write(out, 'key.bin', K));
    console.error(`${param}: ciphertext ${c.length} bytes, shared key ${K.length} bytes`);
  } else {
    console.log(JSON.stringify({ parameterSet: param, ciphertext: hex(c), sharedKey: hex(K) }));
  }
}

function decapsulate() {
  checkParam();
  const dkPath = option('dk');
  const ctPath = option('ct');
  if (!dkPath || !ctPath) {
    console.error('decaps needs --dk FILE and --ct FILE');
    process.exit(2);
  }
  const K = decaps(param, read(dkPath), read(ctPath));
  console.log(hex(K));
}

function bench() {
  const iterations = Number(option('iterations', 200));
  const rows = [];
  for (const name of PARAM_SETS) {
    const warm = 10;
    for (let i = 0; i < warm; i++) {
      const { ek, dk } = keyGen(name, randomBytes);
      const { K, c } = encaps(name, ek, randomBytes);
      decaps(name, dk, c);
      void K;
    }
    const timed = (fn) => {
      const start = process.hrtime.bigint();
      for (let i = 0; i < iterations; i++) fn();
      return Number(process.hrtime.bigint() - start) / 1e6 / iterations;
    };
    const keys = Array.from({ length: iterations }, () => keyGen(name, randomBytes));
    const encapsulations = keys.map((k) => encaps(name, k.ek, randomBytes));
    const kg = timed((i = 0) => { keyGen(name, randomBytes); void i; });
    const en = timed(() => { const idx = Math.floor(Math.random() * keys.length); encaps(name, keys[idx].ek, randomBytes); });
    const de = timed(() => {
      const idx = Math.floor(Math.random() * keys.length);
      decaps(name, keys[idx].dk, encapsulations[idx].c);
    });
    void encapsulations;
    rows.push({ parameterSet: name, keyGenMs: kg, encapsMs: en, decapsMs: de });
  }
  console.table(rows.map((r) => ({
    parameterSet: r.parameterSet,
    'keygen ms': r.keyGenMs.toFixed(3),
    'encaps ms': r.encapsMs.toFixed(3),
    'decaps ms': r.decapsMs.toFixed(3),
    'keygen/s': Math.round(1000 / r.keyGenMs),
    'decaps/s': Math.round(1000 / r.decapsMs),
  })));
}

function attack() {
  const n = Number(option('n', 20));
  const rows = attackSweep({ dims: [n] });
  console.table(rows);
}

function selftest() {
  let ok = true;
  for (const name of PARAM_SETS) {
    const { ek, dk } = keyGen(name, randomBytes);
    const { K, c } = encaps(name, ek, randomBytes);
    const K2 = decaps(name, dk, c);
    const same = hex(K) === hex(K2);
    ok = ok && same;
    console.log(`${name}: ${same ? 'roundtrip ok' : 'ROUNDTRIP FAILED'}`);
    const tampered = Uint8Array.from(c);
    tampered[0] ^= 1;
    const K3 = decaps(name, dk, tampered);
    const rejected = hex(K3) !== hex(K);
    ok = ok && rejected;
    console.log(`${name}: ${rejected ? 'implicit rejection ok' : 'IMPLICIT REJECTION FAILED'}`);
  }
  process.exitCode = ok ? 0 : 1;
}

switch (command) {
  case 'keygen': keygen(); break;
  case 'encaps': encapsulate(); break;
  case 'decaps': decapsulate(); break;
  case 'bench': bench(); break;
  case 'attack': attack(); break;
  case 'selftest': selftest(); break;
  case 'kat': {
    const { spawnSync } = await import('node:child_process');
    const extra = args.slice(1);
    const result = spawnSync(process.execPath, [new URL('../scripts/kat.mjs', import.meta.url).pathname, ...extra], { stdio: 'inherit' });
    process.exitCode = result.status ?? 1;
    break;
  }
  default:
    console.log(`geode <command>

  keygen     generate an encapsulation and decapsulation key pair
  encaps     encapsulate a shared key to an encapsulation key
  decaps     decapsulate a ciphertext with a decapsulation key
  kat        run the NIST ACVP vectors
  bench      time keygen, encapsulation and decapsulation
  attack     run the lattice attack at one dimension
  selftest   roundtrip and implicit-rejection check for all three parameter sets`);
    process.exitCode = command ? 2 : 0;
}
