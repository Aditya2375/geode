/**
 * The NIST ACVP vectors, turned into test cases.
 *
 * Both scripts/kat.mjs and the test suite run through here, so there is one
 * definition of what "passing the vectors" means.
 */

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import {
  checkDecapsulationKey,
  checkEncapsulationKey,
  decapsInternal,
  encapsInternal,
  keyGenInternal,
} from '../src/mlkem.js';

const here = dirname(fileURLToPath(import.meta.url));
export const VECTOR_DIR = join(here, '..', 'test-vectors', 'acvp');

export const fromHex = (s) => Uint8Array.from(Buffer.from(s, 'hex'));
export const toHex = (b) => Buffer.from(b).toString('hex').toUpperCase();

const load = (dir, file) => JSON.parse(readFileSync(join(VECTOR_DIR, dir, file), 'utf8'));

function indexByTcId(expected) {
  const map = new Map();
  for (const group of expected.testGroups) {
    for (const t of group.tests) map.set(`${group.tgId}:${t.tcId}`, t);
  }
  return map;
}

function compare(a, b) {
  const x = fromHex(a);
  const y = fromHex(b);
  if (x.length !== y.length) return false;
  for (let i = 0; i < x.length; i++) if (x[i] !== y[i]) return false;
  return true;
}

/** Returns one row per vector: what ran, on which parameter set, and whether it matched. */
export function runVectors() {
  const rows = [];
  const record = (kind, parameterSet, label, ok, detail) => rows.push({ kind, parameterSet, label, ok, detail });

  const keyGenPrompt = load('ML-KEM-keyGen-FIPS203', 'prompt.json');
  const keyGenExpected = indexByTcId(load('ML-KEM-keyGen-FIPS203', 'expectedResults.json'));
  for (const group of keyGenPrompt.testGroups) {
    for (const t of group.tests) {
      const want = keyGenExpected.get(`${group.tgId}:${t.tcId}`);
      const { ek, dk } = keyGenInternal(group.parameterSet, fromHex(t.d), fromHex(t.z));
      const ekOk = compare(ek, want.ek);
      const dkOk = compare(dk, want.dk);
      record('keyGen', group.parameterSet, `tc ${t.tcId}`, ekOk && dkOk, ekOk ? (dkOk ? 'ek and dk' : 'dk differs') : 'ek differs');
    }
  }

  const prompt = load('ML-KEM-encapDecap-FIPS203', 'prompt.json');
  const expected = indexByTcId(load('ML-KEM-encapDecap-FIPS203', 'expectedResults.json'));
  for (const group of prompt.testGroups) {
    for (const t of group.tests) {
      const want = expected.get(`${group.tgId}:${t.tcId}`);
      const fn = group.function;
      let ok = false;
      let detail = '';
      if (fn === 'encapsulation') {
        const { K, c } = encapsInternal(group.parameterSet, fromHex(t.ek), fromHex(t.m));
        const cOk = compare(c, want.c);
        const kOk = compare(K, want.k);
        ok = cOk && kOk;
        detail = cOk ? (kOk ? 'ciphertext and shared key' : 'shared key differs') : 'ciphertext differs';
      } else if (fn === 'decapsulation') {
        const K = decapsInternal(group.parameterSet, fromHex(t.dk), fromHex(t.c));
        ok = compare(K, want.k);
        detail = ok ? 'shared key' : 'shared key differs';
      } else if (fn === 'encapsulationKeyCheck') {
        const accepted = checkEncapsulationKey(fromHex(t.ek), group.parameterSet);
        ok = accepted === want.testPassed;
        detail = `expected ${want.testPassed ? 'accept' : 'reject'}${want.reason ? ` (${want.reason})` : ''}`;
      } else if (fn === 'decapsulationKeyCheck') {
        const accepted = checkDecapsulationKey(fromHex(t.dk), group.parameterSet);
        ok = accepted === want.testPassed;
        detail = `expected ${want.testPassed ? 'accept' : 'reject'}${want.reason ? ` (${want.reason})` : ''}`;
      } else {
        detail = `unhandled function ${fn}`;
      }
      record(fn, group.parameterSet, `tc ${t.tcId}`, ok, detail);
    }
  }

  return rows;
}

export function summarise(rows) {
  const byKind = new Map();
  for (const r of rows) {
    const key = `${r.kind} ${r.parameterSet}`;
    const entry = byKind.get(key) || { pass: 0, fail: 0 };
    if (r.ok) entry.pass++;
    else entry.fail++;
    byKind.set(key, entry);
  }
  return byKind;
}
