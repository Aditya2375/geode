#!/usr/bin/env node
/**
 * Builds the vector subset the page runs in the browser.
 *
 * The full 240 cases live in test-vectors/acvp and run with `npm run kat`.
 * This keeps a verbatim slice so the page does not have to download 1.4 MB of
 * JSON, and records exactly which cases were taken.
 */

import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, '..');
const vectors = join(root, 'test-vectors', 'acvp');
const PER_GROUP = 8;

const load = (dir, file) => JSON.parse(readFileSync(join(vectors, dir, file), 'utf8'));
const indexByTcId = (expected) => {
  const map = new Map();
  for (const group of expected.testGroups) for (const t of group.tests) map.set(`${group.tgId}:${t.tcId}`, t);
  return map;
};

const out = {
  source: {
    algorithm: 'ML-KEM',
    revision: 'FIPS203',
    repository: 'https://github.com/usnistgov/ACVP-Server',
    path: 'gen-val/json-files',
    note: `first ${PER_GROUP} cases per group for keyGen and encapsulation, every decapsulation and key-check case`,
  },
  keyGen: [],
  encapsulation: [],
  decapsulation: [],
  encapsulationKeyCheck: [],
  decapsulationKeyCheck: [],
};

const keyGenPrompt = load('ML-KEM-keyGen-FIPS203', 'prompt.json');
const keyGenExpected = indexByTcId(load('ML-KEM-keyGen-FIPS203', 'expectedResults.json'));
for (const group of keyGenPrompt.testGroups) {
  for (const t of group.tests.slice(0, PER_GROUP)) {
    const want = keyGenExpected.get(`${group.tgId}:${t.tcId}`);
    out.keyGen.push({ parameterSet: group.parameterSet, tcId: t.tcId, d: t.d, z: t.z, ek: want.ek, dk: want.dk });
  }
}

const prompt = load('ML-KEM-encapDecap-FIPS203', 'prompt.json');
const expected = indexByTcId(load('ML-KEM-encapDecap-FIPS203', 'expectedResults.json'));
for (const group of prompt.testGroups) {
  let taken = 0;
  for (const t of group.tests) {
    const want = expected.get(`${group.tgId}:${t.tcId}`);
    if (group.function === 'encapsulation') {
      if (taken++ >= PER_GROUP) continue;
      out.encapsulation.push({ parameterSet: group.parameterSet, tcId: t.tcId, ek: t.ek, m: t.m, c: want.c, k: want.k });
    } else if (group.function === 'decapsulation') {
      out.decapsulation.push({ parameterSet: group.parameterSet, tcId: t.tcId, dk: t.dk, c: t.c, k: want.k });
    } else if (group.function === 'encapsulationKeyCheck') {
      out.encapsulationKeyCheck.push({ parameterSet: group.parameterSet, tcId: t.tcId, ek: t.ek, expected: want.testPassed, reason: want.reason ?? null });
    } else if (group.function === 'decapsulationKeyCheck') {
      out.decapsulationKeyCheck.push({ parameterSet: group.parameterSet, tcId: t.tcId, dk: t.dk, expected: want.testPassed, reason: want.reason ?? null });
    }
  }
}

const counts = Object.fromEntries(Object.entries(out).filter(([, v]) => Array.isArray(v)).map(([k, v]) => [k, v.length]));
const total = Object.values(counts).reduce((a, b) => a + b, 0);
out.counts = { ...counts, total };

const target = join(root, 'assets', 'vectors-subset.json');
writeFileSync(target, JSON.stringify(out));
console.log(counts, 'total', total, 'bytes', JSON.stringify(out).length);
