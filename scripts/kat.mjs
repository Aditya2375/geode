#!/usr/bin/env node
/**
 * Runs the official NIST ACVP vectors for FIPS 203.
 *
 *   node scripts/kat.mjs            every group, case by case
 *   node scripts/kat.mjs --quiet    summary only
 *
 * The vectors are the ones NIST publishes in usnistgov/ACVP-Server under
 * gen-val/json-files, kept verbatim in test-vectors/acvp.
 */

import { runVectors, summarise } from './vectors.mjs';

const quiet = process.argv.includes('--quiet');
const rows = runVectors();

if (!quiet) {
  for (const r of rows) console.log(`${r.kind} ${r.parameterSet} ${r.label} ${r.ok ? 'PASS' : `FAIL (${r.detail})`}`);
}

const byKind = summarise(rows);
console.log('\nNIST ACVP FIPS 203 vectors');
console.log('-------------------------');
for (const [key, v] of byKind) console.log(`${key.padEnd(46)} ${String(v.pass).padStart(3)} pass  ${String(v.fail).padStart(3)} fail`);

const failed = rows.filter((r) => !r.ok);
console.log(`\n${rows.length - failed.length}/${rows.length} test cases passed`);
if (failed.length) {
  for (const f of failed.slice(0, 20)) console.log(`  FAIL ${f.kind} ${f.parameterSet} ${f.label}: ${f.detail}`);
  process.exitCode = 1;
}
