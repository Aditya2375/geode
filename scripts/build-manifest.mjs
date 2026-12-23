#!/usr/bin/env node
/** Line counts for the page's file table, so the numbers cannot drift. */
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, '..');
const files = {};
let total = 0;
for (const name of readdirSync(join(root, 'src')).sort()) {
  if (!name.endsWith('.js')) continue;
  const lines = readFileSync(join(root, 'src', name), 'utf8').split('\n').length - 1;
  files[`src/${name}`] = { lines };
  total += lines;
}
const tests = readdirSync(join(root, 'tests')).filter((f) => f.endsWith('.js')).length;
writeFileSync(join(root, 'assets', 'manifest.json'), JSON.stringify({ files, total, testFiles: tests }, null, 2));
console.log(files, 'total', total);
