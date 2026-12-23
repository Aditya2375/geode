import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes as nodeRandom } from 'node:crypto';
import { sha3_256, sha3_512, shake128, shake256 } from '../src/keccak.js';

const hex = (b) => Buffer.from(b).toString('hex');

test('published SHA-3 and SHAKE vectors', () => {
  assert.equal(hex(sha3_256(new Uint8Array(0))), 'a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a');
  assert.equal(
    hex(sha3_512(new Uint8Array(0))),
    'a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26',
  );
  assert.equal(hex(shake128(new Uint8Array(0), 32)), '7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26');
  assert.equal(
    hex(shake256(new Uint8Array(0), 64)),
    '46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be',
  );
  assert.equal(hex(sha3_256(Buffer.from('abc'))), '3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532');
});

test('matches node:crypto across block boundaries', () => {
  for (const length of [0, 1, 7, 8, 31, 32, 71, 72, 135, 136, 137, 168, 169, 300, 1000]) {
    const input = new Uint8Array(nodeRandom(length));
    assert.equal(hex(sha3_256(input)), createHash('sha3-256').update(input).digest('hex'), `sha3-256 at ${length} bytes`);
    assert.equal(hex(sha3_512(input)), createHash('sha3-512').update(input).digest('hex'), `sha3-512 at ${length} bytes`);
    assert.equal(hex(shake128(input, 64)), createHash('shake128', { outputLength: 64 }).update(input).digest('hex'), `shake128 at ${length} bytes`);
    assert.equal(hex(shake256(input, 96)), createHash('shake256', { outputLength: 96 }).update(input).digest('hex'), `shake256 at ${length} bytes`);
  }
});
