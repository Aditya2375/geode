# GEODE

ML-KEM (FIPS 203) written from scratch in JavaScript, checked against the NIST test vectors, with a lab that measures how far the classic lattice attack gets.

Live: https://aditya2375.github.io/geode/

No dependencies. No build step. The files in `src/` are the files that run, in Node and in the browser.

## What is in here

- **Keccak** — Keccak-f[1600] and the sponge, then SHA3-256, SHA3-512, SHAKE128 and SHAKE256.
- **The ring** — arithmetic in Z_q[X]/(X^256 + 1) at q = 3329: the number-theoretic transform with the 17th root of unity, multiplication in the transform domain, compression, bit encoding, rejection sampling and centered binomial noise.
- **K-PKE** — key generation, encryption and decryption, the component scheme ML-KEM is built on.
- **ML-KEM** — key generation, encapsulation, decapsulation with implicit rejection, input checks, all three parameter sets (512, 768, 1024).
- **The lattice lab** — LLL, the Kannan embedding, and a working key recovery attack on small instances of the same problem.

At ML-KEM-1024 the secret is four polynomials of 256 coefficients: 1024 unknowns, which is where the dimension in the title comes from.

## Verification

```
$ npm run kat

NIST ACVP FIPS 203 vectors
-------------------------
keyGen ML-KEM-512                               25 pass    0 fail
keyGen ML-KEM-768                               25 pass    0 fail
keyGen ML-KEM-1024                              25 pass    0 fail
encapsulation ML-KEM-512                        25 pass    0 fail
encapsulation ML-KEM-768                        25 pass    0 fail
encapsulation ML-KEM-1024                       25 pass    0 fail
decapsulation ML-KEM-512                        10 pass    0 fail
decapsulation ML-KEM-768                        10 pass    0 fail
decapsulation ML-KEM-1024                       10 pass    0 fail
decapsulationKeyCheck ML-KEM-512                10 pass    0 fail
encapsulationKeyCheck ML-KEM-512                10 pass    0 fail
decapsulationKeyCheck ML-KEM-768                10 pass    0 fail
encapsulationKeyCheck ML-KEM-768                10 pass    0 fail
decapsulationKeyCheck ML-KEM-1024               10 pass    0 fail
encapsulationKeyCheck ML-KEM-1024               10 pass    0 fail

240/240 test cases passed
```

The vectors are NIST's own, from `usnistgov/ACVP-Server` under `gen-val/json-files`, kept verbatim in `test-vectors/acvp`. They cover deterministic key generation, encapsulation, decapsulation, and the malformed keys that have to be rejected.

The rest of the suite:

```
npm test
```

runs the vector set plus the internal invariants: the transform round trips, transform multiplication matches schoolbook multiplication in the ring, compression is lossless in the direction the standard promises, byte encoding round trips at every width, the zeta table matches Appendix A, and the API refuses wrong lengths, wrong parameter sets and tampered keys. A fuzz pass feeds random ciphertexts and corrupted keys through decapsulation to check it never crashes and never repeats a key.

## Use it

```js
import { keyGen, encaps, decaps } from './src/mlkem.js';
import { randomBytes } from './src/random.js';

const { ek, dk } = keyGen('ML-KEM-1024', randomBytes);
const { K, c } = encaps('ML-KEM-1024', ek, randomBytes);
const same = decaps('ML-KEM-1024', dk, c);   // same bytes as K
```

Command line:

```
node bin/geode.js keygen --param ML-KEM-1024 --out keys
node bin/geode.js encaps --ek keys/ek.bin --out enc
node bin/geode.js decaps --dk keys/dk.bin --ct enc/ct.bin
node bin/geode.js bench
node bin/geode.js attack --n 20
node bin/geode.js selftest
```

## Timings

Node 22, one core of the machine that ran the tests, milliseconds per operation:

| parameter set | keygen | encaps | decaps |
| --- | --- | --- | --- |
| ML-KEM-512 | 0.21 | 0.23 | 0.44 |
| ML-KEM-768 | 0.35 | 0.37 | 0.52 |
| ML-KEM-1024 | 0.52 | 0.56 | 0.78 |

## The lattice lab

`src/lattice.js` builds a small LWE instance, embeds it in a lattice, reduces the basis with LLL and tries to read the secret back out. It succeeds up to about 20 unknowns and stops at 24, where the reduced basis stays as long as the modulus. The page runs the same code and plots where the boundary sits on your machine.

It is a demonstration of where the classic algorithm gives up, not a break of ML-KEM. The gap between 24 unknowns and 1024 is the security margin.

## Layout

```
src/keccak.js    permutation and sponge functions
src/poly.js      the ring: transform, sampling, encoding
src/kpke.js      K-PKE
src/mlkem.js     ML-KEM and the input checks
src/lattice.js   LLL, the embedding, the attack
bin/geode.js     command line
tests/           invariants and the vector run
scripts/         vector runner and site assets
assets/          the page
```

## Notes

This is a readable reference implementation, not a hardened deployment. It is not constant time: JavaScript gives no timing guarantees and array indexing leaks through cache. In production use a library that has a side-channel story.

See `docs/ARCHITECTURE.md` for how the pieces fit, `docs/SECURITY.md` for what is and is not covered, and `docs/WALKTHROUGH.md` for a plain explanation of every part.

MIT.
