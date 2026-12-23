# Architecture

## Why JavaScript, no dependencies, no build

Three reasons, in order of weight.

The bytes that pass the NIST vectors are the bytes that run in the browser. There is no transpiler between the source and the machine, so the live page is a demonstration of the library and not of a copy of it.

A crypto library with a dependency tree has a supply chain. This one has none: `src/` imports nothing outside itself, and the only platform API used is `crypto.getRandomValues` for randomness.

Every file is readable in one sitting. `src/` is about a thousand lines including comments.

The cost is speed. Pure JavaScript runs ML-KEM-1024 decapsulation in under a millisecond, which is slow next to the reference C implementation and irrelevant for the purpose.

## The layers

```
random.js     platform CSPRNG
keccak.js     Keccak-f[1600] -> SHA3-256, SHA3-512, SHAKE128, SHAKE256
poly.js       Z_q[X]/(X^256+1): NTT, sampling, compression, bit encoding
kpke.js       K-PKE: the public key encryption scheme underneath
mlkem.js      ML-KEM: the KEM, its input checks, implicit rejection
lattice.js    the attack side: LLL and the Kannan embedding
```

Each layer only imports from the one above it. `mlkem.js` never touches a bit buffer, `poly.js` never touches a hash function's output format.

## Data flow, key generation

1. `d` is 32 random bytes. The standard hashes `d` together with the single byte `k`, the module rank, through SHA3-512. That one byte is domain separation: the same seed expanded at a different parameter set gives an unrelated key.
2. The 64 bytes that come back are split into `rho` and `sigma`.
3. `rho` seeds the matrix. Each entry is `SampleNTT(rho || j || i)`, a stream of SHAKE128 output read three bytes at a time, rejecting anything at or above q until 256 coefficients are filled.
4. `sigma` seeds the noise. Each polynomial is 64 times eta bytes of SHAKE256, read as bits and turned into centered binomial coefficients.
5. The secret and error vectors are transformed, multiplied entry by entry in the transform domain against the matrix, and the result plus the public seed is the encapsulation key.
6. The decapsulation key is the secret in the transform domain, followed by the encapsulation key, a hash of it, and `z`, the value used later for implicit rejection.

## Data flow, encapsulation

The encapsulation key is decoded, the matrix is regenerated from the seed, and a fresh noise vector is sampled from 32 random bytes. The ciphertext has two halves: a compressed version of the noisy linear combination of the matrix, and a compressed version of the message plus the noisy inner product with the public key. The shared secret and the encryption randomness both come from hashing the message together with a hash of the encapsulation key, so neither is transmitted.

## Data flow, decapsulation

Decryption recovers the message with the secret key. Then the algorithm re-encrypts that message with the randomness derived from it and compares the result to the ciphertext it received. If they match, the shared secret is the one derived during encapsulation. If they do not, the shared secret is replaced by a hash of `z` and the ciphertext. There is no error path: a wrong ciphertext produces a wrong key, silently, which is what keeps the scheme safe against chosen ciphertext attacks.

## The four places this is easy to get wrong

**Bit order.** Every encoding in FIPS 203 is little-endian within each byte, and `ByteEncode` walks the bits of each coefficient least significant first. Getting this backwards produces a key that is self consistent and fails every vector.

**Decoding 12-bit values.** `ByteDecode12` reduces mod q, and `ByteEncode12` of that result does not always give back the original bytes. That asymmetry is exactly what the encapsulation key check uses to detect coefficients outside `[0, q-1]`, so the decoder must not silently accept them.

**The transpose.** Key generation uses the matrix `A[i][j] = SampleNTT(rho || j || i)`. Encryption needs `A` transposed, which is the same sampler with the two index bytes swapped. Using the same matrix in both places produces a scheme that works with itself and matches nothing.

**Noise widths.** eta1 is 3 at ML-KEM-512 and 2 at the other two sets; eta2 is always 2. The number of noise bytes per polynomial follows from that, so a wrong constant shifts every sample.

## The lattice module

`lweInstance` builds `b = A s + e mod q` with small `s` and `e`. `embeddingBasis` writes the Kannan embedding: the q multiples of the identity, the columns of `A`, and a final row carrying `b` with a 1 in the last coordinate. The combination that puts `-s` on the middle block lands on `(e, -s, 1)`, a short vector, so if the reduction finds it the secret falls out.

`lll` is textbook LLL with one change that matters for speed: Gram-Schmidt data is computed row by row and invalidated from the working index instead of being rebuilt on every step. That is the difference between a sweep taking half a minute and taking a second.

The measurements on the page come from `attackSweep`, which runs the whole attack at each dimension and records the time and whether the secret came back.

## Performance notes

The hot loops are the transform and the transform-domain multiplication. Both are flat integer loops over typed arrays with no allocation inside, and every intermediate is reduced immediately so nothing exceeds 32-bit range. Keccak keeps each 64-bit lane as two 32-bit halves because JavaScript bitwise operators are 32-bit; the permutation is 24 rounds of the same five steps.
