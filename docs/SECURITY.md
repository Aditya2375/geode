# Security notes

## What is verified

- All 240 NIST ACVP vectors for FIPS 203 pass, across all three parameter sets, including the malformed-key rejection cases.
- The transform round trips exactly, and transform-domain multiplication matches schoolbook multiplication in the ring on random inputs.
- Compression is lossless in the direction the standard requires, at every width from 1 to 11 bits.
- Byte encoding round trips at every width from 1 to 12.
- Encapsulation and decapsulation agree over repeated random runs at every parameter set.
- A modified ciphertext produces a different shared secret rather than an error, and two different modifications produce two different secrets.

## What is not covered

**Timing.** This implementation is not constant time and does not claim to be. JavaScript gives no guarantees about branch timing, and typed-array indexing leaks through the cache. The comparison in decapsulation is a loop that runs to completion and accumulates differences rather than exiting early, but that is a mitigation, not a proof.

**Side channels in general.** No power, electromagnetic or fault analysis has been considered.

**Audit.** Nobody has audited this code. It is a reference implementation written to be read and tested against the standard. Do not deploy it where a compromise matters.

**Key storage.** Keys are byte arrays. Where they live and how they are protected is the caller's problem.

## What to use instead

For production, use a library that is maintained for it: the Go standard library, BoringSSL, libsodium's bindings, or a FIPS-validated module. The value of this repository is that you can read every line of the scheme and check it against the standard yourself.

## Reporting

If you find a correctness bug, open an issue with the vector or input that shows it. If you find something that looks like a security problem, open an issue without exploit details and a way to reach you.
