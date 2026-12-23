# Walkthrough

The short version of every part, in the order you would explain it.

## What it is

A from-scratch implementation of ML-KEM, the key encapsulation mechanism NIST standardised in August 2024 as FIPS 203. It is post-quantum: it runs on ordinary computers and the attacks that break RSA and elliptic curve key exchange with a quantum computer do not apply to it.

## Why it exists

Most people use ML-KEM without ever seeing it. The browsers have it now, Signal has it. I wanted to write the whole thing from the standard, verify it against NIST's own vectors, and measure the lattice problem it rests on rather than repeat the claim.

## Why JavaScript

Because the same file can be the library, the test and the demo. The page you are looking at imports `src/mlkem.js` directly. If the vectors pass in Node, they pass in your browser, on the same code. There is no build step and no dependency, so there is nothing between the source and what runs.

## How a key pair is made

Two seeds. One expands into the public matrix, a grid of polynomials chosen by a hash of the seed so both sides can regenerate it without transmitting it. The other expands into the secret and the error, small numbers drawn from a distribution centred on zero. The public key is the matrix times the secret plus the error. Without the error it would be solvable by linear algebra; the error is what makes it a lattice problem.

## What the lattice problem is

You are given noisy linear equations and you want the small solution. Written as a lattice, finding the secret is finding an unusually short vector in a 1024-dimensional grid. The dimension is the number of secret coefficients: four polynomials of 256 at ML-KEM-1024.

## How encapsulation works

The sender makes up their own small noise, combines it with the public key to produce two things: a compressed version of the matrix combination, and a compressed version of the message hidden inside a noisy inner product. The receiver, who knows the secret, can subtract the noise and read the message back. Anyone else sees two large compressed vectors.

## Why a wrong ciphertext does not throw

Because throwing would leak. Decapsulation re-encrypts the message it just recovered and compares the result with the ciphertext it was given. On a mismatch it returns a hash of a secret value and the ciphertext instead of an error. The attacker gets a key, just not the right one, and cannot tell from the outside.

## How I know it is correct

240 vectors from NIST, covering key generation from fixed seeds, encapsulation, decapsulation, and the malformed keys that must be rejected. Plus the internal invariants: the transform round trips, transform multiplication equals schoolbook multiplication, compression is lossless in the direction the standard promises. The suite runs in CI on three Node versions.

## Why 1024 and not 24

The lab runs a real attack. LLL recovers the secret at 20 unknowns in about a tenth of a second and fails at 24, where the reduced basis stays as long as the modulus. The parameter set sits at 1024 because that is far past the point where the best known algorithms stop being able to run at all. The numbers on the page are measured, not quoted.

## What I would change in a real deployment

Use a library with a constant-time implementation and a maintenance story. This one is written to be read.

## If someone asks what was hard

The four traps: bit order inside bytes, the asymmetric 12-bit decode that the key check depends on, the transposed matrix in encryption, and the noise widths that change with the parameter set. Each of them produces a scheme that works with itself and matches nothing, so the vectors are the only thing that catches them.
