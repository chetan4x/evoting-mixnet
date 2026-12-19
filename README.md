# E-Voting Mix-Net

A Java implementation of a verifiable re-encryption mix-net for electronic voting,
written as a university dissertation project.

The mix-net sets up a prime-order group, encrypts ballots with ElGamal, then
shuffles and re-encrypts them. It attaches a non-interactive zero-knowledge proof
that the shuffle was done honestly, without revealing the randomness used. The
proof is derived from the Chaum–Pedersen protocol and aggregated so that the whole
shuffle is checked in a single verification.

## How it works

1. **Group setup:** generate a safe prime `p = 2q + 1` and a generator `g` of the
   subgroup of order `q`.
2. **Key generation:** pick a private key `x` and publish `pk = g^x mod p`.
3. **Encryption:** each ballot `m` becomes `(g^k, m · pk^k) mod p` for a random `k`.
4. **Shuffle:** permute the ciphertexts and re-encrypt each one with fresh randomness
   `r_i`: `(c1 · g^r_i, c2 · pk^r_i)`.
5. **Proof:** the ratio of output to input products equals `g^Σr_i` and `pk^Σr_i`.
   A Fiat–Shamir style Chaum–Pedersen proof shows knowledge of `Σr_i` for both.
6. **Verification:** anyone can recompute the products and check the proof.

## Project structure

| File | Purpose |
| --- | --- |
| `src/evoting/MixNet.java` | Group setup, key generation, encryption, shuffle, proof and verification |
| `src/evoting/EncryptedMessage.java` | ElGamal ciphertext `(c1, c2)` |
| `src/evoting/ShuffleProof.java` | Aggregated Chaum–Pedersen proof values |
| `src/evoting/VerifiableShuffle.java` | Shuffled ciphertexts plus their proof |
| `src/evoting/TestMixNet.java` | Command-line demo of the full flow |

## Running the demo

Requires JDK 21 or newer.

```bash
javac -d out src/evoting/*.java
java -cp out evoting.TestMixNet
```

The demo encrypts four sample ballots, shuffles them, prints the proof and
reports whether verification succeeded.

## Limitations

This is an academic prototype, not production voting software:

- It uses a 128-bit safe prime so the demo runs quickly. Real deployments need
  2048-bit or larger groups.
- The Fiat–Shamir challenge uses a simple non-cryptographic hash. A real system
  would use SHA-256 or similar.
- The aggregated proof shows the products are preserved under re-encryption.
  It is not a full proof of shuffle such as Neff's or Bayer–Groth.
