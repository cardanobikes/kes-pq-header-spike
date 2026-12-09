# kes-pq-header-spike

A working CompactSumKES with ML-DSA-44 leaves, built to check the numbers in the improve.blue proposal [#51 `kes-pq-header`](https://github.com/Ryun1/improve.blue/issues/51): the smallest post-quantum KES signature for a Cardano block header, with 64 periods and forward security.

## Result

| | Bytes |
|---|---|
| **CompactSumKES, ML-DSA-44 leaves, depth 6 (this spike)** | **3,924**, the same at every one of the 64 periods |
| ↳ leaf ML-DSA-44 signature | 2,420 |
| ↳ leaf verifying key | 1,312 |
| ↳ authentication path, 6 × 32 | 192 |
| KES verification key (Merkle root) | 32 |
| Plain SumKES with ML-DSA-44 (issue's figure, Quantova reference) | 5,364 |
| Ed25519 Sum6KES today | 448 |

This matches the issue's spike estimate of about 3,924 bytes, which falls under guardrail MBHS-01's 5,000-byte cap; plain SumKES at 5,364 does not.

Timings on one core of a cloud VM (RustCrypto `ml-dsa` 0.1.2, release build), indicative only:

| Operation | Time |
|---|---|
| Verify (median of 1,280) | 129 µs |
| Sign (median of 64, includes re-deriving the leaf key from its seed) | 753 µs |
| Key generation (64 ML-DSA-44 keygens) | 16 ms |
| Key evolution | mean 0.73 ms; worst 7.8 ms, at period 31 → 32 (32 keygens) |

**Correctness:** all 64 periods sign and verify; 10 of 10 tampered inputs are rejected (wrong period ×2, a flipped byte in the signature, the leaf key, the path and the last path hash, a changed message, one byte short, one byte long, another period's signature).

## Construction

- **Seed tree:** each node's seed splits into `SHA-256(01 ‖ s)` and `SHA-256(02 ‖ s)`; leaf seeds feed `ML-DSA.KeyGen_internal` (FIPS 204).
- **Verification key:** Merkle root over `SHA-256(00 ‖ leaf_vk)`, internal nodes `SHA-256(03 ‖ left ‖ right)`.
- **Signature at period t:** `ML-DSA-44 sig ‖ leaf_vk ‖ 6 sibling hashes`. The verifier folds the path by the bits of t and checks the root, then verifies the leaf signature (pure ML-DSA, empty context).
- **Forward security:** the signer holds only the current leaf seed, the seeds of future right subtrees and the current path. Evolving overwrites the old leaf seed; entering a right subtree of height l costs 2^l keygens to rebuild its path.

## Why ~3,924 looks like the floor

The leaf signature and key (3,732 bytes, 95%) are fixed by FIPS 204, and ML-DSA can't recover the key from a signature. A binary tree over 64 leaves needs 6 untruncated sibling hashes; wider trees need more. Sharing ρ across leaves saves at most 32 bytes and breaks per-leaf FIPS 204 key generation. This supports the issue's option of shipping a one-shot judged measurement rather than a contest.

## Limits

- A spike, not audited. Secrets are not zeroized in memory, so the erasure that forward security relies on is only logical here.
- Hashes are plain SHA-256 with domain bytes, not the node's Blake2b-256 layout; the sizes don't depend on that choice.
- Timings come from one cloud core and will differ on a block producer.

## Run

```
cargo run --release
```

## Credits and sources

- **improve.blue #51** and its spike estimate (the "maker" of the proposal), and **Ryun1**'s improve.blue: https://github.com/Ryun1/improve.blue
- **Quantova:** the plain SumKES with ML-DSA-44 reference figure (5,364 bytes) cited in #51.
- **FIPS 204** (NIST): ML-DSA.
- **MMM** (Malkin, Micciancio, Miner, "Efficient Generic Forward-Secure Signatures With An Unbounded Number Of Time Periods", EUROCRYPT 2002): the sum composition behind Cardano's KES.
- **RustCrypto `ml-dsa`** and **`sha2`** crates.
- **This repository:** cardanochest (BIKES stake pool), author. Research, code and measurements were done with Claude (Anthropic) as an AI assistant.

## License

Apache-2.0.
