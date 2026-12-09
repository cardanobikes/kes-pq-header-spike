# kes-pq-header-spike

A working post-quantum KES for a Cardano block header, built to check the numbers in the improve.blue proposal [#51 `kes-pq-header`](https://github.com/Ryun1/improve.blue/issues/51): ML-DSA-44 leaves, 64 periods (depth 6), forward security. Three layouts share one seed tree and the same leaf keys, so the only difference between them is what the signature carries.

## Result

| Layout | Header signature | Same layout with Ed25519 | Under MBHS-01 (5,000 bytes)? |
|---|---|---|---|
| SumKES, cardano-base layout | 5,364 bytes | 448 | No |
| CompactSumKES, cardano-base layout ported as is | 5,204 bytes | 288 | **No** |
| **CompactSumKES with a hashed leaf key** | **3,924 bytes** | 288 | **Yes** |

For all three, the signature length is the same at every one of the 64 periods, every period verifies, and 10 of 10 tampered inputs are rejected. The KES verification key is 32 bytes.

**Finding: the 3,924-byte figure needs one change beyond porting CompactSumKES.** In cardano-base, `CompactSingleKES`'s verification key is the raw signature-scheme key, and each `CompactSumKES` level stores one off-side key of its child's type. So at the bottom level the signature carries the sibling leaf's full key. With Ed25519 that costs nothing, because its 32-byte key is the size of a hash. With ML-DSA-44 it's 1,312 bytes, and the ported compact layout comes to 5,204, still over MBHS-01. Making the leaf's KES key `Blake2b-256(ML-DSA key)` brings every off-side key down to 32 bytes and the total to 3,924. The leaf signature still carries the full ML-DSA key, and the verifier hashes it. This needs a new single-period type (a `CompactSingleKES` whose key is a hash), not only a new signature-scheme instance.

| Layout | Breakdown |
|---|---|
| SumKES | 2,420 sig + 2 × 1,312 leaf keys + 5 levels × 2 × 32 |
| CompactSumKES as is | 2,420 sig + 1,312 own key + 1,312 sibling leaf key + 5 × 32 |
| Hashed leaf key | 2,420 sig + 1,312 own key + 6 × 32 |

Cross-check: the SumKES figure reproduces the 5,364 bytes #51 cites from Quantova's reference, and the same layout with Ed25519 reproduces the issue's 448-byte baseline.

## Timings

One core of a cloud VM, RustCrypto `ml-dsa` 0.1.2, release build. Indicative only.

| Layout | Verify (median) | Sign (median) | Keygen | Evolve, worst case (period 31 → 32) |
|---|---|---|---|---|
| SumKES | 131 µs | 897 µs | 21 ms | 7.3 ms |
| CompactSumKES as is | 128 µs | 620 µs | 14 ms | 7.1 ms |
| Hashed leaf key | 132 µs | 750 µs | 15 ms | 7.7 ms |

Verification is one ML-DSA-44 check plus six or seven hashes, so all three layouts verify in about the same time. Sign times include re-deriving the leaf key from its seed and aren't optimized. Key evolution averages under 1 ms; the worst case is entering the right half of the tree, which rebuilds a 32-leaf subtree.

## Construction

- **Hash:** Blake2b-256, as cardano-base uses for KES. A node's key is `H(vk_0 ‖ vk_1)`.
- **Seed tree:** each seed s splits into `H(1 ‖ s)` and `H(2 ‖ s)`, following cardano-base's seed expansion. Leaf seeds feed `ML-DSA.KeyGen_internal` (FIPS 204).
- **Signatures** concatenate the fields cardano-base's `SigSumKES` and `SigCompactSumKES` hold, innermost level first. SumKES carries both child keys at each level; the compact layouts carry the leaf signature, the leaf's own key, then one off-side key per level. Byte compatibility with cardano-base isn't claimed (cardano-base has no ML-DSA).
- **Forward security:** the signer holds only the current leaf seed, the seeds of future right subtrees and the off-side keys. Evolving overwrites the old leaf seed.

## Why ~3,924 looks like the floor

The leaf signature and key (3,732 bytes, 95%) are fixed by FIPS 204, and ML-DSA can't recover the key from a signature. A binary tree over 64 leaves needs 6 untruncated sibling hashes; wider trees need more. Sharing ρ across leaves saves at most 32 bytes and breaks per-leaf FIPS 204 key generation. This supports the issue's option of shipping a one-shot judged measurement rather than a contest.

## Limits

- A spike, not audited. Secrets are not zeroized in memory, so the erasure that forward security relies on is only logical here.
- Timings come from one cloud core and will differ on a block producer.

## Run

```
cargo run --release
```

## Credits and sources

- **improve.blue #51**, its spike estimate (from the proposal's maker), and **Ryun1**'s improve.blue: https://github.com/Ryun1/improve.blue
- **Quantova:** the plain SumKES with ML-DSA-44 reference figure (5,364 bytes) cited in #51.
- **cardano-base** (IntersectMBO): `Cardano.Crypto.KES.Sum`, `CompactSum` and `CompactSingle`, whose layouts are ported here: https://base.cardano.intersectmbo.org/cardano-crypto-class/src/Cardano.Crypto.KES.CompactSum.html
- **FIPS 204** (NIST): ML-DSA.
- **MMM** (Malkin, Micciancio, Miner, "Efficient Generic Forward-Secure Signatures With An Unbounded Number Of Time Periods", EUROCRYPT 2002): the sum composition behind Cardano's KES.
- **RustCrypto `ml-dsa`** and **`blake2`** crates.
- **This repository:** cardanochest (BIKES stake pool), author. Research, code and measurements were done with Claude (Anthropic) as an AI assistant.

## License

Apache-2.0.
