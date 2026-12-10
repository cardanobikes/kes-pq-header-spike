# kes-pq-header-spike

A working post-quantum KES for a Cardano block header, built to check the numbers in the improve.blue proposal [#51 `kes-pq-header`](https://github.com/Ryun1/improve.blue/issues/51): ML-DSA-44 leaves, 64 periods (depth 6), forward security. Three layouts share one seed tree and the same leaf keys, so the only difference between them is what the signature carries.

It also builds the whole Conway header with post-quantum cold keys and a post-quantum VRF size, to see what still fits under MBHS-01: see [Whole header](#whole-header).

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

## Whole header

The KES signature isn't the header's only Ed25519 material. Every header also carries the pool's cold key (the issuer key), the operational certificate (opcert) with the cold key's signature over the hot KES key, and the VRF key and proof. Anyone who recovers the cold key from a header can certify a KES key of their own, and anyone who recovers the VRF key can prove leadership for that pool. A post-quantum header needs all three.

`cargo run --release --bin header` builds Conway headers as CBOR (`[header_body, kes_signature]`, the ten body fields of the Conway CDDL) with real signatures: the KES signature from the layouts above, signed and verified over the header body, and the opcert signature from an Ed25519, ML-DSA-44 or Falcon-512 cold key. Hashes, the VRF and the other fields are placeholder bytes of the right length. Byte counts include CBOR headers, so the KES column is 3 bytes over the figures above.

| Layout | Header | KES signature | Issuer key | Opcert | VRF | Under MBHS-01? |
|---|---|---|---|---|---|---|
| Today: Ed25519 KES, cold key and opcert; ECVRF | 861 | 451 | 34 | 105 | 183 | yes |
| KES ML-DSA-44, SumKES | 5,777 | 5,367 | 34 | 105 | 183 | no |
| KES ML-DSA-44, CompactSumKES ported as is | 5,617 | 5,207 | 34 | 105 | 183 | no |
| **KES ML-DSA-44, compact with hashed leaf key** | **4,337** | 3,927 | 34 | 105 | 183 | yes |
| + ML-DSA-44 cold key, key in header | 7,975 | 3,927 | 1,315 | 2,462 | 183 | no |
| + ML-DSA-44 cold key, key hash in header | 6,694 | 3,927 | 34 | 2,462 | 183 | no |
| + Falcon-512 cold key, key in header | 5,806 | 3,927 | 900 | 708 | 183 | no |
| + Falcon-512 cold key, key hash in header | 4,940 | 3,927 | 34 | 708 | 183 | yes, by 60 bytes |
| + ML-DSA-44 cold key, key hash, opcert on chain | **4,234** | 3,927 | 34 | 2 | 183 | yes |
| + the same with a post-quantum VRF (assumed 608 B) | 4,699 | 3,927 | 34 | 2 | 648 | yes |
| KES Falcon-512 (hashed leaf, sized), Falcon-512 cold key in header | 3,637 | 1,758 | 900 | 708 | 183 | yes |
| + a post-quantum VRF (assumed 608 B) | 4,102 | 1,758 | 900 | 708 | 648 | yes |
| KES Falcon-512, key hash, opcert on chain, post-quantum VRF (assumed) | 2,530 | 1,758 | 34 | 2 | 648 | yes |

The first row matches real headers. 1,000 Conway blocks from the BIKES preprod node (ImmutableDB chunk 06532) have 857–863-byte headers (median 859), with the same KES, opcert and VRF field sizes. Only the variable-length integers (block number, slot, body size) differ.

What the table shows:
- **An ML-DSA-44 cold key adds 2,357 bytes of opcert signature and 1,281 of key** (6,694 and 7,975 bytes in total). **Falcon-512 adds 603 and 866** (4,940 and 5,806).
- **With ML-DSA-44 KES, a post-quantum cold key fits only if key material leaves the header.** Falcon-512 with a key hash fits, by 60 bytes. Registering the opcert on chain as well brings any cold-key scheme to 4,234, because the header then carries neither the cold key nor a cold-key signature.
- **That leaves 949 bytes for the VRF** (key, output and proof with CBOR), against 183 for ECVRF today. A post-quantum VRF of 608 bytes, the size the iVRF authors give, fits at 4,699. With the Falcon-512 opcert still in the header, it doesn't (5,405).
- **Falcon-512 KES leaves leave room for everything.** A hashed-leaf KES with Falcon-512 leaves is 1,758 bytes, sized from a real signature and key plus six hashes (not run as a KES). The header is then 3,637 with the Falcon-512 cold key and opcert in it, and 4,102 with a post-quantum VRF as well.
- **No layout here comes near CIP-0164 (Leios)'s assumption of headers under 1,500 bytes.** The smallest is 2,530; today's is about 860.

The two layout changes (sizes measured; the ledger side isn't built):
- **Cold key hash in the header.** The full cold key goes in the pool registration, and header validation looks it up by the hash, the way it already gets each pool's VRF key hash from the ledger. The pool id is already the Blake2b-224 hash of the cold key; using it would save 4 more bytes.
- **Opcert on chain.** A new certificate, signed by the cold key, registers each KES rotation, and the header carries only the sequence number. Header validation would then read the current opcert from the ledger view, which is forecast ahead of the chain, so a new opcert would take effect later (for example at the next epoch boundary, as a pool re-registration does) and a pool would rotate ahead of expiry. The cold-key signature is then paid once per rotation (about every 93 days on mainnet: 62 KES periods of 36 hours) instead of in every block.

## Limits

- A spike, not audited. Secrets are not zeroized in memory, so the erasure that forward security relies on is only logical here.
- Timings come from one cloud core and will differ on a block producer.
- In the whole-header rows, the ML-DSA-44 KES signatures and the opcert signatures are real. The first row's Ed25519 KES signature is sized (448 bytes), not signed, and the other fields are placeholder bytes of the right length. The Falcon-512 KES rows are sized from a real Falcon-512 signature (666 bytes, padded format) and key plus six hashes; a KES tree with Falcon leaves wasn't built.
- The post-quantum VRF is a size assumption, not an implementation. iVRF gives weaker uniqueness and pseudorandomness than a full VRF, so using it in Praos would need its own analysis.

## Run

```
cargo run --release               # the three KES layouts and timings
cargo run --release --bin header  # the whole header
```

## Credits and sources

- **improve.blue #51**, its spike estimate (from the proposal's maker), and **Ryun1**'s improve.blue: https://github.com/Ryun1/improve.blue
- **Quantova** (quantova-inc): the plain SumKES with ML-DSA-44 reference figure (5,364 bytes) cited in #51, and cardano-foundation/CIPs PR [#1341](https://github.com/cardano-foundation/CIPs/pull/1341), ML-DSA-44 KES leaf for post-quantum consensus.
- **cardano-base** (IntersectMBO): `Cardano.Crypto.KES.Sum`, `CompactSum` and `CompactSingle`, whose layouts are ported here: https://base.cardano.intersectmbo.org/cardano-crypto-class/src/Cardano.Crypto.KES.CompactSum.html
- **FIPS 204** (NIST): ML-DSA.
- **MMM** (Malkin, Micciancio, Miner, "Efficient Generic Forward-Secure Signatures With An Unbounded Number Of Time Periods", EUROCRYPT 2002): the sum composition behind Cardano's KES.
- **RustCrypto `ml-dsa`** and **`blake2`** crates.
- **hjeljeli32:** cardano-foundation/CIPs PR [#1320](https://github.com/cardano-foundation/CIPs/pull/1320), CPS-0030, the measured impact of Falcon-512 as the KES leaf (a cardano-base prototype). The Falcon-512 KES rows here apply this repo's hashed-leaf layout to that leaf.
- **cardano-ledger** (IntersectMBO): the Conway CDDL block header and `OCertSignable` (hot key, counter, period), which the header model follows.
- **Cardano Constitution**, guardrail MBHS-01 (maxBlockHeaderSize at most 5,000 bytes).
- **CIP-0164** (Ouroboros Linear Leios; William Wolff, Brian W Bush, Sebastian Nagel, Nicolas Frisby, Giorgos Panagiotakos, Andre Knipsel, Yves Hauser, Simon Gellis, Paul Clark): the assumption of constant-size headers under 1,500 bytes (Table 1, Δhdr).
- **Falcon** (Fouque, Hoffstein, Kirchner, Lyubashevsky, Pornin, Prest, Ricosset, Seiler, Whyte, Zhang) and **Thomas Pornin**'s `fn-dsa` crate (FN-DSA): https://github.com/pornin/rust-fn-dsa
- **`ed25519-dalek`** (dalek-cryptography).
- **Muhammed F. Esgin, Oguzhan Ersoy, Veronika Kuchta, Julian Loss, Amin Sakzad, Ron Steinfeld, Wayne Yang, Raymond K. Zhao:** iVRF, "A New Look at Blockchain Leader Election: Simple, Efficient, Sustainable and Post-Quantum" (ASIA CCS 2023), https://eprint.iacr.org/2022/993. The 608-byte figure is from Esgin's comparison of post-quantum VRFs (LB-VRF, X-VRF, SL-VRF, LaV, iVRF) in "A Tale of Practical Verifiable Random Functions based on Post-Quantum Assumptions" (Lattices meet Hashes workshop, EPFL, May 2023).
- **BIKES preprod node:** the real header sizes.
- **This repository:** cardanobikes (BIKES stake pool), author. Research, code and measurements were done with Claude (Anthropic) as an AI assistant.

## License

Apache-2.0.
