//! CompactSumKES spike for improve.blue #51 (kes-pq-header): ML-DSA-44 leaves, depth 6 (64 periods),
//! forward-secure seed tree, Merkle root of leaf-key hashes as the KES verification key.
//!
//! Signature at period t: leaf ML-DSA-44 signature (2,420) || leaf verifying key (1,312) || 6 sibling hashes (6 x 32).
//! Verification key: 32-byte Merkle root.  Hash: SHA-256 with domain bytes.

use ml_dsa::{EncodedVerifyingKey, ExpandedSigningKey, MlDsa44, Signature, VerifyingKey, B32};
use sha2::{Digest, Sha256};
use std::time::Instant;

const DEPTH: usize = 6;
const PERIODS: u32 = 1 << DEPTH;
const SIG_LEN: usize = 2420;
const VK_LEN: usize = 1312;
const KES_SIG_LEN: usize = SIG_LEN + VK_LEN + 32 * DEPTH;

fn h(parts: &[&[u8]]) -> [u8; 32] {
    let mut d = Sha256::new();
    for p in parts {
        d.update(p);
    }
    d.finalize().into()
}
fn split(seed: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    (h(&[b"\x01", seed]), h(&[b"\x02", seed]))
}
fn leaf_key(seed: &[u8; 32]) -> ExpandedSigningKey<MlDsa44> {
    let s: B32 = (*seed).into();
    ExpandedSigningKey::<MlDsa44>::from_seed(&s)
}
fn leaf_hash(vk: &[u8]) -> [u8; 32] {
    h(&[b"\x00", vk])
}
fn node_hash(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    h(&[b"\x03", l, r])
}
/// Root hash of the subtree of height `ht` grown from `seed` (2^ht ML-DSA keygens).
fn subtree_root(seed: &[u8; 32], ht: usize) -> [u8; 32] {
    if ht == 0 {
        return leaf_hash(&leaf_key(seed).verifying_key().encode());
    }
    let (l, r) = split(seed);
    node_hash(&subtree_root(&l, ht - 1), &subtree_root(&r, ht - 1))
}

/// Forward-secure signer state. Holds only: the current leaf seed, seeds of future right subtrees
/// (one per level where the path went left), and the current authentication path.
struct Signer {
    t: u32,
    leaf_seed: [u8; 32],
    future: [Option<[u8; 32]>; DEPTH], // future[l] = seed of the right sibling subtree at level l (height l)
    auth: [[u8; 32]; DEPTH],           // auth[l] = sibling hash at level l (level 0 = leaf siblings)
}

impl Signer {
    fn keygen(root_seed: [u8; 32]) -> (Signer, [u8; 32]) {
        // Walk to leaf 0; every right sibling is a future subtree.
        let mut future = [None; DEPTH];
        let mut auth = [[0u8; 32]; DEPTH];
        let mut s = root_seed;
        for lvl in (0..DEPTH).rev() {
            let (l, r) = split(&s);
            future[lvl] = Some(r);
            auth[lvl] = subtree_root(&r, lvl);
            s = l;
        }
        let signer = Signer { t: 0, leaf_seed: s, future, auth };
        let root = signer.root_from(&leaf_hash(&leaf_key(&s).verifying_key().encode()));
        (signer, root)
    }
    fn root_from(&self, leaf: &[u8; 32]) -> [u8; 32] {
        fold_path(self.t, leaf, &self.auth)
    }
    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let sk = leaf_key(&self.leaf_seed);
        let sig = sk.sign_deterministic(msg, b"").expect("sign");
        let mut out = Vec::with_capacity(KES_SIG_LEN);
        out.extend_from_slice(&sig.encode());
        out.extend_from_slice(&sk.verifying_key().encode());
        for a in &self.auth {
            out.extend_from_slice(a);
        }
        out
    }
    /// Move to period t+1, erasing the old leaf seed. Crossing into a subtree of height l costs 2^l keygens.
    fn evolve(&mut self) -> bool {
        if self.t + 1 >= PERIODS {
            return false;
        }
        let t = self.t;
        let lvl = (!t).trailing_zeros() as usize; // lowest level where the path goes left
        // Hash of the subtree we are leaving (height lvl) becomes the new sibling at level lvl.
        let mut cur = leaf_hash(&leaf_key(&self.leaf_seed).verifying_key().encode());
        for l in 0..lvl {
            cur = node_hash(&self.auth[l], &cur); // we were the right child at levels < lvl
        }
        self.auth[lvl] = cur;
        // Descend the new right subtree's leftmost path.
        let mut s = self.future[lvl].take().expect("future seed");
        for l in (0..lvl).rev() {
            let (a, b) = split(&s);
            self.future[l] = Some(b);
            self.auth[l] = subtree_root(&b, l);
            s = a;
        }
        self.leaf_seed = s; // old leaf seed overwritten (erased)
        self.t = t + 1;
        true
    }
}

fn fold_path(t: u32, leaf: &[u8; 32], auth: &[[u8; 32]; DEPTH]) -> [u8; 32] {
    let mut cur = *leaf;
    for l in 0..DEPTH {
        cur = if (t >> l) & 1 == 0 { node_hash(&cur, &auth[l]) } else { node_hash(&auth[l], &cur) };
    }
    cur
}

fn verify(root: &[u8; 32], t: u32, msg: &[u8], sig: &[u8]) -> bool {
    if sig.len() != KES_SIG_LEN || t >= PERIODS {
        return false;
    }
    let (s, rest) = sig.split_at(SIG_LEN);
    let (vk, path) = rest.split_at(VK_LEN);
    let mut auth = [[0u8; 32]; DEPTH];
    for (l, c) in path.chunks(32).enumerate() {
        auth[l].copy_from_slice(c);
    }
    if fold_path(t, &leaf_hash(vk), &auth) != *root {
        return false;
    }
    let Ok(enc_vk) = EncodedVerifyingKey::<MlDsa44>::try_from(vk) else { return false };
    let vk = VerifyingKey::<MlDsa44>::decode(&enc_vk);
    let Ok(sig) = Signature::<MlDsa44>::try_from(s) else { return false };
    vk.verify_with_context(msg, b"", &sig)
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

fn main() {
    let t0 = Instant::now();
    let (mut signer, root) = Signer::keygen(h(&[b"kes-pq-header spike seed"]));
    let keygen_ms = t0.elapsed().as_secs_f64() * 1e3;

    let mut sign_us = vec![];
    let mut verify_us = vec![];
    let mut evolve_ms: Vec<(u32, f64)> = vec![];
    let mut sigs = vec![];
    for t in 0..PERIODS {
        assert_eq!(signer.t, t);
        let msg = h(&[b"header body", &t.to_be_bytes()]);
        let a = Instant::now();
        let sig = signer.sign(&msg);
        sign_us.push(a.elapsed().as_secs_f64() * 1e6);
        assert_eq!(sig.len(), KES_SIG_LEN, "constant length");
        for _ in 0..20 {
            let a = Instant::now();
            assert!(verify(&root, t, &msg, &sig));
            verify_us.push(a.elapsed().as_secs_f64() * 1e6);
        }
        sigs.push((t, msg, sig));
        let a = Instant::now();
        signer.evolve();
        evolve_ms.push((t, a.elapsed().as_secs_f64() * 1e3));
    }
    // Rejections: wrong period, flipped bytes in each part, wrong message, wrong length.
    let (t, msg, sig) = &sigs[37];
    let mut rejects = 0;
    let mut checks = 0;
    let mut chk = |ok: bool| {
        checks += 1;
        if !ok {
            rejects += 1
        }
    };
    chk(verify(&root, t + 1, msg, sig));
    chk(verify(&root, t ^ 4, msg, sig));
    for pos in [5, SIG_LEN + 7, SIG_LEN + VK_LEN + 3, KES_SIG_LEN - 1] {
        let mut s2 = sig.clone();
        s2[pos] ^= 1;
        chk(verify(&root, *t, msg, &s2));
    }
    let mut m2 = *msg;
    m2[0] ^= 1;
    chk(verify(&root, *t, &m2, sig));
    chk(verify(&root, *t, msg, &sig[..KES_SIG_LEN - 1]));
    chk(verify(&root, *t, msg, &[sig.as_slice(), &[0]].concat()));
    let (_, _, other) = &sigs[38];
    chk(verify(&root, *t, msg, other));

    let worst = evolve_ms.iter().cloned().fold((0, 0.0), |a, b| if b.1 > a.1 { b } else { a });
    let mean_evolve = evolve_ms.iter().map(|x| x.1).sum::<f64>() / evolve_ms.len() as f64;
    println!("CompactSumKES, ML-DSA-44 leaves, depth {DEPTH} ({PERIODS} periods)");
    println!("signature bytes: {KES_SIG_LEN} (constant across all {PERIODS} periods; all verified)");
    println!("  = leaf sig {SIG_LEN} + leaf vk {VK_LEN} + {DEPTH} x 32 path");
    println!("KES root verifying key: 32 bytes");
    println!("plain SumKES for comparison (issue's figure): 5364 bytes; Ed25519 Sum6KES: 448 bytes");
    println!("rejections: {rejects}/{checks} tampered inputs rejected");
    println!("keygen: {keygen_ms:.1} ms (64 ML-DSA keygens)");
    println!("sign (median): {:.0} us", median(sign_us));
    println!("verify (median): {:.0} us", median(verify_us));
    println!("evolve: mean {mean_evolve:.2} ms, worst {:.1} ms at t={}->{}", worst.1, worst.0, worst.0 + 1);
}
