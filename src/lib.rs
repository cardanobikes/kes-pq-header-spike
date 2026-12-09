//! Post-quantum KES layouts for a Cardano block header (improve.blue #51, kes-pq-header):
//! ML-DSA-44 leaves, depth 6 (64 periods), Blake2b-256 as in cardano-base.
//!
//! Three layouts, same seed tree and same leaf keys:
//!   sum      cardano-base SumKES: each level stores both child keys.
//!   compact  cardano-base CompactSumKES over CompactSingleKES, ported as is: the leaf signature
//!            carries its own key, each level stores one off-side child key. The bottom level's
//!            off-side key is a raw ML-DSA key (CompactSingleKES's key is the raw DSIGN key).
//!   hashed   compact, but the leaf's KES key is Blake2b-256(ML-DSA key), so every off-side key is
//!            32 bytes. The leaf signature still carries the full ML-DSA key.

use blake2::{Blake2b, Digest, digest::consts::U32};
use ml_dsa::{B32, EncodedVerifyingKey, ExpandedSigningKey, MlDsa44, Signature, VerifyingKey};

pub const DEPTH: usize = 6;
pub const PERIODS: u32 = 1 << DEPTH;
pub const SIG: usize = 2420; // ML-DSA-44 signature
pub const VK: usize = 1312; // ML-DSA-44 verifying key
pub const HASH: usize = 32;

pub fn h(parts: &[&[u8]]) -> Vec<u8> {
    let mut d = Blake2b::<U32>::new();
    for p in parts {
        d.update(p);
    }
    d.finalize().to_vec()
}
/// cardano-base style seed expansion: (H(1 || s), H(2 || s)).
fn split(seed: &[u8]) -> (Vec<u8>, Vec<u8>) {
    (h(&[&[1], seed]), h(&[&[2], seed]))
}
fn leaf_key(seed: &[u8]) -> ExpandedSigningKey<MlDsa44> {
    let s: [u8; 32] = seed.try_into().unwrap();
    let s: B32 = s.into();
    ExpandedSigningKey::<MlDsa44>::from_seed(&s)
}
fn raw_vk(seed: &[u8]) -> Vec<u8> {
    leaf_key(seed).verifying_key().encode().to_vec()
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Layout {
    Sum,
    Compact,
    Hashed,
}

impl Layout {
    pub fn name(self) -> &'static str {
        match self {
            Layout::Sum => "SumKES (cardano-base layout)",
            Layout::Compact => "CompactSumKES (cardano-base layout, ported as is)",
            Layout::Hashed => "CompactSumKES with hashed leaf key",
        }
    }
    /// The leaf's KES verification key.
    fn leaf_vk(self, raw: &[u8]) -> Vec<u8> {
        if self == Layout::Hashed { h(&[raw]) } else { raw.to_vec() }
    }
    /// Size of a level-l child key (level 0 = leaf keys).
    fn key_len(self, l: usize) -> usize {
        if l == 0 && self != Layout::Hashed { VK } else { HASH }
    }
    pub fn sig_len(self) -> usize {
        match self {
            Layout::Sum => SIG + (0..DEPTH).map(|l| 2 * self.key_len(l)).sum::<usize>(),
            _ => SIG + VK + (0..DEPTH).map(|l| self.key_len(l)).sum::<usize>(),
        }
    }
    /// The same layout's size with Ed25519 leaves (64-byte signature, 32-byte key), for reference.
    pub fn ed25519_len(self) -> usize {
        match self {
            Layout::Sum => 64 + 2 * 32 * DEPTH,
            _ => 64 + 32 + 32 * DEPTH,
        }
    }
}

pub fn subtree_root(lay: Layout, seed: &[u8], ht: usize) -> Vec<u8> {
    if ht == 0 {
        return lay.leaf_vk(&raw_vk(seed));
    }
    let (l, r) = split(seed);
    h(&[&subtree_root(lay, &l, ht - 1), &subtree_root(lay, &r, ht - 1)])
}

/// Forward-secure signer: current leaf seed, seeds of future right subtrees, off-side keys.
pub struct Signer {
    lay: Layout,
    t: u32,
    leaf_seed: Vec<u8>,
    future: Vec<Option<Vec<u8>>>, // future[l]: seed of the right sibling subtree of height l
    side: Vec<Vec<u8>>,           // side[l]: off-side child key at level l
}

impl Signer {
    pub fn keygen(lay: Layout, root_seed: &[u8]) -> (Signer, Vec<u8>) {
        let mut future = vec![None; DEPTH];
        let mut side = vec![vec![]; DEPTH];
        let mut s = root_seed.to_vec();
        for lvl in (0..DEPTH).rev() {
            let (a, b) = split(&s);
            side[lvl] = subtree_root(lay, &b, lvl);
            future[lvl] = Some(b);
            s = a;
        }
        let signer = Signer { lay, t: 0, leaf_seed: s, future, side };
        let root = signer.path_keys().pop().unwrap();
        (signer, root)
    }
    /// Own-path keys from the leaf up: own[0] = leaf KES key, own[DEPTH] = root.
    fn path_keys(&self) -> Vec<Vec<u8>> {
        let mut own = vec![self.lay.leaf_vk(&raw_vk(&self.leaf_seed))];
        for l in 0..DEPTH {
            let cur = &own[l];
            let next = if (self.t >> l) & 1 == 0 { h(&[cur, &self.side[l]]) } else { h(&[&self.side[l], cur]) };
            own.push(next);
        }
        own
    }
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let sk = leaf_key(&self.leaf_seed);
        let mut out = Vec::with_capacity(self.lay.sig_len());
        out.extend_from_slice(&sk.sign_deterministic(msg, b"").expect("sign").encode());
        match self.lay {
            Layout::Sum => {
                // SigSumKES sigma vk_0 vk_1, innermost first: both child keys at every level.
                let own = self.path_keys();
                for l in 0..DEPTH {
                    let (a, b) = if (self.t >> l) & 1 == 0 { (&own[l], &self.side[l]) } else { (&self.side[l], &own[l]) };
                    out.extend_from_slice(a);
                    out.extend_from_slice(b);
                }
            }
            _ => {
                // SigCompactSingleKES (sig, own key), then one off-side key per level.
                out.extend_from_slice(&sk.verifying_key().encode());
                for l in 0..DEPTH {
                    out.extend_from_slice(&self.side[l]);
                }
            }
        }
        out
    }
    /// Move to period t+1, overwriting the old leaf seed. Entering a subtree of height l costs 2^l keygens.
    pub fn evolve(&mut self) -> bool {
        if self.t + 1 >= PERIODS {
            return false;
        }
        let lvl = (!self.t).trailing_zeros() as usize;
        let mut cur = self.lay.leaf_vk(&raw_vk(&self.leaf_seed));
        for l in 0..lvl {
            cur = h(&[&self.side[l], &cur]); // we were the right child below lvl
        }
        self.side[lvl] = cur;
        let mut s = self.future[lvl].take().expect("future seed");
        for l in (0..lvl).rev() {
            let (a, b) = split(&s);
            self.side[l] = subtree_root(self.lay, &b, l);
            self.future[l] = Some(b);
            s = a;
        }
        self.leaf_seed = s;
        self.t += 1;
        true
    }
}

fn mldsa_verify(vk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(enc) = EncodedVerifyingKey::<MlDsa44>::try_from(vk) else { return false };
    let Ok(sig) = Signature::<MlDsa44>::try_from(sig) else { return false };
    VerifyingKey::<MlDsa44>::decode(&enc).verify_with_context(msg, b"", &sig)
}

pub fn verify(lay: Layout, root: &[u8], t: u32, msg: &[u8], sig: &[u8]) -> bool {
    if sig.len() != lay.sig_len() || t >= PERIODS {
        return false;
    }
    let (dsig, rest) = sig.split_at(SIG);
    match lay {
        Layout::Sum => {
            // Rebuild bottom-up; at each level the key on t's side must equal the hash from below.
            let mut off = 0;
            let mut cur: Vec<u8> = vec![];
            let mut leaf: &[u8] = &[];
            for l in 0..DEPTH {
                let k = lay.key_len(l);
                let (a, b) = (&rest[off..off + k], &rest[off + k..off + 2 * k]);
                off += 2 * k;
                let mine = if (t >> l) & 1 == 0 { a } else { b };
                if l == 0 {
                    leaf = mine;
                } else if cur != mine {
                    return false;
                }
                cur = h(&[a, b]);
            }
            cur == root && mldsa_verify(leaf, msg, dsig)
        }
        _ => {
            let (raw, mut path) = rest.split_at(VK);
            let mut cur = lay.leaf_vk(raw);
            for l in 0..DEPTH {
                let (sib, tail) = path.split_at(lay.key_len(l));
                cur = if (t >> l) & 1 == 0 { h(&[&cur, sib]) } else { h(&[sib, &cur]) };
                path = tail;
            }
            cur == root && mldsa_verify(raw, msg, dsig)
        }
    }
}

