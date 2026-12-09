//! The whole block header with post-quantum keys: what each layout comes to against MBHS-01.
//!
//! Builds Conway block headers as CBOR, with real signatures wherever a signature appears:
//! the KES signature from this crate's three ML-DSA-44 layouts (and Ed25519 sizes for today),
//! the operational certificate's cold-key signature and the issuer key from Ed25519, ML-DSA-44
//! (FIPS 204) or Falcon-512 (FN-DSA draft), and the VRF from today's ECVRF sizes or a stated
//! post-quantum assumption. Then it tries the two layout changes that move key material out of
//! the header: a hash of the cold key in place of the key, and the operational certificate
//! registered on chain at each KES rotation in place of carrying it in every header.
//!
//!     cargo run --release --bin header

use ed25519_dalek::{Signer as _, SigningKey as EdKey};
use fn_dsa::{
    DOMAIN_NONE, FN_DSA_LOGN_512, HASH_ID_RAW, KeyPairGenerator, KeyPairGeneratorStandard,
    SigningKey as _, SigningKeyStandard, VerifyingKey as _, VerifyingKeyStandard, sign_key_size,
    signature_size, vrfy_key_size,
};
use kespq::{DEPTH, HASH, Layout, Signer, h, verify};
use ml_dsa::{B32, ExpandedSigningKey, MlDsa44};
use rand_core::OsRng;

const MBHS_01: usize = 5000;

// ---- CBOR, definite lengths as in Conway headers ----
fn head(major: u8, n: u64) -> Vec<u8> {
    let m = major << 5;
    match n {
        0..=23 => vec![m | n as u8],
        24..=0xff => vec![m | 24, n as u8],
        0x100..=0xffff => [vec![m | 25], (n as u16).to_be_bytes().to_vec()].concat(),
        0x1_0000..=0xffff_ffff => [vec![m | 26], (n as u32).to_be_bytes().to_vec()].concat(),
        _ => [vec![m | 27], n.to_be_bytes().to_vec()].concat(),
    }
}
fn uint(n: u64) -> Vec<u8> {
    head(0, n)
}
fn bytes(b: &[u8]) -> Vec<u8> {
    [head(2, b.len() as u64), b.to_vec()].concat()
}
fn array(items: &[Vec<u8>]) -> Vec<u8> {
    [head(4, items.len() as u64), items.concat()].concat()
}

// ---- cold keys ----
#[derive(Clone, Copy, PartialEq)]
enum Cold {
    Ed25519,
    MlDsa44,
    Falcon512,
}
struct ColdKey {
    vk: Vec<u8>,
    sign: Box<dyn Fn(&[u8]) -> Vec<u8>>,
}
fn cold_key(c: Cold) -> ColdKey {
    match c {
        Cold::Ed25519 => {
            let seed: [u8; 32] = h(&[b"ed25519 cold key"]).try_into().unwrap();
            let k = EdKey::from_bytes(&seed);
            ColdKey { vk: k.verifying_key().to_bytes().to_vec(), sign: Box::new(move |m| k.sign(m).to_bytes().to_vec()) }
        }
        Cold::MlDsa44 => {
            let seed: [u8; 32] = h(&[b"cold key"]).try_into().unwrap();
            let seed: B32 = seed.into();
            let k = ExpandedSigningKey::<MlDsa44>::from_seed(&seed);
            let vk = k.verifying_key().encode().to_vec();
            ColdKey { vk, sign: Box::new(move |m| k.sign_deterministic(m, b"").unwrap().encode().to_vec()) }
        }
        Cold::Falcon512 => {
            let mut kg = KeyPairGeneratorStandard::default();
            let mut sk = vec![0u8; sign_key_size(FN_DSA_LOGN_512)];
            let mut vk = vec![0u8; vrfy_key_size(FN_DSA_LOGN_512)];
            kg.keygen(FN_DSA_LOGN_512, &mut OsRng, &mut sk, &mut vk);
            let vk2 = vk.clone();
            ColdKey {
                vk,
                sign: Box::new(move |m| {
                    let mut k = SigningKeyStandard::decode(&sk).unwrap();
                    let mut sig = vec![0u8; signature_size(FN_DSA_LOGN_512)];
                    k.sign(&mut OsRng, &DOMAIN_NONE, &HASH_ID_RAW, m, &mut sig);
                    assert!(VerifyingKeyStandard::decode(&vk2).unwrap().verify(&sig, &DOMAIN_NONE, &HASH_ID_RAW, m));
                    sig
                }),
            }
        }
    }
}

// ---- KES ----
#[derive(Clone, Copy, PartialEq)]
enum Kes {
    Ed25519Sum,
    MlDsa(Layout),
    /// CompactSumKES with hashed leaf keys over Falcon-512 leaves: a real Falcon-512 signature
    /// and key plus 6 sibling hashes (sized, not run through a KES verifier).
    FalconHashed,
}

/// A KES signature over the header body: real ML-DSA-44 KES signatures from this crate.
fn kes_sign(k: Kes, body: &[u8]) -> Vec<u8> {
    match k {
        // Sum6 with Ed25519 leaves: 64 + 6 x 2 x 32 = 448 bytes. Size only.
        Kes::Ed25519Sum => vec![0x5a; 64 + 2 * 32 * DEPTH],
        Kes::MlDsa(lay) => {
            let seed = h(&[b"kes seed"]);
            let (signer, root) = Signer::keygen(lay, &seed);
            let sig = signer.sign(body);
            assert!(verify(lay, &root, 0, body, &sig));
            sig
        }
        Kes::FalconHashed => {
            let k = cold_key(Cold::Falcon512);
            [(k.sign)(body), k.vk.clone(), vec![0x5a; HASH * DEPTH]].concat()
        }
    }
}

// ---- the header ----
#[derive(Clone, Copy, PartialEq)]
enum Vrf {
    /// ECVRF as today: 32-byte key, 64-byte output, 80-byte proof.
    Ecvrf,
    /// Assumption: iVRF (Esgin et al., ASIA CCS 2023, eprint 2022/993), 608 bytes per evaluation
    /// as the authors' comparison gives it, here as a 32-byte output and a 576-byte proof, with a
    /// 32-byte key (a Merkle root).
    IvrfAssumed,
}

struct Layout2 {
    name: &'static str,
    kes: Kes,
    cold: Cold,
    /// The header carries a 32-byte hash of the cold key; the key itself is in the pool registration.
    key_hash: bool,
    /// The operational certificate is registered on chain per KES rotation; the header carries
    /// only its sequence number.
    opcert_on_chain: bool,
    vrf: Vrf,
}

fn header(l: &Layout2) -> (usize, Vec<(&'static str, usize)>) {
    let cold = cold_key(l.cold);
    let hot_vkey = h(&[b"KES root"]); // 32 bytes in every layout: the root of the KES tree
    let (seq, kes_period) = (7u64, 1350u64);
    // the operational certificate's message: hot vkey || counter || period (cardano-ledger OCertSignable)
    let ocert_msg = [hot_vkey.clone(), seq.to_be_bytes().to_vec(), kes_period.to_be_bytes().to_vec()].concat();
    let sigma = (cold.sign)(&ocert_msg);
    let issuer = if l.key_hash { bytes(&h(&[&cold.vk])) } else { bytes(&cold.vk) };
    let opcert = if l.opcert_on_chain {
        array(&[uint(seq)])
    } else {
        array(&[bytes(&hot_vkey), uint(seq), uint(kes_period), bytes(&sigma)])
    };
    let (vrf_vkey, vrf_result) = match l.vrf {
        Vrf::Ecvrf => (bytes(&[0x11; 32]), array(&[bytes(&[0x22; 64]), bytes(&[0x33; 80])])),
        Vrf::IvrfAssumed => (bytes(&[0x11; 32]), array(&[bytes(&[0x22; 32]), bytes(&[0x33; 576])])),
    };
    let fields: Vec<(&'static str, Vec<u8>)> = vec![
        ("block number", uint(13_000_000)),
        ("slot", uint(175_000_000)),
        ("previous hash", bytes(&[0x44; 32])),
        ("issuer key", issuer),
        ("VRF key", vrf_vkey),
        ("VRF output and proof", vrf_result),
        ("body size", uint(90_000)),
        ("body hash", bytes(&[0x55; 32])),
        ("operational certificate", opcert),
        ("protocol version", array(&[uint(10), uint(0)])),
    ];
    let body = array(&fields.iter().map(|f| f.1.clone()).collect::<Vec<_>>());
    let kes = bytes(&kes_sign(l.kes, &body));
    let total = array(&[body.clone(), kes.clone()]).len();
    let mut parts: Vec<(&'static str, usize)> = fields.iter().map(|f| (f.0, f.1.len())).collect();
    parts.push(("KES signature", kes.len()));
    (total, parts)
}

fn main() {
    use Cold::*;
    use Layout::*;
    let rows = [
        Layout2 { name: "Today: Ed25519 KES, cold key and opcert; ECVRF", kes: Kes::Ed25519Sum, cold: Ed25519, key_hash: false, opcert_on_chain: false, vrf: Vrf::Ecvrf },
        Layout2 { name: "KES ML-DSA-44, SumKES (#1341 as proposed)", kes: Kes::MlDsa(Sum), cold: Ed25519, key_hash: false, opcert_on_chain: false, vrf: Vrf::Ecvrf },
        Layout2 { name: "KES ML-DSA-44, CompactSumKES ported as is", kes: Kes::MlDsa(Compact), cold: Ed25519, key_hash: false, opcert_on_chain: false, vrf: Vrf::Ecvrf },
        Layout2 { name: "KES ML-DSA-44, compact with hashed leaf key", kes: Kes::MlDsa(Hashed), cold: Ed25519, key_hash: false, opcert_on_chain: false, vrf: Vrf::Ecvrf },
        Layout2 { name: "+ ML-DSA-44 cold key: opcert signature, key in header", kes: Kes::MlDsa(Hashed), cold: MlDsa44, key_hash: false, opcert_on_chain: false, vrf: Vrf::Ecvrf },
        Layout2 { name: "+ ML-DSA-44 cold key: opcert signature, key hash in header", kes: Kes::MlDsa(Hashed), cold: MlDsa44, key_hash: true, opcert_on_chain: false, vrf: Vrf::Ecvrf },
        Layout2 { name: "+ Falcon-512 cold key: opcert signature, key in header", kes: Kes::MlDsa(Hashed), cold: Falcon512, key_hash: false, opcert_on_chain: false, vrf: Vrf::Ecvrf },
        Layout2 { name: "+ Falcon-512 cold key: opcert signature, key hash in header", kes: Kes::MlDsa(Hashed), cold: Falcon512, key_hash: true, opcert_on_chain: false, vrf: Vrf::Ecvrf },
        Layout2 { name: "+ ML-DSA-44 cold key: key hash, opcert on chain", kes: Kes::MlDsa(Hashed), cold: MlDsa44, key_hash: true, opcert_on_chain: true, vrf: Vrf::Ecvrf },
        Layout2 { name: "  and a post-quantum VRF (iVRF, assumed 608 B)", kes: Kes::MlDsa(Hashed), cold: MlDsa44, key_hash: true, opcert_on_chain: true, vrf: Vrf::IvrfAssumed },
        Layout2 { name: "KES Falcon-512 (hashed leaf), Falcon-512 cold key in header", kes: Kes::FalconHashed, cold: Falcon512, key_hash: false, opcert_on_chain: false, vrf: Vrf::Ecvrf },
        Layout2 { name: "  and a post-quantum VRF (iVRF, assumed 608 B)", kes: Kes::FalconHashed, cold: Falcon512, key_hash: false, opcert_on_chain: false, vrf: Vrf::IvrfAssumed },
        Layout2 { name: "KES Falcon-512, key hash, opcert on chain, iVRF assumed", kes: Kes::FalconHashed, cold: Falcon512, key_hash: true, opcert_on_chain: true, vrf: Vrf::IvrfAssumed },
    ];
    println!("Conway block header as CBOR; MBHS-01 caps headers at {MBHS_01} bytes.\n");
    println!("| Layout | Header | KES signature | Issuer key | Opcert | VRF | Under {MBHS_01}? |");
    println!("|---|---|---|---|---|---|---|");
    for r in &rows {
        let (total, parts) = header(r);
        let get = |n: &str| parts.iter().find(|p| p.0 == n).unwrap().1;
        println!(
            "| {} | {} | {} | {} | {} | {} | {} |",
            r.name,
            total,
            get("KES signature"),
            get("issuer key"),
            get("operational certificate"),
            get("VRF key") + get("VRF output and proof"),
            if total <= MBHS_01 { "yes" } else { "no" }
        );
    }
    let (_, today) = header(&rows[0]);
    println!("\nToday's header, field by field (CBOR bytes): {today:?}");
}
