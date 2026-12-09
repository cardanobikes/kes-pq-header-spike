//! Runs the three KES layouts over all 64 periods: sizes, verification, tampering, timings.

use kespq::*;
use std::time::Instant;

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

fn run(lay: Layout) {
    let seed = h(&[b"kes-pq-header spike seed"]);
    let a = Instant::now();
    let (mut signer, root) = Signer::keygen(lay, &seed);
    let keygen_ms = a.elapsed().as_secs_f64() * 1e3;
    assert_eq!(root, subtree_root(lay, &seed, DEPTH), "root from path = root from tree");

    let (mut sign_us, mut verify_us, mut evolve) = (vec![], vec![], vec![]);
    let mut sigs = vec![];
    for t in 0..PERIODS {
        let msg = h(&[b"header body", &t.to_be_bytes()]);
        let a = Instant::now();
        let sig = signer.sign(&msg);
        sign_us.push(a.elapsed().as_secs_f64() * 1e6);
        assert_eq!(sig.len(), lay.sig_len(), "constant length");
        for _ in 0..10 {
            let a = Instant::now();
            assert!(verify(lay, &root, t, &msg, &sig), "period {t} verifies");
            verify_us.push(a.elapsed().as_secs_f64() * 1e6);
        }
        sigs.push((t, msg, sig));
        let a = Instant::now();
        signer.evolve();
        evolve.push((t, a.elapsed().as_secs_f64() * 1e3));
    }

    let (t, msg, sig) = &sigs[37];
    let n = sig.len();
    let mut bad: Vec<(&str, bool)> = vec![
        ("next period", verify(lay, &root, t + 1, msg, sig)),
        ("other period", verify(lay, &root, t ^ 4, msg, sig)),
    ];
    for (what, pos) in [("signature byte", 5), ("own key byte", SIG + 7), ("level-0 key byte", SIG + VK + 3), ("last byte", n - 1)] {
        let mut s2 = sig.clone();
        s2[pos] ^= 1;
        bad.push((what, verify(lay, &root, *t, msg, &s2)));
    }
    let mut m2 = msg.clone();
    m2[0] ^= 1;
    bad.push(("message", verify(lay, &root, *t, &m2, sig)));
    bad.push(("1 byte short", verify(lay, &root, *t, msg, &sig[..n - 1])));
    bad.push(("1 byte long", verify(lay, &root, *t, msg, &[sig.as_slice(), &[0]].concat())));
    bad.push(("period 38's signature", verify(lay, &root, *t, msg, &sigs[38].2)));
    let accepted: Vec<&str> = bad.iter().filter(|x| x.1).map(|x| x.0).collect();

    let worst = evolve.iter().cloned().fold((0, 0.0), |a, b| if b.1 > a.1 { b } else { a });
    let mean_evolve = evolve.iter().map(|x| x.1).sum::<f64>() / evolve.len() as f64;
    println!("{}", lay.name());
    println!("  signature: {} bytes at all {PERIODS} periods (Ed25519 leaves: {})", lay.sig_len(), lay.ed25519_len());
    println!("  tampered inputs rejected: {}/{}{}", bad.len() - accepted.len(), bad.len(),
        if accepted.is_empty() { String::new() } else { format!("  ACCEPTED: {accepted:?}") });
    println!("  verify median {:.0} us | sign median {:.0} us | keygen {keygen_ms:.1} ms | evolve mean {mean_evolve:.2} ms, worst {:.1} ms at {}->{}",
        median(verify_us), median(sign_us), worst.1, worst.0, worst.0 + 1);
}

fn main() {
    println!("ML-DSA-44 leaves, depth {DEPTH} ({PERIODS} periods), Blake2b-256; MBHS-01 cap 5,000 bytes\n");
    for lay in [Layout::Sum, Layout::Compact, Layout::Hashed] {
        run(lay);
    }
}
