//! Campagne courte et déterministe de chaque cible de fuzzing, à chaque
//! `cargo test` : mêmes cas que `geode-fuzz <cible> --iterations N` avec
//! la graine par défaut.

// Fichier de test : paniquer est sa façon d'échouer.
#![allow(clippy::panic, clippy::arithmetic_side_effects)]

use geode_fuzz::rng::Rng;
use geode_fuzz::targets::{TARGETS, Verdict};

const SEED: u64 = 0x6765_6f64_6566_757a;

fn campaign(name: &str, cases: u64) -> (u64, u64) {
    let (_, target) = TARGETS
        .iter()
        .find(|(known, _)| *known == name)
        .copied()
        .unwrap_or_else(|| panic!("cible inconnue {name}"));
    let mut accepted = 0;
    for i in 0..cases {
        let seed = SEED.wrapping_add(i);
        match target(&mut Rng::new(seed)) {
            Ok(Verdict::Accepted) => accepted += 1,
            Ok(Verdict::Refused) => {}
            Err(message) => panic!("{name} : cas {seed:#x} : {message}"),
        }
    }
    (accepted, cases - accepted)
}

/// Nombre de cas : `normal`, ou `miri` sous Miri (qui interprète SHA-256).
fn cases(normal: u64, miri: u64) -> u64 {
    if cfg!(miri) { miri } else { normal }
}

#[test]
fn canon_decode_short_campaign() {
    let (accepted, refused) = campaign("canon_decode", cases(20_000, 20));
    // La campagne exerce les deux issues.
    assert!(accepted > 0 && refused > 0, "{accepted} / {refused}");
}

#[test]
fn merkle_verify_block_short_campaign() {
    let (accepted, refused) = campaign("merkle_verify_block", cases(1_000, 4));
    if !cfg!(miri) {
        assert!(refused > 0, "{accepted} / {refused}");
    }
}
