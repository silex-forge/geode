//! Campagne courte et déterministe de chaque cible de fuzzing, à chaque
//! `cargo test` : mêmes cas que `geode-fuzz <cible> --iterations N` avec
//! la graine par défaut. Elle mesure aussi ce que chaque cible atteint :
//! toute issue que l'entrée peut provoquer doit sortir au moins une fois
//! (constat M-4 de la relecture de G.1).

// Fichier de test : paniquer est sa façon d'échouer.
#![allow(clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;

use geode_fuzz::rng::Rng;
use geode_fuzz::targets::{TARGETS, Verdict};

const SEED: u64 = 0x6765_6f64_6566_757a;

/// Nombre de cas par issue.
fn campaign(name: &str, cases: u64) -> BTreeMap<Verdict, u64> {
    let (_, target) = TARGETS
        .iter()
        .find(|(known, _)| *known == name)
        .copied()
        .unwrap_or_else(|| panic!("cible inconnue {name}"));
    let mut outcomes = BTreeMap::new();
    for i in 0..cases {
        let seed = SEED.wrapping_add(i);
        match target(&mut Rng::new(seed)) {
            Ok(verdict) => *outcomes.entry(verdict).or_insert(0) += 1,
            Err(message) => panic!("{name} : cas {seed:#x} : {message}"),
        }
    }
    outcomes
}

/// Nombre de cas : `normal`, ou `miri` sous Miri (qui interprète SHA-256).
fn cases(normal: u64, miri: u64) -> u64 {
    if cfg!(miri) { miri } else { normal }
}

/// Vérifie que chaque issue de `expected` sort, et qu'aucune ne prend plus
/// de `max_share` pour cent des cas.
fn assert_reaches(outcomes: &BTreeMap<Verdict, u64>, expected: &[Verdict], max_share: u64) {
    let total: u64 = outcomes.values().sum();
    for verdict in expected {
        assert!(
            outcomes.contains_key(verdict),
            "{verdict:?} jamais atteint : {outcomes:?}"
        );
    }
    for (verdict, count) in outcomes {
        assert!(
            count * 100 <= total * max_share,
            "{verdict:?} prend {count} cas sur {total} : {outcomes:?}"
        );
    }
}

#[test]
fn canon_decode_short_campaign() {
    let outcomes = campaign("canon_decode", cases(20_000, 20));
    if cfg!(miri) {
        return;
    }
    // Toute variante que l'entrée peut provoquer (les autres sont des
    // erreurs de schéma ou d'écriture, ou une version que `Doc` ne lit
    // pas) ; la plus fréquente, `Truncated`, reste sous les deux tiers.
    assert_reaches(
        &outcomes,
        &[
            Verdict::Accepted,
            Verdict::Refused("Truncated"),
            Verdict::Refused("TrailingBytes"),
            Verdict::Refused("InvalidUtf8"),
            Verdict::Refused("DuplicateSection"),
            Verdict::Refused("SectionOrder"),
            Verdict::Refused("UnknownSection"),
            Verdict::Refused("MissingSection"),
        ],
        66,
    );
}

#[test]
fn merkle_verify_block_short_campaign() {
    let outcomes = campaign("merkle_verify_block", cases(2_000, 4));
    if cfg!(miri) {
        return;
    }
    // `BlockTooLong` et `NodeArity` ne viennent pas de `verify_block` (un
    // bloc trop long y est `BlockLength`).
    assert_reaches(
        &outcomes,
        &[
            Verdict::Accepted,
            Verdict::Refused("IndexOutOfRange"),
            Verdict::Refused("BlockLength"),
            Verdict::Refused("ProofLength"),
            Verdict::Refused("Mismatch"),
        ],
        90,
    );
}

#[test]
fn manifest_parse_short_campaign() {
    let outcomes = campaign("manifest_parse", cases(5_000, 6));
    if cfg!(miri) {
        return;
    }
    assert_reaches(
        &outcomes,
        &[
            Verdict::Accepted,
            Verdict::Refused("BadValue"),
            Verdict::Refused("Duplicate"),
            Verdict::Refused("MissingKey"),
            Verdict::Refused("UnknownKey"),
            Verdict::Refused("UnknownSection"),
            Verdict::Refused("Card/Invalid"),
            Verdict::Refused("Card/Limit"),
            Verdict::Refused("Card/Rule"),
            Verdict::Refused("Text/DuplicateKey"),
            Verdict::Refused("Text/BadList"),
        ],
        66,
    );
}

#[test]
fn card_decode_short_campaign() {
    let outcomes = campaign("card_decode", cases(5_000, 6));
    if cfg!(miri) {
        return;
    }
    assert_reaches(
        &outcomes,
        &[
            Verdict::Accepted,
            Verdict::Refused("Card/Canon"),
            Verdict::Refused("Card/Code"),
            Verdict::Refused("Card/Invalid"),
            Verdict::Refused("Card/Limit"),
            Verdict::Refused("Card/Rule"),
        ],
        90,
    );
}

#[test]
fn package_read_short_campaign() {
    let outcomes = campaign("package_read", cases(3_000, 2));
    if cfg!(miri) {
        return;
    }
    assert_reaches(
        &outcomes,
        &[
            Verdict::Accepted,
            Verdict::Refused("Magic"),
            Verdict::Refused("Truncated"),
            Verdict::Refused("Card"),
            Verdict::Refused("Padding"),
            Verdict::Refused("MissingCrystal"),
            Verdict::Refused("DuplicateCrystal"),
            Verdict::Refused("UnexpectedCrystal"),
            Verdict::Refused("LengthMismatch"),
            Verdict::Refused("Corrupt"),
            Verdict::Refused("TrailingBytes"),
        ],
        66,
    );
}

#[test]
fn icon_validate_short_campaign() {
    let outcomes = campaign("icon_validate", cases(20_000, 20));
    if cfg!(miri) {
        return;
    }
    assert_reaches(
        &outcomes,
        &[
            Verdict::Accepted,
            Verdict::Refused("Attribute"),
            Verdict::Refused("Element"),
            Verdict::Refused("Encoding"),
            Verdict::Refused("Root"),
            Verdict::Refused("Syntax"),
            Verdict::Refused("TooDeep"),
            Verdict::Refused("Value"),
        ],
        66,
    );
}
