//! Vecteurs figés de l'arbre de Merkle (`tests/vecteurs/merkle.txt`),
//! calculés par une implantation indépendante en Python (`hashlib`,
//! `tests/vecteurs/generer.py`).

// Fichier de test : paniquer est sa façon d'échouer.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use geode_format::merkle::{CrystalId, MerkleTree};

const VECTORS: &str = include_str!("../../../tests/vecteurs/merkle.txt");

/// Plus grand contenu essayé sous Miri, qui interprète SHA-256 octet par
/// octet : les grands vecteurs y prendraient des heures.
const MIRI_MAX_LEN: usize = 2 * 4096 + 1;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn pattern(name: &str, len: usize) -> Vec<u8> {
    match name {
        "seq" => (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect(),
        "zero" => vec![0; len],
        "abc0" => {
            let mut content = b"abc".to_vec();
            content.resize(len, 0);
            content
        }
        other => panic!("motif inconnu : {other}"),
    }
}

#[test]
fn frozen_vectors_match_independent_implementation() {
    let mut checked = 0;
    for line in VECTORS.lines().filter(|l| !l.starts_with('#')) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [name, len, expected_root, expected_id] = fields[..] else {
            panic!("ligne mal formée : {line}");
        };
        let len: usize = len.parse().unwrap();
        if cfg!(miri) && len > MIRI_MAX_LEN {
            continue;
        }
        let content = pattern(name, len);
        assert_eq!(
            hex(&MerkleTree::build(&content).unbound_root()),
            expected_root,
            "racine de {name} {len}"
        );
        assert_eq!(
            hex(&CrystalId::of(&content).0),
            expected_id,
            "identifiant de {name} {len}"
        );
        checked += 1;
    }
    assert!(checked >= 8, "trop peu de vecteurs lus : {checked}");
}
