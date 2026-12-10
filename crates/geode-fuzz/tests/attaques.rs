//! Vecteurs d'attaque du jalon G.1 (`tests/attaques/`) : chaque entrée
//! fabriquée doit donner exactement l'issue écrite (variante d'erreur,
//! jamais « une erreur quelconque »).

// Fichier de test : paniquer est sa façon d'échouer.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use geode_format::merkle::{BLOCK_SIZE, CrystalId, MerkleTree, leaf, node, verify_block};
use geode_fuzz::schema::Doc;

const CANON: &str = include_str!("../../../tests/attaques/a6-canon.txt");
const MERKLE: &str = include_str!("../../../tests/attaques/a6-merkle.txt");

/// Lignes utiles d'un fichier de vecteurs, découpées en colonnes.
fn rows(text: &str) -> impl Iterator<Item = Vec<&str>> {
    text.lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .map(|l| l.split('|').map(str::trim).collect())
}

fn unhex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn canon_attack_vectors() {
    let mut count = 0;
    for row in rows(CANON) {
        let [name, hex, expected] = row[..] else {
            panic!("ligne mal formée : {row:?}");
        };
        let outcome = match Doc::decode(&unhex(hex)) {
            Ok((_, skipped)) => format!("accepte {skipped}"),
            Err(error) => format!("{error:?}"),
        };
        assert_eq!(outcome, expected, "vecteur {name}");
        count += 1;
    }
    assert!(count >= 20, "{count} vecteurs");
}

fn seq(len: usize) -> Vec<u8> {
    (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect()
}

#[test]
fn merkle_attack_vectors() {
    let mut count = 0;
    for row in rows(MERKLE) {
        let [name, size, claimed, index, block, proof, id, expected] = row[..] else {
            panic!("ligne mal formée : {row:?}");
        };
        let (blocks, extra) = size.split_once('+').unwrap();
        let blocks: usize = blocks.parse().unwrap();
        if cfg!(miri) && blocks > 8 {
            continue;
        }
        let content = seq(blocks * BLOCK_SIZE + extra.parse::<usize>().unwrap());
        let tree = MerkleTree::build(&content);
        let claimed: u64 = claimed.parse().unwrap();
        let index: u64 = index.parse().unwrap();
        let start = (index as usize * BLOCK_SIZE).min(content.len());
        let genuine = &content[start..content.len().min(start + BLOCK_SIZE)];
        let leaves: Vec<_> = content
            .chunks(BLOCK_SIZE)
            .map(|b| leaf(b).unwrap())
            .collect();
        let block = match block {
            "vrai" => genuine.to_vec(),
            "complete" => {
                let mut padded = genuine.to_vec();
                padded.resize(BLOCK_SIZE, 0);
                padded
            }
            "bit" => {
                let mut changed = genuine.to_vec();
                changed[0] ^= 1;
                changed
            }
            "noeud0" => leaves[..128].iter().flatten().copied().collect(),
            other => panic!("bloc inconnu : {other}"),
        };
        let true_proof = tree.proof(index).unwrap_or_default();
        let proof = match proof {
            "vraie" => true_proof,
            "plus1" => [true_proof, vec![[0; 32]]].concat(),
            "moins1" => true_proof[..true_proof.len() - 1].to_vec(),
            "echange" => [vec![true_proof[1], true_proof[0]], true_proof[2..].to_vec()].concat(),
            "noeud1" => vec![node(&leaves[128..]).unwrap()],
            other => panic!("branche inconnue : {other}"),
        };
        let id = match id {
            "vrai" => tree.id(),
            "racine" => CrystalId::from_root(claimed, &tree.root()),
            other => panic!("identifiant inconnu : {other}"),
        };
        let outcome = match verify_block(&id, claimed, index, &block, &proof) {
            Ok(()) => "Ok".to_owned(),
            Err(error) => format!("{error:?}"),
        };
        assert_eq!(outcome, expected, "vecteur {name}");
        count += 1;
    }
    assert!(count >= if cfg!(miri) { 9 } else { 10 }, "{count} vecteurs");
}
