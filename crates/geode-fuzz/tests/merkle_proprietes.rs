//! Propriété de la tâche 3 du jalon G.1 : pour tout contenu d'au plus
//! 2 Mio et tout index, la vérification du bloc réussit ; elle échoue si
//! l'on change un octet du bloc, de la branche, l'index ou la longueur.

// Fichier de test : paniquer est sa façon d'échouer.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use geode_format::merkle::{BLOCK_SIZE, MerkleError, MerkleTree, block_count, verify_block};
use geode_fuzz::rng::Rng;

/// Plus grand contenu essayé (2 Mio).
const MAX_LEN: usize = 2 << 20;

fn block(content: &[u8], index: u64) -> &[u8] {
    let start = index as usize * BLOCK_SIZE;
    &content[start..content.len().min(start + BLOCK_SIZE)]
}

/// Longueurs essayées : les bornes de la forme de l'arbre, puis des
/// longueurs tirées au hasard (graine fixe). Sous Miri, deux petites.
fn lengths(rng: &mut Rng) -> Vec<usize> {
    if cfg!(miri) {
        return vec![1, BLOCK_SIZE + 1];
    }
    let mut lengths = vec![
        1,
        BLOCK_SIZE - 1,
        BLOCK_SIZE,
        BLOCK_SIZE + 1,
        128 * BLOCK_SIZE - 1,
        128 * BLOCK_SIZE,
        128 * BLOCK_SIZE + 1,
        129 * BLOCK_SIZE,
        MAX_LEN,
    ];
    lengths.extend((0..16).map(|_| 1 + rng.index(MAX_LEN)));
    lengths
}

#[test]
fn every_block_verifies_and_every_change_is_refused() {
    let mut rng = Rng::new(0x6765_6f64_6531);
    for len in lengths(&mut rng) {
        let content = rng.bytes(len);
        let tree = MerkleTree::build(&content);
        let id = tree.id();
        let len = len as u64;
        let blocks = block_count(len);
        for index in 0..blocks {
            let b = block(&content, index);
            let proof = tree.proof(index).unwrap();
            assert_eq!(verify_block(&id, len, index, b, &proof), Ok(()));

            // Un octet du bloc.
            let mut bad = b.to_vec();
            bad[rng.index(b.len())] ^= 1 << rng.below(8);
            assert_eq!(
                verify_block(&id, len, index, &bad, &proof),
                Err(MerkleError::Mismatch)
            );

            // Un octet de la branche.
            if !proof.is_empty() {
                let mut bad = proof.clone();
                bad[rng.index(proof.len())][rng.index(32)] ^= 1 << rng.below(8);
                assert_eq!(
                    verify_block(&id, len, index, b, &bad),
                    Err(MerkleError::Mismatch)
                );
            }

            // Un autre index.
            let other = (index + 1 + rng.below(blocks + 1)) % (blocks + 1);
            if other != index {
                assert!(verify_block(&id, len, other, b, &proof).is_err());
            }

            // Une autre longueur.
            let delta = 1 + rng.below(2 * BLOCK_SIZE as u64);
            for other in [len.saturating_sub(delta), len + delta] {
                if other != len {
                    assert!(verify_block(&id, other, index, b, &proof).is_err());
                }
            }
        }
    }
}
