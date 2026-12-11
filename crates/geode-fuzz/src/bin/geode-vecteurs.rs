//! Imprime des empreintes, des branches et des nœuds calculés par
//! geode-format, pour confrontation avec l'implantation Python
//! indépendante `tests/vecteurs/independant.py` (versée depuis la relecture
//! de G.1). Format des lignes : voir ce script. `./check.sh` enchaîne les
//! deux.

// Outil sur des entrées qu'il fabrique lui-même : l'indexation et
// l'arithmétique y portent sur des tailles connues.
#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use geode_format::merkle::{CrystalId, IdBuilder, MerkleTree, depth};
use geode_format::sha256::{Sha256, sha256};

/// Motif des contenus, le même que dans `independant.py`.
fn seq(len: usize) -> Vec<u8> {
    (0..len).map(|i| ((i * 7 + 3) % 253) as u8).collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn flat(digests: &[[u8; 32]]) -> String {
    hex(&digests.iter().flatten().copied().collect::<Vec<u8>>())
}

fn main() {
    // SHA-256 : toutes les longueurs de 0 à 300 (frontières 55/56/63/64/119/120…).
    for len in 0..=300 {
        println!("sha seq {len} {}", hex(&sha256(&seq(len))));
    }
    // Message de plus de 2³² bits (512 Mio + 37 octets), fourni par morceaux.
    let big: u64 = (1u64 << 29) + 37;
    let chunk: Vec<u8> = (0..65536u32).map(|i| (i % 256) as u8).collect();
    let mut hasher = Sha256::new();
    let mut done = 0u64;
    while done < big {
        let n = (big - done).min(chunk.len() as u64) as usize;
        hasher.update(&chunk[..n]);
        done += n as u64;
    }
    println!("sha ramp {big} {}", hex(&hasher.finalize()));

    // Arbre : longueurs aux frontières de forme, dont la profondeur 3.
    let b = 4096usize;
    let lens = [
        0,
        1,
        4095,
        4096,
        4097,
        8191,
        8192,
        8193,
        127 * b,
        128 * b - 1,
        128 * b,
        128 * b + 1,
        129 * b + 4095,
        255 * b + 1,
        256 * b,
        256 * b + 1,
        128 * 128 * b,
        128 * 128 * b + 1,
        128 * 128 * b + 129 * b + 7,
        1_000_003,
    ];
    for &len in &lens {
        let content = seq(len);
        let tree = MerkleTree::build(&content);
        let id = CrystalId::of(&content);
        assert_eq!(tree.id(), id);
        // L'identifiant calculé en flux est le même, en morceaux irréguliers.
        let mut stream = IdBuilder::new();
        for part in content.chunks(65_537) {
            stream.update(part).unwrap_or_default();
        }
        assert_eq!(stream.finish(), id);
        println!("id {len} {} {}", hex(&tree.unbound_root()), hex(&id.0));
    }

    // Branches complètes, branches entre niveaux et nœuds internes.
    for &(len, index) in &[
        (3 * b, 1u64),
        (129 * b + 4095, 0),
        (129 * b + 4095, 128),
        (128 * 128 * b + 129 * b + 7, 0),
        (128 * 128 * b + 129 * b + 7, 16_384 + 128),
        (128 * 128 * b + 129 * b + 7, 12_345),
    ] {
        let content = seq(len);
        let tree = MerkleTree::build(&content);
        let proof = tree.proof(index).unwrap_or_default();
        println!("proof {len} {index} {}", flat(&proof));
        let height = depth(len as u64);
        for level in 0..height {
            let at = index / 128u64.pow(level);
            for top in level + 1..=height {
                let between = tree.proof_between(level, at, top).unwrap_or_default();
                println!("between {len} {level} {at} {top} {}", flat(&between));
            }
            let digest = tree.digest(level + 1, at / 128).unwrap_or_default();
            println!("node {len} {} {} {}", level + 1, at / 128, hex(&digest));
        }
    }
}
