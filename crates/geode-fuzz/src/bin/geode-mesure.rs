//! Mesure de débit de l'arbre de Merkle sur l'hôte.
//!
//! Usage : `cargo run --release -p geode-fuzz --bin geode-mesure -- [Mio] [fils…]`
//! (64 Mio et 1, 4, 8 fils par défaut).
//!
//! Mesure, pour chaque nombre de fils, la meilleure de cinq passes de :
//! - `root_parallel` (hachage d'un contenu entier : vérifier un binaire,
//!   D5) ;
//! - `verify_block` sur tous les blocs, chaque fil prenant une part des
//!   index (lecture vérifiée bloc par bloc d'une ressource, D5).

// Outil de mesure sur des entrées qu'il fabrique lui-même : l'indexation et
// l'arithmétique y portent sur des tailles connues.
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use std::time::{Duration, Instant};

use geode_format::merkle::{BLOCK_SIZE, MerkleTree, Threads, root, root_parallel, verify_block};
use geode_fuzz::rng::Rng;

/// Passes par mesure ; la meilleure est gardée.
const PASSES: usize = 5;

fn best(mut pass: impl FnMut()) -> Duration {
    (0..PASSES)
        .map(|_| {
            let start = Instant::now();
            pass();
            start.elapsed()
        })
        .min()
        .unwrap_or_default()
}

fn mib_per_s(bytes: usize, time: Duration) -> f64 {
    bytes as f64 / (1024.0 * 1024.0) / time.as_secs_f64()
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mib: usize = args.next().and_then(|a| a.parse().ok()).unwrap_or(64);
    let mut threads: Vec<usize> = args.filter_map(|a| a.parse().ok()).collect();
    if threads.is_empty() {
        threads = vec![1, 4, 8];
    }
    let content = Rng::new(42).bytes(mib << 20);
    let expected = root(&content);
    let tree = MerkleTree::build(&content);
    let id = tree.id();
    let len = tree.len();
    let blocks = content.len().div_ceil(BLOCK_SIZE);
    let proofs: Vec<_> = (0..blocks as u64)
        .map(|i| tree.proof(i).unwrap_or_default())
        .collect();

    println!("contenu : {mib} Mio, {blocks} blocs ; meilleure de {PASSES} passes");
    println!("fils | root_parallel (Mio/s, ms) | verify_block, tous les blocs (Mio/s, ms)");
    for &workers in &threads {
        let executor = Threads::new(workers);
        let hashing = best(|| assert_eq!(root_parallel(&content, &executor), expected));
        let verifying = best(|| {
            let per = blocks.div_ceil(workers);
            std::thread::scope(|scope| {
                for part in 0..workers {
                    let (content, proofs) = (&content, &proofs);
                    scope.spawn(move || {
                        let parts = proofs.iter().enumerate().skip(part * per).take(per);
                        for (index, proof) in parts {
                            let start = index * BLOCK_SIZE;
                            let block = &content[start..content.len().min(start + BLOCK_SIZE)];
                            let ok = verify_block(&id, len, index as u64, block, proof);
                            assert_eq!(ok, Ok(()));
                        }
                    });
                }
            });
        });
        println!(
            "{workers:4} | {:8.0} Mio/s {:8.2} ms | {:8.0} Mio/s {:8.2} ms",
            mib_per_s(content.len(), hashing),
            hashing.as_secs_f64() * 1e3,
            mib_per_s(content.len(), verifying),
            verifying.as_secs_f64() * 1e3,
        );
    }
}
