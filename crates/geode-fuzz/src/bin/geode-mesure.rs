//! Mesure de débit de l'arbre de Merkle sur l'hôte.
//!
//! Usage : `cargo run --release -p geode-fuzz --bin geode-mesure -- [Mio] [fils…]`
//! (64 Mio et 1, 4, 8 fils par défaut).
//!
//! Mesure, pour chaque nombre de fils, la meilleure de cinq passes de :
//! - `CrystalId::of_parallel` (hachage d'un contenu entier : vérifier un
//!   binaire, D5) ;
//! - `verify_block` sur tous les blocs, chaque fil prenant une part des
//!   index (lecture vérifiée bloc par bloc d'une ressource, D5).
//!
//! Puis, sur un fil : l'identifiant calculé en flux (`IdBuilder`, par
//! morceaux de 64 Kio) et la lecture de tous les blocs avec cache des
//! nœuds établis (`verify_node` une fois par nœud de niveau 1, puis
//! `verify_block_under` pour chacun de ses blocs), à comparer à
//! `verify_block` seul.

// Outil de mesure sur des entrées qu'il fabrique lui-même : l'indexation et
// l'arithmétique y portent sur des tailles connues.
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use std::time::{Duration, Instant};

use geode_format::merkle::{
    BLOCK_SIZE, CrystalId, IdBuilder, MerkleTree, Threads, TrustedNode, verify_block,
    verify_block_under, verify_node,
};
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
    let expected = CrystalId::of(&content);
    let tree = MerkleTree::build(&content);
    let id = tree.id();
    let len = tree.len();
    let blocks = content.len().div_ceil(BLOCK_SIZE);
    let proofs: Vec<_> = (0..blocks as u64)
        .map(|i| tree.proof(i).unwrap_or_default())
        .collect();

    println!("contenu : {mib} Mio, {blocks} blocs ; meilleure de {PASSES} passes");
    println!("fils | of_parallel (Mio/s, ms) | verify_block, tous les blocs (Mio/s, ms)");
    for &workers in &threads {
        let executor = Threads::new(workers);
        let hashing = best(|| assert_eq!(CrystalId::of_parallel(&content, &executor), expected));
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

    let streaming = best(|| {
        let mut builder = IdBuilder::new();
        for part in content.chunks(64 << 10) {
            builder.update(part).unwrap_or_default();
        }
        assert_eq!(builder.finish(), expected);
    });
    let block =
        |index: usize| &content[index * BLOCK_SIZE..content.len().min((index + 1) * BLOCK_SIZE)];
    let alone = best(|| {
        for (index, proof) in proofs.iter().enumerate() {
            assert_eq!(
                verify_block(&id, len, index as u64, block(index), proof),
                Ok(())
            );
        }
    });
    let short: Vec<_> = (0..blocks as u64)
        .map(|i| tree.proof_between(0, i, 1).unwrap_or_default())
        .collect();
    let cached = best(|| {
        let root = TrustedNode::root(&id, len, &tree.unbound_root());
        assert!(root.is_ok(), "racine refusée");
        let Ok(root) = root else { return };
        for (parent, chunk) in short.chunks(128).enumerate() {
            let first = parent * 128;
            let parent = parent as u64;
            let digest = tree.digest(1, parent).unwrap_or_default();
            let up = tree
                .proof_between(1, parent, root.level())
                .unwrap_or_default();
            let node = verify_node(&root, 1, parent, &digest, &up);
            assert!(node.is_ok(), "nœud {parent} refusé");
            let Ok(node) = node else { return };
            for (offset, proof) in chunk.iter().enumerate() {
                let index = first + offset;
                assert_eq!(
                    verify_block_under(&node, index as u64, block(index), proof),
                    Ok(())
                );
            }
        }
    });
    println!(
        "1 fil : IdBuilder en flux {:8.0} Mio/s {:8.2} ms",
        mib_per_s(content.len(), streaming),
        streaming.as_secs_f64() * 1e3
    );
    println!(
        "1 fil : verify_block seul {:8.0} Mio/s {:8.2} ms",
        mib_per_s(content.len(), alone),
        alone.as_secs_f64() * 1e3
    );
    println!(
        "1 fil : sous nœud en cache {:7.0} Mio/s {:8.2} ms",
        mib_per_s(content.len(), cached),
        cached.as_secs_f64() * 1e3
    );
}
