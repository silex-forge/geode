//! Propriété de la tâche 4 du jalon G.1 : l'identifiant haché en
//! parallèle est égal à l'octet à celui d'un seul fil, et à celui calculé
//! en flux, pour 1 à 16 fils, quel que soit le contenu.

// Fichier de test : paniquer est sa façon d'échouer.
#![allow(clippy::unwrap_used, clippy::panic, clippy::arithmetic_side_effects)]

use geode_format::merkle::{BLOCK_SIZE, CrystalId, IdBuilder, Threads};
use geode_fuzz::rng::Rng;

#[test]
fn parallel_root_is_identical_for_1_to_16_threads() {
    let mut rng = Rng::new(0x7061_7261_6c6c);
    // Sous Miri, un petit contenu et quelques nombres de fils.
    let (cases, max_len, threads) = if cfg!(miri) {
        (1, 3 * BLOCK_SIZE, vec![1, 2, 3])
    } else {
        (24, 3 << 20, (1..=16).collect())
    };
    for case in 0..cases {
        // Bornes de forme d'abord, puis des longueurs tirées.
        let len = match case {
            0 => 3 * BLOCK_SIZE,
            1 => 129 * BLOCK_SIZE + 1,
            _ => rng.index(max_len + 1),
        };
        let content = rng.bytes(len.min(max_len));
        let expected = CrystalId::of(&content);
        let mut stream = IdBuilder::new();
        for part in content.chunks(rng.index(3 * BLOCK_SIZE) + 1) {
            stream.update(part).unwrap();
        }
        assert_eq!(stream.finish(), expected, "longueur {len}, en flux");
        for &workers in &threads {
            let executor = Threads::new(workers);
            assert_eq!(
                CrystalId::of_parallel(&content, &executor),
                expected,
                "longueur {len}, {workers} fils"
            );
        }
    }
}
