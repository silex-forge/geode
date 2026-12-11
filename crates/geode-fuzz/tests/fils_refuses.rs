//! Repli des fils sous une vraie limite du système (constat M-2 de la
//! relecture de G.1) : `./check.sh` lance ce test, ignoré par défaut, sous
//! `prlimit --nproc` à peine au-dessus des processus déjà lancés. Le
//! système refuse alors la plupart des 64 fils demandés : l'identifiant
//! doit sortir sans panique, identique à celui d'un seul fil. La logique
//! du repli est aussi testée sans limite réelle, par un refus simulé, dans
//! `geode-format` (`threads_fall_back_when_spawning_fails`).

// Fichier de test : paniquer est sa façon d'échouer.
#![allow(clippy::unwrap_used, clippy::panic)]

use geode_format::merkle::{CrystalId, Threads};

#[test]
#[ignore = "lancé par check.sh sous prlimit --nproc"]
fn hashing_survives_refused_threads() {
    let content = vec![0x5a_u8; 16 << 20];
    let expected = CrystalId::of(&content);
    for _ in 0..4 {
        assert_eq!(
            CrystalId::of_parallel(&content, &Threads::new(64)),
            expected
        );
    }
}
