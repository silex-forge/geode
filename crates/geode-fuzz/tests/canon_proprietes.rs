//! Propriétés de la tâche 6 du jalon G.1 : `decode(encode(v)) == v` pour
//! toute valeur, et `encode(decode(b)) == b` pour tout `b` accepté qui ne
//! contient aucune section impaire inconnue ; avec de telles sections, le
//! ré-encodage en est privé, plus court, et se décode en la même valeur.

// Fichier de test : paniquer est sa façon d'échouer.
#![allow(clippy::unwrap_used, clippy::panic)]

use geode_fuzz::mutate::mutate;
use geode_fuzz::rng::Rng;
use geode_fuzz::schema::Doc;

/// Tirages par propriété (moins sous Miri).
fn cases() -> u32 {
    if cfg!(miri) { 30 } else { 20_000 }
}

#[test]
fn decode_of_encode_is_identity() {
    let mut rng = Rng::new(0x636e_6e31);
    for _ in 0..cases() {
        let value = Doc::arbitrary(&mut rng);
        let bytes = value.encode().unwrap();
        assert_eq!(Doc::decode(&bytes), Ok((value, 0)));
    }
}

#[test]
fn encode_of_accepted_is_identity() {
    let mut rng = Rng::new(0x636e_6e32);
    let (mut accepted, mut with_unknown) = (0u32, 0u32);
    for _ in 0..cases() {
        let mut bytes = Doc::arbitrary(&mut rng).encode().unwrap();
        mutate(&mut rng, &mut bytes);
        let Ok((value, skipped)) = Doc::decode(&bytes) else {
            continue;
        };
        accepted += 1;
        let again = value.encode().unwrap();
        if skipped == 0 {
            assert_eq!(again, bytes, "{value:?}");
        } else {
            with_unknown += 1;
            assert!(again.len() < bytes.len());
            assert_eq!(Doc::decode(&again), Ok((value, 0)));
        }
    }
    // Les mutations laissent passer assez d'entrées pour que la propriété
    // porte (bits retournés dans les valeurs, sections impaires ajoutées).
    if !cfg!(miri) {
        assert!(accepted > 2_000, "acceptées : {accepted}");
        assert!(
            with_unknown > 100,
            "avec sections inconnues : {with_unknown}"
        );
    }
}
