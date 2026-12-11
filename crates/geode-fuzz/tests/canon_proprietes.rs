//! Propriétés de l'encodage canonique : `decode(encode(v)) == v` pour
//! toute valeur, et `encode(decode(b)) == b` pour tout `b` accepté, sans
//! exception depuis que toute section inconnue est refusée (constat I-1 de
//! la relecture de G.1) : une valeur n'a qu'un encodage accepté.

// Fichier de test : paniquer est sa façon d'échouer.
#![allow(clippy::unwrap_used, clippy::panic)]

use geode_format::canon::CanonError;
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
        assert_eq!(Doc::decode(&bytes), Ok(value));
    }
}

#[test]
fn encode_of_accepted_is_identity() {
    let mut rng = Rng::new(0x636e_6e32);
    let (mut accepted, mut unknown) = (0u32, 0u32);
    for _ in 0..cases() {
        let mut bytes = Doc::arbitrary(&mut rng).encode().unwrap();
        mutate(&mut rng, &mut bytes);
        match Doc::decode(&bytes) {
            Ok(value) => {
                accepted += 1;
                assert_eq!(value.encode().unwrap(), bytes, "{value:?}");
            }
            Err(CanonError::UnknownSection { .. }) => unknown += 1,
            Err(_) => {}
        }
    }
    // Les mutations laissent passer assez d'entrées pour que la propriété
    // porte (bits retournés dans les valeurs), et les sections ajoutées
    // sont bien refusées.
    if !cfg!(miri) {
        assert!(accepted > 2_000, "acceptées : {accepted}");
        assert!(unknown > 100, "sections inconnues refusées : {unknown}");
    }
}

/// Une section ajoutée à un encodage valide, à toute étiquette inconnue
/// qui respecte l'ordre, est refusée : jamais une seconde forme acceptée de
/// la même valeur.
#[test]
fn appended_unknown_section_is_always_refused() {
    let mut rng = Rng::new(0x636e_6e33);
    let steps: u16 = if cfg!(miri) { 4_099 } else { 7 };
    for _ in 0..if cfg!(miri) { 3 } else { 50 } {
        let value = Doc::arbitrary(&mut rng);
        let bytes = value.encode().unwrap();
        let last_known: u16 = if value.note.is_some() {
            7
        } else if value.tags.is_some() {
            4
        } else {
            2
        };
        let mut tag = last_known + 1;
        loop {
            let mut longer = bytes.clone();
            longer.extend_from_slice(&tag.to_le_bytes());
            longer.extend_from_slice(&0u32.to_le_bytes());
            let expected = if tag == 4 || tag == 7 {
                // Section connue, vide : charge refusée, jamais acceptée
                // comme une autre valeur.
                Doc::decode(&longer).err()
            } else {
                Some(CanonError::UnknownSection { tag })
            };
            assert!(Doc::decode(&longer).is_err(), "étiquette {tag}");
            assert_eq!(Doc::decode(&longer).err(), expected, "étiquette {tag}");
            let Some(next) = tag.checked_add(steps) else {
                break;
            };
            tag = next;
        }
    }
}
