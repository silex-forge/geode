//! Format des cristaux de Géode : arbre de Merkle SHA-256 à blocs de
//! 4 096 octets (décision D1 de la conception) et encodage binaire
//! canonique (décision D3) ; fiche de l'application (D4) et fichier
//! `.geode` (D34).
//!
//! Bibliothèque `no_std` + `alloc`, sans `unsafe`, sans panique atteignable
//! depuis une entrée : toute entrée hostile est refusée par une erreur
//! typée, avec un travail et une mémoire bornés par des constantes nommées.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod canon;
pub mod card;
pub mod merkle;
pub mod package;
pub mod sha256;
pub mod text;

#[cfg(test)]
mod test_util {
    use alloc::string::String;

    /// Écriture hexadécimale minuscule, pour comparer aux vecteurs.
    pub fn hex(bytes: &[u8]) -> String {
        use core::fmt::Write as _;
        let mut out = String::new();
        for byte in bytes {
            let _ = write!(out, "{byte:02x}");
        }
        out
    }
}
