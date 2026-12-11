//! Manifeste d'application de Silex pour Géode : lecteur du format texte
//! (\[E3\] 6.1), compilation en fiche (D3, D4), contrôle des catalogues de
//! textes et validation de l'icône (D12).
//!
//! Bibliothèque `no_std` + `alloc`, sans `unsafe`, sans panique atteignable
//! depuis une entrée : toute entrée hostile est refusée par une erreur
//! typée, avec un travail et une mémoire bornés par des constantes nommées.
//! Réutilisable par Silex (le lecteur `silex-manifest` n'existe pas encore :
//! ses règles sont écrites dans [`text`] et proposées à Silex).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod catalog;
pub mod compile;
pub mod icon;
pub mod text;

pub use compile::{CompileError, FileInfo, compile};

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use geode_format::card::Card;
    use geode_format::merkle::CrystalId;

    use crate::{FileInfo, compile};

    /// Manifeste minimal valide.
    pub const HELLO: &str = "\
id = org.silex.hello
publisher = silex
version = 0.1.0
release = 1
binary = hello
icon = icon.svg
[requires]
abi = 1.0
arch = x86_64
[quota]
memory = 16M
cpu = 10%
cpus = 1
config = 0
cache = 0
data = 0
[l10n]
languages = [fr]
fallback = fr
";

    /// Fiche de [`HELLO`].
    pub fn hello_card() -> Card {
        let file = |path: &str| FileInfo {
            path: path.into(),
            size: 10,
            id: CrystalId([1; 32]),
        };
        compile(
            HELLO.as_bytes(),
            &[file("hello"), file("icon.svg"), file("l10n/fr.ftl")],
        )
        .unwrap()
    }

    #[test]
    fn hello_compiles() {
        assert_eq!(hello_card().id, "org.silex.hello");
    }
}
