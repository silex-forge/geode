//! Confiance de Géode (jalon G.3) : clés et signatures hybrides (D16),
//! métadonnées des rôles à la manière de TUF (D17 à D19), déroulé du
//! client contre le gel, le retour arrière et le mélange (D20 à D23),
//! épinglage d'un identifiant à un dépôt et un éditeur (D27).
//!
//! Bibliothèque `no_std` + `alloc`, sans `unsafe`, sans panique atteignable
//! depuis une entrée. Toute donnée lue est hostile : décodage strict en
//! encodage canonique (D3, une seule forme acceptée par valeur), chaque
//! liste bornée par une constante nommée avant d'être parcourue, chaque
//! téléchargement borné avant de commencer ([`client::Sink`]).
//!
//! Aucune entrée-sortie : le client demande des octets à un transport
//! abstrait ([`client::Transport`]) et reçoit l'heure de référence de
//! l'appelant.
//!
//! Cryptographie jamais écrite ici : Ed25519 vient de `ed25519-dalek`,
//! SHA-256 de `geode-format` (`sha2`). La moitié post-quantique de la
//! signature hybride passe par le trait [`sig::PostQuantum`] ; tant
//! qu'aucune implantation auditée de SLH-DSA n'existe (Q1), aucune n'est
//! fournie et une clé hybride ne vérifie jamais (échec fermé), et les clés
//! `Ed25519Provisional` sont l'écart provisoire assumé.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod client;
mod error;
/// Fabrique de dépôts de test (clés de test déterministes).
#[cfg(any(test, feature = "fabrique"))]
pub mod fabrique;
pub mod meta;
pub mod sig;

pub use error::{Error, List, RoleKind};

/// Résultat d'une opération de confiance.
pub type Result<T> = core::result::Result<T, Error>;
