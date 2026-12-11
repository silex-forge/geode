//! Outils de test de Géode sur l'hôte : générateur pseudo-aléatoire à
//! graine fixe pour les propriétés et le fuzzing maison.
//!
//! Aucune dépendance tierce : les entrées naissent d'une graine, donc tout
//! échec se rejoue à l'identique à partir de la graine affichée.

#![forbid(unsafe_code)]

pub mod g2;
pub mod g3;
pub mod mutate;
pub mod reference;
pub mod rng;
pub mod schema;
pub mod targets;
