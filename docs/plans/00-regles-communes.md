# Règles communes à tous les jalons de Géode

S'appliquent à chaque plan de ce dossier ; un plan ne les répète pas.
Les références **Dn** (décisions), **Xn** (exigences envers les autres
projets), **An** (attaquants), **Qn** (questions ouvertes) et les
abréviations **[E3]**, **[E6]**, **[E7]** (documents d'étape de Silex)
sont celles de la [conception](../design/conception.md) et des
[questions ouvertes](../design/questions-ouvertes.md).

## Versions

Le jalon G.1 a livré 0.2.0 ; les corrections de sa relecture
indépendante, qui changent le format (toute section inconnue refusée),
ont pris la version mineure 0.3.0. Depuis, le jalon G.N livre la version
**0.(N+2).0** de Géode. Chaque commit intermédiaire d'un jalon est une
version de correctif (0.(N+2).x) avec son entrée dans `CHANGELOG.md` et
`VERSION` à jour, dans le même commit.

| Jalon | Version | Plan |
|---|---|---|
| G.1 | 0.2.0 | [Encodage canonique et arbre de Merkle](g1-format-merkle.md) |
| relecture de G.1 | 0.3.0 | corrections des dix constats (voir `CHANGELOG.md`) |
| G.2 | 0.4.0 | [Fiche et paquet `.geode`](g2-fiche-paquet.md) |
| G.3 | 0.5.0 | [Confiance : signatures et rôles](g3-confiance.md) |
| G.4 | 0.6.0 | [Journal de transparence](g4-journal.md) |
| G.5 | 0.7.0 | [Dépôt statique, outils de l'éditeur et service du dépôt](g5-depot-outils.md) |
| G.6 | 0.8.0 | [Transactions et client de bout en bout sur l'hôte](g6-transactions.md) |
| G.7 | 0.9.0 | [Politique de mise à jour, canaux, plusieurs utilisateurs](g7-politique-maj.md) |
| G.8 | 0.10.0 | [Mise à jour du système, sur l'hôte](g8-systeme-hote.md) |
| G.9 | 0.11.0 | [Géode sur Silex, en texte, depuis un support local](g9-silex-texte.md) |
| G.10 | 0.12.0 | [Constructions reproductibles avec Pyrite](g10-reproductibilite.md) |
| G.11 | 0.13.0 | [Magasin graphique et consentement du système](g11-magasin-graphique.md) |
| G.12 | 0.14.0 | [Mise à jour du système, sur Silex, hors ligne](g12-systeme-silex.md) |
| G.13 | 0.15.0 | [Réseau : téléchargements et mises à jour en ligne](g13-reseau.md) |
| G.14 | 0.16.0 | [Démarrage vérifié](g14-demarrage-verifie.md) |

G.1 à G.7 se font **entièrement sur l'hôte** et ne dépendent d'aucun
autre projet ; G.8 se fait sur l'hôte aussi, avec la crate
`galet-bootctl` de Galet. G.9 et suivants attendent les jalons de Silex,
Galet, Jaspe et Pyrite cités dans chaque plan (tableau X1 à X15 de la
[conception](../design/conception.md), section 7). Les jalons G.7, G.8,
G.12 et G.14 ont été insérés le 2026-12-11 (anciens G.7 à G.10 devenus
G.9, G.10, G.11 et G.13).

## Méthode

- **TDD** : chaque tâche commence par un test qui échoue, puis le code
  minimal, puis le nettoyage. Les tâches d'un plan sont écrites dans
  cet ordre.
- Bibliothèques `no_std` + `alloc`, `#![forbid(unsafe_code)]`,
  `#![deny(missing_docs)]` ; aucune panique atteignable depuis une
  entrée (vérifié par le fuzzing et par `clippy::unwrap_used`,
  `clippy::indexing_slicing`, `clippy::arithmetic_side_effects` en
  erreur dans les crates d'analyse).
- Code en anglais, commentaires et documentation en français.
- Toute borne (taille, nombre, profondeur) est une constante nommée,
  documentée, et testée **à la borne et à la borne + 1**.

## Porte de qualité (locale, depuis la racine)

1. `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`.
2. `cargo test` (unitaires, propriétés, vecteurs) et `cargo doc` sans
   avertissement ; Miri sur chaque test, un processus par test.
3. Fuzzing maison, déterministe, sur la chaîne stable (crate
   `geode-fuzz`, aucune dépendance tierce) :
   `cargo run --release -p geode-fuzz -- <cible> --seconds <t>` pour
   chaque cible du jalon (60 s par cible à chaque commit, par
   `./check.sh`, 1 h par cible avant la version mineure du jalon). Les
   entrées naissent de graines fixes et de mutations ciblées du format ;
   un plantage affiche sa graine, devient un test de régression avant
   correction. (Corrigé à G.1 : `proptest` et `cargo fuzz` auraient été
   des dépendances tierces et exigé la chaîne nocturne.)
4. Mutations : `cargo mutants` sur les crates de vérification à chaque
   version mineure ; toute mutation survivante dans `geode-format`,
   `geode-trust` ou `geode-log` est tuée par un test ou justifiée par
   écrit dans le plan.
5. Documentation à jour : conception, README, questions ouvertes,
   CHANGELOG.

## Tests d'attaque

Chaque jalon qui touche à la vérification ajoute ses vecteurs à
`tests/attaques/`, nommés d'après le modèle de menace (A1 à A10) et les
attaques de la conception (gel, retour arrière, avance rapide, mélange,
données sans fin, compromission de clé, typosquattage, paquet hostile).
Un vecteur est un dépôt ou un paquet fabriqué et le **refus exact**
attendu (variante d'erreur, jamais « une erreur quelconque »).

## Dépendances tierces

Licences permissives seulement ; chacune listée dans
`docs/dependencies.md` (version, licence, état d'audit, raison) au
commit qui l'introduit. Cryptographie : jamais écrite dans Géode.
