# Jalon G.10 — Constructions reproductibles avec Pyrite (0.12.0)

Conception : D25, D40 ; exigence X13 ; question Q14.

## Ce qu'il prouve

Qu'une application construite par `sbuild` donne un `.geode` identique
au bit près sur deux machines (hôte et Silex), qu'un reconstructeur
indépendant l'atteste sous le rôle `rebuilders`, et que le dépôt et le
client en tiennent compte.

## Prérequis

Pyrite 0.13.0 (jalon 5.7 : image identique au bit près) ; G.5, G.6.

## Livrables

- Étape `sbuild package` qui appelle la bibliothèque de `geode pack`
  et remplit `provenance` (D4).
- `geode rebuild <fiche>` : récupère la source par son empreinte,
  reconstruit dans un espace de noms sans réseau, compare, signe
  l'attestation, la publie au journal.
- Politique du canal principal activée (D25) dans `geode-depot`.

## Tâches (TDD)

1. **Provenance** — test : la fiche porte commit, empreinte de
   `Cargo.lock`, version de Pyrite, empreinte de la recette ; une
   modification de l'un change l'identifiant de la fiche.
2. **Paquet identique** — même application construite sur l'hôte et
   sur Silex : mêmes octets (`cmp`) ; les écarts éventuels sont
   diagnostiqués par `geode diff` (par entrée, par cristal).
3. **Attestation** — format canonique, signée par la clé du
   reconstructeur, inscrite au journal ; refus d'une attestation pour
   une fiche différente.
4. **Politique** — sans attestation, le dépôt garde la fiche en
   « attente de reconstruction » ; avec, il la promeut.
5. **Affichage** — le catalogue porte le nombre d'attestations ; le
   client le montre (texte en G.10, graphique en G.11).

## Tests d'attaque

- A8 : constructeur compromis simulé (un octet injecté dans le binaire
  de l'éditeur) : la reconstruction diffère, aucune attestation, la
  fiche n'est pas promue.
- Reconstructeur et éditeur avec la même clé : refusé par `targets`
  (une clé, un rôle).

## Critère de fin

Trois applications de démonstration reconstruites à l'identique par un
reconstructeur distinct de la machine de l'éditeur ; décision Q14
consignée.
