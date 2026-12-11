# Jalon G.8 — Mise à jour du système, sur l'hôte (0.10.0)

Conception : D45. Inséré le 2026-12-11 (décision du contrôleur,
exigences 2026-12-11b, document C).

## Ce qu'il prouve

Qu'une mise à jour du système (noyau, image de démarrage, services) par
deux emplacements A/B ne peut **jamais** rendre la machine indémarrable,
quelle que soit la coupure de courant, et qu'elle refuse chacune des
attaques connues contre les systèmes de mise à jour.

## Prérequis

G.3 (confiance), G.6 (transactions). De **Galet** : la crate
`galet-bootctl` (`no_std`, sans `alloc`, sans `unsafe`) : `BootControl`,
`choose`, `after_attempt`, `confirm`, prise par révision git.

## Livrables

- Crate `geode-sys-core` (`no_std` + `alloc`) : l'**ensemble système**
  (une seule cible signée : paire de démarrage et fiche des services, de
  même version), sa vérification, le déroulé de `sysupdate` sur un trait
  `Esp` (fichiers préalloués, écrits par numéros de blocs, sans toucher
  aux métadonnées FAT).
- Modèle de l'ESP en mémoire avec **coupure à chaque octet écrit**.

## Tâches (TDD)

1. **Ensemble système** — un noyau `N` n'est jamais combiné à des
   services `N − 1` (mélange refusé) ; signature par un rôle délégué
   `system` de `targets`.
2. **Écriture de l'emplacement inactif** — écrite, relue, vérifiée avant
   la mise à jour du bloc de contrôle (copie de `seq + 1`, l'autre copie
   restant valide).
3. **Coupures** — pour chaque octet écrit, couper puis « démarrer » :
   `choose` rend toujours un emplacement dont la signature est valide, ou
   `NoBootable` seulement si aucun ne l'a jamais été.
4. **Essais et repli** — trois essais sans confirmation : repli sur
   l'ancien emplacement ; la confirmation relève `min_version`.
5. **Anti-retour** — un ensemble de version inférieure à `min_version`
   est refusé par le client (D21) et par le bloc de contrôle.
6. **Attaques** — installation arbitraire, données sans fin, gel, retour
   arrière, avance rapide, mélange noyau / services, miroir malveillant,
   clé du système volée sous le seuil : chacune refusée avec l'erreur
   exacte.

## Critère de fin

Porte de qualité verte ; coupure à chaque octet sans jamais
d'indémarrable ; une heure de fuzzing du bloc de contrôle et du déroulé ;
aucune mutation survivante.
