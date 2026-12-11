# Jalon G.12 — Mise à jour du système, sur Silex, hors ligne (0.14.0)

Conception : D45. Inséré le 2026-12-11 (décision du contrôleur,
exigences 2026-12-11b, document C).

## Ce qu'il prouve

Que Silex se met à jour lui-même depuis une clé USB (dépôt hors ligne,
D22, D29), démarre la nouvelle version à l'essai, la confirme, et revient
seul à l'ancienne si elle ne démarre pas.

## Prérequis

G.8 ; G.9 (Géode sur Silex en texte). Galet : lecture du bloc de contrôle
et des fichiers préalloués, décrément avant lancement. Silex : capacité
de partition ESP de `blocksvc` réservée à `geode-sysupdate`, `init` qui
confirme le démarrage, approbations d'administrateur (comptes, 3.8),
service `power`.

## Livrables

- Binaire `geode-sysupdate` : seul écrivain de l'ESP ; n'agit que sur un
  ticket d'approbation d'administrateur lié à (ensemble système,
  version) ; redémarrage proposé, jamais imposé pendant une session.
- Protocole `silex-proto-update` 1.0 : `check`, `stage`, `apply`,
  `confirm_boot` (seul `init` le tient), `status`.

## Scénarios QEMU (un par ligne de sortie)

| Scénario | Attendu |
|---|---|
| `sysupdate-ok` | B démarre, `init` confirme, `min_version` relevé |
| `sysupdate-fallback` | noyau B qui panique : retour à A au troisième essai, dit à l'utilisateur |
| `sysupdate-power-cut` | coupure QEMU pendant l'écriture de B : A démarre |
| `sysupdate-rollback` | ensemble plus ancien que `min_version` refusé |

## Critère de fin

Les quatre scénarios verts sous QEMU ; porte de qualité verte.
