# Jalon G.14 — Démarrage vérifié (0.16.0)

Conception : D45 (anti-retour), A9. Inséré le 2026-12-11 (décision du
contrôleur, exigences 2026-12-11b, document C).

## Ce qu'il prouve

Que Galet ne lance qu'un ensemble système signé par les clés de racine
qu'il porte, vérifié **avant** toute analyse, et jamais sous
`min_version`.

## Prérequis

G.12. Galet : vérification de signature avant analyse, plusieurs clés
publiques de racine et leur rotation signée.

## Livrables

- Clés publiques de la racine du canal `system` embarquées dans Galet,
  rotation signée par un seuil de l'ancienne racine (D18).
- Refus par Galet d'un emplacement non signé, mal signé ou sous
  `min_version`.

## Limite assumée

L'ESP est inscriptible par quiconque démarre un autre système : un
attaquant physique peut remettre un ancien bloc de contrôle. La défense
complète (compteur monotone du TPM, démarrage mesuré) vient plus tard ;
elle est affichée comme une limite.

## Critère de fin

Scénarios QEMU : emplacement non signé refusé, signature fausse refusée,
version sous `min_version` refusée, rotation de clé de racine acceptée.
