# Jalon G.6 — Transactions et client de bout en bout sur l'hôte (0.8.0)

Conception : D2, D5 (logique), D8, D13 à D15, D35 à D38 (logique),
section 5.

## Ce qu'il prouve

Qu'installer, mettre à jour, revenir en arrière et désinstaller sont
atomiques face à une coupure à n'importe quelle écriture, que les
cristaux sont dédupliqués et ramassés, que la lecture vérifie chaque
bloc, et que la différence de déclarations entre deux versions est
calculée exactement — le tout sur un système de fichiers abstrait, avant
Silex.

## Prérequis

G.1 à G.5.

## Livrables

- Crate `geode-store-core` (`no_std` + `alloc`) : magasin de cristaux,
  transactions, ramasse-miettes, lecture vérifiée, calcul de
  différence de déclarations ; sur un trait `Fs` qui modélise silexfs
  (lots atomiques, pas de liens durs, domaines de quota de
  `system/crystals/` et `.staging/` ; ceux d'`appdata/` sont à `permd`, D47).
- Implantation `Fs` en mémoire avec injection de coupures ; implantation
  sur dossier de l'hôte pour l'outil.
- `geode install | update | rollback | remove | list` sur l'hôte,
  contre un dépôt `file:` (préfixe d'installation de test).
- Cible de fuzzing `transaction_sequence` (suites d'opérations et de
  coupures aléatoires).

## Tâches (TDD)

1. **Magasin de cristaux** — écrire via `.staging`, vérifier pendant
   l'écriture, renommer ; un cristal faux n'est jamais renommé ; un
   cristal présent n'est jamais réécrit.
2. **Lecture vérifiée** — par bloc avec cache des nœuds vérifiés ; un
   octet modifié sur le « disque » donne `Corrupt` pour ce bloc et
   seulement lui ; binaire : vérification complète avant remise.
3. **Installation** — ordre de D8 ; propriété : pour toute coupure à
   l'écriture k, après redémarrage l'état est « non installé » ou
   « installé complet », et le ramassage remet le magasin propre.
4. **Mise à jour et retour arrière** — `current`/`previous` ; propriété
   identique sur coupure ; le retour arrière n'est possible que vers
   `previous`.
5. **Désinstallation** — D38 ; `data` gardé ou non selon le choix ;
   aucun fichier ne reste qui porte l'identité (sauf `data` gardé).
6. **Ramasse-miettes** — marquage depuis les racines (D14 : `current`,
   `previous`, fiches épinglées par une instance ou une session de
   `geode-store`, transaction en cours) ; propriété : jamais un cristal
   cité par une racine supprimé, jamais un cristal non cité gardé après
   un ramassage complet ; reprise après coupure. Test
   `gc_keeps_pinned_cards` : installer v1, l'épingler, publier v2 puis
   v3, ramasser — les cristaux de v1 restent ; désépingler, ramasser —
   ils partent ; une session demandée pendant le balayage attend sa fin ;
   coupure entre la lecture des épingles et la suppression sans perte.
7. **Déduplication** — deux applications partageant un cristal : une
   seule copie ; désinstaller l'une garde le cristal.
8. **Différence de déclarations** (D36) — plus large / égale / plus
   étroite ; propriétés : l'ordre des entrées n'importe pas ; une
   nouvelle plage de ports, une portée plus large, un nouveau sens, un
   quota supérieur sont « plus larges » ; table de cas écrite à la main.
9. **Différentiel** (D15) — une mise à jour ne demande au transport
   que les cristaux absents (compteur).
10. **Multi-fil** — téléchargement simulé et vérification en pipeline
   sur N fils ; un seul écrivain de l'état de confiance (test de
   concurrence avec `loom` sur la file des transactions).

## Tests d'attaque

- A7 : une « application » qui écrit dans le magasin (simulé) : la
  lecture vérifiée la détecte.
- A9 : cristal modifié hors ligne : `Corrupt`, jamais d'octet rendu.
- A6 : fiche valide citant 65 536 cristaux de 0 octet, ou le même
  cristal 65 536 fois : bornes tenues.

## Critère de fin

Cent mille suites aléatoires d'opérations et de coupures sans état
incohérent ; outil `geode` installe et désinstalle sur l'hôte les trois
applications du dépôt de démonstration de G.5.
