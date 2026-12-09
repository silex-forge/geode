# Jalon G.4 — Journal de transparence (0.5.0)

Conception : D24 ; question Q6.

## Ce qu'il prouve

Qu'une fiche ne s'installe que si elle figure dans un journal ajout
seul dont le point de contrôle est cosigné, et qu'un journal qui
présente deux histoires (vue fendue) est détecté.

## Prérequis

G.1, G.3. Spécifications C2SP `tlog-tiles`, `tlog-checkpoint`,
`tlog-witness` et RFC 9162 relues et citées dans le code.

## Livrables

- Crate `geode-log` (`no_std` + `alloc`) : points de contrôle signés et
  cosignés, preuves d'inclusion et de cohérence, lecture des tuiles.
- Écrivain de journal en tuiles sur l'hôte (`geode-depot` l'emploie en
  G.5) ; témoin minimal de test.
- Cible de fuzzing `log_proofs`.

## Tâches (TDD)

1. **Hachage du journal** — feuilles et nœuds de RFC 9162 ; vecteurs de
   la RFC et du dépôt de référence C2SP.
2. **Preuve d'inclusion** — propriété : pour tout journal de 1 à 10 000
   entrées et toute entrée, la preuve vérifie ; une entrée, un index ou
   un chemin modifié ne vérifie pas.
3. **Preuve de cohérence** — propriété : pour toutes tailles m ≤ n, la
   preuve vérifie ; une histoire réécrite ne vérifie pas.
4. **Point de contrôle** — format texte C2SP signé par la clé `log`
   (signature hybride de D16 enveloppée selon C2SP, ou Ed25519 seul si
   C2SP l'impose : à consigner) ; cosignatures de témoins ; seuil de
   cosignatures lu dans `root`.
5. **État du client** — le client garde le dernier point de contrôle
   vu ; tout nouveau doit être cohérent avec lui (preuve demandée).
6. **Enveloppe** — la fiche porte point de contrôle + preuve
   d'inclusion ; `geode-trust` exige leur validité avant d'accepter une
   fiche (branchement dans le déroulé de G.3).
7. **Lecture des tuiles** — tuiles partielles, tuiles complètes, bornes
   de taille ; un transport hostile ne peut pas faire lire plus que
   prévu.
8. **`geode watch`** (outil) — liste les entrées d'un préfixe
   d'identifiants depuis le dernier point vu ; test sur un journal où
   une clé volée a publié une fiche : elle apparaît.

## Tests d'attaque

- A3 / A4 : fiche signée mais absente du journal → refus ; vue fendue
  (deux points de contrôle de même taille, racines différentes) →
  refus et rapport ; point de contrôle sans assez de cosignatures →
  refus ; témoin rejoué d'un autre journal (origine différente) → refus.

## Critère de fin

Vecteurs C2SP et RFC verts ; une heure de fuzzing ; décision Q6 prise
et consignée (nombre de cosignatures exigées au départ).
