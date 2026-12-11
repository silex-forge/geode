# Jalon G.7 — Politique de mise à jour, canaux, plusieurs utilisateurs (0.9.0)

Conception : D42 à D44 (D36, D37 pour le consentement). Inséré le
2026-12-11 (décision du contrôleur, exigences 2026-12-11b, document C).

## Ce qu'il prouve

Que le client décide **sans le réseau ni l'interface** quelles mises à
jour appliquer, pour qui, et quand : jamais une mise à jour plus large
sans consentement, jamais un canal qui fait redescendre une application,
jamais l'application d'un autre utilisateur touchée.

## Prérequis

G.3 (état de confiance vérifié), G.6 (`geode-store-core`, transactions).

## Livrables

- Crate `geode-update-core` (`no_std` + `alloc`) : `plan_updates`
  (installées, instantané vérifié, table des politiques, créneau, heure
  de référence) → mises à jour planifiées ; canaux ; politiques
  `Automatic`, `Notify`, `Manual` ; créneaux (`on_idle`, `not_metered`,
  batterie minimale) ; liste des utilisateurs d'une application
  (« pour moi », « pour tous »).
- `trust_notice` (avis de confiance, D44) dans `geode-trust`.

## Tâches (TDD)

1. **Élargissement** — `Same`, `Narrower`, `Wider` calculés depuis les
   déclarations des deux fiches ; `Wider` n'est **jamais** planifiée en
   `Automatic` (propriété sur fiches tirées au hasard).
2. **Canaux** — une application suit un canal ; passer d'`essai` à
   `stable` ne redescend jamais (numéro de publication monotone, D21) ;
   l'application reste sur sa version tant que `stable` ne la dépasse pas.
3. **Créneaux** — rien hors créneau ; une application ouverte reçoit la
   bascule du pointeur, sa nouvelle version sert au prochain lancement.
4. **Pour moi, pour tous** — « pour tous » exige un ticket d'approbation
   d'administrateur ; « pour moi » retire l'uid de la liste ; le code part
   quand la liste est vide ; une mise à jour plus large d'une application
   « pour tous » : l'administrateur accepte le plafond, chaque utilisateur
   garde ses décisions de `permd`.
5. **Avis de confiance** — dépôt, éditeur et date de première délégation,
   date de la clé, rotation récente (< 30 jours), attestations de
   reconstruction, première publication ; tiré des métadonnées vérifiées,
   jamais du texte de l'éditeur.

## Critère de fin

Porte de qualité verte ; aucune mutation survivante dans
`plan_updates` ; propriété « jamais `Wider` en automatique » sur une heure
de fuzzing.
