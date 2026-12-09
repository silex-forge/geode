# Jalon G.5 — Dépôt statique, outils de l'éditeur et service du dépôt (0.6.0)

Conception : D19, D25 (politique), D27, D29 à D32, D39, service
`geode-depot` (section 6) ; question Q11.

## Ce qu'il prouve

Qu'un éditeur peut empaqueter, signer et publier, et qu'un dépôt
complet (métadonnées, cristaux, catalogue, journal) est produit en
fichiers statiques, vérifiable par la bibliothèque du client, servable
par n'importe quel serveur de fichiers et copiable sur une clé.

## Prérequis

G.2, G.3, G.4.

## Livrables

- `geode repo init | add-publisher | rotate | sign-root` : cérémonies
  hors ligne ; clés dans des fichiers chiffrés (décision Q11).
- `geode sign`, `geode publish` (vers un dépôt local ou vers
  `geode-depot`), `geode verify <dépôt>`.
- `geode-depot` (hôte) : réception, vérifications du client, politique,
  journal, `snapshot` puis `timestamp`, renouvellement périodique ;
  processus signeur séparé pour les clés en ligne.
- Catalogue de recherche par langue (D30) ; captures (D32).

## Tâches (TDD)

1. **Disposition du dépôt** — test : un dépôt produit a exactement
   l'arbre de D29 ; tout fichier sauf `timestamp.bin` et
   `log/checkpoint` est nommé par version ou empreinte.
2. **Atomicité de la publication** — test : interruption simulée après
   chaque écriture ; un client qui lit le dépôt à tout instant voit
   l'ancien instantané ou le nouveau, jamais un mélange (`timestamp`
   écrit en dernier).
3. **Vérification complète par le dépôt** — `geode-depot` refuse tout
   ce que le client refuserait (mêmes vecteurs que G.2 et G.3).
4. **Politique de typosquattage** — squelette des confusables et
   distance d'édition : `org.silex.fichiers` contre
   `org.si1ex.fichiers`, `org.silex.fichier`, noms affichés proches ;
   refus sans revue, avec la raison.
5. **Politique du canal principal** — langues `fr` et `en`, icône
   valide, attestation de reconstruction (suspendue par un drapeau
   tant que Q14 n'est pas résolue, et le catalogue le dit).
6. **Catalogue** — une entrée par application et par langue, recherche
   locale par préfixe (test sur 1 000 applications synthétiques : taille
   et temps consignés) ; texte brut seulement.
7. **Signeur en ligne séparé** — le signeur ne signe qu'une empreinte
   reçue d'un `snapshot` ou `timestamp` bien formé ; test : il refuse de
   signer une fiche ou un `targets`.
8. **Renouvellement** — `timestamp` renouvelé toutes les 4 h sans
   publication ; test avec une horloge simulée.
9. **Dépôt d'un développeur** — `geode repo init --local` + `publish`
   + ajout de la racine au client : parcours complet testé.
10. **Multi-fil** — publication de 100 paquets : hachage et
   vérification sur une réserve de fils ; résultat identique au
   mono-fil (propriété).

## Tests d'attaque

- A2 : servir le dépôt par un serveur de fichiers qui modifie, retarde,
  rejoue (serveur de test hostile) : le client de G.3 refuse ou détecte.
- A3 : clé `snapshot` volée — l'attaquant ne peut pas publier une fiche
  non signée par l'éditeur ; la tentative apparaît dans le journal.
- A5 : typosquattage (tâche 4).

## Critère de fin

Un dépôt de démonstration de trois applications, copié sur une clé USB
virtuelle (dossier), vérifié par `geode verify` ; `geode-depot` tourne
sur l'hôte une journée simulée avec renouvellements.
