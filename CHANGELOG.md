# Changelog

## 0.1.0 — 2026-12-09 · « Conception et plans »

- Création de Géode, le répertoire d'applications du système Silex (format de paquet, signature, index du dépôt, client d'installation et de mise à jour, outils de l'éditeur, service du dépôt). Aucun code : conception, questions ouvertes et plans.
- `docs/design/conception.md` : modèle de menace (attaquants A1 à A10, objectifs, non-objectifs, anti-objectifs) et quarante décisions argumentées (D1 à D40), chacune avec sa raison, les alternatives écartées et le coût d'une erreur, sourcées (TUF, minisign, Sigstore, C2SP, RFC 8032 et 9162, fs-verity, Fuchsia, Android v4, OSTree, Nix, reproducible-builds.org) ou marquées « non sourcé ».
- Décisions structurantes : contenu adressé par un arbre de Merkle SHA-256 à blocs de 4 Kio, vérifié à chaque lecture par un service dédié, binaires scellés en mémoire avant exécution ; fiche signée en encodage binaire canonique compilée depuis le manifeste texte de Silex ; aucun script d'installation ; installation atomique par pointeur, version précédente gardée, déduplication ; rôles et déroulé du client de TUF avec signatures hybrides Ed25519 et SLH-DSA ; journal de transparence en tuiles cosigné par des témoins ; reproductibilité avec Pyrite attestée par des reconstructeurs ; dépôt en fichiers statiques, identique en ligne et sur clé USB, recherche locale ; analyseur de paquets sans aucune capacité ; installer fixe un plafond de demandes montré par une invite du système, n'accorde rien, et une mise à jour qui demande plus n'est jamais automatique.
- Interfaces attendues de Basalte, Silex, Jaspe, Pyrite et Galet (X1 à X14), avec le jalon où chacune doit exister.
- `docs/design/questions-ouvertes.md` : quinze questions (Q1 à Q15), chacune avec sa recommandation et le jalon où la trancher.
- `docs/plans/` : règles communes et un plan par jalon, G.1 (0.2.0) à G.10 (0.11.0), chacun avec ce qu'il prouve, ses tâches TDD, ses tests de propriétés, de fuzzing et d'attaque.
- README, licences MIT et Apache-2.0, `NOTICE`, fichier `VERSION`, `.gitignore`.
