# Manuel de Géode

Ce que Géode garantit aujourd'hui, et ce qu'il ne garantit pas encore.
Pour le pourquoi de chaque règle, voir la [conception](design/conception.md).

## Ce qu'on peut faire (0.5.0)

- Valider une application : `geode check <dossier>` (manifeste, fiche,
  catalogues de textes, icône).
- L'empaqueter : `geode pack <dossier> <sortie.geode>`, mêmes octets à
  chaque fois.
- Relire un paquet en le vérifiant octet par octet :
  `geode inspect <fichier.geode>`.

Géode n'installe encore rien, ni sur Silex ni ailleurs.

## Confiance et signatures

Toute métadonnée d'un dépôt (racine, `targets`, éditeurs, `snapshot`,
`timestamp`) est signée par un seuil de clés de son rôle ; le client
refuse le gel, le retour arrière, l'avance rapide, le mélange de
versions, les données sans fin, l'installation d'une fiche non signée ou
hors des préfixes de son éditeur, et une clé compromise sous le seuil.

**Pas encore de protection post-quantique : aucune implantation Rust
auditée au 2026-12-11 ; cible SLH-DSA-SHA2-128s.**

Concrètement :

- les signatures sont aujourd'hui en Ed25519 seul, sous un schéma marqué
  **provisoire** (`alg = 2`), qui sera retiré avant la version 1.0 ;
- une clé déclarée hybride (Ed25519 **et** SLH-DSA, `alg = 1`) ne vérifie
  jamais tant que l'implantation post-quantique manque : un dépôt ne peut
  pas se croire protégé sans l'être ;
- le format réserve déjà la place de la seconde signature (7 856 octets
  par signature, jusqu'à seize par métadonnée) : quand une implantation
  auditée existera, elle entrera sans changement de format.

Un attaquant qui disposerait un jour d'un ordinateur quantique capable de
casser Ed25519 pourrait, d'ici là, forger des métadonnées ; la parade
complète est l'arrivée de SLH-DSA.
