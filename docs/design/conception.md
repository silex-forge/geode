# Géode — conception

Version du document : 0.3.0 (2026-12-10). État : conception tranchée ;
G.1 (encodage canonique, arbre de Merkle) construit, relu indépendamment
et corrigé (D1, D3, D4, D5 précisés). Les plans de jalons sont dans [`../plans/`](../plans/), les
points non tranchés dans [`questions-ouvertes.md`](questions-ouvertes.md).

Géode est le **répertoire d'applications** de Silex : format de paquet,
signature, index du dépôt, client d'installation et de mise à jour,
outils de l'éditeur et service côté dépôt. Une géode est une roche creuse
tapissée de cristaux : un contenant de pierres. Dans ce document, un
**cristal** (`blob` dans le code) est un fichier désigné par l'empreinte
de son contenu ; une **fiche** (`Card`) est le manifeste compilé et
canonique d'un paquet ; un **paquet** est une fiche et les cristaux
qu'elle cite.

Priorités, dans l'ordre (celles de Silex) : **sécurité, performance,
légèreté, qualité, stabilité, beauté**. Quand deux s'opposent, la
première l'emporte et la décision le dit.

Références internes, dans le dépôt Silex
(<https://github.com/silex-forge/silex>) : conception d'ensemble
(`docs/design/2026-12-07-silex-os-design.md`, notée **[OS]**), étape 3
fichiers et terminal (**[E3]**), étape 6 bureau (**[E6]**), étape 7 réseau
et pare-feu (**[E7]**) ; dans Pyrite : conception de l'étape 5
(`docs/design/etape-5-compilateur.md`, **[P5]**). Sources externes en fin
de document (**[S1]** à **[S17]**) ; ce qui n'en a pas est marqué
« non sourcé ».

Chaque décision suit la même forme : **décision**, *raison*, *écarté*,
*coût si l'on se trompe*. Elles sont numérotées **D1** à **D41**.

---

## 0. Ce que Silex a déjà décidé, et que Géode respecte

Géode ne réinvente pas le modèle de sécurité des applications : il est
posé par [OS] 4.6 et [E3] 9.6, 13.1 à 13.8. Géode l'alimente.

- **Rien n'est accordé à l'installation.** Le manifeste déclare ce
  qu'une application *peut* demander ; ce qui n'est pas déclaré ne peut
  pas être demandé (`NotDeclared`) ; une autorisation est le don d'une
  capacité par `permd` après l'accord explicite de l'utilisateur, au
  moment de la demande. Installer n'accorde donc **aucune** autorisation :
  installer **fixe le plafond** de ce qui pourra être demandé.
- **Identité infalsifiable** : une application installée est
  identifiée par `system/apps/<id>/`, dossier que seul l'installateur
  écrit ; `permd` le vérifie lui-même. Un programme non installé a pour
  identité `local.<SHA-256 du binaire>`, une identité de développement
  `dev.<nom>`. **Géode est l'installateur.**
- **Bac à sable** : trois dossiers par application, `config`, `cache`,
  `data`, chacun dans un domaine de quota du service de fichiers ; tout
  autre fichier passe par le sélecteur du système.
- **Quotas** : mémoire, nombre de processeurs, part de processeur,
  disque (trois domaines), débit réseau ; fixés par le manifeste,
  ajustables par l'utilisateur ([E6] 9.x, Réglages › Applications).
- **Réseau** : un droit réseau est une capacité qui porte sa politique
  (sens, protocole, ports, portée, débit) ; le manifeste déclare des
  entrées `connect` / `listen` de la forme « protocole ports portée »
  ([E3] 13.7).
- **Invite infalsifiable** : dessinée par le système (ligne système à
  l'étape 3, compositeur à l'étape 6), focus initial sur « Refuser ».
- **Manifeste** : format texte unique de Silex ([E3] 6.1), lu par
  `silex-manifest` ; le manifeste d'application est décrit en [E3] 13.1.
- **Binaires** : ELF 64 bits statiques, à position indépendante ; pas
  d'édition de liens dynamique pour les applications ([OS] 4.5).
- **Mémoire exécutable** : une projection exécutable n'est possible que
  sur une `Memory` **scellée** (jalon 1.5 de Basalte, [OS] 4.6) ; le
  sceau rend lecture seule tous les alias et est refusé (`Busy`) s'il
  existe une projection inscriptible.
- **Localisation** : catalogues FTL compilés en `.slc` ; une application
  apporte les siens dans `system/apps/<id>/l10n/` et ne définit que des
  identifiants `app.<id>.…` ([E3] 14).
- **Cryptographie** : jamais maison ; crates auditées, licence
  permissive, listées dans `docs/dependencies.md` ([E3] 13.2).

---

## 1. Modèle de menace, objectifs, non-objectifs

### 1.1 Biens à protéger

1. L'**intégrité du code** exécuté par Silex au nom d'une application.
2. L'**autorité** de l'utilisateur : aucune application n'obtient plus
   que ce qu'il a accepté de rendre demandable, puis accordé.
3. La **fraîcheur** : un client sait s'il voit l'état courant du dépôt,
   et ne revient jamais à une version plus ancienne sans le vouloir.
4. La **disponibilité** de ce qui est installé : une installation ou
   une mise à jour interrompue ne casse rien.
5. La **vie privée** de l'utilisateur : ce qu'il cherche et ce qu'il
   installe.

### 1.2 Attaquants

| # | Attaquant | Peut | Ne doit pas pouvoir |
|---|---|---|---|
| A1 | Réseau (homme du milieu, point d'accès, FAI) | lire, retarder, rejouer, remplacer tout octet en transit | faire installer quoi que ce soit de non signé, ni une version plus ancienne, ni un mélange de versions ; au mieux un déni de service, **détecté** |
| A2 | Miroir ou CDN compromis | servir n'importe quel fichier sous n'importe quel nom | idem A1 ; il n'est jamais de confiance |
| A3 | Serveur du dépôt compromis (clés en ligne volées) | signer de nouveaux instantanés et horodatages | faire installer un paquet non signé par son éditeur ; geler un client plus longtemps que l'expiration de l'horodatage sans que la trace reste publique dans le journal |
| A4 | Clé d'un éditeur volée | signer un paquet malveillant sous les identifiants de cet éditeur | toucher aux identifiants d'un autre éditeur ; le faire sans trace publique dans le journal |
| A5 | Éditeur malveillant (ou typosquatteur) | publier une application hostile sous un nom proche | obtenir une autorité non déclarée, non affichée, non acceptée ; usurper l'identifiant d'un autre |
| A6 | Paquet hostile (octets fabriqués) | viser l'analyseur, l'installateur, le magasin | exécuter du code dans un composant de confiance ; épuiser mémoire, disque ou temps au-delà des bornes |
| A7 | Application installée hostile | tout ce que ses capacités permettent | modifier son propre code, celui d'une autre application, le stockage des cristaux, ou ses déclarations |
| A8 | Constructeur compromis (machine de l'éditeur, chaîne d'outils) | produire un binaire qui ne correspond pas aux sources | passer inaperçu si des reconstructeurs indépendants obtiennent un autre résultat |
| A9 | Accès physique au disque, machine éteinte | modifier les octets de `system/` | **partiel** : la vérification à la lecture détecte la modification d'un cristal, pas celle du noyau ni de Géode lui-même (démarrage vérifié hors de Géode, non-objectif) |
| A10 | Clé racine volée | tout, jusqu'à la rotation | **limite assumée** : seuil de plusieurs clés hors ligne, rotation et journal rendent l'attaque coûteuse et visible, pas impossible |

Attaques nommées et où elles sont traitées (terminologie de TUF [S1],
[S2]) : installation arbitraire (D17), **gel** (*freeze*, D21),
**retour arrière** (*rollback*, D21), **avance rapide** (*fast-forward*,
D21), **mélange** (*mix-and-match*, D20), données sans fin
(*endless data*, D23), dépendances étrangères (sans objet : pas de
dépendances, D9), **compromission de clé** (D18, D19), clés
faibles (D16), **typosquattage** [S16] (D27), confusion de dépôts
(D26, D27), paquet hostile (D7, D23).

### 1.3 Objectifs

- G1. Aucun octet n'est exécuté ni affiché comme venant d'un paquet sans
  avoir été vérifié contre une empreinte signée, **à chaque lecture**,
  pas seulement à l'installation.
- G2. Les garanties de TUF [S1] contre A1 à A4, avec un client qui
  **échoue fermé** et dit pourquoi.
- G3. Toute publication est **publique et vérifiable a posteriori** : un
  journal de transparence ajout seul [S5], [S6].
- G4. **Aucun code d'un paquet ne s'exécute à l'installation**, ni avec
  privilège, ni sans.
- G5. Installation, mise à jour, retour arrière et désinstallation
  **atomiques** ; une coupure à n'importe quel octet laisse l'ancienne
  version ou la nouvelle, jamais un mélange.
- G6. Le dépôt est un **arbre de fichiers statique** servable par
  n'importe quel serveur de fichiers, copiable sur une clé USB.
- G7. Les constructions officielles sont **reproductibles** avec Pyrite
  et vérifiées par des reconstructeurs indépendants.
- G8. Toute la logique de format et de confiance est une bibliothèque
  `no_std` + `alloc`, sans `unsafe`, testée et **fuzzée sur l'hôte**
  avant d'exister sur Silex.

### 1.4 Non-objectifs

- Démarrage vérifié de Silex (noyau, Galet, services) : affaire de
  Galet et de Basalte ; Géode y contribue par l'ensemble système signé
  et le compteur anti-retour (D45, G.14).
- Paiement, comptes utilisateurs, notes et avis, télémétrie,
  recommandations : aucun (YAGNI ; la télémétrie serait de plus un
  anti-objectif de vie privée).
- Bibliothèques partagées entre applications, environnements
  d'exécution partagés à la Flatpak : les binaires sont statiques.
- Anonymat face au dépôt : réduit (recherche locale, D31 ; TLS,
  couverture et gigue, D46), pas garanti : le dépôt voit l'adresse IP.

### 1.5 Anti-objectifs (ce serait un échec même si ça marche)

- Un script, un crochet ou un programme du paquet exécuté pendant
  l'installation.
- Une autorisation accordée à l'installation, ou une case « tout
  accepter ».
- Un écran de consentement dessiné par le magasin (une application) et
  non par le système.
- Un analyseur de paquet qui tourne avec une capacité d'écriture sur
  `system/`.
- Une mise à jour automatique qui élargit ce qu'une application peut
  demander.
- Un format de métadonnées dont deux encodages différents ont le même
  sens (JSON non canonique).

---

## 2. Format de paquet

### 2.1 Contenu adressé par empreinte

**D1 — Tout contenu est un cristal désigné par son identifiant : la
racine d'un arbre de Merkle SHA-256 à blocs de 4 096 octets, liée à la
longueur.** (Titre corrigé après la relecture de G.1, constat M-6 : la
racine seule ne lie pas la longueur, le dernier bloc étant complété de
zéros ; seul l'identifiant désigne un contenu.)
- *Construction* (`geode-format::merkle`) : le contenu est découpé en
  blocs de 4 096 octets, le dernier complété de zéros ; feuille
  `H(0x00 ‖ bloc)` ; un nœud regroupe jusqu'à 128 empreintes de 32 octets
  (un bloc de 4 096 octets) : `H(0x01 ‖ empreintes)`, de 1 à 128
  enfants, **sans remplissage** (le dernier nœud d'un niveau peut en
  avoir moins ; précisé à G.1 : la forme de l'arbre se déduit de la
  longueur liée à l'identifiant, et le hachage d'un nœud incomplet coûte
  moins) ; on monte jusqu'à une seule empreinte (un contenu d'un seul
  bloc a pour racine sa feuille) ; l'identifiant du cristal est
  `H(0x02 ‖ longueur en u64 petit-boutiste ‖ racine)` (contenu vide :
  racine = 32 zéros). La séparation des domaines feuille / nœud suit
  CT [S6] ; la longueur liée à la racine et l'arité de 128 suivent
  fs-verity [S7] ; Fuchsia [S9] et Android v4 [S8] font de même pour
  vérifier un fichier par morceaux.
- *Branche d'un bloc* (précisé à G.1) : niveau par niveau depuis les
  feuilles, les empreintes **sœurs** dans le nœud (0 à 127 par niveau,
  au plus 8 niveaux pour une longueur `u64`, donc au plus 896
  empreintes) ; le vérificateur réinsère l'empreinte qu'il a calculée à
  sa place, reçoit le bloc exact (le dernier n'est jamais complété par
  l'appelant) et refuse une branche dont la taille n'est pas celle que la
  longueur impose, avant de hacher un nœud. Vérifier un bloc ne demande
  aucune allocation et au plus 10 hachages.
- *Désignation* (précisé après la relecture de G.1, constat M-6) : toute
  désignation, signature, indexation ou comparaison d'un cristal porte
  sur son **identifiant** (ou sur la paire identifiant et longueur, dont
  la vérification exige les deux), jamais sur la racine seule :
  `root(b"abc") == root(b"abc\0…\0")` jusqu'à 4 096 octets. L'API de
  `geode-format` ne rend publiquement que des identifiants
  (`CrystalId::of`, `of_parallel`, `IdBuilder`) ; la seule racine exposée
  s'appelle `MerkleTree::unbound_root` et ne sert qu'à établir un
  `TrustedNode` contre l'identifiant et la longueur.
- *Calcul en flux* (constat M-7) : `IdBuilder` reçoit le contenu par
  morceaux de taille quelconque et rend l'identifiant, en mémoire bornée
  (un bloc partiel et au plus 128 empreintes en attente par niveau, soit
  40 Kio au plus) : l'outil de l'éditeur hache un gros fichier sans le
  charger.
- *Raison* : la vérification d'un bloc ne demande que sa branche
  (log₁₂₈ n niveaux, 3 niveaux pour 8 Gio) ; un bloc = une page :
  la vérification s'aligne sur la pagination de Basalte ; une seule
  fonction de hachage dans tout Silex (`permd` emploie déjà SHA-256,
  [E3] 13.2 ; CT et les journaux en tuiles aussi [S6], [S13]) ;
  accélération matérielle SHA-NI sur x86_64 (non sourcé) ; les feuilles
  se hachent en parallèle sur plusieurs fils.
- *Écarté* : **BLAKE3** [S10] — plus rapide et arborescent par nature,
  mais une seconde fonction dans la base de confiance, des morceaux de
  1 Kio qui ne s'alignent pas sur la page, et une perte d'homogénéité
  avec `permd` et les journaux ; **SHA-256 à plat** (Nix, apk) — ne
  permet pas la vérification à la lecture d'un morceau ; **arbre de
  Fuchsia** (nœuds de 8 Kio) [S9] — même idée, taille de page différente.
- *Coût si l'on se trompe* : l'algorithme est un octet de la fiche
  (`hash_alg = 1`) ; une migration ajoute un identifiant et recalcule
  les cristaux à la publication, sans changer le modèle.

**D2 — Les cristaux sont stockés une seule fois, sous leur identifiant,
dans `system/crystals/` ; la déduplication est gratuite entre versions
et entre applications.**
- *Raison* : une mise à jour ne télécharge et n'écrit que les cristaux
  nouveaux ; deux applications qui livrent la même police la partagent.
  OSTree [S11] et Nix [S12] montrent l'intérêt d'un magasin adressé par
  contenu.
- *Écarté* : copier les fichiers dans `system/apps/<id>/<version>/`
  (pas de déduplication, silexfs n'a pas de liens durs, [E3] 8) ;
  un système de fichiers adressé par contenu dans le noyau ou dans
  silexfs (blobfs de Fuchsia) : plus de code dans `fs`, contraire à la
  légèreté, et inutile puisque la vérification se fait au-dessus (D5).
- *Coût* : un service de plus (`geode-store`, D5) ; un ramasse-miettes
  (D14).

### 2.2 Fiche (manifeste compilé)

**D3 — La source est le manifeste texte de Silex ([E3] 6.1, 13.1),
étendu ; ce qui est signé est sa compilation en encodage binaire
canonique, la fiche.**
- *Raison* : un seul format texte dans Silex pour l'auteur ; une seule
  forme binaire pour la vérification. Le binaire canonique a un seul
  encodage **accepté** par valeur : l'empreinte d'une fiche est bien
  définie, ce que JSON ne garantit pas (TUF a dû spécifier un JSON
  canonique [S1]). Corrigé après la relecture de G.1 (constat I-1) : le
  lecteur de G.1 ignorait les sections inconnues d'étiquette impaire, si
  bien qu'une valeur avait une infinité d'encodages acceptés, d'empreintes
  différentes ; désormais **toute section que le schéma ne demande pas
  est refusée** (`UnknownSection`), quelle que soit son étiquette.
- *Encodage* (`geode-format::canon`) : entiers petit-boutistes de taille
  fixe ; octets et chaînes préfixés d'un `u32` de longueur ; sections
  étiquetées par un `u16` **strictement croissant** (ni doublon, ni
  désordre) ; aucune donnée après la dernière section ; chaînes UTF-8
  validées ; bornes vérifiées **avant** toute allocation. Précisé à
  G.1 : un enregistrement est une suite de champs dans l'ordre du
  schéma, éventuellement suivie d'une liste de sections qui va jusqu'à
  sa fin ; chaque section est `étiquette u16 ‖ longueur u32 ‖ charge`, la
  charge étant elle-même un enregistrement ; la structure entière d'une
  liste (en-têtes, longueurs, ordre) est vérifiée en un passage avant
  qu'aucune section ne soit interprétée ; le lecteur rend des tranches de
  l'entrée et n'alloue jamais. Un lecteur qui a refusé une lecture reste
  en échec : aucune fin réussie sur des octets non validés, même si le
  schéma avale l'erreur (constat M-1). Propriété testée (aller-retour sur
  20 000 tirages, fuzzing avec oracle différentiel) : `encode(decode(x))
  == x` pour **tout** `x` accepté, et tout `x` refusé l'est sans panique.
- *Évolution* : par un **numéro de version du schéma** lu en tête de la
  donnée (`Reader::version`) ; un lecteur refuse fermement une version
  qu'il ne connaît pas (`UnsupportedVersion`). Coût, voulu : un client
  ancien ne lit pas une fiche plus récente, il **échoue fermé** au lieu
  de la lire à moitié ; l'éditeur qui veut toucher les anciens clients
  publie aussi dans l'ancienne version du schéma tant qu'ils sont
  servis.
- *Écarté* : JSON canonique de TUF (analyseur plus gros, pièges
  d'échappement), CBOR déterministe (sous-ensemble à imposer, analyseur
  tiers), Protobuf (encodage non canonique), ASN.1 DER (historique de
  failles d'analyseurs, non sourcé).
- *Coût* : pas d'interopérabilité avec les outils TUF existants ;
  accepté : on reprend le **modèle** et le **déroulé du client** de TUF,
  pas son format.

**D4 — Contenu de la fiche.** Sections, dans l'ordre des étiquettes :

| Section | Contenu | Bornes |
|---|---|---|
| `format` | algorithme d'empreinte (1 = D1) ; la version du schéma (1) est lue en tête, avant les sections (`Reader::version`, D3 ; précisé à G.2) | — |
| `identity` | `id` (nom inversé, `[a-z0-9.-]`, 3 à 64 octets, au moins deux composants, ni début ni fin par `.` ou `-`, ni `..`), éditeur (identifiant de rôle, D19) | — |
| `version` | SemVer strict, sans métadonnées de construction ; numéro de publication `u64` strictement croissant par `id` (D21) | — |
| `requires` | version minimale de l'ABI de Silex (`silex-abi`), architecture (`x86_64`) | — |
| `entries` | liste triée par chemin : chemin, genre (`binary`, `resource`, `l10n`, `icon`), taille, identifiant de cristal | ≤ 65 536 entrées ; chemin ASCII `[a-z0-9._-/]`, ≤ 255 octets, ≤ 16 composants, sans `.`, `..`, composant vide, `/` initial ; aucun chemin préfixe d'un autre |
| `binaries` | binaire principal et binaires auxiliaires (chemins d'`entries` de genre `binary`) | ≤ 16 |
| `declarations` | `requests` (ressources de `permd`), `[network]` (`connect`, `listen`, `rate`), `[ipc]` (D10), `single_instance`, `handles` (types de fichiers pour « Ouvrir avec », [E6]) | ≤ 64 ressources, ≤ 32 entrées réseau |
| `quota` | `memory`, `cpu` (part), `cpus`, `config`, `cache`, `data` | plafonds du système (D11) |
| `l10n` | langues fournies, langue de repli ; clés des textes `name`, `summary`, `why.<ressource>` dans le catalogue de l'application | ≥ 1 langue |
| `icon` | cristal SVG au profil IconPark trichrome (D12) | ≤ 64 Kio |
| `provenance` | empreinte de la source (commit), empreinte de `Cargo.lock`, version de la chaîne Pyrite, empreinte de la recette `sbuild` (D25) | — |

*Précisé à G.2* (`geode-format::card`, 0.4.0) : la fiche n'est décodée
que **valide** — grammaires (`card::names`), listes strictement
croissantes (une seule forme par valeur : `requests`, `helpers`,
`handles`, langues, interfaces, entrées réseau triées par protocole puis
portée, ports triés et fusionnés), bornes de cette table et plafonds de
D11, et recoupements : les binaires déclarés sont exactement les entrées
de genre `binary`, l'icône l'unique entrée `icon`, les catalogues
`l10n/<langue>.ftl` exactement les entrées `l10n` (≤ 256 Kio), `[network]`
déclaré si et seulement si `network` est demandé (débit non nul et ≤ 1
Gio/s), `talks` si et seulement si `ipc`, `cpu` ≤ 100 % × `cpus`, somme
des tailles sans débordement ; `input-devices` (accès brut, réservé) est
refusée. La fiche encodée tient en 32 Mio au plus ; son décodage alloue
de l'ordre de sa taille, sans jamais préallouer d'après un compte annoncé.
Le manifeste source et ses écarts avec l'exemple de [E3] 13.1 : voir
`geode-manifest::compile` et Q18.

Le texte vu par l'utilisateur ne vient jamais de la fiche en clair : les
textes `name`, `summary`, `why` sont des identifiants de catalogue,
résolus dans la langue de l'utilisateur, **cités et attribués** par
l'invite du système ([OS] 4.6).
- *Coût si l'on se trompe* : la section `format` porte la version du
  schéma de la fiche ; un ajout ou un changement de section la fait
  monter, et un client qui ne la connaît pas refuse la fiche (D3,
  *Évolution*). La règle « critique / non critique » de 0.1.0 (section
  inconnue paire refusée, impaire ignorée) est abandonnée depuis 0.3.0 :
  elle donnait plusieurs encodages acceptés à une même valeur.

**D5 — Vérification à la lecture, par un service dédié `geode-store`.**
- Seul `geode-store` détient la lecture de `system/crystals/` ; personne
  d'autre, pas même le lanceur.
- **Ressources** (`resource`, `l10n`, `icon`) : lues bloc par bloc ;
  chaque bloc est vérifié contre sa branche avant d'être rendu ; les
  nœuds déjà vérifiés restent en cache (même optimisation que fs-verity
  [S7]). Un bloc faux rend `Corrupt` ; jamais d'octet non vérifié. API
  (constat M-7, 0.3.0) : `TrustedNode::root(id, len, racine)` établit la
  racine ; `verify_node` établit un nœud interne sous un nœud établi ;
  `verify_block_under` vérifie un bloc sous le plus proche nœud établi,
  avec la seule partie de branche qui manque (`proof_between`). Un bloc
  dont le nœud parent est en cache coûte deux hachages au lieu de
  `profondeur + 1`. Les niveaux de l'arbre que le magasin garde pour
  fournir les branches seront sérialisés à G.5.
- **Binaires** : `geode-store` remplit une `Memory`, vérifie **tout**
  l'arbre, puis la **scelle** avant de la remettre au lanceur ; le
  lanceur projette le code exécutable depuis cette `Memory` scellée
  (règle de Basalte, [OS] 4.6). Ni `geode-store` ni personne ne peut plus
  l'écrire ensuite.
- *Raison* : G1 ; un cristal corrompu sur le disque (panne, bogue de
  `fs`, composant compromis qui aurait l'écriture de `fs`) n'est jamais
  exécuté ni affiché. Vérifier le binaire en entier au chargement coûte
  un hachage linéaire, parallélisé par blocs ; mesuré à G.1 (voir D41).
- *Écarté* : vérifier seulement à l'installation (ne protège pas A9 ni
  une corruption ultérieure) ; vérifier à la faute de page (pagination
  à la demande par un pagineur utilisateur : Basalte n'en a pas, [OS]
  décision 12 ; voir Q8) ; vérification dans `fs` (agrandit `fs`).
- *Coût* : le lanceur (shell, puis `session`) obtient le binaire par
  `geode-store` et non par un fichier ; exigence X5 (section 7).
- Limite honnête : sans démarrage vérifié, un attaquant A9 peut aussi
  modifier `geode-store` lui-même. La vérification à la lecture protège
  contre la corruption et contre un composant compromis *en marche*,
  pas contre un disque réécrit hors ligne.

**D41 — Un binaire est vérifié en entier au chargement, jamais page par
page à la faute (Q8, tranchée à G.1 sur mesure).**
- *Mesure* (`geode-mesure` 0.2.0, hôte x86_64 hybride à SHA-NI dont
  quatre cœurs seulement étaient libres, les autres servant à d'autres
  mesures : deux cœurs rapides à 4,5 GHz et deux lents à 2,5 GHz ;
  meilleure de cinq passes) : 64 Mio hachés par `root_parallel` en
  46,6 ms sur 1 fil d'un cœur rapide (1 370 Mio/s), 92 ms sur 1 fil d'un
  cœur lent (700 Mio/s), 24,0 ms sur 2, 4 ou 8 fils limités aux deux
  cœurs rapides (2 670 Mio/s). La cible de la section 8 (64 Mio en moins
  de 50 ms sur 8 fils) est donc tenue par **deux** cœurs rapides seuls,
  avec une marge d'un facteur 2,1 ; la mesure non bornée de 0.1.4 (machine
  chargée, tous les cœurs) donnait 22 ms sur 1 fil et 7 à 12 ms sur 4 à
  8 fils, soit une marge de 4 à 7. Sur les quatre cœurs mêlés, le temps
  varie de 48 à 190 ms d'une exécution à l'autre : sur cet hôte, un cœur
  lent ralentit de moitié dès qu'un cœur rapide calcule (même dans deux
  processus distincts), et l'ordonnanceur de l'hôte place les fils à sa
  guise ; c'est une propriété de la machine, pas de Géode.
- *Partage du travail* : `root_parallel` coupe le contenu en
  `TASKS_PER_WORKER` (8) tranches par fil annoncé, et `Threads` les fait
  prendre une à une dans une file commune par au plus autant de fils
  qu'annoncé : un cœur rapide prend davantage de tranches qu'un cœur lent,
  au lieu d'attendre le plus lent sur une part égale (avec deux fils sur
  un cœur rapide et un lent, 117 ms en parts égales, 93 ms avec la file).
  Le résultat reste identique à l'octet (chaque tranche écrit sa propre
  part des feuilles). L'exécuteur de Silex (G.9) devra suivre la même
  règle.
- *Raison* (sécurité d'abord) : la vérification entière garde le binaire
  scellé avant toute exécution (D5) ; elle ne demande ni pagineur en
  espace utilisateur (que Basalte n'a pas), ni état de vérification
  partagé entre `geode-store` et le noyau ; à ce débit, le temps de
  démarrage gagné par la vérification à la demande serait de l'ordre de
  quelques millisecondes pour les plus gros binaires réalistes.
- *Écarté* : vérification à la faute de page (pagineur, complexité dans
  la base de confiance, gain mesuré négligeable).
- *Coût si l'on se trompe* : un binaire de plusieurs centaines de Mio
  retarderait son lancement de quelques dizaines de millisecondes ; la
  vérification par bloc (`verify_block`, sans allocation) existe déjà et
  permettrait d'y revenir sans changer le format.

### 2.3 Installation : aucun script, atomique, réversible

**D6 — Aucun script, aucun crochet, aucun code du paquet n'est exécuté
à l'installation, à la mise à jour ni à la désinstallation.**
- *Raison* : G4 ; les crochets d'installation sont la voie d'exécution
  privilégiée classique des gestionnaires de paquets (non sourcé).
  Silex a déjà posé que migrer ses formats est le travail de
  l'application, à son lancement, dans son bac à sable ([E3] 9.6).
- *Écarté* : crochets « sans privilège » (complexité, et toujours du
  code qui tourne sans que l'utilisateur ait lancé l'application).
- *Coût* : une application qui a besoin d'une migration la fait au
  premier lancement ; c'est voulu.

**D7 — Toute donnée d'un paquet est analysée par un processus sans
aucune capacité, `geode-parse`.**
- `geoded` lui passe les octets bruts dans une `Memory` en lecture, il
  rend une fiche décodée et validée dans une autre `Memory` ; il ne
  détient ni fichier, ni réseau, ni `permd` ; quota mémoire et budget de
  processeur bornés ; tué au premier dépassement.
- *Raison* : A6 ; un défaut d'analyseur (même sans `unsafe`, une
  panique ou une boucle) ne compromet rien. C'est le patron des macros
  procédurales de Pyrite, chacune dans un processus sans capacité
  ([P5]).
- *Coût* : une aller-retour de messages par fiche (quelques
  microsecondes, non mesuré) ; négligeable devant l'écriture disque.

**D8 — Installation atomique par pointeur.** Ordre fixé :
1. Les cristaux manquants sont écrits dans `system/crystals/.staging/`,
   vérifiés pendant l'écriture, puis renommés sous leur identifiant
   (un cristal présent est par définition complet et juste).
2. La nouvelle fiche est écrite comme cristal.
3. Un **seul lot** du service de fichiers ([E3] 3.4, « lots ») remplace
   `system/apps/<id>/current` (identifiant de la fiche) et
   `system/apps/<id>/app.manifest` (forme texte régénérée de la fiche,
   lue par `permd`), et déplace l'ancien `current` dans `previous`.
4. `permd` est notifié (D35).

Une coupure avant 3 laisse des cristaux orphelins (ramassés, D14) ;
après 3, la nouvelle version est complète. silexfs est à copie sur
écriture avec superblocs alternés ([E3] 8) : le lot est atomique.
- *Écarté* : extraire une archive en place (états intermédiaires
  visibles) ; journal propre à Géode (redondant avec la copie sur
  écriture).
- *Coût* : exige qu'un lot du service de fichiers puisse remplacer
  plusieurs fichiers atomiquement (exigence X7).

**D9 — Pas de dépendances entre paquets.** Un paquet est autonome
(binaires statiques). Les ressources communes du système (polices,
icônes IconPark, thèmes) sont dans `system/` et ne sont pas des paquets
Géode en 0.x.
- *Raison* : supprime toute une classe d'attaques (dépendances
  étrangères [S1]), de conflits et de solveurs ; KISS.
- *Coût* : taille ; amortie par la déduplication (D2).

**D10 — Communication entre applications déclarée.** Section `[ipc]` :
`provides = ["<interface>"]` (ce que l'application sert) et
`talks = ["<id>/<interface>"]` (ce qu'elle pourra demander de joindre).
Demander à joindre est une ressource `ipc` de `permd`, avec invite comme
le reste ; `launch:<id>` ([E6] 9.1) reste la seule manière de lancer une
autre application.
- *Raison* : l'exigence « IPC entre applications » doit passer par le
  même chemin de consentement ; rien d'implicite.
- *Coût* : une ressource de plus dans `permd` (exigence X3, question
  Q7 sur sa forme exacte).

**D11 — Plafonds du système sur les quotas demandés.** Une fiche qui
demande plus que les plafonds de Géode est refusée à la publication et à
l'installation : `memory` ≤ 4 Gio, `cpu` ≤ 100 % d'un processeur par
processeur demandé, `cpus` ≤ 64, `config` ≤ 16 Mio ([E3] 9.6), `cache`
≤ 4 Gio, `data` ≤ 64 Gio, `rate` ≤ 1 Gio/s (valeurs de départ, non
mesurées, réglables par la politique du système). L'utilisateur peut
réduire à l'installation et ajuster ensuite dans Réglages.
- *Raison* : une fiche ne doit pas pouvoir afficher « mémoire : 2⁶⁴ »
  et rendre les nombres illisibles ou faire déborder un calcul.

**D12 — Icône : SVG au profil IconPark trichrome, validé.** Sous-ensemble
fermé : `viewBox` 48 × 48, chemins et formes simples, traits, trois
emplacements de couleur nommés (contour, remplissage, accent) remplacés
par le thème ; ni texte, ni image incluse, ni script, ni référence
externe, ni filtre. Validé par `geode-parse` à l'installation et par
l'outil de l'éditeur à la publication.
- *Raison* : cohérence avec la charte de Silex (IconPark, [OS] 4.8) ;
  un SVG complet est une surface d'attaque énorme.
- *Coût* : un éditeur ne peut pas livrer une icône libre ; voulu.
- *Précisé à G.2* : la liste blanche des éléments, des attributs et des
  couleurs gabarits est celle de `jaspe-svg-subset` (quatre
  emplacements : contour, remplissage, accent, fond) ;
  `geode-manifest::icon` en fait une validation minimale et stricte
  (racine, liste blanche, alphabet des valeurs, déclaration XML et
  commentaires inertes, bornes) en attendant le lecteur commun (Q16).

**D13 — Retour arrière : la version précédente est gardée.**
`system/apps/<id>/previous` garde la fiche précédente et ses cristaux
restent référencés. « Revenir à la version précédente » (Réglages ou
`geode rollback <id>`) échange `current` et `previous` en un lot. Les
dossiers `config`, `cache`, `data` ne reviennent pas en arrière (ce sont
les données de l'utilisateur ; l'application doit lire ce qu'une
version plus récente a écrit, ou le dire).
- C'est le **seul** retour en arrière possible, et seulement à la demande
  de l'utilisateur ; le dépôt ne peut jamais en imposer un (D21).
- *Coût* : l'espace des cristaux de la version précédente.

**D14 — Ramasse-miettes des cristaux, avec racines vivantes.** Un
cristal vit tant qu'une **racine** le cite. Les racines sont : les fiches
`current` et `previous` de chaque application ; les fiches **épinglées**
par une instance en cours d'exécution ou par une session ouverte de
`geode-store` ; les fiches d'une transaction en cours (dossier de transit
`.staging/`). Le ramassage est un marquage depuis ces racines (pas de
compteurs de références sur le disque, qui se désynchronisent après une
coupure) ; lancé après chaque transaction et au démarrage de `geoded`,
borné en temps et reprenable.
- *Protocole d'épinglage* : le lanceur (shell, puis `session`) ouvre
  auprès de `geode-store` une **session de lecture** pour la fiche qu'il
  lance, avant de demander le binaire ; la session est un `Endpoint` que
  le processus de l'application garde (ou que son lanceur garde pour
  lui) jusqu'à sa fin. Tant qu'elle est ouverte, la fiche est épinglée ;
  le noyau ferme la poignée à la mort du processus (`PeerClosed`), ce qui
  désépingle sans rien écrire sur le disque. Avant de marquer, `geoded`
  demande à `geode-store` l'ensemble des fiches épinglées ; `geode-store`
  le rend et **refuse toute nouvelle session** jusqu'à la fin du balayage
  (sinon une fiche épinglée entre la lecture de l'ensemble et la
  suppression serait ramassée). Les épingles ne vivent qu'en mémoire : au
  redémarrage, aucune instance ne tourne, aucune épingle ne reste.
- *Attaque fermée* (constat de la relecture du 2026-12-11, document C,
  M5) : sans ces racines, deux mises à jour publiées pendant qu'une
  application tourne (un éditeur pressé, ou malveillant, peut les
  enchaîner) font sortir sa fiche de `current` puis de `previous` ; le
  ramassage supprime alors ses ressources, ses catalogues et ses binaires
  auxiliaires, que `geode-store` lit à la demande (D5 : seuls les
  binaires lancés sont scellés en mémoire). L'instance échoue au milieu
  d'une opération (perte des données de l'utilisateur en cours
  d'écriture) : un déni de service à distance, sans aucune clé volée.
- *Preuve* : test `gc_keeps_pinned_cards` du jalon G.6 (le
  ramasse-miettes y est écrit) : installer v1, l'épingler, publier v2
  puis v3, ramasser — tous les cristaux de v1 restent ; désépingler,
  ramasser — ceux qui ne sont plus cités partent ; et coupure entre la
  lecture des épingles et la suppression sans perte.

**D15 — Mises à jour différentielles au niveau du cristal.** Le client
compare les `entries` de l'ancienne et de la nouvelle fiche et ne
télécharge que les cristaux absents du magasin local.
- *Écarté pour 0.x* : deltas binaires (bsdiff, Courgette) — un analyseur
  de plus, hostile par nature, pour un gain dépendant du contenu ;
  découpage par contenu (*content-defined chunking*) sous le fichier —
  utile pour les gros cristaux ; voir Q5.
- *Coût* : une mise à jour d'un gros binaire télécharge tout le binaire.

---

## 3. Confiance

### 3.1 Signatures

**D16 — Signature hybride : Ed25519 [S3] *et* SLH-DSA-SHA2-128s
(FIPS 205), les deux exigées, pour chaque signature de métadonnées.**
- Clé publique : `alg = 1` (hybride), 32 + 32 octets ; signature
  64 + 7 856 octets (tailles de FIPS 205 pour 128s, confirmées par la
  mesure de 0.5.0), 7 956 octets une fois encodée avec l'identifiant de
  clé et la longueur.
  Les signatures portent sur un contexte de domaine
  `"geode/v1/<rôle>"` ‖ empreinte des métadonnées signées.
- *Raison* : sécurité d'abord ; les signatures de Géode doivent rester
  valables des années (la racine, les fiches publiées) et la menace
  quantique sur Ed25519 est un risque de long terme ; SLH-DSA ne repose
  que sur les fonctions de hachage. minisign a fait de SLH-DSA-SHA2-128s
  sa signature par défaut et ne garde Ed25519 qu'en option [S4].
  L'hybride garde la sécurité d'Ed25519 si SLH-DSA se révélait mal
  implanté. La taille ne gêne pas : les signatures ne sont que sur des
  métadonnées, jamais par cristal ; la vérification d'une SLH-DSA 128s est
  rapide, sa signature lente (c'est l'éditeur qui paie).
- *Mesure* (0.5.0, un cœur rapide de l'hôte, profil d'énergie
  « performance », moyenne de deux passes ; crates non auditées
  `fips204` et `fips205` 0.5.0, employées pour la mesure seulement) :

  | Schéma | Clé publique | Signature | Signer | Vérifier |
  |---|---|---|---|---|
  | Ed25519 (`ed25519-dalek`, `verify_strict`) | 32 o | 64 o | 31 µs | 72 µs |
  | SLH-DSA-SHA2-128s | 32 o | 7 856 o | 210 ms | 202 µs |
  | SLH-DSA-SHA2-128f | 32 o | 17 088 o | 10,1 ms | 602 µs |
  | ML-DSA-65 | 1 952 o | 3 309 o | 0,68 ms | 180 µs |
  | **hybride Ed25519 + SLH-DSA-128s** | 64 o | 7 920 o | 210 ms | 274 µs |

  Une mise à jour vérifie de l'ordre de dix signatures (`timestamp`,
  `snapshot`, `targets`, un éditeur, et les racines en cas de rotation) :
  moins de 3 ms en hybride, contre 0,7 ms en Ed25519 seul. Le coût réel
  est la taille : 7,8 Kio par signature au lieu de 64 octets, soit
  ≈ 8 Kio de plus à chaque `timestamp` téléchargé.
- **Q1 tranchée le 2026-12-11 (contrôleur)** : **pas encore de
  protection post-quantique : aucune implantation Rust auditée au
  2026-12-11 ; cible SLH-DSA-SHA2-128s** (voir
  [dépendances](../dependencies.md)). Géode 0.5.0 livre Ed25519 seul
  (`alg = 2`, provisoire) derrière une interface qui impose déjà la
  paire : une clé `alg = 1` ne vérifie jamais tant que l'implantation
  post-quantique manque, et le format comme les bornes de D23 réservent
  déjà la place de la seconde signature. ML-DSA reste écarté : plus
  petit et plus rapide à signer, mais plus jeune et plus complexe, et ses
  implantations Rust ont eu des avis de sécurité en 2026.
- *Écarté* : Ed25519 seul (risque de long terme) ; ML-DSA (plus récent,
  plus complexe à implanter) ; XMSS / LMS [S15] (à état : une clé
  réutilisée par erreur casse tout — inacceptable pour des clés hors
  ligne copiées sur plusieurs supports) ; ECDSA P-256 (nonce, malléabilité).
- *Coût si l'on se trompe* : `alg` est un champ ; si aucune crate
  SLH-DSA auditée n'existe à G.3, Ed25519 seul est accepté
  **provisoirement** sous `alg = 2` et retiré avant 1.0 (Q1).

### 3.2 Rôles, à la manière de TUF

**D17 — Le modèle de rôles et le déroulé du client de TUF [S1], dans
l'encodage de D3.**

| Rôle | Signe | Clés | Seuil | Expiration | Où vit la clé |
|---|---|---|---|---|---|
| `root` | les clés et seuils de tous les rôles, dont lui-même | 3 | 2 | 1 an | hors ligne, trois supports séparés, deux personnes au moins à terme |
| `targets` | la délégation des espaces d'identifiants aux éditeurs ; les paquets du projet Silex lui-même (`org.silex.*`) via une délégation interne | 2 | 1 | 3 mois | hors ligne |
| `publisher/<nom>` (délégué) | les fiches de cet éditeur, limitées à ses préfixes d'identifiants | ≥ 1 (choisi par l'éditeur) | ≥ 1 | 3 mois | chez l'éditeur |
| `rebuilders` (délégué) | les attestations de reconstruction (D25) | 1 par reconstructeur | — | 3 mois | chez chaque reconstructeur |
| `snapshot` | la version de chaque métadonnée de `targets` et des délégués | 1 | 1 | 7 jours | en ligne, service du dépôt |
| `timestamp` | l'empreinte et la version de `snapshot` | 1 | 1 | 1 jour, renouvelé toutes les 4 h | en ligne, service du dépôt |
| `log` | les points de contrôle du journal (D24) | 1 | 1 | — | en ligne, service du journal |

- Les délégations sont **terminales** : un éditeur ne délègue pas plus
  loin en 0.x, et une délégation qui ne couvre pas un identifiant ne
  peut pas le signer.
- Clés comptées **une fois** chacune pour le seuil (règle de TUF [S1],
  5.4) ; une clé ne peut servir qu'à un rôle, **délégations d'éditeurs
  comprises** (aucune clé d'éditeur n'est une clé d'un autre éditeur ni
  d'un rôle de premier niveau ; corrigé en 0.5.2, relecture de G.3).
- *Identité d'une clé* (0.5.2, relecture de G.3, I-1) : une moitié Ed25519
  n'est admise que si c'est un point du sous-groupe d'ordre premier
  (`is_torsion_free`, pas seulement « pas de petit ordre ») sous son
  encodage canonique (`compress(decompress(b)) == b`) : un point a alors
  un seul encodage, donc une clé un seul identifiant. Sans cela, un secret
  `a` publiait `aB` et `aB + T` (T de torsion), signait pour les deux, et
  comptait pour deux dans un seuil. Deux clés qui partagent une moitié
  (Ed25519 ou SLH-DSA) sont refusées dans un même rôle et entre rôles :
  `(ed, pq)` et `(ed, —)` sont le même signataire. Un client peut exiger
  l'hybride (`PostQuantum::requires_hybrid`) : une clé provisoire ne
  vérifie plus.
- *Raison* : TUF est l'état de l'art contre A1 à A4, éprouvé ; séparer
  les clés en ligne (fraîcheur) des clés hors ligne (autorité) limite
  ce qu'apporte un serveur compromis.
- *Écarté* : une seule clé de dépôt (apt, apk : une clé volée suffit) ;
  signature par l'éditeur seul sans dépôt (pas de fraîcheur ni
  d'anti-gel) ; Sigstore avec identités OIDC éphémères [S5] (dépend d'un
  fournisseur d'identité en ligne et d'une autorité de certification,
  contraire au fonctionnement hors ligne ; on reprend en revanche l'idée
  du journal).
- *Coût* : la gestion des clés hors ligne pèse sur le propriétaire ;
  outils de cérémonie dans `geode` (D39).

**D18 — Rotation et révocation.**
- `root` N+1 doit être signée par un seuil des clés de N **et** de N+1 ;
  le client parcourt la chaîne des racines une à une (TUF [S1], 5.3),
  sans jamais en sauter.
- Révoquer une clé = publier une métadonnée du rôle parent qui ne la
  cite plus ; une clé en ligne compromise se remplace par `root` ;
  une clé d'éditeur par `targets`. Un éditeur dont `targets` a retiré la
  délégation quitte aussi `snapshot` (0.5.6, relecture de G.3, M-3) ;
  la clé de `snapshot` seule ne peut faire disparaître personne, puisque
  chaque délégation de `targets` doit être citée par `snapshot`.
- Après le changement de clé de `snapshot` ou `timestamp`, le client
  oublie ses versions retenues de ces rôles (protection contre l'avance
  rapide, TUF [S1], 5.3).
- Une clé d'éditeur révoquée n'invalide pas les fiches déjà installées :
  `targets` peut en revanche marquer une fiche **retirée** (liste
  `withdrawn` signée) ; le client avertit et propose la désinstallation,
  n'agit jamais seul.
- *Époque de délégation* (0.5.4, relecture de G.3, I-3) : chaque
  délégation porte une **époque** `u64` signée par `targets`. Après le
  vol d'une clé d'éditeur, `targets` remplace la clé, retire les fiches
  hostiles et **lève l'époque** ; dans la nouvelle époque, le plancher
  des numéros de publication repart de zéro, si bien que le correctif
  honnête s'installe par-dessus la publication hostile `u64::MAX` (preuve
  `a_new_epoch_lifts_the_floor_left_by_a_stolen_publisher_key`). La clé
  d'éditeur ne peut pas toucher l'époque : elle n'est que dans `targets`.
  Écarté : une borne sur les sauts de numéro, qui gênerait les éditeurs
  honnêtes sans retirer la publication hostile ni dire quand le saut est
  légitime.
  - *Coût* : 8 octets par délégation ; les signataires de `targets`
    peuvent autoriser un retour à un ancien numéro dans une nouvelle
    époque, pouvoir qu'ils avaient déjà (ils choisissent la clé
    déléguée) ; l'époque installée doit être gardée avec le numéro.

**D19 — Identité des éditeurs.** Un éditeur est un rôle délégué nommé
(`publisher/<nom>`), propriétaire d'un ou plusieurs **préfixes**
d'identifiants (`org.exemple.`). Le dépôt officiel enregistre un
éditeur après une vérification hors bande (pour un domaine : un fichier
publié sur ce domaine ; sinon : nom affiché sans domaine, marqué
« éditeur non vérifié »). Le nom affiché de l'éditeur vient de la
délégation signée par `targets`, jamais de la fiche. Il ne contient ni
contrôle, ni contrôle bidirectionnel, ni caractère invisible ou trompeur
(largeur nulle, espaces autres que l'espace ASCII, sélecteurs de
variante, usage privé…), ni espace aux bords ou doublée
(`geode_format::text::is_invisible`, relecture de G.3, M-7) ; les textes
des manifestes refusent les contrôles bidirectionnels qui réordonnent
l'affichage.
- *Coût* : un registre manuel ; voir Q10 (preuve de domaine,
  transfert d'une application entre éditeurs).

### 3.3 Fraîcheur, gel, retour arrière, mélange

**D20 — Anti-mélange : un instantané cohérent.** Le client ne combine
jamais des métadonnées de deux `snapshot` différents ; chaque
métadonnée et chaque fiche est désignée par son empreinte depuis
`snapshot` (*consistent snapshots* de TUF [S1], 6.2 : noms de fichiers
préfixés par la version ou l'empreinte).

**D21 — Anti-retour arrière et anti-gel.**
- Le client garde, par dépôt, la plus haute version vue de chaque rôle
  et, par identifiant, l'**époque** de la délégation et le plus haut
  **numéro de publication** installés ; il refuse une époque plus basse
  et, dans la même époque, un numéro inférieur ou égal ; une époque plus
  haute accepte tout numéro (D18, TUF [S1], 5.4 et 5.5).
- Une métadonnée expirée est refusée en mode en ligne ; l'horloge de
  référence est `max(clock_now(Utc), plus haute date de signature déjà
  vue)` : reculer l'horloge locale ne rouvre pas une métadonnée expirée
  (Q9 sur l'horloge de confiance).
- *Heure de base et dates d'émission* (0.5.3, relecture de G.3, I-2) :
  seule une racine (clés hors ligne) fait avancer sans borne l'heure de
  base `max(horloge, plus haute émission de root)`. Une métadonnée en
  ligne (`timestamp`, `snapshot`, `targets`, éditeur) émise plus d'une
  heure (`MAX_CLOCK_SKEW`) après l'heure de base est refusée
  (`IssuedInFuture` : clés en ligne volées, ou horloge en retard).
  Sans cela, des clés en ligne volées poussaient l'heure de référence à
  dix ans et figeaient le client pour toujours. À la rotation des clés de
  `timestamp` ou de `snapshot` (seuil compris), l'état de ces rôles est
  oublié et l'heure de référence revient à l'émission de la racine
  **avant** que la fraîcheur de celle-ci soit jugée : la racine de
  secours de D18 passe toujours.
- *Sans horloge* (`now = 0`), la mise à jour en ligne est refusée
  (`NoClock`) : seul le mode hors ligne explicite (D22) est admis, avec
  son affichage de la date de l'instantané. Une `Session` juge la
  fraîcheur à l'heure de chaque résolution, pas à celle de la mise à jour.
- *Borne du gel, prouvée par test* : un miroir **sans clé** ne peut geler
  le client au-delà de l'expiration du dernier `timestamp` accepté (1 jour
  après son émission) ; des clés en ligne volées n'y ajoutent au plus
  qu'une heure par l'horloge (`attack_stolen_online_keys_cannot_push_the_clock_ahead`,
  `attack_freeze_replayed_timestamp_expires`). Avec ces clés, un gel par
  rejeu de versions reste possible jusqu'à leur rotation par `root`
  (inhérent à TUF) ; la rotation y met fin
  (`a_rescue_root_resets_the_reference_before_its_freshness_check`).
  Condition : une horloge juste à une heure près (Q9). Au-delà, le client
  dit « le dépôt ne répond plus avec des données fraîches depuis <date> »
  et n'installe rien en ligne.

**D22 — Mode hors ligne explicite.** Un dépôt lu sur un support local
(D29) ou un fichier `.geode` isolé peut être installé avec des
métadonnées expirées **si et seulement si** l'utilisateur choisit
« installer depuis un support hors ligne » ; l'écran dit la date de
l'instantané. Les règles anti-retour arrière s'appliquent toujours ;
les mises à jour automatiques jamais.
- *Raison* : une clé USB n'a pas de fraîcheur ; refuser serait rendre
  l'installation hors ligne impossible, accepter en silence ouvrirait le
  gel.

**D23 — Données sans fin et ressources bornées.** Toute lecture a une
borne connue avant de commencer : `timestamp` ≤ 128 Kio et chaque
`root` ≤ 272 Kio (bornes fixées par le client, comme le prévoit TUF [S1],
5.3 et 5.4 ; relevées en 0.5.0 depuis 16 et 64 Kio pour admettre seize
signatures hybrides de 7 956 octets sans changer de borne quand SLH-DSA
arrivera ; `root` portée en 0.5.6 à trente-deux signatures, pire cas
258 794 octets, pour qu'une racine de seize clés passe en une étape à
seize autres, deux seuils de neuf — relecture de G.3, M-4), autres métadonnées et fiches ≤ leur longueur signée,
cristaux ≤ leur taille signée ; débit minimal exigé (sinon abandon) ;
un cristal reçu au-delà de sa taille est coupé et rejeté.

### 3.4 Journal de transparence

**D24 — Chaque fiche publiée, chaque délégation et chaque `root` sont
inscrits dans un journal de transparence ajout seul ; le client exige
une preuve d'inclusion.**
- Format : journal en tuiles de C2SP (`tlog-tiles`) [S13], servi en
  fichiers statiques comme le dépôt ; points de contrôle signés par la
  clé `log` et **cosignés par des témoins** (`tlog-witness`) [S14].
  Preuves d'inclusion et de cohérence de RFC 9162 [S6].
- Le client vérifie hors ligne : la fiche porte (dans le dépôt et dans
  le fichier `.geode`) son point de contrôle cosigné et sa preuve
  d'inclusion. Il garde le dernier point de contrôle vu et exige la
  cohérence avec le suivant (pas de vue fendue).
- Les éditeurs **surveillent** le journal pour leurs préfixes : une
  fiche qu'ils n'ont pas signée y apparaît forcément (A4 visible). Outil
  `geode watch` (D39).
- *Raison* : G3 ; c'est ce qu'apportent CT pour les certificats [S16]
  et Rekor pour Sigstore [S5]. Le format en tuiles se sert sans serveur
  actif, ce qui préserve G6.
- *Écarté* : Rekor v1 (service actif avec API) ; pas de journal (une
  clé d'éditeur volée pourrait viser un seul utilisateur sans trace).
- *Coût* : un rôle `log` et des témoins à faire vivre ; nombre de
  cosignatures exigées : Q6 (1 au départ).

### 3.5 Constructions reproductibles

**D25 — Provenance déclarée et reconstructions indépendantes.**
- La fiche porte sa provenance (D4) ; `sbuild` de Pyrite produit le
  paquet de façon déterministe (D39, D40).
- Un **reconstructeur** reconstruit depuis la source et la recette, et
  signe une attestation « fiche X reconstruite à l'identique » sous le
  rôle `rebuilders`, inscrite au journal.
- Politique du dépôt officiel : un paquet du canal principal n'est
  promu dans `targets` qu'avec **au moins une** attestation d'un
  reconstructeur indépendant de l'éditeur ; l'écran du magasin affiche
  le nombre d'attestations.
- Définition retenue : reproductible = même source, même environnement,
  mêmes instructions → copies identiques au bit près [S17].
- *Raison* : A8 ; Pyrite vise déjà une image identique au bit près entre
  l'hôte et Silex (jalon 5.7 de Pyrite).
- *Coût* : exige au moins un reconstructeur tiers ; tant qu'il n'existe
  pas, l'exigence est suspendue et l'écran le dit (Q14).

### 3.6 Dépôts multiples et applications non signées

**D26 — Plusieurs dépôts, chacun sa racine épinglée.** Ajouter un dépôt
= importer son `root` initial depuis un fichier, en confirmant son
empreinte (affichée en mots, à comparer avec celle publiée par le
dépôt). Pas de confiance au premier usage silencieuse.

**D27 — Un identifiant appartient à un seul dépôt et un seul éditeur
pour un client.** À la première installation, `system/apps/<id>/` est
**épinglé** au dépôt et au rôle éditeur ; une mise à jour venant d'un
autre dépôt ou d'un autre éditeur est refusée (changement d'éditeur :
désinstaller puis installer, en clair). Contre le typosquattage : le
dépôt officiel refuse un identifiant ou un nom affiché trop proche d'un
existant (squelette des caractères confusables, distance d'édition
≤ 2, non sourcé pour les seuils) sans revue manuelle ; le magasin montre
toujours l'identifiant, l'éditeur, la date de première publication et le
dépôt [S16].

**D28 — Applications non signées : jamais « installées ».** Un binaire
non signé se lance comme aujourd'hui sous l'identité `local.<empreinte>`
([E3] 13.2) ou `dev.<nom>`, sans « Toujours » possible pour cette
dernière. Géode n'installe rien qui ne soit pas signé par un rôle d'un
dépôt épinglé. Un développeur qui veut installer sa propre application
crée **son** dépôt local (une racine sur sa machine, D39) et l'ajoute.
- *Raison* : une seule voie d'installation, une seule vérification.
- *Coût* : un pas de plus pour un développeur ; outillé.

---

## 4. Index du dépôt et protocole

**D29 — Le dépôt est un arbre de fichiers statique, identique en ligne
et hors ligne.**

```
<dépôt>/
├── metadata/
│   ├── root/<N>.root.bin            # chaîne complète des racines
│   ├── timestamp.bin                # seul nom fixe
│   ├── <N>.snapshot.bin
│   ├── <N>.targets.bin
│   └── publisher/<nom>/<N>.targets.bin
├── crystals/<2 car.>/<identifiant hex>   # cristaux : fiches, binaires,
│                                         # icônes, catalogues, captures
├── catalog/<N>/<langue>.bin         # index de recherche (D30)
└── log/                             # journal en tuiles (D24)
    ├── checkpoint
    └── tile/…
```

- Tout fichier sauf `timestamp.bin` et `log/checkpoint` est **immuable**
  (nommé par version ou empreinte) : cache HTTP infini, miroirs et CDN
  sans coordination ; un dépôt se met à jour atomiquement en écrivant
  `timestamp.bin` en dernier.
- Servable par n'importe quel serveur de fichiers (HTTPS en ligne, TLS
  étant obligatoire pour Géode, D46 ; `file:` pour un disque ou une clé
  USB). Aucun calcul côté serveur au moment du
  téléchargement.
- *Écarté* : API dynamique (recherche côté serveur, état) — surface
  d'attaque, coût, et fuite des recherches de l'utilisateur.

**D30 — Index de recherche signé, local, par langue.** `catalog/<N>/`
contient, par langue, un fichier binaire canonique : pour chaque
application, identifiant, éditeur, nom, résumé, description courte
(texte brut, ≤ 4 Kio, sans balisage), catégories (liste fermée),
taille installée, résumé des déclarations (ressources, réseau, quotas),
identifiants des cristaux de l'icône et des captures. Il est une cible
de `targets` (donc couvert par `snapshot`). Le client télécharge la
langue de l'utilisateur et sa langue de repli ; **la recherche est
locale** (index préfixe en mémoire, normalisation Unicode et casse).
- *Raison* : vie privée (le dépôt ne voit pas les recherches),
  hors ligne, pas de service actif.
- *Coût* : le catalogue grossit avec le dépôt (estimation non mesurée :
  1 Kio par application et par langue, 1 Mio pour mille applications) ;
  téléchargement différentiel : Q4/Q5.

**D31 — Localisation.** Textes du catalogue par langue ; le français est
la langue de référence de Silex, l'anglais est livré complet : le dépôt
officiel exige `fr` et `en` pour le canal principal ; ailleurs, au moins
une langue et une langue de repli déclarée. Les textes de l'interface de
Géode (client, invites, erreurs) sont dans les catalogues du système
(`geode.*`), jamais en dur.

**D32 — Captures d'écran.** PNG, ≤ 5 par application, ≤ 1 920 × 1 200,
≤ 2 Mio chacune, décodées par `geode-parse` (sans capacité) en pixels
bruts avant d'atteindre l'interface. Téléchargées à l'ouverture de la
fiche dans le magasin, jamais pendant la recherche.

**D33 — Avant l'étape réseau.** Tout ce qui précède fonctionne depuis
un support local : le dépôt hors ligne est le même arbre (D29) sur un
second disque ou une clé, ouvert par `fs` ; un paquet isolé `.geode`
(D34) aussi. Dès que `permd` (jalon 3.7 de Silex) et les lots du service
de fichiers existent, on installe en mode texte depuis le shell
(`geode install --from <dossier> <id>`) avec le consentement en mode
texte sur la ligne système.

**D34 — Fichier `.geode` (transport isolé).** En-tête `GEODE\0` + version ;
enveloppe (fiche signée par l'éditeur, chaîne de délégation de
`targets`, point de contrôle cosigné et preuve d'inclusion) ; fiche ;
cristaux triés par identifiant, chacun aligné sur 4 Kio et précédé de
sa longueur. La vérification ne fait jamais confiance à l'ordre ni aux
longueurs du fichier : chaque cristal est recalculé et comparé à la
fiche. Sans `timestamp`, il ne prouve pas sa fraîcheur : installé
seulement en mode hors ligne (D22).
*Précisé à G.2* (`geode-format::package`, 0.4.0) : `GEODE\0` ‖ version
`u16` (1) ‖ enveloppe préfixée d'un `u32` (non vide, ≤ 1 Mio ; à G.2 un
enregistrement canonique de version 1 sans section, que G.3 remplira) ‖
fiche préfixée d'un `u32` (≤ 32 Mio) ‖ zéros jusqu'au multiple de 4 096 ;
puis, pour chaque cristal **distinct** de la fiche par identifiant
croissant : identifiant (32 octets) ‖ longueur `u64` ‖ zéros jusqu'à
4 096 ‖ contenu ‖ zéros jusqu'au multiple de 4 096 ; fin du fichier.
Tout remplissage doit être nul et rien ne suit le dernier cristal : un
seul fichier par application, à l'octet près. La lecture refuse
exactement (`MissingCrystal`, `UnexpectedCrystal`, `DuplicateCrystal`,
`LengthMismatch`, `Padding`, `Corrupt`, `TrailingBytes`…), recalcule
chaque identifiant en flux et n'alloue que de l'ordre de la fiche plus
le calcul d'un cristal à la fois (40 Kio au plus), jamais un contenu
(test à l'allocateur qui compte).

---

## 5. Client sur Silex

### 5.1 Processus et capacités

| Processus | Rôle | Détient | Ne détient **jamais** |
|---|---|---|---|
| `geoded` | transactions (installer, mettre à jour, revenir, désinstaller), état de confiance, ordonnancement | écriture de `system/apps/` et `system/crystals/` (seul écrivain, [E3] 8.4) ; `ADMIN` des domaines de quota de `system/crystals/` et de `.staging/` (D47) ; ses trois dossiers ; l'étiquette « installateur » de `permd` (notifier, ouvrir une invite d'installation) ; un `Endpoint` vers `geode-fetch`, `geode-parse`, `geode-store` | le réseau ; `user/` ; le **contenu** des dossiers `config`, `cache`, `data` des applications ; le compositeur ; les périphériques |
| `geode-store` | lecture vérifiée des cristaux (D5) | lecture de `system/crystals/` ; création de `Memory` | toute écriture de fichier ; le réseau |
| `geode-fetch` | téléchargements | une capacité réseau `connect tcp 443/80 hosts(<dépôts>)` au débit réglé ; écriture **seulement** dans `system/crystals/.staging/` par un `Endpoint` de `geoded` (pas d'accès direct à `fs`) | `system/apps/` ; toute clé ; toute décision |
| `geode-parse` | analyse de toute donnée non fiable (fiches, métadonnées, SVG, PNG) | rien (deux `Memory`) | tout le reste |
| magasin (`org.silex.geode`, application) | parcourir, chercher, demander une action | ses trois dossiers ; `geode:browse` et `geode:request` (ressources de `permd`) | toute décision : il **demande**, `geoded` fait ouvrir l'invite par le système |
| commande `geode` (shell) | idem en texte | idem | idem |

- `geoded` est lancé par `init` (manifeste de Silex) ; il n'exécute
  jamais un binaire de paquet.
- **Multi-fil** : `geode-fetch` télécharge en parallèle (connexions
  bornées par son quota, 4 par défaut) ; la vérification des cristaux est
  un pipeline : chaque cristal reçu est haché par blocs sur la réserve de
  fils de `geoded` (dimensionnée sur son masque et sa part, [OS] 4.6),
  pendant que les suivants arrivent ; écriture dans `.staging` en
  parallèle des téléchargements. L'état de confiance a **un seul
  écrivain** (le fil de transaction), comme le registre de `permd`.
- *Raison* : moindre autorité, chaque composant ne peut faire que sa
  part ; l'analyseur et le réseau sont les deux portes d'entrée
  hostiles, chacune isolée.

### 5.2 Stockage par application

- Code : `system/apps/<id>/{current, previous, app.manifest, pin}` et les
  cristaux dans `system/crystals/` ; lecture seule pour tous sauf
  `geoded`, lus **seulement** par `geode-store` ; `app.manifest` lu par
  `permd` (identité, [E3] 13.2) ; `pin` = dépôt et éditeur (D27).
- Données : `appdata/<id>/{config, cache, data}` de chaque utilisateur,
  avec leurs trois domaines de quota, créés par `permd` à la première
  exécution de l'application par cet utilisateur selon la section
  `quota` (réduite par lui), comme décrit par [E3] 9.6 (D47 ; corrigé le
  2026-12-11 : ce n'est plus `geoded` à l'installation).
- Catalogues de traduction de l'application : servis par `geode-store` à
  `locale` ([E3] 14), l'arbre `system/apps/<id>/l10n/` étant une vue de la
  fiche (exigence X6).

### 5.3 Consentement

**D35 — Installer, c'est accepter un plafond, montré par le système.**
L'écran d'installation est une **invite du système** (ligne système à
l'étape 3 ; compositeur à l'étape 6, zone inimitable, [OS] 4.6), jamais
dessinée par le magasin. Il montre, dans la langue de l'utilisateur :
- le nom, l'identifiant, l'éditeur (vérifié ou non), le dépôt, la
  version, la taille, le nombre d'attestations de reconstruction ;
- **ce que l'application pourra vous demander** (pas « ce qu'elle
  aura ») : chaque ressource avec son texte `why` cité et attribué ;
  chaque entrée réseau en mots simples (« se connecter à internet, TCP,
  port 443 », « écouter sur le réseau local, port 8000 ») ; chaque
  `talks` IPC ;
- les quotas demandés, chacun **réductible** sur place ;
- deux choix, « Annuler » (focus initial) et « Installer », armés après
  le délai de l'invite.

Après l'installation, **rien n'est accordé** : chaque demande passera
par `permd` au moment voulu ([E3] 13.3).

**D36 — Mise à jour qui demande plus.** Une mise à jour est **plus
large** si elle ajoute une ressource, une entrée réseau (port, portée,
protocole ou sens nouveau), une interface `talks`, ou augmente un quota.
- Plus large : jamais automatique. Le système montre **la différence
  seulement** (« demande en plus : … ») ; refuser garde la version
  installée et cesse de proposer cette version.
- Égale ou plus étroite : peut être automatique si l'utilisateur a
  activé les mises à jour automatiques (désactivées par défaut jusqu'au
  jalon G.13 ; voir Q12).
- Plus étroite : `permd` oublie et révoque (`endpoint_revoke`) sur-le-champ
  les autorisations qui ne sont plus déclarées.
- Les quotas réduits par l'utilisateur restent réduits ; un quota
  augmenté par la mise à jour n'augmente que s'il l'accepte.

**D37 — Révocation et réglages.** Accorder, réduire, révoquer se fait
dans Réglages › Applications ([E6]), surface du système, et en texte
avec le shell ; Géode ne duplique pas ces écrans, il leur fournit la
fiche (déclarations, textes `why`) par `geode-store`.

**D38 — Désinstallation complète.** Un lot : `system/apps/<id>/` retiré,
`config` et `cache` détruits avec leurs domaines, décisions de `permd`
oubliées, règles de `fwd` retirées ; `data` selon le choix de
l'utilisateur (« Garder mes données », cochée par défaut, [E3] 9.6) ;
puis ramassage des cristaux (D14). Rien ne reste qui porte l'identité,
sauf `data` gardé, listé comme orphelin dans Réglages.

---

## 6. Outils de l'éditeur et service du dépôt

**D39 — Une seule commande `geode`, sur l'hôte puis sur Silex.**
Sous-commandes :
- `geode check` : valide `app.manifest`, l'arborescence, l'icône
  (D12), les catalogues (au moins une langue, identifiants `app.<id>.…`),
  les plafonds (D11).
- `geode pack` : compile la fiche, découpe et hache les cristaux,
  produit un `.geode` **déterministe** (ordre trié, aucun horodatage,
  aucun champ dépendant de la machine) ; deux exécutions donnent les
  mêmes octets (test).
- `geode sign` : signe la fiche sous le rôle éditeur (clé lue d'un
  fichier chiffré ou d'un jeton matériel, Q11).
- `geode publish <dépôt>` : envoie la fiche signée et les cristaux au
  service du dépôt (ou les écrit dans un dépôt local).
- `geode repo init|add-publisher|rotate|sign-root|serve-dir` :
  cérémonies hors ligne (racine, `targets`), dépôt local d'un
  développeur.
- `geode verify`, `geode watch <préfixe>` (surveillance du journal),
  `geode rebuild <fiche>` (reconstructeur).

**D40 — Intégration à `sbuild`.** `sbuild package` (Pyrite) appelle la
bibliothèque de `geode pack` après la construction : il remplit
`provenance` (commit, empreinte de `Cargo.lock`, version de la chaîne,
empreinte de la recette) et produit le `.geode`. La reproductibilité du
paquet repose sur celle des binaires (Pyrite 5.7) et sur `geode pack`
déterministe.

**Service du dépôt `geode-depot`** (hôte Linux d'abord, Silex ensuite) :
1. reçoit une fiche signée et ses cristaux, refait **toutes** les
   vérifications du client (même bibliothèque) ;
2. applique la politique : typosquattage (D27), plafonds, langues,
   icône, taille, attestation de reconstruction (D25) ;
3. inscrit au journal, attend les cosignatures des témoins ;
4. écrit les cristaux et la métadonnée de l'éditeur, puis `snapshot`,
   puis `timestamp` (en dernier) ;
5. renouvelle `timestamp` toutes les 4 h même sans publication.
Les clés en ligne (`snapshot`, `timestamp`, `log`) sont dans un
processus signeur séparé, qui ne fait que signer des empreintes reçues
après vérification de forme. Les clés `root` et `targets` n'y sont
jamais. La publication est parallèle (hachage et vérification des
cristaux sur plusieurs fils).

---

## 7. Interfaces attendues des autres projets

| # | Projet | Ce que Géode exige | Pour le jalon de Géode | Doit exister à |
|---|---|---|---|---|
| X1 | Basalte | `Memory` remplie par un processus, **scellée**, puis transférée et projetée en exécution par un autre ; le sceau interdit toute écriture ultérieure par quiconque (alias compris) et échoue (`Busy`) s'il reste une projection inscriptible | G.9 | jalon 1.5 (fait, 0.5.0 : à confirmer pour le transfert entre processus) |
| X2 | Basalte | quotas de pages, budget (N13), affinité (N14) fixés par le lanceur ; `clock_now(Utc)` (N5) ; aléa du noyau pour `geode-fetch` (non cryptographique suffit) | G.9 | jalons 1.4 à 1.8 |
| X3 | Silex, `permd` | lire la fiche par `app.manifest` dans `system/apps/<id>/` ; étiquette « installateur » ; notification de changement de déclarations avec révocation des autorisations retirées ; ressources `ipc` (D10), `geode:browse`, `geode:request` ; invite d'installation (D35) en texte | G.9 | jalon 3.7 (0.21.0) |
| X4 | Silex, fichiers et `permd` | écriture de `system/` réservée à l'identité de `geoded` ; domaines de quota de `system/crystals/` et `.staging/` pour `geoded` ; création des domaines de quota d'`appdata/<id>/` par `permd` à la première exécution par utilisateur (D47), donc `permd` avant l'interpréteur dans l'ordre de l'étape 3 | G.9 | jalon 3.4 (0.18.0) |
| X5 | Silex, lanceur | le shell (3.6) puis `session` (6.4) obtiennent le binaire d'une application installée par `geode-store` (`Memory` scellée), plus par lecture de fichier | G.9 / G.11 | 3.6 (0.20.0) / 6.4 (0.37.0) |
| X6 | Silex, `locale` | charger les catalogues d'une application par `geode-store` | G.9 | 3.6 (0.20.0) |
| X7 | Silex, fichiers | un **lot** qui remplace plusieurs fichiers et en déplace un, atomiquement | G.9 | jalon 3.4 (0.18.0) |
| X8 | Silex, `init` | manifeste des services `geoded`, `geode-store`, `geode-fetch` (désactivé avant l'étape 7), `geode-parse` | G.9 | 3.1 (0.15.0) |
| X9 | Jaspe | widgets `List` virtualisée, `TextInput`, images (pixels bruts), défilement ; atlas IconPark | G.11 | 6.1 à 6.3 (0.34.0 – 0.36.0) |
| X10 | Silex, compositeur | une invite d'installation et de mise à jour (D35, D36) dans la zone système, avec liste longue défilante et champs de quota réductibles | G.11 | 6.5 (0.38.0) |
| X11 | Silex, Réglages | page Applications nourrie par la fiche (déclarations, `why`, versions, « Revenir à la version précédente ») | G.11 | 6.5 (0.38.0) |
| X12 | Silex, réseau | capacité `connect tcp 443 hosts(<dépôt>)` (7.4, règles par nom), débit (7.5) ; un client HTTP/1.1 minimal ; **TLS obligatoire** (D46) : amendement de l'étape 7 ([E7]) et une crate TLS auditée | G.13 | 7.3 à 7.5 (0.44.0 – 0.46.0) |
| X13 | Pyrite | `sbuild` déterministe (5.7) et une étape `package` qui appelle `geode pack` (D40) | G.10 | Pyrite 0.10.0 (5.4) puis 0.13.0 (5.7) |
| X14 | Galet | crate `galet-bootctl` (bloc de contrôle à essais, D45) ; lecture du bloc et des fichiers préalloués de l'ESP, décrément avant lancement ; puis vérification de l'ensemble système avant analyse et `min_version` | G.8 / G.12 / G.14 | à fixer avec Galet |
| X15 | Silex | capacité de partition ESP de `blocksvc` réservée à `geode-sysupdate` ; `init` qui confirme le démarrage ; service `power` ; tickets d'approbation d'administrateur (comptes, 3.8) | G.12 | à fixer avec Silex |

Aucun système de fichiers adressé par contenu n'est demandé à silexfs :
le magasin de cristaux est un dossier ordinaire, et la vérification est
dans `geode-store` (D2, D5).

---

## 8. Cibles (non mesurées sauf mention)

| Cible | Valeur visée |
|---|---|
| Vérifier un cristal de 64 Mio (8 fils) | < 50 ms — mesuré à G.1 : 24,0 ms sur deux cœurs à 4,5 GHz (D41 ; profil d'énergie de l'hôte d'avant le 2026-12-11, « performance » depuis) |
| Installer depuis un disque local une application de 50 Mio | < 1 s hors invite |
| Démarrage à froid de `geoded` | < 20 ms |
| Mémoire de `geoded` au repos | < 4 Mio |
| Catalogue de 1 000 applications, une langue | < 1,5 Mio, recherche < 5 ms |
| Taille de `geode-format` + `geode-trust` (code de vérification) | < 8 000 lignes hors tests |

---

## 9. Organisation du code

Bibliothèques `no_std` + `alloc`, sans `unsafe` (`#![forbid(unsafe_code)]`),
testées et fuzzées sur l'hôte :
`geode-format` (encodage canonique, arbre de Merkle, fiche, `.geode` ;
G.1 et G.2), `geode-manifest` (manifeste texte → fiche, catalogues,
icône ; G.2),
`geode-trust` (rôles, métadonnées, déroulé du client comme machine à
états pure sur un transport abstrait), `geode-log` (preuves et points de
contrôle), `geode-store-core` (transactions, ramassage, sur un système
de fichiers abstrait). Exécutables : `geode` (outil, crate `geode-cli` ;
`check`, `pack`, `inspect` depuis G.2), `geoded`,
`geode-store`, `geode-fetch`, `geode-parse` (Silex), `geode-depot`
(service). Crates tierces : `sha2`, `ed25519-dalek` ou équivalent
audité, SLH-DSA (Q1), `png` — toutes à licence permissive, listées
dans `docs/dependencies.md` au premier jalon qui les emploie.

---

## 10. Mises à jour, magasin, système (complément du 2026-12-11)

Décisions du contrôleur sur les exigences du 2026-12-11 (document C,
« Géode : mise à jour et magasin ») ; jalons G.7, G.8, G.12, G.14.

**D42 — Canaux et politique de mise à jour par application.**
- Un **canal** (`stable`, `essai`) est une métadonnée de l'éditeur par
  canal, `publisher/<nom>/<canal>`, signée par les **mêmes** clés et sous
  la **même** délégation terminale de `targets` (D17, D19) : un canal
  n'est pas une délégation de plus. La fiche porte son canal ; le client
  suit un canal par application (défaut `stable`). Passer d'`essai` à
  `stable` ne redescend jamais (D21) : l'application garde sa version
  jusqu'à ce que `stable` la dépasse, et l'écran le dit.
- Politique par application : `Automatic`, `Notify` ou `Manual` (défaut :
  Q12) ; créneaux (machine inoccupée, réseau non facturé à l'usage,
  batterie minimale). Une mise à jour **plus large** (D36) n'est jamais
  automatique.
- Application ouverte : la bascule du pointeur (D8) se fait tout de
  suite ; l'instance garde sa fiche épinglée (D14) et ses binaires
  scellés ; la nouvelle version sert au prochain lancement.
- Démarrage raté d'une nouvelle version (fin anormale trois fois dans la
  première minute) : « revenir à la version précédente ? » proposé,
  jamais automatique (D13).
- *Écarté* : un canal comme délégation séparée de `targets` (le document
  C le proposait) — il doublerait les clés d'un éditeur et rendrait la
  délégation non terminale.

**D43 — Installer pour moi ou pour tous.** Le code reste unique
(`system/apps/<id>/`, cristaux partagés) ; `system/apps/<id>/users` dit
qui le voit. « Pour moi » : l'utilisateur consent au plafond (D35).
« Pour tous » : un ticket d'approbation d'administrateur, saisi sur le
chemin de confiance. Une mise à jour plus large d'une application « pour
tous » : l'administrateur accepte le plafond, chaque utilisateur garde
ses décisions de `permd` et reçoit les invites au moment des demandes.
Désinstaller « pour moi » retire l'uid ; le code part quand la liste est
vide.

**D44 — Avis de confiance sur la fiche du magasin.** Avant « Installer »,
le magasin montre, tiré des métadonnées **vérifiées** et jamais du texte
de l'éditeur : le dépôt (officiel ou ajouté, D26), l'éditeur et la date
de sa première délégation (journal, D24), la date de la clé qui signe et
une rotation de moins de 30 jours, le nombre de reconstructeurs
indépendants d'accord (D25), la date de première publication de
l'identifiant. « Avis » au sens d'attestation : pas de notes
d'utilisateurs (non-objectif conservé). Dépôts tiers : ajout par fichier
de racine **et** empreinte à comparer (D26), avertissement permanent sur
leurs fiches, aucun dépôt ajouté par une application.

**D45 — Géode met à jour le système (Q3 tranchée).** Noyau, image de
démarrage (init, `devmgr`, pilotes de démarrage, `blocksvc`, `fs`) et
services forment un **ensemble système** : une seule cible signée, de
version `N` (jamais un noyau `N` avec des services `N − 1`, D20), sous un
rôle délégué `system` de `targets`.
- **Deux emplacements A/B sur l'ESP, en fichiers préalloués** à
  l'installation (`\silex\ctl`, `\silex\a\…`, `\silex\b\…`, tailles
  fixes) : `geode-sysupdate` écrit **dans** ces fichiers par numéros de
  blocs, par `blocksvc`, sans jamais toucher aux métadonnées FAT (Silex
  n'écrit pas la FAT).
- **Bloc de contrôle à essais**, en deux copies (la valide de plus haut
  `seq` gagne), lu par Galet (crate `galet-bootctl` de Galet) : par
  emplacement, version, essais restants, réussi, démarrable, empreinte ;
  emplacement actif ; `min_version`. Galet choisit, **décrémente et écrit
  avant de lancer**, vérifie la signature avant d'analyser.
- **Confirmation par `init`** : quand `fs`, `sessiond` et les services
  `essential` sont prêts (60 s au plus), `init` confirme ; sans
  confirmation, au troisième essai raté, Galet **revient seul** à
  l'ancien emplacement et le dit.
- **Compteur anti-retour** `min_version`, relevé seulement à la
  confirmation ; Galet refuse un emplacement de version inférieure. Limite
  assumée : un attaquant physique peut remettre un ancien bloc (défense
  complète : compteur du TPM, plus tard, G.14).
- Déclenchement : un ticket d'approbation d'administrateur lié à
  (ensemble, version) ; politique facultative « sécurité de
  `system/stable` sans demander », révocable. Redémarrage proposé, jamais
  imposé pendant une session.
- **Dès l'étape 3, par clé USB** : même dépôt statique hors ligne (D22,
  D29), avant tout réseau.
- *Atomicité* : chaque écriture est dans l'emplacement inactif ou dans
  une copie du bloc ; preuve sur l'hôte avec coupure à chaque octet
  (G.8).
- *Écarté* : Uptane (directeur et dépôt d'images, pour les flottes) —
  YAGNI pour un poste ; un écrivain FAT dans Silex — surface d'analyse
  inutile.

**D46 — TLS obligatoire pour tout échange réseau de Géode (Q2
tranchée).** L'intégrité reste à TUF (D17 à D24) ; TLS sert à la
**confidentialité** : sans lui, un observateur du réseau voit chaque
fiche et chaque cristal demandés, donc chaque application installée.
Aucune requête en clair, aucun repli. En plus : à chaque vérification,
les fiches de *k* applications tirées au hasard sont aussi demandées
(couverture, *k* = 8 par défaut) ; gigue de ± 30 min autour de la période
de vérification ; aucun identifiant ni témoin, `User-Agent` fixe commun.
Exige une crate TLS auditée (candidat `rustls` avec un fournisseur pur
Rust) et l'amendement de l'étape 7 de Silex (TLS pour Géode).

**D47 — Les domaines de quota d'une application sont créés par `permd`
à sa première exécution, par utilisateur.** `appdata/<id>/{config,
cache, data}` appartiennent à l'utilisateur qui lance ; `permd` les crée
à la première exécution de l'application par cet utilisateur, aux
valeurs de la section `quota` réduites par lui, et non `geoded` à
l'installation (qui ne connaît pas l'utilisateur). `geoded` ne garde que
les quotas de `system/crystals/` (défaut 25 % du volume, réglable) et du
transit `.staging/` (deux fois la plus grosse mise à jour en cours) : une
mise à jour qui n'y tient pas échoue avant de télécharger. Conséquence
pour Silex : `permd` vient avant l'interpréteur dans l'ordre de
l'étape 3.

---

## Sources

- [S1] The Update Framework Specification, version 1.0.37 —
  <https://theupdateframework.github.io/specification/latest/> (rôles,
  seuils, déroulé du client 5.3 à 5.6, *consistent snapshots* 6.2,
  attaques 1.5.2).
- [S2] TUF, « Security » — <https://theupdateframework.io/docs/security/>
  (gel, retour arrière, avance rapide, mélange, données sans fin).
- [S3] RFC 8032, Edwards-Curve Digital Signature Algorithm (EdDSA) —
  <https://www.rfc-editor.org/rfc/rfc8032.html>.
- [S4] minisign — <https://jedisct1.github.io/minisign/> (format des
  signatures ; SLH-DSA-SHA2-128s par défaut, Ed25519 en option `-E`).
- [S5] Sigstore, Rekor — <https://docs.sigstore.dev/logging/overview/> ;
  rekor-tiles — <https://github.com/sigstore/rekor-tiles>.
- [S6] RFC 9162, Certificate Transparency 2.0 —
  <https://www.rfc-editor.org/rfc/rfc9162.html> (arbre de Merkle, preuves
  d'inclusion et de cohérence).
- [S7] fs-verity — <https://www.kernel.org/doc/html/latest/filesystems/fsverity.html>
  (vérification à la lecture, cache des blocs de hachage vérifiés).
- [S8] Android, APK signature scheme v4 —
  <https://source.android.com/docs/security/features/apksigning/v4>
  (arbre de Merkle de fs-verity sur tout l'APK, installation par flux).
- [S9] Fuchsia, merkle roots —
  <https://fuchsia.dev/fuchsia-src/concepts/security/merkleroot> ;
  Fuchsia packages — <https://fuchsia.dev/fuchsia-src/concepts/packages/package>.
- [S10] BLAKE3 — <https://github.com/BLAKE3-team/BLAKE3>.
- [S11] OSTree — <https://ostreedev.github.io/ostree/introduction/>
  (magasin adressé par contenu, déploiements atomiques dédupliqués).
- [S12] Nix — <https://nixos.org/guides/how-nix-works/>.
- [S13] C2SP, Tiled Transparency Logs — <https://c2sp.org/tlog-tiles>.
- [S14] C2SP, Transparency Log Witness Protocol — <https://c2sp.org/tlog-witness>.
- [S15] RFC 8391, XMSS — <https://www.rfc-editor.org/rfc/rfc8391.html>.
- [S16] Certificate Transparency, « How CT works » —
  <https://certificate.transparency.dev/howctworks/> ; Typosquatting —
  <https://en.wikipedia.org/wiki/Typosquatting>.
- [S17] Reproducible Builds, « Definitions » —
  <https://reproducible-builds.org/docs/definition/>.
- Flatpak, Sandbox Permissions —
  <https://docs.flatpak.org/en/latest/sandbox-permissions.html> (modèle
  écarté : permissions accordées à l'installation).
- Non relus ici, cités de mémoire et marqués comme tels : FIPS 205
  (SLH-DSA, tailles de clés et de signatures) ; Cappos et al., « A Look
  in the Mirror: Attacks on Package Managers » (2008), à l'origine des
  attaques reprises par TUF.
