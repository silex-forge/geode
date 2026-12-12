# Géode

Géode est le **répertoire d'applications du système d'exploitation
Silex** : le format des paquets, leur signature, l'index du dépôt, le
client qui installe et met à jour, les outils de l'éditeur et le service
côté dépôt. Son but : qu'installer une application sur Silex soit sûr
par construction — rien d'exécuté qui n'ait été vérifié, rien d'accordé
qui n'ait été accepté.

Une géode est une roche creuse tapissée de cristaux : un contenant de
pierres. Dans Géode, chaque fichier d'un paquet est un **cristal**,
désigné par l'empreinte de son contenu.

**État : 0.5.6 — jalons G.1 à G.3 terminés.** La conception, les
questions ouvertes et les plans de jalons sont écrits.

- `geode-format` (`no_std` + `alloc`, sans `unsafe`, construite pour une
  cible sans `std` à chaque vérification) : SHA-256 (crate `sha2`, validée
  contre les vecteurs du NIST) et identifiant d'un cristal (arbre de
  Merkle dont la racine est liée à la longueur), d'un seul tenant, en
  parallèle ou en flux (`IdBuilder`) ; vérification d'un bloc seul ou sous
  un nœud déjà établi (`TrustedNode`) ; encodage binaire canonique (une
  valeur, un seul encodage accepté) ; **fiche** de l'application
  (`card` : décodée seulement si toutes ses règles tiennent — grammaires,
  ordres, bornes, plafonds de quotas, recoupements) ; fichier **`.geode`**
  (`package` : écriture déterministe, lecture qui recalcule chaque cristal
  et refuse exactement, en mémoire de l'ordre de la fiche).
- `geode-manifest` (`no_std` + `alloc`, sans `unsafe`) : lecteur du
  format texte des manifestes de Silex, compilation d'`app.manifest` en
  fiche, contrôle des catalogues de textes, validation stricte de l'icône
  SVG au profil IconPark.
- `geode-trust` (`no_std` + `alloc`, sans `unsafe`) : clés et signatures
  (Ed25519 par `ed25519-dalek`, vérification stricte), métadonnées de
  confiance à la manière de TUF (`root`, `targets` et ses délégations
  par éditeur, `snapshot`, `timestamp`, métadonnées d'éditeur), seuils,
  rotation et révocation de clés, expirations, et le déroulé du client
  sur un transport abstrait, qui refuse chaque attaque connue contre les
  dépôts de paquets (un test par attaque).
- `geode` (crate `geode-cli`, hôte) : `geode check <dossier>`,
  `geode pack <dossier> <sortie.geode>` (mêmes octets quels que soient le
  dossier, les dates et l'ordre de parcours), `geode inspect <fichier>`.
  Trois applications d'exemple dans `tests/exemples/`.
- `geode-fuzz` (hôte) : propriétés à graine fixe, fuzzing maison de huit
  cibles (qui compte ce que chaque cible atteint), vecteurs d'attaque
  (`tests/attaques/`), mesure de débit, vecteurs confrontés à une
  implantation Python indépendante.

**Pas encore de protection post-quantique : aucune implantation Rust
auditée au 2026-12-11 ; cible SLH-DSA-SHA2-128s.** Le format exige déjà
la paire Ed25519 et SLH-DSA et lui réserve sa place ; d'ici là, le dépôt
signe en Ed25519 seul, marqué provisoire.

Rien d'autre n'est construit : ni journal, ni dépôt, ni transactions, ni
client complet. Géode n'installe donc encore rien, ni sur Silex ni ailleurs :
on peut aujourd'hui valider une application, l'empaqueter et relire le
paquet en le vérifiant octet par octet.

## Essayer

Il faut Rust (la chaîne est installée d'elle-même par `rustup` d'après
`rust-toolchain.toml`) :

```sh
git clone https://github.com/silex-forge/geode && cd geode
cargo run -p geode-cli -- check tests/exemples/notes             # valide le manifeste, les catalogues, l'icône
cargo run -p geode-cli -- pack tests/exemples/notes notes.geode  # produit le paquet
cargo run -p geode-cli -- inspect notes.geode                    # le relit en recalculant chaque cristal
```

`inspect` affiche l'identité de l'application, ce qu'elle demande, et
chaque fichier avec l'empreinte de son contenu ; un octet changé dans
`notes.geode` le fait refuser avec l'erreur exacte. Deux fichiers au
contenu identique (`share/aide.txt` et `share/aide-copie.txt` dans
l'exemple) ne sont stockés qu'une fois.

## Construire et vérifier

```sh
./check.sh             # format, clippy, tests, doc, no_std, fils refusés,
                       # vérification croisée Python, fuzzing 60 s par cible, Miri
./check.sh --no-miri   # sans Miri, pour itérer vite
FUZZ_SECONDS=3600 ./check.sh --no-miri                    # une heure par cible
cargo run -p geode-cli -- check tests/exemples/notes                  # valider
cargo run -p geode-cli -- pack tests/exemples/notes notes.geode       # empaqueter
cargo run -p geode-cli -- inspect notes.geode                         # relire
cargo run --release -p geode-fuzz -- canon_decode --seconds 60
cargo run --release -p geode-fuzz -- merkle_verify_block --case <graine>   # rejouer
cargo run --release -p geode-fuzz --bin geode-mesure -- 64 1 4 8           # débit
cargo mutants -p geode-format     # mutations, tests de la crate seule (.cargo/mutants.toml)
cargo mutants -p geode-trust -e crates/geode-trust/src/fabrique.rs
python3 -I tests/porte/verdict-mutants.py mutants.out   # verdict de la campagne
```

La porte refuse plutôt que de se dire verte à tort :
- **aucun code C** (`tests/porte/aucun-c.py`) : `cargo metadata --locked`
  doit réussir pour l'hôte et pour `x86_64-unknown-none`, et aucun paquet
  de l'arbre, local ou du registre, ne porte un nom de crate C ou FFI, une
  bibliothèque native (`links`) ou un `build.rs` absent de la liste relue
  (nom et version) ;
- **Miri** : un test ignoré n'est pas compté vert ; seuls les tests marqués
  `cfg_attr(miri, ignore = …)`, ou `#[ignore = "raison"]` pour un test que
  la porte lance ailleurs, peuvent l'être, tous et seulement eux ;
- **mutations** (`tests/porte/verdict-mutants.py`) : un mutant « non
  viable » doit porter un diagnostic de rustc situé dans le code de son
  paquet (pas un rustc tué par le plafond de mémoire), un mutant « tué »
  doit avoir été construit, et aucun ne survit ni ne dépasse son délai.

Mutations et fuzzing long se lancent sous un plafond de mémoire (cgroup,
et `ulimit -v` de quelques Gio) avec un délai court par mutant : un
mutant qui retire une borne doit échouer vite par erreur d'allocation,
pas remplir la machine (deux l'ont fait avant 0.4.0).

La chaîne stable est fixée par `rust-toolchain.toml` (1.96.0) ; Miri
emploie la chaîne nocturne figée `nightly-2026-12-06`. Dépendances tierces
à l'exécution : `sha2` et `ed25519-dalek`, primitives cryptographiques
seulement ([docs/dependencies.md](docs/dependencies.md)).

## Place dans Silex

Silex est un système d'exploitation écrit en Rust, à micro-noyau à
capacités, pour x86_64 et UEFI. Il est découpé en projets à noms de
pierres :

| Projet | Rôle |
|---|---|
| **Silex** | le système (<https://github.com/silex-forge/silex>) : services, pilotes, fichiers, terminal, bureau, réseau |
| **Basalte** | le noyau : mémoire, ordonnancement, messages, capacités |
| **Galet** | le chargeur de démarrage |
| **Jaspe** | la boîte à outils graphique |
| **Pyrite** | le compilateur Rust et la bibliothèque standard |
| **Géode** | le répertoire d'applications |

Géode est l'**installateur** que Silex prévoit : le seul composant qui
écrit `system/apps/`. Il ne remplace pas le modèle de sécurité des
applications de Silex — autorisations demandées à l'usage et données par
`permd`, quotas, pare-feu par application et par port, bac à sable à
trois dossiers `config`, `cache`, `data` — il l'alimente avec des
manifestes vérifiés. Ce que Géode attend de Basalte, de Silex, de Jaspe
et de Pyrite, avec le jalon où chaque chose doit exister, est dans la
[conception, section 7](docs/design/conception.md#7-interfaces-attendues-des-autres-projets).

## Principes de sécurité

- **Rien n'est accordé à l'installation.** Installer fixe ce qu'une
  application *pourra demander* (fichiers, périphériques, réseau jusqu'à
  l'hôte et au port, échanges avec d'autres applications) et ses quotas
  (mémoire, processeurs, part de processeur, disque, débit). Chaque
  autorisation est ensuite demandée, au moment voulu, par une invite du
  système.
- **Le consentement est dessiné par le système**, jamais par le magasin.
  Une mise à jour qui demande plus n'est jamais automatique : seule la
  différence est montrée, et refuser garde la version installée.
- **Vérifié à chaque lecture.** Tout fichier d'un paquet est un cristal
  vérifié par un arbre de Merkle SHA-256 à blocs de 4 Kio ; un binaire
  est vérifié en entier puis scellé en mémoire avant d'être exécuté.
- **Aucun script d'installation**, avec ou sans privilège.
- **Confiance à la manière de TUF** : racine hors ligne à seuil, rôles
  séparés, délégations par éditeur, protection contre le gel, le retour
  arrière, l'avance rapide et le mélange ; signatures hybrides Ed25519
  et SLH-DSA, Ed25519 seul en attendant une implantation auditée de
  SLH-DSA.
- **Journal de transparence** : toute publication est inscrite dans un
  journal ajout seul cosigné par des témoins ; une clé volée ne publie
  pas en secret.
- **Constructions reproductibles** avec Pyrite, attestées par des
  reconstructeurs indépendants.
- **TLS obligatoire** pour tout échange réseau : TUF garantit
  l'intégrité, TLS cache au réseau la liste des applications installées.
- **Le système aussi** : noyau, Galet et services sont mis à jour par
  Géode, en deux emplacements A/B, avec repli automatique si la nouvelle
  version ne démarre pas, et un compteur qui interdit de redescendre.
- **Moindre autorité** : l'analyseur de paquets tourne sans aucune
  capacité ; le téléchargeur n'a que le réseau vers le dépôt ; le
  magasin ne fait que demander.
- **Dépôt statique** : un arbre de fichiers servable par n'importe quel
  serveur, copiable sur une clé USB ; recherche locale, le dépôt ne voit
  pas ce que l'on cherche.

## Feuille de route

Les versions de Géode suivent les jalons : 0.1.0 est la conception, G.1
a livré 0.2.0, les corrections de sa relecture indépendante 0.3.0 (le
format a changé : toute section inconnue est refusée) ; depuis, le jalon
G.N livre 0.(N+2).0. G.1 à G.8 se font sur l'hôte (G.8 attend la crate
`galet-bootctl` de Galet). G.1 est terminé et relu (0.3.0), G.2 terminé (0.4.0), G.3 terminé
(0.5.0).

| Jalon | Version | Contenu | Attend |
|---|---|---|---|
| [G.1](docs/plans/g1-format-merkle.md) | 0.2.0 | encodage canonique, arbre de Merkle, fuzzing | — |
| relecture de G.1 | 0.3.0 | dix constats corrigés : une valeur, un encodage ; API de lecture avec cache | — |
| [G.2](docs/plans/g2-fiche-paquet.md) | 0.4.0 | fiche, paquet `.geode` déterministe, `geode check`, `pack` et `inspect` — **fait** | — |
| [G.3](docs/plans/g3-confiance.md) | 0.5.0 | signatures hybrides, rôles, déroulé du client, attaques — **fait** (Ed25519 seul, provisoire) | — |
| [G.4](docs/plans/g4-journal.md) | 0.6.0 | journal de transparence, témoins | — |
| [G.5](docs/plans/g5-depot-outils.md) | 0.7.0 | dépôt statique, outils de l'éditeur, service du dépôt | — |
| [G.6](docs/plans/g6-transactions.md) | 0.8.0 | transactions atomiques, client de bout en bout sur l'hôte | — |
| [G.7](docs/plans/g7-politique-maj.md) | 0.9.0 | politique de mise à jour, canaux, pour moi ou pour tous, avis de confiance | — |
| [G.8](docs/plans/g8-systeme-hote.md) | 0.10.0 | mise à jour du système A/B sur l'hôte, coupure à chaque octet | Galet (`galet-bootctl`) |
| [G.9](docs/plans/g9-silex-texte.md) | 0.11.0 | sur Silex, en texte, depuis un support local | Silex 0.21.0 |
| [G.10](docs/plans/g10-reproductibilite.md) | 0.12.0 | constructions reproductibles, reconstructeurs | Pyrite 0.13.0 |
| [G.11](docs/plans/g11-magasin-graphique.md) | 0.13.0 | magasin graphique, invite du compositeur | Silex 0.38.0, Jaspe |
| [G.12](docs/plans/g12-systeme-silex.md) | 0.14.0 | mise à jour du système sur Silex, par clé USB | Silex, Galet |
| [G.13](docs/plans/g13-reseau.md) | 0.15.0 | téléchargements et mises à jour en ligne | Silex 0.46.0 |
| [G.14](docs/plans/g14-demarrage-verifie.md) | 0.16.0 | démarrage vérifié de l'ensemble système, anti-retour | Galet |

Règles communes des plans : [docs/plans/00-regles-communes.md](docs/plans/00-regles-communes.md).

## Documentation

- [Conception](docs/design/conception.md) : modèle de menace, format de
  paquet, confiance, index et protocole, client, outils, interfaces
  attendues des autres projets — chaque décision avec sa raison, les
  alternatives écartées et le coût d'une erreur, et ses sources.
- [Questions ouvertes](docs/design/questions-ouvertes.md), chacune avec
  sa recommandation.
- [Manuel](docs/manuel.md) : ce que Géode garantit aujourd'hui, et ce
  qu'il ne garantit pas encore.
- [Dépendances](docs/dependencies.md) : chaque crate tierce, sa version,
  sa licence et son audit.
- [Plans des jalons](docs/plans/).
- [Journal des versions](CHANGELOG.md).

## Licence

Double licence, au choix : [MIT](LICENSE-MIT) ou
[Apache-2.0](LICENSE-APACHE). Voir aussi [`NOTICE`](NOTICE).
