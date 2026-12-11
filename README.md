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

**État : 0.3.0 — jalon G.1 terminé et relu, G.2 pas commencé.** La
conception, les questions ouvertes et les plans de jalons sont écrits. La
crate `geode-format` (`no_std` + `alloc`, sans `unsafe`, construite pour
une cible sans `std` à chaque vérification) calcule SHA-256 (crate `sha2`,
validée contre les vecteurs du NIST) et l'identifiant d'un cristal (arbre
de Merkle dont la racine est liée à la longueur), d'un seul tenant, en
parallèle par un exécuteur fourni par l'appelant, ou en flux par morceaux
(`IdBuilder`, mémoire bornée) ; elle vérifie un bloc seul contre sa
branche, sans allocation, ou sous un nœud déjà établi et gardé en cache
(`TrustedNode`, `verify_node`, `verify_block_under`). Son module `canon`
lit (sans allouer) et écrit l'encodage binaire canonique : **une valeur a
un seul encodage accepté** (toute section inconnue est refusée ;
l'évolution passe par un numéro de version que le lecteur exige), et un
lecteur qui a refusé une lecture reste en échec. La crate `geode-fuzz`
(hôte) porte les propriétés à graine fixe, le fuzzing maison (qui compte
ce que chaque cible atteint), les vecteurs d'attaque, la mesure de débit et
les vecteurs confrontés à une implantation Python indépendante
(`tests/vecteurs/independant.py`). La version 0.3.0 corrige les dix
constats de la relecture indépendante de G.1. Rien d'autre n'est
construit : ni fiche, ni paquet, ni signature, ni client.

## Construire et vérifier

```sh
./check.sh             # format, clippy, tests, doc, no_std, fils refusés,
                       # vérification croisée Python, fuzzing 60 s par cible, Miri
./check.sh --no-miri   # sans Miri, pour itérer vite
FUZZ_SECONDS=3600 ./check.sh --no-miri                    # une heure par cible
cargo run --release -p geode-fuzz -- canon_decode --seconds 60
cargo run --release -p geode-fuzz -- merkle_verify_block --case <graine>   # rejouer
cargo run --release -p geode-fuzz --bin geode-mesure -- 64 1 4 8           # débit
cargo mutants -p geode-format     # mutations, tests de la crate seule (.cargo/mutants.toml)
```

La chaîne stable est fixée par `rust-toolchain.toml` (1.96.0) ; Miri
emploie la chaîne nocturne figée `nightly-2026-12-06`. Seule dépendance
tierce : `sha2` ([docs/dependencies.md](docs/dependencies.md)).

## Place dans Silex

Silex est un système d'exploitation écrit en Rust, à micro-noyau à
capacités, pour x86_64 et UEFI. Il est découpé en projets à noms de
pierres :

| Projet | Rôle |
|---|---|
| **Silex** | le système (<https://github.com/yrbane/silex>) : services, pilotes, fichiers, terminal, bureau, réseau |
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
  et SLH-DSA.
- **Journal de transparence** : toute publication est inscrite dans un
  journal ajout seul cosigné par des témoins ; une clé volée ne publie
  pas en secret.
- **Constructions reproductibles** avec Pyrite, attestées par des
  reconstructeurs indépendants.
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
G.N livre 0.(N+2).0. G.1 à G.6 se font sur l'hôte et peuvent commencer
tout de suite. G.1 est terminé et relu (0.3.0).

| Jalon | Version | Contenu | Attend |
|---|---|---|---|
| [G.1](docs/plans/g1-format-merkle.md) | 0.2.0 | encodage canonique, arbre de Merkle, fuzzing | — |
| relecture de G.1 | 0.3.0 | dix constats corrigés : une valeur, un encodage ; API de lecture avec cache | — |
| [G.2](docs/plans/g2-fiche-paquet.md) | 0.4.0 | fiche, paquet `.geode` déterministe, `geode check` et `pack` | — |
| [G.3](docs/plans/g3-confiance.md) | 0.5.0 | signatures hybrides, rôles, déroulé du client, attaques | — |
| [G.4](docs/plans/g4-journal.md) | 0.6.0 | journal de transparence, témoins | — |
| [G.5](docs/plans/g5-depot-outils.md) | 0.7.0 | dépôt statique, outils de l'éditeur, service du dépôt | — |
| [G.6](docs/plans/g6-transactions.md) | 0.8.0 | transactions atomiques, client de bout en bout sur l'hôte | — |
| [G.7](docs/plans/g7-silex-texte.md) | 0.9.0 | sur Silex, en texte, depuis un support local | Silex 0.21.0 |
| [G.8](docs/plans/g8-reproductibilite.md) | 0.10.0 | constructions reproductibles, reconstructeurs | Pyrite 0.13.0 |
| [G.9](docs/plans/g9-magasin-graphique.md) | 0.11.0 | magasin graphique, invite du compositeur | Silex 0.38.0, Jaspe |
| [G.10](docs/plans/g10-reseau.md) | 0.12.0 | téléchargements et mises à jour en ligne | Silex 0.46.0 |

Règles communes des plans : [docs/plans/00-regles-communes.md](docs/plans/00-regles-communes.md).

## Documentation

- [Conception](docs/design/conception.md) : modèle de menace, format de
  paquet, confiance, index et protocole, client, outils, interfaces
  attendues des autres projets — chaque décision avec sa raison, les
  alternatives écartées et le coût d'une erreur, et ses sources.
- [Questions ouvertes](docs/design/questions-ouvertes.md), chacune avec
  sa recommandation.
- [Plans des jalons](docs/plans/).
- [Journal des versions](CHANGELOG.md).

## Licence

Double licence, au choix : [MIT](LICENSE-MIT) ou
[Apache-2.0](LICENSE-APACHE). Voir aussi [`NOTICE`](NOTICE).
