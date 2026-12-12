# Dépendances tierces de Géode

Règle ([conception](design/conception.md), section 0, et
[règles communes](plans/00-regles-communes.md)) : licences permissives
seulement ; la cryptographie n'est jamais écrite dans Géode ; chaque
dépendance est listée ici au commit qui l'introduit, avec sa version, sa
licence, son état d'audit et sa raison. Les versions exactes sont figées
par `Cargo.lock`.

Aucune dépendance tierce de test, de fuzzing ni de mesure : les propriétés
et le fuzzing passent par un générateur pseudo-aléatoire maison à graine
fixe (crate `geode-fuzz`, à partir de 0.1.3).

## À l'exécution

| Crate | Version | Licence | Employée par | Raison |
|---|---|---|---|---|
| `sha2` | 0.11 (`default-features = false`) | MIT OR Apache-2.0 | `geode-format` | SHA-256 de l'arbre de Merkle (D1) |
| `ed25519-dalek` | =3.0.0 (`default-features = false`, `fast`, `zeroize`) | BSD-3-Clause | `geode-trust` (0.5.0) | moitié Ed25519 des signatures hybrides (D16) |

`geode-manifest` et `geode-cli` (0.4.0) n'ajoutent aucune dépendance
tierce : l'analyse du manifeste, des catalogues et de l'icône est écrite
dans Géode (aucune cryptographie), l'outil n'emploie que `std`.

### `sha2` (RustCrypto)

- **Raison** : SHA-256 est la seule fonction de hachage de Géode (D1) ;
  la cryptographie n'est jamais maison. `sha2` est l'implantation de
  référence de l'écosystème RustCrypto, `no_std`, avec un chemin
  accéléré SHA-NI choisi à l'exécution sur x86_64 (`cpufeatures`) et un
  chemin logiciel portable.
- **Audit** : aucun audit formel publié de `sha2` n'est connu de nous ;
  la crate est très largement employée et maintenue. Compensation dans
  Géode : l'enveloppe `geode_format::sha256` est validée contre les
  vecteurs officiels du NIST (FIPS 180-4, exemples SHA256 et
  SHA2_Additional ; SHAVS `SHA256ShortMsg.rsp`, `Len = 0`), y compris le
  million de `a` en calcul incrémental.
- **Surface** : employée seulement derrière `geode_format::sha256`
  (`Sha256::new`, `update`, `finalize`, `sha256`) ; la changer ne touche
  qu'un fichier.
- **Dépendances transitives** (toutes MIT OR Apache-2.0, RustCrypto sauf
  `cfg-if` et `typenum`) : `digest`, `block-buffer`, `crypto-common`,
  `hybrid-array`, `typenum`, `cfg-if`, `cpufeatures` (x86_64, aarch64).
  `cpufeatures` contient le code `unsafe` de détection des instructions
  du processeur ; `sha2` contient celui des intrinsèques SHA-NI.

### `ed25519-dalek` (dalek-cryptography)

- **Raison** : moitié classique des signatures de métadonnées (D16), et
  seule moitié vérifiable tant qu'aucune implantation post-quantique
  auditée n'existe (Q1). Pur Rust, `no_std` sans `alloc`.
- **Version épinglée** : `=3.0.0` dans `Cargo.toml` de l'espace de
  travail, avec `curve25519-dalek` 5.1.0 par `Cargo.lock`.
- **Audit** : audit de Quarkslab (2019) d'`ed25519-dalek` et de
  `curve25519-dalek`, constats corrigés en amont ; vérification formelle
  partielle de `curve25519-dalek` (Verus, arithmétique de champ et de
  scalaire, version 4.1.3). Avis RustSec connus, tous corrigés dans les
  versions employées : RUSTSEC-2022-0093 (oracle de double clé publique,
  corrigé en 2.0), RUSTSEC-2024-0344 (canal temporel dans la soustraction
  de scalaires, corrigé en 4.1.3), RUSTSEC-2026-0620 (dorsal AVX-512,
  corrigé en 5.1.0). Constat du 2026-12-11 : aucune autre crate de
  signature retenue n'a d'audit publié.
- **Emploi** : `VerifyingKey::verify_strict` seulement (refus des `R`
  faibles et de `S ≥ ℓ`) ; la clé publique est refusée à la lecture si
  elle a une composante de torsion ou n'est pas sous son encodage
  canonique (0.5.2 : `is_weak` seul laissait passer `A + T` et `y + p`). Signer ne sert que dans la
  fabrique de test (`feature = "fabrique"`, jamais à l'exécution) et, plus
  tard, dans l'outil de l'éditeur. Validée contre les vecteurs 1 à 3 de
  RFC 8032, section 7.1.
- **Dorsal** : `curve25519-dalek` choisit son dorsal à la construction
  (`simd` sur x86_64, avec détection des instructions à l'exécution).
  Pour la cible sans `std` de la porte de qualité (`x86_64-unknown-none`,
  flottants logiciels), le dorsal vectoriel fait tomber `rustc` : la
  porte impose le dorsal portable `serial` pour cette cible seulement. Le
  dorsal de Silex sera fixé avec sa cible réelle (G.9).
- **Dépendances transitives** : `curve25519-dalek` (BSD-3-Clause ; contient
  le code `unsafe` des dorsaux vectoriels), `curve25519-dalek-derive`
  (macro, MIT OR Apache-2.0), `ed25519` et `signature` (types, RustCrypto,
  Apache-2.0 OR MIT), `subtle` (BSD-3-Clause, comparaisons en temps
  constant), `zeroize` (Apache-2.0 OR MIT), `sha2` et ses dépendances
  (déjà listées), `rustc_version` (construction seulement, MIT OR
  Apache-2.0).

### Scripts de construction relus (porte « aucun C », 0.5.5)

Un `build.rs` peut compiler du C sans porter de nom suspect. La porte
(`tests/porte/aucun-c.py`) n'admet donc que les scripts relus à la main,
nom **et** version ; une montée de version impose une nouvelle relecture.
Relus le 2026-12-12, aucun ne lance autre chose que `rustc` :

| Crate | Version | Ce que fait `build.rs` |
|---|---|---|
| `cpufeatures` | 0.3.2 | `rustc --print cfg` pour la cible |
| `curve25519-dalek` | 5.1.0 | choix du dorsal (`serial`, `simd`, `fiat`), sans commande |
| `proc-macro2` | 1.0.107 | sonde de version de `rustc` |
| `quote` | 1.0.47 | sonde de version de `rustc` |

### Post-quantique : aucune crate (écart provisoire, Q1)

**Pas encore de protection post-quantique : aucune implantation Rust
auditée au 2026-12-11 ; cible SLH-DSA-SHA2-128s.** Examinées :

| Crate | Version | Schéma | Audit | Constat |
|---|---|---|---|---|
| `slh-dsa` (RustCrypto) | 0.2.0 | SLH-DSA | aucun (« never been independently audited ») | écartée |
| `ml-dsa` (RustCrypto) | 0.1.3 | ML-DSA | aucun ; RUSTSEC-2025-0144 (canal temporel à la signature) | écartée |
| `fips205`, `fips204` (integritychain) | 0.5.0 | SLH-DSA, ML-DSA | aucun publié | écartées |
| `libcrux-ml-dsa` (Cryspen) | 0.0.13 | ML-DSA | vérification formelle partielle (hax, F\*) | quatre avis RustSec en 2026 sur la **vérification** (RUSTSEC-2026-0076, -0077, -0125, -0126) : écartée |
| `aws-lc-rs` | — | ML-DSA | FIPS 140-3 (AWS-LC) | C, pas `no_std` : écartée |

Le format porte déjà la paire (`Scheme::Hybrid`, clé 32 + 32 octets,
signature 64 + 7 856 octets) et les bornes de D23 admettent seize
signatures hybrides ; l'implantation est un trait (`PostQuantum`) dont la
seule implantation livrée, `Unavailable`, refuse tout : une clé déclarée
hybride ne vérifie jamais. Le dépôt officiel signe donc en
`Ed25519Provisional` jusqu'à l'arrivée d'une crate auditée ; ce schéma
provisoire est retiré avant 1.0.

