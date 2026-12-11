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
