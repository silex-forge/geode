# Changelog

## 0.3.0 — 2026-12-11 · « Une valeur, un encodage »

Corrections des dix constats de la relecture indépendante de G.1 (un important, neuf mineurs), tous traités. Version mineure : le format canonique change (une section inconnue, acceptée jusqu'ici si son étiquette était impaire, est désormais refusée). Les jalons suivants sont renumérotés : G.N livre 0.(N+2).0.

- **I-1 — une valeur, un seul encodage accepté.** `canon` refuse toute section que le schéma ne demande pas (`CanonError::UnknownSection`, qui remplace `UnknownCriticalSection`), quelle que soit la parité de son étiquette, avant, entre ou après les sections connues et jusque dans une charge ; `decode_counting` et le compte des sections ignorées disparaissent. L'évolution d'un schéma passe par un numéro de version lu en tête et exigé exactement (`Reader::version`, `CanonError::UnsupportedVersion`) : un lecteur ancien échoue fermé devant une donnée plus récente (coût écrit dans D3 et D4). Propriété `encode(decode(x)) == x` pour **tout** `x` accepté : aller-retour sur 20 000 tirages mutés, fuzzing avec oracle différentiel (le décodeur de référence refuse lui aussi toute section inconnue), section inconnue ajoutée à chaque étiquette possible refusée.
- **M-1 — lecteur empoisonné.** Un `Reader` (et une liste `Sections`) qui a refusé une lecture garde le premier refus : toute lecture suivante et `finish` le rendent, même si le schéma l'a avalé (`let _ =`, `.ok()`) ; une liste de sections refusée ne consomme plus rien.
- **M-2 — aucun fil refusé ne fait paniquer.** `Threads` crée ses fils par `std::thread::Builder::spawn_scoped` et s'arrête au premier refus du système ; le fil de l'appelant prend sa part des tâches (au plus `workers` fils à la fois, lui compris), jusqu'à tout exécuter seul. Tests : refus simulé (0, 1, 2 fils acceptés) avec chaque tâche exécutée une fois et la même racine, et `./check.sh` relance le hachage de 16 Mio sur 64 fils sous `prlimit --nproc` à peine au-dessus des processus de l'utilisateur.
- **M-3 — profondeur 3.** Vérification réussie et refusée sur un contenu de 128² + 129 blocs + 7 octets (67 Mio), par la branche complète et sous des nœuds établis des niveaux 2 et 1 ; identifiant en flux à la même profondeur.
- **M-4 — budget du fuzzing réparti et mesuré.** `canon_decode` ne tire plus d'octets purement aléatoires qu'une fois sur 32 (ils finissaient tous en `Truncated`) ; 3 cas sur 32 sont les champs d'un vrai encodage suivis d'une liste de sections bien formée mais tirée au hasard. Les cibles rendent la variante de chaque refus, `geode-fuzz` imprime le nombre de cas par issue, et la campagne courte de `cargo test` exige que chaque issue atteignable sorte et qu'aucune ne prenne plus des deux tiers des cas.
- **M-5 — parallélisme prouvé.** Nouveau test : `workers` tâches qui s'attendent l'une l'autre (dix secondes au plus) ne se rencontrent que si elles tournent vraiment ensemble ; une exécution sérialisée ou sur moins de fils échoue.
- **M-6 — un cristal est désigné par son identifiant.** `merkle::root` et `root_parallel` ne sont plus publics ; `MerkleTree::root` devient `MerkleTree::unbound_root`, qui ne sert qu'à établir un nœud de confiance contre l'identifiant et la longueur. Conception D1 : titre et règle de désignation corrigés.
- **M-7 — lecture par bloc avec cache, identifiant en flux.** `TrustedNode` (nœud établi, construit seulement par vérification : `TrustedNode::root(id, longueur, racine)`, puis `verify_node`), `verify_block_under` (un bloc sous le plus proche nœud établi, avec la seule partie de branche qui manque), `proof_len_between`, `MerkleTree::proof_between` et `MerkleTree::digest` ; `IdBuilder` (contenu reçu par morceaux, mémoire bornée à un bloc partiel et 128 empreintes par niveau). Erreurs `LevelOutOfRange`, `NotUnderAnchor`, `ContentTooLong`. Mesure (`geode-mesure`, 64 Mio, un cœur à 2,5 GHz) : tous les blocs par `verify_block` seul 390 Mio/s, sous leur nœud de niveau 1 établi une fois 615 Mio/s ; `IdBuilder` au débit du calcul d'un seul tenant.
- **M-8 — `no_std` réel.** `./check.sh` (donc la CI) construit `geode-format` pour `x86_64-unknown-none` ; la cible est ajoutée à `rust-toolchain.toml`.
- **M-9 — `NOTICE`** décrit le contenu réel du dépôt et renvoie à `docs/dependencies.md`.
- **Mutations avec les seuls tests de la crate.** `.cargo/mutants.toml` : `cargo mutants -p geode-format` compile toutes les fonctions (`--all-features`) ; sans cela, le code de `Threads` était muté sans être construit et ses mutants « survivaient » (les 3 survivants de la relecture). Résultat : 262 mutants, **aucun survivant** : 249 tués ou non viables, 13 délais, tous des boucles rendues sans fin (`while` des niveaux de `reduce`, `depth`, `MerkleTree::build`, `IdBuilder::push`, `update` et `finish` mutés), donc détectés. Avant les deux dernières retouches, 9 survivaient : deux dans `check_index` (tués par un test d'indice hors plage refusé avant la longueur du bloc) et sept dans le code de `stream.rs` retiré depuis (constante `LEVELS`, état `above`).
- **Tests de la relecture versés** : coupures de SHA-256 en trois morceaux, exécuteurs extrêmes (`usize::MAX` fils sans rien exécuter, chaque tâche trois fois), vérification aux plus grandes longueurs, et la vérification croisée en Python (`tests/vecteurs/independant.py`, arbre reconstruit de haut en bas) contre `geode-vecteurs` : identifiants, branches complètes, branches entre niveaux et nœuds internes, lancée par `./check.sh`.
- Documentation : conception (D1, D3, D4, D5), plan G.1 (section « Relecture »), règles communes et README (numérotation des versions, état 0.3.0).

## 0.2.0 — 2026-12-10 · « Encodage canonique et arbre de Merkle »

Clôture du jalon G.1.

- Partage du hachage parallèle : `root_parallel` coupe le contenu en `TASKS_PER_WORKER` (8) tranches par fil annoncé (une seule pour un fil, jamais plus d'une par bloc), et `Threads` lance au plus `workers` fils qui prennent les tranches une à une dans une file commune : sur des cœurs hétérogènes, un cœur rapide prend plus de travail au lieu d'attendre le plus lent sur une part égale. Tests : nombre de tranches par fil, chaque tâche exécutée une fois pour 1 à 8 fils et 2 à 11 tâches, jamais plus de `workers` tâches à la fois.
- Décision **D41** (Q8 tranchée) : un binaire est vérifié en entier au chargement, jamais page par page à la faute ; mesure, partage du travail, coût d'une erreur. Section 8 de la conception : 64 Mio hachés en 24,0 ms sur deux cœurs à 4,5 GHz (cible < 50 ms sur 8 fils, marge 2,1 sur deux cœurs seuls).
- Mesures (`geode-mesure`, 64 Mio, meilleure de cinq passes, sur les quatre cœurs libres de l'hôte : deux à 4,5 GHz, deux à 2,5 GHz) : 1 370 Mio/s sur 1 fil rapide, 700 Mio/s sur 1 fil lent, 2 670 Mio/s sur 2 à 8 fils limités aux cœurs rapides ; sur les quatre cœurs mêlés, 48 à 190 ms selon l'exécution (un cœur lent de cet hôte ralentit de moitié dès qu'un cœur rapide calcule).
- Fuzzing d'une heure par cible, sans échec : `canon_decode` 2 325 000 000 cas, `merkle_verify_block` 102 000 000 cas, chacun sur un cœur à 2,5 GHz, par tranches reprenables.
- Mutations sur `geode-format` : 181 mutants, 129 tués, 38 non viables, 14 délais (boucles rendues sans fin, donc détectées), aucun survivant ; `parallel.rs` repassé après la file de tâches : 14 tués, 1 non viable.
- Plan G.1 : section « Résultat » ; README : état 0.2.0.

## 0.1.9 — 2026-12-10 · « Mutations survivantes tuées »

- Première campagne `cargo mutants` complète sur `geode-format` (196 mutants : 135 tués, 38 non viables, 14 délais, 9 survivants) ; les 9 survivants sont traités ici.
- `canon` : la règle « étiquettes strictement croissantes » n'est plus écrite deux fois (lecteur et écrivain) mais une seule, `check_order`, par comparaison totale (`cmp`) : la mutation `<` → `<=`, équivalente dans l'ancienne forme (l'égalité était déjà prise par la branche précédente), n'a plus de prise.
- `Reader::remaining` retiré : aucun appelant (YAGNI), ses deux mutants survivaient.
- `Executor` : tests qui exigent que `Sequential` et `Threads` exécutent chaque tâche exactement une fois, que `Sequential` annonce un fil et `Threads::new(n)` `max(n, 1)` fils (cinq mutants survivaient, la racine restant juste même si un exécuteur ne faisait rien grâce à la reprise des tâches oubliées).

## 0.1.8 — 2026-12-10 · « Fuzzing maison »

- Binaire `geode-fuzz` (crate `geode-fuzz`) : fuzzing déterministe sur la chaîne stable, sans dépendance tierce ; le cas `i` d'une campagne de graine `S` a pour graine `S + i`, un échec (propriété violée ou panique attrapée) affiche la graine et la commande `--case` qui le rejoue ; durée (`--seconds`) ou nombre de cas (`--iterations`).
- Cible `canon_decode` : octets arbitraires ou encodage d'une valeur tirée puis muté ; jamais de panique, tout accepté se ré-encode à l'identique (ou, avec des sections impaires inconnues, plus court et relu à l'identique), et **même verdict, même valeur et même compte de sections ignorées qu'un décodeur de référence** écrit directement d'après D3 sans `geode_format::canon` (oracle différentiel : une règle de parité affaiblie, essayée puis retirée, est trouvée en moins d'une seconde, alors que l'aller-retour seul la laissait passer).
- Cible `merkle_verify_block` : contenus de 0 à 6 blocs (parfois 129, parfois nuls), un seul changement du bloc, d'une empreinte de la branche, de l'index, de la longueur ou de l'identifiant, ou des entrées entièrement arbitraires jusqu'à `MAX_PROOF_LEN + 1` empreintes ; jamais de panique, et une acceptation n'est permise que pour le vrai bloc à l'index annoncé sous le vrai identifiant et la vraie longueur (une vérification affaiblie, essayée puis retirée, est trouvée au premier cas).
- `./check.sh` lance les deux cibles en parallèle, 60 s chacune (`FUZZ_SECONDS`, 0 pour sauter) ; `cargo test` en rejoue une campagne courte (20 000 et 1 000 cas ; 20 et 4 sous Miri). Débit sur l'hôte, selon la charge de la machine : 350 000 à 620 000 cas par seconde pour `canon_decode`, 13 000 à 34 000 pour `merkle_verify_block`.
- Vecteurs d'attaque `tests/attaques/a6-canon.txt` (20 entrées hostiles : troncatures, longueur de 4 Gio dans 10 octets, UTF-8 surlong, demi-code de substitution, au-delà de U+10FFFF, sections dupliquées, en désordre, paires inconnues à chaque niveau, octets restants) et `tests/attaques/a6-merkle.txt` (10 vérifications fabriquées, dont la confusion feuille / nœud), chacun avec son refus exact.

## 0.1.7 — 2026-12-10 · « Bornes avant allocation »

- `geode-fuzz/tests/bornes_allocation.rs` : allocateur global de test qui compte les allocations du fil (seul `unsafe` de Géode, imposé par `GlobalAlloc`, qui délègue tout à `System`) ; une longueur de 4 Gio annoncée dans 10 octets, en champ comme en section, est refusée (`Truncated`, variante exacte) sans aucune allocation, même par un schéma qui copierait la valeur ; le lecteur n'alloue jamais sur une entrée valide entière ; `verify_block` n'alloue pas. Les trois premiers échouent si le lecteur alloue avant de vérifier (mutation essayée puis retirée).
- Borne + 1 de `MAX_PROOF_LEN` : une branche de 897 empreintes est refusée (`ProofLength`) avant tout hachage.

## 0.1.6 — 2026-12-10 · « Écrivain canonique »

- `canon::Writer` et `canon::encode` : champs petit-boutistes, octets et chaînes préfixés d'un `u32` (`TooLong` au-delà de `u32::MAX`, borne testée à la borne et à la borne + 1), puis au plus une liste de sections (`SectionsWriter`) d'étiquettes strictement croissantes (`DuplicateSection`, `SectionOrder`) ; aucun champ après la liste (`FieldAfterSections`).
- Crate `geode-fuzz` : schéma d'essai `Doc` (chaque sorte de champ, sections exigée, facultatives, paire et impaire connue, liste imbriquée), générateur de valeurs (bornes des entiers, caractères de 1 à 4 octets) et mutations ciblées du format (bit, octet extrême, troncature, octets en trop, longueur `u32` extrême, section paire ou impaire insérée, plage dupliquée ou retirée, UTF-8 invalide ou surlong, échange).
- Propriétés sur 20 000 tirages chacune : `decode(encode(v)) == v` ; pour toute entrée mutée acceptée, `encode(decode(b)) == b` sans section impaire inconnue, et sinon un ré-encodage plus court qui se décode en la même valeur.
- Plan G.1 corrigé : la propriété d'origine `encode(decode(b)) == b` pour tout `b` accepté contredisait la règle des sections impaires ignorées.

## 0.1.5 — 2026-12-10 · « Lecteur canonique »

- Module `canon` de `geode-format` : `Reader` lit les entiers petit-boutistes (`u8` à `u64`), des octets et des chaînes préfixés d'un `u32` (UTF-8 validé : ni surlong, ni demi-code de substitution, ni au-delà de U+10FFFF), sans rien copier : il rend des tranches de l'entrée après avoir vérifié chaque longueur annoncée contre le reste, et n'alloue jamais.
- Sections : `Reader::sections` vérifie d'abord en un passage la structure entière de la liste (en-têtes, longueurs, étiquettes `u16` strictement croissantes), puis le schéma demande ses sections dans l'ordre (`section`, `required`) ; une section inconnue paire est refusée, impaire ignorée et comptée (`decode_counting`) ; la fin de liste est vérifiée d'office, la charge de chaque section doit être lue en entier.
- Refus typés, un test chacun avec la variante exacte : `Truncated`, `TrailingBytes`, `InvalidUtf8`, `DuplicateSection`, `SectionOrder`, `UnknownCriticalSection`, `MissingSection`, `RequestOrder` (erreur du schéma) ; troncature à chaque octet ; travail linéaire compté (1 000 sections ignorées dans 6 000 octets).
- Conception D3 précisée : modèle d'enregistrement (champs puis liste de sections), vérification structurelle avant interprétation.

## 0.1.4 — 2026-12-10 · « Hachage parallèle »

- `merkle::Executor` : trait d'exécuteur fourni par l'appelant (`workers`, `run` sur des tâches `&mut dyn FnMut() + Send`) ; la bibliothèque reste `no_std` et ne crée aucun fil. `Sequential` (fil de l'appelant) ; `Threads` (fils de `std::thread::scope`), sous la fonctionnalité `std` réservée aux outils de l'hôte.
- `merkle::root_parallel` et `CrystalId::of_parallel` : feuilles hachées par tranches contiguës de blocs entiers, chaque tâche écrivant sa propre part du niveau des feuilles (ni partage, ni verrou, ni `unsafe`) ; niveaux supérieurs sur le fil de l'appelant. Une tâche oubliée par l'exécuteur est refaite, une tâche exécutée deux fois donne le même résultat : la racine est identique à l'octet quel que soit l'exécuteur. `root` et `MerkleTree::build` passent par le même code avec `Sequential`.
- Tests : exécuteur fautif (une tâche sur deux oubliée, la première exécutée deux fois, de 0 à 1 000 fils annoncés) ; propriété `root_parallel == root` pour 1 à 16 fils sur 24 contenus jusqu'à 3 Mio.
- `geode-mesure` (crate `geode-fuzz`) : débit de `root_parallel` et de `verify_block` sur tous les blocs, par nombre de fils. Premier relevé, machine chargée par d'autres mesures : 64 Mio hachés en 22 ms sur 1 fil (2 900 Mio/s, SHA-NI) et en 7 à 12 ms sur 4 à 8 fils, sous la cible de 50 ms de la conception.

## 0.1.3 — 2026-12-10 · « Branche et vérification d'un bloc »

- `merkle::MerkleTree` (`build`, `root`, `id`, `proof`) : arbre complet gardé pour produire la branche d'un bloc, faite des empreintes sœurs, niveau par niveau.
- `merkle::verify_block(id, len, index, bloc, branche)` : sans allocation, au plus `MAX_DEPTH` (8) nœuds hachés ; refus typés `IndexOutOfRange`, `BlockLength` (bloc exact exigé, dernier bloc jamais complété par l'appelant), `ProofLength` (taille imposée par la longueur, vérifiée avant tout hachage de nœud), `Mismatch`. `depth`, `proof_len`, `MAX_PROOF_LEN` (896, atteint à `u64::MAX` octets).
- Tests : branches de toutes les formes, échange de sœurs, autre index, autre longueur de même forme ou non, dernier bloc complété refusé, compteur de nœuds hachés à `u64::MAX` octets ; un identifiant signé pour deux blocs sur la racine d'un arbre de 129 blocs ne fait pas accepter les octets d'un nœud comme bloc (confusion feuille / nœud).
- Crate `geode-fuzz` (hôte, non publiée) : générateur SplitMix64 à graine fixe, vérifié contre la séquence publiée ; propriété : pour 25 contenus jusqu'à 2 Mio (bornes de forme et longueurs tirées) et chaque index, la vérification réussit et échoue si l'on change un octet du bloc, de la branche, l'index ou la longueur.
- Conception D1 : forme de la branche et bornes de la vérification.
- Sources des vecteurs SHA-256 précisées (FIPS 180-2 annexe B, SHAVS, recueil D. I. Management pour le message de 896 bits).

## 0.1.2 — 2026-12-10 · « Racine et identifiant d'un cristal »

- `merkle::root` : racine de l'arbre d'un contenu (contenu vide : 32 zéros ; un bloc : sa feuille ; au-delà, niveaux de nœuds d'au plus 128 enfants jusqu'à une seule empreinte) ; `block_count`, `EMPTY_ROOT`.
- `CrystalId` : `SHA-256(0x02 ‖ longueur u64 petit-boutiste ‖ racine)` ; deux contenus qui ne diffèrent que par des zéros finaux ont la même racine mais des identifiants différents.
- Tests : contenu vide, un bloc, 4 096 + 1 octets, 128 blocs (un nœud plein), 129 blocs (deux niveaux), 128² + 1 blocs (trois niveaux), construits nœud à nœud.
- Vecteurs figés `tests/vecteurs/merkle.txt` (14 contenus, de 0 à 64 Mio + 1 octet), produits par l'implantation indépendante `tests/vecteurs/generer.py` (`hashlib`) et vérifiés par `geode-format` ; sous Miri, seuls les petits.
- Conception D1 précisée : nœud sans remplissage, racine d'un contenu d'un bloc = sa feuille.
- Dépendances compilées optimisées même en test (vecteurs de 64 Mio en une seconde).

## 0.1.1 — 2026-12-10 · « Premier code : SHA-256, feuille et nœud »

- Espace de travail Cargo (`resolver = "3"`, édition 2024, chaîne 1.96.0 fixée par `rust-toolchain.toml`) ; lints refusés pour tout l'espace : `unsafe_code`, `missing_docs`, `clippy::arithmetic_side_effects`, `indexing_slicing`, `unwrap_used`, `expect_used`, `panic`, conversions perdantes ; permis dans les tests seulement (`clippy.toml`).
- Crate `geode-format` (`no_std` + `alloc`, `#![forbid(unsafe_code)]`) : module `sha256`, enveloppe de la crate `sha2` (seule dépendance tierce, `docs/dependencies.md`), validée contre les vecteurs du NIST (message vide, `abc`, messages de 448 et 896 bits, un million de `a` en calcul incrémental).
- Module `merkle` : `leaf` (`SHA-256(0x00 ‖ bloc complété de zéros)`, bloc de plus de 4 096 octets refusé) et `node` (`SHA-256(0x01 ‖ enfants)`, de 1 à 128 enfants, sans remplissage) ; valeurs attendues calculées indépendamment par `hashlib` ; un nœud présenté comme feuille ne donne pas la même empreinte.
- `./check.sh` (fmt, clippy `-D warnings`, tests, doc sans avertissement, Miri un processus par test, 4 à la fois) et `.github/workflows/ci.yml` (push sur `main`, `pull_request`, `workflow_dispatch`, `concurrency`, Miri en travail séparé).
- Plans corrigés : propriétés et fuzzing maison, déterministes, sans `proptest` ni `cargo fuzz` (aucune dépendance tierce de test, chaîne stable).

## 0.1.0 — 2026-12-09 · « Conception et plans »

- Création de Géode, le répertoire d'applications du système Silex (format de paquet, signature, index du dépôt, client d'installation et de mise à jour, outils de l'éditeur, service du dépôt). Aucun code : conception, questions ouvertes et plans.
- `docs/design/conception.md` : modèle de menace (attaquants A1 à A10, objectifs, non-objectifs, anti-objectifs) et quarante décisions argumentées (D1 à D40), chacune avec sa raison, les alternatives écartées et le coût d'une erreur, sourcées (TUF, minisign, Sigstore, C2SP, RFC 8032 et 9162, fs-verity, Fuchsia, Android v4, OSTree, Nix, reproducible-builds.org) ou marquées « non sourcé ».
- Décisions structurantes : contenu adressé par un arbre de Merkle SHA-256 à blocs de 4 Kio, vérifié à chaque lecture par un service dédié, binaires scellés en mémoire avant exécution ; fiche signée en encodage binaire canonique compilée depuis le manifeste texte de Silex ; aucun script d'installation ; installation atomique par pointeur, version précédente gardée, déduplication ; rôles et déroulé du client de TUF avec signatures hybrides Ed25519 et SLH-DSA ; journal de transparence en tuiles cosigné par des témoins ; reproductibilité avec Pyrite attestée par des reconstructeurs ; dépôt en fichiers statiques, identique en ligne et sur clé USB, recherche locale ; analyseur de paquets sans aucune capacité ; installer fixe un plafond de demandes montré par une invite du système, n'accorde rien, et une mise à jour qui demande plus n'est jamais automatique.
- Interfaces attendues de Basalte, Silex, Jaspe, Pyrite et Galet (X1 à X14), avec le jalon où chacune doit exister.
- `docs/design/questions-ouvertes.md` : quinze questions (Q1 à Q15), chacune avec sa recommandation et le jalon où la trancher.
- `docs/plans/` : règles communes et un plan par jalon, G.1 (0.2.0) à G.10 (0.11.0), chacun avec ce qu'il prouve, ses tâches TDD, ses tests de propriétés, de fuzzing et d'attaque.
- README, licences MIT et Apache-2.0, `NOTICE`, fichier `VERSION`, `.gitignore`.
