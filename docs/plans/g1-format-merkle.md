# Jalon G.1 — Encodage canonique et arbre de Merkle (0.2.0)

Conception : D1, D3, D23 de la [conception](../design/conception.md).

## Ce qu'il prouve

Qu'un contenu est désigné de façon unique par son identifiant de
cristal, qu'un bloc quelconque se vérifie avec sa seule branche, et
qu'une donnée canonique n'a qu'un encodage — sur l'hôte, sans `unsafe`,
sans panique sur entrée hostile.

## Livrables

- Espace de travail Cargo à la racine ; crate `geode-format`
  (`no_std` + `alloc`), modules `sha256` (enveloppe de `sha2`, vecteurs
  du NIST), `canon` et `merkle` ; `./check.sh` et
  `.github/workflows/ci.yml`.
- `docs/dependencies.md` (première et seule entrée : `sha2`).
- Crate `geode-fuzz` (hôte, `std`, non publiée) : générateur
  pseudo-aléatoire à graine fixe, propriétés, cibles de fuzzing maison
  `canon_decode`, `merkle_verify_block`, et mesure de débit.
- Vecteurs de test figés dans `tests/vecteurs/merkle.txt`, calculés par
  une implantation indépendante (`tests/vecteurs/generer.py`, `hashlib`).

## Tâches (TDD)

1. **Empreinte de feuille et de nœud** — test : `leaf(bloc)` vaut
   `SHA-256(0x00 ‖ bloc)` sur trois vecteurs calculés à la main
   (bloc nul, bloc de `0xff`, bloc partiel complété de zéros) ; puis
   `node(empreintes)` avec le préfixe `0x01`.
2. **Racine d'un contenu** — tests : contenu vide (racine nulle), un
   bloc, 4 096 + 1 octets, 128 blocs (un nœud plein), 129 blocs (deux
   niveaux), 128² + 1 blocs ; l'identifiant lie la longueur (deux
   contenus qui ne diffèrent que par des zéros finaux ont des
   identifiants différents).
3. **Branche et vérification d'un bloc** — `proof(index)` et
   `verify_block(id, index, bloc, branche)` ; propriété : pour tout
   contenu ≤ 2 Mio et tout index, la vérification réussit ; elle échoue
   si on change un octet du bloc, de la branche, l'index ou la longueur.
4. **Hachage parallèle** — `root_parallel(contenu, fils)` égal à
   `root(contenu)` pour 1 à 16 fils (propriété) ; la crate reste
   `no_std` : le parallélisme passe par un trait d'exécuteur fourni par
   l'appelant.
5. **Lecteur canonique** — `Reader` : entiers petit-boutistes, octets
   préfixés `u32`, chaînes UTF-8 validées, sections à étiquette `u16`
   strictement croissante ; refus : doublon, désordre, longueur au-delà
   du reste, octets restants, section paire inconnue (critique) ;
   section impaire inconnue ignorée. Un test par refus, avec la variante
   d'erreur exacte.
6. **Écrivain canonique** — propriété aller-retour :
   `decode(encode(v)) == v` et `encode(decode(b)) == b` pour tout `b`
   accepté **sans section impaire inconnue** ; avec de telles sections
   (ignorées par la règle de la tâche 5), le ré-encodage en est privé,
   plus court, et se décode en la même valeur. (Corrigé à G.1 : la
   formulation d'origine contredisait la règle des sections impaires ;
   une fiche est identifiée par ses octets signés, jamais par un
   ré-encodage, donc rien ne dépend de leur conservation.)
7. **Bornes avant allocation** — test : une longueur annoncée de 4 Gio
   dans 10 octets est refusée sans allouer (allocateur de test qui
   compte).
8. **Fuzzing** — `canon_decode` (octets arbitraires : jamais de
   panique, et tout accepté se ré-encode à l'identique) ;
   `merkle_verify_block` (branche et bloc arbitraires : jamais de
   panique, jamais d'acceptation d'un bloc modifié).

## Tests d'attaque

- A6 : entrées tronquées à chaque octet ; longueurs extrêmes ; sections
  dupliquées ; UTF-8 invalide et surlong.
- Second préimage par confusion feuille / nœud : un nœud présenté comme
  feuille ne vérifie pas (préfixes 0x00 / 0x01).

## Critère de fin

Porte de qualité verte ; une heure de fuzzing par cible sans plantage ;
aucune mutation survivante dans `merkle` ; mesure consignée du débit de
`root_parallel` sur l'hôte (Mio/s pour 1, 4, 8 fils).

## Résultat (0.2.0)

Critère de fin tenu, sur un hôte dont quatre cœurs seulement étaient
libres (deux à 4,5 GHz, deux à 2,5 GHz) :

- Porte de qualité verte, Miri compris.
- Fuzzing d'une heure par cible, sans échec : `canon_decode`,
  2 325 000 000 cas en 3 603 s (graine 10¹², sur un cœur à 2,5 GHz) ;
  `merkle_verify_block`, 102 000 000 cas en 3 622 s (graine 2 × 10¹²,
  sur un cœur à 2,5 GHz). La campagne avance par tranches de cas dont
  la position est notée après chacune : une interruption reprend là où
  elle s'était arrêtée.
- Mutations (`cargo mutants`, `geode-format`) : 181 mutants, 129 tués,
  38 non viables, 14 délais, **aucun survivant**. Les 14 délais sont des
  boucles rendues sans fin (conditions `> 1` des boucles `while` de
  `reduce`, `depth`, `proof_len`, `climb` et `MerkleTree::build`
  mutées ; `skip_unknown` remplacé par `Ok(())` n'avance plus le
  curseur) : le test qui les exerce ne finit pas, la mutation est donc
  détectée. Le passage précédent (0.1.8) laissait 9 survivants, tués en
  0.1.9. Après la file de tâches de 0.2.0, `parallel.rs` repassé seul :
  15 mutants, 14 tués, 1 non viable.
- Débit de `root_parallel` sur 64 Mio : 1 370 Mio/s sur 1 fil (cœur à
  4,5 GHz), 700 Mio/s (cœur à 2,5 GHz), 2 670 Mio/s sur 2, 4 ou 8 fils
  limités aux deux cœurs rapides ; détail, variabilité sur cœurs mêlés et
  décision dans D41 de la conception. Le partage du travail a été changé
  à cette occasion (plusieurs tranches par fil, prises dans une file).
  Ces mesures datent du 2026-12-10, avant le passage de l'hôte au profil
  d'énergie « performance » (depuis le 2026-12-11) : les mesures
  suivantes ne leur sont pas directement comparables.

## Relecture indépendante et corrections (0.3.0)

Une relecture indépendante de 0.2.0 a relevé un constat important et neuf
mineurs ; tous sont corrigés en 0.3.0 (détail dans `CHANGELOG.md`) :

- **I-1** : une valeur avait plusieurs encodages acceptés (sections
  inconnues d'étiquette impaire ignorées). Toute section inconnue est
  désormais refusée (`UnknownSection`) ; l'évolution passe par un numéro
  de version exigé (`Reader::version`). La propriété de la tâche 6 vaut
  donc sans exception : `encode(decode(b)) == b` pour tout `b` accepté.
- **M-1** : un lecteur qui a refusé une lecture reste en échec.
- **M-2** : `Threads` ne panique plus si le système refuse un fil.
- **M-3** : vérification réussie et refusée à la profondeur 3.
- **M-4** : budget de `canon_decode` réparti (1 cas brut sur 32), issues
  comptées et exigées par la campagne courte.
- **M-5** : test de concurrence qui échoue sur une exécution sérialisée.
- **M-6** : la racine seule n'est plus publique ; tout passe par
  l'identifiant.
- **M-7** : `TrustedNode`, `verify_node`, `verify_block_under`,
  `proof_between`, `IdBuilder`.
- **M-8** : construction pour `x86_64-unknown-none` dans `check.sh`.
- **M-9** : `NOTICE` à jour.

Les mutations se jouent désormais avec les **seuls tests de
`geode-format`** et toutes ses fonctions compilées (`.cargo/mutants.toml`) :
la relecture avait trouvé 3 survivants dans `Threads`, muté sans être
construit faute de la fonction `std`.

