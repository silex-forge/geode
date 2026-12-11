# Jalon G.2 — Fiche et paquet `.geode` (0.4.0)

Conception : D4, D6, D9 à D12, D34, D39 (`check`, `pack`).

## Ce qu'il prouve

Qu'un manifeste texte de Silex se compile en une fiche canonique
validée, qu'un paquet `.geode` se produit de façon déterministe et se
relit sans faire confiance à sa structure, et qu'un paquet hostile est
refusé sans panique ni excès de ressources.

## Prérequis

G.1. Le lecteur `silex-manifest` du dépôt Silex n'est pas une
dépendance : `geode-manifest` contient un lecteur du même format
([E3] 6.1), avec les mêmes tests de conformité (copie des cas du dépôt
Silex quand ils existent ; sinon cas écrits ici et proposés à Silex).

## Livrables

- Crate `geode-manifest` (`no_std` + `alloc`) : texte → modèle →
  fiche ; catalogues ; icône.
- Module `geode-format::card` : modèle de la fiche, encodage canonique
  et **toutes** ses validations (corrigé à G.2 : le plan les mettait dans
  `geode-manifest`, mais le client et `geode-store` décodent la fiche
  sans lire de texte ; une fiche reçue doit être refusée par les mêmes
  règles que celles du compilateur, donc au décodage, dans la crate de
  vérification).
- Module `geode-format::package` : lecture et écriture du `.geode`.
- Outil `geode` (hôte) : `check`, `pack`, `inspect`.
- Cibles de fuzzing `manifest_parse`, `card_decode`, `package_read`,
  `icon_validate`.

## Tâches (TDD)

1. **Identifiant** — tests table : acceptés (`org.silex.hello`,
   `io.a-b.c9`) ; refusés (un seul composant, majuscule, `_`, `..`,
   début ou fin par `.`/`-`, 65 octets, caractère non ASCII).
2. **Chemins d'entrées** — refus : `..`, `.`, composant vide, `/`
   initial, 256 octets, 17 composants, caractère hors `[a-z0-9._-/]`,
   un chemin préfixe d'un autre (`bin` et `bin/x`).
3. **Déclarations** — `requests` ⊆ ressources connues de `permd` ;
   entrées réseau « protocole ports portée » ([E3] 13.7) analysées et
   normalisées (plages triées, fusionnées) ; `[ipc]` (D10) ; refus de
   tout doublon.
4. **Quotas** — unités (`K`, `M`, `G`, `%`), plafonds de D11 à la borne
   et borne + 1, débordement arithmétique impossible (propriété).
5. **Localisation** — au moins une langue, langue de repli présente,
   clés `name`, `summary`, `why.<ressource>` présentes pour chaque
   ressource déclarée dans chaque langue fournie.
6. **Icône** — validateur du profil IconPark trichrome (D12) : liste
   blanche d'éléments et d'attributs, couleurs gabarits (quatre dans
   `jaspe-svg-subset`, corrigé à G.2, voir Q16), `viewBox`
   48 × 48 ; refus de `script`, `image`, `text`, `filter`, `href`
   externe, entités XML, profondeur > 16, taille > 64 Kio.
7. **Fiche** — compilation en encodage canonique (sections de D4) ;
   aller-retour ; l'identifiant de la fiche est son identifiant de
   cristal.
8. **`geode pack` déterministe** — test : deux exécutions sur le même
   arbre, dans des dossiers différents, à des dates différentes,
   avec un ordre de parcours du système de fichiers mélangé, donnent les
   mêmes octets.
9. **Lecture du `.geode`** — chaque cristal recalculé et comparé à la
   fiche ; refus : cristal manquant, en trop, en double, longueur
   fausse, alignement faux, enveloppe absente (la vérification de
   signature viendra en G.3 ; ici, l'enveloppe est lue et bornée).
10. **Bornes de ressources** — la lecture d'un paquet de N octets
   n'alloue pas plus de O(taille de la fiche) + un bloc par fil
   (allocateur de test qui compte).

## Tests d'attaque

- A6 : paquets fabriqués (fiche annonçant 65 537 entrées ; cristal de
  taille annoncée 2⁶⁴ − 1 ; même chemin deux fois ; icône SVG « bombe »
  d'entités ; manifeste de 10 Mio d'une seule ligne).
- A5 : déclarations trompeuses (texte `why` qui imite une phrase du
  système — l'invite le cite et l'attribue, le test vérifie seulement
  qu'il est traité comme une donnée) ; quotas absurdes.

## Critère de fin

Porte de qualité verte ; `geode check` et `geode pack` sur trois
applications d'exemple (`tests/exemples/`) ; une heure de fuzzing par
cible.

## Résultat (0.4.0)

Critère de fin tenu (constaté en 0.4.1, tag `v0.4.0` posé sur 0480a11
après la fin du fuzzing) :

- Porte de qualité verte, Miri compris ; `geode check` et `geode pack`
  sur les trois exemples de `tests/exemples/`.
- Fuzzing d'une heure par cible, graine 7 450 483 635 542 980 000,
  tranches de 200 000 cas reprises après deux interruptions, sans
  échec : `manifest_parse` 214 600 000 cas en 3 602 s, `card_decode`
  174 800 000 cas en 3 602 s, `package_read` 65 000 000 cas en 3 603 s,
  `icon_validate` 4 502 400 000 cas en 3 600 s. Pendant le jalon, le
  fuzzing avait trouvé trois manières de glisser du balisage dans une
  icône acceptée, corrigées avec leur test de régression.
- Mutations sans survivant : `geode-format` 572 mutants (496 tués,
  70 non viables, 5 délais, boucles de lecture rendues sans fin sans
  allouer), `geode-manifest` 315 mutants (259 tués, 54 non viables,
  1 délai).
- Mémoire de la lecture d'un paquet : de l'ordre de la fiche plus le
  calcul d'un cristal à la fois (40 Kio au plus), crête identique pour
  1 Mio et 16 Mio de contenu (allocateur qui compte,
  `crates/geode-fuzz/tests/bornes_allocation.rs`).
- Incident : deux mutants (boucle de l'arbre, remplissage) ont alloué 11
  puis 28 Gio et fait tomber la machine ; boucles et remplissage bornés
  d'avance en 0.4.0, campagnes désormais sous plafond de mémoire.
