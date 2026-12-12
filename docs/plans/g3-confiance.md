# Jalon G.3 — Confiance : signatures et rôles (0.5.0)

Conception : D16 à D23, D26 à D28.

## Ce qu'il prouve

Que le déroulé du client de TUF, dans l'encodage canonique de Géode,
refuse chacune des attaques nommées par la conception avec la bonne
erreur, et accepte un dépôt honnête au travers de rotations de clés.

## Prérequis

G.1, G.2. Décision Q1 (crate SLH-DSA) prise au début du jalon et
consignée dans la conception.

## Livrables

- Crate `geode-trust` (`no_std` + `alloc`) : clés, signatures hybrides,
  métadonnées (`root`, `targets`, délégations `publisher/<nom>`,
  `rebuilders`, `snapshot`, `timestamp`), état de confiance, déroulé du
  client.
- Le déroulé est une **machine à états pure** : il demande des octets
  (« donne-moi `metadata/12.snapshot.bin`, au plus N octets ») à un
  transport abstrait et reçoit l'heure de référence ; aucun accès réseau
  ni fichier dans la crate.
- Générateur de dépôts de test `tests/fabrique/` (crée racines, clés,
  délégations, versions, expirations à volonté).
- Cibles de fuzzing `metadata_decode`, `client_session` (transport
  hostile qui répond n'importe quoi).

## Tâches (TDD)

1. **Signature hybride** — vecteurs officiels Ed25519 (RFC 8032) et
   SLH-DSA ; une signature hybride est refusée si l'une des deux parties
   manque ou est fausse ; contexte de domaine `geode/v1/<rôle>` :
   une signature de `snapshot` présentée comme `timestamp` est refusée.
2. **Seuils** — une clé compte une fois ; deux signatures de la même
   clé n'atteignent pas un seuil de 2 ; une clé d'un autre rôle ne compte
   pas.
3. **Chaîne des racines** — N → N+1 signée par un seuil de N **et** de
   N+1 ; saut de version refusé ; version qui recule refusée ; taille
   bornée ; après rotation de `timestamp` ou `snapshot`, l'état retenu de
   ces rôles est oublié.
4. **`timestamp`, `snapshot`, `targets`** — ordre de TUF ; empreinte de
   `snapshot` contrôlée avant sa signature ; versions monotones ;
   expirations contre l'heure de référence `max(horloge, plus haute date
   vue)`.
5. **Délégations terminales** — un éditeur ne signe que ses préfixes ;
   une fiche `org.autre.x` signée par `publisher/exemple` est refusée ;
   la délégation est terminale.
6. **Numéro de publication** — refus d'une fiche de numéro inférieur ou
   égal à celui installé pour le même identifiant (anti-retour arrière
   par application).
7. **Épinglage** (D27) — une fiche d'un identifiant épinglé à un autre
   dépôt ou un autre éditeur est refusée.
8. **Mode hors ligne** (D22) — métadonnées expirées acceptées seulement
   avec le drapeau explicite ; retour arrière toujours refusé.
9. **Liste `withdrawn`** — une fiche retirée est signalée, jamais
   désinstallée par la bibliothèque.
10. **Données sans fin** — chaque demande au transport porte sa borne ;
   un transport qui en rend plus est coupé (`TooLarge`).

## Tests d'attaque (un vecteur par ligne, erreur exacte attendue)

| Attaque | Vecteur |
|---|---|
| installation arbitraire (A1, A2) | fiche non signée ; signée par une clé inconnue |
| gel (A1, A3) | `timestamp` rejoué après expiration |
| retour arrière (A1, A2) | `snapshot` de version inférieure ; fiche plus ancienne |
| avance rapide (A3) | `snapshot` version 2⁶³ signé par une clé volée puis rotation : le client récupère |
| mélange (A2) | `targets` d'un instantané avec `snapshot` d'un autre |
| données sans fin (A1) | `timestamp` de 1 Gio |
| compromission sous le seuil (A10) | une seule clé `root` sur trois volée |
| clé d'éditeur volée (A4) | signature hors des préfixes délégués |
| confusion de dépôts | même identifiant servi par un second dépôt |
| horloge reculée | heure locale avant la plus haute date vue |

## Critère de fin

Tous les vecteurs refusés avec la bonne erreur ; dépôt honnête accepté
après trois rotations de `root` et deux de `timestamp` ; une heure de
fuzzing de `client_session` ; aucune mutation survivante dans le déroulé.

## Réalisation et écarts (0.5.0)

- **Q1 tranchée** (contrôleur, 2026-12-11) : pas encore de protection
  post-quantique : aucune implantation Rust auditée au 2026-12-11 ; cible
  SLH-DSA-SHA2-128s. Ed25519 seul (`ed25519-dalek` =3.0.0) derrière une
  interface qui impose déjà la paire : `Scheme::Hybrid` exige les deux
  moitiés, l'implantation post-quantique est un trait (`PostQuantum`)
  dont la seule implantation livrée, `Unavailable`, refuse tout. Le dépôt
  signe en `Scheme::Ed25519Provisional`. Les vecteurs SLH-DSA ne sont donc
  pas joués ; la logique hybride est éprouvée avec un faux schéma de test
  (`FakePostQuantum`, falsifiable, jamais hors des tests).
- **Place réservée** : signature hybride encodée 7 956 octets ; la plus
  grosse `root` admise (seize clés hybrides par rôle, trente-deux
  signatures depuis 0.5.6) fait 258 794 octets et le plus gros
  `timestamp` (seize signatures) 127 378 : bornes de D23 relevées à
  272 Kio et 128 Kio (au lieu de 64 et 16) pour que SLH-DSA
  entre sans changement de format ni de borne
  (`worst_case_hybrid_envelopes_fit_the_bounds`).
- **Transport** : un trait synchrone `Transport::fetch(chemin, puits)`
  dont le puits (`Sink`) porte la borne et coupe au-delà, plutôt qu'une
  machine à états qui rend des demandes : même propriété (aucun accès
  réseau ni fichier dans la crate, chaque demande bornée,
  `every_request_carries_its_bound`), code plus simple. `geoded`
  fournira le transport.
- **Fabrique** : dans la crate, module `fabrique` sous
  `feature = "fabrique"` (aussi employé par `geode-fuzz`), au lieu de
  `tests/fabrique/`. Clés de test engendrées de façon déterministe depuis
  `"geode/v1/CLE-DE-TEST/…"`, marquées comme telles.
- **Mise à jour atomique** : `TrustState::update` travaille sur une copie
  et ne retient rien en cas d'échec (`a_failed_update_changes_nothing`).
- **Reportés** : métadonnées `rebuilders` (avec G.10, reproductibilité) ;
  persistance de l'état de confiance (G.6) ; remplissage de l'enveloppe
  de signature du `.geode` (G.5, outils de l'éditeur).

| Attaque | Test |
|---|---|
| installation arbitraire | `attack_arbitrary_installation_unsigned_or_unknown_key` |
| gel | `attack_freeze_replayed_timestamp_expires` |
| retour arrière | `attack_rollback_of_timestamp_and_snapshot`, `snapshot_never_lets_a_targets_recede_or_vanish`, `attack_older_card_and_repository_confusion` |
| avance rapide | `attack_fast_forward_then_recovery_by_rotation` |
| mélange | `attack_mix_and_match_targets_from_another_snapshot` |
| données sans fin | `attack_endless_data_is_cut_at_the_bound`, `sink_refuses_past_its_bound` |
| compromission sous le seuil | `attack_one_stolen_root_key_out_of_three`, `next_root_needs_both_thresholds` |
| clé d'éditeur volée | `attack_stolen_publisher_key_outside_its_prefixes` |
| confusion de dépôts | `attack_older_card_and_repository_confusion` |
| horloge reculée | `attack_clock_set_back_does_not_reopen_expired_metadata` |
| moitié post-quantique absente | `hybrid_key_never_verifies_while_the_post_quantum_half_is_missing`, `hybrid_repository_needs_the_post_quantum_half` |

## Résultat (0.5.0)

- Porte de qualité verte, Miri compris ; 68 tests dans `geode-trust`.
- Fuzzing d'une heure par cible, binaire figé, graine
  7 450 483 635 542 980 000, sans échec : `client_session` 3 000 000 de
  sessions en 3 606 s (transport hostile), `metadata_decode`
  342 000 000 de cas en 3 612 s.
- Mutations sans survivant : `geode-trust` 282 mutants (204 tués,
  78 non viables ; la fabrique de test est exclue).
- Mesures des signatures : conception, D16.
