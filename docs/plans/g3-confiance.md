# Jalon G.3 — Confiance : signatures et rôles (0.4.0)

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
