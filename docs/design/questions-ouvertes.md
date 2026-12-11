# Géode — questions ouvertes

Ce que la [conception](conception.md) n'a pas pu trancher, chacune avec
le jalon où elle doit l'être et une recommandation. Une question
tranchée quitte cette liste pour une décision **Dn** de la conception,
dans le même commit.

### Q1 — Crate SLH-DSA auditée

D16 exige des signatures hybrides Ed25519 et SLH-DSA-SHA2-128s. La règle
de Silex est « cryptographie auditée, jamais maison ». L'état d'audit
des implantations Rust de SLH-DSA (RustCrypto `slh-dsa`, autres) n'est
pas vérifié ici.
**Tranchée le 2026-12-11 (G.3, décision du contrôleur sur constat)** :
aucune implantation Rust de SLH-DSA ni de ML-DSA n'est auditée
(RustCrypto `slh-dsa` et `ml-dsa` disent n'avoir jamais été audités,
`fips204` et `fips205` n'ont aucun audit publié, `libcrux-ml-dsa` a eu
quatre avis RustSec en 2026 sur la vérification). **Pas encore de
protection post-quantique : aucune implantation Rust auditée au
2026-12-11 ; cible SLH-DSA-SHA2-128s.** Ed25519 seul, `alg = 2`, derrière
l'interface hybride (D16). À rouvrir dès qu'un audit est publié.
**Recommandation** : si une implantation pure Rust, `no_std`, à licence
permissive et auditée existe à G.3, l'employer ; sinon publier avec
`alg = 2` (Ed25519 seul) en le marquant provisoire, garder le format
hybride testé avec des vecteurs officiels, et basculer avant 1.0. Ne
pas écrire SLH-DSA soi-même.

### Q2 — TLS pour le transport

L'intégrité ne dépend pas de TLS (D17 à D24) ; la **vie privée** si :
un observateur du réseau voit quelles fiches et quels cristaux sont
téléchargés. L'étape 7 de Silex excluait TLS du système ([E7],
non-objectifs).
**Tranchée le 2026-12-11 (décision du contrôleur) : TLS obligatoire**
pour tout échange réseau de Géode, sans requête en clair ni repli (D46) ;
l'étape 7 de Silex est amendée pour fournir TLS à Géode (candidat :
`rustls` avec un fournisseur de cryptographie pur Rust, audité). En plus,
une **couverture** légère : les fiches (petites) de *k* = 8 applications
tirées au hasard à chaque vérification, et une gigue sur la période ;
télécharger des cristaux leurres reste écarté (coût sans garantie).

### Q3 — Mises à jour du système par Géode

Le noyau, Galet et les services pourraient être livrés comme des
paquets Géode (même racine de confiance, canal `system`). Cela exige un
double emplacement système (A/B), un retour arrière au démarrage et le
démarrage vérifié.
**Tranchée le 2026-12-11 (décision du contrôleur) : oui, dès l'étape 3,
par clé USB** (D45) : ensemble système signé sous un rôle délégué
`system` de `targets`, deux emplacements A/B en fichiers préalloués sur
l'ESP, bloc de contrôle à essais lu par Galet, confirmation par `init`,
repli automatique, compteur anti-retour ; preuves sur l'hôte (G.8), puis
sur Silex (G.12), puis démarrage vérifié (G.14).

### Q4 — Compression des cristaux et du catalogue

Compresser (zstd) réduit le transfert, mais ajoute un décompresseur
dans la chaîne de vérification (analyseur hostile). **À trancher à G.13.**
**Recommandation** : ne compresser que le **transport** (le cristal est
haché décompressé, D1 reste vrai) ; décompresser dans `geode-parse`, sans
capacité, avec une borne de sortie égale à la taille signée ; ne rien
compresser avant d'avoir mesuré le gain sur de vrais paquets.

### Q5 — Deltas sous le cristal

D15 ne télécharge que les cristaux changés. Un gros binaire qui change
d'un octet est retéléchargé en entier. Découpage défini par le contenu
(FastCDC) ou deltas binaires sont possibles. **À trancher après G.13,
sur mesures** ; critère (décision du 2026-12-11) : si, au jalon réseau
(G.13), la médiane des octets téléchargés par mise à jour dépasse 50 %
de la taille de l'application sur les dix applications du dépôt
officiel, découpage par contenu (FastCDC) des cristaux de plus de
1 Mio — l'adressage par contenu reste, aucun analyseur de deltas.
**Recommandation** : rien en 0.x ; si un besoin mesuré apparaît, un
découpage défini par le contenu (des cristaux plus petits) plutôt qu'un
format de delta : il garde l'adressage par contenu et n'ajoute pas
d'analyseur.

### Q6 — Témoins du journal

D24 exige des points de contrôle cosignés. Qui fait tourner les témoins,
et combien en exiger ? **À trancher à G.4.**
**Recommandation** : exiger 1 cosignature au départ, d'un témoin tiers
existant qui suit le protocole C2SP `tlog-witness` s'il accepte le
journal, sinon d'un témoin tenu par une autre machine que le dépôt ;
monter à 2 sur 3 avant 1.0. Le nombre exigé est dans `root`, donc
modifiable sans nouvelle version du client.

### Q7 — Forme de la ressource `ipc` dans `permd`

D10 déclare `provides` et `talks`. Reste à fixer : comment une
application publie une interface (registre dans `session` ?), si
« Toujours » est permis, et comment l'invite nomme une interface.
**À trancher avec Silex à G.9 (texte) puis G.11.**
**Recommandation** : registre des interfaces dans `session`, nom
d'interface tiré du catalogue de l'application qui la fournit et cité ;
« Toujours » permis ; une interface fournie par une application non
installée n'est jamais joignable.

### Q8 — Vérification à la faute de page (tranchée)

Tranchée à G.1 sur mesure : non, un binaire est vérifié en entier au
chargement ; décision **D41** de la [conception](conception.md), avec le
débit mesuré et le coût d'une erreur. Le numéro reste réservé.

### Q9 — Horloge de confiance

L'anti-gel (D21) dépend de `clock_now(Utc)`, dont la source (horloge
temps réel de la machine) est falsifiable par un attaquant physique ou
fausse sur une machine neuve. **À trancher à G.9.**
**Recommandation** : horloge de référence monotone
`max(horloge, plus haute date signée vue)` (déjà dans D21) ; une
horloge en retard de plus d'un jour sur la date du dernier `timestamp`
reçu est signalée à l'utilisateur ; pas de synchronisation de temps
dans Géode (elle appartient au réseau de Silex, étape 7).

### Q10 — Identité des éditeurs et transfert

D19 enregistre les éditeurs par vérification hors bande. Restent :
preuve de domaine automatisable (fichier `.well-known` sur HTTPS, donc
dépendant d'une PKI web), éditeur sans domaine, et **transfert**
d'une application d'un éditeur à un autre (rachat, abandon).
**Recommandation** : preuve de domaine manuelle en 0.x ; transfert =
nouvelle délégation signée par `targets`, inscrite au journal, affichée
à l'utilisateur à la mise à jour comme un changement d'éditeur qu'il
doit accepter (exception unique et explicite à D27).

### Q11 — Garde des clés des éditeurs et de la racine

Fichier chiffré par phrase secrète, jeton matériel (FIDO2 ne signe pas
des données arbitraires ; PKCS#11 n'existe pas sur Silex), ou
partage de secret. **À trancher à G.3 pour la racine, G.5 pour les
éditeurs.**
**Recommandation** : racine et `targets` sur trois supports hors ligne
distincts, chacun chiffré (Argon2id + AEAD de crates auditées), cérémonie
documentée et scriptée par `geode repo` ; éditeurs : même fichier
chiffré par défaut, jetons matériels plus tard sur l'hôte seulement.

### Q12 — Mises à jour automatiques par défaut

D36 n'automatise que les mises à jour égales ou plus étroites. Les
activer par défaut améliore la sécurité (correctifs) ; les désactiver
respecte le contrôle de l'utilisateur et la bande passante.
**Recommandation** : activées par défaut à partir de G.13 pour les
mises à jour égales ou plus étroites, avec une notification après coup
et le retour arrière d'un geste ; jamais sur un réseau marqué « mesuré »
(quand Silex le saura). Le 2026-12-11, la politique devient réglable
par application (`Automatic`, `Notify`, `Manual`) avec des créneaux et
un canal (D42, G.7) ; reste à trancher la **valeur par défaut**, à G.7.

### Q13 — Rétention des versions

D13 garde une version précédente. Plus (pour revenir de deux versions)
coûte de l'espace ; moins (rien) supprime le retour arrière.
**Recommandation** : une seule, `previous` ; l'utilisateur peut la
supprimer pour gagner de la place dans Réglages › Stockage.

### Q14 — Reconstructeurs indépendants

D25 exige une attestation d'un reconstructeur indépendant pour le canal
principal. Il n'en existe aucun au départ. **À trancher à G.10.**
**Recommandation** : un reconstructeur tenu par le projet sur une
machine et un compte distincts de ceux du dépôt, en attendant un tiers ;
l'écran du magasin dit franchement « reconstruit par le projet
seulement ». Exigence suspendue tant que Pyrite 5.7 n'a pas prouvé la
reproductibilité.

### Q15 — Applications livrées avec Silex

Les applications du bureau (Fichiers, Terminal, Réglages, le magasin
lui-même) sont dans l'image du système. Doivent-elles devenir des
paquets Géode, mis à jour séparément ?
**Recommandation** : non en 0.x : elles suivent la version de Silex et
sont dans `system/` comme aujourd'hui ; les décrire tout de même par un
`app.manifest` au format de Géode, pour que `permd` et Réglages les
traitent comme les autres. Rouvrir avec Q3.

### Q16 — Lecteur commun du sous-ensemble SVG des icônes (dette de G.2)

D12 veut une icône validée « par `geode-parse` » ; le sous-ensemble SVG
d'IconPark est déjà défini et lu par `jaspe-svg-subset` (dépôt Jaspe),
qui aplatit la géométrie pour le rendu. Géode n'en dépend pas encore
(pas de dépendance par chemin local entre dépôts) : G.2 livre
`geode_manifest::icon::validate`, validation **minimale et stricte**
(taille ≤ 64 Kio, racine `svg` avec l'espace de noms SVG et
`viewBox="0 0 48 48"`, liste blanche des éléments et des attributs de
`jaspe-svg-subset`, couleurs gabarits seulement, ni texte, ni entité,
ni `DOCTYPE`, ni `CDATA`, ni `url(`, profondeur ≤ 16, ≤ 512 éléments),
sans analyse des chemins ni des transformations. **Dette** : une icône
qui passe ce contrôle peut encore être refusée par Jaspe (chemin mal
formé, coordonnée hors bornes). Écart noté : D12 parle de trois
emplacements de couleur, `jaspe-svg-subset` en connaît quatre (contour,
remplissage, accent, fond) ; Géode suit Jaspe.
**Interface voulue** (à publier par Jaspe comme crate `no_std` + `alloc`
sans `unsafe`, versionnée, sans dépendance de rendu) :
`fn validate(svg: &[u8]) -> Result<Summary, SvgError>` qui lit tout le
sous-ensemble (géométrie comprise) avec les bornes de `jaspe-svg-subset`
(`MAX_INPUT`, `MAX_DEPTH`, `MAX_ELEMENTS`, `MAX_POINTS`), rend un
résumé (emplacements de couleur employés, nombre de couches) et une
erreur typée avec son décalage, sans aplatir les courbes ; Géode
l'appellera dans `geode check` et à l'installation, et gardera sa
validation actuelle comme premier filtre. **À trancher** quand Jaspe
publie la crate (au plus tard G.11, magasin graphique).

### Q17 — Format des catalogues de textes des applications

La fiche exige, pour chaque langue fournie, un catalogue
`l10n/<langue>.ftl` portant les clés `app.<id>.name`, `app.<id>.summary`
et `app.<id>.why.<ressource>` (D4, D39). Le format exact des catalogues
de Silex (FTL compilé par `silex-l10n-compile`, [E3] 14.2) n'existe pas
encore, et les identifiants FTL n'admettent pas le point. G.2 vérifie
seulement, par `geode_manifest::catalog`, un format ligne à ligne
(`clé = texte`, suites indentées, commentaires `#`) et la présence des
clés. **À trancher** avec l'étape 3.5 de Silex : forme des clés
(points ou tirets), catalogue source ou compilé dans le paquet.
**Recommandation** : le paquet porte le catalogue **source** (lisible,
signé par la fiche) ; Silex le compile à l'installation dans le cache
de `locale`.

### Q18 — Écarts entre le manifeste de Géode et l'exemple de Silex

Le manifeste que compile `geode-manifest` suit le format de [E3] 6.1 et
les clés de [E3] 13.1, avec des écarts à proposer à Silex : `name` et
`[why]` quittent le manifeste pour les catalogues (D4 : aucun texte vu
par l'utilisateur dans la fiche) ; `publisher`, `release`, `icon`,
`helpers`, `handles`, `[requires]`, `[ipc]`, `[l10n]`, `[provenance]`
s'ajoutent ; les six quotas sont exigés (aucun défaut caché dans une
fiche signée) ; la portée `dns` (résolveur `dnsd`, [E7]) et la forme
`ranges(<CIDR>,…)` des blocs d'adresses complètent la liste de [E3]
13.7 ; `input-devices` est refusée dans une fiche (ressource réservée au
système). **À trancher** avec Silex quand son lecteur `silex-manifest`
naîtra : il devrait reprendre les règles de `geode_manifest::text` (et
ses tests) plutôt que l'inverse.

---

Références : [E7] = `docs/design/2026-12-07-silex-etape-7-reseau-parefeu.md`
dans le dépôt Silex (<https://github.com/silex-forge/silex>).
