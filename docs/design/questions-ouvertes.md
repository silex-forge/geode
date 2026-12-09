# Géode — questions ouvertes

Ce que la [conception](conception.md) n'a pas pu trancher, chacune avec
le jalon où elle doit l'être et une recommandation. Une question
tranchée quitte cette liste pour une décision **Dn** de la conception,
dans le même commit.

### Q1 — Crate SLH-DSA auditée

D16 exige des signatures hybrides Ed25519 et SLH-DSA-SHA2-128s. La règle
de Silex est « cryptographie auditée, jamais maison ». L'état d'audit
des implantations Rust de SLH-DSA (RustCrypto `slh-dsa`, autres) n'est
pas vérifié ici. **À trancher à G.3.**
**Recommandation** : si une implantation pure Rust, `no_std`, à licence
permissive et auditée existe à G.3, l'employer ; sinon publier avec
`alg = 2` (Ed25519 seul) en le marquant provisoire, garder le format
hybride testé avec des vecteurs officiels, et basculer avant 1.0. Ne
pas écrire SLH-DSA soi-même.

### Q2 — TLS pour le transport

L'intégrité ne dépend pas de TLS (D17 à D24) ; la **vie privée** si :
un observateur du réseau voit quelles fiches et quels cristaux sont
téléchargés. L'étape 7 de Silex exclut TLS du système ([E7],
non-objectifs). **À trancher avant G.10.**
**Recommandation** : G.10 livre HTTP simple avec TUF (intègre, non
confidentiel), affiché comme tel dans Réglages ; une bibliothèque TLS
(candidat : `rustls` avec un fournisseur de cryptographie pur Rust) est
ajoutée à Silex quand le besoin est réel, Géode en étant le premier
client. Le remplissage des requêtes (télécharger aussi des cristaux
leurres) est écarté : coût sans garantie.

### Q3 — Mises à jour du système par Géode

Le noyau, Galet et les services pourraient être livrés comme des
paquets Géode (même racine de confiance, canal `system`). Ce n'est pas
le cas en 0.x (non-objectif). Cela exigerait un double emplacement
système (A/B), un retour arrière au démarrage et le démarrage vérifié.
**Recommandation** : décider après la fin de l'étape 7 de Silex ;
garder dès maintenant le rôle `targets` capable de déléguer un préfixe
`system.` au projet Silex, sans l'employer.

### Q4 — Compression des cristaux et du catalogue

Compresser (zstd) réduit le transfert, mais ajoute un décompresseur
dans la chaîne de vérification (analyseur hostile). **À trancher à G.10.**
**Recommandation** : ne compresser que le **transport** (le cristal est
haché décompressé, D1 reste vrai) ; décompresser dans `geode-parse`, sans
capacité, avec une borne de sortie égale à la taille signée ; ne rien
compresser avant d'avoir mesuré le gain sur de vrais paquets.

### Q5 — Deltas sous le cristal

D15 ne télécharge que les cristaux changés. Un gros binaire qui change
d'un octet est retéléchargé en entier. Découpage défini par le contenu
(FastCDC) ou deltas binaires sont possibles. **À trancher après G.10,
sur mesures.**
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
**À trancher avec Silex à G.7 (texte) puis G.9.**
**Recommandation** : registre des interfaces dans `session`, nom
d'interface tiré du catalogue de l'application qui la fournit et cité ;
« Toujours » permis ; une interface fournie par une application non
installée n'est jamais joignable.

### Q8 — Vérification à la faute de page

D5 vérifie un binaire en entier à son chargement. Pour de très gros
binaires, une vérification à la demande (page par page, à la première
faute) réduirait le temps de démarrage, mais demande un pagineur en
espace utilisateur que Basalte n'a pas (trames débitées à la création).
**Recommandation** : non ; mesurer d'abord (cible : 64 Mio vérifiés en
moins de 50 ms sur 8 fils). Rouvrir seulement si une application réelle
dépasse cette cible.

### Q9 — Horloge de confiance

L'anti-gel (D21) dépend de `clock_now(Utc)`, dont la source (horloge
temps réel de la machine) est falsifiable par un attaquant physique ou
fausse sur une machine neuve. **À trancher à G.7.**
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
**Recommandation** : activées par défaut à partir de G.10 pour les
mises à jour égales ou plus étroites, avec une notification après coup
et le retour arrière d'un geste ; jamais sur un réseau marqué « mesuré »
(quand Silex le saura).

### Q13 — Rétention des versions

D13 garde une version précédente. Plus (pour revenir de deux versions)
coûte de l'espace ; moins (rien) supprime le retour arrière.
**Recommandation** : une seule, `previous` ; l'utilisateur peut la
supprimer pour gagner de la place dans Réglages › Stockage.

### Q14 — Reconstructeurs indépendants

D25 exige une attestation d'un reconstructeur indépendant pour le canal
principal. Il n'en existe aucun au départ. **À trancher à G.8.**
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

---

Références : [E7] = `docs/design/2026-12-07-silex-etape-7-reseau-parefeu.md`
dans le dépôt Silex (<https://github.com/yrbane/silex>).
