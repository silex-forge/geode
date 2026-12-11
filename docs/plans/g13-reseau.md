# Jalon G.13 — Réseau : téléchargements et mises à jour en ligne (0.15.0)

Conception : D17 à D24 (en ligne), D29, section 5.1 (`geode-fetch`) ;
exigence X12 ; questions Q2, Q4, Q12.

## Ce qu'il prouve

Que Silex installe et met à jour ses applications depuis un dépôt en
ligne servi par un serveur de fichiers ordinaire, avec téléchargements
parallèles vérifiés au fil de l'eau, sous une capacité réseau limitée au
dépôt, et résiste à un réseau hostile.

## Prérequis

Silex 0.46.0 (jalons 7.3 à 7.5 : capacités de prise avec `NetPolicy`,
règles par nom, débit) et l'amendement de l'étape 7 qui fournit TLS à
Géode (D46) ; décision Q4 (compression) prise au début du jalon ; G.11,
G.7 (politiques et canaux).

## Livrables

- `geode-fetch` actif : client HTTP/1.1 minimal sur **TLS
  obligatoire** (D46 : aucune requête en clair, aucun repli), reprise
  des téléchargements interrompus, miroirs ; couverture (*k* = 8 fiches
  tirées au hasard à chaque vérification), gigue de ± 30 min,
  `User-Agent` fixe commun.
- Vérification des mises à jour périodique (`timestamp` toutes les
  4 h au plus), mises à jour selon la politique de chaque application
  et son canal (D42, G.7 ; défaut : Q12).
- Réglages : dépôts ajoutés, état de fraîcheur, mode « réseau mesuré »
  si Silex l'expose.

## Tâches (TDD)

1. **Client HTTP borné** — en-têtes ≤ 16 Kio, corps ≤ taille signée,
   redirections ≤ 3 et seulement vers un hôte du dépôt ; fuzzing de
   l'analyseur de réponses (`http_response`).
2. **Capacité réseau minimale** — `geode-fetch` n'a que
   `connect tcp 443 hosts(<dépôts>)` (et 80 si Q2 le décide) ; test :
   toute autre connexion est refusée par `fwd`.
3. **Pipeline parallèle** — N connexions (quota), vérification par blocs
   pendant la réception, écriture dans `.staging` ; propriété : le
   résultat est le même pour 1 à 8 connexions et tout ordre d'arrivée.
4. **Reprise** — une coupure au milieu d'un cristal reprend à l'octet
   (requête de plage), le préfixe déjà reçu étant revérifié par blocs.
5. **Miroirs** — un miroir qui sert un octet faux est écarté pour la
   session, le cristal est demandé à un autre.
6. **Cycle de mise à jour** — `timestamp` → `snapshot` → `targets` →
   fiches nouvelles → différence de déclarations → automatique ou
   proposée (D36).
7. **Fraîcheur visible** — dépôt injoignable depuis plus d'un jour :
   message clair, aucune installation en ligne.

## Tests d'attaque (proxy hostile dans le scénario QEMU)

- A1 : rejeu d'un vieux `timestamp` (gel) ; `snapshot` plus ancien
  (retour arrière) ; mélange de deux instantanés ; réponse infinie ;
  cristal tronqué ; redirection vers un autre hôte.
- A2 : miroir qui ment.

## Critère de fin

Scénario `geode-net` : installation et mise à jour depuis un serveur
de fichiers de l'hôte, au travers du proxy hostile, chaque attaque
refusée avec le bon message ; mesures consignées (débit, temps de
vérification, mémoire de `geode-fetch`).
