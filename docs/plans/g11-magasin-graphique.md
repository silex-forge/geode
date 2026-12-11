# Jalon G.11 — Magasin graphique et consentement du système (0.13.0)

Conception : D12, D30 à D32, D35 à D37 ; exigences X9 à X11 ;
question Q7.

## Ce qu'il prouve

Qu'on parcourt, cherche et installe des applications depuis le bureau,
que le consentement est une invite du compositeur que le magasin ne
peut ni dessiner ni imiter, et que les autorisations et quotas se
gèrent ensuite dans Réglages à partir de la fiche.

## Prérequis

Silex 0.38.0 (jalon 6.5 : invites du compositeur, Réglages) ; Jaspe
(widgets `List`, `TextInput`, images, atlas IconPark) ; G.9, G.7.

## Livrables

- Application `org.silex.geode` (le magasin), écrite avec Jaspe :
  accueil par catégories, recherche locale, fiche d'application
  (icône, nom, éditeur, dépôt, version, taille, attestations,
  captures, déclarations lisibles, avis de confiance D44), file des
  installations ; « Installer pour moi » ou « pour tous » (D43, ticket
  d'administrateur) ; choix du canal et de la politique de mise à jour
  (D42).
- Invite d'installation et de mise à jour du compositeur (X10).
- Page Réglages › Applications nourrie par `geode-store` (X11) :
  « Revenir à la version précédente », version, dépôt, éditeur.

## Tâches (TDD)

1. **Rendu des déclarations** — table de cas : chaque ressource et
   chaque entrée réseau donne la phrase attendue en `fr` et en `en`
   (« Se connecter à internet, TCP, port 443 ») ; test d'instantané du
   texte, pas des pixels.
2. **Magasin sans pouvoir** — test : le magasin n'a que
   `geode:browse` et `geode:request` ; il ne peut pas lancer
   d'installation sans invite ; une demande d'installation répétée
   n'ouvre qu'une invite à la fois.
3. **Invite du compositeur** — focus initial sur « Annuler », choix
   armés après le délai, quotas réductibles, liste longue défilante ;
   le magasin ne reçoit que le résultat.
4. **Différence à la mise à jour** — seules les nouveautés affichées ;
   refus mémorisé pour cette version.
5. **Captures** — décodées par `geode-parse` ; refus des PNG hors
   bornes ; jamais téléchargées pendant la recherche.
6. **Icônes** — rendues avec les trois couleurs du thème courant
   (schéma clair et sombre) ; une icône refusée est remplacée par
   l'icône générique.
7. **Accessibilité et localisation** — navigation complète au clavier,
   textes du catalogue du système, pseudo-langue sans chaîne en dur.

## Tests d'attaque

- A5 : une application dont le nom affiché imite un texte du système
  (« Mise à jour de sécurité de Silex ») : l'invite l'affiche entre
  guillemets, attribuée, avec l'éditeur et le dépôt.
- Magasin compromis (simulé) : il ne peut ni accorder, ni modifier les
  quotas, ni masquer une déclaration de l'invite.

## Critère de fin

Scénario QEMU `store` : recherche, fiche, installation par l'invite,
lancement, réduction d'un quota dans Réglages, retour arrière,
désinstallation ; mesures consignées (ouverture du magasin, recherche
dans 1 000 applications).
