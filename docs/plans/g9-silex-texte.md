# Jalon G.9 — Géode sur Silex, en texte, depuis un support local (0.11.0)

Conception : D5, D7, D8, D33, D35 à D38, section 5 ; exigences X1 à X8 ;
questions Q7, Q9.

## Ce qu'il prouve

Que sur Silex, sans réseau ni bureau, on installe depuis un second
disque une application signée, avec consentement en texte sur la ligne
système, qu'elle se lance depuis une `Memory` scellée remise par
`geode-store`, qu'elle ne reçoit rien qu'on ne lui ait accordé, puis
qu'on la met à jour, la ramène en arrière et la désinstalle.

## Prérequis

- Silex 0.21.0 (fin de l'étape 3) : `permd` (3.7), lots et domaines de
  quota (3.4), shell (3.6), manifestes compilés (3.1) ; et les ajouts
  X3 à X8 négociés avec Silex avant le début du jalon.
- Basalte : `Memory` scellée transférable entre processus (X1).
- G.6.

## Livrables

- Services `geoded`, `geode-store`, `geode-parse` (et `geode-fetch`
  désactivé), décrits dans le manifeste d'`init` de Silex.
- Protocoles `geode-proto-store`, `geode-proto-install` (interfaces
  Rust, une macro génère client et serveur comme le reste de Silex).
- Commande `geode` du shell.
- Scénarios QEMU dans le dépôt Silex : `geode-install`, `geode-update`,
  `geode-rollback`, `geode-remove`, `geode-corrupt`.

## Tâches (TDD)

1. **`geode-parse` sans capacité** — test sur Silex : le processus
   n'a que deux `Memory` ; une fiche hostile qui fait paniquer
   l'analyseur (construction de test) ne touche rien d'autre et
   `geoded` rapporte l'échec.
2. **`geode-store`** — lecture vérifiée par bloc ; binaire en `Memory`
   scellée ; test : une tentative d'écriture après sceau échoue.
3. **Lancement** — le shell lance une application installée par
   `geode-store` (X5) ; `local.<empreinte>` et `dev.<nom>` restent
   inchangés.
4. **Installation depuis un support** — `geode install --from
   /media/<disque> <id>` ; mode hors ligne explicite (D22) ; invite texte
   (D35) sur la ligne système, focus sur « Annuler », quotas réductibles
   au clavier.
5. **Domaines de quota** — `config`, `cache`, `data` créés par `permd`
   à la première exécution par l'utilisateur, aux valeurs acceptées
   (D47) ; `df` les montre ; un second utilisateur a les siens.
6. **Mise à jour plus large** — invite de la différence seulement ;
   refus : la version reste ; acceptation : nouvelles déclarations
   actives, rien accordé.
7. **Mise à jour plus étroite** — `permd` révoque sur-le-champ une
   autorisation qui n'est plus déclarée (test : une poignée réseau
   accordée devient invalide).
8. **Retour arrière, désinstallation** — D13, D38 ; décisions de `permd`
   oubliées.
9. **Horloge** (Q9) — horloge en retard d'un jour : avertissement.
10. **Localisation** — tous les textes de Géode en `fr` et `en`,
   pseudo-langue de Silex sans chaîne en dur.

## Tests d'attaque (scénarios QEMU)

- A9 : `geode-corrupt` modifie un cristal sur le disque hors ligne
  (`xtask disk put`) : le lancement échoue avec `Corrupt`, aucun code
  exécuté.
- A7 : une application installée tente d'ouvrir `system/crystals/` :
  aucune capacité, `NotFound`.
- A5 : une application déclare `network` et demande un port non
  déclaré : `NotDeclared`, sans invite.

## Critère de fin

Les cinq scénarios verts dans la porte de qualité de Silex, avec et
sans KVM ; mesures consignées (installation d'une application de 50 Mio
depuis le second disque, démarrage de `geoded`, mémoire au repos).
