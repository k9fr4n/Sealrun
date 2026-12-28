# ADR 0003 — Modèle de privilèges : agent non privilégié et helper minimal

Statut : proposé (phase 0)

## Contexte

Le plan initial exigeait un « compte à privilèges minimaux » et « pas de
SYSTEM/root par défaut », tout en prévoyant des opérations qui exigent des
privilèges élevés : redémarrage, arrêt/démarrage de services, installation
de logiciels. Sans architecture explicite, la tentation en implémentation
est de faire tourner l'agent en SYSTEM/root « pour que ça marche », ce qui
transforme toute vulnérabilité de l'agent — ou tout contournement de la
chaîne de confiance — en compromission totale de la machine.

## Décision

- L'agent Sealrun tourne **toujours sous un compte non privilégié dédié** :
  compte de service dédié sous Windows, utilisateur système dédié sous
  Linux. Jamais SYSTEM, jamais root.
- Les opérations exigeant des privilèges passent par un **helper privilégié
  séparé**, minimal, qui :
  - ne reçoit que des **requêtes typées et validées** (opération énumérée +
    paramètres typés), jamais de commande libre, de script ou de chemin
    arbitraire ;
  - revérifie indépendamment que la requête correspond à une opération
    autorisée (défense en profondeur : le helper ne fait pas confiance à
    l'agent) ;
  - journalise chaque requête reçue et son résultat ;
  - expose la plus petite surface possible : pas de réseau, pas de parsing
    de formats complexes, canal local authentifié (named pipe avec ACL
    sous Windows, socket Unix avec permissions sous Linux).
- Sous Linux, le helper utilise les capacités minimales nécessaires
  (capabilities ciblées ou règles polkit/sudoers strictement énumérées)
  plutôt qu'un root complet lorsque c'est possible.
- Les fichiers sensibles de l'agent (clé privée machine, politique locale,
  état anti-rejeu, journal d'audit) appartiennent au compte de service et
  ne sont ni lisibles ni modifiables par les utilisateurs locaux non
  privilégiés.
- Une commande qui ne peut pas fonctionner sans privilèges et sans helper
  est classée sensible par construction et exige l'autorisation opérateur.

## Conséquences

- Deux composants à packager et à maintenir (agent + helper), avec un
  protocole local typé à versionner. Le helper n'apparaît qu'avec les
  premières commandes sensibles ; la v0.1 read-only n'en a pas besoin.
- Une compromission de l'agent ne donne pas directement les privilèges :
  l'attaquant reste borné aux requêtes typées que le helper accepte, elles
  mêmes bornées par le catalogue et la politique locale.
- Certaines opérations Windows (services, registre machine) exigeront une
  conception soigneuse des ACL du compte de service ; c'est un travail de
  packaging, pas un raccourci SYSTEM.

## Alternatives rejetées

- **Agent en SYSTEM/root** : simplicité maximale, risque maximal, contraire
  au principe de moindre privilège affiché. Rejeté.
- **Élévation à la demande par l'agent lui-même** (sudo, runas avec secret
  stocké) : le secret d'élévation devient la cible, et l'agent compromis
  l'utilise librement. Rejeté.
- **Helper générique « exécute cette commande en root »** : équivalent à un
  agent root avec une étape de plus. Rejeté ; le helper n'accepte que des
  opérations énumérées.
