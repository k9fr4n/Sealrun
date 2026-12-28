# Modèle de menace Sealrun

Statut : phase 0, document de conception. Ce modèle décrit ce que Sealrun
promet, ce qu'il ne promet pas, et sous quelles hypothèses. Toute évolution
du protocole ou de l'agent qui modifie une de ces propriétés doit mettre ce
document à jour dans la même pull request.

## 1. Promesse de sécurité

La promesse de Sealrun est précise et vérifiable :

> Un serveur compromis — ou tout acteur contrôlant le transport — ne peut
> pas faire exécuter par un agent Sealrun une commande qui ne satisfait pas
> **toutes** les conditions suivantes :
>
> 1. la commande est **implémentée dans le binaire de l'agent** installé sur
>    la machine (ADR 0001) ;
> 2. elle figure dans un **catalogue signé** par une clé de catalogue de
>    confiance, dont la version est supérieure ou égale à la dernière
>    version acceptée par l'agent (anti-rollback, ADR 0002) ;
> 3. elle est **autorisée par la politique locale** de la machine, que le
>    serveur ne peut pas modifier ;
> 4. ses paramètres satisfont le **schéma** déclaré dans le catalogue ;
> 5. si elle dépasse le read-only, elle porte une **autorisation signée par
>    un opérateur habilité**, liée à la machine cible, à la commande, à ses
>    paramètres, à une expiration et à un nonce unique non rejoué.

Corollaires vérifiables par des tests négatifs (ADR 0004) : un catalogue
altéré est rejeté, un catalogue rétrogradé est rejeté, une commande absente
du catalogue est refusée, une commande interdite par la politique locale est
refusée, des paramètres hors schéma sont refusés, un job rejoué est refusé.

Ce que la promesse **ne** dit pas : elle ne dit pas qu'un serveur compromis
est sans pouvoir. Voir la section 5, « pouvoirs résiduels acceptés ».

## 2. Actifs à protéger

- **Intégrité d'exécution** de la machine administrée : aucune exécution de
  code ou d'opération non autorisée.
- **Confidentialité des données collectées** : inventaire système, résultats
  de commandes, journaux locaux.
- **Clés privées locales** : identité machine (mTLS), jamais exportées.
- **Clés de confiance** : catalogue, opérateur, mise à jour, CA
  d'enrôlement (séparées, ADR 0002).
- **Politique locale et état anti-rejeu** : version de catalogue acceptée,
  nonces et jobs déjà traités, journal d'audit.
- **Disponibilité de la machine** : l'agent ne doit pas devenir un vecteur
  de déni de service local (CPU, mémoire, disque, processus enfants).

## 3. Hypothèses explicites

1. Le système d'exploitation de la machine administrée n'est pas compromis
   au niveau noyau ou administrateur local. Un attaquant root/SYSTEM sur la
   machine est hors périmètre : il peut remplacer le binaire, la politique
   et l'état local.
2. Le binaire de l'agent installé est authentique (signature de mise à
   jour vérifiée, ADR 0002) et ses clés publiques de confiance embarquées
   sont celles prévues par l'administrateur.
3. Les clés privées de catalogue, d'opérateur et de mise à jour sont
   conservées hors du serveur opérationnel ; leur compromission est traitée
   comme un scénario distinct (section 4), pas comme un cas nominal.
4. L'horloge de la machine est approximativement correcte. Les expirations
   sont une défense en profondeur ; la protection principale contre le rejeu
   est l'état persistant (nonce/job), pas l'horloge.
5. L'administrateur local qui écrit la politique locale est de confiance ;
   la politique locale est un veto, pas une frontière contre lui.
6. Les implémentations de commandes compilées dans l'agent sont revues :
   une commande read-only ne doit avoir aucun effet de bord, y compris via
   ses paramètres.

## 4. Attaquants et scénarios

### 4.1 Serveur compromis

L'attaquant contrôle entièrement le serveur auquel l'agent se connecte :
il choisit les jobs proposés, leurs paramètres, leur rythme, et lit tous
les résultats renvoyés. Il ne possède ni la clé de catalogue, ni les clés
opérateur, ni la clé de mise à jour.

- Il ne peut pas inventer une commande, ni modifier le catalogue, ni
  contourner la politique locale, ni autoriser une opération sensible
  (section 1).
- Ses pouvoirs résiduels sont réels et énumérés en section 5.

### 4.2 Attaquant réseau (MITM, DNS, relais malveillant)

L'attaquant contrôle le chemin réseau entre l'agent et le serveur, y
compris un éventuel relais (mode Relay).

- Le mTLS authentifie le serveur et la machine ; le transport n'est jamais
  une source de confiance : chaque job et chaque catalogue sont vérifiés
  cryptographiquement indépendamment du canal.
- L'attaquant peut bloquer ou retarder le trafic (déni de service réseau,
  accepté), rejouer des messages capturés (contré par l'état anti-rejeu
  persistant et les expirations), ou tenter de présenter un catalogue plus
  ancien (contré par l'anti-rollback).

### 4.3 Catalogue malveillant ou rétrogradé

Un catalogue forgé, altéré, signé par une clé inconnue, ou authentique mais
plus ancien que la dernière version acceptée (par exemple réintroduisant
une commande retirée pour cause de vulnérabilité).

- Signature invalide ou clé inconnue : rejet, journalisation du motif.
- Version inférieure à la version persistée localement : rejet, même si la
  signature est valide.
- Le catalogue ne contient aucune définition d'exécution (ADR 0001) : même
  un catalogue signé valide ne peut qu'autoriser des commandes déjà
  présentes dans le binaire.

### 4.4 Opérateur malveillant ou clé opérateur compromise

L'attaquant possède une clé d'autorisation opérateur valide.

- Il peut autoriser les opérations sensibles que cette clé est habilitée à
  autoriser, sur les machines où la politique locale les permet. C'est un
  pouvoir par conception : la clé opérateur est une racine de confiance.
- Mitigations : clés opérateur par périmètre (équipe, parc, niveau de
  risque), durées d'autorisation courtes, liaison stricte machine +
  commande + paramètres + nonce, journal d'audit local de chaque
  autorisation utilisée, procédure de révocation documentée (ADR 0002).
- Une clé opérateur compromise ne donne ni le catalogue, ni les mises à
  jour, ni l'enrôlement de nouvelles machines : les racines sont séparées.

### 4.5 Utilisateur local non privilégié

Un compte local sans privilèges sur la machine administrée.

- Il ne peut ni lire la clé privée machine, ni modifier la politique
  locale, le catalogue accepté, l'état anti-rejeu ou le journal d'audit
  (permissions fichiers du compte de service, ADR 0003).
- Il ne peut pas utiliser l'agent comme élévation de privilèges : l'agent
  tourne non privilégié et le helper privilégié ne reçoit que des requêtes
  typées et validées, jamais de commande libre (ADR 0003).
- Le mode standalone local applique les mêmes règles de confiance que le
  mode distant ; il n'est pas un contournement.

### 4.6 Agent compromis

Le binaire ou le processus agent est compromis (vulnérabilité d'exécution,
dépendance compromise).

- Hors promesse pour la machine concernée : un agent compromis peut
  mentir sur ses résultats et abuser des droits de son compte de service.
- Containment par conception : compte non privilégié, helper minimal
  séparé, aucune clé de signature globale sur la machine (seule la clé
  d'identité machine y réside, révocable côté serveur), limites de
  ressources et de sortie.
- La chaîne de build et de mise à jour signée (ADR 0002) est la défense
  principale ; elle doit être traitée comme une surface critique.

## 5. Pouvoirs résiduels acceptés d'un serveur compromis

Ces pouvoirs sont **acceptés et documentés**, pas niés. Les réduire est un
objectif de conception ; les prétendre inexistants serait faux.

| Pouvoir résiduel | Description | Mitigations |
|---|---|---|
| Déclenchement read-only | Déclencher à volonté les commandes read-only autorisées par le catalogue et la politique locale | Politique locale restrictive par défaut ; rate-limit local par commande et global ; quotas de jobs |
| Exfiltration d'inventaire | Lire tout ce que les commandes read-only autorisées retournent (inventaire, volumes, services, processus selon politique) | Politique locale : n'autoriser que le nécessaire ; classification du risque par commande dans le catalogue ; journalisation locale de chaque collecte |
| Déni de service par saturation | Inonder l'agent de jobs, de gros paramètres ou de catalogues à vérifier | Limites locales : concurrence maximale, taille de paramètres et de résultats, timeouts, backoff, rejet sans exécution au-delà des quotas |
| Refus de service | Ne plus proposer de jobs, ne plus relayer les résultats, retenir un catalogue plus récent | Accepté : l'agent reste fonctionnel en standalone ; l'anti-rollback empêche le retour en arrière, pas la rétention |
| Observation des métadonnées | Connaître le rythme de connexion, la version d'agent, les capacités annoncées | Minimiser les capacités annoncées au nécessaire ; pas de secret dans le heartbeat |

En revanche, un serveur compromis ne peut **pas** : exécuter une commande
absente du catalogue ou du binaire, dépasser le read-only sans autorisation
opérateur signée, modifier la politique locale, rétrograder le catalogue,
rejouer un job déjà traité, pousser une mise à jour, ni enrôler une
nouvelle machine.

## 6. Anti-rejeu et idempotence

- Chaque job porte un identifiant unique et un nonce ; l'agent persiste
  l'état des jobs traités (reçu, en cours, terminé, rejeté) avant et après
  exécution, de façon à survivre à un crash ou à une reconnexion.
- Un job déjà terminé n'est jamais réexécuté : sa retransmission retourne
  le résultat connu ou un rejet explicite, jamais une seconde exécution.
- Un job interrompu par un crash est marqué comme tel ; sa reprise éventuelle
  exige une nouvelle autorisation pour les opérations sensibles.
- Les nonces d'autorisation opérateur sont à usage unique et persistés
  jusqu'à expiration de l'autorisation correspondante.

## 7. Hors périmètre

- Compromission du noyau ou d'un compte administrateur/root de la machine.
- Attaques physiques et canaux auxiliaires matériels.
- Sécurité du backoffice lui-même (interface, base de données, comptes
  utilisateurs du serveur) : Sealrun définit le contrat agent, pas le
  serveur.
- Confidentialité des résultats une fois transmis à un serveur légitime :
  c'est la responsabilité de l'exploitant du serveur.

## 8. Révision

Ce document est revu à chaque phase de la roadmap et à chaque ajout de
commande dépassant le read-only. Les tests négatifs de la v0.1 (ADR 0004)
sont la première vérification automatisée des sections 1 et 5.
