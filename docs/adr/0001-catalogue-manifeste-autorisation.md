# ADR 0001 — Le catalogue signé est un manifeste d'autorisation

Statut : proposé (phase 0)

## Contexte

Le plan initial décrivait un catalogue de commandes signé contenant, pour
chaque commande, « une définition propre à chaque OS ». Si cette définition
est un script PowerShell ou shell, le catalogue devient un mécanisme de
déploiement de code arbitraire : quiconque obtient la clé de signature du
catalogue — ou fait signer un catalogue piégé — obtient une exécution de
code sur tout le parc, exactement ce que la promesse Sealrun prétend
empêcher pour le serveur. Le risque est simplement déplacé du serveur vers
la clé de catalogue, avec un impact maximal.

## Décision

- Les implémentations des commandes sont **compilées dans le binaire de
  l'agent**, revues comme du code, et versionnées avec lui.
- Le catalogue signé est un **manifeste d'autorisation** : pour chaque
  commande, il déclare l'identifiant, les plateformes compatibles, le
  niveau de risque (read-only ou sensible), le schéma des paramètres et la
  durée maximale d'exécution.
- Le catalogue ne contient **jamais** de script, de ligne de commande, ni
  aucune définition d'exécution, sous quelque forme que ce soit.
- Une commande présente dans le catalogue mais absente du binaire est
  refusée ; une commande présente dans le binaire mais absente du catalogue
  est refusée. Les deux conditions sont nécessaires.
- Ajouter une commande exige donc une nouvelle version de l'agent ; le
  catalogue ne peut qu'activer, restreindre ou retirer des commandes déjà
  livrées.

## Conséquences

- La compromission de la clé de catalogue ne donne pas d'exécution de code
  arbitraire : au pire, elle autorise des commandes déjà présentes dans le
  binaire, toujours bornées par la politique locale et, pour le sensible,
  par l'autorisation opérateur.
- Le rythme d'ajout de commandes est celui des releases de l'agent, plus
  lent qu'un déploiement de scripts. C'est un coût accepté : c'est le prix
  de la promesse de sécurité.
- La revue de sécurité d'une commande se fait à la revue du code de
  l'agent, une seule fois, pas à chaque signature de catalogue.
- Les exécuteurs (natif, PowerShell) sont des détails d'implémentation
  internes au binaire ; le serveur et le catalogue n'en connaissent rien.

## Alternatives rejetées

- **Scripts signés dans le catalogue** : flexibilité maximale, mais la clé
  de catalogue devient équivalente à un accès root sur le parc. Rejeté.
- **Scripts signés par une clé distincte « code »** : déplace le problème
  sans le résoudre, et duplique la chaîne de mise à jour du binaire, qui
  fait déjà ce travail avec ses propres garanties. Rejeté.
- **Plugins chargés dynamiquement** : surface d'attaque et complexité de
  confiance disproportionnées pour un agent minimaliste. Rejeté pour les
  premières versions ; réévaluable uniquement avec signature et isolation
  équivalentes au binaire.
