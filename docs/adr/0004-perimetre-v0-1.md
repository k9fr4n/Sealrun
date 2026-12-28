# ADR 0004 — Périmètre v0.1 : tranche verticale standalone

Statut : proposé (phase 0)

## Contexte

Le plan initial couvre, en quatre phases, Windows et Linux, un protocole
interopérable, l'enrôlement mTLS, les mises à jour signées, les modes
offline et relay, et des tests de conformité multi-implémentations.
Attaquer tout de front retarderait de très loin la première preuve que la
promesse centrale de Sealrun tient. Or cette promesse — la chaîne de
confiance — peut être prouvée sans serveur, sans réseau et sans packaging.

## Décision

La v0.1 est une **tranche verticale standalone** qui prouve la chaîne de
confiance de bout en bout, en local :

- un binaire Go `sealrun` fonctionnant sous Windows et Linux ;
- **une seule commande**, `system.info`, implémentée nativement dans le
  binaire (ADR 0001), retournant un résultat JSON structuré ;
- un **catalogue signé** (format et enveloppe selon ADR 0002) déclarant
  cette commande, son schéma de paramètres et son niveau de risque ;
- une **politique locale read-only** appliquée avant toute exécution ;
- un **journal d'audit local** de chaque exécution et de chaque rejet,
  avec motif ;
- une CI Windows + Linux exécutant les tests à chaque commit.

Les **tests négatifs suivants sont obligatoires** et font partie des
critères d'acceptation de la v0.1 ; chacun doit démontrer un rejet
explicite et journalisé, pas seulement une erreur :

1. catalogue altéré après signature → rejet ;
2. catalogue signé par une clé inconnue → rejet ;
3. catalogue de version inférieure à la dernière acceptée → rejet
   (anti-rollback) ;
4. commande absente du catalogue → refus ;
5. commande présente au catalogue mais interdite par la politique locale →
   refus ;
6. paramètres hors du schéma déclaré → refus, sans exécution.

Hors périmètre v0.1, explicitement : enrôlement, mTLS, heartbeat, serveur
de référence, récupération de jobs, mises à jour, modes relay et offline,
packaging en service système, helper privilégié, commandes sensibles.
Ces éléments relèvent des phases suivantes de la roadmap, une fois la
chaîne de confiance prouvée.

## Conséquences

- La première version démontre la différenciation du projet (chaîne de
  confiance vérifiable) avant tout investissement dans le transport.
- Le format du catalogue et de l'enveloppe de signature est figé tôt, avec
  vecteurs de test, ce qui conditionne la suite du protocole.
- La v0.1 n'est pas déployable en production et ne prétend pas l'être :
  c'est une preuve d'architecture, étiquetée comme telle.

## Alternatives rejetées

- **Commencer par le serveur et le protocole complet** : construit du
  transport pour un modèle de confiance non prouvé ; tout défaut de la
  chaîne de confiance serait découvert après l'investissement maximal.
  Rejeté.
- **Commencer par le packaging service Windows/Linux** : nécessaire à
  terme, mais ne prouve rien de la promesse centrale. Rejeté pour la v0.1.
- **Plusieurs commandes dès la v0.1** : élargit la surface avant que les
  rejets soient prouvés. Rejeté ; une commande suffit à prouver la chaîne.
