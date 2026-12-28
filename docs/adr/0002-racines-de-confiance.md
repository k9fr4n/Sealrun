# ADR 0002 — Séparation des racines de confiance et format de signature

Statut : proposé (phase 0)

## Contexte

Sealrun manipule quatre autorités distinctes : signer le catalogue,
autoriser une opération sensible, signer une mise à jour du binaire, et
délivrer des certificats machines (enrôlement). Le plan initial ne disait
pas si ces autorités partagent des clés. Si une seule clé sert à tout, sa
compromission annule toute l'architecture : catalogue, autorisations et
mises à jour tombent ensemble. Par ailleurs, le plan citait « JWS /
Ed25519 » sans définir le format exact ; une signature sur une
représentation ambiguë (JSON non canonique) est une source classique de
contournements.

## Décision

- **Quatre racines de confiance séparées**, avec des clés distinctes et des
  cycles de vie indépendants :
  1. clé(s) de **catalogue** ;
  2. clé(s) d'**autorisation opérateur**, par périmètre (équipe, parc,
     niveau de risque) ;
  3. clé de **mise à jour** du binaire ;
  4. **CA d'enrôlement** délivrant les certificats machines mTLS.
- Aucune de ces clés privées ne réside sur le serveur opérationnel, à
  l'exception éventuelle et documentée d'une CA intermédiaire d'enrôlement
  à périmètre limité. L'agent n'embarque que des clés publiques.
- **Pas de cryptographie maison** : les objets signés (catalogue,
  autorisation opérateur, manifeste de mise à jour) utilisent une enveloppe
  de signature éprouvée — DSSE (Dead Simple Signing Envelope) avec
  Ed25519 — ou, à défaut, une signature Ed25519 sur des octets canoniques
  strictement définis par la spécification. Le choix final est figé avant
  la v0.1 et accompagné de **vecteurs de test publiés** permettant à une
  implémentation tierce de vérifier sa conformité.
- **Anti-rollback** : chaque catalogue porte une version monotone ;
  l'agent persiste la dernière version acceptée et rejette toute version
  inférieure, même correctement signée. Même principe pour les versions
  de l'agent (pas de downgrade de binaire).
- **Rotation et révocation dès la conception** : l'agent accepte un
  ensemble de clés publiques par rôle, identifiées par key ID ; la
  révocation d'une clé se fait par un catalogue ou une configuration
  signée par une clé restante du même rôle, selon une procédure documentée
  avant la première version de production. Les autorisations opérateur
  sont à durée courte pour borner l'effet d'une révocation tardive.

## Conséquences

- La compromission d'une racine ne compromet pas les autres : une clé
  opérateur volée ne signe ni catalogue ni mise à jour ; une clé catalogue
  volée n'autorise aucune opération sensible (ADR 0001, politique locale).
- L'exploitation doit gérer quatre cycles de vie de clés : génération,
  conservation hors ligne, rotation, révocation. C'est une charge réelle,
  à documenter dans un guide d'exploitation avant la phase serveur.
- Le format d'enveloppe et les vecteurs de test font partie du protocole
  public : ils sont versionnés comme lui.

## Alternatives rejetées

- **Une clé unique « de confiance »** : simplicité d'exploitation, mais
  point de compromission total. Rejeté.
- **JWS avec JSON libre** : la canonicalisation implicite et la diversité
  des implémentations JWS ont historiquement produit des contournements
  (algorithmes confondus, champs ignorés). Rejeté au profit d'une enveloppe
  au périmètre strict.
- **Confiance déléguée au serveur (TLS seul)** : contredit la promesse
  centrale ; le transport n'est jamais une source de confiance. Rejeté.
