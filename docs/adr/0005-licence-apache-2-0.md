# ADR 0005 — Licence Apache-2.0

Statut : **proposé, à confirmer par le mainteneur avant merge**

## Contexte

Le plan présente Sealrun comme open source et vise l'interopérabilité :
un protocole public permettant des serveurs et des agents alternatifs.
Le dépôt ne contient actuellement aucun fichier de licence ; sans licence,
le code est juridiquement « tous droits réservés » par défaut, ce qui
contredit l'intention affichée et bloque toute contribution ou réutilisation
tierce.

## Décision proposée

Publier Sealrun sous **licence Apache-2.0**, avec le fichier `LICENSE`
correspondant à la racine du dépôt.

## Justification

- Licence permissive favorisant l'adoption et l'interopérabilité, cohérente
  avec l'objectif de protocole public et d'implémentations alternatives.
- Clause d'octroi de brevet explicite, importante pour un projet
  d'infrastructure susceptible d'être intégré par des tiers.
- Usage répandu dans l'écosystème Go et les agents d'infrastructure :
  aucune friction de compréhension pour les contributeurs et les
  entreprises.

## Conséquences

- Des tiers peuvent intégrer Sealrun, y compris dans des produits
  propriétaires, sans obligation de reverser leurs modifications.
- Le choix est difficilement réversible une fois des contributions tierces
  acceptées sous cette licence ; il doit donc être confirmé explicitement
  par le mainteneur avant le merge de la pull request qui l'introduit.

## Alternatives rejetées

- **MIT** : plus courte, mais sans clause brevet. Écartée au profit
  d'Apache-2.0 pour un projet d'infrastructure.
- **AGPL-3.0** : protège contre l'appropriation propriétaire, mais freine
  l'adoption en entreprise et l'interopérabilité recherchées. Écartée,
  sauf si le mainteneur privilégie la réciprocité sur l'adoption.
- **Pas de licence pour l'instant** : laisse le projet juridiquement fermé
  malgré l'intention open source. Rejeté.
