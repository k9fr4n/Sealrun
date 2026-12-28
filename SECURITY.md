# Politique de sécurité

Sealrun est un agent d'administration de machines : sa sécurité est sa
raison d'être. Merci de signaler les vulnérabilités de façon responsable.

## Signaler une vulnérabilité

- **Ne divulguez pas publiquement** une vulnérabilité avant qu'un correctif
  soit disponible : pas d'issue publique, pas de pull request décrivant la
  faille, pas de publication externe.
- Utilisez le signalement privé de GitHub : onglet **Security** du dépôt →
  **Report a vulnerability** (GitHub Security Advisories).
- Décrivez le scénario d'attaque, les versions concernées, et si possible
  une preuve de concept minimale. Précisez quel attaquant du
  [modèle de menace](docs/THREAT_MODEL.md) est concerné (serveur compromis,
  réseau, catalogue, opérateur, utilisateur local, agent compromis).

## Ce que vous pouvez attendre

- Un accusé de réception du mainteneur dès que possible.
- Une évaluation de l'impact au regard du modèle de menace : une faille qui
  brise la promesse de sécurité documentée est traitée en priorité maximale.
- Une divulgation coordonnée : publication de l'avis de sécurité une fois le
  correctif disponible, avec crédit au rapporteur s'il le souhaite.

## Périmètre

Sont dans le périmètre : l'agent, le helper privilégié, le format du
catalogue et des autorisations, la vérification des signatures, la
politique locale, l'anti-rejeu et l'anti-rollback, la chaîne de mise à jour.

Sont hors périmètre : les scénarios explicitement exclus du modèle de
menace (compromission noyau ou administrateur local de la machine, attaques
physiques), ainsi que la sécurité des serveurs tiers implémentant le
protocole.
