# Sealrun

> **Phase 0 — conception.** Le modèle de menace et les décisions
> d'architecture qui fondent la sécurité du projet sont documentés dans
> [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) et les ADR
> [0001](docs/adr/0001-catalogue-manifeste-autorisation.md),
> [0002](docs/adr/0002-racines-de-confiance.md),
> [0003](docs/adr/0003-modele-de-privileges.md),
> [0004](docs/adr/0004-perimetre-v0-1.md) et
> [0005](docs/adr/0005-licence-apache-2-0.md).
> Signalement de vulnérabilités : [SECURITY.md](SECURITY.md).

# 1. Présentation du projet

## 1.1 Objectif

Développer un agent léger, multiplateforme et open source permettant de collecter des informations système et d'exécuter des opérations sur des machines distantes.

L'agent doit pouvoir être installé sur :
- Windows Server et Windows Desktop.
- Linux (Debian, Ubuntu, RHEL, Rocky Linux, AlmaLinux, etc.).
- macOS (évolution future).

Il doit fonctionner indépendamment de toute solution de gestion centralisée.

Le serveur et l'agent communiquent au travers d'un protocole ouvert, documenté et versionné.

## 1.2 Principes fondamentaux

1. **Agent minimaliste** : aucune intelligence métier dans l'agent.
2. **Indépendance** : l'agent ne dépend d'aucun backoffice particulier.
3. **Interopérabilité** : protocole public permettant de développer des serveurs alternatifs.
4. **Sécurité native** : aucune commande distante ne doit pouvoir être exécutée sans validation des règles de confiance.
5. **Extensibilité** : les fonctionnalités évoluent principalement côté serveur.
6. **Multiplateforme** : comportement commun, implémentations adaptées à chaque OS.
7. **Transport interchangeable** : HTTPS en standard, mais possibilité d'utiliser d'autres mécanismes.
8. **Faible consommation** : empreinte mémoire, CPU et stockage minimale.

# 2. Architecture générale

L'agent est un composant autonome composé de quatre briques.

- Transport : communication avec un serveur ou un autre système.
- Trust Engine : vérification des signatures, identités et autorisations.
- Policy Engine : application des restrictions locales.
- Execution Engine : exécution des opérations autorisées.

Architecture logique :

Transport → Trust Engine → Policy Engine → Execution Engine

Les résultats suivent le chemin inverse.

L'agent ne connaît pas les pages du backoffice, les widgets, les tableaux de bord ou les règles métier du serveur.

# 3. Technologies

## 3.1 Langage

Go est le langage de référence.

Justifications :
- Compilation native Windows/Linux.
- Distribution sous forme d'un binaire autonome.
- Faible consommation de ressources.
- Bibliothèques cryptographiques standard.
- Gestion native de la concurrence.
- Facilité de cross-compilation.

## 3.2 Distribution

Un binaire par plateforme et architecture :

- Windows AMD64 / ARM64.
- Linux AMD64 / ARM64.
- macOS ARM64 / AMD64 (évolution).

Aucune dépendance externe obligatoire au runtime.

## 3.3 Installation

Windows :
- Installation comme service Windows.
- Configuration dans ProgramData.
- Compte de service dédié.
- Support de la désinstallation propre.

Linux :
- Installation comme service systemd.
- Compte système dédié.
- Configuration dans /etc.
- Données persistantes dans /var/lib.
- Journaux via journald.

L'installation ne doit nécessiter aucun port entrant.

# 4. Communication et protocole

## 4.1 Protocole de référence

Le protocole doit être indépendant de l'implémentation.

Standards retenus :

| Fonction | Standard |
|---|---|
| Transport | HTTPS |
| Format | JSON |
| Description API | OpenAPI |
| Authentification machine | mTLS |
| Signature | Enveloppe DSSE / Ed25519 (ADR 0002) |
| Validation des données | JSON Schema |
| Identifiants | UUID |
| Horodatage | RFC 3339 |

La spécification du protocole doit être publiée dans un dépôt indépendant.

## 4.2 Mode de communication standard

L'agent initie exclusivement les connexions.

Fonctionnement :
1. Connexion HTTPS sortante.
2. Authentification du certificat client.
3. Envoi du heartbeat.
4. Récupération des opérations disponibles.
5. Vérification cryptographique.
6. Vérification des politiques locales.
7. Exécution.
8. Transmission des résultats.

Aucun port entrant n'est nécessaire sur la machine administrée.

## 4.3 Transports alternatifs

L'architecture doit permettre d'ajouter ultérieurement :

- HTTPS direct.
- Proxy HTTPS.
- Relais intermédiaire.
- Mode hors ligne par fichiers signés.
- Mode CLI sans serveur.

Le transport ne doit jamais être considéré comme une source de confiance.

# 5. Identité et enrôlement

## 5.1 Identité machine

Chaque installation possède une identité unique.

L'agent génère localement :
- Un identifiant machine.
- Une paire de clés cryptographiques.
- Une demande de certificat.

La clé privée ne quitte jamais la machine.

## 5.2 Enrôlement

Processus initial :

1. L'administrateur génère un token d'enrôlement.
2. Le token est transmis à l'agent.
3. L'agent génère sa paire de clés.
4. L'agent présente sa demande de certificat.
5. Le serveur valide le token.
6. Le serveur délivre un certificat machine.
7. Le token devient inutilisable.

Le token doit être :
- À usage unique.
- À durée de vie limitée.
- Révocable.
- Associé à une politique d'enrôlement.

## 5.3 Cycle de vie des certificats

Prévoir :
- Renouvellement automatique.
- Rotation des certificats.
- Révocation.
- Expiration.
- Gestion des certificats compromis.

L'agent doit refuser toute communication avec un serveur non approuvé.

# 6. Modèle de confiance et sécurité

La sécurité constitue une exigence fondamentale.

Le principe est le suivant :

**Un serveur compromis ne doit pas pouvoir inventer une nouvelle commande et la faire exécuter sur les machines.**

La promesse exacte, les attaquants considérés et les pouvoirs résiduels
acceptés d'un serveur compromis (déclenchement des commandes read-only
autorisées, exfiltration de l'inventaire correspondant, déni de service par
saturation — bornés par la politique locale, des quotas et un rate-limit
local) sont définis dans le [modèle de menace](docs/THREAT_MODEL.md).

Les racines de confiance sont **séparées** (ADR 0002) : clés distinctes pour
le catalogue, l'autorisation opérateur, la mise à jour du binaire et la CA
d'enrôlement. Aucune clé privée de signature ne réside sur le serveur
opérationnel. La compromission d'une racine ne compromet pas les autres.

## 6.1 Catalogue de commandes signé

Les commandes autorisées sont déclarées dans un catalogue indépendant.
Le catalogue est un **manifeste d'autorisation**, pas un mécanisme de
déploiement de code (ADR 0001) : les implémentations des commandes sont
compilées dans le binaire de l'agent, et le catalogue ne contient jamais de
script ni de définition d'exécution. Une commande doit être à la fois
présente dans le binaire et déclarée au catalogue pour pouvoir s'exécuter.

Exemple :

```yaml
version: 1

commands:
  - id: system.info
    platforms:
      - windows
      - linux
    mode: read-only
    timeout: 30s

  - id: storage.volumes
    platforms:
      - windows
      - linux
    mode: read-only
    timeout: 30s
```

Chaque commande possède :
- Un identifiant unique.
- Une liste de plateformes compatibles.
- Un niveau de risque.
- Un schéma de paramètres.
- Une durée maximale d'exécution.

Le catalogue complet est signé avec une clé privée de confiance conservée hors du serveur opérationnel.

L'agent embarque les clés publiques autorisées.

Il doit vérifier :
- La signature (enveloppe DSSE / Ed25519, ADR 0002).
- La version du catalogue.
- L'intégrité du contenu.
- La compatibilité de la plateforme.
- L'absence de rollback : la dernière version acceptée est persistée
  localement et toute version inférieure est rejetée, même correctement
  signée.

## 6.2 Exécution autorisée

Le serveur ne transmet jamais un script arbitraire dans le mode distant standard.

Il transmet uniquement :
- L'identifiant de commande.
- Les paramètres.
- L'identifiant de l'opération.
- L'expiration.
- Le nonce.
- La signature requise.

Les paramètres sont validés avec JSON Schema et ne doivent jamais être
concaténés dans une ligne de commande ou un script. Les exécuteurs natifs
sont privilégiés ; PowerShell, lorsqu'il est inévitable, ne reçoit que des
paramètres typés et validés, jamais de texte libre issu du serveur.

## 6.3 Politique locale

L'administrateur doit pouvoir définir une politique indépendante du serveur.

Exemple :

```yaml
mode: read-only

execution:
  max_parallel_jobs: 2
  default_timeout: 30s
  max_timeout: 300s
  max_output_size: 10MB

trust:
  trusted_signers:
    - ops-team
    - monitoring

  permissions:
    ops-team:
      - "system.*"
      - "storage.*"
    monitoring:
      - "system.*"
      - "storage.*"

run_as: agent-service
```

Modes :
- read-only : collecte et consultation uniquement.
- operate : opérations autorisées selon les signatures et les permissions.

La politique locale ne peut pas être modifiée par une simple commande distante.

## 6.4 Protection des opérations sensibles

Les opérations modifiant l'état de la machine nécessitent une autorisation supplémentaire.

Exemples :
- Redémarrage.
- Arrêt.
- Démarrage ou arrêt de services.
- Modification de configuration.
- Installation ou suppression de logiciels.

L'autorisation doit être signée par un opérateur habilité et liée à :
- La machine cible.
- La commande.
- Ses paramètres.
- Une expiration.
- Un nonce unique.

Une signature de catalogue seule ne constitue pas une autorisation d'exécution.

## 6.5 Protection de l'exécution

L'agent doit :
- Tourner sous un compte non privilégié dédié, jamais SYSTEM/root
  (ADR 0003).
- Déléguer les opérations exigeant des privilèges à un helper privilégié
  minimal et séparé, qui ne reçoit que des requêtes typées et validées,
  jamais de commande libre.
- Appliquer un timeout à chaque exécution.
- Limiter la consommation de ressources.
- Limiter les sorties stdout/stderr.
- Empêcher les exécutions concurrentes non autorisées.
- Journaliser localement chaque opération.
- Ne jamais exposer de secrets dans les logs.

Les opérations nécessitant des privilèges élevés doivent être explicitement configurées.

# 7. Execution Engine

## 7.1 Principe

Le moteur d'exécution fournit une interface commune aux différentes plateformes.

Chaque commande possède une implémentation spécifique à l'OS.

Exemple :

| Commande logique | Windows | Linux |
|---|---|---|
| system.info | API natives | /proc, uname |
| storage.volumes | API natives | /proc, statfs |
| services.list | API natives (SCM) | systemd (D-Bus) |
| network.interfaces | API natives | netlink |
| processes.list | API natives | /proc |

Les implémentations sont compilées dans le binaire (ADR 0001) et
privilégient les API natives ; PowerShell ou le shell ne sont utilisés qu'en
dernier recours, avec des paramètres typés et validés, sans concaténation.

Le serveur ne doit pas connaître les différences d'implémentation.

## 7.2 Exécuteurs

Prévoir une architecture extensible, interne au binaire :

- NativeExecutor (par défaut).
- PowerShellExecutor (dernier recours, paramètres typés uniquement).

Il n'y a pas d'exécuteur shell générique : aucune commande du catalogue ne
peut se traduire en ligne de commande libre. Les commandes natives sont
privilégiées lorsque cela permet de limiter les dépendances et les risques.

## 7.3 Paramètres

Chaque commande définit :
- Les paramètres obligatoires.
- Les paramètres facultatifs.
- Les types.
- Les valeurs autorisées.
- Les limites.
- Les valeurs par défaut.

Les paramètres sont validés avant exécution.

## 7.4 Résultats

Chaque exécution retourne un résultat structuré :

```json
{
  "job_id": "uuid",
  "status": "success",
  "exit_code": 0,
  "started_at": "2026-12-28T10:00:00Z",
  "finished_at": "2026-12-28T10:00:02Z",
  "stdout": "...",
  "stderr": "",
  "data": {},
  "agent_version": "1.0.0"
}
```

Statuts possibles :
- pending
- running
- success
- failed
- timeout
- cancelled
- rejected

Les données structurées sont privilégiées par rapport à l'analyse de texte brut.

# 8. Inventaire et capacités

L'agent doit exposer un inventaire de base indépendant du catalogue de commandes.

## 8.1 Informations système

- Nom de machine.
- Nom de domaine ou hostname.
- OS et version.
- Architecture.
- Version du noyau.
- Version de l'agent.
- Uptime.
- Date de démarrage.

## 8.2 Ressources

- CPU.
- Mémoire.
- Disques.
- Volumes.
- Interfaces réseau.
- Adresses IP.

## 8.3 Capacités

L'agent annonce ses capacités au serveur.

Exemple :

```json
{
  "protocol_version": "1.0",
  "agent_version": "1.0.0",
  "platform": "windows",
  "architecture": "amd64",
  "capabilities": [
    "inventory.system",
    "inventory.storage",
    "inventory.network",
    "executor.powershell",
    "executor.native"
  ]
}
```

Le serveur adapte son comportement aux capacités annoncées.

L'ajout d'une capacité doit préserver la compatibilité des versions précédentes.

# 9. Gestion des jobs

## 9.1 Cycle de vie

Un job possède un identifiant unique et un cycle de vie déterministe.

1. Réception.
2. Vérification de la signature.
3. Vérification de la cible.
4. Vérification de l'expiration et du nonce.
5. Vérification de la politique locale.
6. Validation des paramètres.
7. Exécution.
8. Collecte des résultats.
9. Transmission au serveur.

## 9.2 Exécution

Prévoir :
- Timeout configurable.
- Annulation.
- Limite de concurrence.
- Limite de taille des résultats.
- Gestion des erreurs.
- Gestion des processus enfants.
- Protection contre les doublons et le rejeu.

L'agent persiste l'état des jobs et des nonces traités (reçu, en cours,
terminé, rejeté) de façon à survivre à un crash ou à une reconnexion. Un
job déjà terminé n'est jamais réexécuté : sa retransmission retourne le
résultat connu ou un rejet explicite. Un job interrompu par un crash est
marqué comme tel ; sa reprise exige une nouvelle autorisation pour les
opérations sensibles. L'expiration est une défense en profondeur ; la
protection principale est cet état persistant.

## 9.3 Journaux

Chaque opération doit être journalisée localement :

- Job ID.
- Command ID.
- Identité du signataire.
- Date.
- Paramètres non sensibles.
- Résultat.
- Code retour.
- Durée.
- Motif de rejet éventuel.

Les journaux doivent être protégés contre les modifications non autorisées.

# 10. Modes de fonctionnement

L'agent ne doit pas être dépendant d'un serveur central.

## Mode 1 : Managed

Mode standard.

L'agent est connecté à un serveur et récupère les jobs via HTTPS.

## Mode 2 : Standalone

Exécution locale en ligne de commande.

Exemple :

```bash
agent run system.info
agent run storage.volumes
agent inventory
agent capabilities
```

Les mêmes catalogues et règles de confiance sont utilisés.

## Mode 3 : Offline

Exécution à partir de fichiers signés.

L'administrateur peut :
- Fournir un job signé.
- Exécuter le job localement.
- Exporter les résultats.
- Importer ultérieurement les résultats sur un serveur.

Aucune connexion réseau n'est obligatoire.

## Mode 4 : Relay

Communication via un relais ou proxy intermédiaire.

Le relais ne possède aucune autorité de signature et ne peut pas fabriquer de commandes.

# 11. Configuration

Configuration externe YAML.

Emplacements par défaut :

Windows :
`C:\ProgramData\Sealrun\config.yaml`

Linux :
`/etc/sealrun/config.yaml`

Exemple :

```yaml
agent:
  id: auto
  name: auto

server:
  url: https://agent.example.net
  transport: https

identity:
  certificate: identity/client.crt
  private_key: identity/client.key
  ca_bundle: identity/ca.crt

catalog:
  path: catalog.json
  signature: catalog.json.sig
  public_keys: trust/

execution:
  mode: read-only
  max_parallel_jobs: 2
  default_timeout: 30s

logging:
  level: info
  max_size: 50MB
  retention: 30d
```

Les chemins et paramètres sensibles doivent pouvoir être configurés sans recompilation.

# 12. Mises à jour

L'agent doit pouvoir être mis à jour indépendamment du serveur.

Prévoir :
- Binaire signé.
- Vérification cryptographique avant installation.
- Vérification de la version.
- Protection contre le downgrade.
- Installation contrôlée.
- Possibilité de revenir à une version précédente approuvée.
- Journalisation de la mise à jour.

Une mise à jour ne doit jamais être acceptée uniquement parce qu'elle provient du serveur connecté.

# 13. Observabilité

L'agent doit exposer des informations permettant au serveur de connaître son état.

- Dernier heartbeat.
- État de connexion.
- Version.
- Uptime.
- Nombre de jobs exécutés.
- Nombre de jobs rejetés.
- Erreurs de communication.
- Dernière synchronisation du catalogue.

Le heartbeat doit être configurable, avec un mécanisme de backoff en cas d'indisponibilité du serveur.

# 14. Compatibilité et interopérabilité

La spécification du protocole doit être publiée indépendamment de l'implémentation Go.

Le dépôt doit contenir :

- Documentation du protocole.
- Schémas JSON.
- Spécification OpenAPI.
- Exemples de requêtes et réponses.
- Exemples de catalogues.
- Exemples de signatures.
- Jeux de tests de conformité.
- Matrice de compatibilité des versions.

Un développeur doit pouvoir créer un agent compatible dans un autre langage sans réutiliser le code Go.

La compatibilité protocolaire doit être distincte de la compatibilité des capacités.

# 15. Organisation du dépôt

```text
sealrun/
├── spec/
│   ├── protocol/
│   ├── schemas/
│   ├── openapi/
│   ├── catalog/
│   └── examples/
│
├── agent/
│   ├── cmd/
│   ├── internal/
│   │   ├── transport/
│   │   ├── identity/
│   │   ├── trust/
│   │   ├── policy/
│   │   ├── executor/
│   │   ├── inventory/
│   │   ├── jobs/
│   │   └── logging/
│   └── platforms/
│       ├── windows/
│       └── linux/
│
├── reference-server/
├── conformance/
├── packaging/
├── docs/
└── README.md
```

# 16. Roadmap

## Phase 0 — Modèle de menace et décisions d'architecture

- [Modèle de menace](docs/THREAT_MODEL.md) : promesse précise, attaquants,
  pouvoirs résiduels acceptés.
- ADR 0001 à 0005 : catalogue-manifeste, racines de confiance séparées,
  modèle de privilèges, périmètre v0.1, licence.

Objectif : figer les décisions de sécurité avant d'écrire le code qu'elles
contraignent.

## Phase 1 — v0.1 : tranche verticale standalone

- Binaire Go Windows et Linux, CI sur les deux plateformes.
- Une seule commande, `system.info`, implémentée nativement.
- Catalogue signé vérifié (DSSE / Ed25519), anti-rollback persistant.
- Politique locale read-only.
- Résultat JSON structuré, journal d'audit local.
- Tests négatifs obligatoires : catalogue altéré, clé inconnue, catalogue
  rétrogradé, commande absente du catalogue, commande interdite par la
  politique locale, paramètres hors schéma.

Objectif : prouver la chaîne de confiance de bout en bout, sans serveur
(ADR 0004). Hors périmètre v0.1 : enrôlement, mTLS, serveur, mises à jour,
relay/offline, packaging en service.

## Phase 2 — Protocole et communication

- Définition OpenAPI.
- Enrôlement.
- Identité machine.
- mTLS.
- Heartbeat.
- Récupération des jobs.
- Transmission des résultats.
- Protection anti-rejeu.

Objectif : connecter un agent à n'importe quel serveur compatible.

## Phase 3 — Sécurité avancée et production

- Helper privilégié minimal (ADR 0003) et premières commandes sensibles.
- Packaging en service Windows et Linux, compte non privilégié.
- Autorisations signées par opérateur.
- Rotation et révocation.
- Gestion des clés.
- Protection des journaux.
- Mise à jour signée.
- Tests de sécurité.

Objectif : rendre le déploiement adapté à des environnements de production.

## Phase 4 — Extensibilité

- Système de capacités.
- Nouveaux exécuteurs.
- Mode offline.
- Mode relay.
- Support macOS.
- Tests de conformité multi-implémentations.

# 17. Critères d'acceptation

La v0.1 (ADR 0004) est considérée comme fonctionnelle lorsque :

1. Le binaire fonctionne sous Windows et Linux, en CI sur les deux.
2. Il fonctionne sans serveur, en standalone.
3. Il collecte les informations système (`system.info`).
4. Il vérifie un catalogue signé.
5. Il rejette un catalogue altéré, signé par une clé inconnue, ou
   rétrogradé.
6. Il refuse une commande absente du catalogue.
7. Il refuse une commande non autorisée par la politique locale.
8. Il valide les paramètres avant exécution et refuse ceux hors schéma.
9. Il retourne des résultats structurés.
10. Il conserve un journal local des exécutions et des rejets, avec motifs.

Critères des phases suivantes : installation en service système sans port
entrant, communication HTTPS et mTLS avec un serveur, résistance au rejeu
avec état persistant, implémentation par un tiers à partir de la
documentation du protocole.

# 18. Philosophie du projet

L'agent doit rester un composant simple, stable et indépendant.

La logique métier, les interfaces graphiques, les tableaux de bord, les règles de supervision, les planifications et les workflows appartiennent aux serveurs qui utilisent le protocole.

L'agent fournit les primitives nécessaires, sans imposer leur utilisation.

**Le protocole définit le contrat. L'agent garantit son application. Le serveur apporte l'intelligence.**
