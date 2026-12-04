# Spécification de la fonctionnalité : Socle @raiton/compliance — Conformité exécutable

**Branche de fonctionnalité** : `001-compliance-foundation`

**Créée le** : 2026-12-03

**Statut** : Implémenté — version `0.0.1`

**Paquet** : `@raiton/compliance`

**Famille** : Trust, Crypto & Compliance

**Vague** : Vague 2 — Trust

**Priorité** : P1

**Aligné sur Raiton** : `6.20.0-beta.41` — API publique du framework (contrats schema-first, CQRS, files de jobs, événements, outbox, cache, scheduler, GraphQL, MCP, debug, observabilité, plugins décorés, CLI et configuration `orm`).

**Entrée** : Description du besoin : « Créer un module de conformité exécutable pour Raiton : classification, rétention, DSR, politiques, preuves, rapports, frameworks et résidence des données. »

## Périmètre et capacités

`@raiton/compliance` transforme les politiques de conformité en contrôles exécutables : classification des données, rétention, demandes DSR, politiques machine-lisibles, preuves horodatées, rapports auditeurs, frameworks GDPR/HIPAA/PCI-DSS/SOC2/ISO 27001/AI Act/PSD2 et résidence des données. Il consomme `@raiton/auth`, `@raiton/vault`, `@raiton/workflow` et les hooks des autres modules.

| Capacité | Ce qu'elle apporte | Dépend de | Surfaces |
|---|---|---|---|
| `data-classification` | Classification PII, sensible, secret, public et propagation aux modules. | — | REST, CLI |
| `retention` | Politiques de rétention par domaine, tenant, finalité et base légale. | data-classification | REST, CLI |
| `dsr` | Demandes d'accès, suppression, portabilité et opposition avec preuve. | retention | REST, CLI |
| `policies` | Règles machine-lisibles, contrôles continus et tests de conformité. | data-classification | REST, CLI |
| `evidence` | Preuves horodatées, signées et exportables pour auditeurs. | policies | REST, CLI |
| `reports` | Rapports prêts pour auditeurs par framework, période et périmètre. | evidence | REST, CLI |
| `frameworks` | GDPR, HIPAA, PCI-DSS, SOC2, ISO 27001, AI Act, PSD2/SEPA avec contrôles mappés. | policies | REST, CLI |
| `data-residency` | Localisation, transferts, régions et restrictions par tenant. | data-classification | REST, CLI |

### Ce que le module n'est pas

- Un cabinet de conseil ou un certificateur : il outille les contrôles et les preuves, pas l'audit légal.
- Un coffre cryptographique : `@raiton/vault` fournit les clés, signatures et crypto-shredding.
- Un système de billetterie DSR : il fournit le parcours et les preuves, les tâches humaines passent par `@raiton/workflow`.
- Un moteur de décision juridique : les politiques sont déclarées et validées par l'organisation.
- Un substitut aux modules métier : il les instrumente et collecte leurs preuves.

---

## Scénarios utilisateur & tests *(obligatoire)*

### Story utilisateur 1 - Installer et activer le module (Priorité : P1)

En tant que développeur d'une application Raiton, je veux installer `@raiton/compliance`, activer uniquement les capacités utiles et obtenir un diagnostic actionnable, afin de livrer un premier parcours en moins de quinze minutes sans câbler manuellement les briques du framework.

**Pourquoi cette priorité** : c'est la promesse minimale du module. Sans installation réussie, configuration valide et adaptateur fonctionnel, aucune autre capacité n'est démontrable.

**Test indépendant** : dans une application Raiton vide, exécuter l'initialisation avec un sous-ensemble de capacités, démarrer l'application, appeler le health-check et provoquer une erreur de configuration pour vérifier le refus fail-closed.

**Scénarios d'acceptation** :

1. **Étant donné** une application Raiton sans module installé, **Quand** le développeur exécute l'initialisation et choisit les capacités et l'adaptateur de test, **Alors** une configuration versionnable, un enregistrement de plugin, un adaptateur en mémoire, un plan de migration et un manifeste sont produits, et l'application démarre sans erreur.
2. **Étant donné** une capacité désactivée, **Quand** l'application démarre, **Alors** aucune route, table, commande, ressource Studio ou outil MCP de cette capacité n'est monté.
3. **Étant donné** un secret absent, une valeur inconnue ou une dépendance manquante, **Quand** l'application démarre ou que le diagnostic s'exécute, **Alors** le démarrage échoue avec un message actionnable plutôt que de fonctionner en mode permissif.
4. **Étant donné** une installation saine, **Quand** le diagnostic s'exécute, **Alors** il retourne un succès, la liste des capacités actives, la version de l'adaptateur et les migrations en attente.

---

### Story utilisateur 2 - Classifier les données et appliquer la rétention (Priorité : P1)

En tant que responsable conformité, je veux classer les données d'un module, déclarer une politique de rétention et vérifier son application, afin de réduire la surface de données et de prouver le respect des durées.

**Pourquoi cette priorité** : Sans classification ni rétention exécutable, la conformité reste déclarative et les données s'accumulent indéfiniment.

**Test indépendant** : Classifier un champ, déclarer une rétention courte, provoquer l'échéance et vérifier la suppression, l'anonymisation ou l'archivage avec preuve.

**Scénarios d'acceptation** :

1. **Étant donné** un champ ou une ressource, **Quand** une classification est déclarée, **Alors** elle est propagée au contrat, au stockage, aux logs et aux hooks des modules.
2. **Étant donné** une politique de rétention, **Quand** l'échéance est atteinte, **Alors** l'action déclarée (suppression, anonymisation, archivage) s'exécute et produit une preuve.
3. **Étant donné** une donnée sous obligation légale ou contentieux, **Quand** la rétention expire, **Alors** la conservation est prolongée avec une base légale et une trace.
4. **Étant donné** une donnée non classifiée dans un module instrumenté, **Quand** le scan s'exécute, **Alors** elle est signalée comme risque, sans être supprimée automatiquement.

---

### Story utilisateur 3 - Traiter une demande DSR de bout en bout (Priorité : P1)

En tant que personne concernée ou DPO, je veux déposer une demande d'accès, de suppression, de portabilité ou d'opposition, suivre son traitement et recevoir une preuve, afin de respecter les droits RGPD dans les délais.

**Pourquoi cette priorité** : Les DSR sont un parcours réglementé avec des délais et des preuves. Un traitement manuel non traçable est un risque majeur.

**Test indépendant** : Créer une DSR, vérifier l'identité du demandeur, collecter les données de plusieurs modules, produire l'export ou la suppression et vérifier la preuve.

**Scénarios d'acceptation** :

1. **Étant donné** une demande DSR, **Quand** elle est reçue, **Alors** le type, le demandeur, l'échéance, la base légale et le périmètre sont enregistrés.
2. **Étant donné** une demande d'accès ou de portabilité, **Quand** le traitement s'exécute, **Alors** les données des modules instrumentés sont collectées, formatées et exportées de façon sûre.
3. **Étant donné** une demande de suppression, **Quand** elle est approuvée, **Alors** les données sont supprimées ou crypto-détruites, les exceptions sont justifiées et une preuve est produite.
4. **Étant donné** une demande en retard, **Quand** le diagnostic s'exécute, **Alors** l'alerte nomme la demande, l'échéance et le responsable.

---

### Story utilisateur 4 - Produire un rapport de conformité et des preuves (Priorité : P2)

En tant qu'auditeur ou responsable sécurité, je veux générer un rapport par framework avec les contrôles, les preuves et les écarts, afin de préparer un audit sans reconstituer manuellement l'histoire.

**Pourquoi cette priorité** : La valeur d'un module de conformité se mesure à la qualité des preuves et à la vitesse de production d'un rapport.

**Test indépendant** : Exécuter les contrôles, générer un rapport GDPR ou SOC2, vérifier les preuves, les écarts et l'export signé.

**Scénarios d'acceptation** :

1. **Étant donné** un framework activé, **Quand** les contrôles s'exécutent, **Alors** chaque contrôle produit un statut, une preuve et un écart éventuel.
2. **Étant donné** une période et un périmètre, **Quand** un rapport est généré, **Alors** il contient les contrôles, les preuves, les exceptions et la date de génération.
3. **Étant donné** une preuve modifiée ou manquante, **Quand** l'intégrité est vérifiée, **Alors** l'altération est détectée et le rapport est refusé.
4. **Étant donné** un changement de version de framework, **Quand** le rapport est régénéré, **Alors** les contrôles ajoutés ou retirés sont signalés avec la version.

---

### Story utilisateur 5 - Exposer le module sur REST, GraphQL, MCP et CLI sans dupliquer la logique (Priorité : P1)

En tant que développeur ou agent, je veux consommer les mêmes actions par HTTP, GraphQL, MCP et CLI, afin d'automatiser le module sans créer de surfaces divergentes ni de règles métier dupliquées.

**Pourquoi cette priorité** : l'écosystème Raiton est agent-native. Un module qui n'expose pas ses actions de façon uniforme ne peut pas être opéré par un agent, un back-office ou un client typé sans réimplémentation.

**Test indépendant** : exécuter une action via REST, la rejouer via le bus CQRS, l'appeler via un outil MCP et via la CLI, puis comparer les résultats, les erreurs et les audits.

**Scénarios d'acceptation** :

1. **Étant donné** une action déclarée avec un handler CQRS unique, **Quand** elle est appelée par REST, GraphQL, MCP ou CLI, **Alors** le même handler s'exécute et retourne le même résultat ou le même code d'erreur catalogue.
2. **Étant donné** les contrats schema-first du module, **Quand** l'application démarre, **Alors** la validation runtime, les types, OpenAPI, le client typé, le manifeste et les sorties structurées d'IA sont générés depuis la même source.
3. **Étant donné** un outil MCP du module, **Quand** un agent l'appelle sans le scope requis, **Alors** l'appel est refusé, audité et limité en débit, sans contourner l'autorisation HTTP.
4. **Étant donné** une commande CLI, **Quand** elle est exécutée en mode JSON, **Alors** elle produit une sortie stable, un code de sortie documenté et aucune donnée secrète.
5. **Étant donné** une action GraphQL activée, **Quand** un champ sensible est demandé, **Alors** les mêmes gardes, filtres de tenant et politiques de masquage que REST s'appliquent.

---

### Story utilisateur 6 - Gouverner, observer et intégrer le module (Priorité : P2)

En tant qu'opérateur ou responsable conformité, je veux auditer les actions, suivre les coûts et les erreurs, et brancher les hooks cryptographiques, de conformité et d'IA, afin d'exploiter le module en production sans le modifier.

**Pourquoi cette priorité** : un module générique devient un composant de confiance seulement s'il est observable, gouverné et intégré aux autres briques de l'écosystème.

**Test indépendant** : enregistrer un écouteur d'événement, provoquer une action sensible, vérifier l'audit, les métriques et l'absence de secret ; activer un hook vault ou conformité et vérifier son effet.

**Scénarios d'acceptation** :

1. **Étant donné** un écouteur d'événement enregistré, **Quand** une action du module se produit, **Alors** l'écouteur reçoit un événement horodaté, typé, attribuable à un acteur et à un tenant, sans secret.
2. **Étant donné** une action sensible, **Quand** elle est exécutée, **Alors** une preuve d'audit est produite avec l'acteur, le tenant, la ressource, la décision et le corrélateur de requête.
3. **Étant donné** `@raiton/vault` actif, **Quand** un champ classifié sensible est écrit, **Alors** il est chiffré ou signé selon la politique, et la recherche sur données chiffrées utilise un index aveugle déclaré.
4. **Étant donné** `@raiton/compliance` actif, **Quand** une politique de rétention ou une demande DSR s'applique, **Alors** le module expose les hooks nécessaires et produit une preuve d'exécution.
5. **Étant donné** `@raiton/agents` ou `@raiton/ai` actif, **Quand** un agent découvre le module, **Alors** les outils autorisés, les scopes et les embeddings pertinents sont exposés sans coupler le cœur à un fournisseur LLM.
6. **Étant donné** une panne d'un consommateur ou d'un fournisseur, **Quand** l'événement ou le job est retraité, **Alors** la politique de retry, DLQ, idempotence et outbox de Raiton s'applique sans perte silencieuse.

---

### Story utilisateur 7 - Diagnostiquer et faire évoluer l'installation (Priorité : P3)

En tant qu'opérateur, je veux vérifier la santé du module, comprendre une erreur de configuration et suivre les migrations, afin de détecter les problèmes avant la production et de faire évoluer l'installation sans rupture silencieuse.

**Pourquoi cette priorité** : un module mal configuré peut échouer silencieusement ou exposer une surface inattendue. Le diagnostic et la migration maîtrisée réduisent le temps de résolution et le risque de régression.

**Test indépendant** : provoquer chaque erreur courante (secret absent, adaptateur incomplet, fournisseur indisponible, migration en attente, quota dépassé) et vérifier que le diagnostic la détecte avec une remédiation.

**Scénarios d'acceptation** :

1. **Étant donné** une installation saine, **Quand** le diagnostic s'exécute, **Alors** il retourne un succès, un résumé des capacités actives et l'état des dépendances.
2. **Étant donné** une erreur de configuration ou un adaptateur incomplet, **Quand** le diagnostic s'exécute, **Alors** il échoue, nomme l'élément fautif et propose une commande de correction.
3. **Étant donné** une migration en attente, **Quand** le diagnostic s'exécute, **Alors** il signale le plan sans l'appliquer automatiquement en production.
4. **Étant donné** une version majeure du module, **Quand** l'application démarre avec un contrat incompatible, **Alors** le refus est explicite et le guide de migration est référencé.

---

### Cas limites

- Une demande DSR concerne un mineur ou un mandataire : la vérification d'autorité s'applique avant toute divulgation.
- Une rétention entre en conflit avec une obligation légale : la conservation est prolongée, justifiée et visible dans le rapport.
- Un transfert transfrontalier n'a pas de base légale : le contrôle échoue et le blocage est explicite.
- Un module instrumenté ne fournit pas de hook de suppression : la DSR est marquée incomplète, jamais déclarée terminée.
- Une preuve est signée avec une clé compromise : la révocation invalide la preuve et une nouvelle preuve est exigée.
- Un framework change de version : les contrôles obsolètes sont dépréciés avec une date et un plan de migration.
- Configuration présente mais invalide (capacité inconnue, dépendance circulaire, valeur hors bornes) : refus au démarrage avec la liste des erreurs.
- Adaptateur partiellement implémenté : refus avant la première requête, avec les opérations manquantes nommées.
- Deux copies physiques du paquet ou du framework dans le graphe de dépendances : détection et message explicite, car les conteneurs et les hooks ne seraient pas partagés.
- Capacité désactivée après avoir produit des données : les données restent intactes, les routes disparaissent, aucune suppression implicite.
- Événement publié alors qu'aucun écouteur n'existe : succès silencieux, aucun échec.
- Redémarrage à chaud : les hooks, routes, consommateurs et outils MCP ne sont pas dupliqués.
- Tenant absent, inconnu ou étranger : même refus, sans révéler l'existence de la ressource.
- Fournisseur externe indisponible ou lent : erreur explicite, reprise selon la politique de retry, aucun succès simulé.
- Quota ou budget dépassé : refus explicite avec la dimension atteinte, sans dégradation silencieuse du service.
- Migration en attente ou schéma divergent : diagnostic bloquant, aucune migration appliquée automatiquement en production.

---

## Exigences *(obligatoire)*

### Exigences fonctionnelles

- **FR-001** : Le module DOIT fournir une classification des données par niveau, finalité, base légale, tenant et durée, propagée aux contrats et aux modules.
- **FR-002** : Le module DOIT fournir des politiques de rétention exécutables avec actions de suppression, anonymisation, archivage et preuve.
- **FR-003** : Le module DOIT fournir un parcours DSR complet : réception, vérification d'identité, périmètre, collecte, export, suppression, opposition et preuve.
- **FR-004** : Le module DOIT fournir des politiques machine-lisibles, des contrôles continus et des tests de conformité automatisés.
- **FR-005** : Le module DOIT produire des preuves horodatées, signées, exportables et vérifiables, sans altération possible.
- **FR-006** : Le module DOIT produire des rapports par framework, période et périmètre, avec contrôles, preuves, écarts et exceptions.
- **FR-007** : Le module DOIT supporter les frameworks GDPR, HIPAA, PCI-DSS, SOC2, ISO 27001, AI Act et PSD2/SEPA via des mappings versionnés.
- **FR-008** : Le module DOIT fournir des règles de résidence des données et de transfert par tenant, région et finalité.
- **FR-009** : Le module DOIT exposer des hooks standard aux autres modules pour la classification, la rétention, la DSR et les preuves.
- **FR-010** : Le module DOIT déléguer la destruction cryptographique à `@raiton/vault` et les tâches humaines à `@raiton/workflow`.
- **FR-011** : Le module NE DOIT PAS déclarer une conformité sans preuve vérifiable : un contrôle non prouvé est un écart, pas un succès.
- **FR-012** : Le module DOIT déclarer chaque capacité avec son identifiant, ses dépendances, ses routes, ses commandes, ses outils MCP, ses événements et son état d'activation.
- **FR-013** : Toute capacité DOIT être activable et désactivable sans réécriture applicative ; une capacité désactivée ne DOIT monter ni route, ni table, ni commande, ni outil MCP, ni consommateur.
- **FR-014** : La configuration DOIT être validée au démarrage ; une valeur inconnue, une dépendance manquante, un secret absent ou un adaptateur incomplet DOIT produire un refus explicite et actionnable.
- **FR-015** : Les entrées, sorties, événements et erreurs publiques DOIVENT être déclarés avec les contrats schema-first de Raiton (`t`, `@Input`, `@Output`, `defineEvent`) afin d'alimenter validation, types, OpenAPI, client, manifeste et sorties structurées d'IA.
- **FR-016** : La persistance DOIT passer par un contrat d'adaptateur ORM-agnostique, documenté et versionné ; le cœur du module NE DOIT PAS importer d'ORM ni de client de base de données.
- **FR-017** : Un adaptateur de test en mémoire et une horloge injectable DOIVENT être fournis pour les tests, les démonstrations et les évaluations d'agents sans dépendance externe.
- **FR-018** : Chaque action DOIT être exposée par une commande ou une requête CQRS unique ; REST, GraphQL, MCP, CLI et Studio DOIVENT déléguer au même handler et aux mêmes gardes, sans dupliquer la logique métier.
- **FR-019** : Les effets asynchrones DOIVENT utiliser les files de jobs Raiton avec identifiant de déduplication, politique de retry, DLQ et, lorsque l'écriture métier l'exige, outbox transactionnelle idempotente.
- **FR-020** : Le module DOIT publier des événements de cycle de vie typés, horodatés en UTC, attribuables à un acteur et à un tenant, sans secret ni donnée personnelle non nécessaire.
- **FR-021** : Les routes REST et, lorsqu'elles sont activées, les champs GraphQL DOIVENT être protégés par les gardes Raiton et par les scopes du module ; tout accès non résolu DOIT échouer en refus explicite (fail-closed).
- **FR-022** : Les outils MCP DOIVENT déclarer leurs scopes, leur schéma d'entrée et de sortie, leur politique d'audit et de limitation de débit ; un outil ne DOIT jamais exposer un secret ni contourner l'autorisation de la surface HTTP.
- **FR-023** : La CLI DOIT exposer les commandes du module via `RaitonCommand`/`RaitonCommands`, `main.console.ts` et `defineCli`, avec sortie lisible, sortie JSON, codes de sortie stables et confirmation des opérations destructrices.
- **FR-024** : Le module DOIT fournir un health-check et un diagnostic couvrant la configuration, les dépendances, l'adaptateur, les migrations en attente, les fournisseurs critiques et les quotas.
- **FR-025** : Le module DOIT exposer des ressources Studio générées depuis ses contrats (liste, détail, actions, inspection) sans créer une seconde UI admin ni une seconde source de vérité.
- **FR-026** : Les données sensibles DOIVENT pouvoir être chiffrées, signées, masquées ou détruites via les hooks de `@raiton/vault`, et les politiques de classification, rétention, DSR et preuve via les hooks de `@raiton/compliance`.
- **FR-027** : Le module DOIT exposer aux agents les outils et embeddings pertinents via `@raiton/agents`, `@raiton/ai` et `@raiton/knowledge` lorsque ces modules sont actifs, sans coupler le cœur à un fournisseur LLM.
- **FR-028** : Les métriques, traces, logs et coûts DOIVENT respecter le mode d'observabilité Raiton et ne rien coûter lorsqu'il est désactivé ; les journaux NE DOIVENT JAMAIS contenir de secret, de jeton ou de donnée personnelle en clair.
- **FR-029** : Toute erreur publique DOIT porter un code stable, un message en français par défaut, un statut HTTP cohérent, un catalogue versionné et une documentation actionnable.
- **FR-030** : Le module DOIT fournir des tests unitaires, d'intégration, de contrat, de sécurité multi-tenant, de non-régression CLI et des snapshots de contrats, ainsi qu'un mode test déterministe.
- **FR-031** : Le module DOIT documenter son installation, sa configuration, ses contrats, ses migrations, sa sécurité et ses exemples en français et en anglais, avec des extraits `llms.txt` et `AGENTS.md`.
- **FR-032** : Toute rupture de contrat d'adaptateur, de configuration, de schéma d'événement ou de route publique DOIT être majeure, accompagnée d'un guide de migration et, lorsque possible, d'un codemod.

### Entités clés *(à inclure si la fonctionnalité implique des données)*

- **DataAsset** : Ressource ou champ de données, module propriétaire, finalité, base légale et localisation.
- **Classification** : Niveau (public, interne, PII, sensible, secret), règles de masquage, chiffrement et accès.
- **RetentionPolicy** : Durée, déclencheur, action, exceptions, base légale et preuve.
- **DsrRequest** : Demande de droit, demandeur, type, échéance, périmètre, statut et preuve.
- **Control** : Contrôle de conformité, framework, description, test, statut et preuve.
- **Evidence** : Preuve horodatée, signée, source, contrôle concerné et statut d'intégrité.
- **Framework** : Référentiel (GDPR, HIPAA, PCI-DSS, SOC2, ISO 27001, AI Act, PSD2) et version des mappings.
- **ComplianceReport** : Rapport par framework, période, périmètre, contrôles, écarts et signature.
- **ResidencyRule** : Région autorisée, tenant, finalité, transfert et base légale.

---

## Critères de succès *(obligatoire)*

### Résultats mesurables

- **SC-001** : Un responsable conformité peut classifier une ressource et déclarer une rétention en moins de trente minutes.
- **SC-002** : Une DSR de test est traitée de bout en bout avec une preuve exportable et un délai mesuré.
- **SC-003** : 100 % des preuves générées sont vérifiables et toute altération est détectée.
- **SC-004** : Un rapport de framework de test contient les contrôles, preuves et écarts, sans collecte manuelle.
- **SC-005** : Aucune donnée soumise à rétention n'est conservée au-delà de la politique sans exception tracée.
- **SC-006** : Un développeur nouveau sur Raiton peut installer le module, activer une capacité et exécuter un parcours de bout en bout en moins de quinze minutes, sans modifier le framework.
- **SC-007** : 100 % des actions sensibles produisent une preuve d'audit exploitable et aucun secret n'apparaît dans les journaux, les erreurs ou les snapshots de contrat.
- **SC-008** : Les mêmes scénarios d'acceptation passent sur l'adaptateur en mémoire et sur au moins deux adaptateurs de référence, sans divergence de comportement.

---

## Hypothèses

- Les modules instrumentés exposent des hooks de classification, rétention, export et suppression ; le module ne fouille pas les bases arbitraires.
- Les bases légales et durées sont fournies par l'organisation ; le module ne les invente pas.
- Les frameworks sont des mappings versionnés, pas des certifications automatiques.
- L'application hôte fournit un runtime Raiton compatible, un conteneur d'injection, un routeur, un bus CQRS, un bus d'événements, un système de files, un cache, un scheduler et un logger ; le module les consomme sans les réimplémenter.
- Le mode mono-tenant est le mode par défaut ; le multi-tenant est activable et, une fois actif, le tenant effectif est toujours résolu côté serveur.
- Les fournisseurs externes (LLM, KMS, email, stockage, paiement, etc.) sont optionnels, remplaçables et testables via des adaptateurs en mémoire ou des fakes.
- Le français est la langue de référence des messages et de la documentation ; l'anglais est fourni par le catalogue et les extraits `llms.txt`/`AGENTS.md`.
- Les performances cibles sont celles d'une application Raiton de production standard ; les chiffres des critères de succès sont des objectifs de première version, mesurés sur un environnement de référence documenté.

---

## Dépendances et intégration

- **`@raiton/auth`** : identité, consentement, organisations et rôles.
- **`@raiton/vault`** : signature des preuves et crypto-shredding.
- **`@raiton/workflow`** : DSR, revues et tâches humaines.
- **`@raiton/notify`** : notifications de DSR et d'échéances.
- **`@raiton/studio`** : tableaux de bord de conformité et preuves.
- Tous les modules instrumentés : hooks de classification, rétention, DSR et preuves.

### Briques Raiton réutilisées

- Contrats schema-first pour les actifs, politiques, DSR, contrôles et preuves.
- CQRS pour `classify`, `applyRetention`, `openDsr`, `resolveDsr` et `generateReport`.
- Files pour les exports DSR longs, les scans et les rapports.
- Events pour les échéances, écarts et changements de politique.
- Scheduler pour les contrôles continus et les rappels.
- MCP pour `compliance.scan`, `compliance.report` et `compliance.dsr`.

### Hooks écosystème

- **Vault** : Les preuves sont signées et horodatées via `@raiton/vault` ; la suppression forte utilise le crypto-shredding.
- **Compliance** : Le module est le point d'orchestration de la conformité : il collecte les hooks des autres modules.
- **IA & agents** : Les données de conformité peuvent être résumées par `@raiton/ai` avec guardrails, mais aucune décision n'est déléguée à un modèle.
- **Studio** : ressources générées depuis les contrats et les handlers, sans UI admin parallèle.

---

## Surface MCP et CLI

### Outils MCP

| Outil | Rôle | Scope requis |
|---|---|---|
| `compliance.scan` | Exécuter un scan de classification et de contrôles. | `compliance:scan` |
| `compliance.report` | Générer ou lire un rapport de conformité. | `compliance:report` |
| `compliance.dsr` | Créer, suivre ou résoudre une demande DSR. | `compliance:dsr` |
| `compliance.evidence` | Lire et vérifier une preuve. | `compliance:evidence:read` |

### Commandes CLI

| Commande | Rôle |
|---|---|
| `raiton compliance scan` | Scanner les données, classifications et contrôles. |
| `raiton compliance report` | Générer un rapport par framework et période. |
| `raiton compliance evidence` | Lister et vérifier les preuves. |
| `raiton compliance dsr` | Créer, suivre et clôturer une demande DSR. |

---

## Conformité au standard « Raiton Module 2026 »

- [x] Capacités activables, section `raiton.config.*` et valeurs par défaut sûres.
- [x] Contrat d'adaptateur, adaptateur in-memory et génération ORM.
- [x] Contrats TypeBox/schema-first → validation, types, OpenAPI, client, structured outputs IA.
- [x] REST, GraphQL optionnel, MCP tools/prompts/resources avec scopes et audit.
- [x] CQRS (une commande/requête par action), événements, files et outbox.
- [x] CLI `raiton compliance ...` avec init, doctor, generate et commandes métier.
- [x] Ressources Studio générées depuis les contrats.
- [x] Hooks crypto, conformité et IA documentés.
- [x] Documentation FR/EN, `llms.txt`, `AGENTS.md`, tests et snapshots de contrats.
