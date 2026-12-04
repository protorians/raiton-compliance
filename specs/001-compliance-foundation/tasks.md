# Tâches — Socle @raiton/compliance

**Spécification** : [`spec.md`](./spec.md)  
**Plan** : [`plan.md`](./plan.md)  
**Statut** : terminé

## Phase 1 — Socle

- [x] T001 Déclarer les capacités, dépendances, alias et codes dans `source/types.ts`.
- [x] T002 Définir le modèle métier, les filtres, l'adaptateur et les hooks.
- [x] T003 Implémenter la configuration, les presets et la validation fail-closed.
- [x] T004 Créer le catalogue d'erreurs stable.
- [x] T005 Créer les événements schema-first.
- [x] T006 Implémenter `MemoryComplianceAdapter`.
- [x] T007 Implémenter `ComplianceKernel`, `ComplianceRuntime` et la santé.
- [x] T008 Implémenter le plugin Raiton et l'injection adaptateur/signataire.

## Phase 2 — Classification

- [x] T010 Déclarer les actifs et classifier avec finalité/base légale.
- [x] T011 Propager aux hooks et exposer les métadonnées de décorateur.
- [x] T012 Masquer par niveau et refuser les valeurs non classifiées en mode strict.
- [x] T013 Scanner les actifs non classifiés et les données sensibles non chiffrées.

## Phase 3 — Rétention

- [x] T020 Déclarer les politiques et calculer les échéances.
- [x] T021 Exécuter les actions via hooks avec preuve.
- [x] T022 Gérer les holds légaux et prolonger avec base légale.
- [x] T023 Marquer les hooks manquants comme écarts.

## Phase 4 — DSR

- [x] T030 Ouvrir, vérifier l'identité et suivre les échéances.
- [x] T031 Collecter et exporter en JSON/CSV avec empreinte.
- [x] T032 Supprimer/objecter et marquer incomplet si un hook manque.
- [x] T033 Rejeter avec motif et preuve ; détecter les retards.

## Phase 5 — Politiques et contrôles

- [x] T040 Déclarer des règles machine-lisibles.
- [x] T041 Évaluer les règles sur les données vivantes.
- [x] T042 Implémenter les handlers de contrôle intégrés.
- [x] T043 Exécuter les contrôles par framework avec preuve.

## Phase 6 — Preuves et frameworks

- [x] T050 Signer et vérifier les preuves (digest + Ed25519).
- [x] T051 Nettoyer les payloads et contextes d'audit.
- [x] T052 Révoquer une preuve sans perdre son contenu.
- [x] T053 Versionner les mappings GDPR/HIPAA/PCI-DSS/SOC2/ISO/AI Act/PSD2.
- [x] T054 Enregistrer un framework custom et calculer un diff de version.

## Phase 7 — Rapports

- [x] T060 Générer un rapport signé par framework/période.
- [x] T061 Vérifier les preuves et refuser un rapport altéré.
- [x] T062 Vérifier la signature et signaler les changements de framework.

## Phase 8 — Résidence

- [x] T070 Déclarer les règles de résidence.
- [x] T071 Déclarer les localisations et auditer les violations.
- [x] T072 Vérifier et prouver les transferts avec base légale.
- [x] T073 Refuser explicitement les transferts interdits.

## Phase 9 — Surfaces

- [x] T080 Contrats CQRS et handlers uniques.
- [x] T081 Contrats HTTP/OpenAPI schema-first.
- [x] T082 Serveur et outils MCP avec scopes.
- [x] T083 Outils agents avec scopes.
- [x] T084 Ressources Studio et champs GraphQL.
- [x] T085 Descripteurs de jobs, retry, DLQ et idempotence.
- [x] T086 CLI `raiton compliance ...` complète.
- [x] T087 Générateur de persistance SQL/adaptateur.

## Phase 10 — Durcissement

- [x] T090 Tests unitaires et d'intégration (55 tests).
- [x] T091 Snapshot de contrats versionné.
- [x] T092 Documentation FR/EN, `AGENTS.md`, `llms.txt`, `CHANGELOG.md`.
- [x] T093 Exemple de bout en bout.
- [x] T094 Workflow de publication npm.
