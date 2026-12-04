# Plan d'implémentation — Socle @raiton/compliance

**Spécification** : [`spec.md`](./spec.md)  
**Statut** : implémenté — version `0.0.1`  
**Framework cible** : Raiton `6.20.0-beta.41`

## 1. Contexte technique

Le module doit transformer des politiques déclaratives en contrôles exécutables, sans réimplémenter les briques Raiton. L'implémentation suit le standard « Raiton Module 2026 » et le socle de `@raiton/vault` : capacités explicites, adaptateur ORM-agnostique, contrats schema-first, CQRS unique, événements, CLI et diagnostic.

## 2. Décisions structurantes

| Sujet | Décision | Raison |
|---|---|---|
| Capacités | Neuf capacités déclarées, huit métier, toutes implémentées | Le socle ne démarre pas avec une capacité fantôme |
| Persistance | `ComplianceAdapter` explicite, `MemoryComplianceAdapter` fourni | Le cœur n'importe aucun ORM ; les tests sont déterministes |
| Classification | Actif + `Classification` séparés | L'inventaire existe même sans classification, ce qui rend le scan possible |
| Rétention | `RetentionExecution` par ressource + `RetentionHold` | L'échéance est calculable et la conservation légale traçable |
| DSR | Cycle `received → identity-verification → in-progress → completed/incomplete/rejected` | Les hooks manquants produisent `incomplete`, jamais un faux succès |
| Preuves | Digest SHA-256 canonique + signature Ed25519 via `EvidenceSigner` | Vérifiable localement, remplaçable par un KMS/HSM ou `@raiton/vault` |
| Rapports | Contenu signé, preuves vérifiées, statut `refused` si une preuve est invalide | FR-011 : pas de conformité sans preuve |
| Frameworks | Catalogue versionné + handlers de contrôle | Les mappings sont des contrôles, pas des certifications |
| Résidence | Règle par région/tenant + localisations + transferts | Le refus est explicite et la tentative est prouvée |
| Surfaces | Un contrat CQRS par action ; REST, GraphQL, MCP, CLI et Studio délèguent | Aucune logique métier dupliquée |
| Multi-tenant | Filtre systématique et refus identique | Ne révèle jamais l'existence d'une ressource |

## 3. Architecture

```text
ComplianceKernel
├── ComplianceAuditService
├── ComplianceHookRegistry
├── EvidenceService ── EvidenceSigner
├── FrameworksService ── catalogue versionné
├── ClassificationService
├── RetentionService ── EvidenceService
├── DsrService ── EvidenceService + hooks
├── ResidencyService ── EvidenceService
├── PoliciesService ── EvidenceService + FrameworksService
├── ReportsService ── PoliciesService + EvidenceService
└── ComplianceScanner
```

Le noyau expose `ComplianceRuntime` pour les handlers CQRS, les contrôleurs et la CLI. Le plugin Raiton injecte l'adaptateur et le signataire, puis publie `ComplianceStarted`.

## 4. Phases livrées

1. **Socle** : types, capacités, configuration, erreurs, adaptateur mémoire, noyau, plugin, santé.
2. **Classification** : actifs, niveaux, finalité, base légale, masquage, propagation, scan.
3. **Rétention** : politiques, échéances, holds, hooks, preuves, scan.
4. **DSR** : ouverture, identité, collecte, export JSON/CSV, suppression, opposition, retard.
5. **Politiques et contrôles** : règles machine-lisibles, handlers intégrés, exécution et preuves.
6. **Preuves et frameworks** : signature, vérification, révocation, catalogue versionné et diff.
7. **Rapports** : génération signée, écarts, refus sur preuve invalide, vérification.
8. **Résidence** : règles, localisations, transferts, base légale, audit.
9. **Surfaces** : CQRS, REST/OpenAPI, MCP, agents, Studio, GraphQL, jobs, CLI.
10. **Durcissement** : tests, snapshots de contrats, docs FR/EN, `AGENTS.md`, `llms.txt`.

## 5. Tests

- `tests/foundation.test.ts` : configuration, capacités, adaptateur, santé.
- `tests/classification-retention.test.ts` : propagation, masquage, scan, holds, hooks manquants.
- `tests/dsr.test.ts` : identité, export, suppression incomplète, opposition, retard, tenant.
- `tests/policies-evidence-reports.test.ts` : règles, contrôles, signature, altération, frameworks.
- `tests/residency.test.ts` : régions, base légale, refus, audit.
- `tests/scanner-hooks.test.ts` : agrégation, jobs, nettoyage des secrets.
- `tests/cli.test.ts` : init, doctor, scan, rapport, preuves, DSR, résidence.
- `tests/exports.test.ts` : exports publics, décorateurs, bus CQRS, snapshot de contrats.

## 6. Risques et mitigations

| Risque | Mitigation |
|---|---|
| Hook de module absent | Statut `incomplete`/`skipped` + écart, jamais un succès simulé |
| Clé de signature compromise | Révocation de la preuve, rapport refusé, nouvelle preuve exigée |
| Version de framework modifiée | Diff ajouté/retiré/modifié signalé à la vérification du rapport |
| Transfert sans base légale | Refus `RESIDENCY_BASIS_REQUIRED`, tentative stockée avec preuve |
| Fuite de secret | Nettoyage récursif des audits et payloads de preuve |
| Adaptateur partiellement implémenté | Refus au démarrage avec capacité manquante nommée |

## 7. Hors périmètre

- Audit légal ou certification automatique.
- Implémentation cryptographique : déléguée à `@raiton/vault`.
- Billetterie DSR humaine : déléguée à `@raiton/workflow`.
- Décision juridique automatisée.
