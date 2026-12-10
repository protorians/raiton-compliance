# @raiton/compliance — Conformité exécutable

[English](./README.md) | **Français**

> Classification, rétention, DSR, politiques, preuves, rapports, frameworks et résidence des données.

**Famille** : Trust, Crypto & Compliance  
**Framework cible** : Raiton `6.20.1-beta.42`

## Rôle

`@raiton/compliance` transforme les politiques de conformité en contrôles exécutables : classification des données, rétention, demandes DSR, politiques machine-lisibles, preuves horodatées et signées, rapports auditeurs, frameworks GDPR/HIPAA/PCI-DSS/SOC2/ISO 27001/AI Act/PSD2 et résidence des données. Il consomme `@raiton/auth`, `@raiton/vault`, `@raiton/workflow` et les hooks des autres modules ; il ne réimplémente ni auth, ni crypto, ni queue, ni workflow.

## Capacités

| Capacité | Description | Dépend de | État |
|---|---|---|---|
| `data-classification` | Classification PII, sensible, secret, public, finalité, base légale, masquage et propagation. | foundation | Implémentée |
| `retention` | Politiques par domaine, tenant, finalité et base légale, holds, actions et preuves. | data-classification | Implémentée |
| `dsr` | Accès, suppression, portabilité et opposition avec vérification, échéance et preuve. | retention | Implémentée |
| `policies` | Règles machine-lisibles, contrôles continus et tests de conformité. | data-classification | Implémentée |
| `evidence` | Preuves horodatées, signées, vérifiables, révocables et exportables. | policies | Implémentée |
| `reports` | Rapports par framework, période et périmètre, avec contrôles, preuves et écarts. | evidence | Implémentée |
| `frameworks` | GDPR, HIPAA, PCI-DSS, SOC2, ISO 27001, AI Act et PSD2/SEPA versionnés. | policies | Implémentée |
| `data-residency` | Localisation, transferts, régions et restrictions par tenant et finalité. | data-classification | Implémentée |

## Artifact Bridge

Le Bolt se consomme via l'**Artifact Bridge** Raiton, chemin d'intégration par défaut. Son `package.json` déclare :

```json
"raiton": { "artifacts": "./source/artifacts.ts" }
```

Le bridge découvre et monte `CompliancePlugin`, les handlers CQRS, les événements, les contrats HTTP, `ComplianceMcpServer`, les outils d'agents, les ressources Studio et les descripteurs de jobs. Le code applicatif n'appelle pas `app.register(new CompliancePlugin())` et ne câble aucune surface à la main. Le plugin programmatique reste disponible via `@raiton/compliance/plugin` pour les intégrations hors bridge.

## Surfaces

- **REST** : routes générées depuis les contrats schema-first (`COMPLIANCE_HTTP_CONTRACTS`).
- **GraphQL** : surface optionnelle (`COMPLIANCE_GRAPHQL_FIELDS`) déléguée aux mêmes handlers.
- **MCP** : `compliance.scan`, `compliance.report`, `compliance.dsr`, `compliance.evidence`.
- **CLI** : `raiton compliance init`, `doctor`, `capabilities`, `scan`, `report`, `evidence`, `dsr`, `classify`, `retention`, `residency`, `generate`.
- **Studio** : ressources générées depuis les contrats (`COMPLIANCE_STUDIO_RESOURCES`).
- **Agents** : outils `COMPLIANCE_AGENT_TOOLS` avec scopes, sans coupler le cœur à un LLM.

## Démarrage rapide

```bash
bun install
bun run typecheck
bun test tests
bun source/bin/index.ts compliance init --preset local
bun source/bin/index.ts compliance doctor --json
```

```ts
import "reflect-metadata"
import {
  ComplianceRuntime,
  MemoryComplianceAdapter,
  createComplianceKernel,
} from "@raiton/compliance"

const kernel = createComplianceKernel({}, {adapter: new MemoryComplianceAdapter()})
ComplianceRuntime.use(kernel)

kernel.hooks.register({
  module: "crm",
  async collect() {
    return {module: "crm", items: [{email: "user@example.com"}]}
  },
  async erase() {
    return {module: "crm", deleted: 1, complete: true}
  },
})

await kernel.classification.classify({
  module: "crm",
  resource: "customers",
  field: "email",
  level: "pii",
  purpose: "support",
  legalBasis: "consent",
})

const request = await kernel.dsr.open({
  type: "access",
  requesterId: "user-1",
  legalBasis: "consent",
})
await kernel.dsr.verifyIdentity({request: request.id, method: "email", verifiedBy: "dpo"})
const result = await kernel.dsr.process({request: request.id})

const report = await kernel.reports.generate({framework: "GDPR"})
const verification = await kernel.reports.verify(report.id)
```

## APIs principales

```ts
kernel.classification.classify({module, resource, field?, level, purpose, legalBasis})
kernel.classification.scan(tenantId?)
kernel.retention.declare({name, module?, legalBasis, durationDays, action})
kernel.retention.track({policy, resourceType, resourceId, occurredAt?})
kernel.retention.placeHold({resourceType, resourceId, reason, legalBasis, until?})
kernel.retention.scanDue()
kernel.dsr.open({type, requesterId, legalBasis, scope?})
kernel.dsr.verifyIdentity({request, method, verifiedBy})
kernel.dsr.process({request, format?})
kernel.policies.declare({name, rules})
kernel.policies.runControls({framework?})
kernel.evidence.record({kind, source, subjectType, subjectId, payload})
kernel.evidence.verify(id)
kernel.reports.generate({framework, from?, to?})
kernel.reports.verify(id)
kernel.residency.declareRule({region, allowedRegions, enforce})
kernel.residency.transfer({fromRegion, toRegion, purpose, legalBasis?})
kernel.scan({framework?})
kernel.health()
```

## Persistance, signature et hooks

- **Adaptateur** : `ComplianceAdapter` ORM-agnostique ; `MemoryComplianceAdapter` fourni. Générez le schéma SQL et le squelette d'adaptateur avec `raiton compliance generate`.
- **Preuves** : `EvidenceSigner` ; le signataire local Ed25519 est fourni pour les tests. En production, branchez un signataire KMS/HSM, idéalement via `@raiton/vault` (`setEvidenceSigner`).
- **Modules instrumentés** : `ComplianceModuleHooks` expose `classify`, `retain`, `collect`, `erase`, `object` et `evidence`. Le module ne fouille jamais une base arbitraire.
- **Hooks écosystème** : vault pour la signature et le crypto-shredding, workflow pour les tâches humaines, auth pour l'identité, notify pour les échéances, studio pour les tableaux de bord.

## Sécurité et invariants

- Aucune conformité déclarée sans preuve vérifiable : un contrôle non prouvé est un écart.
- Aucun secret dans les logs, erreurs, événements ou snapshots ; les contextes d'audit et les payloads de preuve sont nettoyés.
- Refus explicite en cas de capacité inconnue, dépendance manquante, adaptateur incomplet, identité non vérifiée, transfert sans base légale ou preuve altérée.
- Isolation multi-tenant : un accès croisé retourne le même refus, sans révéler l'existence de la ressource.
- Les preuves sont append-only ; une révocation conserve la preuve et son motif.

## Spécifications

| Code | Spécification | Priorité | Statut |
|---|---|---|---|
| 001 | Socle @raiton/compliance (spec locale) | P1 | Implémenté |
| 001-Q | Checklist de qualité (spec locale) | — | Validée |

## Documentation

- [Catalogue d'erreurs FR](./docs/errors.fr.md) · [EN](./docs/errors.md)
- [Sécurité FR](./docs/security.fr.md) · [EN](./docs/security.md)
- [Migration FR](./docs/migration.fr.md) · [EN](./docs/migration.md)
- [Guide agents](./AGENTS.md) · [llms.txt](./llms.txt)
- [Changelog](./CHANGELOG.md)
- [Exemple complet](./examples/basic.ts)
