# @raiton/compliance — Executable compliance

**English** | [Français](./README.fr.md)

> Data classification, retention, DSR, policies, evidence, reports, frameworks and data residency.

**Family**: Trust, Crypto & Compliance  
**Target framework**: Raiton `6.20.1-beta.42`

## Role

`@raiton/compliance` turns compliance policies into executable controls: data classification, retention, DSR requests, machine-readable policies, timestamped and signed evidence, auditor reports, GDPR/HIPAA/PCI-DSS/SOC2/ISO 27001/AI Act/PSD2 frameworks and data residency. It consumes `@raiton/auth`, `@raiton/vault`, `@raiton/workflow` and the hooks of other modules; it reimplements neither auth, nor crypto, nor queue, nor workflow.

## Capabilities

| Capability | Description | Depends on | Status |
|---|---|---|---|
| `data-classification` | PII, sensitive, secret and public classification, purpose, legal basis, masking and propagation. | foundation | Implemented |
| `retention` | Policies per domain, tenant, purpose and legal basis, holds, actions and evidence. | data-classification | Implemented |
| `dsr` | Access, erasure, portability and objection with verification, deadline and proof. | retention | Implemented |
| `policies` | Machine-readable rules, continuous controls and compliance tests. | data-classification | Implemented |
| `evidence` | Timestamped, signed, verifiable, revocable and exportable evidence. | policies | Implemented |
| `reports` | Reports per framework, period and scope, with controls, evidence and gaps. | evidence | Implemented |
| `frameworks` | Versioned GDPR, HIPAA, PCI-DSS, SOC2, ISO 27001, AI Act and PSD2/SEPA. | policies | Implemented |
| `data-residency` | Location, transfers, regions and restrictions per tenant and purpose. | data-classification | Implemented |

## Artifact Bridge

The Bolt is consumed through the Raiton **Artifact Bridge**, the default integration path. Its `package.json` declares:

```json
"raiton": { "artifacts": "./source/artifacts.ts" }
```

The bridge discovers and mounts `CompliancePlugin`, the CQRS handlers, events, HTTP contracts, `ComplianceMcpServer`, agent tools, Studio resources and job descriptors. Application code does not call `app.register(new CompliancePlugin())` or wire a surface manually. The programmatic plugin stays available through `@raiton/compliance/plugin` for integrations outside the bridge.

## Surfaces

- **REST**: routes generated from schema-first contracts (`COMPLIANCE_HTTP_CONTRACTS`).
- **GraphQL**: optional surface (`COMPLIANCE_GRAPHQL_FIELDS`) delegated to the same handlers.
- **MCP**: `compliance.scan`, `compliance.report`, `compliance.dsr`, `compliance.evidence`.
- **CLI**: `raiton compliance init`, `doctor`, `capabilities`, `scan`, `report`, `evidence`, `dsr`, `classify`, `retention`, `residency`, `generate`.
- **Studio**: resources generated from contracts (`COMPLIANCE_STUDIO_RESOURCES`).
- **Agents**: `COMPLIANCE_AGENT_TOOLS` tools with scopes, without coupling the core to an LLM.

## Quick start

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

## Main APIs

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

## Persistence, signing and hooks

- **Adapter**: ORM-agnostic `ComplianceAdapter`; a `MemoryComplianceAdapter` is provided. Generate the SQL schema and the adapter skeleton with `raiton compliance generate`.
- **Evidence**: `EvidenceSigner`; the local Ed25519 signer is provided for tests. In production, plug a KMS/HSM signer, ideally through `@raiton/vault` (`setEvidenceSigner`).
- **Instrumented modules**: `ComplianceModuleHooks` exposes `classify`, `retain`, `collect`, `erase`, `object` and `evidence`. The module never crawls an arbitrary database.
- **Ecosystem hooks**: vault for signing and crypto-shredding, workflow for human tasks, auth for identity, notify for deadlines, studio for dashboards.

## Security and invariants

- No declared compliance without verifiable evidence: an unproven control is a gap.
- No secret in logs, errors, events or snapshots; audit contexts and evidence payloads are scrubbed.
- Explicit refusal on unknown capability, missing dependency, incomplete adapter, unverified identity, transfer without legal basis or tampered evidence.
- Multi-tenant isolation: a cross-tenant access returns the same refusal, without revealing the resource's existence.
- Evidence is append-only; a revocation keeps the evidence and its reason.

## Specifications

| Code | Specification | Priority | Status |
|---|---|---|---|
| 001 | @raiton/compliance foundation (local spec) | P1 | Implemented |
| 001-Q | Quality checklist (local spec) | — | Validated |

## Documentation

- [Error catalogue FR](./docs/errors.fr.md) · [EN](./docs/errors.md)
- [Security FR](./docs/security.fr.md) · [EN](./docs/security.md)
- [Migration FR](./docs/migration.fr.md) · [EN](./docs/migration.md)
- [Agents guide](./AGENTS.md) · [llms.txt](./llms.txt)
- [Changelog](./CHANGELOG.md)
- [Full example](./examples/basic.ts)
