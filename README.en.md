# @raiton/compliance — Executable compliance

> Data classification, retention, DSR, policies, evidence, reports, frameworks and data residency.

**Family**: Trust, Crypto & Compliance  
**Wave**: Wave 2 — Trust  
**Priority**: P1  
**Status**: initialized — foundation `001` implemented  
**Target framework**: Raiton `6.20.0-beta.41`

## Role

`@raiton/compliance` turns compliance policies into executable controls: data classification, retention, data-subject requests, machine-readable policies, timestamped and signed evidence, auditor reports, versioned frameworks and data residency. It orchestrates Raiton building blocks and module hooks; it never reimplements auth, crypto, queues or workflow.

## Capabilities

| Capability | Description | Depends on |
|---|---|---|
| `data-classification` | Public, internal, PII, sensitive and secret levels, purpose, legal basis, masking and propagation. | foundation |
| `retention` | Policies per domain, tenant, purpose and legal basis, holds and execution proofs. | data-classification |
| `dsr` | Access, erasure, portability and objection with identity verification and deadlines. | retention |
| `policies` | Machine-readable rules and continuous controls. | data-classification |
| `evidence` | Signed, verifiable, revocable and exportable proofs. | policies |
| `reports` | Reports per framework, period and scope. | evidence |
| `frameworks` | GDPR, HIPAA, PCI-DSS, SOC2, ISO 27001, AI Act, PSD2. | policies |
| `data-residency` | Regions, transfers and per-tenant restrictions. | data-classification |

## Quick start

```bash
bun install
bun run typecheck
bun test tests
bun source/bin/index.ts compliance init --preset local
bun source/bin/index.ts compliance doctor --json
```

```ts
import {ComplianceRuntime, MemoryComplianceAdapter, createComplianceKernel} from "@raiton/compliance"

const kernel = createComplianceKernel({}, {adapter: new MemoryComplianceAdapter()})
ComplianceRuntime.use(kernel)

const report = await kernel.reports.generate({framework: "SOC2"})
console.log(report.status, await kernel.reports.verify(report.id))
```

## Surfaces

- REST/OpenAPI from schema-first contracts.
- Optional GraphQL delegated to the same handlers.
- MCP: `compliance.scan`, `compliance.report`, `compliance.dsr`, `compliance.evidence`.
- CLI: `init`, `doctor`, `capabilities`, `scan`, `report`, `evidence`, `dsr`, `classify`, `retention`, `residency`, `generate`.
- Studio and agent tools generated from public contracts.

## Guarantees

- A control without verifiable evidence is a gap, never a success.
- No secret in logs, errors, events, audits or evidence payloads.
- Explicit refusal: unknown capability, missing dependency, incomplete adapter, unverified identity, transfer without legal basis, tampered evidence.
- Multi-tenant isolation without revealing existence.
- Evidence is append-only; revocation is retained.

See [README.md](./README.md) for the full API, [AGENTS.md](./AGENTS.md) for invariants, [docs/errors.md](./docs/errors.md) for the error catalogue, [docs/security.md](./docs/security.md) for the threat model and [docs/migration.md](./docs/migration.md) for the compatibility policy.
