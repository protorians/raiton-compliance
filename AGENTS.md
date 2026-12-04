# AGENTS.md — @raiton/compliance

## Mission

Maintain executable compliance for the Raiton framework: classification, retention, DSR, policies, evidence, reports, frameworks and data residency. The module orchestrates the host runtime and module hooks; it never reimplements auth, crypto, queues, workflow or an ORM.

## Invariants

1. **No compliance without evidence.** A control that is not backed by a verifiable proof is a gap, never a success. Generate evidence before declaring a pass.
2. **No secret in any surface.** Logs, events, errors, audit contexts, evidence payloads and contract snapshots must never contain a secret, a token or a clear-text secret. Sanitize on write.
3. **Fail closed.** Unknown capability, missing dependency, incomplete adapter, missing purpose or legal basis, unverified identity, transfer without a legal basis, invalid signature or tampered digest must throw a stable `ComplianceError`.
4. **Tenant isolation.** Never reveal whether a record exists in another tenant; return the same refusal.
5. **Evidence is append-only.** Never mutate the content of a stored proof. Revocation updates only the lifecycle fields and keeps the original digest and signature.
6. **Capabilities are explicit.** A disabled capability mounts no route, table, command, MCP tool or consumer. Services assert their capability before doing work.
7. **One handler per action.** REST, GraphQL, MCP, CLI and Studio delegate to the same CQRS handler and guards.
8. **Hooks own the data.** The core never scans arbitrary databases. Instrumented modules expose `classify`, `retain`, `collect`, `erase`, `object` and `evidence`.
9. **Signature is replaceable.** Local Ed25519 is for development and tests; production must provide an `EvidenceSigner` backed by `@raiton/vault`, a KMS or an HSM.

## Layout

| Path | Purpose |
|---|---|
| `source/types.ts` | Capabilities, domain model, adapter contract, hooks and configuration types. |
| `source/config.ts` | Defaults, presets, capability resolution, validation and config loading. |
| `source/kernel.ts` | `ComplianceKernel`, `ComplianceRuntime`, service wiring, health and events. |
| `source/services/` | Classification, retention, DSR, policies, evidence, frameworks, reports, residency, scanner, audit, hook registry. |
| `source/adapters/memory.ts` | Deterministic in-memory adapter. |
| `source/frameworks/catalog.ts` | Versioned built-in framework mappings and control handlers. |
| `source/cqrs/` | Schema-first commands/queries and Raiton handlers. |
| `source/http/` | REST/OpenAPI schema-first contracts. |
| `source/mcp/` | MCP server and tools with scopes and annotations. |
| `source/agents/` | Agent tools with scopes and structured schemas. |
| `source/studio/` | Studio resource metadata. |
| `source/graphql/` | Optional GraphQL field metadata. |
| `source/persistence/` | Canonical model, SQL and ORM adapter generator. |
| `source/plugin.ts` | Raiton plugin, adapter/signer injection, health export. |
| `source/commands/` + `source/bin/` | `raiton compliance ...` CLI. |
| `tests/` | Foundation, classification/retention, DSR, policies/evidence/reports, residency, scanner, CLI, exports and contract snapshot. |
| `specs/` | SpecKit programme. |

## Commands

```bash
bun install
bun run typecheck
bun test tests
bun source/bin/index.ts compliance doctor --json
bun source/bin/index.ts compliance scan --json
```

## Adding a capability

1. Read `specs/001-compliance-foundation/spec.md` and add the capability definition in `source/types.ts`.
2. Add the minimum contract to `ComplianceAdapter`; keep the core ORM-agnostic.
3. Implement the service, wire it in `ComplianceKernel`, add schema-first contracts, CQRS handlers and HTTP contracts.
4. Add the capability to `IMPLEMENTED_CAPABILITIES` only after tests cover the happy path and each failure mode.
5. Emit a typed event, write an audit entry and add a health check.
6. Update docs FR/EN, `llms.txt`, `CHANGELOG.md` and the contract snapshot.

## Testing

- Use `MemoryComplianceAdapter`, `TestClock` and `LocalEvidenceSigner`.
- Cover retention holds, missing hooks, DSR identity and incomplete erasure, evidence tampering and revocation, report refusal, residency denial and tenant isolation.
- Never assert on a real KMS, a real secret or a real personal record.
- Run `bun test tests` and `bun run typecheck` before declaring a change complete.
