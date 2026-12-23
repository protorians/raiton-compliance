# Changelog

All notable changes to `@raiton/compliance` are documented here.

## 0.0.3 — 2026-12-23

### Added

- Decorated mountable artifacts (controllers, CQRS handlers, GraphQL resolvers, MCP servers, schedulers and queue processors) with `@Hookable()` so host applications can observe them with `@HookFor` hooks, plus `tests/hookable.test.ts`.

### Changed

- Raised the Raiton target framework range to `6.23.2-beta.51` across the manifest, configuration and documentation.
- Aligned bilingual documentation with English as the default version.

## 0.0.2 — 2026-12-21

### Changed

- Raised the Raiton target framework range to `^6.22.0-beta.48` across the manifest, configuration and documentation.

## 0.0.1 — 2026-12-04

### Added

- Initialisation of the `@raiton/compliance` package and repository.
- Capability model with dependency resolution, presets and fail-closed validation.
- `ComplianceAdapter` persistence contract and `MemoryComplianceAdapter`.
- `ComplianceKernel` and `ComplianceRuntime` with all eight capabilities wired.
- Data classification: levels, purpose, legal basis, masking, asset inventory, propagation and scan.
- Executable retention: policies, tracking, legal holds, due scans, module hooks and evidence.
- DSR: access, erasure, portability and objection, identity verification, deadlines, JSON/CSV exports.
- Machine-readable policies and continuous controls with built-in handlers.
- Versioned framework mappings for GDPR, HIPAA, PCI-DSS, SOC2, ISO 27001, AI Act and PSD2.
- Signed evidence with digest verification, sanitization, revocation and export.
- Signed compliance reports with evidence verification, gaps and framework version diffs.
- Data residency rules, locations, transfers, legal basis and audit.
- Compliance scanner aggregating findings across every capability.
- Schema-first HTTP contracts, CQRS commands/queries and Raiton handlers.
- MCP server/tools with scopes and annotations; agent tools; Studio and GraphQL metadata.
- Canonical persistence model, SQL generator and ORM adapter skeleton.
- `raiton compliance` CLI: `init`, `doctor`, `capabilities`, `scan`, `report`, `evidence`, `dsr`, `classify`, `retention`, `residency`, `generate`.
- Raiton plugin, lifecycle events, health diagnostic, error catalogue and docs FR/EN.
- `AGENTS.md`, `llms.txt`, SpecKit scaffold, examples, tests and versioned contract snapshots.
- npm publish workflow (main/beta/alpha, dist-tags, provenance).
