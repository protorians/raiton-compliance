# Migration guide — @raiton/compliance

**English** | [Français](./migration.fr.md)

**Current contract version**: `1.0.0`  
**Configuration version**: `1`

## Compatibility policy

- Any breaking change to an adapter contract, configuration, event, public route or control output is **major**.
- Adding optional fields, capabilities or handlers is **minor**.
- Message, documentation or non-contractual behaviour fixes are **patch**.
- A major version ships a migration guide and, when possible, a codemod.

## Migrating configuration

1. Read `configVersion` from `raiton-compliance.config.json`.
2. Compare it with `CONFIG_VERSION` exported by the module.
3. If versions differ, startup fails with `COMPLIANCE_CONTRACT_INCOMPATIBLE`: apply this guide before starting.
4. Validate with `raiton compliance doctor --json`.

## Migrating an adapter

The `ComplianceAdapter` contract is versioned with the package. For a major upgrade:

1. Regenerate the skeleton with `raiton compliance generate --orm <orm> --dialect <dialect>`.
2. Compare added or changed methods; existing evidence must never be rewritten.
3. Implement new methods while preserving tenant isolation and append-only evidence.
4. Run contract and non-regression tests.

## Migrating events

- Each `defineEvent` increments `version` on a breaking change.
- Keep consumers on the old version during the transition; publish both versions when needed.
- Payloads never contain secrets; do not reintroduce unnecessary personal data during a change.

## Migrating a framework

A versioned mapping may add, remove or change controls. A report generated with an older version remains verifiable: `reports.verify()` returns `changes` with added, removed and changed controls. Regenerate the report for the new version before an audit.

## Migrating routes and CLI

- Public routes are listed in `COMPLIANCE_HTTP_CONTRACTS`; commands are listed by `raiton compliance --help`.
- Removing a route is major; adding one is minor.
- Documented CLI exit codes remain stable: `0` success, `1` business refusal, `2` diagnostic or configuration error.
