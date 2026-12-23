# Security — @raiton/compliance

**English** | [Français](./security.fr.md)

## Threat model

The module handles compliance metadata, evidence and DSR exports. It does not hold production cryptographic keys and does not replace a KMS, an HSM or `@raiton/vault`.

| Threat | Control |
|---|---|
| Secret leak in a log or proof | Recursive sanitization of audit contexts and evidence payloads |
| Evidence tampering | Canonical SHA-256 digest + verified Ed25519 signature |
| Compromised signing key | Evidence revocation, refused report, new proof required |
| Cross-tenant access | Systematic filtering and identical refusal without revealing existence |
| Silent deletion under legal obligation | Active hold, proven extension, never an implicit deletion |
| Transfer without legal basis | Explicit refusal, attempt stored with a proof |
| Missing module hook | `incomplete`/`skipped` status, visible gap, never a simulated success |
| Incomplete adapter | Startup refusal with missing capabilities named |

## Evidence signing

- `LocalEvidenceSigner` is for development and tests only.
- In production, provide a KMS/HSM `EvidenceSigner` through `setEvidenceSigner()` or the plugin.
- The public key is stored with local signatures so another process can verify them; a production key must never be exposed.
- Stored evidence is append-only: only revocation may change its status.

## Personal data

- DSR exports contain the requested data: store them in an encrypted adapter and delete them according to the retention policy.
- Public events contain no unnecessary PII.
- Evidence references identifiers and digests, not secret values.

## Defence in depth

- Mandatory HTTP guards and MCP scopes; an MCP tool never bypasses HTTP authorization.
- MCP server rate limiting configured.
- Tenant isolation resolved server-side.
- Configuration validation and diagnostic before production.
- Multi-tenant security, CLI non-regression and contract tests.
