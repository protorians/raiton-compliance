# Error catalogue — @raiton/compliance

**English** | [Français](./errors.fr.md)

Every public error carries a stable code, a coherent HTTP status and a documented remediation. A refusal never reveals the existence of a resource or a tenant.

| Code | Status | Message |
|---|---|---|
| `COMPLIANCE_CONFIG_INVALID` | 500 | The compliance configuration is invalid. |
| `COMPLIANCE_CONTRACT_INCOMPATIBLE` | 500 | The module contract is incompatible with this runtime version. |
| `COMPLIANCE_CAPABILITY_UNKNOWN` | 500 | The requested capability is unknown. |
| `COMPLIANCE_CAPABILITY_DEPENDENCY` | 500 | A capability dependency is missing. |
| `COMPLIANCE_CAPABILITY_NOT_IMPLEMENTED` | 501 | This capability is not implemented yet. |
| `COMPLIANCE_CAPABILITY_DISABLED` | 403 | This capability is disabled. |
| `COMPLIANCE_SECRET_MISSING` | 500 | A required secret is missing from the environment. |
| `COMPLIANCE_ADAPTER_MISSING` | 500 | No persistence adapter is configured. |
| `COMPLIANCE_ADAPTER_INCOMPLETE` | 500 | The persistence adapter is incomplete. |
| `COMPLIANCE_TENANT_REQUIRED` | 403 | A tenant is required. |
| `COMPLIANCE_TENANT_FORBIDDEN` | 403 | Access denied. |
| `COMPLIANCE_PERMISSION_DENIED` | 403 | Permission denied. |
| `COMPLIANCE_CLASSIFICATION_NOT_FOUND` | 404 | Classification not found. |
| `COMPLIANCE_CLASSIFICATION_INVALID` | 422 | The classification is invalid. |
| `COMPLIANCE_RETENTION_POLICY_NOT_FOUND` | 404 | Retention policy not found. |
| `COMPLIANCE_RETENTION_EXECUTION_NOT_FOUND` | 404 | Retention deadline not found. |
| `COMPLIANCE_RETENTION_HOLD_ACTIVE` | 409 | A legal hold is active. |
| `COMPLIANCE_RETENTION_DURATION_INVALID` | 422 | The retention duration is invalid. |
| `COMPLIANCE_DSR_NOT_FOUND` | 404 | DSR request not found. |
| `COMPLIANCE_DSR_TYPE_INVALID` | 422 | The DSR request type is invalid. |
| `COMPLIANCE_DSR_IDENTITY_REQUIRED` | 403 | The requester identity must be verified. |
| `COMPLIANCE_DSR_ALREADY_COMPLETED` | 409 | This DSR request is already closed. |
| `COMPLIANCE_DSR_INCOMPLETE` | 409 | The DSR request is incomplete: a module does not expose the required hook. |
| `COMPLIANCE_DSR_OVERDUE` | 409 | This DSR request is overdue. |
| `COMPLIANCE_DSR_EXPORT_NOT_FOUND` | 404 | DSR export not found. |
| `COMPLIANCE_POLICY_NOT_FOUND` | 404 | Policy not found. |
| `COMPLIANCE_POLICY_INVALID` | 422 | The policy is invalid. |
| `COMPLIANCE_CONTROL_NOT_FOUND` | 404 | Control not found. |
| `COMPLIANCE_CONTROL_FAILED` | 409 | A compliance control failed. |
| `COMPLIANCE_EVIDENCE_NOT_FOUND` | 404 | Evidence not found. |
| `COMPLIANCE_EVIDENCE_INVALID` | 422 | The evidence is invalid: its integrity or signature cannot be verified. |
| `COMPLIANCE_EVIDENCE_REVOKED` | 410 | This evidence has been revoked. |
| `COMPLIANCE_EVIDENCE_SIGNING_FAILED` | 500 | Evidence signing failed. |
| `COMPLIANCE_REPORT_NOT_FOUND` | 404 | Report not found. |
| `COMPLIANCE_REPORT_INVALID` | 422 | The report is invalid or has been tampered with. |
| `COMPLIANCE_REPORT_REFUSED` | 409 | The report is refused because evidence is missing or invalid. |
| `COMPLIANCE_FRAMEWORK_NOT_FOUND` | 404 | Framework not found. |
| `COMPLIANCE_FRAMEWORK_DISABLED` | 403 | This framework is disabled. |
| `COMPLIANCE_FRAMEWORK_VERSION_MISMATCH` | 409 | The framework version does not match the requested mapping. |
| `COMPLIANCE_RESIDENCY_RULE_NOT_FOUND` | 404 | Residency rule not found. |
| `COMPLIANCE_RESIDENCY_TRANSFER_DENIED` | 403 | The data transfer is forbidden by the residency policy. |
| `COMPLIANCE_RESIDENCY_BASIS_REQUIRED` | 422 | A legal basis is required for this transfer. |
| `COMPLIANCE_RESIDENCY_LOCATION_NOT_FOUND` | 404 | Data location not found. |
| `COMPLIANCE_BUDGET_EXCEEDED` | 429 | The quota or budget is exceeded. |

## COMPLIANCE_CONFIG_INVALID

Missing configuration, out-of-range value, unknown capability, unresolved dependency or incomplete adapter. Fix `raiton-compliance.config.json`, then run `raiton compliance doctor --json`.

## COMPLIANCE_CAPABILITY_DISABLED

The capability is declared but disabled. No route, table, command, MCP tool or consumer is mounted. Enable it explicitly or remove the call.

## COMPLIANCE_CLASSIFICATION_INVALID

Unknown level, missing purpose, missing legal basis or out-of-range duration. Declare a verifiable purpose and legal basis; the module never runs in permissive mode.

## COMPLIANCE_RETENTION_HOLD_ACTIVE

A legal or litigation hold is active. The deadline is extended with the legal basis and a `retention.extended` proof; it is never silently deleted.

## COMPLIANCE_DSR_IDENTITY_REQUIRED

The request exists but the requester identity is not verified. Call `verifyIdentity` with a method and an actor before any access, export or erasure.

## COMPLIANCE_DSR_INCOMPLETE

An instrumented module does not expose the required `collect`, `erase` or `object` hook. The request is marked incomplete, never completed. Add the hook and rerun processing, or reject the request with a reason.

## COMPLIANCE_DSR_OVERDUE

The DSR deadline is exceeded. The diagnostic and scan name the request, deadline and assignee. Assign an owner and process the request.

## COMPLIANCE_EVIDENCE_INVALID

The digest or signature no longer matches the content. The proof is refused and any report referencing it is refused. Check the signing key; never edit stored evidence.

## COMPLIANCE_EVIDENCE_REVOKED

The proof was revoked (compromised key, control mistake). It remains readable with its reason and original digest, but is no longer valid.

## COMPLIANCE_REPORT_REFUSED

Evidence is missing or invalid for the period and scope. The report is marked `refused` with its gaps; fix the controls and regenerate it.

## COMPLIANCE_RESIDENCY_TRANSFER_DENIED

The target region is denied or not allowed by the residency rule. The transfer is stored with `approved: false` and a proof, then blocked.

## COMPLIANCE_RESIDENCY_BASIS_REQUIRED

The target region is outside the allowed perimeter and no legal basis is provided. Set `legalBasis` or declare a transfer basis in the rule.
