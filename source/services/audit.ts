import {randomUUID} from "node:crypto"
import type {
  ComplianceAdapter,
  ComplianceAuditAction,
  ComplianceAuditEntry,
  ComplianceAuditFilter,
  ComplianceErrorOutcome,
  ComplianceEventContext,
} from "../types.ts"
import {COMPLIANCE_ERRORS, ComplianceError} from "../errors.ts"

export interface AuditRecordInput {
  action: ComplianceAuditAction
  outcome: ComplianceErrorOutcome
  resourceType: string
  resourceId: string
  context?: Record<string, unknown>
  actor?: ComplianceEventContext
}

export class ComplianceAuditService {
  constructor(
    private readonly adapter: ComplianceAdapter,
    private readonly now: () => number = () => Date.now(),
  ) {}

  async record(input: AuditRecordInput): Promise<ComplianceAuditEntry> {
    const entry: ComplianceAuditEntry = {
      id: randomUUID(),
      action: input.action,
      outcome: input.outcome,
      resourceType: input.resourceType,
      resourceId: input.resourceId,
      tenantId: input.actor?.tenantId,
      actorId: input.actor?.actorId,
      correlationId: input.actor?.correlationId,
      context: sanitizeContext(input.context),
      occurredAt: new Date(this.now()).toISOString(),
    }
    await this.adapter.appendAudit(entry)
    return entry
  }

  async list(filter: ComplianceAuditFilter = {}): Promise<ComplianceAuditEntry[]> {
    return this.adapter.listAudit(filter)
  }

  async requireEnabled(): Promise<void> {
    // Audit is mandatory for the module: it is the substrate of every proof.
    if (!this.adapter) {
      throw new ComplianceError(COMPLIANCE_ERRORS.ADAPTER_MISSING)
    }
  }
}

const SECRET_KEY = /(secret|password|passwd|token|authorization|api[-_]?key|private[-_]?key|credential)/i

/** Remove obvious secret material from an audit context. */
export function sanitizeContext(value: unknown, depth = 0): Record<string, unknown> | undefined {
  if (value === null || value === undefined) return undefined
  if (depth > 4) return {truncated: true}
  if (Array.isArray(value)) {
    return {items: value.slice(0, 100).map(item => sanitizeValue(item, depth + 1))} as Record<string, unknown>
  }
  if (typeof value !== "object") return {value: sanitizeValue(value, depth + 1)} as Record<string, unknown>
  const result: Record<string, unknown> = {}
  for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
    if (SECRET_KEY.test(key)) {
      result[key] = "[REDACTED]"
    } else {
      result[key] = sanitizeValue(item, depth + 1)
    }
  }
  return result
}

function sanitizeValue(value: unknown, depth: number): unknown {
  if (value === null || value === undefined) return value
  if (typeof value === "string") return value.length > 500 ? `${value.slice(0, 500)}…` : value
  if (typeof value !== "object") return value
  if (depth > 4) return "[TRUNCATED]"
  if (Array.isArray(value)) return value.slice(0, 100).map(item => sanitizeValue(item, depth + 1))
  const result: Record<string, unknown> = {}
  for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
    result[key] = SECRET_KEY.test(key) ? "[REDACTED]" : sanitizeValue(item, depth + 1)
  }
  return result
}
