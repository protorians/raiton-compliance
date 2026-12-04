import {randomUUID} from "node:crypto"
import type {
  ComplianceAdapter,
  ComplianceConfig,
  ComplianceEventContext,
  ComplianceFinding,
  DeclareRetentionPolicyInput,
  PlaceRetentionHoldInput,
  RetentionExecution,
  RetentionExecutionFilter,
  RetentionHold,
  RetentionHoldFilter,
  RetentionPolicy,
  RetentionPolicyFilter,
  RetentionScanResult,
  TrackRetentionInput,
} from "../types.ts"
import {COMPLIANCE_ERRORS, ComplianceError} from "../errors.ts"
import {ComplianceAuditService} from "./audit.ts"
import {EvidenceService} from "./evidence.ts"
import {ComplianceHookRegistry} from "./hooks.ts"

const ACTIONS = ["delete", "anonymize", "archive"] as const
const TRIGGERS = ["created", "updated", "last-access", "fixed-date"] as const

export interface RetentionServiceOptions {
  audit: ComplianceAuditService
  hooks: ComplianceHookRegistry
  evidence: EvidenceService
  now?: () => number
  emit?: (name: string, payload: Record<string, unknown>, context?: ComplianceEventContext) => Promise<void>
}

export class RetentionService {
  private readonly now: () => number
  private readonly emit: NonNullable<RetentionServiceOptions["emit"]>

  constructor(
    private readonly adapter: ComplianceAdapter,
    private readonly config: ComplianceConfig,
    private readonly options: RetentionServiceOptions,
  ) {
    this.now = options.now ?? (() => Date.now())
    this.emit = options.emit ?? (async () => {})
  }

  async declare(input: DeclareRetentionPolicyInput): Promise<RetentionPolicy> {
    this.assertCapability("retention")
    if (!input.name?.trim()) {
      throw new ComplianceError(COMPLIANCE_ERRORS.POLICY_INVALID, {field: "name"})
    }
    if (!input.legalBasis?.trim()) {
      throw new ComplianceError(COMPLIANCE_ERRORS.CONFIG_INVALID, {
        field: "legalBasis",
        hint: "Déclarez la base légale de la rétention.",
      })
    }
    this.assertDuration(input.durationDays)
    const action = input.action ?? this.config.retention.defaultAction
    if (!ACTIONS.includes(action)) {
      throw new ComplianceError(COMPLIANCE_ERRORS.POLICY_INVALID, {field: "action", value: action})
    }
    const trigger = input.trigger ?? "created"
    if (!TRIGGERS.includes(trigger)) {
      throw new ComplianceError(COMPLIANCE_ERRORS.POLICY_INVALID, {field: "trigger", value: trigger})
    }
    const timestamp = new Date(this.now()).toISOString()
    const policy: RetentionPolicy = {
      id: randomUUID(),
      tenantId: input.tenantId ?? input.actor?.tenantId,
      name: input.name.trim(),
      module: input.module,
      resource: input.resource,
      field: input.field,
      purpose: input.purpose,
      legalBasis: input.legalBasis.trim(),
      durationDays: input.durationDays,
      trigger,
      action,
      exceptions: input.exceptions,
      enabled: input.enabled ?? true,
      metadata: input.metadata,
      createdAt: timestamp,
      updatedAt: timestamp,
    }
    await this.adapter.createRetentionPolicy(policy)
    await this.options.audit.record({
      action: "retention.declare",
      outcome: "success",
      resourceType: "retention-policy",
      resourceId: policy.id,
      actor: input.actor,
      context: {name: policy.name, durationDays: policy.durationDays, action: policy.action},
    })
    await this.emit("ComplianceRetentionDeclared", {
      policyId: policy.id,
      name: policy.name,
      durationDays: policy.durationDays,
      action: policy.action,
    }, input.actor)
    return policy
  }

  async get(id: string, tenantId?: string): Promise<RetentionPolicy> {
    this.assertCapability("retention")
    const policy = await this.adapter.getRetentionPolicy(id)
    if (!policy) throw new ComplianceError(COMPLIANCE_ERRORS.RETENTION_POLICY_NOT_FOUND, {policyId: id})
    this.assertTenant(policy.tenantId, tenantId)
    return policy
  }

  async list(filter: RetentionPolicyFilter = {}): Promise<RetentionPolicy[]> {
    this.assertCapability("retention")
    return this.adapter.listRetentionPolicies(filter)
  }

  async track(input: TrackRetentionInput): Promise<RetentionExecution> {
    this.assertCapability("retention")
    const policy = await this.resolvePolicy(input.policy, input.tenantId)
    if (!policy.enabled) {
      throw new ComplianceError(COMPLIANCE_ERRORS.POLICY_INVALID, {field: "enabled", policyId: policy.id})
    }
    if (!input.resourceType?.trim() || !input.resourceId?.trim()) {
      throw new ComplianceError(COMPLIANCE_ERRORS.POLICY_INVALID, {field: "resourceType/resourceId"})
    }
    const occurredAt = input.occurredAt ?? new Date(this.now()).toISOString()
    const occurred = Date.parse(occurredAt)
    if (!Number.isFinite(occurred)) {
      throw new ComplianceError(COMPLIANCE_ERRORS.POLICY_INVALID, {field: "occurredAt", value: occurredAt})
    }
    const dueAt = new Date(occurred + policy.durationDays * 86_400_000).toISOString()
    const timestamp = new Date(this.now()).toISOString()
    const execution: RetentionExecution = {
      id: randomUUID(),
      tenantId: input.tenantId ?? policy.tenantId ?? input.actor?.tenantId,
      policyId: policy.id,
      module: policy.module,
      resourceType: input.resourceType,
      resourceId: input.resourceId,
      dueAt,
      action: policy.action,
      status: "pending",
      metadata: input.metadata,
      createdAt: timestamp,
      updatedAt: timestamp,
    }
    await this.adapter.createRetentionExecution(execution)
    await this.options.audit.record({
      action: "retention.track",
      outcome: "success",
      resourceType: "retention-execution",
      resourceId: execution.id,
      actor: input.actor,
      context: {policyId: policy.id, dueAt, resourceType: execution.resourceType},
    })
    await this.emit("ComplianceRetentionTracked", {
      executionId: execution.id,
      policyId: policy.id,
      resourceType: execution.resourceType,
      resourceId: execution.resourceId,
      dueAt,
      action: execution.action,
    }, input.actor ?? {tenantId: execution.tenantId})
    return execution
  }

  async placeHold(input: PlaceRetentionHoldInput): Promise<RetentionHold> {
    this.assertCapability("retention")
    if (!input.reason?.trim() || !input.legalBasis?.trim() || !input.resourceType?.trim()) {
      throw new ComplianceError(COMPLIANCE_ERRORS.POLICY_INVALID, {field: "reason/legalBasis/resourceType"})
    }
    if (input.until && !Number.isFinite(Date.parse(input.until))) {
      throw new ComplianceError(COMPLIANCE_ERRORS.POLICY_INVALID, {field: "until", value: input.until})
    }
    const timestamp = new Date(this.now()).toISOString()
    const hold: RetentionHold = {
      id: randomUUID(),
      tenantId: input.tenantId ?? input.actor?.tenantId,
      policyId: input.policyId,
      resourceType: input.resourceType,
      resourceId: input.resourceId,
      reason: input.reason.trim(),
      legalBasis: input.legalBasis.trim(),
      until: input.until,
      active: true,
      createdAt: timestamp,
      metadata: input.metadata,
    }
    await this.adapter.createRetentionHold(hold)
    await this.options.audit.record({
      action: "retention.hold",
      outcome: "success",
      resourceType: "retention-hold",
      resourceId: hold.id,
      actor: input.actor,
      context: {reason: hold.reason, resourceType: hold.resourceType},
    })
    await this.emit("ComplianceRetentionHoldPlaced", {
      holdId: hold.id,
      resourceType: hold.resourceType,
      resourceId: hold.resourceId,
      reason: hold.reason,
    }, input.actor ?? {tenantId: hold.tenantId})
    return hold
  }

  async releaseHold(id: string, tenantId?: string, actor?: ComplianceEventContext): Promise<RetentionHold> {
    this.assertCapability("retention")
    const hold = await this.adapter.getRetentionHold(id)
    if (!hold) throw new ComplianceError(COMPLIANCE_ERRORS.RETENTION_EXECUTION_NOT_FOUND, {holdId: id})
    this.assertTenant(hold.tenantId, tenantId)
    if (!hold.active) return hold
    hold.active = false
    hold.releasedAt = new Date(this.now()).toISOString()
    await this.adapter.updateRetentionHold(hold)
    await this.options.audit.record({
      action: "retention.release",
      outcome: "success",
      resourceType: "retention-hold",
      resourceId: hold.id,
      actor: actor ?? {tenantId: hold.tenantId},
    })
    return hold
  }

  async holds(filter: RetentionHoldFilter = {}): Promise<RetentionHold[]> {
    this.assertCapability("retention")
    return this.adapter.listRetentionHolds(filter)
  }

  async executions(filter: RetentionExecutionFilter = {}): Promise<RetentionExecution[]> {
    this.assertCapability("retention")
    return this.adapter.listRetentionExecutions(filter)
  }

  async getExecution(id: string, tenantId?: string): Promise<RetentionExecution> {
    const execution = await this.adapter.getRetentionExecution(id)
    if (!execution) {
      throw new ComplianceError(COMPLIANCE_ERRORS.RETENTION_EXECUTION_NOT_FOUND, {executionId: id})
    }
    this.assertTenant(execution.tenantId, tenantId)
    return execution
  }

  async due(now = this.now()): Promise<RetentionExecution[]> {
    this.assertCapability("retention")
    return this.adapter.listRetentionExecutions({
      status: "pending",
      dueBefore: new Date(now).toISOString(),
    })
  }

  async execute(executionId: string, tenantId?: string, actor?: ComplianceEventContext): Promise<RetentionExecution> {
    const execution = await this.getExecution(executionId, tenantId)
    return this.executeRecord(execution, this.now(), actor)
  }

  async scanDue(now = this.now()): Promise<RetentionScanResult> {
    this.assertCapability("retention")
    const due = await this.due(now)
    const executions: RetentionExecution[] = []
    const findings: ComplianceFinding[] = []
    let executed = 0
    let extended = 0
    let skipped = 0
    let failed = 0
    for (const execution of due) {
      const result = await this.executeRecord(execution, now)
      executions.push(result)
      if (result.status === "executed") executed += 1
      else if (result.status === "extended") extended += 1
      else if (result.status === "failed") failed += 1
      else skipped += 1
      if (result.status === "skipped" || result.status === "failed") {
        findings.push({
          id: `retention-${result.status}:${result.id}`,
          code: result.status === "failed" ? "COMPLIANCE_RETENTION_FAILED" : "COMPLIANCE_RETENTION_SKIPPED",
          severity: result.status === "failed" ? "high" : "medium",
          message: result.message ?? `Exécution de rétention ${result.status} pour ${result.resourceType}.${result.resourceId}.`,
          subjectType: "retention-execution",
          subjectId: result.id,
          tenantId: result.tenantId,
          remediation: result.status === "failed"
            ? "Corrigez le hook du module ou l'adaptateur, puis relancez la rétention."
            : "Fournissez un hook de rétention au module propriétaire.",
        })
      }
    }
    return {due: due.length, executed, extended, skipped, failed, executions, findings}
  }

  private async executeRecord(
    execution: RetentionExecution,
    now: number,
    actor?: ComplianceEventContext,
  ): Promise<RetentionExecution> {
    if (execution.status === "executed") return execution
    const policy = await this.adapter.getRetentionPolicy(execution.policyId)
    if (!policy) {
      execution.status = "failed"
      execution.message = "Politique de rétention introuvable."
      execution.updatedAt = new Date(now).toISOString()
      await this.adapter.updateRetentionExecution(execution)
      return execution
    }
    const hold = await this.activeHold(execution)
    if (hold) {
      const extendedDue = hold.until ?? new Date(now + this.config.retention.graceDays * 86_400_000).toISOString()
      execution.status = "extended"
      execution.dueAt = extendedDue
      execution.message = `Conservation prolongée : ${hold.reason}`
      execution.updatedAt = new Date(now).toISOString()
      const evidence = await this.options.evidence.record({
        kind: "retention",
        source: "retention.service",
        subjectType: "retention-execution",
        subjectId: execution.id,
        tenantId: execution.tenantId,
        actor,
        payload: {
          outcome: "extended",
          policyId: policy.id,
          holdId: hold.id,
          legalBasis: hold.legalBasis,
          reason: hold.reason,
          dueAt: extendedDue,
        },
      })
      execution.evidenceId = evidence.id
      await this.adapter.updateRetentionExecution(execution)
      await this.options.audit.record({
        action: "retention.extend",
        outcome: "success",
        resourceType: "retention-execution",
        resourceId: execution.id,
        actor: actor ?? {tenantId: execution.tenantId},
        context: {holdId: hold.id, dueAt: extendedDue, legalBasis: hold.legalBasis},
      })
      await this.emit("ComplianceRetentionExtended", {
        executionId: execution.id,
        policyId: policy.id,
        holdId: hold.id,
        dueAt: extendedDue,
        legalBasis: hold.legalBasis,
      }, actor ?? {tenantId: execution.tenantId})
      return execution
    }

    const hook = await this.options.hooks.retain(
      {execution, policy, tenantId: execution.tenantId, actorId: actor?.actorId, correlationId: actor?.correlationId},
      policy.module ?? execution.module,
    )
    const timestamp = new Date(now).toISOString()
    let affected: number | undefined
    if (!hook) {
      execution.status = "skipped"
      execution.message = `Aucun hook de rétention disponible pour ${policy.module ?? execution.resourceType}.`
    } else if (!hook.result.handled) {
      execution.status = "skipped"
      execution.hook = hook.module
      execution.message = hook.result.message ?? "Le hook a refusé de traiter l'échéance."
      affected = hook.result.affected
    } else if (hook.result.exception) {
      execution.status = "extended"
      execution.hook = hook.module
      execution.message = hook.result.exception
      affected = hook.result.affected
      execution.dueAt = new Date(now + this.config.retention.graceDays * 86_400_000).toISOString()
    } else {
      execution.status = "executed"
      execution.hook = hook.module
      execution.message = hook.result.message
      affected = hook.result.affected
    }
    execution.affected = affected
    execution.executedAt = timestamp
    execution.updatedAt = timestamp
    const evidence = await this.options.evidence.record({
      kind: "retention",
      source: "retention.service",
      subjectType: "retention-execution",
      subjectId: execution.id,
      tenantId: execution.tenantId,
      actor,
      payload: {
        outcome: execution.status,
        action: execution.action,
        policyId: policy.id,
        resourceType: execution.resourceType,
        resourceId: execution.resourceId,
        hook: execution.hook,
        affected,
        message: execution.message,
      },
    })
    execution.evidenceId = evidence.id
    await this.adapter.updateRetentionExecution(execution)
    await this.options.audit.record({
      action: "retention.execute",
      outcome: "success",
      resourceType: "retention-execution",
      resourceId: execution.id,
      actor: actor ?? {tenantId: execution.tenantId},
      context: {status: execution.status, action: execution.action, hook: execution.hook, affected},
    })
    await this.emit("ComplianceRetentionExecuted", {
      executionId: execution.id,
      policyId: policy.id,
      resourceType: execution.resourceType,
      resourceId: execution.resourceId,
      action: execution.action,
      status: execution.status,
      affected,
      evidenceId: evidence.id,
    }, actor ?? {tenantId: execution.tenantId})
    return execution
  }

  private async activeHold(execution: RetentionExecution): Promise<RetentionHold | null> {
    const holds = await this.adapter.listRetentionHolds({
      active: true,
      resourceType: execution.resourceType,
      tenantId: execution.tenantId,
    })
    return holds.find(hold => {
      if (hold.policyId && hold.policyId !== execution.policyId) return false
      if (hold.resourceId && hold.resourceId !== execution.resourceId) return false
      if (hold.until && Date.parse(hold.until) <= this.now()) return false
      return true
    }) ?? null
  }

  private async resolvePolicy(reference: string, tenantId?: string): Promise<RetentionPolicy> {
    const byId = await this.adapter.getRetentionPolicy(reference)
    if (byId) {
      this.assertTenant(byId.tenantId, tenantId)
      return byId
    }
    const policies = await this.adapter.listRetentionPolicies(tenantId ? {tenantId} : {})
    const byName = policies.find(policy => policy.name === reference)
    if (!byName) throw new ComplianceError(COMPLIANCE_ERRORS.RETENTION_POLICY_NOT_FOUND, {policy: reference})
    return byName
  }

  private assertCapability(capability: "retention"): void {
    if (!this.config.capabilities.includes(capability)) {
      throw new ComplianceError(COMPLIANCE_ERRORS.CAPABILITY_DISABLED, {capability})
    }
  }

  private assertTenant(resourceTenant: string | undefined, requested?: string): void {
    if (resourceTenant !== undefined && requested !== undefined && resourceTenant !== requested) {
      throw new ComplianceError(COMPLIANCE_ERRORS.TENANT_FORBIDDEN, {resource: "retention"})
    }
  }

  private assertDuration(days: number): void {
    if (!Number.isFinite(days) || days < 1 || days > this.config.retention.maxDurationDays) {
      throw new ComplianceError(COMPLIANCE_ERRORS.RETENTION_DURATION_INVALID, {
        value: days,
        min: 1,
        max: this.config.retention.maxDurationDays,
      })
    }
  }
}
