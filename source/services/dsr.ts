import {randomUUID} from "node:crypto"
import type {
  ComplianceAdapter,
  ComplianceConfig,
  ComplianceEventContext,
  DsrExport,
  DsrExportFilter,
  DsrFilter,
  DsrProcessResult,
  DsrRequest,
  DsrScope,
  DsrType,
  OpenDsrInput,
  ProcessDsrInput,
  RejectDsrInput,
  VerifyDsrIdentityInput,
} from "../types.ts"
import {COMPLIANCE_ERRORS, ComplianceError} from "../errors.ts"
import {ComplianceAuditService} from "./audit.ts"
import {EvidenceService, sha256} from "./evidence.ts"
import {ComplianceHookRegistry} from "./hooks.ts"

const TYPES: DsrType[] = ["access", "erasure", "portability", "objection"]

export interface DsrServiceOptions {
  audit: ComplianceAuditService
  hooks: ComplianceHookRegistry
  evidence: EvidenceService
  now?: () => number
  emit?: (name: string, payload: Record<string, unknown>, context?: ComplianceEventContext) => Promise<void>
}

export class DsrService {
  private readonly now: () => number
  private readonly emit: NonNullable<DsrServiceOptions["emit"]>

  constructor(
    private readonly adapter: ComplianceAdapter,
    private readonly config: ComplianceConfig,
    private readonly options: DsrServiceOptions,
  ) {
    this.now = options.now ?? (() => Date.now())
    this.emit = options.emit ?? (async () => {})
  }

  async open(input: OpenDsrInput): Promise<DsrRequest> {
    this.assertCapability("dsr")
    if (!TYPES.includes(input.type)) {
      throw new ComplianceError(COMPLIANCE_ERRORS.DSR_TYPE_INVALID, {type: input.type, allowed: TYPES})
    }
    if (!input.requesterId?.trim()) {
      throw new ComplianceError(COMPLIANCE_ERRORS.CONFIG_INVALID, {field: "requesterId"})
    }
    if (!input.legalBasis?.trim()) {
      throw new ComplianceError(COMPLIANCE_ERRORS.CONFIG_INVALID, {field: "legalBasis"})
    }
    const timestamp = new Date(this.now()).toISOString()
    const dueAt = input.dueAt ?? new Date(this.now() + this.config.dsr.dueDays * 86_400_000).toISOString()
    if (!Number.isFinite(Date.parse(dueAt))) {
      throw new ComplianceError(COMPLIANCE_ERRORS.DSR_TYPE_INVALID, {field: "dueAt", value: dueAt})
    }
    const request: DsrRequest = {
      id: randomUUID(),
      tenantId: input.tenantId ?? input.actor?.tenantId,
      type: input.type,
      requesterId: input.requesterId.trim(),
      requesterType: input.requesterType ?? "data-subject",
      requesterEmail: input.requesterEmail,
      assigneeId: input.assigneeId,
      scope: input.scope ?? {},
      legalBasis: input.legalBasis.trim(),
      status: this.config.dsr.identityVerification ? "identity-verification" : "in-progress",
      identity: {verified: false},
      receivedAt: timestamp,
      dueAt,
      evidenceIds: [],
      metadata: input.metadata,
      createdAt: timestamp,
      updatedAt: timestamp,
    }
    const evidence = await this.options.evidence.record({
      kind: "dsr",
      source: "dsr.service",
      subjectType: "dsr",
      subjectId: request.id,
      tenantId: request.tenantId,
      actor: input.actor,
      payload: {outcome: "opened", type: request.type, dueAt, requesterType: request.requesterType, scope: request.scope},
    })
    request.evidenceIds.push(evidence.id)
    await this.adapter.createDsr(request)
    await this.options.audit.record({
      action: "dsr.open",
      outcome: "success",
      resourceType: "dsr",
      resourceId: request.id,
      actor: input.actor,
      context: {type: request.type, dueAt, requesterType: request.requesterType},
    })
    await this.emit("ComplianceDsrOpened", {
      requestId: request.id,
      type: request.type,
      dueAt,
    }, input.actor ?? {tenantId: request.tenantId})
    return request
  }

  async get(id: string, tenantId?: string): Promise<DsrRequest> {
    this.assertCapability("dsr")
    const request = await this.adapter.getDsr(id)
    if (!request) throw new ComplianceError(COMPLIANCE_ERRORS.DSR_NOT_FOUND, {requestId: id})
    this.assertTenant(request.tenantId, tenantId)
    return request
  }

  async list(filter: DsrFilter = {}): Promise<DsrRequest[]> {
    this.assertCapability("dsr")
    return this.adapter.listDsr(filter)
  }

  async verifyIdentity(input: VerifyDsrIdentityInput): Promise<DsrRequest> {
    const request = await this.get(input.request, input.tenantId)
    this.assertOpen(request)
    if (!input.verifiedBy?.trim()) {
      throw new ComplianceError(COMPLIANCE_ERRORS.DSR_IDENTITY_REQUIRED, {field: "verifiedBy"})
    }
    const timestamp = new Date(this.now()).toISOString()
    request.identity = {
      verified: true,
      method: input.method,
      verifiedBy: input.verifiedBy.trim(),
      verifiedAt: timestamp,
      reference: input.reference,
    }
    request.status = "in-progress"
    request.updatedAt = timestamp
    const evidence = await this.options.evidence.record({
      kind: "dsr",
      source: "dsr.service",
      subjectType: "dsr",
      subjectId: request.id,
      tenantId: request.tenantId,
      actor: input.actor,
      payload: {outcome: "identity-verified", method: input.method, verifiedBy: input.verifiedBy, reference: input.reference},
    })
    request.evidenceIds.push(evidence.id)
    await this.adapter.updateDsr(request)
    await this.options.audit.record({
      action: "dsr.verify",
      outcome: "success",
      resourceType: "dsr",
      resourceId: request.id,
      actor: input.actor,
      context: {method: input.method},
    })
    await this.emit("ComplianceDsrVerified", {
      requestId: request.id,
      method: input.method,
      verifiedBy: input.verifiedBy,
    }, input.actor ?? {tenantId: request.tenantId})
    return request
  }

  async process(input: ProcessDsrInput): Promise<DsrProcessResult> {
    const request = await this.get(input.request, input.tenantId)
    this.assertOpen(request)
    if (this.config.dsr.identityVerification && !request.identity.verified) {
      await this.options.audit.record({
        action: "dsr.process",
        outcome: "denied",
        resourceType: "dsr",
        resourceId: request.id,
        actor: input.actor,
        context: {reason: "identity-required"},
      })
      throw new ComplianceError(COMPLIANCE_ERRORS.DSR_IDENTITY_REQUIRED, {requestId: request.id})
    }

    const timestamp = new Date(this.now()).toISOString()
    const hookInput = {
      request,
      scope: request.scope,
      tenantId: request.tenantId,
      actorId: input.actor?.actorId,
    }
    const exceptions: string[] = []
    const modules = this.modulesOf(request.scope)
    let complete = true
    let exportRecord: DsrExport | undefined
    let evidenceId: string | undefined
    let itemCount = 0

    if (request.type === "access" || request.type === "portability") {
      const collected = await this.options.hooks.collect(hookInput, modules)
      if (collected.length === 0) {
        complete = false
        exceptions.push("Aucun module instrumenté ne fournit de hook de collecte.")
      }
      const items: Record<string, unknown>[] = []
      for (const entry of collected) {
        items.push(...entry.result.items)
        if (entry.result.exceptions?.length) exceptions.push(...entry.result.exceptions)
      }
      const truncated = items.length > this.config.dsr.maxExportItems
      const limited = items.slice(0, this.config.dsr.maxExportItems)
      itemCount = limited.length
      if (truncated) exceptions.push(`Export tronqué à ${this.config.dsr.maxExportItems} éléments.`)
      const format = input.format ?? this.config.dsr.exportFormat
      const payload = format === "csv"
        ? {csv: this.toCsv(limited)}
        : {items: limited}
      const exportId = randomUUID()
      exportRecord = {
        id: exportId,
        tenantId: request.tenantId,
        requestId: request.id,
        format,
        checksum: `sha256:${sha256(payload)}`,
        itemCount,
        modules: collected.map(entry => entry.module),
        truncated,
        payload,
        createdAt: timestamp,
      }
      const evidence = await this.options.evidence.record({
        kind: "dsr",
        source: "dsr.service",
        subjectType: "dsr",
        subjectId: request.id,
        tenantId: request.tenantId,
        actor: input.actor,
        relatedIds: [exportId],
        payload: {
          outcome: "exported",
          exportId,
          format,
          itemCount,
          modules: exportRecord.modules,
          checksum: exportRecord.checksum,
          truncated,
        },
      })
      evidenceId = evidence.id
      exportRecord.evidenceId = evidence.id
      await this.adapter.createDsrExport(exportRecord)
    } else if (request.type === "erasure") {
      const erased = await this.options.hooks.erase(hookInput, modules)
      for (const entry of erased.results) {
        if (!entry.result.complete) complete = false
        if (entry.result.exceptions?.length) exceptions.push(...entry.result.exceptions)
      }
      if (erased.missing.length > 0) {
        complete = false
        exceptions.push(`Hooks de suppression manquants : ${erased.missing.join(", ")}.`)
      }
      const evidence = await this.options.evidence.record({
        kind: "dsr",
        source: "dsr.service",
        subjectType: "dsr",
        subjectId: request.id,
        tenantId: request.tenantId,
        actor: input.actor,
        payload: {
          outcome: "erased",
          modules: erased.results.map(entry => entry.module),
          deleted: erased.results.reduce((sum, entry) => sum + entry.result.deleted, 0),
          missing: erased.missing,
          complete,
        },
      })
      evidenceId = evidence.id
      itemCount = erased.results.reduce((sum, entry) => sum + entry.result.deleted, 0)
    } else {
      const objected = await this.options.hooks.object(hookInput, modules)
      for (const entry of objected.results) {
        if (!entry.result.recorded) complete = false
        if (entry.result.exceptions?.length) exceptions.push(...entry.result.exceptions)
      }
      if (objected.missing.length > 0) {
        complete = false
        exceptions.push(`Hooks d'opposition manquants : ${objected.missing.join(", ")}.`)
      }
      const evidence = await this.options.evidence.record({
        kind: "dsr",
        source: "dsr.service",
        subjectType: "dsr",
        subjectId: request.id,
        tenantId: request.tenantId,
        actor: input.actor,
        payload: {
          outcome: "objection",
          modules: objected.results.map(entry => entry.module),
          missing: objected.missing,
          complete,
        },
      })
      evidenceId = evidence.id
    }

    if (evidenceId) request.evidenceIds.push(evidenceId)
    request.status = complete ? "completed" : "incomplete"
    request.completedAt = timestamp
    request.exceptions = [...(request.exceptions ?? []), ...exceptions]
    request.updatedAt = timestamp
    await this.adapter.updateDsr(request)

    await this.options.audit.record({
      action: "dsr.process",
      outcome: complete ? "success" : "failure",
      resourceType: "dsr",
      resourceId: request.id,
      actor: input.actor,
      context: {type: request.type, complete, exceptions: exceptions.length, itemCount},
    })
    await this.emit("ComplianceDsrCompleted", {
      requestId: request.id,
      type: request.type,
      status: request.status,
      evidenceIds: request.evidenceIds,
      itemCount,
    }, input.actor ?? {tenantId: request.tenantId})

    return {
      request,
      export: exportRecord,
      complete,
      exceptions,
      evidenceIds: evidenceId ? [evidenceId] : [],
    }
  }

  async reject(input: RejectDsrInput): Promise<DsrRequest> {
    const request = await this.get(input.request, input.tenantId)
    this.assertOpen(request)
    if (!input.reason?.trim()) {
      throw new ComplianceError(COMPLIANCE_ERRORS.CONFIG_INVALID, {field: "reason"})
    }
    const timestamp = new Date(this.now()).toISOString()
    const evidence = await this.options.evidence.record({
      kind: "dsr",
      source: "dsr.service",
      subjectType: "dsr",
      subjectId: request.id,
      tenantId: request.tenantId,
      actor: input.actor,
      payload: {outcome: "rejected", reason: input.reason},
    })
    request.evidenceIds.push(evidence.id)
    request.status = "rejected"
    request.rejectionReason = input.reason.trim()
    request.completedAt = timestamp
    request.updatedAt = timestamp
    await this.adapter.updateDsr(request)
    await this.options.audit.record({
      action: "dsr.reject",
      outcome: "success",
      resourceType: "dsr",
      resourceId: request.id,
      actor: input.actor,
      context: {reason: input.reason},
    })
    await this.emit("ComplianceDsrCompleted", {
      requestId: request.id,
      type: request.type,
      status: request.status,
      evidenceIds: request.evidenceIds,
    }, input.actor ?? {tenantId: request.tenantId})
    return request
  }

  async exports(filter: DsrExportFilter = {}): Promise<DsrExport[]> {
    this.assertCapability("dsr")
    return this.adapter.listDsrExports(filter)
  }

  async getExport(id: string, tenantId?: string): Promise<DsrExport> {
    const record = await this.adapter.getDsrExport(id)
    if (!record) throw new ComplianceError(COMPLIANCE_ERRORS.DSR_EXPORT_NOT_FOUND, {exportId: id})
    this.assertTenant(record.tenantId, tenantId)
    return record
  }

  async overdue(now = this.now()): Promise<DsrRequest[]> {
    this.assertCapability("dsr")
    const requests = await this.adapter.listDsr()
    const cutoff = new Date(now).toISOString()
    return requests.filter(request => {
      if (request.status === "completed" || request.status === "rejected") return false
      return request.dueAt < cutoff
    })
  }

  async alertOverdue(now = this.now()): Promise<DsrRequest[]> {
    const requests = await this.overdue(now)
    for (const request of requests) {
      await this.options.audit.record({
        action: "dsr.alert",
        outcome: "failure",
        resourceType: "dsr",
        resourceId: request.id,
        actor: {tenantId: request.tenantId},
        context: {dueAt: request.dueAt, assigneeId: request.assigneeId, type: request.type},
      })
      await this.emit("ComplianceDsrOverdue", {
        requestId: request.id,
        dueAt: request.dueAt,
        assigneeId: request.assigneeId,
        type: request.type,
      }, {tenantId: request.tenantId})
    }
    return requests
  }

  async summary(tenantId?: string): Promise<{total: number; overdue: number; incomplete: number}> {
    const requests = await this.adapter.listDsr(tenantId ? {tenantId} : {})
    const cutoff = new Date(this.now()).toISOString()
    return {
      total: requests.length,
      overdue: requests.filter(request =>
        request.status !== "completed"
        && request.status !== "rejected"
        && request.dueAt < cutoff).length,
      incomplete: requests.filter(request => request.status === "incomplete").length,
    }
  }

  private modulesOf(scope: DsrScope): string[] | undefined {
    if (scope.modules && scope.modules.length > 0) return scope.modules
    return undefined
  }

  private toCsv(items: Record<string, unknown>[]): string {
    if (items.length === 0) return ""
    const headers = [...new Set(items.flatMap(item => Object.keys(item)))].sort()
    const escape = (value: unknown): string => {
      if (value === null || value === undefined) return ""
      const text = typeof value === "object" ? JSON.stringify(value) : String(value)
      return `"${text.replace(/"/g, '""')}"`
    }
    return [
      headers.map(header => `"${header}"`).join(","),
      ...items.map(item => headers.map(header => escape(item[header])).join(",")),
    ].join("\n")
  }

  private assertOpen(request: DsrRequest): void {
    if (request.status === "completed" || request.status === "rejected") {
      throw new ComplianceError(COMPLIANCE_ERRORS.DSR_ALREADY_COMPLETED, {requestId: request.id, status: request.status})
    }
  }

  private assertCapability(capability: "dsr"): void {
    if (!this.config.capabilities.includes(capability)) {
      throw new ComplianceError(COMPLIANCE_ERRORS.CAPABILITY_DISABLED, {capability})
    }
  }

  private assertTenant(resourceTenant: string | undefined, requested?: string): void {
    if (resourceTenant !== undefined && requested !== undefined && resourceTenant !== requested) {
      throw new ComplianceError(COMPLIANCE_ERRORS.TENANT_FORBIDDEN, {resource: "dsr"})
    }
  }
}
