import {randomUUID} from "node:crypto"
import {CONTRACT_VERSION, resolveComplianceConfig} from "./config.ts"
import type {
  CapabilityId,
  ComplianceAdapter,
  ComplianceCheck,
  ComplianceConfig,
  ComplianceConfigInput,
  ComplianceEventContext,
  ComplianceHealthReport,
  EvidenceSigner,
} from "./types.ts"
import {COMPLIANCE_ERRORS, ComplianceError} from "./errors.ts"
import {ComplianceAuditService} from "./services/audit.ts"
import {ClassificationService} from "./services/classification.ts"
import {DsrService} from "./services/dsr.ts"
import {EvidenceService, LocalEvidenceSigner} from "./services/evidence.ts"
import {FrameworksService} from "./services/frameworks.ts"
import {ComplianceHookRegistry} from "./services/hooks.ts"
import {PoliciesService, type ControlContext} from "./services/policies.ts"
import {ReportsService} from "./services/reports.ts"
import {ResidencyService} from "./services/residency.ts"
import {RetentionService} from "./services/retention.ts"
import {ComplianceScanner} from "./services/scanner.ts"

export type ComplianceListener = (
  name: string,
  payload: Record<string, unknown>,
  context?: ComplianceEventContext,
) => void | Promise<void>

export type ComplianceEventSink = (
  name: string,
  payload: Record<string, unknown>,
  context?: ComplianceEventContext,
) => Promise<void>

export interface ComplianceKernelOptions {
  adapter: ComplianceAdapter
  signer?: EvidenceSigner
  now?: () => number
  emit?: ComplianceEventSink
}

/** Process-wide runtime used by CQRS handlers, controllers and the CLI. */
export class ComplianceRuntime {
  private static currentKernel: ComplianceKernel | null = null

  static use(kernel: ComplianceKernel | null): void {
    ComplianceRuntime.currentKernel = kernel
  }

  static get current(): ComplianceKernel | null {
    return ComplianceRuntime.currentKernel
  }

  static require(): ComplianceKernel {
    if (!ComplianceRuntime.currentKernel) {
      throw new ComplianceError(COMPLIANCE_ERRORS.ADAPTER_MISSING, {
        hint: "Configurez CompliancePlugin ou appelez ComplianceRuntime.use(kernel).",
      })
    }
    return ComplianceRuntime.currentKernel
  }

  static reset(): void {
    ComplianceRuntime.currentKernel = null
  }
}

export class ComplianceKernel {
  readonly config: ComplianceConfig
  readonly adapter: ComplianceAdapter
  readonly signer: EvidenceSigner
  readonly hooks: ComplianceHookRegistry
  readonly audit: ComplianceAuditService
  readonly evidence: EvidenceService
  readonly frameworks: FrameworksService
  readonly classification: ClassificationService
  readonly retention: RetentionService
  readonly dsr: DsrService
  readonly residency: ResidencyService
  readonly policies: PoliciesService
  readonly reports: ReportsService
  readonly scanner: ComplianceScanner

  private readonly now: () => number
  private readonly listeners = new Map<string, Set<ComplianceListener>>()
  private readonly sink?: ComplianceEventSink

  constructor(config: ComplianceConfig, options: ComplianceKernelOptions) {
    this.config = config
    this.adapter = options.adapter
    this.signer = options.signer ?? new LocalEvidenceSigner({now: options.now})
    this.now = options.now ?? (() => Date.now())
    this.sink = options.emit
    this.hooks = new ComplianceHookRegistry()

    const emit = (name: string, payload: Record<string, unknown>, context?: ComplianceEventContext) =>
      this.emitRecord(name, payload, context)

    this.audit = new ComplianceAuditService(this.adapter, this.now)
    this.evidence = new EvidenceService(this.adapter, {
      audit: this.audit,
      hooks: this.hooks,
      signer: this.signer,
      now: this.now,
      emit,
    })
    this.frameworks = new FrameworksService(this.adapter, config, {audit: this.audit, now: this.now, emit})
    this.classification = new ClassificationService(this.adapter, config, {
      audit: this.audit,
      hooks: this.hooks,
      now: this.now,
      emit,
    })
    this.retention = new RetentionService(this.adapter, config, {
      audit: this.audit,
      hooks: this.hooks,
      evidence: this.evidence,
      now: this.now,
      emit,
    })
    this.dsr = new DsrService(this.adapter, config, {
      audit: this.audit,
      hooks: this.hooks,
      evidence: this.evidence,
      now: this.now,
      emit,
    })
    this.residency = new ResidencyService(this.adapter, config, {
      audit: this.audit,
      evidence: this.evidence,
      now: this.now,
      emit,
    })
    this.policies = new PoliciesService(this.adapter, config, {
      audit: this.audit,
      evidence: this.evidence,
      frameworks: this.frameworks,
      context: tenantId => this.controlContext(tenantId),
      now: this.now,
      emit,
    })
    this.reports = new ReportsService(this.adapter, config, {
      audit: this.audit,
      evidence: this.evidence,
      frameworks: this.frameworks,
      policies: this.policies,
      now: this.now,
      emit,
    })
    this.scanner = new ComplianceScanner(config, {
      audit: this.audit,
      evidence: this.evidence,
      classification: this.classification,
      retention: this.retention,
      dsr: this.dsr,
      residency: this.residency,
      policies: this.policies,
      now: this.now,
      emit,
    })
  }

  validate(): this {
    const supported = new Set(this.adapter.capabilities.map(capability => String(capability)))
    for (const capability of this.config.capabilities) {
      if (capability === "foundation") continue
      if (!supported.has(capability)) {
        throw new ComplianceError(COMPLIANCE_ERRORS.ADAPTER_INCOMPLETE, {
          adapter: this.adapter.name,
          capability,
          supported: [...supported],
        })
      }
    }
    if (this.config.evidence.signing === "custom" && this.signer.name === "local") {
      throw new ComplianceError(COMPLIANCE_ERRORS.CONFIG_INVALID, {
        field: "evidence.signing",
        hint: "Fournissez un EvidenceSigner KMS/HSM lorsque evidence.signing vaut custom.",
      })
    }
    return this
  }

  on(name: string, listener: ComplianceListener): () => void {
    const listeners = this.listeners.get(name) ?? new Set<ComplianceListener>()
    listeners.add(listener)
    this.listeners.set(name, listeners)
    return () => listeners.delete(listener)
  }

  async emit(name: string, payload: Record<string, unknown>, context?: ComplianceEventContext): Promise<void> {
    await this.emitRecord(name, payload, context)
  }

  async logEvent(name: string, payload: Record<string, unknown>, context: ComplianceEventContext = {}): Promise<void> {
    await this.emit(name, payload, context)
  }

  async scan(input: Parameters<ComplianceScanner["scan"]>[0] = {}) {
    return this.scanner.scan(input)
  }

  async health(): Promise<ComplianceHealthReport> {
    const checks: ComplianceCheck[] = []
    checks.push({
      name: "adapter",
      status: this.adapter.name ? "pass" : "fail",
      message: `Adaptateur ${this.adapter.name}`,
      remediation: this.adapter.name ? undefined : "Configurez un adaptateur de persistance.",
    })
    checks.push({
      name: "signer",
      status: this.signer.name ? "pass" : "fail",
      message: `Signataire ${this.signer.name}`,
      remediation: this.signer.name ? undefined : "Configurez un EvidenceSigner.",
    })

    const assets = await this.adapter.listAssets()
    const classifications = await this.adapter.listClassifications()
    const retentionPolicies = await this.adapter.listRetentionPolicies()
    const requests = await this.adapter.listDsr()
    const controls = await this.adapter.listControls()
    const evidence = await this.evidence.summary()
    const reports = await this.adapter.listReports()

    checks.push({
      name: "evidence",
      status: evidence.invalid > 0 ? "fail" : "pass",
      message: evidence.invalid > 0
        ? `${evidence.invalid} preuve(s) invalide(s)`
        : `${evidence.valid} preuve(s) valide(s)`,
      remediation: evidence.invalid > 0 ? "Vérifiez la clé de signature et régénérez les preuves." : undefined,
    })

    if (this.config.capabilities.includes("dsr")) {
      const overdue = await this.dsr.overdue(this.now())
      checks.push({
        name: "dsr",
        status: overdue.length === 0 ? "pass" : "fail",
        message: overdue.length === 0 ? "Aucune DSR en retard" : `${overdue.length} DSR en retard`,
        remediation: overdue.length === 0 ? undefined : "Assignez un responsable et traitez les demandes en retard.",
      })
    }

    if (this.config.capabilities.includes("retention")) {
      const due = await this.retention.due(this.now())
      checks.push({
        name: "retention",
        status: due.length === 0 ? "pass" : "warn",
        message: due.length === 0 ? "Aucune rétention en attente" : `${due.length} rétention(s) à exécuter`,
        remediation: due.length === 0 ? undefined : "Exécutez `raiton compliance scan` pour appliquer les échéances.",
      })
    }

    if (this.config.capabilities.includes("data-residency")) {
      const audit = await this.residency.audit()
      checks.push({
        name: "residency",
        status: audit.violations.length === 0 ? "pass" : "fail",
        message: audit.violations.length === 0
          ? `${audit.locations} localisation(s) conforme(s)`
          : `${audit.violations.length} violation(s) de résidence`,
        remediation: audit.violations.length === 0 ? undefined : "Déclarez une règle ou déplacez la ressource.",
      })
    }

    if (this.config.capabilities.includes("frameworks")) {
      const frameworks = await this.frameworks.list()
      checks.push({
        name: "frameworks",
        status: frameworks.length > 0 ? "pass" : "fail",
        message: `${frameworks.length} framework(s) disponible(s)`,
        remediation: frameworks.length > 0 ? undefined : "Enregistrez un framework ou activez les mappings intégrés.",
      })
    }

    const pending: string[] = []
    checks.push({
      name: "migrations",
      status: pending.length === 0 ? "pass" : "warn",
      message: pending.length === 0 ? "Aucune migration en attente" : `${pending.length} migration(s) en attente`,
      remediation: pending.length === 0 ? undefined : "Exécutez `raiton compliance init` pour générer le plan.",
    })

    const status = checks.some(check => check.status === "fail")
      ? "unhealthy"
      : checks.some(check => check.status === "warn")
        ? "degraded"
        : "healthy"

    return {
      status,
      mode: this.config.mode,
      adapter: this.adapter.name,
      signer: this.signer.name,
      capabilities: [...this.config.capabilities],
      contractVersion: CONTRACT_VERSION,
      migrations: {applied: 0, pending},
      counts: {
        assets: assets.length,
        classifications: classifications.length,
        retentionPolicies: retentionPolicies.length,
        dsr: requests.length,
        controls: controls.length,
        evidence: evidence.total,
        reports: reports.length,
      },
      checks,
    }
  }

  private async emitRecord(
    name: string,
    payload: Record<string, unknown>,
    context?: ComplianceEventContext,
  ): Promise<void> {
    const envelope = {
      eventId: randomUUID(),
      occurredAt: new Date(this.now()).toISOString(),
      tenantId: context?.tenantId,
      actorId: context?.actorId,
      correlationId: context?.correlationId,
      ...payload,
    }
    for (const listener of this.listeners.get(name) ?? []) {
      await listener(name, envelope, context)
    }
    if (this.sink) await this.sink(name, envelope, context)
  }

  private async controlContext(tenantId?: string): Promise<ControlContext> {
    const enabled = (capability: CapabilityId) => this.config.capabilities.includes(capability)
    const classificationScan = enabled("data-classification")
      ? await this.classification.scan(tenantId)
      : {assets: 0, classifications: 0, unclassified: [], byLevel: {public: 0, internal: 0, pii: 0, sensitive: 0, secret: 0}, findings: []}
    const classifications = enabled("data-classification")
      ? await this.adapter.listClassifications(tenantId ? {tenantId} : {})
      : []
    const assets = enabled("data-classification")
      ? await this.adapter.listAssets(tenantId ? {tenantId} : {})
      : []
    const policies = enabled("policies")
      ? await this.adapter.listPolicies(tenantId ? {tenantId} : {})
      : []
    const retentionPolicies = enabled("retention")
      ? await this.adapter.listRetentionPolicies(tenantId ? {tenantId} : {})
      : []
    const retentionExecutions = enabled("retention")
      ? await this.adapter.listRetentionExecutions(tenantId ? {tenantId} : {})
      : []
    const retentionDue = enabled("retention")
      ? await this.adapter.listRetentionExecutions({
          tenantId,
          status: "pending",
          dueBefore: new Date(this.now()).toISOString(),
        })
      : []
    const dsr = enabled("dsr") ? await this.adapter.listDsr(tenantId ? {tenantId} : {}) : []
    const dsrSummary = enabled("dsr")
      ? await this.dsr.summary(tenantId)
      : {total: 0, overdue: 0, incomplete: 0}
    const evidence = await this.evidence.summary(tenantId)
    const evidenceEntries = await this.adapter.listEvidence(tenantId ? {tenantId} : {})
    const residency = enabled("data-residency")
      ? await this.residency.audit(tenantId)
      : {locations: 0, violations: [], findings: []}
    const locations = enabled("data-residency")
      ? await this.adapter.listLocations(tenantId ? {tenantId} : {})
      : []
    const transfers = enabled("data-residency")
      ? await this.adapter.listTransfers(tenantId ? {tenantId} : {})
      : []
    const auditEntries = (await this.adapter.listAudit(tenantId ? {tenantId} : {})).length
    return {
      classifications,
      assets,
      classification: {
        assets: assets.length,
        classifications: classifications.length,
        unclassified: classificationScan.unclassified.length,
        pii: classificationScan.byLevel.pii,
        sensitive: classificationScan.byLevel.sensitive,
        secret: classificationScan.byLevel.secret,
      },
      classificationScan,
      policies,
      retentionPolicies,
      retentionExecutions,
      retentionDue,
      dsr,
      dsrSummary,
      evidence,
      evidenceEntries,
      residency,
      locations,
      transfers,
      auditEntries,
    }
  }
}

export interface CreateComplianceKernelOptions {
  adapter?: ComplianceAdapter
  signer?: EvidenceSigner
  now?: () => number
  emit?: ComplianceEventSink
  allowUnimplemented?: boolean
}

export function createComplianceKernel(
  input: ComplianceConfigInput = {},
  options: CreateComplianceKernelOptions = {},
): ComplianceKernel {
  const config = resolveComplianceConfig(input, {allowUnimplemented: options.allowUnimplemented})
  if (!options.adapter) {
    throw new ComplianceError(COMPLIANCE_ERRORS.ADAPTER_MISSING, {
      hint: "Passez MemoryComplianceAdapter ou un adaptateur ORM généré.",
    })
  }
  return new ComplianceKernel(config, {
    adapter: options.adapter,
    signer: options.signer,
    now: options.now,
    emit: options.emit,
  }).validate()
}

export function capabilityEnabled(kernel: ComplianceKernel, capability: CapabilityId): boolean {
  return kernel.config.capabilities.includes(capability)
}
