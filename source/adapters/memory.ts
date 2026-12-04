import type {
  AssetFilter,
  Classification,
  ClassificationFilter,
  ComplianceAdapter,
  ComplianceAuditEntry,
  ComplianceAuditFilter,
  CompliancePolicy,
  ComplianceReport,
  ControlDefinition,
  ControlFilter,
  ControlRun,
  ControlRunFilter,
  DataAsset,
  DataTransfer,
  DsrExport,
  DsrExportFilter,
  DsrFilter,
  DsrRequest,
  Evidence,
  EvidenceFilter,
  Framework,
  FrameworkCode,
  FrameworkFilter,
  PolicyFilter,
  ReportFilter,
  ResidencyLocation,
  ResidencyLocationFilter,
  ResidencyRule,
  ResidencyRuleFilter,
  RetentionExecution,
  RetentionExecutionFilter,
  RetentionHold,
  RetentionHoldFilter,
  RetentionPolicy,
  RetentionPolicyFilter,
  TransferFilter,
} from "../types.ts"

function clone<T>(value: T): T {
  return structuredClone(value)
}

function exactTenant(recordTenant: string | undefined, filterTenant: string | undefined): boolean {
  if (filterTenant === undefined) return true
  return recordTenant === filterTenant
}

/** In-memory, tenant-aware adapter for tests, demos and agent evaluations. */
export class MemoryComplianceAdapter implements ComplianceAdapter {
  readonly name = "memory"
  readonly capabilities: readonly string[] = [
    "foundation",
    "data-classification",
    "retention",
    "dsr",
    "policies",
    "evidence",
    "reports",
    "frameworks",
    "data-residency",
  ]

  private readonly assets = new Map<string, DataAsset>()
  private readonly classifications = new Map<string, Classification>()
  private readonly retentionPolicies = new Map<string, RetentionPolicy>()
  private readonly retentionExecutions = new Map<string, RetentionExecution>()
  private readonly retentionHolds = new Map<string, RetentionHold>()
  private readonly dsr = new Map<string, DsrRequest>()
  private readonly dsrExports = new Map<string, DsrExport>()
  private readonly policies = new Map<string, CompliancePolicy>()
  private readonly controls = new Map<string, ControlDefinition>()
  private readonly controlRuns: ControlRun[] = []
  private readonly evidence = new Map<string, Evidence>()
  private readonly reports = new Map<string, ComplianceReport>()
  private readonly frameworks = new Map<string, Framework>()
  private readonly residencyRules = new Map<string, ResidencyRule>()
  private readonly locations = new Map<string, ResidencyLocation>()
  private readonly transfers: DataTransfer[] = []
  private readonly audit: ComplianceAuditEntry[] = []

  async createAsset(asset: DataAsset): Promise<void> {
    this.assets.set(asset.id, clone(asset))
  }

  async updateAsset(asset: DataAsset): Promise<void> {
    this.assets.set(asset.id, clone(asset))
  }

  async getAsset(id: string): Promise<DataAsset | null> {
    const asset = this.assets.get(id)
    return asset ? clone(asset) : null
  }

  async listAssets(filter: AssetFilter = {}): Promise<DataAsset[]> {
    return [...this.assets.values()]
      .filter(asset => {
        if (!exactTenant(asset.tenantId, filter.tenantId)) return false
        if (filter.module && asset.module !== filter.module) return false
        if (filter.resource && asset.resource !== filter.resource) return false
        if (filter.kind && asset.kind !== filter.kind) return false
        return true
      })
      .sort((left, right) => left.createdAt.localeCompare(right.createdAt))
      .map(clone)
  }

  async createClassification(classification: Classification): Promise<void> {
    this.classifications.set(classification.id, clone(classification))
  }

  async updateClassification(classification: Classification): Promise<void> {
    this.classifications.set(classification.id, clone(classification))
  }

  async getClassification(id: string): Promise<Classification | null> {
    const classification = this.classifications.get(id)
    return classification ? clone(classification) : null
  }

  async listClassifications(filter: ClassificationFilter = {}): Promise<Classification[]> {
    return [...this.classifications.values()]
      .filter(classification => {
        if (!exactTenant(classification.tenantId, filter.tenantId)) return false
        if (filter.assetId && classification.assetId !== filter.assetId) return false
        if (filter.module && classification.module !== filter.module) return false
        if (filter.resource && classification.resource !== filter.resource) return false
        if (filter.field && classification.field !== filter.field) return false
        if (filter.level && classification.level !== filter.level) return false
        return true
      })
      .sort((left, right) => left.createdAt.localeCompare(right.createdAt))
      .map(clone)
  }

  async createRetentionPolicy(policy: RetentionPolicy): Promise<void> {
    this.retentionPolicies.set(policy.id, clone(policy))
  }

  async updateRetentionPolicy(policy: RetentionPolicy): Promise<void> {
    this.retentionPolicies.set(policy.id, clone(policy))
  }

  async getRetentionPolicy(id: string): Promise<RetentionPolicy | null> {
    const policy = this.retentionPolicies.get(id)
    return policy ? clone(policy) : null
  }

  async listRetentionPolicies(filter: RetentionPolicyFilter = {}): Promise<RetentionPolicy[]> {
    return [...this.retentionPolicies.values()]
      .filter(policy => {
        if (!exactTenant(policy.tenantId, filter.tenantId)) return false
        if (filter.module && policy.module !== filter.module) return false
        if (filter.resource && policy.resource !== filter.resource) return false
        if (filter.enabled !== undefined && policy.enabled !== filter.enabled) return false
        return true
      })
      .sort((left, right) => left.createdAt.localeCompare(right.createdAt))
      .map(clone)
  }

  async createRetentionExecution(execution: RetentionExecution): Promise<void> {
    this.retentionExecutions.set(execution.id, clone(execution))
  }

  async updateRetentionExecution(execution: RetentionExecution): Promise<void> {
    this.retentionExecutions.set(execution.id, clone(execution))
  }

  async getRetentionExecution(id: string): Promise<RetentionExecution | null> {
    const execution = this.retentionExecutions.get(id)
    return execution ? clone(execution) : null
  }

  async listRetentionExecutions(filter: RetentionExecutionFilter = {}): Promise<RetentionExecution[]> {
    return [...this.retentionExecutions.values()]
      .filter(execution => {
        if (!exactTenant(execution.tenantId, filter.tenantId)) return false
        if (filter.policyId && execution.policyId !== filter.policyId) return false
        if (filter.status && execution.status !== filter.status) return false
        if (filter.dueBefore && execution.dueAt > filter.dueBefore) return false
        if (filter.resourceType && execution.resourceType !== filter.resourceType) return false
        if (filter.resourceId && execution.resourceId !== filter.resourceId) return false
        return true
      })
      .sort((left, right) => left.dueAt.localeCompare(right.dueAt))
      .map(clone)
  }

  async createRetentionHold(hold: RetentionHold): Promise<void> {
    this.retentionHolds.set(hold.id, clone(hold))
  }

  async updateRetentionHold(hold: RetentionHold): Promise<void> {
    this.retentionHolds.set(hold.id, clone(hold))
  }

  async getRetentionHold(id: string): Promise<RetentionHold | null> {
    const hold = this.retentionHolds.get(id)
    return hold ? clone(hold) : null
  }

  async listRetentionHolds(filter: RetentionHoldFilter = {}): Promise<RetentionHold[]> {
    return [...this.retentionHolds.values()]
      .filter(hold => {
        if (!exactTenant(hold.tenantId, filter.tenantId)) return false
        if (filter.policyId && hold.policyId !== filter.policyId) return false
        if (filter.resourceType && hold.resourceType !== filter.resourceType) return false
        if (filter.resourceId && hold.resourceId !== filter.resourceId) return false
        if (filter.active !== undefined && hold.active !== filter.active) return false
        return true
      })
      .sort((left, right) => left.createdAt.localeCompare(right.createdAt))
      .map(clone)
  }

  async createDsr(request: DsrRequest): Promise<void> {
    this.dsr.set(request.id, clone(request))
  }

  async updateDsr(request: DsrRequest): Promise<void> {
    this.dsr.set(request.id, clone(request))
  }

  async getDsr(id: string): Promise<DsrRequest | null> {
    const request = this.dsr.get(id)
    return request ? clone(request) : null
  }

  async listDsr(filter: DsrFilter = {}): Promise<DsrRequest[]> {
    return [...this.dsr.values()]
      .filter(request => {
        if (!exactTenant(request.tenantId, filter.tenantId)) return false
        if (filter.type && request.type !== filter.type) return false
        if (filter.status && request.status !== filter.status) return false
        if (filter.requesterId && request.requesterId !== filter.requesterId) return false
        if (filter.overdueBefore && request.dueAt >= filter.overdueBefore) return false
        return true
      })
      .sort((left, right) => left.dueAt.localeCompare(right.dueAt))
      .map(clone)
  }

  async createDsrExport(payload: DsrExport): Promise<void> {
    this.dsrExports.set(payload.id, clone(payload))
  }

  async getDsrExport(id: string): Promise<DsrExport | null> {
    const payload = this.dsrExports.get(id)
    return payload ? clone(payload) : null
  }

  async listDsrExports(filter: DsrExportFilter = {}): Promise<DsrExport[]> {
    return [...this.dsrExports.values()]
      .filter(payload => {
        if (!exactTenant(payload.tenantId, filter.tenantId)) return false
        if (filter.requestId && payload.requestId !== filter.requestId) return false
        return true
      })
      .sort((left, right) => left.createdAt.localeCompare(right.createdAt))
      .map(clone)
  }

  async createPolicy(policy: CompliancePolicy): Promise<void> {
    this.policies.set(policy.id, clone(policy))
  }

  async updatePolicy(policy: CompliancePolicy): Promise<void> {
    this.policies.set(policy.id, clone(policy))
  }

  async getPolicy(id: string): Promise<CompliancePolicy | null> {
    const policy = this.policies.get(id)
    return policy ? clone(policy) : null
  }

  async listPolicies(filter: PolicyFilter = {}): Promise<CompliancePolicy[]> {
    return [...this.policies.values()]
      .filter(policy => {
        if (!exactTenant(policy.tenantId, filter.tenantId)) return false
        if (filter.enabled !== undefined && policy.enabled !== filter.enabled) return false
        return true
      })
      .sort((left, right) => left.createdAt.localeCompare(right.createdAt))
      .map(clone)
  }

  async createControl(control: ControlDefinition): Promise<void> {
    this.controls.set(control.id, clone(control))
  }

  async updateControl(control: ControlDefinition): Promise<void> {
    this.controls.set(control.id, clone(control))
  }

  async getControl(id: string): Promise<ControlDefinition | null> {
    const control = this.controls.get(id)
    return control ? clone(control) : null
  }

  async listControls(filter: ControlFilter = {}): Promise<ControlDefinition[]> {
    return [...this.controls.values()]
      .filter(control => {
        if (!exactTenant(control.tenantId, filter.tenantId)) return false
        if (filter.framework && control.framework !== filter.framework) return false
        if (filter.code && control.code !== filter.code) return false
        return true
      })
      .sort((left, right) => `${left.framework}:${left.code}`.localeCompare(`${right.framework}:${right.code}`))
      .map(clone)
  }

  async appendControlRun(run: ControlRun): Promise<void> {
    this.controlRuns.push(clone(run))
  }

  async listControlRuns(filter: ControlRunFilter = {}): Promise<ControlRun[]> {
    const runs = this.controlRuns
      .filter(run => {
        if (!exactTenant(run.tenantId, filter.tenantId)) return false
        if (filter.controlId && run.controlId !== filter.controlId) return false
        if (filter.framework && run.framework !== filter.framework) return false
        if (filter.status && run.status !== filter.status) return false
        if (filter.since && run.executedAt < filter.since) return false
        return true
      })
      .sort((left, right) => left.executedAt.localeCompare(right.executedAt))
      .map(clone)
    return filter.limit && filter.limit > 0 ? runs.slice(-filter.limit) : runs
  }

  async appendEvidence(evidence: Evidence): Promise<void> {
    this.evidence.set(evidence.id, clone(evidence))
  }

  async updateEvidence(evidence: Evidence): Promise<void> {
    this.evidence.set(evidence.id, clone(evidence))
  }

  async getEvidence(id: string): Promise<Evidence | null> {
    const evidence = this.evidence.get(id)
    return evidence ? clone(evidence) : null
  }

  async listEvidence(filter: EvidenceFilter = {}): Promise<Evidence[]> {
    const items = [...this.evidence.values()]
      .filter(evidence => {
        if (!exactTenant(evidence.tenantId, filter.tenantId)) return false
        if (filter.kind && evidence.kind !== filter.kind) return false
        if (filter.subjectType && evidence.subjectType !== filter.subjectType) return false
        if (filter.subjectId && evidence.subjectId !== filter.subjectId) return false
        if (filter.status && evidence.status !== filter.status) return false
        if (filter.since && evidence.occurredAt < filter.since) return false
        return true
      })
      .sort((left, right) => left.occurredAt.localeCompare(right.occurredAt))
      .map(clone)
    return filter.limit && filter.limit > 0 ? items.slice(-filter.limit) : items
  }

  async createReport(report: ComplianceReport): Promise<void> {
    this.reports.set(report.id, clone(report))
  }

  async updateReport(report: ComplianceReport): Promise<void> {
    this.reports.set(report.id, clone(report))
  }

  async getReport(id: string): Promise<ComplianceReport | null> {
    const report = this.reports.get(id)
    return report ? clone(report) : null
  }

  async listReports(filter: ReportFilter = {}): Promise<ComplianceReport[]> {
    return [...this.reports.values()]
      .filter(report => {
        if (!exactTenant(report.tenantId, filter.tenantId)) return false
        if (filter.framework && report.framework !== filter.framework) return false
        if (filter.status && report.status !== filter.status) return false
        if (filter.since && report.generatedAt < filter.since) return false
        return true
      })
      .sort((left, right) => left.generatedAt.localeCompare(right.generatedAt))
      .map(clone)
  }

  async upsertFramework(framework: Framework): Promise<void> {
    this.frameworks.set(`${framework.code}@${framework.version}`, clone(framework))
  }

  async getFramework(code: FrameworkCode, version?: string): Promise<Framework | null> {
    if (version) {
      const exact = this.frameworks.get(`${code}@${version}`)
      return exact ? clone(exact) : null
    }
    const matches = [...this.frameworks.values()]
      .filter(framework => framework.code === code)
      .sort((left, right) => right.publishedAt.localeCompare(left.publishedAt))
    return matches[0] ? clone(matches[0]) : null
  }

  async listFrameworks(filter: FrameworkFilter = {}): Promise<Framework[]> {
    return [...this.frameworks.values()]
      .filter(framework => {
        if (filter.code && framework.code !== filter.code) return false
        if (filter.version && framework.version !== filter.version) return false
        return true
      })
      .sort((left, right) => left.code.localeCompare(right.code) || left.publishedAt.localeCompare(right.publishedAt))
      .map(clone)
  }

  async createResidencyRule(rule: ResidencyRule): Promise<void> {
    this.residencyRules.set(rule.id, clone(rule))
  }

  async updateResidencyRule(rule: ResidencyRule): Promise<void> {
    this.residencyRules.set(rule.id, clone(rule))
  }

  async getResidencyRule(id: string): Promise<ResidencyRule | null> {
    const rule = this.residencyRules.get(id)
    return rule ? clone(rule) : null
  }

  async listResidencyRules(filter: ResidencyRuleFilter = {}): Promise<ResidencyRule[]> {
    return [...this.residencyRules.values()]
      .filter(rule => {
        if (filter.tenantId !== undefined && rule.tenantId !== undefined && rule.tenantId !== filter.tenantId) return false
        if (filter.region && rule.region !== filter.region) return false
        if (filter.purpose && rule.purpose !== filter.purpose) return false
        if (filter.enabled !== undefined && rule.enforce !== filter.enabled) return false
        return true
      })
      .sort((left, right) => left.createdAt.localeCompare(right.createdAt))
      .map(clone)
  }

  async createLocation(location: ResidencyLocation): Promise<void> {
    this.locations.set(location.id, clone(location))
  }

  async updateLocation(location: ResidencyLocation): Promise<void> {
    this.locations.set(location.id, clone(location))
  }

  async getLocation(id: string): Promise<ResidencyLocation | null> {
    const location = this.locations.get(id)
    return location ? clone(location) : null
  }

  async listLocations(filter: ResidencyLocationFilter = {}): Promise<ResidencyLocation[]> {
    return [...this.locations.values()]
      .filter(location => {
        if (!exactTenant(location.tenantId, filter.tenantId)) return false
        if (filter.module && location.module !== filter.module) return false
        if (filter.resource && location.resource !== filter.resource) return false
        if (filter.region && location.region !== filter.region) return false
        return true
      })
      .sort((left, right) => left.createdAt.localeCompare(right.createdAt))
      .map(clone)
  }

  async createTransfer(transfer: DataTransfer): Promise<void> {
    this.transfers.push(clone(transfer))
  }

  async listTransfers(filter: TransferFilter = {}): Promise<DataTransfer[]> {
    return this.transfers
      .filter(transfer => {
        if (!exactTenant(transfer.tenantId, filter.tenantId)) return false
        if (filter.fromRegion && transfer.fromRegion !== filter.fromRegion) return false
        if (filter.toRegion && transfer.toRegion !== filter.toRegion) return false
        if (filter.approved !== undefined && transfer.approved !== filter.approved) return false
        if (filter.since && transfer.createdAt < filter.since) return false
        return true
      })
      .sort((left, right) => left.createdAt.localeCompare(right.createdAt))
      .map(clone)
  }

  async appendAudit(entry: ComplianceAuditEntry): Promise<void> {
    this.audit.push(clone(entry))
  }

  async listAudit(filter: ComplianceAuditFilter = {}): Promise<ComplianceAuditEntry[]> {
    const entries = this.audit
      .filter(entry => {
        if (!exactTenant(entry.tenantId, filter.tenantId)) return false
        if (filter.actorId && entry.actorId !== filter.actorId) return false
        if (filter.action && entry.action !== filter.action) return false
        if (filter.resourceId && entry.resourceId !== filter.resourceId) return false
        if (filter.since && entry.occurredAt < filter.since) return false
        return true
      })
      .sort((left, right) => left.occurredAt.localeCompare(right.occurredAt))
      .map(clone)
    return filter.limit && filter.limit > 0 ? entries.slice(-filter.limit) : entries
  }

  /** Remove every record. Intended for test isolation. */
  clear(): void {
    this.assets.clear()
    this.classifications.clear()
    this.retentionPolicies.clear()
    this.retentionExecutions.clear()
    this.retentionHolds.clear()
    this.dsr.clear()
    this.dsrExports.clear()
    this.policies.clear()
    this.controls.clear()
    this.controlRuns.length = 0
    this.evidence.clear()
    this.reports.clear()
    this.frameworks.clear()
    this.residencyRules.clear()
    this.locations.clear()
    this.transfers.length = 0
    this.audit.length = 0
  }
}
