import {randomUUID} from "node:crypto"
import type {
  Classification,
  ClassificationScanResult,
  ComplianceAdapter,
  ComplianceConfig,
  ComplianceEventContext,
  CompliancePolicy,
  ControlDefinition,
  ControlRun,
  ControlRunFilter,
  ControlStatus,
  DataAsset,
  DataTransfer,
  DeclarePolicyInput,
  DsrRequest,
  Evidence,
  EvidenceSummary,
  PolicyEvaluation,
  PolicyFilter,
  PolicyRule,
  PolicyRuleResult,
  ResidencyAuditResult,
  ResidencyLocation,
  RetentionExecution,
  RetentionPolicy,
  RunControlsInput,
} from "../types.ts"
import {COMPLIANCE_ERRORS, ComplianceError} from "../errors.ts"
import {ComplianceAuditService} from "./audit.ts"
import {EvidenceService} from "./evidence.ts"
import {FrameworksService} from "./frameworks.ts"

export interface ControlContext {
  classifications: Classification[]
  assets: DataAsset[]
  classification: {
    assets: number
    classifications: number
    unclassified: number
    pii: number
    sensitive: number
    secret: number
  }
  classificationScan: ClassificationScanResult
  policies: CompliancePolicy[]
  retentionPolicies: RetentionPolicy[]
  retentionExecutions: RetentionExecution[]
  retentionDue: RetentionExecution[]
  dsr: DsrRequest[]
  dsrSummary: {total: number; overdue: number; incomplete: number}
  evidence: EvidenceSummary
  evidenceEntries: Evidence[]
  residency: ResidencyAuditResult
  locations: ResidencyLocation[]
  transfers: DataTransfer[]
  auditEntries: number
}

export interface PoliciesServiceOptions {
  audit: ComplianceAuditService
  evidence: EvidenceService
  frameworks: FrameworksService
  context: (tenantId?: string) => Promise<ControlContext>
  now?: () => number
  emit?: (name: string, payload: Record<string, unknown>, context?: ComplianceEventContext) => Promise<void>
}

interface HandlerResult {
  status: ControlStatus
  gap?: string
  details?: Record<string, unknown>
}

export class PoliciesService {
  private readonly now: () => number
  private readonly emit: NonNullable<PoliciesServiceOptions["emit"]>

  constructor(
    private readonly adapter: ComplianceAdapter,
    private readonly config: ComplianceConfig,
    private readonly options: PoliciesServiceOptions,
  ) {
    this.now = options.now ?? (() => Date.now())
    this.emit = options.emit ?? (async () => {})
  }

  async declare(input: DeclarePolicyInput): Promise<CompliancePolicy> {
    this.assertCapability("policies")
    if (!input.name?.trim()) {
      throw new ComplianceError(COMPLIANCE_ERRORS.POLICY_INVALID, {field: "name"})
    }
    if (!Array.isArray(input.rules) || input.rules.length === 0) {
      throw new ComplianceError(COMPLIANCE_ERRORS.POLICY_INVALID, {field: "rules"})
    }
    const rules = input.rules.map(rule => this.normalizeRule(rule))
    const timestamp = new Date(this.now()).toISOString()
    const policy: CompliancePolicy = {
      id: randomUUID(),
      tenantId: input.tenantId ?? input.actor?.tenantId,
      name: input.name.trim(),
      description: input.description,
      rules,
      severity: input.severity ?? "high",
      enabled: input.enabled ?? true,
      frameworkCodes: input.frameworkCodes,
      metadata: input.metadata,
      createdAt: timestamp,
      updatedAt: timestamp,
    }
    await this.adapter.createPolicy(policy)
    await this.options.audit.record({
      action: "policy.declare",
      outcome: "success",
      resourceType: "policy",
      resourceId: policy.id,
      actor: input.actor,
      context: {name: policy.name, rules: rules.length, severity: policy.severity},
    })
    await this.emit("CompliancePolicyDeclared", {
      policyId: policy.id,
      name: policy.name,
      rules: rules.length,
      severity: policy.severity,
    }, input.actor)
    return policy
  }

  async get(id: string, tenantId?: string): Promise<CompliancePolicy> {
    this.assertCapability("policies")
    const policy = await this.adapter.getPolicy(id)
    if (!policy) throw new ComplianceError(COMPLIANCE_ERRORS.POLICY_NOT_FOUND, {policyId: id})
    this.assertTenant(policy.tenantId, tenantId)
    return policy
  }

  async list(filter: PolicyFilter = {}): Promise<CompliancePolicy[]> {
    this.assertCapability("policies")
    return this.adapter.listPolicies(filter)
  }

  async controls(filter: {tenantId?: string; framework?: string; code?: string} = {}): Promise<ControlDefinition[]> {
    this.assertCapability("policies")
    const definitions: ControlDefinition[] = []
    for (const code of this.options.frameworks.enabledCodes) {
      if (filter.framework && filter.framework !== code) continue
      const items = await this.options.frameworks.definitions(code)
      definitions.push(...items.filter(item => !filter.code || item.code === filter.code))
    }
    return definitions
  }

  async controlRuns(filter: ControlRunFilter = {}): Promise<ControlRun[]> {
    this.assertCapability("policies")
    return this.adapter.listControlRuns(filter)
  }

  async evaluate(policyId: string, tenantId?: string): Promise<PolicyEvaluation> {
    this.assertCapability("policies")
    const policy = await this.get(policyId, tenantId)
    const context = await this.options.context(policy.tenantId)
    const results = policy.rules.map(rule => this.evaluateRule(rule, context))
    const status = results.some(result => result.status === "fail")
      ? "fail"
      : results.some(result => result.status === "warn")
        ? "warn"
        : "pass"
    const evidence = await this.options.evidence.record({
      kind: "policy",
      source: "policies.service",
      subjectType: "policy",
      subjectId: policy.id,
      tenantId: policy.tenantId,
      payload: {status, results, policy: policy.name},
    })
    const evaluation: PolicyEvaluation = {
      id: randomUUID(),
      policyId: policy.id,
      tenantId: policy.tenantId,
      status,
      results,
      evaluatedAt: new Date(this.now()).toISOString(),
      evidenceId: evidence.id,
    }
    await this.options.audit.record({
      action: "policy.evaluate",
      outcome: status === "fail" ? "failure" : "success",
      resourceType: "policy",
      resourceId: policy.id,
      actor: {tenantId: policy.tenantId},
      context: {status},
    })
    return evaluation
  }

  async runControls(input: RunControlsInput = {}): Promise<ControlRun[]> {
    this.assertCapability("policies")
    const codes = input.framework
      ? [input.framework]
      : this.options.frameworks.enabledCodes
    const context = await this.options.context(input.tenantId)
    const runs: ControlRun[] = []
    for (const code of codes) {
      const definitions = await this.options.frameworks.definitions(code)
      for (const definition of definitions) {
        runs.push(await this.runControl(definition, context, input))
      }
    }
    return runs
  }

  async runControl(
    definition: ControlDefinition,
    context: ControlContext,
    input: RunControlsInput = {},
  ): Promise<ControlRun> {
    const result = this.evaluateHandler(definition.handler, context)
    const tenantId = input.tenantId
    const evidence = await this.options.evidence.record({
      kind: "control",
      source: "policies.service",
      subjectType: "control",
      subjectId: definition.id,
      tenantId,
      actor: input.actor,
      payload: {
        framework: definition.framework,
        code: definition.code,
        version: definition.version,
        status: result.status,
        gap: result.gap,
        details: result.details ?? {},
      },
    })
    const run: ControlRun = {
      id: randomUUID(),
      tenantId,
      controlId: definition.id,
      framework: definition.framework,
      code: definition.code,
      status: result.status,
      gap: result.gap,
      details: result.details,
      evidenceId: evidence.id,
      executedAt: new Date(this.now()).toISOString(),
    }
    await this.adapter.appendControlRun(run)
    await this.options.audit.record({
      action: "control.run",
      outcome: result.status === "fail" ? "failure" : "success",
      resourceType: "control",
      resourceId: definition.id,
      actor: input.actor,
      context: {framework: definition.framework, code: definition.code, status: result.status},
    })
    await this.emit("ComplianceControlRun", {
      controlId: definition.id,
      framework: definition.framework,
      code: definition.code,
      status: result.status,
      evidenceId: evidence.id,
    }, input.actor)
    return run
  }

  private evaluateHandler(handler: string, context: ControlContext): HandlerResult {
    switch (handler) {
      case "classification.coverage": {
        const missing = context.classificationScan.unclassified.length
        return missing === 0
          ? {status: "pass", details: {assets: context.assets.length}}
          : {
              status: "fail",
              gap: `${missing} ressource(s) non classifiée(s).`,
              details: {missing},
            }
      }
      case "classification.purpose": {
        const invalid = context.classifications.filter(item => !item.purpose || !item.legalBasis)
        if (invalid.length > 0) {
          return {status: "fail", gap: `${invalid.length} classification(s) sans finalité ou base légale.`, details: {invalid: invalid.length}}
        }
        if (context.classifications.length === 0) {
          return {status: "warn", gap: "Aucune classification déclarée."}
        }
        return {status: "pass", details: {classifications: context.classifications.length}}
      }
      case "retention.coverage": {
        const sensitive = context.classifications.filter(item =>
          item.level === "pii" || item.level === "sensitive" || item.level === "secret")
        const missing = sensitive.filter(classification => !context.retentionPolicies.some(policy =>
          policy.enabled
          && (!policy.module || policy.module === classification.module)
          && (!policy.resource || policy.resource === classification.resource)
          && (!policy.field || policy.field === classification.field)))
        return missing.length === 0
          ? {status: "pass", details: {policies: context.retentionPolicies.length}}
          : {
              status: "fail",
              gap: `${missing.length} donnée(s) sensible(s) sans politique de rétention.`,
              details: {missing: missing.length},
            }
      }
      case "retention.overdue": {
        const overdue = context.retentionDue.filter(execution => execution.dueAt < new Date(this.now()).toISOString())
        return overdue.length === 0
          ? {status: "pass", details: {due: context.retentionDue.length}}
          : {status: "fail", gap: `${overdue.length} échéance(s) de rétention dépassée(s).`, details: {overdue: overdue.length}}
      }
      case "dsr.overdue":
        return context.dsrSummary.overdue === 0
          ? {status: "pass", details: {dsr: context.dsrSummary.total}}
          : {status: "fail", gap: `${context.dsrSummary.overdue} demande(s) DSR en retard.`, details: {overdue: context.dsrSummary.overdue}}
      case "dsr.identity": {
        const invalid = context.dsr.filter(request =>
          request.status === "completed" && !request.identity.verified)
        return invalid.length === 0
          ? {status: "pass", details: {dsr: context.dsr.length}}
          : {status: "fail", gap: `${invalid.length} demande(s) clôturée(s) sans vérification d'identité.`, details: {invalid: invalid.length}}
      }
      case "evidence.integrity":
        if (context.evidence.total === 0) return {status: "warn", gap: "Aucune preuve enregistrée."}
        return context.evidence.invalid === 0
          ? {status: "pass", details: {...context.evidence}}
          : {status: "fail", gap: `${context.evidence.invalid} preuve(s) invalide(s).`, details: {...context.evidence}}
      case "residency.legal-basis": {
        const invalid = context.transfers.filter(transfer => transfer.approved && !transfer.legalBasis)
        return invalid.length === 0
          ? {status: "pass", details: {transfers: context.transfers.length}}
          : {status: "fail", gap: `${invalid.length} transfert(s) sans base légale.`, details: {invalid: invalid.length}}
      }
      case "residency.location": {
        if (!this.config.residency.enforce) {
          return {status: "pass", details: {enforced: false}}
        }
        const missing = context.assets.filter(asset => !context.locations.some(location =>
          location.module === asset.module && location.resource === asset.resource))
        return missing.length === 0
          ? {status: "pass", details: {locations: context.locations.length}}
          : {status: "fail", gap: `${missing.length} ressource(s) sans localisation déclarée.`, details: {missing: missing.length}}
      }
      case "audit.coverage":
        return context.auditEntries > 0
          ? {status: "pass", details: {entries: context.auditEntries}}
          : {status: "warn", gap: "Aucune entrée d'audit enregistrée."}
      case "access.review": {
        const weak = context.classifications.filter(item =>
          (item.level === "sensitive" || item.level === "secret") && !item.encrypted)
        return weak.length === 0
          ? {status: "pass", details: {classifications: context.classifications.length}}
          : {status: "fail", gap: `${weak.length} donnée(s) sensible(s) non chiffrée(s).`, details: {weak: weak.length}}
      }
      case "encryption.coverage": {
        const weak = context.classifications.filter(item =>
          (item.level === "sensitive" || item.level === "secret") && !item.encrypted)
        return weak.length === 0
          ? {status: "pass", details: {classifications: context.classifications.length}}
          : {status: "fail", gap: `${weak.length} donnée(s) sensible(s) non chiffrée(s).`, details: {weak: weak.length}}
      }
      case "incident.response": {
        if (context.dsrSummary.overdue > 0) {
          return {status: "fail", gap: `${context.dsrSummary.overdue} DSR en retard.`}
        }
        const overdue = context.retentionDue.filter(execution => execution.dueAt < new Date(this.now()).toISOString())
        return overdue.length === 0
          ? {status: "pass", details: {dsr: context.dsrSummary.total, retention: context.retentionDue.length}}
          : {status: "fail", gap: `${overdue.length} rétention(s) en retard.`}
      }
      case "policy.compliance": {
        const enabled = context.policies.filter(policy => policy.enabled)
        if (enabled.length === 0) {
          return {status: "warn", gap: "Aucune politique active déclarée."}
        }
        const failing = enabled.filter(policy =>
          policy.rules.some(rule => this.evaluateRule(rule, context).status === "fail"))
        return failing.length === 0
          ? {status: "pass", details: {policies: enabled.length}}
          : {status: "fail", gap: `${failing.length} politique(s) en échec.`, details: {failing: failing.length}}
      }
      default:
        return {status: "not-run", gap: `Handler de contrôle inconnu : ${handler}.`}
    }
  }

  private evaluateRule(rule: PolicyRule, context: ControlContext): PolicyRuleResult {
    const actual = readPath(context as unknown as Record<string, unknown>, rule.field)
    let passed = false
    switch (rule.operator) {
      case "eq":
        passed = actual === rule.value
        break
      case "neq":
        passed = actual !== rule.value
        break
      case "in":
        passed = Array.isArray(rule.value) && rule.value.includes(actual as never)
        break
      case "exists":
        passed = actual !== undefined && actual !== null
        break
      case "lte":
        passed = typeof actual === "number" && typeof rule.value === "number" && actual <= rule.value
        break
      case "gte":
        passed = typeof actual === "number" && typeof rule.value === "number" && actual >= rule.value
        break
      case "matches":
        try {
          passed = new RegExp(String(rule.value)).test(String(actual ?? ""))
        } catch {
          passed = false
        }
        break
    }
    return {
      ruleId: rule.id,
      status: passed ? "pass" : "fail",
      message: passed ? rule.message ?? "Règle satisfaite." : rule.message ?? "Règle non satisfaite.",
      actual,
    }
  }

  private normalizeRule(rule: PolicyRule): PolicyRule {
    if (!rule.kind || !rule.field || !rule.operator) {
      throw new ComplianceError(COMPLIANCE_ERRORS.POLICY_INVALID, {field: "rule"})
    }
    return {
      id: rule.id ?? randomUUID(),
      kind: rule.kind,
      field: rule.field,
      operator: rule.operator,
      value: rule.value,
      message: rule.message,
    }
  }

  private assertCapability(capability: "policies"): void {
    if (!this.config.capabilities.includes(capability)) {
      throw new ComplianceError(COMPLIANCE_ERRORS.CAPABILITY_DISABLED, {capability})
    }
  }

  private assertTenant(resourceTenant: string | undefined, requested?: string): void {
    if (resourceTenant !== undefined && requested !== undefined && resourceTenant !== requested) {
      throw new ComplianceError(COMPLIANCE_ERRORS.TENANT_FORBIDDEN, {resource: "policy"})
    }
  }
}

function readPath(value: Record<string, unknown>, path: string): unknown {
  return path.split(".").reduce<unknown>((current, segment) => {
    if (current === null || current === undefined || typeof current !== "object") return undefined
    return (current as Record<string, unknown>)[segment]
  }, value)
}
