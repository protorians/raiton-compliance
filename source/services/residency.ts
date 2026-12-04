import {randomUUID} from "node:crypto"
import type {
  ComplianceAdapter,
  ComplianceConfig,
  ComplianceEventContext,
  ComplianceFinding,
  DataTransfer,
  DeclareLocationInput,
  DeclareResidencyRuleInput,
  ResidencyAuditResult,
  ResidencyCheck,
  ResidencyLocation,
  ResidencyLocationFilter,
  ResidencyRule,
  ResidencyRuleFilter,
  TransferFilter,
  TransferInput,
} from "../types.ts"
import {COMPLIANCE_ERRORS, ComplianceError} from "../errors.ts"
import {ComplianceAuditService} from "./audit.ts"
import {EvidenceService} from "./evidence.ts"

export interface ResidencyServiceOptions {
  audit: ComplianceAuditService
  evidence: EvidenceService
  now?: () => number
  emit?: (name: string, payload: Record<string, unknown>, context?: ComplianceEventContext) => Promise<void>
}

export interface ResidencyCheckInput {
  region: string
  targetRegion?: string
  purpose?: string
  legalBasis?: string
  tenantId?: string
}

export class ResidencyService {
  private readonly now: () => number
  private readonly emit: NonNullable<ResidencyServiceOptions["emit"]>

  constructor(
    private readonly adapter: ComplianceAdapter,
    private readonly config: ComplianceConfig,
    private readonly options: ResidencyServiceOptions,
  ) {
    this.now = options.now ?? (() => Date.now())
    this.emit = options.emit ?? (async () => {})
  }

  async declareRule(input: DeclareResidencyRuleInput): Promise<ResidencyRule> {
    this.assertCapability("data-residency")
    if (!input.region?.trim()) {
      throw new ComplianceError(COMPLIANCE_ERRORS.CONFIG_INVALID, {field: "region"})
    }
    const allowedRegions = input.allowedRegions ?? [input.region.trim()]
    const deniedRegions = input.deniedRegions ?? []
    if (allowedRegions.some(region => !region.trim()) || deniedRegions.some(region => !region.trim())) {
      throw new ComplianceError(COMPLIANCE_ERRORS.CONFIG_INVALID, {field: "regions"})
    }
    const timestamp = new Date(this.now()).toISOString()
    const rule: ResidencyRule = {
      id: randomUUID(),
      tenantId: input.tenantId ?? input.actor?.tenantId,
      region: input.region.trim(),
      purpose: input.purpose,
      allowedRegions: allowedRegions.map(region => region.trim()),
      deniedRegions: deniedRegions.map(region => region.trim()),
      transferBasis: input.transferBasis,
      enforce: input.enforce ?? this.config.residency.enforce,
      metadata: input.metadata,
      createdAt: timestamp,
      updatedAt: timestamp,
    }
    await this.adapter.createResidencyRule(rule)
    await this.options.audit.record({
      action: "residency.declare",
      outcome: "success",
      resourceType: "residency-rule",
      resourceId: rule.id,
      actor: input.actor,
      context: {region: rule.region, allowedRegions: rule.allowedRegions, enforce: rule.enforce},
    })
    await this.emit("ComplianceResidencyDeclared", {
      ruleId: rule.id,
      region: rule.region,
      enforce: rule.enforce,
    }, input.actor ?? {tenantId: rule.tenantId})
    return rule
  }

  async getRule(id: string, tenantId?: string): Promise<ResidencyRule> {
    const rule = await this.adapter.getResidencyRule(id)
    if (!rule) throw new ComplianceError(COMPLIANCE_ERRORS.RESIDENCY_RULE_NOT_FOUND, {ruleId: id})
    this.assertTenant(rule.tenantId, tenantId)
    return rule
  }

  async rules(filter: ResidencyRuleFilter = {}): Promise<ResidencyRule[]> {
    this.assertCapability("data-residency")
    return this.adapter.listResidencyRules(filter)
  }

  async declareLocation(input: DeclareLocationInput): Promise<ResidencyLocation> {
    this.assertCapability("data-residency")
    if (!input.module?.trim() || !input.resource?.trim() || !input.region?.trim()) {
      throw new ComplianceError(COMPLIANCE_ERRORS.CONFIG_INVALID, {field: "module/resource/region"})
    }
    const tenantId = input.tenantId ?? input.actor?.tenantId
    const existing = (await this.adapter.listLocations({
      module: input.module,
      resource: input.resource,
      tenantId,
    })).find(location => (location.field ?? undefined) === (input.field ?? undefined))
    const timestamp = new Date(this.now()).toISOString()
    if (existing) {
      existing.field = input.field
      existing.region = input.region.trim()
      existing.updatedAt = timestamp
      await this.adapter.updateLocation(existing)
      return existing
    }
    const location: ResidencyLocation = {
      id: randomUUID(),
      tenantId,
      module: input.module.trim(),
      resource: input.resource.trim(),
      field: input.field,
      region: input.region.trim(),
      createdAt: timestamp,
      updatedAt: timestamp,
    }
    await this.adapter.createLocation(location)
    await this.options.audit.record({
      action: "residency.location",
      outcome: "success",
      resourceType: "residency-location",
      resourceId: location.id,
      actor: input.actor,
      context: {module: location.module, resource: location.resource, region: location.region},
    })
    return location
  }

  async locations(filter: ResidencyLocationFilter = {}): Promise<ResidencyLocation[]> {
    this.assertCapability("data-residency")
    return this.adapter.listLocations(filter)
  }

  async check(input: ResidencyCheckInput): Promise<ResidencyCheck> {
    this.assertCapability("data-residency")
    if (!input.region?.trim()) {
      throw new ComplianceError(COMPLIANCE_ERRORS.CONFIG_INVALID, {field: "region"})
    }
    const target = input.targetRegion?.trim() || input.region.trim()
    if (target === input.region.trim()) {
      return {allowed: true, reason: "same-region"}
    }
    const rule = await this.resolveRule(input.region, input.tenantId, input.purpose)
    if (!rule) {
      if (this.config.residency.enforce) {
        return {allowed: false, reason: "no-rule"}
      }
      return {
        allowed: this.config.residency.allowedRegions.includes(target) || this.config.residency.allowedRegions.length === 0,
        reason: "default",
        legalBasis: input.legalBasis,
      }
    }
    if (rule.deniedRegions.includes(target)) {
      return {allowed: false, reason: "denied-region", ruleId: rule.id}
    }
    if (rule.region === target || rule.allowedRegions.includes(target)) {
      return {allowed: true, reason: "allowed-region", ruleId: rule.id}
    }
    const basis = input.legalBasis ?? rule.transferBasis
    if (!basis) {
      return {allowed: false, reason: "legal-basis-required", ruleId: rule.id}
    }
    return {allowed: true, reason: "transfer-basis", ruleId: rule.id, legalBasis: basis}
  }

  async transfer(input: TransferInput): Promise<DataTransfer> {
    this.assertCapability("data-residency")
    if (!input.fromRegion?.trim() || !input.toRegion?.trim() || !input.purpose?.trim()) {
      throw new ComplianceError(COMPLIANCE_ERRORS.CONFIG_INVALID, {field: "fromRegion/toRegion/purpose"})
    }
    const check = await this.check({
      region: input.fromRegion,
      targetRegion: input.toRegion,
      purpose: input.purpose,
      legalBasis: input.legalBasis,
      tenantId: input.tenantId,
    })
    const timestamp = new Date(this.now()).toISOString()
    const transfer: DataTransfer = {
      id: randomUUID(),
      tenantId: input.tenantId ?? input.actor?.tenantId,
      fromRegion: input.fromRegion,
      toRegion: input.toRegion,
      purpose: input.purpose,
      legalBasis: input.legalBasis ?? check.legalBasis,
      resourceType: input.resourceType,
      resourceId: input.resourceId,
      approved: check.allowed,
      reason: check.reason,
      actorId: input.actor?.actorId,
      createdAt: timestamp,
    }
    const evidence = await this.options.evidence.record({
      kind: "transfer",
      source: "residency.service",
      subjectType: "transfer",
      subjectId: transfer.id,
      tenantId: transfer.tenantId,
      actor: input.actor,
      payload: {
        outcome: check.allowed ? "approved" : "denied",
        fromRegion: transfer.fromRegion,
        toRegion: transfer.toRegion,
        purpose: transfer.purpose,
        legalBasis: transfer.legalBasis,
        reason: transfer.reason,
        ruleId: check.ruleId,
      },
    })
    transfer.evidenceId = evidence.id
    await this.adapter.createTransfer(transfer)
    await this.options.audit.record({
      action: check.allowed ? "residency.transfer" : "residency.deny",
      outcome: check.allowed ? "success" : "denied",
      resourceType: "transfer",
      resourceId: transfer.id,
      actor: input.actor,
      context: {
        fromRegion: transfer.fromRegion,
        toRegion: transfer.toRegion,
        purpose: transfer.purpose,
        reason: transfer.reason,
      },
    })
    if (check.allowed) {
      await this.emit("ComplianceTransferApproved", {
        transferId: transfer.id,
        fromRegion: transfer.fromRegion,
        toRegion: transfer.toRegion,
        purpose: transfer.purpose,
      }, input.actor ?? {tenantId: transfer.tenantId})
      return transfer
    }
    await this.emit("ComplianceTransferDenied", {
      transferId: transfer.id,
      fromRegion: transfer.fromRegion,
      toRegion: transfer.toRegion,
      reason: transfer.reason,
    }, input.actor ?? {tenantId: transfer.tenantId})
    if (check.reason === "legal-basis-required") {
      throw new ComplianceError(COMPLIANCE_ERRORS.RESIDENCY_BASIS_REQUIRED, {transferId: transfer.id})
    }
    throw new ComplianceError(COMPLIANCE_ERRORS.RESIDENCY_TRANSFER_DENIED, {
      transferId: transfer.id,
      reason: check.reason,
    })
  }

  async transfers(filter: TransferFilter = {}): Promise<DataTransfer[]> {
    this.assertCapability("data-residency")
    return this.adapter.listTransfers(filter)
  }

  async audit(tenantId?: string): Promise<ResidencyAuditResult> {
    this.assertCapability("data-residency")
    const locations = await this.adapter.listLocations(tenantId ? {tenantId} : {})
    const violations: ResidencyAuditResult["violations"] = []
    const findings: ComplianceFinding[] = []
    for (const location of locations) {
      const check = await this.checkLocation(location)
      if (!check.allowed) {
        violations.push({location, check})
        findings.push({
          id: `residency-violation:${location.id}`,
          code: "COMPLIANCE_RESIDENCY_VIOLATION",
          severity: "high",
          message: `La ressource ${location.module}.${location.resource} est située dans ${location.region} sans base de résidence valide.`,
          subjectType: "residency-location",
          subjectId: location.id,
          tenantId: location.tenantId,
          remediation: "Déclarez une règle de résidence ou déplacez la ressource.",
        })
      }
    }
    return {locations: locations.length, violations, findings}
  }

  private async checkLocation(location: ResidencyLocation): Promise<ResidencyCheck> {
    const rule = await this.resolveRule(location.region, location.tenantId)
    if (!rule) {
      return this.config.residency.enforce
        ? {allowed: false, reason: "no-rule"}
        : {allowed: true, reason: "default"}
    }
    if (rule.deniedRegions.includes(location.region)) {
      return {allowed: false, reason: "denied-region", ruleId: rule.id}
    }
    if (rule.region === location.region || rule.allowedRegions.includes(location.region)) {
      return {allowed: true, reason: "allowed-region", ruleId: rule.id}
    }
    return {allowed: false, reason: "region-not-allowed", ruleId: rule.id}
  }

  private async resolveRule(region: string, tenantId?: string, purpose?: string): Promise<ResidencyRule | null> {
    let rules = await this.adapter.listResidencyRules({region, tenantId})
    if (rules.length === 0) {
      // A rule declared for the tenant's home region also governs other
      // regions through its allowed/denied lists.
      rules = await this.adapter.listResidencyRules({tenantId})
    }
    const matching = rules.filter(rule => !rule.purpose || !purpose || rule.purpose === purpose)
    matching.sort((left, right) => {
      const leftTenant = left.tenantId ? 1 : 0
      const rightTenant = right.tenantId ? 1 : 0
      if (leftTenant !== rightTenant) return rightTenant - leftTenant
      const leftPurpose = left.purpose ? 1 : 0
      const rightPurpose = right.purpose ? 1 : 0
      return rightPurpose - leftPurpose
    })
    return matching[0] ?? null
  }

  private assertCapability(capability: "data-residency"): void {
    if (!this.config.capabilities.includes(capability)) {
      throw new ComplianceError(COMPLIANCE_ERRORS.CAPABILITY_DISABLED, {capability})
    }
  }

  private assertTenant(resourceTenant: string | undefined, requested?: string): void {
    if (resourceTenant !== undefined && requested !== undefined && resourceTenant !== requested) {
      throw new ComplianceError(COMPLIANCE_ERRORS.TENANT_FORBIDDEN, {resource: "residency"})
    }
  }
}
