import {randomUUID} from "node:crypto"
import type {
  AssetFilter,
  Classification,
  ClassificationFilter,
  ClassificationLevel,
  ClassificationScanResult,
  ClassifyInput,
  ComplianceAdapter,
  ComplianceConfig,
  ComplianceEventContext,
  ComplianceFinding,
  DataAsset,
  DeclareAssetInput,
  MaskingStrategy,
} from "../types.ts"
import {COMPLIANCE_ERRORS, ComplianceError} from "../errors.ts"
import {ComplianceAuditService} from "./audit.ts"
import {ComplianceHookRegistry} from "./hooks.ts"
import {sha256} from "./evidence.ts"

const LEVELS: ClassificationLevel[] = ["public", "internal", "pii", "sensitive", "secret"]
const MASKINGS: MaskingStrategy[] = ["none", "partial", "full", "email", "hash"]

export interface ClassificationServiceOptions {
  audit: ComplianceAuditService
  hooks: ComplianceHookRegistry
  now?: () => number
  emit?: (name: string, payload: Record<string, unknown>, context?: ComplianceEventContext) => Promise<void>
}

export class ClassificationService {
  private readonly now: () => number
  private readonly emit: NonNullable<ClassificationServiceOptions["emit"]>

  constructor(
    private readonly adapter: ComplianceAdapter,
    private readonly config: ComplianceConfig,
    private readonly options: ClassificationServiceOptions,
  ) {
    this.now = options.now ?? (() => Date.now())
    this.emit = options.emit ?? (async () => {})
  }

  async declareAsset(input: DeclareAssetInput): Promise<DataAsset> {
    this.assertCapability("data-classification")
    this.assertTenant(input.tenantId, input.actor?.tenantId)
    if (!input.module?.trim() || !input.resource?.trim()) {
      throw new ComplianceError(COMPLIANCE_ERRORS.CLASSIFICATION_INVALID, {field: "module/resource"})
    }
    const timestamp = new Date(this.now()).toISOString()
    const existing = await this.findAsset(input.module, input.resource, input.field, input.tenantId)
    if (existing) {
      existing.kind = input.kind ?? existing.kind
      existing.ownerId = input.ownerId ?? existing.ownerId
      existing.metadata = input.metadata ?? existing.metadata
      existing.updatedAt = timestamp
      await this.adapter.updateAsset(existing)
      return existing
    }
    const asset: DataAsset = {
      id: randomUUID(),
      tenantId: input.tenantId ?? input.actor?.tenantId,
      module: input.module.trim(),
      resource: input.resource.trim(),
      field: input.field?.trim() || undefined,
      kind: input.kind ?? "resource",
      ownerId: input.ownerId ?? input.actor?.actorId,
      metadata: input.metadata,
      createdAt: timestamp,
      updatedAt: timestamp,
    }
    await this.adapter.createAsset(asset)
    return asset
  }

  async classify(input: ClassifyInput): Promise<Classification> {
    this.assertCapability("data-classification")
    this.assertTenant(input.tenantId, input.actor?.tenantId)
    if (!input.module?.trim() || !input.resource?.trim()) {
      throw new ComplianceError(COMPLIANCE_ERRORS.CLASSIFICATION_INVALID, {field: "module/resource"})
    }
    if (!LEVELS.includes(input.level)) {
      throw new ComplianceError(COMPLIANCE_ERRORS.CLASSIFICATION_INVALID, {
        field: "level",
        value: input.level,
        allowed: LEVELS,
      })
    }
    if (this.config.classification.requirePurpose && !input.purpose?.trim()) {
      throw new ComplianceError(COMPLIANCE_ERRORS.CLASSIFICATION_INVALID, {
        field: "purpose",
        hint: "Déclarez la finalité du traitement (fail-closed).",
      })
    }
    if (this.config.classification.requireLegalBasis && !input.legalBasis?.trim()) {
      throw new ComplianceError(COMPLIANCE_ERRORS.CLASSIFICATION_INVALID, {
        field: "legalBasis",
        hint: "Déclarez la base légale du traitement (fail-closed).",
      })
    }
    if (input.retentionDays !== undefined) {
      if (!Number.isFinite(input.retentionDays) || input.retentionDays < 1 || input.retentionDays > this.config.retention.maxDurationDays) {
        throw new ComplianceError(COMPLIANCE_ERRORS.RETENTION_DURATION_INVALID, {
          field: "retentionDays",
          value: input.retentionDays,
          max: this.config.retention.maxDurationDays,
        })
      }
    }
    if (input.masking && !MASKINGS.includes(input.masking)) {
      throw new ComplianceError(COMPLIANCE_ERRORS.CLASSIFICATION_INVALID, {
        field: "masking",
        value: input.masking,
        allowed: MASKINGS,
      })
    }

    const tenantId = input.tenantId ?? input.actor?.tenantId
    const asset = await this.declareAsset({
      module: input.module,
      resource: input.resource,
      field: input.field,
      kind: input.kind,
      tenantId,
      ownerId: input.ownerId,
      metadata: input.metadata,
      actor: input.actor,
    })
    const timestamp = new Date(this.now()).toISOString()
    const existing = await this.adapter.listClassifications({assetId: asset.id, tenantId})
    const previous = existing[0]
    const propagation = {
      ...this.config.classification.propagation,
      ...(input.propagation ?? {}),
    }
    const classification: Classification = {
      id: previous?.id ?? randomUUID(),
      tenantId,
      assetId: asset.id,
      module: asset.module,
      resource: asset.resource,
      field: asset.field,
      level: input.level,
      purpose: input.purpose.trim(),
      legalBasis: input.legalBasis.trim(),
      retentionDays: input.retentionDays ?? previous?.retentionDays,
      masking: input.masking ?? previous?.masking ?? this.defaultMasking(input.level),
      encrypted: input.encrypted ?? previous?.encrypted ?? this.defaultEncrypted(input.level),
      propagation,
      ownerId: input.ownerId ?? previous?.ownerId ?? input.actor?.actorId,
      metadata: input.metadata ?? previous?.metadata,
      createdAt: previous?.createdAt ?? timestamp,
      updatedAt: timestamp,
    }
    if (previous) await this.adapter.updateClassification(classification)
    else await this.adapter.createClassification(classification)

    const actor: ComplianceEventContext = {
      tenantId,
      actorId: input.actor?.actorId,
      correlationId: input.actor?.correlationId,
    }
    await this.options.audit.record({
      action: "classification.declare",
      outcome: "success",
      resourceType: "classification",
      resourceId: classification.id,
      actor,
      context: {module: classification.module, resource: classification.resource, level: classification.level},
    })
    await this.emit("ComplianceClassificationDeclared", {
      classificationId: classification.id,
      assetId: asset.id,
      module: classification.module,
      resource: classification.resource,
      field: classification.field,
      level: classification.level,
    }, actor)

    if (propagation.hooks) {
      const targets = await this.options.hooks.notifyClassification({
        classification,
        tenantId,
        actorId: input.actor?.actorId,
        correlationId: input.actor?.correlationId,
      })
      if (targets.length > 0) {
        classification.propagatedAt = timestamp
        await this.adapter.updateClassification(classification)
        await this.options.audit.record({
          action: "classification.propagate",
          outcome: "success",
          resourceType: "classification",
          resourceId: classification.id,
          actor,
          context: {targets},
        })
        await this.emit("ComplianceClassificationPropagated", {
          classificationId: classification.id,
          module: classification.module,
          targets,
        }, actor)
      }
    }
    return classification
  }

  async get(id: string, tenantId?: string): Promise<Classification> {
    this.assertCapability("data-classification")
    const classification = await this.adapter.getClassification(id)
    if (!classification) {
      throw new ComplianceError(COMPLIANCE_ERRORS.CLASSIFICATION_NOT_FOUND, {classificationId: id})
    }
    this.assertTenant(classification.tenantId, tenantId)
    return classification
  }

  async find(
    module: string,
    resource: string,
    field?: string,
    tenantId?: string,
  ): Promise<Classification | null> {
    const matches = await this.adapter.listClassifications({
      module,
      resource,
      field,
      tenantId,
    })
    return matches[0] ?? null
  }

  async require(
    module: string,
    resource: string,
    field?: string,
    tenantId?: string,
  ): Promise<Classification> {
    const classification = await this.find(module, resource, field, tenantId)
    if (!classification) {
      throw new ComplianceError(COMPLIANCE_ERRORS.CLASSIFICATION_NOT_FOUND, {module, resource, field})
    }
    return classification
  }

  async list(filter: ClassificationFilter = {}): Promise<Classification[]> {
    this.assertCapability("data-classification")
    return this.adapter.listClassifications(filter)
  }

  async assets(filter: AssetFilter = {}): Promise<DataAsset[]> {
    this.assertCapability("data-classification")
    return this.adapter.listAssets(filter)
  }

  mask(classification: Classification, value: string): string {
    switch (classification.masking) {
      case "partial":
        if (value.length <= 2) return "[REDACTED]"
        return `${value[0]}${"*".repeat(Math.max(1, value.length - 2))}${value[value.length - 1]}`
      case "full":
        return "[REDACTED]"
      case "email": {
        const [local, domain] = value.split("@")
        if (!domain) return "[REDACTED]"
        return `${local.slice(0, 1)}***@${domain}`
      }
      case "hash":
        return `sha256:${sha256(value)}`
      case "none":
      default:
        return value
    }
  }

  async maskValue(
    module: string,
    resource: string,
    field: string | undefined,
    value: string,
    tenantId?: string,
  ): Promise<string> {
    const classification = await this.find(module, resource, field, tenantId)
    if (!classification) return this.config.policies.strict ? "[UNCLASSIFIED]" : value
    return this.mask(classification, value)
  }

  async scan(tenantId?: string): Promise<ClassificationScanResult> {
    this.assertCapability("data-classification")
    const assets = await this.adapter.listAssets(tenantId ? {tenantId} : {})
    const classifications = await this.adapter.listClassifications(tenantId ? {tenantId} : {})
    const classified = new Set(classifications.map(item => item.assetId))
    const unclassified = assets.filter(asset => !classified.has(asset.id))
    const byLevel = {public: 0, internal: 0, pii: 0, sensitive: 0, secret: 0}
    for (const classification of classifications) byLevel[classification.level] += 1

    const findings: ComplianceFinding[] = unclassified.map(asset => ({
      id: `classification-unclassified:${asset.id}`,
      code: "COMPLIANCE_CLASSIFICATION_MISSING",
      severity: "high",
      message: `La ressource ${asset.module}.${asset.resource}${asset.field ? `.${asset.field}` : ""} n'est pas classifiée.`,
      subjectType: "asset",
      subjectId: asset.id,
      tenantId: asset.tenantId,
      remediation: "Déclarez une classification avec une finalité et une base légale.",
    }))
    for (const classification of classifications) {
      if (classification.encrypted === false && (classification.level === "sensitive" || classification.level === "secret")) {
        findings.push({
          id: `classification-unencrypted:${classification.id}`,
          code: "COMPLIANCE_CLASSIFICATION_UNENCRYPTED",
          severity: "critical",
          message: `La donnée ${classification.module}.${classification.resource} est ${classification.level} mais non chiffrée.`,
          subjectType: "classification",
          subjectId: classification.id,
          tenantId: classification.tenantId,
          remediation: "Activez le chiffrement via @raiton/vault.",
        })
      }
    }

    await this.options.audit.record({
      action: "classification.scan",
      outcome: findings.some(item => item.severity === "high" || item.severity === "critical") ? "failure" : "success",
      resourceType: "classification",
      resourceId: "scan",
      actor: {tenantId},
      context: {assets: assets.length, classifications: classifications.length, unclassified: unclassified.length},
    })
    return {
      assets: assets.length,
      classifications: classifications.length,
      unclassified,
      byLevel,
      findings,
    }
  }

  private async findAsset(
    module: string,
    resource: string,
    field?: string,
    tenantId?: string,
  ): Promise<DataAsset | null> {
    const assets = await this.adapter.listAssets({module, resource, tenantId})
    return assets.find(asset => (asset.field ?? undefined) === (field ?? undefined)) ?? null
  }

  private defaultMasking(level: ClassificationLevel): MaskingStrategy {
    if (level === "secret") return "hash"
    if (level === "pii") return "email"
    if (level === "sensitive") return "full"
    return "none"
  }

  private defaultEncrypted(level: ClassificationLevel): boolean {
    return level === "sensitive" || level === "secret"
  }

  private assertCapability(capability: "data-classification"): void {
    if (!this.config.capabilities.includes(capability)) {
      throw new ComplianceError(COMPLIANCE_ERRORS.CAPABILITY_DISABLED, {capability})
    }
  }

  private assertTenant(resourceTenant: string | undefined, requested?: string): void {
    if (resourceTenant !== undefined && requested !== undefined && resourceTenant !== requested) {
      throw new ComplianceError(COMPLIANCE_ERRORS.TENANT_FORBIDDEN, {resource: "classification"})
    }
  }
}
