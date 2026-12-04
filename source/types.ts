/**
 * Public contracts of @raiton/compliance.
 *
 * The module turns declared compliance policies into executable controls:
 * classification, retention, data-subject requests, policies, evidence,
 * reports, framework mappings and data residency. It orchestrates the host
 * Raiton runtime and never reimplements auth, crypto, queues or workflow.
 */

// ---------------------------------------------------------------------------
// Capabilities
// ---------------------------------------------------------------------------

export const CAPABILITIES = [
  "foundation",
  "data-classification",
  "retention",
  "dsr",
  "policies",
  "evidence",
  "reports",
  "frameworks",
  "data-residency",
] as const

export type CapabilityId = (typeof CAPABILITIES)[number]

export const CAPABILITY_CODES = {
  foundation: "001",
  "data-classification": "002",
  retention: "003",
  dsr: "004",
  policies: "005",
  evidence: "006",
  reports: "007",
  frameworks: "008",
  "data-residency": "009",
} as const

export type CapabilityCode = (typeof CAPABILITY_CODES)[CapabilityId]
export type CapabilityInput = CapabilityId | CapabilityCode | string

export interface CapabilityDefinition {
  id: CapabilityId
  code: CapabilityCode
  label: string
  summary: string
  requires: readonly CapabilityId[]
  aliases: readonly string[]
  service: string | null
  routes: readonly string[]
  commands: readonly string[]
  mcpTools: readonly string[]
  events: readonly string[]
}

export const CAPABILITY_DEFINITIONS: readonly CapabilityDefinition[] = [
  {
    id: "foundation",
    code: "001",
    label: "Socle et configuration",
    summary: "Noyau, configuration validée, adaptateur, plugin Raiton, diagnostic et cycle de vie.",
    requires: [],
    aliases: ["core", "socle", "base"],
    service: "ComplianceKernel",
    routes: ["/compliance/health"],
    commands: ["init", "doctor", "capabilities", "generate"],
    mcpTools: [],
    events: ["ComplianceStarted", "ComplianceInstallationCompleted"],
  },
  {
    id: "data-classification",
    code: "002",
    label: "Classification des données",
    summary: "Niveaux public, interne, PII, sensible et secret, finalité, base légale et propagation.",
    requires: ["foundation"],
    aliases: ["classification", "classify", "pii"],
    service: "ClassificationService",
    routes: ["/compliance/assets", "/compliance/classifications"],
    commands: ["classify"],
    mcpTools: ["compliance.scan"],
    events: ["ComplianceClassificationDeclared", "ComplianceClassificationPropagated"],
  },
  {
    id: "retention",
    code: "003",
    label: "Rétention",
    summary: "Politiques par domaine, tenant, finalité et base légale, actions et preuves.",
    requires: ["data-classification"],
    aliases: ["retention-policy", "conservation"],
    service: "RetentionService",
    routes: ["/compliance/retention/policies", "/compliance/retention/records", "/compliance/retention/holds", "/compliance/retention/scan", "/compliance/retention/due"],
    commands: ["retention"],
    mcpTools: ["compliance.scan"],
    events: ["ComplianceRetentionDeclared", "ComplianceRetentionTracked", "ComplianceRetentionExecuted", "ComplianceRetentionExtended", "ComplianceRetentionHoldPlaced"],
  },
  {
    id: "dsr",
    code: "004",
    label: "Demandes DSR",
    summary: "Accès, suppression, portabilité et opposition avec vérification, échéance et preuve.",
    requires: ["retention"],
    aliases: ["data-subject-request", "rights", "gdpr-rights"],
    service: "DsrService",
    routes: ["/compliance/dsr", "/compliance/dsr/verify", "/compliance/dsr/process", "/compliance/dsr/reject", "/compliance/dsr/overdue", "/compliance/dsr/export"],
    commands: ["dsr"],
    mcpTools: ["compliance.dsr"],
    events: ["ComplianceDsrOpened", "ComplianceDsrVerified", "ComplianceDsrCompleted", "ComplianceDsrOverdue"],
  },
  {
    id: "policies",
    code: "005",
    label: "Politiques et contrôles",
    summary: "Règles machine-lisibles, contrôles continus et tests de conformité automatisés.",
    requires: ["data-classification"],
    aliases: ["policy", "controls", "rules"],
    service: "PoliciesService",
    routes: ["/compliance/policies", "/compliance/policies/evaluate", "/compliance/controls", "/compliance/controls/run"],
    commands: ["scan"],
    mcpTools: ["compliance.scan"],
    events: ["CompliancePolicyDeclared", "ComplianceControlRun"],
  },
  {
    id: "evidence",
    code: "006",
    label: "Preuves",
    summary: "Preuves horodatées, signées, vérifiables et exportables pour auditeurs.",
    requires: ["policies"],
    aliases: ["proof", "audit-evidence"],
    service: "EvidenceService",
    routes: ["/compliance/evidence", "/compliance/evidence/verify", "/compliance/evidence/revoke"],
    commands: ["evidence"],
    mcpTools: ["compliance.evidence"],
    events: ["ComplianceEvidenceRecorded", "ComplianceEvidenceRevoked"],
  },
  {
    id: "reports",
    code: "007",
    label: "Rapports",
    summary: "Rapports par framework, période et périmètre, avec contrôles, preuves et écarts.",
    requires: ["evidence"],
    aliases: ["reporting", "audit-report"],
    service: "ReportsService",
    routes: ["/compliance/reports", "/compliance/reports/verify"],
    commands: ["report"],
    mcpTools: ["compliance.report"],
    events: ["ComplianceReportGenerated"],
  },
  {
    id: "frameworks",
    code: "008",
    label: "Frameworks",
    summary: "GDPR, HIPAA, PCI-DSS, SOC2, ISO 27001, AI Act et PSD2/SEPA avec mappings versionnés.",
    requires: ["policies"],
    aliases: ["gdpr", "hipaa", "soc2", "iso27001", "ai-act", "psd2"],
    service: "FrameworksService",
    routes: ["/compliance/frameworks"],
    commands: ["report"],
    mcpTools: ["compliance.scan", "compliance.report"],
    events: ["ComplianceFrameworkRegistered"],
  },
  {
    id: "data-residency",
    code: "009",
    label: "Résidence des données",
    summary: "Localisation, transferts, régions et restrictions par tenant et finalité.",
    requires: ["data-classification"],
    aliases: ["residency", "transfers", "regions"],
    service: "ResidencyService",
    routes: ["/compliance/residency/rules", "/compliance/residency/locations", "/compliance/residency/check", "/compliance/residency/transfer", "/compliance/residency/transfers"],
    commands: ["residency"],
    mcpTools: ["compliance.scan"],
    events: ["ComplianceResidencyDeclared", "ComplianceTransferApproved", "ComplianceTransferDenied"],
  },
]

export const CAPABILITY_BY_ID: Readonly<Record<CapabilityId, CapabilityDefinition>> = Object.fromEntries(
  CAPABILITY_DEFINITIONS.map(definition => [definition.id, definition]),
) as Record<CapabilityId, CapabilityDefinition>

export const CAPABILITY_BY_CODE: Readonly<Record<string, CapabilityDefinition>> = Object.fromEntries(
  CAPABILITY_DEFINITIONS.map(definition => [definition.code, definition]),
) as Record<string, CapabilityDefinition>

/** Capabilities with a working implementation in this revision. */
export const IMPLEMENTED_CAPABILITIES: readonly CapabilityId[] = [...CAPABILITIES]

// ---------------------------------------------------------------------------
// Common value objects
// ---------------------------------------------------------------------------

export type ComplianceMode = "single" | "multi"
export type ComplianceErrorOutcome = "success" | "failure" | "denied"
export type LegalBasis = string

export interface ComplianceActor {
  actorId?: string
  tenantId?: string
  scopes?: readonly string[]
  correlationId?: string
}

export interface ComplianceEventContext {
  tenantId?: string
  actorId?: string
  correlationId?: string
}

export interface ComplianceFilterContext {
  tenantId?: string
  actor?: ComplianceActor
}

// ---------------------------------------------------------------------------
// Data classification
// ---------------------------------------------------------------------------

export type ClassificationLevel = "public" | "internal" | "pii" | "sensitive" | "secret"
export type MaskingStrategy = "none" | "partial" | "full" | "email" | "hash"
export type DataAssetKind = "resource" | "field" | "document" | "event"

export interface ClassificationPropagation {
  contract: boolean
  storage: boolean
  logs: boolean
  hooks: boolean
}

export interface DataAsset {
  id: string
  tenantId?: string
  module: string
  resource: string
  field?: string
  kind: DataAssetKind
  ownerId?: string
  metadata?: Record<string, unknown>
  createdAt: string
  updatedAt: string
}

export interface Classification {
  id: string
  tenantId?: string
  assetId: string
  module: string
  resource: string
  field?: string
  level: ClassificationLevel
  purpose: string
  legalBasis: LegalBasis
  retentionDays?: number
  masking: MaskingStrategy
  encrypted: boolean
  propagation: ClassificationPropagation
  ownerId?: string
  metadata?: Record<string, unknown>
  propagatedAt?: string
  createdAt: string
  updatedAt: string
}

export interface DeclareAssetInput {
  module: string
  resource: string
  field?: string
  kind?: DataAssetKind
  tenantId?: string
  ownerId?: string
  metadata?: Record<string, unknown>
  actor?: ComplianceActor
}

export interface ClassifyInput {
  module: string
  resource: string
  field?: string
  kind?: DataAssetKind
  level: ClassificationLevel
  purpose: string
  legalBasis: LegalBasis
  retentionDays?: number
  masking?: MaskingStrategy
  encrypted?: boolean
  propagation?: Partial<ClassificationPropagation>
  tenantId?: string
  ownerId?: string
  metadata?: Record<string, unknown>
  actor?: ComplianceActor
}

export interface ClassificationFilter {
  tenantId?: string
  module?: string
  resource?: string
  field?: string
  level?: ClassificationLevel
  assetId?: string
}

export interface AssetFilter {
  tenantId?: string
  module?: string
  resource?: string
  kind?: DataAssetKind
}

export interface ClassificationScanResult {
  assets: number
  classifications: number
  unclassified: DataAsset[]
  byLevel: Record<ClassificationLevel, number>
  findings: ComplianceFinding[]
}

// ---------------------------------------------------------------------------
// Retention
// ---------------------------------------------------------------------------

export type RetentionTrigger = "created" | "updated" | "last-access" | "fixed-date"
export type RetentionAction = "delete" | "anonymize" | "archive"
export type RetentionExecutionStatus = "pending" | "executed" | "extended" | "held" | "skipped" | "failed"

export interface RetentionPolicy {
  id: string
  tenantId?: string
  name: string
  module?: string
  resource?: string
  field?: string
  purpose?: string
  legalBasis: LegalBasis
  durationDays: number
  trigger: RetentionTrigger
  action: RetentionAction
  exceptions?: string[]
  enabled: boolean
  metadata?: Record<string, unknown>
  createdAt: string
  updatedAt: string
}

export interface RetentionExecution {
  id: string
  tenantId?: string
  policyId: string
  module?: string
  resourceType: string
  resourceId: string
  dueAt: string
  action: RetentionAction
  status: RetentionExecutionStatus
  executedAt?: string
  evidenceId?: string
  hook?: string
  affected?: number
  message?: string
  metadata?: Record<string, unknown>
  createdAt: string
  updatedAt: string
}

export interface RetentionHold {
  id: string
  tenantId?: string
  policyId?: string
  resourceType: string
  resourceId?: string
  reason: string
  legalBasis: LegalBasis
  until?: string
  active: boolean
  createdAt: string
  releasedAt?: string
  metadata?: Record<string, unknown>
}

export interface DeclareRetentionPolicyInput {
  name: string
  module?: string
  resource?: string
  field?: string
  purpose?: string
  legalBasis: LegalBasis
  durationDays: number
  trigger?: RetentionTrigger
  action?: RetentionAction
  exceptions?: string[]
  enabled?: boolean
  tenantId?: string
  metadata?: Record<string, unknown>
  actor?: ComplianceActor
}

export interface TrackRetentionInput {
  policy: string
  resourceType: string
  resourceId: string
  tenantId?: string
  occurredAt?: string
  metadata?: Record<string, unknown>
  actor?: ComplianceActor
}

export interface PlaceRetentionHoldInput {
  policyId?: string
  resourceType: string
  resourceId?: string
  reason: string
  legalBasis: LegalBasis
  until?: string
  tenantId?: string
  metadata?: Record<string, unknown>
  actor?: ComplianceActor
}

export interface RetentionPolicyFilter {
  tenantId?: string
  module?: string
  resource?: string
  enabled?: boolean
}

export interface RetentionExecutionFilter {
  tenantId?: string
  policyId?: string
  status?: RetentionExecutionStatus
  dueBefore?: string
  resourceType?: string
  resourceId?: string
}

export interface RetentionHoldFilter {
  tenantId?: string
  policyId?: string
  resourceType?: string
  resourceId?: string
  active?: boolean
}

export interface RetentionScanResult {
  due: number
  executed: number
  extended: number
  skipped: number
  failed: number
  executions: RetentionExecution[]
  findings: ComplianceFinding[]
}

// ---------------------------------------------------------------------------
// Data-subject requests (DSR)
// ---------------------------------------------------------------------------

export type DsrType = "access" | "erasure" | "portability" | "objection"
export type DsrStatus =
  | "received"
  | "identity-verification"
  | "in-progress"
  | "completed"
  | "rejected"
  | "incomplete"
  | "overdue"

export type DsrIdentityMethod = "email" | "document" | "mfa" | "agent" | "manual"
export type DsrExportFormat = "json" | "csv"

export interface DsrIdentity {
  verified: boolean
  method?: DsrIdentityMethod
  verifiedBy?: string
  verifiedAt?: string
  reference?: string
}

export interface DsrScope {
  modules?: string[]
  resources?: string[]
  from?: string
  to?: string
}

export interface DsrRequest {
  id: string
  tenantId?: string
  type: DsrType
  requesterId: string
  requesterType: "data-subject" | "guardian" | "agent"
  requesterEmail?: string
  assigneeId?: string
  scope: DsrScope
  legalBasis: LegalBasis
  status: DsrStatus
  identity: DsrIdentity
  receivedAt: string
  dueAt: string
  completedAt?: string
  rejectionReason?: string
  exceptions?: string[]
  evidenceIds: string[]
  metadata?: Record<string, unknown>
  createdAt: string
  updatedAt: string
}

export interface DsrExport {
  id: string
  tenantId?: string
  requestId: string
  format: DsrExportFormat
  checksum: string
  itemCount: number
  modules: string[]
  truncated: boolean
  payload: Record<string, unknown>
  evidenceId?: string
  createdAt: string
}

export interface OpenDsrInput {
  type: DsrType
  requesterId: string
  requesterType?: DsrRequest["requesterType"]
  requesterEmail?: string
  assigneeId?: string
  scope?: DsrScope
  legalBasis: LegalBasis
  dueAt?: string
  tenantId?: string
  metadata?: Record<string, unknown>
  actor?: ComplianceActor
}

export interface VerifyDsrIdentityInput {
  request: string
  method: DsrIdentityMethod
  verifiedBy: string
  reference?: string
  tenantId?: string
  actor?: ComplianceActor
}

export interface ProcessDsrInput {
  request: string
  format?: DsrExportFormat
  tenantId?: string
  actor?: ComplianceActor
}

export interface RejectDsrInput {
  request: string
  reason: string
  tenantId?: string
  actor?: ComplianceActor
}

export interface DsrFilter {
  tenantId?: string
  type?: DsrType
  status?: DsrStatus
  requesterId?: string
  overdueBefore?: string
}

export interface DsrExportFilter {
  tenantId?: string
  requestId?: string
}

export interface DsrProcessResult {
  request: DsrRequest
  export?: DsrExport
  complete: boolean
  exceptions: string[]
  evidenceIds: string[]
}

// ---------------------------------------------------------------------------
// Policies and controls
// ---------------------------------------------------------------------------

export type PolicyRuleKind =
  | "classification"
  | "retention"
  | "residency"
  | "dsr"
  | "evidence"
  | "consent"

export type PolicyOperator = "eq" | "neq" | "in" | "exists" | "lte" | "gte" | "matches"

export interface PolicyRule {
  id: string
  kind: PolicyRuleKind
  field: string
  operator: PolicyOperator
  value?: unknown
  message?: string
}

export interface CompliancePolicy {
  id: string
  tenantId?: string
  name: string
  description?: string
  rules: PolicyRule[]
  severity: "low" | "medium" | "high" | "critical"
  enabled: boolean
  frameworkCodes?: FrameworkCode[]
  metadata?: Record<string, unknown>
  createdAt: string
  updatedAt: string
}

export interface DeclarePolicyInput {
  name: string
  description?: string
  rules: PolicyRule[]
  severity?: CompliancePolicy["severity"]
  enabled?: boolean
  frameworkCodes?: FrameworkCode[]
  tenantId?: string
  metadata?: Record<string, unknown>
  actor?: ComplianceActor
}

export interface PolicyFilter {
  tenantId?: string
  enabled?: boolean
}

export interface PolicyEvaluation {
  id: string
  policyId: string
  tenantId?: string
  status: "pass" | "fail" | "warn"
  results: PolicyRuleResult[]
  evaluatedAt: string
  evidenceId?: string
}

export interface PolicyRuleResult {
  ruleId: string
  status: "pass" | "fail" | "warn"
  message: string
  actual?: unknown
}

export type ControlSeverity = "low" | "medium" | "high" | "critical"
export type ControlStatus = "pass" | "fail" | "warn" | "not-applicable" | "not-run"

export interface ControlDefinition {
  id: string
  tenantId?: string
  framework: FrameworkCode
  code: string
  name: string
  description: string
  version: string
  severity: ControlSeverity
  automated: boolean
  handler: string
  deprecatedAt?: string
  metadata?: Record<string, unknown>
  createdAt: string
  updatedAt: string
}

export interface ControlRun {
  id: string
  tenantId?: string
  controlId: string
  framework: FrameworkCode
  code: string
  status: ControlStatus
  gap?: string
  details?: Record<string, unknown>
  evidenceId?: string
  executedAt: string
}

export interface ControlFilter {
  tenantId?: string
  framework?: FrameworkCode
  code?: string
}

export interface ControlRunFilter {
  tenantId?: string
  controlId?: string
  framework?: FrameworkCode
  status?: ControlStatus
  since?: string
  limit?: number
}

export interface RunControlsInput {
  framework?: FrameworkCode
  tenantId?: string
  actor?: ComplianceActor
}

// ---------------------------------------------------------------------------
// Evidence
// ---------------------------------------------------------------------------

export type EvidenceKind =
  | "classification"
  | "retention"
  | "dsr"
  | "control"
  | "report"
  | "residency"
  | "transfer"
  | "policy"
  | "framework"
  | "audit"

export type EvidenceStatus = "valid" | "revoked" | "superseded"

export interface EvidenceSignature {
  algorithm: "ed25519" | "hmac-sha256"
  value: string
  keyId?: string
  publicKey?: string
  signedAt: string
}

export interface Evidence {
  id: string
  tenantId?: string
  kind: EvidenceKind
  source: string
  subjectType: string
  subjectId: string
  status: EvidenceStatus
  digest: string
  signature: EvidenceSignature
  payload: Record<string, unknown>
  actorId?: string
  correlationId?: string
  relatedIds?: string[]
  occurredAt: string
  createdAt: string
  revokedAt?: string
  revokedReason?: string
}

export interface RecordEvidenceInput {
  kind: EvidenceKind
  source: string
  subjectType: string
  subjectId: string
  payload?: Record<string, unknown>
  tenantId?: string
  actorId?: string
  correlationId?: string
  relatedIds?: string[]
  occurredAt?: string
  actor?: ComplianceActor
}

export interface EvidenceFilter {
  tenantId?: string
  kind?: EvidenceKind
  subjectType?: string
  subjectId?: string
  status?: EvidenceStatus
  since?: string
  limit?: number
}

export interface EvidenceVerification {
  valid: boolean
  reason?: string
  evidence?: Evidence
}

export interface EvidenceSummary {
  total: number
  valid: number
  revoked: number
  invalid: number
}

// ---------------------------------------------------------------------------
// Frameworks
// ---------------------------------------------------------------------------

export const FRAMEWORK_CODES = [
  "GDPR",
  "HIPAA",
  "PCI-DSS",
  "SOC2",
  "ISO27001",
  "AI-ACT",
  "PSD2",
] as const

export type FrameworkCode = (typeof FRAMEWORK_CODES)[number]

export interface FrameworkControlDefinition {
  code: string
  name: string
  description: string
  category: string
  severity: ControlSeverity
  automated: boolean
  handler: string
}

export interface Framework {
  code: FrameworkCode
  name: string
  version: string
  description: string
  controls: FrameworkControlDefinition[]
  source: "builtin" | "custom"
  publishedAt: string
  deprecatedAt?: string
  metadata?: Record<string, unknown>
}

export interface RegisterFrameworkInput {
  code: FrameworkCode
  name: string
  version: string
  description: string
  controls: FrameworkControlDefinition[]
  publishedAt?: string
  metadata?: Record<string, unknown>
  actor?: ComplianceActor
}

export interface FrameworkFilter {
  code?: FrameworkCode
  version?: string
}

export interface FrameworkDiff {
  code: FrameworkCode
  fromVersion: string
  toVersion: string
  added: string[]
  removed: string[]
  changed: string[]
}

// ---------------------------------------------------------------------------
// Reports
// ---------------------------------------------------------------------------

export type ReportStatus = "final" | "refused"

export interface ReportPeriod {
  from: string
  to: string
}

export interface ReportGap {
  controlCode: string
  severity: ControlSeverity
  message: string
}

export interface ComplianceReport {
  id: string
  tenantId?: string
  framework: FrameworkCode
  frameworkVersion: string
  period: ReportPeriod
  scope: DsrScope
  status: ReportStatus
  controls: ControlRun[]
  evidenceIds: string[]
  gaps: ReportGap[]
  exceptions: string[]
  generatedAt: string
  generatedBy?: string
  digest: string
  signature: EvidenceSignature
  evidenceId?: string
}

export interface GenerateReportInput {
  framework: FrameworkCode
  from?: string
  to?: string
  tenantId?: string
  scope?: DsrScope
  exceptions?: string[]
  actor?: ComplianceActor
}

export interface ReportFilter {
  tenantId?: string
  framework?: FrameworkCode
  status?: ReportStatus
  since?: string
}

export interface ReportVerification {
  valid: boolean
  reason?: string
  report?: ComplianceReport
  changes?: FrameworkDiff
}

// ---------------------------------------------------------------------------
// Data residency
// ---------------------------------------------------------------------------

export interface ResidencyRule {
  id: string
  tenantId?: string
  region: string
  purpose?: string
  allowedRegions: string[]
  deniedRegions: string[]
  transferBasis?: LegalBasis
  enforce: boolean
  metadata?: Record<string, unknown>
  createdAt: string
  updatedAt: string
}

export interface DeclareResidencyRuleInput {
  region: string
  allowedRegions?: string[]
  deniedRegions?: string[]
  purpose?: string
  transferBasis?: LegalBasis
  enforce?: boolean
  tenantId?: string
  metadata?: Record<string, unknown>
  actor?: ComplianceActor
}

export interface ResidencyRuleFilter {
  tenantId?: string
  region?: string
  purpose?: string
  enabled?: boolean
}

export interface ResidencyLocation {
  id: string
  tenantId?: string
  module: string
  resource: string
  field?: string
  region: string
  createdAt: string
  updatedAt: string
}

export interface DeclareLocationInput {
  module: string
  resource: string
  field?: string
  region: string
  tenantId?: string
  actor?: ComplianceActor
}

export interface ResidencyLocationFilter {
  tenantId?: string
  module?: string
  resource?: string
  region?: string
}

export interface DataTransfer {
  id: string
  tenantId?: string
  fromRegion: string
  toRegion: string
  purpose: string
  legalBasis?: LegalBasis
  resourceType?: string
  resourceId?: string
  approved: boolean
  reason?: string
  evidenceId?: string
  actorId?: string
  createdAt: string
}

export interface TransferInput {
  fromRegion: string
  toRegion: string
  purpose: string
  legalBasis?: LegalBasis
  resourceType?: string
  resourceId?: string
  tenantId?: string
  metadata?: Record<string, unknown>
  actor?: ComplianceActor
}

export interface TransferFilter {
  tenantId?: string
  fromRegion?: string
  toRegion?: string
  approved?: boolean
  since?: string
}

export interface ResidencyCheck {
  allowed: boolean
  reason: string
  ruleId?: string
  legalBasis?: LegalBasis
}

export interface ResidencyAuditResult {
  locations: number
  violations: Array<{location: ResidencyLocation; check: ResidencyCheck}>
  findings: ComplianceFinding[]
}

// ---------------------------------------------------------------------------
// Scan, findings and health
// ---------------------------------------------------------------------------

export type FindingSeverity = "info" | "low" | "medium" | "high" | "critical"

export interface ComplianceFinding {
  id: string
  code: string
  severity: FindingSeverity
  message: string
  subjectType: string
  subjectId: string
  tenantId?: string
  remediation?: string
  metadata?: Record<string, unknown>
}

export interface ComplianceScanInput {
  framework?: FrameworkCode
  tenantId?: string
  actor?: ComplianceActor
}

export interface ComplianceScanReport {
  id: string
  tenantId?: string
  startedAt: string
  completedAt: string
  status: "pass" | "warn" | "fail"
  classification: ClassificationScanResult
  retention: RetentionScanResult
  dsr: {total: number; overdue: number; incomplete: number}
  residency: ResidencyAuditResult
  controls: ControlRun[]
  evidence: EvidenceSummary
  findings: ComplianceFinding[]
  gaps: ComplianceFinding[]
}

export interface ComplianceCheck {
  name: string
  status: "pass" | "warn" | "fail"
  message: string
  remediation?: string
}

export interface ComplianceHealthReport {
  status: "healthy" | "degraded" | "unhealthy"
  mode: ComplianceMode
  adapter: string
  signer: string
  capabilities: CapabilityId[]
  contractVersion: string
  migrations: {applied: number; pending: string[]}
  counts: {
    assets: number
    classifications: number
    retentionPolicies: number
    dsr: number
    controls: number
    evidence: number
    reports: number
  }
  checks: ComplianceCheck[]
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

export type ComplianceOrm = "prisma" | "drizzle" | "typeorm" | "kysely" | "sequelize" | "generic"
export type ComplianceDialect = "postgres" | "mysql" | "sqlite"

export interface ClassificationConfig {
  defaultLevel: ClassificationLevel
  requirePurpose: boolean
  requireLegalBasis: boolean
  propagation: ClassificationPropagation
}

export interface RetentionConfig {
  scanIntervalHours: number
  graceDays: number
  defaultAction: RetentionAction
  maxDurationDays: number
}

export interface DsrConfig {
  dueDays: number
  identityVerification: boolean
  exportFormat: DsrExportFormat
  maxExportItems: number
}

export interface PoliciesConfig {
  strict: boolean
  minimumEvidence: number
}

export interface EvidenceConfig {
  signing: "local" | "custom"
  retentionDays: number
  hashAlgorithm: "sha256"
}

export interface ReportsConfig {
  defaultPeriodDays: number
  requireEvidence: boolean
}

export interface FrameworksConfig {
  enabled: FrameworkCode[]
  defaultVersion: string
  allowCustom: boolean
}

export interface ResidencyConfig {
  defaultRegion: string
  enforce: boolean
  allowedRegions: string[]
}

export interface PersistenceConfig {
  orm: string | null
  dialect: ComplianceDialect
  directory: string
}

export interface ComplianceConfig {
  mode: ComplianceMode
  capabilities: CapabilityId[]
  classification: ClassificationConfig
  retention: RetentionConfig
  dsr: DsrConfig
  policies: PoliciesConfig
  evidence: EvidenceConfig
  reports: ReportsConfig
  frameworks: FrameworksConfig
  residency: ResidencyConfig
  persistence: PersistenceConfig
}

export interface ComplianceConfigInput {
  mode?: ComplianceMode
  capabilities?: CapabilityInput[]
  classification?: Partial<Omit<ClassificationConfig, "propagation">> & {
    propagation?: Partial<ClassificationPropagation>
  }
  retention?: Partial<RetentionConfig>
  dsr?: Partial<DsrConfig>
  policies?: Partial<PoliciesConfig>
  evidence?: Partial<EvidenceConfig>
  reports?: Partial<ReportsConfig>
  frameworks?: Partial<FrameworksConfig>
  residency?: Partial<ResidencyConfig>
  persistence?: Partial<PersistenceConfig>
}

// ---------------------------------------------------------------------------
// Adapters
// ---------------------------------------------------------------------------

/**
 * ORM-agnostic persistence contract. The core never imports an ORM.
 * Implementations must be tenant-aware and fail closed on unknown tenants.
 */
export interface ComplianceAdapter {
  readonly name: string
  readonly capabilities: readonly string[]

  createAsset(asset: DataAsset): Promise<void>
  updateAsset(asset: DataAsset): Promise<void>
  getAsset(id: string): Promise<DataAsset | null>
  listAssets(filter?: AssetFilter): Promise<DataAsset[]>

  createClassification(classification: Classification): Promise<void>
  updateClassification(classification: Classification): Promise<void>
  getClassification(id: string): Promise<Classification | null>
  listClassifications(filter?: ClassificationFilter): Promise<Classification[]>

  createRetentionPolicy(policy: RetentionPolicy): Promise<void>
  updateRetentionPolicy(policy: RetentionPolicy): Promise<void>
  getRetentionPolicy(id: string): Promise<RetentionPolicy | null>
  listRetentionPolicies(filter?: RetentionPolicyFilter): Promise<RetentionPolicy[]>

  createRetentionExecution(execution: RetentionExecution): Promise<void>
  updateRetentionExecution(execution: RetentionExecution): Promise<void>
  getRetentionExecution(id: string): Promise<RetentionExecution | null>
  listRetentionExecutions(filter?: RetentionExecutionFilter): Promise<RetentionExecution[]>

  createRetentionHold(hold: RetentionHold): Promise<void>
  updateRetentionHold(hold: RetentionHold): Promise<void>
  getRetentionHold(id: string): Promise<RetentionHold | null>
  listRetentionHolds(filter?: RetentionHoldFilter): Promise<RetentionHold[]>

  createDsr(request: DsrRequest): Promise<void>
  updateDsr(request: DsrRequest): Promise<void>
  getDsr(id: string): Promise<DsrRequest | null>
  listDsr(filter?: DsrFilter): Promise<DsrRequest[]>

  createDsrExport(payload: DsrExport): Promise<void>
  getDsrExport(id: string): Promise<DsrExport | null>
  listDsrExports(filter?: DsrExportFilter): Promise<DsrExport[]>

  createPolicy(policy: CompliancePolicy): Promise<void>
  updatePolicy(policy: CompliancePolicy): Promise<void>
  getPolicy(id: string): Promise<CompliancePolicy | null>
  listPolicies(filter?: PolicyFilter): Promise<CompliancePolicy[]>

  createControl(control: ControlDefinition): Promise<void>
  updateControl(control: ControlDefinition): Promise<void>
  getControl(id: string): Promise<ControlDefinition | null>
  listControls(filter?: ControlFilter): Promise<ControlDefinition[]>

  appendControlRun(run: ControlRun): Promise<void>
  listControlRuns(filter?: ControlRunFilter): Promise<ControlRun[]>

  appendEvidence(evidence: Evidence): Promise<void>
  updateEvidence(evidence: Evidence): Promise<void>
  getEvidence(id: string): Promise<Evidence | null>
  listEvidence(filter?: EvidenceFilter): Promise<Evidence[]>

  createReport(report: ComplianceReport): Promise<void>
  updateReport(report: ComplianceReport): Promise<void>
  getReport(id: string): Promise<ComplianceReport | null>
  listReports(filter?: ReportFilter): Promise<ComplianceReport[]>

  upsertFramework(framework: Framework): Promise<void>
  getFramework(code: FrameworkCode, version?: string): Promise<Framework | null>
  listFrameworks(filter?: FrameworkFilter): Promise<Framework[]>

  createResidencyRule(rule: ResidencyRule): Promise<void>
  updateResidencyRule(rule: ResidencyRule): Promise<void>
  getResidencyRule(id: string): Promise<ResidencyRule | null>
  listResidencyRules(filter?: ResidencyRuleFilter): Promise<ResidencyRule[]>

  createLocation(location: ResidencyLocation): Promise<void>
  updateLocation(location: ResidencyLocation): Promise<void>
  getLocation(id: string): Promise<ResidencyLocation | null>
  listLocations(filter?: ResidencyLocationFilter): Promise<ResidencyLocation[]>

  createTransfer(transfer: DataTransfer): Promise<void>
  listTransfers(filter?: TransferFilter): Promise<DataTransfer[]>

  appendAudit(entry: ComplianceAuditEntry): Promise<void>
  listAudit(filter?: ComplianceAuditFilter): Promise<ComplianceAuditEntry[]>
}

// ---------------------------------------------------------------------------
// Module hooks (ecosystem integration)
// ---------------------------------------------------------------------------

export interface ClassificationHookInput {
  classification: Classification
  tenantId?: string
  actorId?: string
  correlationId?: string
}

export interface RetentionHookInput {
  execution: RetentionExecution
  policy: RetentionPolicy
  tenantId?: string
  actorId?: string
  correlationId?: string
}

export interface RetentionHookResult {
  handled: boolean
  affected?: number
  message?: string
  exception?: string
}

export interface DsrHookInput {
  request: DsrRequest
  scope: DsrScope
  tenantId?: string
  actorId?: string
}

export interface DsrCollectResult {
  module: string
  items: Record<string, unknown>[]
  count?: number
  truncated?: boolean
  exceptions?: string[]
}

export interface DsrEraseResult {
  module: string
  deleted: number
  complete: boolean
  exceptions?: string[]
}

export interface DsrObjectResult {
  recorded: boolean
  exceptions?: string[]
}

export interface ComplianceModuleHooks {
  module: string
  classify?(input: ClassificationHookInput): void | Promise<void>
  retain?(input: RetentionHookInput): RetentionHookResult | Promise<RetentionHookResult>
  collect?(input: DsrHookInput): DsrCollectResult | Promise<DsrCollectResult>
  erase?(input: DsrHookInput): DsrEraseResult | Promise<DsrEraseResult>
  object?(input: DsrHookInput): DsrObjectResult | Promise<DsrObjectResult>
  evidence?(evidence: Evidence): void | Promise<void>
}

// ---------------------------------------------------------------------------
// Evidence signing
// ---------------------------------------------------------------------------

export interface EvidenceSigner {
  readonly name: string
  sign(data: Uint8Array): Promise<EvidenceSignature>
  verify(data: Uint8Array, signature: EvidenceSignature): Promise<boolean>
}

// ---------------------------------------------------------------------------
// Audit
// ---------------------------------------------------------------------------

export type ComplianceAuditAction =
  | "classification.declare"
  | "classification.propagate"
  | "classification.scan"
  | "retention.declare"
  | "retention.track"
  | "retention.execute"
  | "retention.extend"
  | "retention.hold"
  | "retention.release"
  | "dsr.open"
  | "dsr.verify"
  | "dsr.process"
  | "dsr.reject"
  | "dsr.alert"
  | "policy.declare"
  | "policy.evaluate"
  | "control.run"
  | "evidence.record"
  | "evidence.verify"
  | "evidence.revoke"
  | "report.generate"
  | "report.verify"
  | "framework.register"
  | "residency.declare"
  | "residency.location"
  | "residency.transfer"
  | "residency.deny"
  | "scan.run"

export interface ComplianceAuditEntry {
  id: string
  action: ComplianceAuditAction
  outcome: ComplianceErrorOutcome
  resourceType: string
  resourceId: string
  tenantId?: string
  actorId?: string
  correlationId?: string
  context?: Record<string, unknown>
  occurredAt: string
}

export interface ComplianceAuditFilter {
  tenantId?: string
  actorId?: string
  action?: ComplianceAuditAction
  resourceId?: string
  since?: string
  limit?: number
}
