import {t} from "raiton/contracts"

const actor = {
  actorId: t.optional(t.string()),
  correlationId: t.optional(t.string()),
}

const tenant = {tenantId: t.optional(t.string())}

// Classification ------------------------------------------------------------

export const DeclareAssetBody = t.object({
  module: t.string().min(1),
  resource: t.string().min(1),
  field: t.optional(t.string()),
  kind: t.optional(t.string()),
  ownerId: t.optional(t.string()),
  metadata: t.optional(t.any()),
  ...tenant,
  ...actor,
})

export const ClassifyBody = t.object({
  module: t.string().min(1),
  resource: t.string().min(1),
  field: t.optional(t.string()),
  kind: t.optional(t.string()),
  level: t.string(),
  purpose: t.string(),
  legalBasis: t.string(),
  retentionDays: t.optional(t.number()),
  masking: t.optional(t.string()),
  encrypted: t.optional(t.boolean()),
  propagation: t.optional(t.any()),
  ownerId: t.optional(t.string()),
  metadata: t.optional(t.any()),
  ...tenant,
  ...actor,
})

export const ClassificationQuery = t.object({
  module: t.optional(t.string()),
  resource: t.optional(t.string()),
  field: t.optional(t.string()),
  level: t.optional(t.string()),
  assetId: t.optional(t.string()),
  ...tenant,
})

export const AssetOutput = t.object({
  id: t.string(),
  tenantId: t.optional(t.string()),
  module: t.string(),
  resource: t.string(),
  field: t.optional(t.string()),
  kind: t.string(),
  ownerId: t.optional(t.string()),
  metadata: t.optional(t.any()),
  createdAt: t.string(),
  updatedAt: t.string(),
})

export const ClassificationOutput = t.object({
  id: t.string(),
  tenantId: t.optional(t.string()),
  assetId: t.string(),
  module: t.string(),
  resource: t.string(),
  field: t.optional(t.string()),
  level: t.string(),
  purpose: t.string(),
  legalBasis: t.string(),
  retentionDays: t.optional(t.number()),
  masking: t.string(),
  encrypted: t.boolean(),
  propagation: t.any(),
  ownerId: t.optional(t.string()),
  metadata: t.optional(t.any()),
  propagatedAt: t.optional(t.string()),
  createdAt: t.string(),
  updatedAt: t.string(),
})

// Retention -----------------------------------------------------------------

export const DeclareRetentionBody = t.object({
  name: t.string().min(1),
  module: t.optional(t.string()),
  resource: t.optional(t.string()),
  field: t.optional(t.string()),
  purpose: t.optional(t.string()),
  legalBasis: t.string().min(1),
  durationDays: t.number(),
  trigger: t.optional(t.string()),
  action: t.optional(t.string()),
  exceptions: t.optional(t.array(t.string())),
  enabled: t.optional(t.boolean()),
  metadata: t.optional(t.any()),
  ...tenant,
  ...actor,
})

export const TrackRetentionBody = t.object({
  policy: t.string().min(1),
  resourceType: t.string().min(1),
  resourceId: t.string().min(1),
  occurredAt: t.optional(t.string()),
  metadata: t.optional(t.any()),
  ...tenant,
  ...actor,
})

export const PlaceRetentionHoldBody = t.object({
  policyId: t.optional(t.string()),
  resourceType: t.string().min(1),
  resourceId: t.optional(t.string()),
  reason: t.string().min(1),
  legalBasis: t.string().min(1),
  until: t.optional(t.string()),
  metadata: t.optional(t.any()),
  ...tenant,
  ...actor,
})

export const ReleaseRetentionHoldBody = t.object({
  holdId: t.string().min(1),
  ...tenant,
  ...actor,
})

export const RetentionScanBody = t.object({...tenant, ...actor})

export const RetentionPolicyOutput = t.object({
  id: t.string(),
  tenantId: t.optional(t.string()),
  name: t.string(),
  module: t.optional(t.string()),
  resource: t.optional(t.string()),
  field: t.optional(t.string()),
  purpose: t.optional(t.string()),
  legalBasis: t.string(),
  durationDays: t.number(),
  trigger: t.string(),
  action: t.string(),
  exceptions: t.optional(t.array(t.string())),
  enabled: t.boolean(),
  metadata: t.optional(t.any()),
  createdAt: t.string(),
  updatedAt: t.string(),
})

export const RetentionExecutionOutput = t.object({
  id: t.string(),
  tenantId: t.optional(t.string()),
  policyId: t.string(),
  module: t.optional(t.string()),
  resourceType: t.string(),
  resourceId: t.string(),
  dueAt: t.string(),
  action: t.string(),
  status: t.string(),
  executedAt: t.optional(t.string()),
  evidenceId: t.optional(t.string()),
  hook: t.optional(t.string()),
  affected: t.optional(t.number()),
  message: t.optional(t.string()),
  metadata: t.optional(t.any()),
  createdAt: t.string(),
  updatedAt: t.string(),
})

export const RetentionHoldOutput = t.object({
  id: t.string(),
  tenantId: t.optional(t.string()),
  policyId: t.optional(t.string()),
  resourceType: t.string(),
  resourceId: t.optional(t.string()),
  reason: t.string(),
  legalBasis: t.string(),
  until: t.optional(t.string()),
  active: t.boolean(),
  createdAt: t.string(),
  releasedAt: t.optional(t.string()),
  metadata: t.optional(t.any()),
})

export const RetentionScanOutput = t.object({
  due: t.number(),
  executed: t.number(),
  extended: t.number(),
  skipped: t.number(),
  failed: t.number(),
  executions: t.array(RetentionExecutionOutput),
  findings: t.array(t.any()),
})

// DSR -----------------------------------------------------------------------

export const OpenDsrBody = t.object({
  type: t.string(),
  requesterId: t.string().min(1),
  requesterType: t.optional(t.string()),
  requesterEmail: t.optional(t.string()),
  assigneeId: t.optional(t.string()),
  scope: t.optional(t.any()),
  legalBasis: t.string().min(1),
  dueAt: t.optional(t.string()),
  metadata: t.optional(t.any()),
  ...tenant,
  ...actor,
})

export const VerifyDsrBody = t.object({
  requestId: t.string().min(1),
  method: t.string(),
  verifiedBy: t.string().min(1),
  reference: t.optional(t.string()),
  ...tenant,
  ...actor,
})

export const ProcessDsrBody = t.object({
  requestId: t.string().min(1),
  format: t.optional(t.string()),
  ...tenant,
  ...actor,
})

export const RejectDsrBody = t.object({
  requestId: t.string().min(1),
  reason: t.string().min(1),
  ...tenant,
  ...actor,
})

export const DsrQuery = t.object({
  type: t.optional(t.string()),
  status: t.optional(t.string()),
  requesterId: t.optional(t.string()),
  ...tenant,
})

export const DsrOutput = t.object({
  id: t.string(),
  tenantId: t.optional(t.string()),
  type: t.string(),
  requesterId: t.string(),
  requesterType: t.string(),
  requesterEmail: t.optional(t.string()),
  assigneeId: t.optional(t.string()),
  scope: t.any(),
  legalBasis: t.string(),
  status: t.string(),
  identity: t.any(),
  receivedAt: t.string(),
  dueAt: t.string(),
  completedAt: t.optional(t.string()),
  rejectionReason: t.optional(t.string()),
  exceptions: t.optional(t.array(t.string())),
  evidenceIds: t.array(t.string()),
  metadata: t.optional(t.any()),
  createdAt: t.string(),
  updatedAt: t.string(),
})

export const DsrExportOutput = t.object({
  id: t.string(),
  tenantId: t.optional(t.string()),
  requestId: t.string(),
  format: t.string(),
  checksum: t.string(),
  itemCount: t.number(),
  modules: t.array(t.string()),
  truncated: t.boolean(),
  payload: t.any(),
  evidenceId: t.optional(t.string()),
  createdAt: t.string(),
})

export const DsrProcessOutput = t.object({
  request: DsrOutput,
  export: t.optional(DsrExportOutput),
  complete: t.boolean(),
  exceptions: t.array(t.string()),
  evidenceIds: t.array(t.string()),
})

// Policies and controls -----------------------------------------------------

export const DeclarePolicyBody = t.object({
  name: t.string().min(1),
  description: t.optional(t.string()),
  rules: t.array(t.any()),
  severity: t.optional(t.string()),
  enabled: t.optional(t.boolean()),
  frameworkCodes: t.optional(t.array(t.string())),
  metadata: t.optional(t.any()),
  ...tenant,
  ...actor,
})

export const EvaluatePolicyBody = t.object({
  policyId: t.string().min(1),
  ...tenant,
  ...actor,
})

export const RunControlsBody = t.object({
  framework: t.optional(t.string()),
  ...tenant,
  ...actor,
})

export const ControlsQuery = t.object({
  framework: t.optional(t.string()),
  code: t.optional(t.string()),
  ...tenant,
})

export const PolicyOutput = t.object({
  id: t.string(),
  tenantId: t.optional(t.string()),
  name: t.string(),
  description: t.optional(t.string()),
  rules: t.array(t.any()),
  severity: t.string(),
  enabled: t.boolean(),
  frameworkCodes: t.optional(t.array(t.string())),
  metadata: t.optional(t.any()),
  createdAt: t.string(),
  updatedAt: t.string(),
})

export const ControlOutput = t.object({
  id: t.string(),
  framework: t.string(),
  code: t.string(),
  name: t.string(),
  description: t.string(),
  version: t.string(),
  severity: t.string(),
  automated: t.boolean(),
  handler: t.string(),
  createdAt: t.string(),
  updatedAt: t.string(),
})

export const ControlRunOutput = t.object({
  id: t.string(),
  tenantId: t.optional(t.string()),
  controlId: t.string(),
  framework: t.string(),
  code: t.string(),
  status: t.string(),
  gap: t.optional(t.string()),
  details: t.optional(t.any()),
  evidenceId: t.optional(t.string()),
  executedAt: t.string(),
})

export const PolicyEvaluationOutput = t.object({
  id: t.string(),
  policyId: t.string(),
  tenantId: t.optional(t.string()),
  status: t.string(),
  results: t.array(t.any()),
  evaluatedAt: t.string(),
  evidenceId: t.optional(t.string()),
})

// Evidence ------------------------------------------------------------------

export const RecordEvidenceBody = t.object({
  kind: t.string(),
  source: t.string().min(1),
  subjectType: t.string().min(1),
  subjectId: t.string().min(1),
  payload: t.optional(t.any()),
  relatedIds: t.optional(t.array(t.string())),
  occurredAt: t.optional(t.string()),
  ...tenant,
  ...actor,
})

export const EvidenceQuery = t.object({
  kind: t.optional(t.string()),
  subjectType: t.optional(t.string()),
  subjectId: t.optional(t.string()),
  status: t.optional(t.string()),
  since: t.optional(t.string()),
  limit: t.optional(t.number()),
  ...tenant,
})

export const VerifyEvidenceHttpQuery = t.object({
  evidenceId: t.string().min(1),
  ...tenant,
})

export const RevokeEvidenceBody = t.object({
  evidenceId: t.string().min(1),
  reason: t.string().min(1),
  ...tenant,
  ...actor,
})

export const EvidenceOutput = t.object({
  id: t.string(),
  tenantId: t.optional(t.string()),
  kind: t.string(),
  source: t.string(),
  subjectType: t.string(),
  subjectId: t.string(),
  status: t.string(),
  digest: t.string(),
  signature: t.any(),
  payload: t.any(),
  actorId: t.optional(t.string()),
  correlationId: t.optional(t.string()),
  relatedIds: t.optional(t.array(t.string())),
  occurredAt: t.string(),
  createdAt: t.string(),
  revokedAt: t.optional(t.string()),
  revokedReason: t.optional(t.string()),
})

export const EvidenceVerificationOutput = t.object({
  valid: t.boolean(),
  reason: t.optional(t.string()),
  evidence: t.optional(t.any()),
})

// Frameworks ----------------------------------------------------------------

export const FrameworksQuery = t.object({
  code: t.optional(t.string()),
  version: t.optional(t.string()),
})

export const RegisterFrameworkBody = t.object({
  code: t.string(),
  name: t.string(),
  version: t.string(),
  description: t.string(),
  controls: t.array(t.any()),
  publishedAt: t.optional(t.string()),
  metadata: t.optional(t.any()),
  ...actor,
})

export const FrameworkOutput = t.object({
  code: t.string(),
  name: t.string(),
  version: t.string(),
  description: t.string(),
  controls: t.array(t.any()),
  source: t.string(),
  publishedAt: t.string(),
  deprecatedAt: t.optional(t.string()),
  metadata: t.optional(t.any()),
})

// Reports -------------------------------------------------------------------

export const GenerateReportBody = t.object({
  framework: t.string(),
  from: t.optional(t.string()),
  to: t.optional(t.string()),
  scope: t.optional(t.any()),
  exceptions: t.optional(t.array(t.string())),
  ...tenant,
  ...actor,
})

export const ReportsQuery = t.object({
  framework: t.optional(t.string()),
  status: t.optional(t.string()),
  since: t.optional(t.string()),
  ...tenant,
})

export const VerifyReportHttpQuery = t.object({
  reportId: t.string().min(1),
  ...tenant,
})

export const ReportOutput = t.object({
  id: t.string(),
  tenantId: t.optional(t.string()),
  framework: t.string(),
  frameworkVersion: t.string(),
  period: t.any(),
  scope: t.any(),
  status: t.string(),
  controls: t.array(t.any()),
  evidenceIds: t.array(t.string()),
  gaps: t.array(t.any()),
  exceptions: t.array(t.string()),
  generatedAt: t.string(),
  generatedBy: t.optional(t.string()),
  digest: t.string(),
  signature: t.any(),
  evidenceId: t.optional(t.string()),
})

export const ReportVerificationOutput = t.object({
  valid: t.boolean(),
  reason: t.optional(t.string()),
  report: t.optional(t.any()),
  changes: t.optional(t.any()),
})

// Residency -----------------------------------------------------------------

export const DeclareResidencyBody = t.object({
  region: t.string().min(1),
  allowedRegions: t.optional(t.array(t.string())),
  deniedRegions: t.optional(t.array(t.string())),
  purpose: t.optional(t.string()),
  transferBasis: t.optional(t.string()),
  enforce: t.optional(t.boolean()),
  metadata: t.optional(t.any()),
  ...tenant,
  ...actor,
})

export const DeclareLocationBody = t.object({
  module: t.string().min(1),
  resource: t.string().min(1),
  field: t.optional(t.string()),
  region: t.string().min(1),
  ...tenant,
  ...actor,
})

export const CheckResidencyHttpQuery = t.object({
  region: t.string().min(1),
  targetRegion: t.optional(t.string()),
  purpose: t.optional(t.string()),
  legalBasis: t.optional(t.string()),
  ...tenant,
})

export const TransferBody = t.object({
  fromRegion: t.string().min(1),
  toRegion: t.string().min(1),
  purpose: t.string().min(1),
  legalBasis: t.optional(t.string()),
  resourceType: t.optional(t.string()),
  resourceId: t.optional(t.string()),
  metadata: t.optional(t.any()),
  ...tenant,
  ...actor,
})

export const TransfersQuery = t.object({
  fromRegion: t.optional(t.string()),
  toRegion: t.optional(t.string()),
  approved: t.optional(t.boolean()),
  since: t.optional(t.string()),
  ...tenant,
})

export const ResidencyRuleOutput = t.object({
  id: t.string(),
  tenantId: t.optional(t.string()),
  region: t.string(),
  purpose: t.optional(t.string()),
  allowedRegions: t.array(t.string()),
  deniedRegions: t.array(t.string()),
  transferBasis: t.optional(t.string()),
  enforce: t.boolean(),
  metadata: t.optional(t.any()),
  createdAt: t.string(),
  updatedAt: t.string(),
})

export const ResidencyLocationOutput = t.object({
  id: t.string(),
  tenantId: t.optional(t.string()),
  module: t.string(),
  resource: t.string(),
  field: t.optional(t.string()),
  region: t.string(),
  createdAt: t.string(),
  updatedAt: t.string(),
})

export const TransferOutput = t.object({
  id: t.string(),
  tenantId: t.optional(t.string()),
  fromRegion: t.string(),
  toRegion: t.string(),
  purpose: t.string(),
  legalBasis: t.optional(t.string()),
  resourceType: t.optional(t.string()),
  resourceId: t.optional(t.string()),
  approved: t.boolean(),
  reason: t.optional(t.string()),
  evidenceId: t.optional(t.string()),
  actorId: t.optional(t.string()),
  createdAt: t.string(),
})

export const ResidencyCheckOutput = t.object({
  allowed: t.boolean(),
  reason: t.string(),
  ruleId: t.optional(t.string()),
  legalBasis: t.optional(t.string()),
})

// Scan and health -----------------------------------------------------------

export const ScanBody = t.object({
  framework: t.optional(t.string()),
  ...tenant,
  ...actor,
})

export const ScanOutput = t.object({
  id: t.string(),
  tenantId: t.optional(t.string()),
  startedAt: t.string(),
  completedAt: t.string(),
  status: t.string(),
  classification: t.any(),
  retention: t.any(),
  dsr: t.any(),
  residency: t.any(),
  controls: t.array(ControlRunOutput),
  evidence: t.any(),
  findings: t.array(t.any()),
  gaps: t.array(t.any()),
})

export const HealthOutput = t.object({
  status: t.string(),
  mode: t.string(),
  adapter: t.string(),
  signer: t.string(),
  capabilities: t.array(t.string()),
  contractVersion: t.string(),
  migrations: t.any(),
  counts: t.any(),
  checks: t.array(t.any()),
})

/**
 * Schema-first surface consumed by REST, OpenAPI, MCP, Studio and AI structured
 * outputs. Every entry delegates to the same CQRS handler and guards.
 */
export const COMPLIANCE_HTTP_CONTRACTS = {
  "compliance.classification.asset": {method: "POST", path: "/compliance/assets", input: DeclareAssetBody, output: AssetOutput, scopes: ["compliance:classification"]},
  "compliance.classification.classify": {method: "POST", path: "/compliance/classifications", input: ClassifyBody, output: ClassificationOutput, scopes: ["compliance:classification"]},
  "compliance.classification.get": {method: "GET", path: "/compliance/classifications/get", input: t.object({classificationId: t.string(), ...tenant}), output: ClassificationOutput, scopes: ["compliance:classification"]},
  "compliance.classification.list": {method: "GET", path: "/compliance/classifications", input: ClassificationQuery, output: t.array(ClassificationOutput), scopes: ["compliance:classification"]},

  "compliance.retention.declare": {method: "POST", path: "/compliance/retention/policies", input: DeclareRetentionBody, output: RetentionPolicyOutput, scopes: ["compliance:retention"]},
  "compliance.retention.list": {method: "GET", path: "/compliance/retention/policies", input: t.object({enabled: t.optional(t.boolean()), ...tenant}), output: t.array(RetentionPolicyOutput), scopes: ["compliance:retention"]},
  "compliance.retention.track": {method: "POST", path: "/compliance/retention/records", input: TrackRetentionBody, output: RetentionExecutionOutput, scopes: ["compliance:retention"]},
  "compliance.retention.hold": {method: "POST", path: "/compliance/retention/holds", input: PlaceRetentionHoldBody, output: RetentionHoldOutput, scopes: ["compliance:retention"]},
  "compliance.retention.release": {method: "POST", path: "/compliance/retention/holds/release", input: ReleaseRetentionHoldBody, output: RetentionHoldOutput, scopes: ["compliance:retention"]},
  "compliance.retention.scan": {method: "POST", path: "/compliance/retention/scan", input: RetentionScanBody, output: RetentionScanOutput, scopes: ["compliance:retention"]},
  "compliance.retention.due": {method: "GET", path: "/compliance/retention/due", input: t.object({...tenant}), output: t.array(RetentionExecutionOutput), scopes: ["compliance:retention"]},

  "compliance.dsr.open": {method: "POST", path: "/compliance/dsr", input: OpenDsrBody, output: DsrOutput, scopes: ["compliance:dsr"]},
  "compliance.dsr.list": {method: "GET", path: "/compliance/dsr", input: DsrQuery, output: t.array(DsrOutput), scopes: ["compliance:dsr"]},
  "compliance.dsr.get": {method: "GET", path: "/compliance/dsr/get", input: t.object({requestId: t.string(), ...tenant}), output: DsrOutput, scopes: ["compliance:dsr"]},
  "compliance.dsr.verify": {method: "POST", path: "/compliance/dsr/verify", input: VerifyDsrBody, output: DsrOutput, scopes: ["compliance:dsr"]},
  "compliance.dsr.process": {method: "POST", path: "/compliance/dsr/process", input: ProcessDsrBody, output: DsrProcessOutput, scopes: ["compliance:dsr"]},
  "compliance.dsr.reject": {method: "POST", path: "/compliance/dsr/reject", input: RejectDsrBody, output: DsrOutput, scopes: ["compliance:dsr"]},
  "compliance.dsr.overdue": {method: "GET", path: "/compliance/dsr/overdue", input: t.object({...tenant}), output: t.array(DsrOutput), scopes: ["compliance:dsr"]},
  "compliance.dsr.export": {method: "GET", path: "/compliance/dsr/export", input: t.object({exportId: t.string(), ...tenant}), output: DsrExportOutput, scopes: ["compliance:dsr"]},

  "compliance.policies.declare": {method: "POST", path: "/compliance/policies", input: DeclarePolicyBody, output: PolicyOutput, scopes: ["compliance:policies"]},
  "compliance.policies.evaluate": {method: "POST", path: "/compliance/policies/evaluate", input: EvaluatePolicyBody, output: PolicyEvaluationOutput, scopes: ["compliance:policies"]},
  "compliance.controls.run": {method: "POST", path: "/compliance/controls/run", input: RunControlsBody, output: t.array(ControlRunOutput), scopes: ["compliance:policies"]},
  "compliance.controls.list": {method: "GET", path: "/compliance/controls", input: ControlsQuery, output: t.array(ControlOutput), scopes: ["compliance:policies"]},
  "compliance.controls.runs": {method: "GET", path: "/compliance/controls/runs", input: t.object({framework: t.optional(t.string()), status: t.optional(t.string()), since: t.optional(t.string()), limit: t.optional(t.number()), ...tenant}), output: t.array(ControlRunOutput), scopes: ["compliance:policies"]},

  "compliance.evidence.record": {method: "POST", path: "/compliance/evidence", input: RecordEvidenceBody, output: EvidenceOutput, scopes: ["compliance:evidence"]},
  "compliance.evidence.list": {method: "GET", path: "/compliance/evidence", input: EvidenceQuery, output: t.array(EvidenceOutput), scopes: ["compliance:evidence"]},
  "compliance.evidence.verify": {method: "GET", path: "/compliance/evidence/verify", input: VerifyEvidenceHttpQuery, output: EvidenceVerificationOutput, scopes: ["compliance:evidence"]},
  "compliance.evidence.revoke": {method: "POST", path: "/compliance/evidence/revoke", input: RevokeEvidenceBody, output: EvidenceOutput, scopes: ["compliance:evidence"]},

  "compliance.frameworks.list": {method: "GET", path: "/compliance/frameworks", input: FrameworksQuery, output: t.array(FrameworkOutput), scopes: ["compliance:framework"]},
  "compliance.frameworks.register": {method: "POST", path: "/compliance/frameworks", input: RegisterFrameworkBody, output: FrameworkOutput, scopes: ["compliance:framework"]},

  "compliance.reports.generate": {method: "POST", path: "/compliance/reports", input: GenerateReportBody, output: ReportOutput, scopes: ["compliance:report"]},
  "compliance.reports.list": {method: "GET", path: "/compliance/reports", input: ReportsQuery, output: t.array(ReportOutput), scopes: ["compliance:report"]},
  "compliance.reports.get": {method: "GET", path: "/compliance/reports/get", input: t.object({reportId: t.string(), ...tenant}), output: ReportOutput, scopes: ["compliance:report"]},
  "compliance.reports.verify": {method: "GET", path: "/compliance/reports/verify", input: VerifyReportHttpQuery, output: ReportVerificationOutput, scopes: ["compliance:report"]},

  "compliance.residency.declare": {method: "POST", path: "/compliance/residency/rules", input: DeclareResidencyBody, output: ResidencyRuleOutput, scopes: ["compliance:residency"]},
  "compliance.residency.location": {method: "POST", path: "/compliance/residency/locations", input: DeclareLocationBody, output: ResidencyLocationOutput, scopes: ["compliance:residency"]},
  "compliance.residency.check": {method: "GET", path: "/compliance/residency/check", input: CheckResidencyHttpQuery, output: ResidencyCheckOutput, scopes: ["compliance:residency"]},
  "compliance.residency.transfer": {method: "POST", path: "/compliance/residency/transfer", input: TransferBody, output: TransferOutput, scopes: ["compliance:residency"]},
  "compliance.residency.transfers": {method: "GET", path: "/compliance/residency/transfers", input: TransfersQuery, output: t.array(TransferOutput), scopes: ["compliance:residency"]},

  "compliance.scan": {method: "POST", path: "/compliance/scan", input: ScanBody, output: ScanOutput, scopes: ["compliance:scan"]},
  "compliance.health": {method: "GET", path: "/compliance/health", input: t.object({}), output: HealthOutput, scopes: ["compliance:read"]},
} as const
