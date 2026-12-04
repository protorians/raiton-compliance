import {defineCommand, defineQuery, t} from "raiton/contracts"

const ctx = {
  actorId: t.optional(t.string()),
  tenantId: t.optional(t.string()),
  correlationId: t.optional(t.string()),
}

// Classification ------------------------------------------------------------

export const DeclareAssetCommand = defineCommand({
  name: "compliance.classification.asset",
  version: 1,
  payload: t.object({
    module: t.string().min(1),
    resource: t.string().min(1),
    field: t.optional(t.string()),
    kind: t.optional(t.string()),
    ownerId: t.optional(t.string()),
    metadata: t.optional(t.any()),
    ...ctx,
  }),
})

export const ClassifyCommand = defineCommand({
  name: "compliance.classification.classify",
  version: 1,
  payload: t.object({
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
    ...ctx,
  }),
})

export const GetClassificationQuery = defineQuery({
  name: "compliance.classification.get",
  version: 1,
  payload: t.object({classificationId: t.string().min(1), ...ctx}),
})

export const ListClassificationsQuery = defineQuery({
  name: "compliance.classification.list",
  version: 1,
  payload: t.object({
    module: t.optional(t.string()),
    resource: t.optional(t.string()),
    field: t.optional(t.string()),
    level: t.optional(t.string()),
    assetId: t.optional(t.string()),
    ...ctx,
  }),
})

// Retention -----------------------------------------------------------------

export const DeclareRetentionPolicyCommand = defineCommand({
  name: "compliance.retention.declare",
  version: 1,
  payload: t.object({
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
    ...ctx,
  }),
})

export const TrackRetentionCommand = defineCommand({
  name: "compliance.retention.track",
  version: 1,
  payload: t.object({
    policy: t.string().min(1),
    resourceType: t.string().min(1),
    resourceId: t.string().min(1),
    occurredAt: t.optional(t.string()),
    metadata: t.optional(t.any()),
    ...ctx,
  }),
})

export const PlaceRetentionHoldCommand = defineCommand({
  name: "compliance.retention.hold",
  version: 1,
  payload: t.object({
    policyId: t.optional(t.string()),
    resourceType: t.string().min(1),
    resourceId: t.optional(t.string()),
    reason: t.string().min(1),
    legalBasis: t.string().min(1),
    until: t.optional(t.string()),
    metadata: t.optional(t.any()),
    ...ctx,
  }),
})

export const ReleaseRetentionHoldCommand = defineCommand({
  name: "compliance.retention.release",
  version: 1,
  payload: t.object({holdId: t.string().min(1), ...ctx}),
})

export const RetentionScanCommand = defineCommand({
  name: "compliance.retention.scan",
  version: 1,
  payload: t.object({...ctx}),
})

export const RetentionDueQuery = defineQuery({
  name: "compliance.retention.due",
  version: 1,
  payload: t.object({tenantId: t.optional(t.string())}),
})

export const ListRetentionPoliciesQuery = defineQuery({
  name: "compliance.retention.list",
  version: 1,
  payload: t.object({enabled: t.optional(t.boolean()), ...ctx}),
})

// DSR -----------------------------------------------------------------------

export const OpenDsrCommand = defineCommand({
  name: "compliance.dsr.open",
  version: 1,
  payload: t.object({
    type: t.string(),
    requesterId: t.string().min(1),
    requesterType: t.optional(t.string()),
    requesterEmail: t.optional(t.string()),
    assigneeId: t.optional(t.string()),
    scope: t.optional(t.any()),
    legalBasis: t.string().min(1),
    dueAt: t.optional(t.string()),
    metadata: t.optional(t.any()),
    ...ctx,
  }),
})

export const VerifyDsrCommand = defineCommand({
  name: "compliance.dsr.verify",
  version: 1,
  payload: t.object({
    requestId: t.string().min(1),
    method: t.string(),
    verifiedBy: t.string().min(1),
    reference: t.optional(t.string()),
    ...ctx,
  }),
})

export const ProcessDsrCommand = defineCommand({
  name: "compliance.dsr.process",
  version: 1,
  payload: t.object({
    requestId: t.string().min(1),
    format: t.optional(t.string()),
    ...ctx,
  }),
})

export const RejectDsrCommand = defineCommand({
  name: "compliance.dsr.reject",
  version: 1,
  payload: t.object({requestId: t.string().min(1), reason: t.string().min(1), ...ctx}),
})

export const GetDsrQuery = defineQuery({
  name: "compliance.dsr.get",
  version: 1,
  payload: t.object({requestId: t.string().min(1), ...ctx}),
})

export const ListDsrQuery = defineQuery({
  name: "compliance.dsr.list",
  version: 1,
  payload: t.object({
    type: t.optional(t.string()),
    status: t.optional(t.string()),
    requesterId: t.optional(t.string()),
    ...ctx,
  }),
})

export const DsrOverdueQuery = defineQuery({
  name: "compliance.dsr.overdue",
  version: 1,
  payload: t.object({...ctx}),
})

export const GetDsrExportQuery = defineQuery({
  name: "compliance.dsr.export",
  version: 1,
  payload: t.object({exportId: t.string().min(1), ...ctx}),
})

// Policies and controls -----------------------------------------------------

export const DeclarePolicyCommand = defineCommand({
  name: "compliance.policies.declare",
  version: 1,
  payload: t.object({
    name: t.string().min(1),
    description: t.optional(t.string()),
    rules: t.array(t.any()),
    severity: t.optional(t.string()),
    enabled: t.optional(t.boolean()),
    frameworkCodes: t.optional(t.array(t.string())),
    metadata: t.optional(t.any()),
    ...ctx,
  }),
})

export const EvaluatePolicyCommand = defineCommand({
  name: "compliance.policies.evaluate",
  version: 1,
  payload: t.object({policyId: t.string().min(1), ...ctx}),
})

export const RunControlsCommand = defineCommand({
  name: "compliance.controls.run",
  version: 1,
  payload: t.object({framework: t.optional(t.string()), ...ctx}),
})

export const ListControlsQuery = defineQuery({
  name: "compliance.controls.list",
  version: 1,
  payload: t.object({
    framework: t.optional(t.string()),
    code: t.optional(t.string()),
    ...ctx,
  }),
})

export const ListControlRunsQuery = defineQuery({
  name: "compliance.controls.runs",
  version: 1,
  payload: t.object({
    framework: t.optional(t.string()),
    status: t.optional(t.string()),
    since: t.optional(t.string()),
    limit: t.optional(t.number()),
    ...ctx,
  }),
})

// Evidence ------------------------------------------------------------------

export const RecordEvidenceCommand = defineCommand({
  name: "compliance.evidence.record",
  version: 1,
  payload: t.object({
    kind: t.string(),
    source: t.string().min(1),
    subjectType: t.string().min(1),
    subjectId: t.string().min(1),
    payload: t.optional(t.any()),
    relatedIds: t.optional(t.array(t.string())),
    occurredAt: t.optional(t.string()),
    ...ctx,
  }),
})

export const VerifyEvidenceQuery = defineQuery({
  name: "compliance.evidence.verify",
  version: 1,
  payload: t.object({evidenceId: t.string().min(1), ...ctx}),
})

export const RevokeEvidenceCommand = defineCommand({
  name: "compliance.evidence.revoke",
  version: 1,
  payload: t.object({evidenceId: t.string().min(1), reason: t.string().min(1), ...ctx}),
})

export const ListEvidenceQuery = defineQuery({
  name: "compliance.evidence.list",
  version: 1,
  payload: t.object({
    kind: t.optional(t.string()),
    subjectType: t.optional(t.string()),
    subjectId: t.optional(t.string()),
    status: t.optional(t.string()),
    since: t.optional(t.string()),
    limit: t.optional(t.number()),
    ...ctx,
  }),
})

// Frameworks ----------------------------------------------------------------

export const ListFrameworksQuery = defineQuery({
  name: "compliance.frameworks.list",
  version: 1,
  payload: t.object({code: t.optional(t.string()), version: t.optional(t.string())}),
})

export const RegisterFrameworkCommand = defineCommand({
  name: "compliance.frameworks.register",
  version: 1,
  payload: t.object({
    code: t.string(),
    name: t.string(),
    version: t.string(),
    description: t.string(),
    controls: t.array(t.any()),
    publishedAt: t.optional(t.string()),
    metadata: t.optional(t.any()),
    ...ctx,
  }),
})

// Reports -------------------------------------------------------------------

export const GenerateReportCommand = defineCommand({
  name: "compliance.reports.generate",
  version: 1,
  payload: t.object({
    framework: t.string(),
    from: t.optional(t.string()),
    to: t.optional(t.string()),
    scope: t.optional(t.any()),
    exceptions: t.optional(t.array(t.string())),
    ...ctx,
  }),
})

export const VerifyReportQuery = defineQuery({
  name: "compliance.reports.verify",
  version: 1,
  payload: t.object({reportId: t.string().min(1), ...ctx}),
})

export const GetReportQuery = defineQuery({
  name: "compliance.reports.get",
  version: 1,
  payload: t.object({reportId: t.string().min(1), ...ctx}),
})

export const ListReportsQuery = defineQuery({
  name: "compliance.reports.list",
  version: 1,
  payload: t.object({
    framework: t.optional(t.string()),
    status: t.optional(t.string()),
    since: t.optional(t.string()),
    ...ctx,
  }),
})

// Residency -----------------------------------------------------------------

export const DeclareResidencyRuleCommand = defineCommand({
  name: "compliance.residency.declare",
  version: 1,
  payload: t.object({
    region: t.string().min(1),
    allowedRegions: t.optional(t.array(t.string())),
    deniedRegions: t.optional(t.array(t.string())),
    purpose: t.optional(t.string()),
    transferBasis: t.optional(t.string()),
    enforce: t.optional(t.boolean()),
    metadata: t.optional(t.any()),
    ...ctx,
  }),
})

export const DeclareLocationCommand = defineCommand({
  name: "compliance.residency.location",
  version: 1,
  payload: t.object({
    module: t.string().min(1),
    resource: t.string().min(1),
    field: t.optional(t.string()),
    region: t.string().min(1),
    ...ctx,
  }),
})

export const CheckResidencyQuery = defineQuery({
  name: "compliance.residency.check",
  version: 1,
  payload: t.object({
    region: t.string().min(1),
    targetRegion: t.optional(t.string()),
    purpose: t.optional(t.string()),
    legalBasis: t.optional(t.string()),
    ...ctx,
  }),
})

export const TransferCommand = defineCommand({
  name: "compliance.residency.transfer",
  version: 1,
  payload: t.object({
    fromRegion: t.string().min(1),
    toRegion: t.string().min(1),
    purpose: t.string().min(1),
    legalBasis: t.optional(t.string()),
    resourceType: t.optional(t.string()),
    resourceId: t.optional(t.string()),
    metadata: t.optional(t.any()),
    ...ctx,
  }),
})

export const ListTransfersQuery = defineQuery({
  name: "compliance.residency.transfers",
  version: 1,
  payload: t.object({
    fromRegion: t.optional(t.string()),
    toRegion: t.optional(t.string()),
    approved: t.optional(t.boolean()),
    since: t.optional(t.string()),
    ...ctx,
  }),
})

// Scan and health -----------------------------------------------------------

export const ScanCommand = defineCommand({
  name: "compliance.scan",
  version: 1,
  payload: t.object({framework: t.optional(t.string()), ...ctx}),
})

export const ComplianceHealthQuery = defineQuery({
  name: "compliance.health",
  version: 1,
  payload: t.object({}),
})
