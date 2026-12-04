import {defineEvent, t} from "raiton/contracts"

const envelope = {
  eventId: t.string(),
  occurredAt: t.string(),
  tenantId: t.optional(t.string()),
  actorId: t.optional(t.string()),
  correlationId: t.optional(t.string()),
}

export const ComplianceInstallationCompleted = defineEvent({
  name: "compliance.installation.completed",
  version: 1,
  payload: t.object({
    ...envelope,
    mode: t.string(),
    capabilities: t.array(t.string()),
    adapter: t.string(),
    signer: t.string(),
  }),
})

export const ComplianceStarted = defineEvent({
  name: "compliance.started",
  version: 1,
  payload: t.object({
    ...envelope,
    capabilities: t.array(t.string()),
    adapter: t.string(),
    signer: t.string(),
  }),
})

export const ComplianceClassificationDeclared = defineEvent({
  name: "compliance.classification.declared",
  version: 1,
  payload: t.object({
    ...envelope,
    classificationId: t.string(),
    assetId: t.string(),
    module: t.string(),
    resource: t.string(),
    field: t.optional(t.string()),
    level: t.string(),
  }),
})

export const ComplianceClassificationPropagated = defineEvent({
  name: "compliance.classification.propagated",
  version: 1,
  payload: t.object({
    ...envelope,
    classificationId: t.string(),
    module: t.string(),
    targets: t.array(t.string()),
  }),
})

export const ComplianceRetentionDeclared = defineEvent({
  name: "compliance.retention.declared",
  version: 1,
  payload: t.object({
    ...envelope,
    policyId: t.string(),
    name: t.string(),
    durationDays: t.number(),
    action: t.string(),
  }),
})

export const ComplianceRetentionTracked = defineEvent({
  name: "compliance.retention.tracked",
  version: 1,
  payload: t.object({
    ...envelope,
    executionId: t.string(),
    policyId: t.string(),
    resourceType: t.string(),
    resourceId: t.string(),
    dueAt: t.string(),
    action: t.string(),
  }),
})

export const ComplianceRetentionExecuted = defineEvent({
  name: "compliance.retention.executed",
  version: 1,
  payload: t.object({
    ...envelope,
    executionId: t.string(),
    policyId: t.string(),
    resourceType: t.string(),
    resourceId: t.string(),
    action: t.string(),
    status: t.string(),
    affected: t.optional(t.number()),
    evidenceId: t.optional(t.string()),
  }),
})

export const ComplianceRetentionExtended = defineEvent({
  name: "compliance.retention.extended",
  version: 1,
  payload: t.object({
    ...envelope,
    executionId: t.string(),
    policyId: t.string(),
    holdId: t.optional(t.string()),
    dueAt: t.string(),
    legalBasis: t.string(),
  }),
})

export const ComplianceRetentionHoldPlaced = defineEvent({
  name: "compliance.retention.hold.placed",
  version: 1,
  payload: t.object({
    ...envelope,
    holdId: t.string(),
    resourceType: t.string(),
    resourceId: t.optional(t.string()),
    reason: t.string(),
  }),
})

export const ComplianceDsrOpened = defineEvent({
  name: "compliance.dsr.opened",
  version: 1,
  payload: t.object({
    ...envelope,
    requestId: t.string(),
    type: t.string(),
    dueAt: t.string(),
  }),
})

export const ComplianceDsrVerified = defineEvent({
  name: "compliance.dsr.verified",
  version: 1,
  payload: t.object({
    ...envelope,
    requestId: t.string(),
    method: t.string(),
    verifiedBy: t.string(),
  }),
})

export const ComplianceDsrCompleted = defineEvent({
  name: "compliance.dsr.completed",
  version: 1,
  payload: t.object({
    ...envelope,
    requestId: t.string(),
    type: t.string(),
    status: t.string(),
    evidenceIds: t.array(t.string()),
    itemCount: t.optional(t.number()),
  }),
})

export const ComplianceDsrOverdue = defineEvent({
  name: "compliance.dsr.overdue",
  version: 1,
  payload: t.object({
    ...envelope,
    requestId: t.string(),
    dueAt: t.string(),
    assigneeId: t.optional(t.string()),
    type: t.string(),
  }),
})

export const CompliancePolicyDeclared = defineEvent({
  name: "compliance.policy.declared",
  version: 1,
  payload: t.object({
    ...envelope,
    policyId: t.string(),
    name: t.string(),
    rules: t.number(),
    severity: t.string(),
  }),
})

export const ComplianceControlRun = defineEvent({
  name: "compliance.control.run",
  version: 1,
  payload: t.object({
    ...envelope,
    controlId: t.string(),
    framework: t.string(),
    code: t.string(),
    status: t.string(),
    evidenceId: t.optional(t.string()),
  }),
})

export const ComplianceEvidenceRecorded = defineEvent({
  name: "compliance.evidence.recorded",
  version: 1,
  payload: t.object({
    ...envelope,
    evidenceId: t.string(),
    kind: t.string(),
    subjectType: t.string(),
    subjectId: t.string(),
    digest: t.string(),
  }),
})

export const ComplianceEvidenceRevoked = defineEvent({
  name: "compliance.evidence.revoked",
  version: 1,
  payload: t.object({
    ...envelope,
    evidenceId: t.string(),
    reason: t.string(),
  }),
})

export const ComplianceReportGenerated = defineEvent({
  name: "compliance.report.generated",
  version: 1,
  payload: t.object({
    ...envelope,
    reportId: t.string(),
    framework: t.string(),
    frameworkVersion: t.string(),
    status: t.string(),
    gaps: t.number(),
  }),
})

export const ComplianceFrameworkRegistered = defineEvent({
  name: "compliance.framework.registered",
  version: 1,
  payload: t.object({
    ...envelope,
    code: t.string(),
    version: t.string(),
    controls: t.number(),
  }),
})

export const ComplianceResidencyDeclared = defineEvent({
  name: "compliance.residency.declared",
  version: 1,
  payload: t.object({
    ...envelope,
    ruleId: t.string(),
    region: t.string(),
    enforce: t.boolean(),
  }),
})

export const ComplianceTransferApproved = defineEvent({
  name: "compliance.residency.transfer.approved",
  version: 1,
  payload: t.object({
    ...envelope,
    transferId: t.string(),
    fromRegion: t.string(),
    toRegion: t.string(),
    purpose: t.string(),
  }),
})

export const ComplianceTransferDenied = defineEvent({
  name: "compliance.residency.transfer.denied",
  version: 1,
  payload: t.object({
    ...envelope,
    transferId: t.string(),
    fromRegion: t.string(),
    toRegion: t.string(),
    reason: t.string(),
  }),
})

export const ComplianceScanCompleted = defineEvent({
  name: "compliance.scan.completed",
  version: 1,
  payload: t.object({
    ...envelope,
    scanId: t.string(),
    status: t.string(),
    findings: t.number(),
    gaps: t.number(),
  }),
})

export const COMPLIANCE_EVENTS = {
  ComplianceInstallationCompleted,
  ComplianceStarted,
  ComplianceClassificationDeclared,
  ComplianceClassificationPropagated,
  ComplianceRetentionDeclared,
  ComplianceRetentionTracked,
  ComplianceRetentionExecuted,
  ComplianceRetentionExtended,
  ComplianceRetentionHoldPlaced,
  ComplianceDsrOpened,
  ComplianceDsrVerified,
  ComplianceDsrCompleted,
  ComplianceDsrOverdue,
  CompliancePolicyDeclared,
  ComplianceControlRun,
  ComplianceEvidenceRecorded,
  ComplianceEvidenceRevoked,
  ComplianceReportGenerated,
  ComplianceFrameworkRegistered,
  ComplianceResidencyDeclared,
  ComplianceTransferApproved,
  ComplianceTransferDenied,
  ComplianceScanCompleted,
} as const
