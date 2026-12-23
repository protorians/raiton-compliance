import {CommandHandler, QueryHandler} from "raiton/cqrs"
import {Hookable} from "raiton/framework"
import {ComplianceRuntime} from "../kernel.ts"
import type {
  ClassificationLevel,
  ComplianceActor,
  DsrIdentityMethod,
  DsrType,
  EvidenceKind,
  FrameworkCode,
  MaskingStrategy,
  RetentionAction,
  RetentionTrigger,
} from "../types.ts"
import * as C from "./contracts.ts"

function kernel() {
  return ComplianceRuntime.require()
}

function actorOf(payload: Record<string, any>): ComplianceActor {
  return {
    actorId: payload.actorId,
    tenantId: payload.tenantId,
    correlationId: payload.correlationId,
  }
}

// Classification ------------------------------------------------------------

@Hookable()
@CommandHandler(C.DeclareAssetCommand)
export class DeclareAssetHandler {
  async handle(message: any) {
    return kernel().classification.declareAsset({
      module: message.payload.module,
      resource: message.payload.resource,
      field: message.payload.field,
      kind: message.payload.kind,
      ownerId: message.payload.ownerId,
      metadata: message.payload.metadata,
      tenantId: message.payload.tenantId,
      actor: actorOf(message.payload),
    })
  }
}

@Hookable()
@CommandHandler(C.ClassifyCommand)
export class ClassifyHandler {
  async handle(message: any) {
    return kernel().classification.classify({
      module: message.payload.module,
      resource: message.payload.resource,
      field: message.payload.field,
      kind: message.payload.kind,
      level: message.payload.level as ClassificationLevel,
      purpose: message.payload.purpose,
      legalBasis: message.payload.legalBasis,
      retentionDays: message.payload.retentionDays,
      masking: message.payload.masking as MaskingStrategy | undefined,
      encrypted: message.payload.encrypted,
      propagation: message.payload.propagation,
      ownerId: message.payload.ownerId,
      metadata: message.payload.metadata,
      tenantId: message.payload.tenantId,
      actor: actorOf(message.payload),
    })
  }
}

@Hookable()
@QueryHandler(C.GetClassificationQuery)
export class GetClassificationHandler {
  async handle(message: any) {
    return kernel().classification.get(message.payload.classificationId, message.payload.tenantId)
  }
}

@Hookable()
@QueryHandler(C.ListClassificationsQuery)
export class ListClassificationsHandler {
  async handle(message: any) {
    return kernel().classification.list({
      module: message.payload.module,
      resource: message.payload.resource,
      field: message.payload.field,
      level: message.payload.level as ClassificationLevel | undefined,
      assetId: message.payload.assetId,
      tenantId: message.payload.tenantId,
    })
  }
}

// Retention -----------------------------------------------------------------

@Hookable()
@CommandHandler(C.DeclareRetentionPolicyCommand)
export class DeclareRetentionPolicyHandler {
  async handle(message: any) {
    return kernel().retention.declare({
      name: message.payload.name,
      module: message.payload.module,
      resource: message.payload.resource,
      field: message.payload.field,
      purpose: message.payload.purpose,
      legalBasis: message.payload.legalBasis,
      durationDays: message.payload.durationDays,
      trigger: message.payload.trigger as RetentionTrigger | undefined,
      action: message.payload.action as RetentionAction | undefined,
      exceptions: message.payload.exceptions,
      enabled: message.payload.enabled,
      metadata: message.payload.metadata,
      tenantId: message.payload.tenantId,
      actor: actorOf(message.payload),
    })
  }
}

@Hookable()
@CommandHandler(C.TrackRetentionCommand)
export class TrackRetentionHandler {
  async handle(message: any) {
    return kernel().retention.track({
      policy: message.payload.policy,
      resourceType: message.payload.resourceType,
      resourceId: message.payload.resourceId,
      occurredAt: message.payload.occurredAt,
      metadata: message.payload.metadata,
      tenantId: message.payload.tenantId,
      actor: actorOf(message.payload),
    })
  }
}

@Hookable()
@CommandHandler(C.PlaceRetentionHoldCommand)
export class PlaceRetentionHoldHandler {
  async handle(message: any) {
    return kernel().retention.placeHold({
      policyId: message.payload.policyId,
      resourceType: message.payload.resourceType,
      resourceId: message.payload.resourceId,
      reason: message.payload.reason,
      legalBasis: message.payload.legalBasis,
      until: message.payload.until,
      metadata: message.payload.metadata,
      tenantId: message.payload.tenantId,
      actor: actorOf(message.payload),
    })
  }
}

@Hookable()
@CommandHandler(C.ReleaseRetentionHoldCommand)
export class ReleaseRetentionHoldHandler {
  async handle(message: any) {
    return kernel().retention.releaseHold(
      message.payload.holdId,
      message.payload.tenantId,
      actorOf(message.payload),
    )
  }
}

@Hookable()
@CommandHandler(C.RetentionScanCommand)
export class RetentionScanHandler {
  async handle(message: any) {
    return kernel().retention.scanDue()
  }
}

@Hookable()
@QueryHandler(C.RetentionDueQuery)
export class RetentionDueHandler {
  async handle(message: any) {
    return kernel().retention.due()
  }
}

@Hookable()
@QueryHandler(C.ListRetentionPoliciesQuery)
export class ListRetentionPoliciesHandler {
  async handle(message: any) {
    return kernel().retention.list({
      tenantId: message.payload.tenantId,
      enabled: message.payload.enabled,
    })
  }
}

// DSR -----------------------------------------------------------------------

@Hookable()
@CommandHandler(C.OpenDsrCommand)
export class OpenDsrHandler {
  async handle(message: any) {
    return kernel().dsr.open({
      type: message.payload.type as DsrType,
      requesterId: message.payload.requesterId,
      requesterType: message.payload.requesterType,
      requesterEmail: message.payload.requesterEmail,
      assigneeId: message.payload.assigneeId,
      scope: message.payload.scope,
      legalBasis: message.payload.legalBasis,
      dueAt: message.payload.dueAt,
      metadata: message.payload.metadata,
      tenantId: message.payload.tenantId,
      actor: actorOf(message.payload),
    })
  }
}

@Hookable()
@CommandHandler(C.VerifyDsrCommand)
export class VerifyDsrHandler {
  async handle(message: any) {
    return kernel().dsr.verifyIdentity({
      request: message.payload.requestId,
      method: message.payload.method as DsrIdentityMethod,
      verifiedBy: message.payload.verifiedBy,
      reference: message.payload.reference,
      tenantId: message.payload.tenantId,
      actor: actorOf(message.payload),
    })
  }
}

@Hookable()
@CommandHandler(C.ProcessDsrCommand)
export class ProcessDsrHandler {
  async handle(message: any) {
    return kernel().dsr.process({
      request: message.payload.requestId,
      format: message.payload.format,
      tenantId: message.payload.tenantId,
      actor: actorOf(message.payload),
    })
  }
}

@Hookable()
@CommandHandler(C.RejectDsrCommand)
export class RejectDsrHandler {
  async handle(message: any) {
    return kernel().dsr.reject({
      request: message.payload.requestId,
      reason: message.payload.reason,
      tenantId: message.payload.tenantId,
      actor: actorOf(message.payload),
    })
  }
}

@Hookable()
@QueryHandler(C.GetDsrQuery)
export class GetDsrHandler {
  async handle(message: any) {
    return kernel().dsr.get(message.payload.requestId, message.payload.tenantId)
  }
}

@Hookable()
@QueryHandler(C.ListDsrQuery)
export class ListDsrHandler {
  async handle(message: any) {
    return kernel().dsr.list({
      type: message.payload.type as DsrType | undefined,
      status: message.payload.status,
      requesterId: message.payload.requesterId,
      tenantId: message.payload.tenantId,
    })
  }
}

@Hookable()
@QueryHandler(C.DsrOverdueQuery)
export class DsrOverdueHandler {
  async handle(message: any) {
    return kernel().dsr.overdue()
  }
}

@Hookable()
@QueryHandler(C.GetDsrExportQuery)
export class GetDsrExportHandler {
  async handle(message: any) {
    return kernel().dsr.getExport(message.payload.exportId, message.payload.tenantId)
  }
}

// Policies and controls -----------------------------------------------------

@Hookable()
@CommandHandler(C.DeclarePolicyCommand)
export class DeclarePolicyHandler {
  async handle(message: any) {
    return kernel().policies.declare({
      name: message.payload.name,
      description: message.payload.description,
      rules: message.payload.rules,
      severity: message.payload.severity,
      enabled: message.payload.enabled,
      frameworkCodes: message.payload.frameworkCodes as FrameworkCode[] | undefined,
      metadata: message.payload.metadata,
      tenantId: message.payload.tenantId,
      actor: actorOf(message.payload),
    })
  }
}

@Hookable()
@CommandHandler(C.EvaluatePolicyCommand)
export class EvaluatePolicyHandler {
  async handle(message: any) {
    return kernel().policies.evaluate(message.payload.policyId, message.payload.tenantId)
  }
}

@Hookable()
@CommandHandler(C.RunControlsCommand)
export class RunControlsHandler {
  async handle(message: any) {
    return kernel().policies.runControls({
      framework: message.payload.framework as FrameworkCode | undefined,
      tenantId: message.payload.tenantId,
      actor: actorOf(message.payload),
    })
  }
}

@Hookable()
@QueryHandler(C.ListControlsQuery)
export class ListControlsHandler {
  async handle(message: any) {
    return kernel().policies.controls({
      framework: message.payload.framework,
      code: message.payload.code,
      tenantId: message.payload.tenantId,
    })
  }
}

@Hookable()
@QueryHandler(C.ListControlRunsQuery)
export class ListControlRunsHandler {
  async handle(message: any) {
    return kernel().policies.controlRuns({
      framework: message.payload.framework as FrameworkCode | undefined,
      status: message.payload.status as any,
      since: message.payload.since,
      limit: message.payload.limit,
      tenantId: message.payload.tenantId,
    })
  }
}

// Evidence ------------------------------------------------------------------

@Hookable()
@CommandHandler(C.RecordEvidenceCommand)
export class RecordEvidenceHandler {
  async handle(message: any) {
    return kernel().evidence.record({
      kind: message.payload.kind as EvidenceKind,
      source: message.payload.source,
      subjectType: message.payload.subjectType,
      subjectId: message.payload.subjectId,
      payload: message.payload.payload,
      relatedIds: message.payload.relatedIds,
      occurredAt: message.payload.occurredAt,
      tenantId: message.payload.tenantId,
      actorId: message.payload.actorId,
      correlationId: message.payload.correlationId,
      actor: actorOf(message.payload),
    })
  }
}

@Hookable()
@QueryHandler(C.VerifyEvidenceQuery)
export class VerifyEvidenceHandler {
  async handle(message: any) {
    return kernel().evidence.verify(message.payload.evidenceId, message.payload.tenantId)
  }
}

@Hookable()
@CommandHandler(C.RevokeEvidenceCommand)
export class RevokeEvidenceHandler {
  async handle(message: any) {
    return kernel().evidence.revoke(
      message.payload.evidenceId,
      message.payload.reason,
      message.payload.tenantId,
      actorOf(message.payload),
    )
  }
}

@Hookable()
@QueryHandler(C.ListEvidenceQuery)
export class ListEvidenceHandler {
  async handle(message: any) {
    return kernel().evidence.list({
      kind: message.payload.kind as EvidenceKind | undefined,
      subjectType: message.payload.subjectType,
      subjectId: message.payload.subjectId,
      status: message.payload.status,
      since: message.payload.since,
      limit: message.payload.limit,
      tenantId: message.payload.tenantId,
    })
  }
}

// Frameworks ----------------------------------------------------------------

@Hookable()
@QueryHandler(C.ListFrameworksQuery)
export class ListFrameworksHandler {
  async handle(message: any) {
    return kernel().frameworks.list({
      code: message.payload.code as FrameworkCode | undefined,
      version: message.payload.version,
    })
  }
}

@Hookable()
@CommandHandler(C.RegisterFrameworkCommand)
export class RegisterFrameworkHandler {
  async handle(message: any) {
    return kernel().frameworks.register({
      code: message.payload.code as FrameworkCode,
      name: message.payload.name,
      version: message.payload.version,
      description: message.payload.description,
      controls: message.payload.controls,
      publishedAt: message.payload.publishedAt,
      metadata: message.payload.metadata,
      actor: actorOf(message.payload),
    })
  }
}

// Reports -------------------------------------------------------------------

@Hookable()
@CommandHandler(C.GenerateReportCommand)
export class GenerateReportHandler {
  async handle(message: any) {
    return kernel().reports.generate({
      framework: message.payload.framework as FrameworkCode,
      from: message.payload.from,
      to: message.payload.to,
      scope: message.payload.scope,
      exceptions: message.payload.exceptions,
      tenantId: message.payload.tenantId,
      actor: actorOf(message.payload),
    })
  }
}

@Hookable()
@QueryHandler(C.VerifyReportQuery)
export class VerifyReportHandler {
  async handle(message: any) {
    return kernel().reports.verify(message.payload.reportId, message.payload.tenantId)
  }
}

@Hookable()
@QueryHandler(C.GetReportQuery)
export class GetReportHandler {
  async handle(message: any) {
    return kernel().reports.get(message.payload.reportId, message.payload.tenantId)
  }
}

@Hookable()
@QueryHandler(C.ListReportsQuery)
export class ListReportsHandler {
  async handle(message: any) {
    return kernel().reports.list({
      framework: message.payload.framework as FrameworkCode | undefined,
      status: message.payload.status,
      since: message.payload.since,
      tenantId: message.payload.tenantId,
    })
  }
}

// Residency -----------------------------------------------------------------

@Hookable()
@CommandHandler(C.DeclareResidencyRuleCommand)
export class DeclareResidencyRuleHandler {
  async handle(message: any) {
    return kernel().residency.declareRule({
      region: message.payload.region,
      allowedRegions: message.payload.allowedRegions,
      deniedRegions: message.payload.deniedRegions,
      purpose: message.payload.purpose,
      transferBasis: message.payload.transferBasis,
      enforce: message.payload.enforce,
      metadata: message.payload.metadata,
      tenantId: message.payload.tenantId,
      actor: actorOf(message.payload),
    })
  }
}

@Hookable()
@CommandHandler(C.DeclareLocationCommand)
export class DeclareLocationHandler {
  async handle(message: any) {
    return kernel().residency.declareLocation({
      module: message.payload.module,
      resource: message.payload.resource,
      field: message.payload.field,
      region: message.payload.region,
      tenantId: message.payload.tenantId,
      actor: actorOf(message.payload),
    })
  }
}

@Hookable()
@QueryHandler(C.CheckResidencyQuery)
export class CheckResidencyHandler {
  async handle(message: any) {
    return kernel().residency.check({
      region: message.payload.region,
      targetRegion: message.payload.targetRegion,
      purpose: message.payload.purpose,
      legalBasis: message.payload.legalBasis,
      tenantId: message.payload.tenantId,
    })
  }
}

@Hookable()
@CommandHandler(C.TransferCommand)
export class TransferHandler {
  async handle(message: any) {
    return kernel().residency.transfer({
      fromRegion: message.payload.fromRegion,
      toRegion: message.payload.toRegion,
      purpose: message.payload.purpose,
      legalBasis: message.payload.legalBasis,
      resourceType: message.payload.resourceType,
      resourceId: message.payload.resourceId,
      metadata: message.payload.metadata,
      tenantId: message.payload.tenantId,
      actor: actorOf(message.payload),
    })
  }
}

@Hookable()
@QueryHandler(C.ListTransfersQuery)
export class ListTransfersHandler {
  async handle(message: any) {
    return kernel().residency.transfers({
      fromRegion: message.payload.fromRegion,
      toRegion: message.payload.toRegion,
      approved: message.payload.approved,
      since: message.payload.since,
      tenantId: message.payload.tenantId,
    })
  }
}

// Scan and health -----------------------------------------------------------

@Hookable()
@CommandHandler(C.ScanCommand)
export class ScanHandler {
  async handle(message: any) {
    return kernel().scan({
      framework: message.payload.framework as FrameworkCode | undefined,
      tenantId: message.payload.tenantId,
      actor: actorOf(message.payload),
    })
  }
}

@Hookable()
@QueryHandler(C.ComplianceHealthQuery)
export class ComplianceHealthHandler {
  async handle() {
    return kernel().health()
  }
}
