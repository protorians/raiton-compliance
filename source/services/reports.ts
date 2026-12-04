import {randomUUID} from "node:crypto"
import type {
  ComplianceAdapter,
  ComplianceConfig,
  ComplianceEventContext,
  ComplianceReport,
  ControlRun,
  EvidenceSignature,
  FrameworkDiff,
  GenerateReportInput,
  ReportFilter,
  ReportGap,
  ReportVerification,
} from "../types.ts"
import {COMPLIANCE_ERRORS, ComplianceError} from "../errors.ts"
import {ComplianceAuditService} from "./audit.ts"
import {EvidenceService, sha256} from "./evidence.ts"
import {FrameworksService} from "./frameworks.ts"
import {PoliciesService} from "./policies.ts"

export interface ReportsServiceOptions {
  audit: ComplianceAuditService
  evidence: EvidenceService
  frameworks: FrameworksService
  policies: PoliciesService
  now?: () => number
  emit?: (name: string, payload: Record<string, unknown>, context?: ComplianceEventContext) => Promise<void>
}

function reportBody(report: ComplianceReport): Record<string, unknown> {
  return {
    id: report.id,
    tenantId: report.tenantId,
    framework: report.framework,
    frameworkVersion: report.frameworkVersion,
    period: report.period,
    scope: report.scope,
    status: report.status,
    controls: report.controls,
    evidenceIds: report.evidenceIds,
    gaps: report.gaps,
    exceptions: report.exceptions,
    generatedAt: report.generatedAt,
    generatedBy: report.generatedBy,
  }
}

export class ReportsService {
  private readonly now: () => number
  private readonly emit: NonNullable<ReportsServiceOptions["emit"]>

  constructor(
    private readonly adapter: ComplianceAdapter,
    private readonly config: ComplianceConfig,
    private readonly options: ReportsServiceOptions,
  ) {
    this.now = options.now ?? (() => Date.now())
    this.emit = options.emit ?? (async () => {})
  }

  async generate(input: GenerateReportInput): Promise<ComplianceReport> {
    this.assertCapability("reports")
    const framework = await this.options.frameworks.get(input.framework)
    const to = input.to ?? new Date(this.now()).toISOString()
    const from = input.from ?? new Date(this.now() - this.config.reports.defaultPeriodDays * 86_400_000).toISOString()
    if (!Number.isFinite(Date.parse(from)) || !Number.isFinite(Date.parse(to))) {
      throw new ComplianceError(COMPLIANCE_ERRORS.REPORT_INVALID, {field: "period", from, to})
    }
    if (Date.parse(from) > Date.parse(to)) {
      throw new ComplianceError(COMPLIANCE_ERRORS.REPORT_INVALID, {field: "period", hint: "from doit précéder to."})
    }
    const controls: ControlRun[] = await this.options.policies.runControls({
      framework: input.framework,
      tenantId: input.tenantId,
      actor: input.actor,
    })
    const periodEvidence = await this.adapter.listEvidence({
      tenantId: input.tenantId,
      since: from,
      limit: 1000,
    })
    const evidenceIds = [...new Set([
      ...controls.map(run => run.evidenceId).filter((id): id is string => Boolean(id)),
      ...periodEvidence
        .filter(item => item.occurredAt <= to)
        .map(item => item.id),
    ])]
    const gaps: ReportGap[] = controls
      .filter(run => run.status === "fail" || run.status === "not-run")
      .map(run => ({
        controlCode: run.code,
        severity: "high",
        message: run.gap ?? `Contrôle ${run.code} en échec.`,
      }))

    let status: ComplianceReport["status"] = "final"
    for (const evidenceId of evidenceIds) {
      const verification = await this.options.evidence.verify(evidenceId, input.tenantId)
      if (!verification.valid) {
        status = "refused"
        gaps.push({
          controlCode: "EVIDENCE",
          severity: "critical",
          message: `Preuve ${evidenceId} invalide : ${verification.reason ?? "inconnue"}.`,
        })
      }
    }
    if (this.config.reports.requireEvidence && evidenceIds.length === 0) {
      status = "refused"
      gaps.push({
        controlCode: "EVIDENCE",
        severity: "critical",
        message: "Aucune preuve disponible pour la période et le périmètre.",
      })
    }

    const report: ComplianceReport = {
      id: randomUUID(),
      tenantId: input.tenantId,
      framework: input.framework,
      frameworkVersion: framework.version,
      period: {from, to},
      scope: input.scope ?? {},
      status,
      controls,
      evidenceIds,
      gaps,
      exceptions: input.exceptions ?? [],
      generatedAt: new Date(this.now()).toISOString(),
      generatedBy: input.actor?.actorId,
      digest: "",
      signature: {algorithm: "ed25519", value: "", signedAt: new Date(this.now()).toISOString()},
    }
    const signed = await this.options.evidence.signPayload(reportBody(report))
    report.digest = signed.digest
    report.signature = signed.signature

    const evidence = await this.options.evidence.record({
      kind: "report",
      source: "reports.service",
      subjectType: "report",
      subjectId: report.id,
      tenantId: input.tenantId,
      actor: input.actor,
      relatedIds: [report.digest],
      payload: {
        framework: report.framework,
        frameworkVersion: report.frameworkVersion,
        period: report.period,
        status: report.status,
        digest: report.digest,
        controls: controls.length,
        evidence: evidenceIds.length,
        gaps: gaps.length,
      },
    })
    report.evidenceId = evidence.id
    await this.adapter.createReport(report)
    await this.options.audit.record({
      action: "report.generate",
      outcome: status === "refused" ? "failure" : "success",
      resourceType: "report",
      resourceId: report.id,
      actor: input.actor,
      context: {
        framework: report.framework,
        frameworkVersion: report.frameworkVersion,
        status,
        gaps: gaps.length,
      },
    })
    await this.emit("ComplianceReportGenerated", {
      reportId: report.id,
      framework: report.framework,
      frameworkVersion: report.frameworkVersion,
      status: report.status,
      gaps: gaps.length,
    }, input.actor ?? {tenantId: report.tenantId})
    return report
  }

  async get(id: string, tenantId?: string): Promise<ComplianceReport> {
    this.assertCapability("reports")
    const report = await this.adapter.getReport(id)
    if (!report) throw new ComplianceError(COMPLIANCE_ERRORS.REPORT_NOT_FOUND, {reportId: id})
    this.assertTenant(report.tenantId, tenantId)
    return report
  }

  async list(filter: ReportFilter = {}): Promise<ComplianceReport[]> {
    this.assertCapability("reports")
    return this.adapter.listReports(filter)
  }

  async verify(id: string, tenantId?: string): Promise<ReportVerification> {
    const report = await this.get(id, tenantId)
    if (report.status === "refused") {
      return {valid: false, reason: "refused", report}
    }
    const body = reportBody(report)
    const digestValid = report.digest === `sha256:${sha256(body)}`
    const signatureValid = digestValid
      ? await this.options.evidence.verifyPayload(body, report.digest, report.signature as EvidenceSignature)
      : false
    if (!signatureValid) {
      await this.options.audit.record({
        action: "report.verify",
        outcome: "failure",
        resourceType: "report",
        resourceId: id,
        actor: {tenantId: report.tenantId},
        context: {reason: "signature"},
      })
      return {valid: false, reason: digestValid ? "signature-invalid" : "digest-mismatch", report}
    }
    for (const evidenceId of report.evidenceIds) {
      const verification = await this.options.evidence.verify(evidenceId, report.tenantId)
      if (!verification.valid) {
        return {valid: false, reason: `evidence:${verification.reason}`, report}
      }
    }

    let changes: FrameworkDiff | undefined
    try {
      const current = await this.options.frameworks.get(report.framework)
      if (current.version !== report.frameworkVersion) {
        changes = await this.options.frameworks.diff(report.framework, report.frameworkVersion, current.version)
      }
    } catch {
      changes = undefined
    }
    await this.options.audit.record({
      action: "report.verify",
      outcome: "success",
      resourceType: "report",
      resourceId: id,
      actor: {tenantId: report.tenantId},
      context: {changes: changes ? changes.added.length + changes.removed.length + changes.changed.length : 0},
    })
    return {valid: true, report, changes}
  }

  private assertCapability(capability: "reports"): void {
    if (!this.config.capabilities.includes(capability)) {
      throw new ComplianceError(COMPLIANCE_ERRORS.CAPABILITY_DISABLED, {capability})
    }
  }

  private assertTenant(resourceTenant: string | undefined, requested?: string): void {
    if (resourceTenant !== undefined && requested !== undefined && resourceTenant !== requested) {
      throw new ComplianceError(COMPLIANCE_ERRORS.TENANT_FORBIDDEN, {resource: "report"})
    }
  }
}
