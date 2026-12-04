import {randomUUID} from "node:crypto"
import type {
  ComplianceConfig,
  ComplianceEventContext,
  ComplianceFinding,
  ComplianceScanInput,
  ComplianceScanReport,
} from "../types.ts"
import {COMPLIANCE_ERRORS, ComplianceError} from "../errors.ts"
import {ComplianceAuditService} from "./audit.ts"
import {ClassificationService} from "./classification.ts"
import {DsrService} from "./dsr.ts"
import {EvidenceService} from "./evidence.ts"
import {PoliciesService} from "./policies.ts"
import {ResidencyService} from "./residency.ts"
import {RetentionService} from "./retention.ts"

export interface ScannerServiceOptions {
  audit: ComplianceAuditService
  evidence: EvidenceService
  classification: ClassificationService
  retention: RetentionService
  dsr: DsrService
  residency: ResidencyService
  policies: PoliciesService
  now?: () => number
  emit?: (name: string, payload: Record<string, unknown>, context?: ComplianceEventContext) => Promise<void>
}

export class ComplianceScanner {
  private readonly now: () => number
  private readonly emit: NonNullable<ScannerServiceOptions["emit"]>

  constructor(
    private readonly config: ComplianceConfig,
    private readonly options: ScannerServiceOptions,
  ) {
    this.now = options.now ?? (() => Date.now())
    this.emit = options.emit ?? (async () => {})
  }

  async scan(input: ComplianceScanInput = {}): Promise<ComplianceScanReport> {
    const scanId = randomUUID()
    const startedAt = new Date(this.now()).toISOString()
    const tenantId = input.tenantId ?? input.actor?.tenantId

    const classification = await this.options.classification.scan(tenantId)
    const retention = await this.options.retention.scanDue(this.now())
    await this.options.dsr.alertOverdue(this.now())
    const dsr = await this.options.dsr.summary(tenantId)
    const residency = await this.options.residency.audit(tenantId)
    const controls = await this.options.policies.runControls({
      framework: input.framework,
      tenantId,
      actor: input.actor,
    })
    const evidence = await this.options.evidence.summary(tenantId)

    const findings: ComplianceFinding[] = [
      ...classification.findings,
      ...retention.findings,
      ...residency.findings,
    ]
    const overdue = await this.options.dsr.overdue(this.now())
    for (const request of overdue) {
      findings.push({
        id: `dsr-overdue:${request.id}`,
        code: "COMPLIANCE_DSR_OVERDUE",
        severity: "critical",
        message: `La demande DSR ${request.id} est en retard depuis le ${request.dueAt}.`,
        subjectType: "dsr",
        subjectId: request.id,
        tenantId: request.tenantId,
        remediation: request.assigneeId
          ? `Relancer le responsable ${request.assigneeId}.`
          : "Assigner un responsable et traiter la demande.",
      })
    }
    for (const run of controls) {
      if (run.status !== "fail" && run.status !== "not-run") continue
      findings.push({
        id: `control-${run.code}:${run.id}`,
        code: `COMPLIANCE_CONTROL_${run.code}`,
        severity: run.status === "not-run" ? "medium" : "high",
        message: run.gap ?? `Le contrôle ${run.code} (${run.framework}) est en échec.`,
        subjectType: "control",
        subjectId: run.controlId,
        tenantId: run.tenantId,
        remediation: "Consultez la preuve du contrôle et corrigez l'écart.",
      })
    }
    if (evidence.invalid > 0) {
      findings.push({
        id: `evidence-invalid:${scanId}`,
        code: "COMPLIANCE_EVIDENCE_INVALID",
        severity: "critical",
        message: `${evidence.invalid} preuve(s) ne peuvent pas être vérifiées.`,
        subjectType: "evidence",
        subjectId: scanId,
        tenantId,
        remediation: "Révisez la clé de signature et régénérez les preuves concernées.",
      })
    }

    const gaps = findings.filter(item => item.severity === "high" || item.severity === "critical")
    const controlWarnings = controls.some(run => run.status === "warn")
    const status: ComplianceScanReport["status"] = gaps.length > 0
      ? "fail"
      : findings.length > 0 || controlWarnings
        ? "warn"
        : "pass"
    const completedAt = new Date(this.now()).toISOString()
    const report: ComplianceScanReport = {
      id: scanId,
      tenantId,
      startedAt,
      completedAt,
      status,
      classification,
      retention,
      dsr,
      residency,
      controls,
      evidence,
      findings,
      gaps,
    }
    await this.options.audit.record({
      action: "scan.run",
      outcome: status === "pass" ? "success" : "failure",
      resourceType: "scan",
      resourceId: scanId,
      actor: input.actor ?? {tenantId},
      context: {
        status,
        findings: findings.length,
        gaps: gaps.length,
        controls: controls.length,
        framework: input.framework,
      },
    })
    await this.emit("ComplianceScanCompleted", {
      scanId,
      status,
      findings: findings.length,
      gaps: gaps.length,
    }, input.actor ?? {tenantId})
    return report
  }

  assertEnabled(): void {
    if (!this.config.capabilities.includes("policies")) {
      throw new ComplianceError(COMPLIANCE_ERRORS.CAPABILITY_DISABLED, {capability: "policies"})
    }
  }
}
