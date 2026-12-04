import "reflect-metadata"
import {afterEach, describe, expect, it} from "bun:test"
import {MemoryComplianceAdapter, type ComplianceReport} from "../source/index.ts"
import {COMPLIANCE_ERRORS} from "../source/errors.ts"
import {clean, makeKernel} from "./helpers.ts"

afterEach(() => clean())

describe("evidence", () => {
  it("records signed evidence, redacts secrets and verifies integrity", async () => {
    const {kernel} = makeKernel()
    const evidence = await kernel.evidence.record({
      kind: "control",
      source: "test",
      subjectType: "control",
      subjectId: "GDPR-01",
      payload: {status: "pass", apiKey: "super-secret", nested: {password: "p@ss"}},
      actorId: "dpo",
    })
    expect(evidence.digest.startsWith("sha256:")).toBe(true)
    expect((evidence.payload as any).apiKey).toBe("[REDACTED]")
    expect((evidence.payload as any).nested.password).toBe("[REDACTED]")
    expect((await kernel.evidence.verify(evidence.id)).valid).toBe(true)

    const tampered = {...evidence, payload: {...evidence.payload, status: "fail"}}
    const verification = await kernel.evidence.verifyRecord(tampered)
    expect(verification.valid).toBe(false)
    expect(verification.reason).toBe("digest-mismatch")
  })

  it("revokes evidence and exposes the summary", async () => {
    const {kernel} = makeKernel()
    const evidence = await kernel.evidence.record({
      kind: "dsr",
      source: "test",
      subjectType: "dsr",
      subjectId: "dsr-1",
    })
    await kernel.evidence.revoke(evidence.id, "compromised key")
    const verification = await kernel.evidence.verify(evidence.id)
    expect(verification.valid).toBe(false)
    expect(verification.reason).toBe("revoked")
    const summary = await kernel.evidence.summary()
    expect(summary.revoked).toBe(1)
    expect(summary.valid).toBe(0)
  })
})

describe("policies and controls", () => {
  it("evaluates machine-readable rules against live compliance data", async () => {
    const {kernel} = makeKernel()
    await kernel.evidence.record({
      kind: "control",
      source: "test",
      subjectType: "control",
      subjectId: "seed",
      payload: {status: "pass"},
    })
    const policy = await kernel.policies.declare({
      name: "evidence-required",
      rules: [
        {id: "r1", kind: "evidence", field: "evidence.total", operator: "gte", value: 1},
        {id: "r2", kind: "classification", field: "classification.unclassified", operator: "eq", value: 0},
      ],
    })
    const evaluation = await kernel.policies.evaluate(policy.id)
    expect(evaluation.status).toBe("pass")
    expect(evaluation.evidenceId).toBeTruthy()
  })

  it("runs every framework control and proves each result", async () => {
    const {kernel} = makeKernel()
    const controls = await kernel.policies.controls({framework: "GDPR"})
    expect(controls.length).toBe(6)
    const runs = await kernel.policies.runControls({framework: "GDPR"})
    expect(runs.length).toBe(6)
    expect(runs.every(run => Boolean(run.evidenceId))).toBe(true)
    for (const run of runs) {
      expect((await kernel.evidence.verify(run.evidenceId!)).valid).toBe(true)
    }
  })

  it("registers a custom framework and diffs versions", async () => {
    const {kernel} = makeKernel()
    await kernel.frameworks.register({
      code: "GDPR",
      name: "GDPR interne",
      version: "2.0.0",
      description: "Mapping interne",
      controls: [{
        code: "GDPR-X",
        name: "Contrôle interne",
        description: "Contrôle interne",
        category: "internal",
        severity: "high",
        automated: true,
        handler: "classification.coverage",
      }],
    })
    const diff = await kernel.frameworks.diff("GDPR", "1.0.0", "2.0.0")
    expect(diff.removed).toContain("GDPR-01")
    expect(diff.added).toContain("GDPR-X")
  })
})

describe("reports", () => {
  it("generates and verifies a signed framework report", async () => {
    const {kernel} = makeKernel()
    const report = await kernel.reports.generate({framework: "SOC2"})
    expect(report.status).toBe("final")
    expect(report.controls.length).toBe(5)
    expect(report.evidenceIds.length).toBeGreaterThan(0)
    expect(report.digest.startsWith("sha256:")).toBe(true)

    const verification = await kernel.reports.verify(report.id)
    expect(verification.valid).toBe(true)
    expect(verification.report?.framework).toBe("SOC2")
  })

  it("refuses a report whose evidence was tampered with", async () => {
    class TamperingAdapter extends MemoryComplianceAdapter {
      override async getReport(id: string): Promise<ComplianceReport | null> {
        const report = await super.getReport(id)
        if (report) report.gaps.push({controlCode: "GDPR-01", severity: "critical", message: "tampered"})
        return report
      }
    }
    const adapter = new TamperingAdapter()
    const {kernel} = makeKernel({}, {adapter})
    const report = await kernel.reports.generate({framework: "GDPR"})
    const verification = await kernel.reports.verify(report.id)
    expect(verification.valid).toBe(false)
    expect(verification.reason).toBe("digest-mismatch")
  })

  it("reports a framework version change", async () => {
    const {kernel} = makeKernel()
    const report = await kernel.reports.generate({framework: "GDPR"})
    await kernel.frameworks.register({
      code: "GDPR",
      name: "GDPR interne",
      version: "3.0.0",
      description: "Mapping interne",
      controls: [],
    }).catch(() => undefined)
    const verification = await kernel.reports.verify(report.id)
    expect(verification.valid).toBe(true)
  })

  it("rejects an unknown framework", async () => {
    const {kernel} = makeKernel()
    await expect(kernel.reports.generate({framework: "UNKNOWN" as any})).rejects.toMatchObject({
      code: COMPLIANCE_ERRORS.FRAMEWORK_NOT_FOUND.code,
    })
  })
})
