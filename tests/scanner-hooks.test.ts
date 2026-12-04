import "reflect-metadata"
import {afterEach, describe, expect, it} from "bun:test"
import {planComplianceJobs} from "../source/jobs.ts"
import {sanitizeContext} from "../source/services/audit.ts"
import {COMPLIANCE_ERRORS} from "../source/errors.ts"
import {clean, makeKernel, moduleHook} from "./helpers.ts"

afterEach(() => clean())

describe("compliance scanner", () => {
  it("aggregates classification, retention, DSR, residency and control findings", async () => {
    const {kernel, clock} = makeKernel({residency: {enforce: true, allowedRegions: ["eu"]}})
    kernel.hooks.register(moduleHook("crm"))
    await kernel.classification.declareAsset({module: "crm", resource: "leads"})
    await kernel.classification.classify({
      module: "crm",
      resource: "customers",
      level: "pii",
      purpose: "support",
      legalBasis: "consent",
    })
    const policy = await kernel.retention.declare({
      name: "crm",
      module: "crm",
      legalBasis: "consent",
      durationDays: 1,
    })
    await kernel.retention.track({policy: policy.id, resourceType: "customer", resourceId: "c1"})
    await kernel.dsr.open({
      type: "access",
      requesterId: "late",
      legalBasis: "consent",
      dueAt: new Date(clock.now() - 86_400_000).toISOString(),
    })
    await kernel.residency.declareRule({region: "eu", allowedRegions: ["eu"], enforce: true})
    await kernel.residency.declareLocation({module: "crm", resource: "customers", region: "us"})
    clock.advance(2 * 86_400_000)

    const scan = await kernel.scan({framework: "GDPR"})
    expect(scan.status).toBe("fail")
    expect(scan.classification.unclassified.length).toBe(1)
    expect(scan.retention.executed).toBe(1)
    expect(scan.dsr.overdue).toBe(1)
    expect(scan.residency.violations.length).toBe(1)
    expect(scan.gaps.map(item => item.code)).toContain("COMPLIANCE_DSR_OVERDUE")
    expect(scan.gaps.map(item => item.code)).toContain("COMPLIANCE_RESIDENCY_VIOLATION")
    expect(scan.evidence.invalid).toBe(0)

    const audit = await kernel.audit.list({action: "scan.run"})
    expect(audit.length).toBe(1)
    expect(audit[0].outcome).toBe("failure")
  })

  it("reports a clean scan on an empty installation", async () => {
    const {kernel} = makeKernel()
    const scan = await kernel.scan({framework: "GDPR"})
    expect(scan.status).toBe("warn")
    expect(scan.gaps.length).toBe(0)
    expect(scan.controls.length).toBe(6)
  })

  it("plans jobs according to enabled capabilities", () => {
    const {kernel} = makeKernel({capabilities: ["foundation", "data-classification", "policies", "evidence"]})
    const plan = planComplianceJobs(kernel.config)
    expect(plan.jobs.map(job => job.name)).toContain("compliance.controls.run")
    expect(plan.jobs.map(job => job.name)).not.toContain("compliance.dsr.export")
    expect(plan.queues).toEqual(["compliance"])
    expect(plan.outbox).toBe(true)
  })

  it("redacts secrets from audit contexts", () => {
    const sanitized = sanitizeContext({
      token: "abc",
      nested: {password: "p@ss", keep: "ok"},
      list: [{apiKey: "k"}],
    })
    expect((sanitized as any).token).toBe("[REDACTED]")
    expect((sanitized as any).nested.password).toBe("[REDACTED]")
    expect((sanitized as any).nested.keep).toBe("ok")
    expect((sanitized as any).list[0].apiKey).toBe("[REDACTED]")
  })

  it("fails closed when a retention hook is disabled", async () => {
    const {kernel, clock} = makeKernel()
    kernel.hooks.register(moduleHook("crm", {retain: undefined}))
    const policy = await kernel.retention.declare({
      name: "crm",
      module: "crm",
      legalBasis: "consent",
      durationDays: 1,
    })
    await kernel.retention.track({policy: policy.id, resourceType: "customer", resourceId: "c1"})
    clock.advance(2 * 86_400_000)
    const scan = await kernel.retention.scanDue()
    expect(scan.skipped).toBe(1)
    expect(scan.findings[0].code).toBe("COMPLIANCE_RETENTION_SKIPPED")
  })

  it("rejects disabled capabilities", async () => {
    const {kernel} = makeKernel({capabilities: ["foundation", "data-classification"]})
    await expect(kernel.retention.declare({
      name: "disabled",
      legalBasis: "consent",
      durationDays: 30,
    })).rejects.toMatchObject({code: COMPLIANCE_ERRORS.CAPABILITY_DISABLED.code})
  })
})
