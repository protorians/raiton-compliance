import "reflect-metadata"
import {afterEach, describe, expect, it} from "bun:test"
import {COMPLIANCE_ERRORS} from "../source/errors.ts"
import {clean, makeKernel, moduleHook} from "./helpers.ts"

afterEach(() => clean())

describe("data classification", () => {
  it("classifies, propagates to module hooks and masks values", async () => {
    const {kernel} = makeKernel()
    const hook = moduleHook("crm")
    kernel.hooks.register(hook)

    const classification = await kernel.classification.classify({
      module: "crm",
      resource: "customers",
      field: "email",
      level: "pii",
      purpose: "support",
      legalBasis: "consent",
      retentionDays: 365,
      actor: {actorId: "dpo"},
    })

    expect(classification.level).toBe("pii")
    expect(classification.masking).toBe("email")
    expect(classification.encrypted).toBe(false)
    expect(classification.propagatedAt).toBeTruthy()
    expect(hook.classified).toBe(1)
    expect(kernel.classification.mask(classification, "user@example.com")).toBe("u***@example.com")

    const audit = await kernel.audit.list({action: "classification.declare"})
    expect(audit.length).toBe(1)
    expect(audit[0].actorId).toBe("dpo")
  })

  it("enforces purpose and legal basis, and validates levels", async () => {
    const {kernel} = makeKernel()
    await expect(kernel.classification.classify({
      module: "crm",
      resource: "customers",
      level: "pii",
      purpose: "",
      legalBasis: "consent",
    })).rejects.toMatchObject({code: COMPLIANCE_ERRORS.CLASSIFICATION_INVALID.code})

    await expect(kernel.classification.classify({
      module: "crm",
      resource: "customers",
      level: "unknown" as any,
      purpose: "support",
      legalBasis: "consent",
    })).rejects.toMatchObject({code: COMPLIANCE_ERRORS.CLASSIFICATION_INVALID.code})
  })

  it("flags unclassified assets without deleting them", async () => {
    const {kernel} = makeKernel()
    await kernel.classification.declareAsset({module: "billing", resource: "invoices"})
    await kernel.classification.classify({
      module: "crm",
      resource: "customers",
      level: "internal",
      purpose: "support",
      legalBasis: "contract",
    })

    const scan = await kernel.classification.scan()
    expect(scan.assets).toBe(2)
    expect(scan.unclassified.length).toBe(1)
    expect(scan.unclassified[0].resource).toBe("invoices")
    expect(scan.findings[0].code).toBe("COMPLIANCE_CLASSIFICATION_MISSING")
  })

  it("fails closed on unclassified masking and isolates tenants", async () => {
    const {kernel} = makeKernel({mode: "multi"})
    const classification = await kernel.classification.classify({
      module: "crm",
      resource: "customers",
      level: "sensitive",
      purpose: "support",
      legalBasis: "consent",
      tenantId: "alpha",
    })
    expect(classification.encrypted).toBe(true)
    expect(await kernel.classification.maskValue("crm", "unknown", undefined, "secret", "alpha")).toBe("[UNCLASSIFIED]")
    await expect(kernel.classification.get(classification.id, "beta")).rejects.toMatchObject({
      code: COMPLIANCE_ERRORS.TENANT_FORBIDDEN.code,
    })
  })
})

describe("retention", () => {
  it("executes a due retention through the module hook and proves it", async () => {
    const {kernel, clock} = makeKernel()
    const hook = moduleHook("crm")
    kernel.hooks.register(hook)

    const policy = await kernel.retention.declare({
      name: "crm-30d",
      module: "crm",
      legalBasis: "consent",
      durationDays: 30,
      action: "delete",
    })
    const execution = await kernel.retention.track({
      policy: policy.id,
      resourceType: "customer",
      resourceId: "cust-1",
      occurredAt: new Date(clock.now()).toISOString(),
    })
    const dueAt = Date.parse(execution.dueAt)
    clock.current = dueAt + 86_400_000

    const scan = await kernel.retention.scanDue()
    expect(scan.due).toBe(1)
    expect(scan.executed).toBe(1)
    expect(hook.retained).toBe(1)
    const after = await kernel.retention.getExecution(execution.id)
    expect(after.status).toBe("executed")
    expect(after.evidenceId).toBeTruthy()
    const verification = await kernel.evidence.verify(after.evidenceId!)
    expect(verification.valid).toBe(true)
  })

  it("extends retention under a legal hold with evidence", async () => {
    const {kernel, clock} = makeKernel()
    const hook = moduleHook("crm")
    kernel.hooks.register(hook)
    const policy = await kernel.retention.declare({
      name: "crm-hold",
      module: "crm",
      legalBasis: "consent",
      durationDays: 10,
    })
    const execution = await kernel.retention.track({
      policy: policy.id,
      resourceType: "customer",
      resourceId: "cust-2",
    })
    const hold = await kernel.retention.placeHold({
      resourceType: "customer",
      resourceId: "cust-2",
      reason: "litigation",
      legalBasis: "legal-obligation",
      until: new Date(clock.now() + 365 * 86_400_000).toISOString(),
    })
    clock.advance(11 * 86_400_000)

    const scan = await kernel.retention.scanDue()
    expect(scan.extended).toBe(1)
    expect(hook.retained).toBe(0)
    const after = await kernel.retention.getExecution(execution.id)
    expect(after.status).toBe("extended")
    expect(after.message).toContain("litigation")
    expect((await kernel.evidence.list({kind: "retention"})).length).toBe(1)

    await kernel.retention.releaseHold(hold.id)
    const holds = await kernel.retention.holds({active: false})
    expect(holds.length).toBe(1)
  })

  it("extends when the module raises a legal exception", async () => {
    const {kernel, clock} = makeKernel()
    kernel.hooks.register(moduleHook("crm", {
      retain() {
        return {handled: true, affected: 0, exception: "obligation légale"}
      },
    }))
    const policy = await kernel.retention.declare({
      name: "crm-exception",
      module: "crm",
      legalBasis: "consent",
      durationDays: 5,
    })
    const execution = await kernel.retention.track({policy: policy.id, resourceType: "customer", resourceId: "c3"})
    clock.advance(6 * 86_400_000)
    const scan = await kernel.retention.scanDue()
    expect(scan.extended).toBe(1)
    expect((await kernel.retention.getExecution(execution.id)).status).toBe("extended")
  })

  it("marks a missing hook as skipped and reports a gap", async () => {
    const {kernel, clock} = makeKernel()
    const policy = await kernel.retention.declare({
      name: "unknown-module",
      module: "unknown",
      legalBasis: "consent",
      durationDays: 5,
    })
    await kernel.retention.track({policy: policy.id, resourceType: "unknown", resourceId: "x"})
    clock.advance(6 * 86_400_000)
    const scan = await kernel.retention.scanDue()
    expect(scan.skipped).toBe(1)
    expect(scan.findings[0].code).toBe("COMPLIANCE_RETENTION_SKIPPED")
  })

  it("rejects invalid durations", async () => {
    const {kernel} = makeKernel()
    await expect(kernel.retention.declare({
      name: "too-long",
      legalBasis: "consent",
      durationDays: 100_000,
    })).rejects.toMatchObject({code: COMPLIANCE_ERRORS.RETENTION_DURATION_INVALID.code})
  })
})
