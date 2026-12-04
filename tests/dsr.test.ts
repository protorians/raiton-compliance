import "reflect-metadata"
import {afterEach, describe, expect, it} from "bun:test"
import {COMPLIANCE_ERRORS} from "../source/errors.ts"
import {clean, makeKernel, moduleHook} from "./helpers.ts"

afterEach(() => clean())

describe("DSR lifecycle", () => {
  it("requires identity verification and processes an access request", async () => {
    const {kernel} = makeKernel()
    const hook = moduleHook("crm")
    kernel.hooks.register(hook)

    const request = await kernel.dsr.open({
      type: "access",
      requesterId: "user-1",
      legalBasis: "consent",
      scope: {modules: ["crm"]},
    })
    expect(request.status).toBe("identity-verification")
    expect(request.dueAt).toBeTruthy()

    await expect(kernel.dsr.process({request: request.id})).rejects.toMatchObject({
      code: COMPLIANCE_ERRORS.DSR_IDENTITY_REQUIRED.code,
    })

    const verified = await kernel.dsr.verifyIdentity({
      request: request.id,
      method: "email",
      verifiedBy: "dpo",
    })
    expect(verified.identity.verified).toBe(true)

    const result = await kernel.dsr.process({request: request.id})
    expect(result.complete).toBe(true)
    expect(result.request.status).toBe("completed")
    expect(result.export?.itemCount).toBe(2)
    expect(result.export?.modules).toEqual(["crm"])
    expect(result.export?.checksum.startsWith("sha256:")).toBe(true)
    expect(hook.collected).toBe(1)

    const stored = await kernel.dsr.getExport(result.export!.id)
    expect(stored.payload).toBeDefined()
    expect((await kernel.evidence.verify(result.evidenceIds[0])).valid).toBe(true)
  })

  it("supports CSV portability exports", async () => {
    const {kernel} = makeKernel()
    kernel.hooks.register(moduleHook("crm"))
    const request = await kernel.dsr.open({type: "portability", requesterId: "user-2", legalBasis: "consent"})
    await kernel.dsr.verifyIdentity({request: request.id, method: "mfa", verifiedBy: "dpo"})
    const result = await kernel.dsr.process({request: request.id, format: "csv"})
    expect(result.export?.format).toBe("csv")
    expect(String((result.export?.payload as any).csv)).toContain('"email"')
  })

  it("marks an erasure incomplete when a module does not expose erase", async () => {
    const {kernel} = makeKernel()
    kernel.hooks.register({module: "crm"})
    const request = await kernel.dsr.open({type: "erasure", requesterId: "user-3", legalBasis: "consent"})
    await kernel.dsr.verifyIdentity({request: request.id, method: "email", verifiedBy: "dpo"})
    const result = await kernel.dsr.process({request: request.id})
    expect(result.complete).toBe(false)
    expect(result.request.status).toBe("incomplete")
    expect(result.exceptions.join(" ")).toContain("crm")
  })

  it("erases through hooks and records the proof", async () => {
    const {kernel} = makeKernel()
    const hook = moduleHook("crm")
    kernel.hooks.register(hook)
    const request = await kernel.dsr.open({type: "erasure", requesterId: "user-4", legalBasis: "consent"})
    await kernel.dsr.verifyIdentity({request: request.id, method: "document", verifiedBy: "dpo"})
    const result = await kernel.dsr.process({request: request.id})
    expect(result.complete).toBe(true)
    expect(hook.erased).toBe(1)
    expect(result.request.status).toBe("completed")
  })

  it("records objections and rejects requests with a proof", async () => {
    const {kernel} = makeKernel()
    const hook = moduleHook("crm")
    kernel.hooks.register(hook)
    const request = await kernel.dsr.open({type: "objection", requesterId: "user-5", legalBasis: "consent"})
    await kernel.dsr.verifyIdentity({request: request.id, method: "manual", verifiedBy: "dpo"})
    const result = await kernel.dsr.process({request: request.id})
    expect(result.complete).toBe(true)
    expect(hook.objected).toBe(1)

    const rejected = await kernel.dsr.open({type: "access", requesterId: "user-6", legalBasis: "consent"})
    const after = await kernel.dsr.reject({request: rejected.id, reason: "identité non prouvée"})
    expect(after.status).toBe("rejected")
    expect(after.rejectionReason).toBe("identité non prouvée")
    expect((await kernel.evidence.list({subjectId: rejected.id})).length).toBe(2)
  })

  it("detects overdue requests and emits alerts", async () => {
    const {kernel, clock} = makeKernel()
    const request = await kernel.dsr.open({
      type: "access",
      requesterId: "late",
      legalBasis: "consent",
      dueAt: new Date(clock.now() - 86_400_000).toISOString(),
      assigneeId: "dpo-1",
    })
    const events: string[] = []
    kernel.on("ComplianceDsrOverdue", () => { events.push("overdue") })
    const overdue = await kernel.dsr.overdue()
    expect(overdue.map(item => item.id)).toEqual([request.id])
    await kernel.dsr.alertOverdue()
    expect(events).toEqual(["overdue"])
    expect((await kernel.dsr.summary()).overdue).toBe(1)
  })

  it("isolates DSR by tenant", async () => {
    const {kernel} = makeKernel({mode: "multi"})
    const request = await kernel.dsr.open({
      type: "access",
      requesterId: "user",
      legalBasis: "consent",
      tenantId: "alpha",
    })
    await expect(kernel.dsr.get(request.id, "beta")).rejects.toMatchObject({
      code: COMPLIANCE_ERRORS.TENANT_FORBIDDEN.code,
    })
  })
})
