import "reflect-metadata"
import {afterEach, describe, expect, it} from "bun:test"
import {COMPLIANCE_ERRORS} from "../source/errors.ts"
import {clean, makeKernel} from "./helpers.ts"

afterEach(() => clean())

describe("data residency", () => {
  it("allows declared regions and blocks denied or unknown regions", async () => {
    const {kernel} = makeKernel()
    await kernel.residency.declareRule({region: "eu", allowedRegions: ["eu", "us"], deniedRegions: ["ru"], enforce: true})

    expect((await kernel.residency.check({region: "eu", targetRegion: "us"})).allowed).toBe(true)
    expect((await kernel.residency.check({region: "eu", targetRegion: "ru"})).allowed).toBe(false)

    const transfer = await kernel.residency.transfer({fromRegion: "eu", toRegion: "us", purpose: "support"})
    expect(transfer.approved).toBe(true)
    expect((await kernel.evidence.verify(transfer.evidenceId!)).valid).toBe(true)
  })

  it("requires a legal basis outside allowed regions", async () => {
    const {kernel} = makeKernel()
    await kernel.residency.declareRule({region: "eu", allowedRegions: ["eu"], enforce: true})

    await expect(kernel.residency.transfer({
      fromRegion: "eu",
      toRegion: "br",
      purpose: "analytics",
    })).rejects.toMatchObject({code: COMPLIANCE_ERRORS.RESIDENCY_BASIS_REQUIRED.code})

    const approved = await kernel.residency.transfer({
      fromRegion: "eu",
      toRegion: "br",
      purpose: "analytics",
      legalBasis: "SCC-2021",
    })
    expect(approved.approved).toBe(true)
    expect(approved.legalBasis).toBe("SCC-2021")
  })

  it("persists denied transfers with evidence and blocks them", async () => {
    const {kernel} = makeKernel()
    await kernel.residency.declareRule({region: "eu", allowedRegions: ["eu"], deniedRegions: ["us"], enforce: true})
    const events: string[] = []
    kernel.on("ComplianceTransferDenied", () => { events.push("denied") })

    await expect(kernel.residency.transfer({
      fromRegion: "eu",
      toRegion: "us",
      purpose: "support",
    })).rejects.toMatchObject({code: COMPLIANCE_ERRORS.RESIDENCY_TRANSFER_DENIED.code})
    expect(events).toEqual(["denied"])

    const transfers = await kernel.residency.transfers({approved: false})
    expect(transfers.length).toBe(1)
    expect(transfers[0].reason).toBe("denied-region")
    expect((await kernel.evidence.verify(transfers[0].evidenceId!)).valid).toBe(true)
  })

  it("audits locations against residency rules", async () => {
    const {kernel} = makeKernel()
    await kernel.residency.declareRule({region: "eu", allowedRegions: ["eu"], enforce: true})
    await kernel.residency.declareLocation({module: "crm", resource: "customers", region: "eu"})
    await kernel.residency.declareLocation({module: "crm", resource: "leads", region: "us"})

    const audit = await kernel.residency.audit()
    expect(audit.locations).toBe(2)
    expect(audit.violations.length).toBe(1)
    expect(audit.violations[0].location.resource).toBe("leads")
    expect(audit.findings[0].code).toBe("COMPLIANCE_RESIDENCY_VIOLATION")
  })

  it("fails closed when no rule exists in strict mode", async () => {
    const {kernel} = makeKernel({residency: {enforce: true, allowedRegions: ["eu"]}})
    const check = await kernel.residency.check({region: "eu", targetRegion: "us"})
    expect(check.allowed).toBe(false)
    expect(check.reason).toBe("no-rule")
  })
})
