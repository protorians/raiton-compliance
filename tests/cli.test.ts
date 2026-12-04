import "reflect-metadata"
import {afterEach, describe, expect, it} from "bun:test"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import {ComplianceCliService} from "../source/cli/service.ts"
import {CONFIG_FILE} from "../source/config.ts"
import {clean} from "./helpers.ts"

const directories: string[] = []

function workdir(): string {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "raiton-compliance-cli-"))
  directories.push(directory)
  return directory
}

afterEach(() => {
  clean()
  for (const directory of directories.splice(0)) {
    fs.rmSync(directory, {recursive: true, force: true})
  }
})

describe("compliance CLI", () => {
  it("initializes a versioned configuration and the persistence plan", async () => {
    const directory = workdir()
    const service = new ComplianceCliService(directory)

    const dryRun = await service.init({dryRun: true})
    expect(dryRun.code).toBe(0)
    expect(fs.existsSync(path.join(directory, CONFIG_FILE))).toBe(false)

    const result = await service.init({preset: "local", orm: "generic", dialect: "postgres"})
    expect(result.code).toBe(0)
    expect(fs.existsSync(path.join(directory, CONFIG_FILE))).toBe(true)

    const config = JSON.parse(fs.readFileSync(path.join(directory, CONFIG_FILE), "utf-8"))
    expect(config.configVersion).toBe(1)
    expect(config.capabilities).toContain("dsr")
    expect(fs.existsSync(path.join(directory, "source/database/schema.sql"))).toBe(true)
    expect(fs.existsSync(path.join(directory, "source/database/adapter.ts"))).toBe(true)

    const schema = fs.readFileSync(path.join(directory, "source/database/schema.sql"), "utf-8")
    expect(schema).toContain("compliance_classifications")
    expect(schema).toContain("compliance_dsr")
    expect(schema).toContain("compliance_evidence")
  })

  it("refuses to overwrite without --force", async () => {
    const directory = workdir()
    const service = new ComplianceCliService(directory)
    expect((await service.init({})).code).toBe(0)
    const second = await service.init({})
    expect(second.code).toBe(2)
    expect(second.message).toContain("COMPLIANCE_CONFIG_INVALID")
  })

  it("runs doctor, capabilities and generate with stable output", async () => {
    const directory = workdir()
    const service = new ComplianceCliService(directory)
    await service.init({})

    const doctor = await service.doctor({json: true})
    expect(doctor.code).toBe(0)
    expect((doctor.data as any).status).not.toBe("unhealthy")

    const capabilities = await service.capabilities({json: true})
    expect(capabilities.code).toBe(0)
    expect((capabilities.data as any[]).length).toBe(9)
    expect((capabilities.data as any[]).find(item => item.id === "dsr").enabled).toBe(true)

    const generated = await service.generate({orm: "prisma", dialect: "sqlite", dryRun: true})
    expect(generated.code).toBe(0)
    expect((generated.data as any).entities).toContain("Evidence")
  })

  it("classifies, scans, reports and verifies evidence", async () => {
    const directory = workdir()
    const service = new ComplianceCliService(directory)
    await service.init({})

    const classified = await service.classify({
      module: "crm",
      resource: "customers",
      field: "email",
      level: "pii",
      purpose: "support",
      basis: "consent",
    })
    expect(classified.code).toBe(0)
    expect((classified.data as any).level).toBe("pii")

    const scan = await service.scan({framework: "GDPR", json: true})
    expect([0, 2]).toContain(scan.code)
    expect((scan.data as any).classification.classifications).toBe(1)

    const report = await service.report({framework: "GDPR", json: true})
    expect(report.code).toBe(0)
    expect((report.data as any).status).toBe("final")

    const evidence = await service.evidence({json: true})
    expect(evidence.code).toBe(0)
    const first = (evidence.data as any[])[0]
    const verification = await service.evidence({verify: first.id, json: true})
    expect(verification.code).toBe(0)
    expect((verification.data as any).valid).toBe(true)
  })

  it("runs the DSR workflow through the CLI", async () => {
    const directory = workdir()
    const service = new ComplianceCliService(directory)
    await service.init({})

    const opened = await service.dsr({
      action: "open",
      type: "access",
      requester: "user-1",
      basis: "consent",
      json: true,
    })
    expect(opened.code).toBe(0)
    const requestId = (opened.data as any).id

    const verified = await service.dsr({action: "verify", id: requestId, verifiedBy: "dpo", json: true})
    expect(verified.code).toBe(0)

    const processed = await service.dsr({action: "process", id: requestId, json: true})
    expect(processed.code).toBe(2)
    expect((processed.data as any).request.status).toBe("incomplete")

    const overdue = await service.dsr({action: "overdue", json: true})
    expect(overdue.code).toBe(0)
  })

  it("manages residency through the CLI", async () => {
    const directory = workdir()
    const service = new ComplianceCliService(directory)
    await service.init({})

    const rule = await service.residency({region: "eu", allowed: "eu", enforce: true, json: true})
    expect(rule.code).toBe(0)
    expect((rule.data as any).allowedRegions).toEqual(["eu"])

    const check = await service.residency({region: "eu", target: "us", json: true})
    expect(check.code).toBe(2)
    expect((check.data as any).allowed).toBe(false)
  })
})
