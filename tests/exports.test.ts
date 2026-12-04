import "reflect-metadata"
import {afterEach, describe, expect, it} from "bun:test"
import fs from "node:fs"
import path from "node:path"
import {CommandBus, QueryBus} from "raiton/core"
import * as compliance from "../source/index.ts"
import {
  ClassifyCommand,
  ComplianceHealthQuery,
  GenerateReportCommand,
  ListClassificationsQuery,
  ListEvidenceQuery,
  RunControlsCommand,
} from "../source/cqrs/contracts.ts"
import "../source/cqrs/handlers.ts"
import {clean, makeKernel} from "./helpers.ts"

afterEach(() => clean())

describe("compliance public surface", () => {
  it("exports contracts, adapter, services, decorators and persistence", () => {
    expect(compliance.ComplianceKernel).toBeDefined()
    expect(compliance.ComplianceRuntime).toBeDefined()
    expect(compliance.MemoryComplianceAdapter).toBeDefined()
    expect(compliance.CompliancePlugin).toBeDefined()
    expect(compliance.ClassificationService).toBeDefined()
    expect(compliance.RetentionService).toBeDefined()
    expect(compliance.DsrService).toBeDefined()
    expect(compliance.PoliciesService).toBeDefined()
    expect(compliance.EvidenceService).toBeDefined()
    expect(compliance.ReportsService).toBeDefined()
    expect(compliance.FrameworksService).toBeDefined()
    expect(compliance.ResidencyService).toBeDefined()
    expect(compliance.Classified).toBeDefined()
    expect(compliance.Retained).toBeDefined()
    expect(compliance.DsrScoped).toBeDefined()
    expect(compliance.Residency).toBeDefined()
    expect(compliance.COMPLIANCE_ERRORS.DSR_NOT_FOUND.code).toBe("COMPLIANCE_DSR_NOT_FOUND")
    expect(compliance.CANONICAL_ENTITIES.length).toBe(17)
    expect(Object.values(compliance.COMPLIANCE_HTTP_CONTRACTS).every(contract => contract.scopes.length > 0)).toBe(true)
    expect(compliance.COMPLIANCE_AGENT_TOOLS.map(tool => tool.name)).toEqual([
      "compliance.scan",
      "compliance.report",
      "compliance.dsr",
      "compliance.evidence",
    ])
  })

  it("collects decorator metadata without transforming values", () => {
    class Customer {
      @compliance.Classified({level: "pii", purpose: "support", legalBasis: "consent", retentionDays: 365})
      email!: string

      @compliance.Retained({durationDays: 30, action: "delete"})
      logs!: string

      @compliance.DsrScoped({module: "crm"})
      phone!: string

      @compliance.Residency({region: "eu"})
      address!: string

      name!: string
    }
    const fields = compliance.classifiedFields(Customer)
    expect(Object.keys(fields)).toEqual(["email"])
    expect(fields.email.level).toBe("pii")
    expect(compliance.hasClassifiedFields(Customer)).toBe(true)
    expect(compliance.classifiedField(Customer, "name")).toBeNull()
    expect(compliance.retainedFields(Customer).logs.durationDays).toBe(30)
    expect(compliance.dsrFields(Customer).phone.collect).toBe(true)
    expect(compliance.residencyFields(Customer).address.region).toBe("eu")
  })

  it("runs the same handlers through the Raiton CQRS buses", async () => {
    makeKernel()

    const classification: any = await CommandBus.current.execute(ClassifyCommand, {
      module: "crm",
      resource: "customers",
      level: "pii",
      purpose: "support",
      legalBasis: "consent",
    })
    expect(classification.level).toBe("pii")

    const classifications: any = await QueryBus.current.execute(ListClassificationsQuery, {})
    expect(classifications.length).toBe(1)

    const controls: any = await CommandBus.current.execute(RunControlsCommand, {framework: "GDPR"})
    expect(controls.length).toBe(6)

    const report: any = await CommandBus.current.execute(GenerateReportCommand, {framework: "GDPR"})
    expect(report.status).toBe("final")

    const evidence: any = await QueryBus.current.execute(ListEvidenceQuery, {limit: 5})
    expect(evidence.length).toBeGreaterThan(0)

    const health: any = await QueryBus.current.execute(ComplianceHealthQuery, {})
    expect(health.status).not.toBe("unhealthy")
  })

  it("matches the versioned contract snapshot", () => {
    const snapshotPath = path.join(import.meta.dir, "__snapshots__", "contracts.snapshot.json")
    const expected = JSON.parse(fs.readFileSync(snapshotPath, "utf-8"))
    const http = Object.fromEntries(
      Object.entries(compliance.COMPLIANCE_HTTP_CONTRACTS).map(([key, value]) => [
        key,
        {method: value.method, path: value.path},
      ]),
    )
    const cqrs = Object.values(compliance)
      .filter((value: any) =>
        value
        && typeof value === "object"
        && typeof value.name === "string"
        && (value.kind === "command" || value.kind === "query"))
      .map((value: any) => ({name: value.name, kind: value.kind, version: value.version}))
      .sort((left: any, right: any) => left.name.localeCompare(right.name))
    const events = Object.values(compliance.COMPLIANCE_EVENTS)
      .map((value: any) => ({name: value.name, version: value.version}))
      .sort((left: any, right: any) => left.name.localeCompare(right.name))
    const agents = compliance.COMPLIANCE_AGENT_TOOLS.map(tool => ({name: tool.name, scopes: tool.scopes}))
    const studio = compliance.COMPLIANCE_STUDIO_RESOURCES.map(resource => resource.name)
    expect({http, cqrs, events, agents, studio}).toEqual(expected)
  })
})
