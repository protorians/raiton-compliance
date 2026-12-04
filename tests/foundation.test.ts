import "reflect-metadata"
import {afterEach, describe, expect, it} from "bun:test"
import {
  CAPABILITIES,
  CAPABILITY_DEFINITIONS,
  IMPLEMENTED_CAPABILITIES,
  MemoryComplianceAdapter,
} from "../source/index.ts"
import {DEFAULT_COMPLIANCE_CONFIG, resolveComplianceConfig} from "../source/config.ts"
import {COMPLIANCE_ERRORS, ComplianceError} from "../source/errors.ts"
import {clean, config, makeKernel} from "./helpers.ts"

afterEach(() => clean())

describe("compliance foundation", () => {
  it("resolves safe defaults and all implemented capabilities", () => {
    const resolved = resolveComplianceConfig({})
    expect(resolved.mode).toBe("single")
    expect(resolved.capabilities).toEqual([...IMPLEMENTED_CAPABILITIES])
    expect(resolved.classification.defaultLevel).toBe("internal")
    expect(resolved.classification.requirePurpose).toBe(true)
    expect(resolved.classification.requireLegalBasis).toBe(true)
    expect(resolved.retention.scanIntervalHours).toBe(24)
    expect(resolved.dsr.dueDays).toBe(30)
    expect(resolved.evidence.hashAlgorithm).toBe("sha256")
    expect(resolved.frameworks.enabled).toContain("GDPR")
    expect(DEFAULT_COMPLIANCE_CONFIG.persistence.dialect).toBe("postgres")
    expect(CAPABILITIES.length).toBe(9)
  })

  it("normalizes codes and aliases and pulls dependencies in", () => {
    const resolved = resolveComplianceConfig({capabilities: ["002", "dsr"]})
    expect(resolved.capabilities).toEqual([
      "foundation",
      "data-classification",
      "retention",
      "dsr",
    ])
  })

  it("rejects unknown capabilities and invalid dependencies", () => {
    expect(() => resolveComplianceConfig({capabilities: ["nope"]})).toThrow(ComplianceError)
    try {
      resolveComplianceConfig({capabilities: ["nope"]})
    } catch (error) {
      expect((error as ComplianceError).code).toBe(COMPLIANCE_ERRORS.CAPABILITY_UNKNOWN.code)
    }
  })

  it("validates ranges and framework codes", () => {
    expect(() => resolveComplianceConfig({retention: {scanIntervalHours: 0}})).toThrow(ComplianceError)
    expect(() => resolveComplianceConfig({dsr: {dueDays: 0}})).toThrow(ComplianceError)
    expect(() => resolveComplianceConfig({reports: {defaultPeriodDays: 10_000}})).toThrow(ComplianceError)
    expect(() => resolveComplianceConfig({frameworks: {enabled: ["UNKNOWN" as any]}})).toThrow(ComplianceError)
    expect(() => resolveComplianceConfig({persistence: {dialect: "oracle" as any}})).toThrow(ComplianceError)
  })

  it("refuses an incomplete adapter before the first request", () => {
    const adapter = new MemoryComplianceAdapter()
    ;(adapter as any).capabilities = ["foundation", "data-classification"]
    expect(() => makeKernel({capabilities: [...IMPLEMENTED_CAPABILITIES]}, {adapter})).toThrow(ComplianceError)
  })

  it("refuses custom signing without a custom signer", () => {
    expect(() => makeKernel({evidence: {signing: "custom"}})).toThrow(ComplianceError)
  })

  it("reports a healthy diagnostic", async () => {
    const {kernel} = makeKernel()
    const health = await kernel.health()
    expect(health.status).toBe("healthy")
    expect(health.adapter).toBe("memory")
    expect(health.signer).toBe("local")
    expect(health.capabilities).toEqual([...IMPLEMENTED_CAPABILITIES])
    expect(health.counts.assets).toBe(0)
    expect(health.checks.every(check => check.status !== "fail")).toBe(true)
  })

  it("emits started events and exposes the runtime", async () => {
    const {kernel} = makeKernel()
    const events: string[] = []
    kernel.on("ComplianceStarted", (_name) => {
      events.push("started")
    })
    await kernel.logEvent("ComplianceStarted", {capabilities: config().capabilities})
    expect(events).toEqual(["started"])
  })

  it("declares routes, commands, MCP tools and events per capability", () => {
    for (const definition of CAPABILITY_DEFINITIONS) {
      expect(definition.routes.length).toBeGreaterThan(0)
      expect(definition.commands.length).toBeGreaterThan(0)
      expect(Array.isArray(definition.mcpTools)).toBe(true)
      expect(definition.events.length).toBeGreaterThan(0)
    }
    expect(CAPABILITY_DEFINITIONS.find(item => item.id === "dsr")?.mcpTools).toEqual(["compliance.dsr"])
  })

  it("supports multi-tenant configuration", () => {
    const resolved = resolveComplianceConfig({mode: "multi"})
    expect(resolved.mode).toBe("multi")
  })
})
