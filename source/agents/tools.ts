import {defineTool} from "raiton/framework"
import type {FrameworkCode} from "../types.ts"
import {ComplianceRuntime} from "../kernel.ts"

function kernel() {
  return ComplianceRuntime.require()
}

/**
 * Agent tools exposed when @raiton/agents or @raiton/ai is active.
 *
 * They are thin adapters over the same handlers as REST/CLI and never delegate
 * a compliance decision to a model.
 */
export const complianceScanTool = defineTool({
  name: "compliance.scan",
  description: "Exécute un scan de classification, rétention, DSR, résidence et contrôles.",
  scopes: ["compliance:scan"],
  inputSchema: {type: "object", properties: {framework: {type: "string"}, tenantId: {type: "string"}}},
  async execute(input) {
    return kernel().scan({
      framework: input.framework as FrameworkCode | undefined,
      tenantId: input.tenantId as string | undefined,
    })
  },
})

export const complianceReportTool = defineTool({
  name: "compliance.report",
  description: "Génère un rapport de conformité signé par framework et période.",
  scopes: ["compliance:report"],
  inputSchema: {
    type: "object",
    required: ["framework"],
    properties: {
      framework: {type: "string"},
      from: {type: "string"},
      to: {type: "string"},
      tenantId: {type: "string"},
    },
  },
  async execute(input) {
    return kernel().reports.generate({
      framework: input.framework as FrameworkCode,
      from: input.from as string | undefined,
      to: input.to as string | undefined,
      tenantId: input.tenantId as string | undefined,
    })
  },
})

export const complianceDsrTool = defineTool({
  name: "compliance.dsr",
  description: "Crée, vérifie, traite ou liste une demande DSR.",
  scopes: ["compliance:dsr"],
  destructive: true,
  inputSchema: {
    type: "object",
    required: ["action", "type", "requesterId", "legalBasis"],
    properties: {
      action: {type: "string", enum: ["open", "verify", "process", "reject", "list"]},
      requestId: {type: "string"},
      type: {type: "string", enum: ["access", "erasure", "portability", "objection"]},
      requesterId: {type: "string"},
      legalBasis: {type: "string"},
      tenantId: {type: "string"},
    },
  },
  async execute(input) {
    const runtime = kernel()
    if (input.action === "list") {
      return runtime.dsr.list({tenantId: input.tenantId as string | undefined})
    }
    if (input.action === "open") {
      return runtime.dsr.open({
        type: input.type as never,
        requesterId: String(input.requesterId),
        legalBasis: String(input.legalBasis),
        tenantId: input.tenantId as string | undefined,
      })
    }
    const requestId = String(input.requestId ?? "")
    if (input.action === "verify") {
      return runtime.dsr.verifyIdentity({
        request: requestId,
        method: "manual",
        verifiedBy: "agent",
        tenantId: input.tenantId as string | undefined,
      })
    }
    if (input.action === "process") {
      return runtime.dsr.process({request: requestId, tenantId: input.tenantId as string | undefined})
    }
    return runtime.dsr.reject({
      request: requestId,
      reason: String(input.reason ?? "rejected"),
      tenantId: input.tenantId as string | undefined,
    })
  },
})

export const complianceEvidenceTool = defineTool({
  name: "compliance.evidence",
  description: "Liste ou vérifie les preuves de conformité.",
  scopes: ["compliance:evidence:read"],
  inputSchema: {
    type: "object",
    properties: {evidenceId: {type: "string"}, kind: {type: "string"}, tenantId: {type: "string"}},
  },
  async execute(input) {
    const runtime = kernel()
    if (input.evidenceId) return runtime.evidence.verify(String(input.evidenceId), input.tenantId as string | undefined)
    return runtime.evidence.list({
      kind: input.kind as never,
      tenantId: input.tenantId as string | undefined,
    })
  },
})

export const COMPLIANCE_AGENT_TOOLS = [
  complianceScanTool,
  complianceReportTool,
  complianceDsrTool,
  complianceEvidenceTool,
] as const
