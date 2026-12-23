import {Hookable, McpArg, McpServer, McpTool} from "raiton/framework"
import type {DsrType, FrameworkCode} from "../types.ts"
import {ComplianceRuntime} from "../kernel.ts"

function kernel() {
  return ComplianceRuntime.require()
}

/**
 * MCP surface of @raiton/compliance.
 *
 * Tools declare scopes and audit annotations. They delegate to the same CQRS
 * handlers as HTTP, CLI and Studio: authorization, tenant resolution, masking
 * and rate limiting are not reimplemented here.
 */
@Hookable()
@McpServer({
  name: "compliance",
  version: "0.0.3",
  path: "/__raiton/mcp/compliance",
  description: "Conformité exécutable : classification, rétention, DSR, preuves, rapports, frameworks et résidence.",
  exposeDestructive: true,
  rateLimitPerMinute: 60,
})
export class ComplianceMcpServer {
  @McpTool({
    name: "compliance.scan",
    description: "Exécute un scan de classification, rétention, DSR, résidence et contrôles.",
    scopes: ["compliance:scan"],
    annotations: {readOnlyHint: false, destructiveHint: false, idempotentHint: true},
  })
  async scan(
    @McpArg({name: "framework", description: "Code du framework (GDPR, SOC2, ...)", required: false}) framework?: string,
    @McpArg({name: "tenantId", description: "Tenant", required: false}) tenantId?: string,
  ) {
    return kernel().scan({
      framework: framework as FrameworkCode | undefined,
      tenantId,
    })
  }

  @McpTool({
    name: "compliance.report",
    description: "Génère ou lit un rapport de conformité signé.",
    scopes: ["compliance:report"],
    annotations: {readOnlyHint: false, destructiveHint: false, idempotentHint: true},
  })
  async report(
    @McpArg("framework", "Code du framework") framework: string,
    @McpArg({name: "from", description: "Début de période ISO", required: false}) from?: string,
    @McpArg({name: "to", description: "Fin de période ISO", required: false}) to?: string,
    @McpArg({name: "tenantId", description: "Tenant", required: false}) tenantId?: string,
  ) {
    return kernel().reports.generate({
      framework: framework as FrameworkCode,
      from,
      to,
      tenantId,
    })
  }

  @McpTool({
    name: "compliance.dsr",
    description: "Crée, vérifie, traite, rejette ou liste une demande DSR.",
    scopes: ["compliance:dsr"],
    annotations: {readOnlyHint: false, destructiveHint: true, idempotentHint: false},
  })
  async dsr(
    @McpArg("action", "open, verify, process, reject ou list") action: string,
    @McpArg({name: "type", description: "access, erasure, portability ou objection", required: false}) type?: string,
    @McpArg({name: "requesterId", description: "Identifiant du demandeur", required: false}) requesterId?: string,
    @McpArg({name: "legalBasis", description: "Base légale", required: false}) legalBasis?: string,
    @McpArg({name: "requestId", description: "Demande existante", required: false}) requestId?: string,
    @McpArg({name: "tenantId", description: "Tenant", required: false}) tenantId?: string,
  ) {
    const runtime = kernel()
    if (action === "list") return runtime.dsr.list({tenantId})
    if (action === "open") {
      return runtime.dsr.open({
        type: (type ?? "access") as DsrType,
        requesterId: requesterId ?? "",
        legalBasis: legalBasis ?? "",
        tenantId,
      })
    }
    if (action === "verify") {
      return runtime.dsr.verifyIdentity({
        request: requestId ?? "",
        method: "manual",
        verifiedBy: "mcp",
        tenantId,
      })
    }
    if (action === "process") {
      return runtime.dsr.process({request: requestId ?? "", tenantId})
    }
    return runtime.dsr.reject({
      request: requestId ?? "",
      reason: "rejected via MCP",
      tenantId,
    })
  }

  @McpTool({
    name: "compliance.evidence",
    description: "Liste ou vérifie une preuve de conformité.",
    scopes: ["compliance:evidence:read"],
    annotations: {readOnlyHint: true, destructiveHint: false, idempotentHint: true},
  })
  async evidence(
    @McpArg({name: "evidenceId", description: "Preuve à vérifier", required: false}) evidenceId?: string,
    @McpArg({name: "kind", description: "Type de preuve", required: false}) kind?: string,
    @McpArg({name: "subjectType", description: "Type de sujet", required: false}) subjectType?: string,
    @McpArg({name: "subjectId", description: "Identifiant du sujet", required: false}) subjectId?: string,
    @McpArg({name: "tenantId", description: "Tenant", required: false}) tenantId?: string,
  ) {
    const runtime = kernel()
    if (evidenceId) return runtime.evidence.verify(evidenceId, tenantId)
    return runtime.evidence.list({
      kind: kind as never,
      subjectType,
      subjectId,
      tenantId,
    })
  }
}
