/**
 * Studio resources generated from the public compliance contracts.
 *
 * Studio consumes this metadata instead of owning a second admin UI or a second
 * source of truth. Every action delegates to the same CQRS handler as REST, MCP
 * and the CLI.
 */
export interface ComplianceStudioResource {
  name: string
  label: string
  contract: string
  list?: string
  detail?: string
  actions: string[]
  sensitive?: boolean
}

export const COMPLIANCE_STUDIO_RESOURCES: readonly ComplianceStudioResource[] = [
  {
    name: "classifications",
    label: "Classifications",
    contract: "compliance.classification.list",
    detail: "compliance.classification.get",
    actions: ["compliance.classification.classify"],
  },
  {
    name: "retention",
    label: "Rétention",
    contract: "compliance.retention.list",
    actions: ["compliance.retention.declare", "compliance.retention.track", "compliance.retention.hold", "compliance.retention.scan"],
  },
  {
    name: "dsr",
    label: "Demandes DSR",
    contract: "compliance.dsr.list",
    detail: "compliance.dsr.get",
    actions: ["compliance.dsr.open", "compliance.dsr.verify", "compliance.dsr.process", "compliance.dsr.reject"],
    sensitive: true,
  },
  {
    name: "policies",
    label: "Politiques",
    contract: "compliance.policies.list",
    actions: ["compliance.policies.declare", "compliance.policies.evaluate"],
  },
  {
    name: "controls",
    label: "Contrôles",
    contract: "compliance.controls.list",
    actions: ["compliance.controls.run"],
  },
  {
    name: "evidence",
    label: "Preuves",
    contract: "compliance.evidence.list",
    actions: ["compliance.evidence.record", "compliance.evidence.verify", "compliance.evidence.revoke"],
    sensitive: true,
  },
  {
    name: "reports",
    label: "Rapports",
    contract: "compliance.reports.list",
    detail: "compliance.reports.get",
    actions: ["compliance.reports.generate", "compliance.reports.verify"],
  },
  {
    name: "frameworks",
    label: "Frameworks",
    contract: "compliance.frameworks.list",
    actions: ["compliance.frameworks.register"],
  },
  {
    name: "residency",
    label: "Résidence",
    contract: "compliance.residency.transfers",
    actions: ["compliance.residency.declare", "compliance.residency.location", "compliance.residency.transfer"],
  },
  {
    name: "scan",
    label: "Scan de conformité",
    contract: "compliance.scan",
    actions: ["compliance.scan"],
  },
  {
    name: "health",
    label: "Diagnostic",
    contract: "compliance.health",
    actions: [],
  },
]
