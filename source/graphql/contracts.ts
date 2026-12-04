/**
 * Optional GraphQL surface metadata.
 *
 * Fields resolve through the same CQRS handlers and guards as REST and MCP; the
 * module never reimplements filtering, tenant resolution or masking here.
 */
export interface ComplianceGraphqlField {
  field: string
  type: string
  contract: string
  args: string[]
  sensitive?: boolean
}

export const COMPLIANCE_GRAPHQL_FIELDS: readonly ComplianceGraphqlField[] = [
  {field: "classification", type: "Classification", contract: "compliance.classification.get", args: ["classificationId"]},
  {field: "classifications", type: "ClassificationPage", contract: "compliance.classification.list", args: ["module", "resource", "level"]},
  {field: "retentionPolicies", type: "RetentionPolicyPage", contract: "compliance.retention.list", args: ["enabled"]},
  {field: "dsr", type: "DsrRequest", contract: "compliance.dsr.get", args: ["requestId"], sensitive: true},
  {field: "dsrRequests", type: "DsrRequestPage", contract: "compliance.dsr.list", args: ["type", "status"], sensitive: true},
  {field: "controls", type: "ControlPage", contract: "compliance.controls.list", args: ["framework", "code"]},
  {field: "evidence", type: "Evidence", contract: "compliance.evidence.list", args: ["kind", "subjectType", "subjectId"], sensitive: true},
  {field: "reports", type: "ReportPage", contract: "compliance.reports.list", args: ["framework", "status"]},
  {field: "frameworks", type: "FrameworkPage", contract: "compliance.frameworks.list", args: ["code", "version"]},
  {field: "transfers", type: "TransferPage", contract: "compliance.residency.transfers", args: ["fromRegion", "toRegion", "approved"]},
  {field: "scan", type: "ComplianceScan", contract: "compliance.scan", args: ["framework"]},
  {field: "health", type: "ComplianceHealth", contract: "compliance.health", args: []},
]
