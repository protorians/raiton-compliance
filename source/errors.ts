/**
 * Stable public error catalogue.
 *
 * Codes never vary with the existence of a record or a tenant, and are safe to
 * expose to an API client. The HTTP status is aligned with the Raiton error
 * catalogue and the message is French by default.
 */
export interface ComplianceErrorDefinition {
  code: string
  status: number
  message: string
  docsUrl?: string
}

const DOCS = "https://github.com/protorians/raiton-compliance/blob/main/docs/errors.md"

function define(code: string, status: number, message: string): ComplianceErrorDefinition {
  return {code, status, message, docsUrl: `${DOCS}#${code.toLowerCase()}`}
}

export const COMPLIANCE_ERRORS = {
  CONFIG_INVALID: define("COMPLIANCE_CONFIG_INVALID", 500, "La configuration de conformité est invalide."),
  CONTRACT_INCOMPATIBLE: define("COMPLIANCE_CONTRACT_INCOMPATIBLE", 500, "Le contrat du module est incompatible avec cette version du runtime."),
  CAPABILITY_UNKNOWN: define("COMPLIANCE_CAPABILITY_UNKNOWN", 500, "La capacité demandée est inconnue."),
  CAPABILITY_DEPENDENCY: define("COMPLIANCE_CAPABILITY_DEPENDENCY", 500, "Une dépendance de capacité est manquante."),
  CAPABILITY_NOT_IMPLEMENTED: define("COMPLIANCE_CAPABILITY_NOT_IMPLEMENTED", 501, "Cette capacité n'est pas encore implémentée."),
  CAPABILITY_DISABLED: define("COMPLIANCE_CAPABILITY_DISABLED", 403, "Cette capacité est désactivée."),
  SECRET_MISSING: define("COMPLIANCE_SECRET_MISSING", 500, "Un secret requis est absent de l'environnement."),
  ADAPTER_MISSING: define("COMPLIANCE_ADAPTER_MISSING", 500, "Aucun adaptateur de persistance n'est configuré."),
  ADAPTER_INCOMPLETE: define("COMPLIANCE_ADAPTER_INCOMPLETE", 500, "L'adaptateur de persistance est incomplet."),
  TENANT_REQUIRED: define("COMPLIANCE_TENANT_REQUIRED", 403, "Un tenant est requis."),
  TENANT_FORBIDDEN: define("COMPLIANCE_TENANT_FORBIDDEN", 403, "Accès refusé."),
  PERMISSION_DENIED: define("COMPLIANCE_PERMISSION_DENIED", 403, "Permission refusée."),
  CLASSIFICATION_NOT_FOUND: define("COMPLIANCE_CLASSIFICATION_NOT_FOUND", 404, "Classification introuvable."),
  CLASSIFICATION_INVALID: define("COMPLIANCE_CLASSIFICATION_INVALID", 422, "La classification est invalide."),
  RETENTION_POLICY_NOT_FOUND: define("COMPLIANCE_RETENTION_POLICY_NOT_FOUND", 404, "Politique de rétention introuvable."),
  RETENTION_EXECUTION_NOT_FOUND: define("COMPLIANCE_RETENTION_EXECUTION_NOT_FOUND", 404, "Échéance de rétention introuvable."),
  RETENTION_HOLD_ACTIVE: define("COMPLIANCE_RETENTION_HOLD_ACTIVE", 409, "Une conservation légale est active."),
  RETENTION_DURATION_INVALID: define("COMPLIANCE_RETENTION_DURATION_INVALID", 422, "La durée de rétention est invalide."),
  DSR_NOT_FOUND: define("COMPLIANCE_DSR_NOT_FOUND", 404, "Demande DSR introuvable."),
  DSR_TYPE_INVALID: define("COMPLIANCE_DSR_TYPE_INVALID", 422, "Le type de demande DSR est invalide."),
  DSR_IDENTITY_REQUIRED: define("COMPLIANCE_DSR_IDENTITY_REQUIRED", 403, "L'identité du demandeur doit être vérifiée."),
  DSR_ALREADY_COMPLETED: define("COMPLIANCE_DSR_ALREADY_COMPLETED", 409, "Cette demande DSR est déjà clôturée."),
  DSR_INCOMPLETE: define("COMPLIANCE_DSR_INCOMPLETE", 409, "La demande DSR est incomplète : un module ne fournit pas le hook requis."),
  DSR_OVERDUE: define("COMPLIANCE_DSR_OVERDUE", 409, "Cette demande DSR est en retard."),
  DSR_EXPORT_NOT_FOUND: define("COMPLIANCE_DSR_EXPORT_NOT_FOUND", 404, "Export DSR introuvable."),
  POLICY_NOT_FOUND: define("COMPLIANCE_POLICY_NOT_FOUND", 404, "Politique introuvable."),
  POLICY_INVALID: define("COMPLIANCE_POLICY_INVALID", 422, "La politique est invalide."),
  CONTROL_NOT_FOUND: define("COMPLIANCE_CONTROL_NOT_FOUND", 404, "Contrôle introuvable."),
  CONTROL_FAILED: define("COMPLIANCE_CONTROL_FAILED", 409, "Un contrôle de conformité a échoué."),
  EVIDENCE_NOT_FOUND: define("COMPLIANCE_EVIDENCE_NOT_FOUND", 404, "Preuve introuvable."),
  EVIDENCE_INVALID: define("COMPLIANCE_EVIDENCE_INVALID", 422, "La preuve est invalide : son intégrité ou sa signature ne peut pas être vérifiée."),
  EVIDENCE_REVOKED: define("COMPLIANCE_EVIDENCE_REVOKED", 410, "Cette preuve a été révoquée."),
  EVIDENCE_SIGNING_FAILED: define("COMPLIANCE_EVIDENCE_SIGNING_FAILED", 500, "La signature de la preuve a échoué."),
  REPORT_NOT_FOUND: define("COMPLIANCE_REPORT_NOT_FOUND", 404, "Rapport introuvable."),
  REPORT_INVALID: define("COMPLIANCE_REPORT_INVALID", 422, "Le rapport est invalide ou a été altéré."),
  REPORT_REFUSED: define("COMPLIANCE_REPORT_REFUSED", 409, "Le rapport est refusé car une preuve est manquante ou invalide."),
  FRAMEWORK_NOT_FOUND: define("COMPLIANCE_FRAMEWORK_NOT_FOUND", 404, "Framework introuvable."),
  FRAMEWORK_DISABLED: define("COMPLIANCE_FRAMEWORK_DISABLED", 403, "Ce framework est désactivé."),
  FRAMEWORK_VERSION_MISMATCH: define("COMPLIANCE_FRAMEWORK_VERSION_MISMATCH", 409, "La version du framework ne correspond pas au mapping demandé."),
  RESIDENCY_RULE_NOT_FOUND: define("COMPLIANCE_RESIDENCY_RULE_NOT_FOUND", 404, "Règle de résidence introuvable."),
  RESIDENCY_TRANSFER_DENIED: define("COMPLIANCE_RESIDENCY_TRANSFER_DENIED", 403, "Le transfert de données est interdit par la politique de résidence."),
  RESIDENCY_BASIS_REQUIRED: define("COMPLIANCE_RESIDENCY_BASIS_REQUIRED", 422, "Une base légale est requise pour ce transfert."),
  RESIDENCY_LOCATION_NOT_FOUND: define("COMPLIANCE_RESIDENCY_LOCATION_NOT_FOUND", 404, "Localisation de données introuvable."),
  BUDGET_EXCEEDED: define("COMPLIANCE_BUDGET_EXCEEDED", 429, "Le quota ou le budget est dépassé."),
} as const

export type ComplianceErrorCode = (typeof COMPLIANCE_ERRORS)[keyof typeof COMPLIANCE_ERRORS]["code"]

export interface ComplianceErrorDetails {
  [key: string]: unknown
}

export class ComplianceError extends Error {
  readonly code: string
  readonly status: number
  readonly details: ComplianceErrorDetails
  readonly docsUrl?: string

  constructor(definition: ComplianceErrorDefinition, details: ComplianceErrorDetails = {}) {
    const hint = details.hint ? ` ${String(details.hint)}` : ""
    super(`${definition.message}${hint}`)
    this.name = "ComplianceError"
    this.code = definition.code
    this.status = definition.status
    this.details = details
    this.docsUrl = definition.docsUrl
  }

  toJSON(): Record<string, unknown> {
    return {
      name: this.name,
      code: this.code,
      status: this.status,
      message: this.message,
      details: this.details,
      docsUrl: this.docsUrl,
    }
  }
}

export function isComplianceError(error: unknown): error is ComplianceError {
  return error instanceof ComplianceError
}

export function toComplianceError(error: unknown): ComplianceError {
  if (isComplianceError(error)) return error
  const message = error instanceof Error ? error.message : String(error)
  return new ComplianceError(COMPLIANCE_ERRORS.CONFIG_INVALID, {message})
}
