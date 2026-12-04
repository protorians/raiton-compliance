import type {Framework, FrameworkCode, FrameworkControlDefinition} from "../types.ts"

const PUBLISHED_AT = "2026-12-03T00:00:00.000Z"
const VERSION = "1.0.0"

function control(
  code: string,
  name: string,
  description: string,
  category: string,
  severity: FrameworkControlDefinition["severity"],
  handler: string,
): FrameworkControlDefinition {
  return {code, name, description, category, severity, automated: true, handler}
}

function framework(
  code: FrameworkCode,
  name: string,
  description: string,
  controls: FrameworkControlDefinition[],
): Framework {
  return {
    code,
    name,
    version: VERSION,
    description,
    controls,
    source: "builtin",
    publishedAt: PUBLISHED_AT,
  }
}

/** Versioned built-in mappings. They are controls, never automatic certifications. */
export const BUILTIN_FRAMEWORKS: readonly Framework[] = [
  framework("GDPR", "Règlement général sur la protection des données", "Droits des personnes, bases légales, minimisation, conservation et transferts.", [
    control("GDPR-01", "Base légale et finalité", "Chaque traitement déclare une finalité et une base légale vérifiables.", "lawfulness", "critical", "classification.purpose"),
    control("GDPR-02", "Minimisation et inventaire", "Les ressources instrumentées sont classifiées et inventoriées.", "data-minimization", "high", "classification.coverage"),
    control("GDPR-03", "Limitation de conservation", "Les données PII respectent une politique de rétention exécutable.", "storage-limitation", "high", "retention.coverage"),
    control("GDPR-04", "Droits des personnes", "Aucune demande DSR n'est en retard et toute clôture est prouvée.", "data-subject-rights", "critical", "dsr.overdue"),
    control("GDPR-05", "Transferts transfrontaliers", "Aucun transfert n'est approuvé sans base légale.", "transfers", "critical", "residency.legal-basis"),
    control("GDPR-06", "Intégrité des preuves", "Les preuves sont signées, vérifiables et non altérées.", "security", "high", "evidence.integrity"),
  ]),
  framework("HIPAA", "Health Insurance Portability and Accountability Act", "Contrôles de sécurité et de confidentialité des données de santé.", [
    control("HIPAA-01", "Contrôle d'accès", "Les données sensibles et secrètes exigent un chiffrement et un accès contrôlé.", "access", "high", "access.review"),
    control("HIPAA-02", "Piste d'audit", "Les actions sensibles produisent une trace attribuable.", "audit", "high", "audit.coverage"),
    control("HIPAA-03", "Rétention", "Les données de santé suivent une politique de rétention déclarée.", "retention", "medium", "retention.coverage"),
    control("HIPAA-04", "Chiffrement", "Les classifications sensibles et secrètes sont chiffrées.", "encryption", "critical", "encryption.coverage"),
    control("HIPAA-05", "Réponse aux incidents", "Les échéances DSR et rétention ne sont pas dépassées.", "incident-response", "high", "incident.response"),
  ]),
  framework("PCI-DSS", "Payment Card Industry Data Security Standard", "Protection des données de carte, chiffrement, accès, journalisation et rétention.", [
    control("PCI-01", "Inventaire des données de carte", "Les ressources de paiement sont classifiées.", "classification", "high", "classification.coverage"),
    control("PCI-02", "Chiffrement des données de carte", "Les données classifiées sensibles sont chiffrées.", "encryption", "critical", "encryption.coverage"),
    control("PCI-03", "Revue des accès", "Les classifications sensibles exigent un accès restreint.", "access", "high", "access.review"),
    control("PCI-04", "Journalisation", "Les actions sensibles sont auditées.", "logging", "high", "audit.coverage"),
    control("PCI-05", "Rétention", "Aucune donnée de paiement n'est conservée au-delà de sa politique.", "retention", "high", "retention.overdue"),
  ]),
  framework("SOC2", "System and Organization Controls 2", "Confidentialité, intégrité, vie privée, supervision et disponibilité.", [
    control("SOC2-01", "Confidentialité", "Les actifs sont classifiés et inventoriés.", "confidentiality", "high", "classification.coverage"),
    control("SOC2-02", "Intégrité du traitement", "Les preuves de contrôle sont vérifiables.", "processing-integrity", "high", "evidence.integrity"),
    control("SOC2-03", "Vie privée", "Les demandes DSR sont traitées dans les délais.", "privacy", "high", "dsr.overdue"),
    control("SOC2-04", "Supervision", "Les actions sensibles sont auditées.", "monitoring", "medium", "audit.coverage"),
    control("SOC2-05", "Disponibilité", "Aucun incident de conformité ouvert ne reste sans réponse.", "availability", "medium", "incident.response"),
  ]),
  framework("ISO27001", "ISO/IEC 27001", "Système de management de la sécurité de l'information.", [
    control("ISO-01", "Inventaire des actifs", "Les actifs de données sont inventoriés et classifiés.", "asset-management", "high", "classification.coverage"),
    control("ISO-02", "Classification de l'information", "Chaque classification porte finalité et base légale.", "classification", "high", "classification.purpose"),
    control("ISO-03", "Contrôle d'accès", "Les données sensibles sont protégées et chiffrées.", "access-control", "high", "access.review"),
    control("ISO-04", "Rétention", "Les données respectent une politique de conservation.", "retention", "medium", "retention.coverage"),
    control("ISO-05", "Gestion des incidents", "Les échéances de conformité sont suivies.", "incident-management", "high", "incident.response"),
  ]),
  framework("AI-ACT", "Règlement européen sur l'intelligence artificielle", "Gouvernance des données, transparence, supervision humaine et journalisation des systèmes d'IA.", [
    control("AI-01", "Gestion des risques", "Les politiques machine-lisibles sont déclarées et évaluées.", "risk-management", "high", "policy.compliance"),
    control("AI-02", "Gouvernance des données", "Les données d'entraînement et de sortie sont classifiées.", "data-governance", "high", "classification.purpose"),
    control("AI-03", "Transparence", "Les preuves sont vérifiables et exportables.", "transparency", "high", "evidence.integrity"),
    control("AI-04", "Supervision humaine", "Les demandes DSR vérifient l'identité avant décision.", "human-oversight", "medium", "dsr.identity"),
    control("AI-05", "Journalisation", "Les actions des agents et des opérateurs sont auditées.", "logging", "high", "audit.coverage"),
  ]),
  framework("PSD2", "Directive européenne sur les services de paiement", "Consentement, authentification forte, journalisation des transactions et incidents.", [
    control("PSD2-01", "Consentement", "Chaque traitement de paiement déclare finalité et base légale.", "consent", "critical", "classification.purpose"),
    control("PSD2-02", "Authentification forte", "Les données de paiement sensibles sont protégées.", "authentication", "high", "access.review"),
    control("PSD2-03", "Journal des transactions", "Les actions de paiement sont auditées.", "transaction-log", "critical", "audit.coverage"),
    control("PSD2-04", "Rétention", "Les données de paiement respectent leur durée de conservation.", "retention", "high", "retention.coverage"),
    control("PSD2-05", "Gestion des incidents", "Les échéances DSR et rétention sont respectées.", "incident", "high", "incident.response"),
  ]),
]

export const BUILTIN_FRAMEWORK_BY_CODE: Readonly<Record<FrameworkCode, Framework>> = Object.fromEntries(
  BUILTIN_FRAMEWORKS.map(item => [item.code, item]),
) as Record<FrameworkCode, Framework>

export const BUILTIN_FRAMEWORK_VERSION = VERSION
