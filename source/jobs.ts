import type {ComplianceConfig} from "./types.ts"

export interface ComplianceJobDefinition {
  name: string
  queue: string
  description: string
  deduplicationKey: string
  retry: {attempts: number; backoffMs: number}
  dlq: boolean
  timeoutMs: number
  schedule: string | null
}

/**
 * Job descriptors consumed by the host Raiton queue. The module never
 * implements a queue: it declares names, deduplication keys, retries and DLQ
 * semantics, and the host applies its own outbox and retry policy.
 */
export const COMPLIANCE_JOBS: readonly ComplianceJobDefinition[] = [
  {
    name: "compliance.retention.scan",
    queue: "compliance",
    description: "Applique les échéances de rétention et produit les preuves.",
    deduplicationKey: "compliance:retention:scan:{tenantId}",
    retry: {attempts: 5, backoffMs: 30_000},
    dlq: true,
    timeoutMs: 120_000,
    schedule: "0 * * * *",
  },
  {
    name: "compliance.dsr.alert",
    queue: "compliance",
    description: "Détecte les DSR en retard et notifie le responsable.",
    deduplicationKey: "compliance:dsr:alert:{tenantId}:{date}",
    retry: {attempts: 3, backoffMs: 10_000},
    dlq: true,
    timeoutMs: 30_000,
    schedule: "0 */6 * * *",
  },
  {
    name: "compliance.controls.run",
    queue: "compliance",
    description: "Exécute les contrôles continus d'un framework.",
    deduplicationKey: "compliance:controls:{framework}:{tenantId}:{period}",
    retry: {attempts: 3, backoffMs: 60_000},
    dlq: true,
    timeoutMs: 300_000,
    schedule: "0 3 * * *",
  },
  {
    name: "compliance.report.generate",
    queue: "compliance",
    description: "Génère un rapport signé par framework et période.",
    deduplicationKey: "compliance:report:{framework}:{tenantId}:{period}",
    retry: {attempts: 3, backoffMs: 60_000},
    dlq: true,
    timeoutMs: 600_000,
    schedule: null,
  },
  {
    name: "compliance.dsr.export",
    queue: "compliance",
    description: "Produit un export DSR long avec idempotence.",
    deduplicationKey: "compliance:dsr:export:{requestId}",
    retry: {attempts: 5, backoffMs: 30_000},
    dlq: true,
    timeoutMs: 600_000,
    schedule: null,
  },
  {
    name: "compliance.scan",
    queue: "compliance",
    description: "Scan global de classification, rétention, DSR et résidence.",
    deduplicationKey: "compliance:scan:{tenantId}:{period}",
    retry: {attempts: 3, backoffMs: 30_000},
    dlq: true,
    timeoutMs: 600_000,
    schedule: "0 2 * * *",
  },
]

export interface ComplianceJobPlan {
  jobs: ComplianceJobDefinition[]
  queues: string[]
  outbox: boolean
}

export function planComplianceJobs(config: ComplianceConfig): ComplianceJobPlan {
  const enabled = new Set(config.capabilities)
  const jobs = COMPLIANCE_JOBS.filter(job => {
    if (job.name.startsWith("compliance.retention.")) return enabled.has("retention")
    if (job.name.startsWith("compliance.dsr.")) return enabled.has("dsr")
    if (job.name.startsWith("compliance.controls.")) return enabled.has("policies")
    if (job.name.startsWith("compliance.report.")) return enabled.has("reports")
    return enabled.has("policies")
  })
  return {
    jobs: jobs.map(job => ({...job, retry: {...job.retry}})),
    queues: [...new Set(jobs.map(job => job.queue))],
    outbox: enabled.has("evidence"),
  }
}
