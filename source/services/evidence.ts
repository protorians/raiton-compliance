import {createHash, createPublicKey, generateKeyPairSync, sign as cryptoSign, verify as cryptoVerify, type KeyObject} from "node:crypto"
import {randomUUID} from "node:crypto"
import type {
  ComplianceAdapter,
  ComplianceEventContext,
  Evidence,
  EvidenceFilter,
  EvidenceSignature,
  EvidenceSigner,
  EvidenceSummary,
  EvidenceVerification,
  RecordEvidenceInput,
} from "../types.ts"
import {COMPLIANCE_ERRORS, ComplianceError} from "../errors.ts"
import {ComplianceAuditService} from "./audit.ts"
import {ComplianceHookRegistry} from "./hooks.ts"

const encoder = new TextEncoder()

/** Stable JSON serialization: object keys are sorted recursively. */
export function canonicalize(value: unknown): string {
  if (value === null || value === undefined) return "null"
  if (typeof value === "number" || typeof value === "boolean" || typeof value === "bigint") {
    return String(value)
  }
  if (typeof value === "string") return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map(item => canonicalize(item)).join(",")}]`
  if (typeof value === "object") {
    const record = value as Record<string, unknown>
    const keys = Object.keys(record).filter(key => record[key] !== undefined).sort()
    return `{${keys.map(key => `${JSON.stringify(key)}:${canonicalize(record[key])}`).join(",")}}`
  }
  return JSON.stringify(String(value))
}

export function sha256(value: unknown): string {
  return createHash("sha256").update(typeof value === "string" ? value : canonicalize(value)).digest("hex")
}

const SECRET_KEY = /(secret|password|passwd|token|authorization|api[-_]?key|private[-_]?key|credential)/i

/** Remove secret material from evidence payloads. Evidence may reference PII, never secrets. */
export function sanitizePayload(value: unknown, depth = 0): unknown {
  if (value === null || value === undefined) return value
  if (depth > 6) return "[TRUNCATED]"
  if (typeof value === "string") return value.length > 2000 ? `${value.slice(0, 2000)}…` : value
  if (typeof value !== "object") return value
  if (Array.isArray(value)) return value.slice(0, 1000).map(item => sanitizePayload(item, depth + 1))
  const result: Record<string, unknown> = {}
  for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
    result[key] = SECRET_KEY.test(key) ? "[REDACTED]" : sanitizePayload(item, depth + 1)
  }
  return result
}

export interface LocalEvidenceSignerOptions {
  now?: () => number
  keyId?: string
}

/**
 * Development evidence signer backed by Node/Bun's `node:crypto` Ed25519.
 *
 * The public key is embedded in each signature so evidence can be verified by
 * another process. Production deployments should provide a KMS/HSM signer
 * through `setEvidenceSigner()`, typically delegating to @raiton/vault.
 */
export class LocalEvidenceSigner implements EvidenceSigner {
  readonly name = "local"
  readonly keyId: string
  readonly publicKey: string
  private readonly privateKey: KeyObject
  private readonly now: () => number

  constructor(options: LocalEvidenceSignerOptions = {}) {
    const {publicKey, privateKey} = generateKeyPairSync("ed25519") as {publicKey: KeyObject; privateKey: KeyObject}
    this.privateKey = privateKey
    this.publicKey = publicKey.export({type: "spki", format: "pem"}).toString()
    this.keyId = options.keyId ?? `local-ed25519:${sha256(this.publicKey).slice(0, 16)}`
    this.now = options.now ?? (() => Date.now())
  }

  async sign(data: Uint8Array): Promise<EvidenceSignature> {
    return {
      algorithm: "ed25519",
      value: cryptoSign(null, data, this.privateKey).toString("base64"),
      keyId: this.keyId,
      publicKey: this.publicKey,
      signedAt: new Date(this.now()).toISOString(),
    }
  }

  async verify(data: Uint8Array, signature: EvidenceSignature): Promise<boolean> {
    const pem = signature.publicKey ?? this.publicKey
    try {
      const key = createPublicKey(pem)
      return cryptoVerify(null, data, key, Buffer.from(signature.value, "base64"))
    } catch {
      return false
    }
  }
}

export interface EvidenceServiceOptions {
  audit: ComplianceAuditService
  hooks: ComplianceHookRegistry
  signer: EvidenceSigner
  now?: () => number
  emit?: (name: string, payload: Record<string, unknown>, context?: ComplianceEventContext) => Promise<void>
}

export interface SignedPayload {
  digest: string
  signature: EvidenceSignature
}

function bodyOf(evidence: Evidence): Record<string, unknown> {
  return {
    id: evidence.id,
    tenantId: evidence.tenantId,
    kind: evidence.kind,
    source: evidence.source,
    subjectType: evidence.subjectType,
    subjectId: evidence.subjectId,
    payload: evidence.payload,
    actorId: evidence.actorId,
    correlationId: evidence.correlationId,
    relatedIds: evidence.relatedIds,
    occurredAt: evidence.occurredAt,
  }
}

export class EvidenceService {
  private readonly now: () => number
  private readonly emit: NonNullable<EvidenceServiceOptions["emit"]>

  constructor(
    private readonly adapter: ComplianceAdapter,
    private readonly options: EvidenceServiceOptions,
  ) {
    this.now = options.now ?? (() => Date.now())
    this.emit = options.emit ?? (async () => {})
  }

  get signer(): EvidenceSigner {
    return this.options.signer
  }

  async record(input: RecordEvidenceInput): Promise<Evidence> {
    const timestamp = new Date(this.now()).toISOString()
    const evidence: Evidence = {
      id: randomUUID(),
      tenantId: input.tenantId ?? input.actor?.tenantId,
      kind: input.kind,
      source: input.source,
      subjectType: input.subjectType,
      subjectId: input.subjectId,
      status: "valid",
      digest: "",
      signature: {algorithm: "ed25519", value: "", signedAt: timestamp},
      payload: (sanitizePayload(input.payload ?? {}) as Record<string, unknown>) ?? {},
      actorId: input.actorId ?? input.actor?.actorId,
      correlationId: input.correlationId ?? input.actor?.correlationId,
      relatedIds: input.relatedIds,
      occurredAt: input.occurredAt ?? timestamp,
      createdAt: timestamp,
    }
    const signed = await this.signPayload(bodyOf(evidence))
    evidence.digest = signed.digest
    evidence.signature = signed.signature

    await this.adapter.appendEvidence(evidence)
    await this.options.audit.record({
      action: "evidence.record",
      outcome: "success",
      resourceType: "evidence",
      resourceId: evidence.id,
      actor: {
        tenantId: evidence.tenantId,
        actorId: evidence.actorId,
        correlationId: evidence.correlationId,
      },
      context: {kind: evidence.kind, subjectType: evidence.subjectType, subjectId: evidence.subjectId},
    })
    await this.emit("ComplianceEvidenceRecorded", {
      evidenceId: evidence.id,
      kind: evidence.kind,
      subjectType: evidence.subjectType,
      subjectId: evidence.subjectId,
      digest: evidence.digest,
    }, {tenantId: evidence.tenantId, actorId: evidence.actorId, correlationId: evidence.correlationId})

    try {
      await this.options.hooks.notifyEvidence(evidence)
    } catch {
      // A failing ecosystem hook must never invalidate a proof already stored.
    }
    return evidence
  }

  async get(id: string, tenantId?: string): Promise<Evidence> {
    const evidence = await this.adapter.getEvidence(id)
    if (!evidence) throw new ComplianceError(COMPLIANCE_ERRORS.EVIDENCE_NOT_FOUND, {evidenceId: id})
    this.assertTenant(evidence.tenantId, tenantId)
    return evidence
  }

  async list(filter: EvidenceFilter = {}): Promise<Evidence[]> {
    return this.adapter.listEvidence(filter)
  }

  async verify(id: string, tenantId?: string): Promise<EvidenceVerification> {
    const evidence = await this.adapter.getEvidence(id)
    if (!evidence) throw new ComplianceError(COMPLIANCE_ERRORS.EVIDENCE_NOT_FOUND, {evidenceId: id})
    this.assertTenant(evidence.tenantId, tenantId)
    const verification = await this.verifyRecord(evidence)
    await this.options.audit.record({
      action: "evidence.verify",
      outcome: verification.valid ? "success" : "failure",
      resourceType: "evidence",
      resourceId: id,
      actor: {tenantId: evidence.tenantId},
      context: {reason: verification.reason},
    })
    return verification
  }

  async verifyRecord(evidence: Evidence): Promise<EvidenceVerification> {
    if (evidence.status === "revoked") {
      return {valid: false, reason: "revoked", evidence}
    }
    const expected = `sha256:${sha256(bodyOf(evidence))}`
    if (expected !== evidence.digest) {
      return {valid: false, reason: "digest-mismatch", evidence}
    }
    const valid = await this.options.signer.verify(
      encoder.encode(evidence.digest),
      evidence.signature,
    )
    if (!valid) return {valid: false, reason: "signature-invalid", evidence}
    return {valid: true, evidence}
  }

  async revoke(id: string, reason: string, tenantId?: string, actor?: ComplianceEventContext): Promise<Evidence> {
    const evidence = await this.get(id, tenantId)
    if (evidence.status === "revoked") return evidence
    evidence.status = "revoked"
    evidence.revokedAt = new Date(this.now()).toISOString()
    evidence.revokedReason = reason
    await this.adapter.updateEvidence(evidence)
    await this.options.audit.record({
      action: "evidence.revoke",
      outcome: "success",
      resourceType: "evidence",
      resourceId: id,
      actor: actor ?? {tenantId: evidence.tenantId},
      context: {reason},
    })
    await this.emit("ComplianceEvidenceRevoked", {evidenceId: id, reason}, actor ?? {tenantId: evidence.tenantId})
    return evidence
  }

  async signPayload(payload: unknown): Promise<SignedPayload> {
    const digest = `sha256:${sha256(payload)}`
    const signature = await this.options.signer.sign(encoder.encode(digest))
    return {digest, signature}
  }

  async verifyPayload(payload: unknown, digest: string, signature: EvidenceSignature): Promise<boolean> {
    const expected = `sha256:${sha256(payload)}`
    if (expected !== digest) return false
    return this.options.signer.verify(encoder.encode(digest), signature)
  }

  async summary(tenantId?: string): Promise<EvidenceSummary> {
    const evidence = await this.adapter.listEvidence(tenantId ? {tenantId} : {})
    let valid = 0
    let revoked = 0
    let invalid = 0
    for (const item of evidence) {
      if (item.status === "revoked") {
        revoked += 1
        continue
      }
      const verification = await this.verifyRecord(item)
      if (verification.valid) valid += 1
      else invalid += 1
    }
    return {total: evidence.length, valid, revoked, invalid}
  }

  private assertTenant(resourceTenant: string | undefined, requested?: string): void {
    if (resourceTenant !== undefined && requested !== undefined && resourceTenant !== requested) {
      throw new ComplianceError(COMPLIANCE_ERRORS.TENANT_FORBIDDEN, {resource: "evidence"})
    }
  }
}
