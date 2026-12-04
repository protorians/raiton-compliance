import fs from "node:fs"
import path from "node:path"
import {MemoryComplianceAdapter} from "../adapters/memory.ts"
import {ComplianceKernel, ComplianceRuntime, createComplianceKernel} from "../kernel.ts"
import {
  CAPABILITY_DEFINITIONS,
  IMPLEMENTED_CAPABILITIES,
  type ClassificationLevel,
  type ComplianceConfigInput,
  type DsrIdentityMethod,
  type DsrType,
  type EvidenceKind,
  type FrameworkCode,
  type MaskingStrategy,
  type RetentionAction,
  type RetentionTrigger,
} from "../types.ts"
import {
  CONFIG_FILE,
  PRESETS,
  loadProjectConfig,
  presetConfig,
  resolveComplianceConfig,
  writeProjectConfig,
  type Preset,
} from "../config.ts"
import {planPersistence, writePersistence, type Dialect, type Orm} from "../persistence/generator.ts"
import {COMPLIANCE_ERRORS, ComplianceError, toComplianceError} from "../errors.ts"

export interface CliResult {
  code: number
  message?: string
  data?: unknown
}

function splitList(value: unknown): string[] | undefined {
  if (Array.isArray(value)) return value.map(String)
  if (typeof value !== "string" || !value.trim()) return undefined
  return value.split(",").map(item => item.trim()).filter(Boolean)
}

function failure(error: unknown): CliResult {
  const normalized = toComplianceError(error)
  return {
    code: normalized.status >= 500 ? 2 : 1,
    message: `${normalized.code}: ${normalized.message}`,
    data: normalized.toJSON(),
  }
}

export class ComplianceCliService {
  private cachedKernel: ComplianceKernel | null = null

  constructor(private readonly workdir: string = process.cwd()) {}

  private async input(): Promise<ComplianceConfigInput> {
    return loadProjectConfig(this.workdir)
  }

  reset(): void {
    this.cachedKernel = null
    ComplianceRuntime.reset()
  }

  async kernel(input?: ComplianceConfigInput): Promise<ComplianceKernel> {
    if (!input && this.cachedKernel) {
      ComplianceRuntime.use(this.cachedKernel)
      return this.cachedKernel
    }
    const config = resolveComplianceConfig(input ?? await this.input())
    const kernel = createComplianceKernel(config, {
      adapter: new MemoryComplianceAdapter(),
    })
    this.cachedKernel = kernel
    ComplianceRuntime.use(kernel)
    return kernel
  }

  async init(options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const preset = (options.preset ?? "local") as Preset
      if (!PRESETS.includes(preset)) {
        throw new ComplianceError(COMPLIANCE_ERRORS.CONFIG_INVALID, {field: "preset", value: preset, allowed: PRESETS})
      }
      const capabilities = splitList(options.capabilities)
      const input: ComplianceConfigInput = {
        ...presetConfig(preset),
        ...(capabilities ? {capabilities} : {}),
        ...(options.mode ? {mode: options.mode as ComplianceConfigInput["mode"]} : {}),
        ...(options.orm || options.dialect || options.directory
          ? {
              persistence: {
                ...(options.orm ? {orm: String(options.orm)} : {}),
                ...(options.dialect ? {dialect: options.dialect} : {}),
                ...(options.directory ? {directory: String(options.directory)} : {}),
              },
            }
          : {}),
      }
      const config = resolveComplianceConfig(input)
      const target = path.resolve(this.workdir, CONFIG_FILE)
      if (fs.existsSync(target) && !options.force) {
        throw new ComplianceError(COMPLIANCE_ERRORS.CONFIG_INVALID, {
          file: CONFIG_FILE,
          hint: "Utilisez --force pour remplacer la configuration existante.",
        })
      }

      const files: string[] = []
      if (!options.dryRun) {
        files.push(writeProjectConfig(this.workdir, config))
        const plan = planPersistence({
          orm: options.orm as Orm | undefined,
          dialect: options.dialect as Dialect | undefined,
          directory: config.persistence.directory,
        })
        files.push(...writePersistence(plan, this.workdir))
      }

      this.reset()
      const data = {
        config: CONFIG_FILE,
        capabilities: config.capabilities,
        adapter: options.adapter ?? "memory",
        signer: config.evidence.signing,
        files: options.dryRun ? [] : files,
        dryRun: Boolean(options.dryRun),
      }
      return {
        code: 0,
        message: options.dryRun
          ? `Configuration prête (${config.capabilities.join(", ")}), aucune écriture.`
          : `@raiton/compliance initialisé : ${config.capabilities.join(", ")}.`,
        data,
      }
    } catch (error) {
      return failure(error)
    }
  }

  async doctor(options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const kernel = await this.kernel()
      const health = await kernel.health()
      const failed = health.checks.filter(check => check.status === "fail")
      return {
        code: failed.length === 0 ? 0 : 2,
        message: failed.length === 0
          ? `Conformité saine (${health.adapter}, ${health.signer}, ${health.counts.evidence} preuve(s)).`
          : `Diagnostic en échec : ${failed.map(check => check.name).join(", ")}.`,
        data: health,
      }
    } catch (error) {
      return failure(error)
    }
  }

  async capabilities(options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const config = resolveComplianceConfig(await this.input(), {allowUnimplemented: true})
      const enabled = new Set(config.capabilities)
      const data = CAPABILITY_DEFINITIONS.map(definition => ({
        id: definition.id,
        code: definition.code,
        label: definition.label,
        requires: definition.requires,
        implemented: IMPLEMENTED_CAPABILITIES.includes(definition.id),
        enabled: enabled.has(definition.id),
      }))
      return {code: 0, data}
    } catch (error) {
      return failure(error)
    }
  }

  async scan(options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const kernel = await this.kernel()
      const report = await kernel.scan({
        framework: options.framework as FrameworkCode | undefined,
        tenantId: options.tenant,
      })
      return {
        code: report.status === "fail" ? 2 : 0,
        message: report.status === "pass"
          ? `Scan conforme (${report.controls.length} contrôle(s)).`
          : report.status === "warn"
            ? `Scan terminé avec ${report.findings.length} avertissement(s).`
            : `Scan en échec : ${report.gaps.length} écart(s).`,
        data: report,
      }
    } catch (error) {
      return failure(error)
    }
  }

  async report(options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const kernel = await this.kernel()
      if (!options.framework) {
        throw new ComplianceError(COMPLIANCE_ERRORS.CONFIG_INVALID, {field: "framework"})
      }
      const report = await kernel.reports.generate({
        framework: options.framework as FrameworkCode,
        from: options.from,
        to: options.to,
        tenantId: options.tenant,
        actor: {actorId: "cli", tenantId: options.tenant},
      })
      if (options.out) {
        const target = path.resolve(this.workdir, String(options.out))
        fs.mkdirSync(path.dirname(target), {recursive: true})
        fs.writeFileSync(target, `${JSON.stringify(report, null, 2)}\n`, "utf-8")
        return {code: report.status === "refused" ? 1 : 0, message: `Rapport écrit vers ${target}.`, data: {file: target, report}}
      }
      return {
        code: report.status === "refused" ? 1 : 0,
        message: `Rapport ${report.framework} ${report.frameworkVersion} : ${report.status}, ${report.gaps.length} écart(s).`,
        data: report,
      }
    } catch (error) {
      return failure(error)
    }
  }

  async evidence(options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const kernel = await this.kernel()
      if (options.verify) {
        const verification = await kernel.evidence.verify(String(options.verify), options.tenant)
        return {
          code: verification.valid ? 0 : 2,
          message: verification.valid
            ? `Preuve ${options.verify} valide.`
            : `Preuve ${options.verify} invalide : ${verification.reason}.`,
          data: verification,
        }
      }
      const entries = await kernel.evidence.list({
        kind: options.kind as EvidenceKind | undefined,
        subjectType: options.subjectType,
        subjectId: options.subjectId,
        tenantId: options.tenant,
        limit: options.limit ? Number(options.limit) : undefined,
      })
      if (options.out) {
        const target = path.resolve(this.workdir, String(options.out))
        fs.mkdirSync(path.dirname(target), {recursive: true})
        fs.writeFileSync(target, `${JSON.stringify(entries, null, 2)}\n`, "utf-8")
        return {code: 0, message: `Preuves exportées vers ${target}.`, data: {file: target, count: entries.length}}
      }
      return {code: 0, message: `${entries.length} preuve(s).`, data: entries}
    } catch (error) {
      return failure(error)
    }
  }

  async dsr(options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const kernel = await this.kernel()
      const action = String(options.action ?? (options.overdue ? "overdue" : "list"))
      const actor = {actorId: "cli", tenantId: options.tenant, correlationId: `cli-${Date.now()}`}
      if (action === "open") {
        if (!options.type || !options.requester || !options.basis) {
          throw new ComplianceError(COMPLIANCE_ERRORS.CONFIG_INVALID, {field: "type/requester/basis"})
        }
        const request = await kernel.dsr.open({
          type: options.type as DsrType,
          requesterId: String(options.requester),
          requesterType: options.requesterType,
          requesterEmail: options.email,
          assigneeId: options.assignee,
          legalBasis: String(options.basis),
          tenantId: options.tenant,
          actor,
        })
        return {code: 0, message: `DSR ${request.id} ouverte, échéance ${request.dueAt}.`, data: request}
      }
      if (action === "verify") {
        const request = await kernel.dsr.verifyIdentity({
          request: String(options.id ?? ""),
          method: (options.method ?? "manual") as DsrIdentityMethod,
          verifiedBy: String(options.verifiedBy ?? "cli"),
          tenantId: options.tenant,
          actor,
        })
        return {code: 0, message: `Identité vérifiée pour ${request.id}.`, data: request}
      }
      if (action === "process") {
        const result = await kernel.dsr.process({
          request: String(options.id ?? ""),
          format: options.format,
          tenantId: options.tenant,
          actor,
        })
        return {
          code: result.complete ? 0 : 2,
          message: result.complete
            ? `DSR ${result.request.id} traitée.`
            : `DSR ${result.request.id} incomplète : ${result.exceptions.join(" ")}`,
          data: result,
        }
      }
      if (action === "reject") {
        const request = await kernel.dsr.reject({
          request: String(options.id ?? ""),
          reason: String(options.reason ?? "rejected"),
          tenantId: options.tenant,
          actor,
        })
        return {code: 0, message: `DSR ${request.id} rejetée.`, data: request}
      }
      if (action === "overdue") {
        const requests = await kernel.dsr.overdue()
        return {code: requests.length === 0 ? 0 : 2, message: `${requests.length} DSR en retard.`, data: requests}
      }
      const requests = await kernel.dsr.list({
        type: options.type as DsrType | undefined,
        status: options.status,
        tenantId: options.tenant,
      })
      return {code: 0, message: `${requests.length} demande(s) DSR.`, data: requests}
    } catch (error) {
      return failure(error)
    }
  }

  async classify(options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const kernel = await this.kernel()
      if (options.module && options.resource && options.level) {
        const classification = await kernel.classification.classify({
          module: String(options.module),
          resource: String(options.resource),
          field: options.field,
          level: options.level as ClassificationLevel,
          purpose: String(options.purpose ?? "cli"),
          legalBasis: String(options.basis ?? "cli"),
          masking: options.masking as MaskingStrategy | undefined,
          tenantId: options.tenant,
          actor: {actorId: "cli", tenantId: options.tenant},
        })
        return {code: 0, message: `Ressource classifiée ${classification.level}.`, data: classification}
      }
      const classifications = await kernel.classification.list({
        module: options.module,
        resource: options.resource,
        level: options.level as ClassificationLevel | undefined,
        tenantId: options.tenant,
      })
      return {code: 0, message: `${classifications.length} classification(s).`, data: classifications}
    } catch (error) {
      return failure(error)
    }
  }

  async retention(options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const kernel = await this.kernel()
      if (options.name) {
        const policy = await kernel.retention.declare({
          name: String(options.name),
          module: options.module,
          resource: options.resource,
          legalBasis: String(options.basis ?? "cli"),
          durationDays: Number(options.duration ?? 365),
          action: options.action as RetentionAction | undefined,
          trigger: options.trigger as RetentionTrigger | undefined,
          tenantId: options.tenant,
          actor: {actorId: "cli", tenantId: options.tenant},
        })
        return {code: 0, message: `Politique ${policy.name} déclarée.`, data: policy}
      }
      if (options.policy && options.resourceType && options.resourceId) {
        const execution = await kernel.retention.track({
          policy: String(options.policy),
          resourceType: String(options.resourceType),
          resourceId: String(options.resourceId),
          occurredAt: options.occurredAt,
          tenantId: options.tenant,
          actor: {actorId: "cli", tenantId: options.tenant},
        })
        return {code: 0, message: `Échéance ${execution.dueAt} enregistrée.`, data: execution}
      }
      const [policies, executions] = await Promise.all([
        kernel.retention.list({tenantId: options.tenant}),
        kernel.retention.executions({tenantId: options.tenant}),
      ])
      return {code: 0, message: `${policies.length} politique(s), ${executions.length} échéance(s).`, data: {policies, executions}}
    } catch (error) {
      return failure(error)
    }
  }

  async residency(options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const kernel = await this.kernel()
      if (options.region && !options.target) {
        const rule = await kernel.residency.declareRule({
          region: String(options.region),
          allowedRegions: splitList(options.allowed),
          deniedRegions: splitList(options.denied),
          purpose: options.purpose,
          transferBasis: options.basis,
          enforce: options.enforce,
          tenantId: options.tenant,
          actor: {actorId: "cli", tenantId: options.tenant},
        })
        return {code: 0, message: `Règle de résidence ${rule.region} déclarée.`, data: rule}
      }
      if (options.target) {
        const check = await kernel.residency.check({
          region: String(options.region ?? "eu"),
          targetRegion: String(options.target),
          purpose: options.purpose,
          legalBasis: options.basis,
          tenantId: options.tenant,
        })
        return {code: check.allowed ? 0 : 2, message: check.reason, data: check}
      }
      const transfers = await kernel.residency.transfers({tenantId: options.tenant})
      return {code: 0, message: `${transfers.length} transfert(s).`, data: transfers}
    } catch (error) {
      return failure(error)
    }
  }

  async generate(options: Record<string, any> = {}): Promise<CliResult> {
    try {
      const plan = planPersistence({
        orm: (options.orm ?? "generic") as Orm,
        dialect: (options.dialect ?? "postgres") as Dialect,
        directory: options.out,
        tablePrefix: options.prefix ?? "",
      })
      if (!options.dryRun) writePersistence(plan, this.workdir)
      return {
        code: 0,
        message: options.dryRun
          ? `Plan ${plan.orm}/${plan.dialect} prêt pour ${plan.directory}.`
          : `Plan ${plan.orm}/${plan.dialect} écrit dans ${plan.directory}.`,
        data: {
          orm: plan.orm,
          dialect: plan.dialect,
          directory: plan.directory,
          entities: plan.entities.map(entity => entity.entity),
          files: options.dryRun ? [] : Object.keys(plan.files),
        },
      }
    } catch (error) {
      return failure(error)
    }
  }
}
