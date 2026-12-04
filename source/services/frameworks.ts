import type {
  ComplianceAdapter,
  ComplianceConfig,
  ComplianceEventContext,
  ControlDefinition,
  Framework,
  FrameworkCode,
  FrameworkDiff,
  FrameworkFilter,
  RegisterFrameworkInput,
} from "../types.ts"
import {FRAMEWORK_CODES} from "../types.ts"
import {COMPLIANCE_ERRORS, ComplianceError} from "../errors.ts"
import {ComplianceAuditService} from "./audit.ts"
import {BUILTIN_FRAMEWORKS} from "../frameworks/catalog.ts"

export interface FrameworksServiceOptions {
  audit: ComplianceAuditService
  now?: () => number
  emit?: (name: string, payload: Record<string, unknown>, context?: ComplianceEventContext) => Promise<void>
}

function controlId(framework: Framework, code: string): string {
  return `${framework.code}:${code}:${framework.version}`
}

export class FrameworksService {
  private readonly now: () => number
  private readonly emit: NonNullable<FrameworksServiceOptions["emit"]>
  private readonly seeded = new Set<string>()

  constructor(
    private readonly adapter: ComplianceAdapter,
    private readonly config: ComplianceConfig,
    private readonly options: FrameworksServiceOptions,
  ) {
    this.now = options.now ?? (() => Date.now())
    this.emit = options.emit ?? (async () => {})
  }

  get enabledCodes(): FrameworkCode[] {
    return [...this.config.frameworks.enabled]
  }

  async list(filter: FrameworkFilter = {}): Promise<Framework[]> {
    await this.seedBuiltins()
    return this.adapter.listFrameworks(filter)
  }

  async get(code: FrameworkCode, version?: string): Promise<Framework> {
    if (!(FRAMEWORK_CODES as readonly string[]).includes(code)) {
      throw new ComplianceError(COMPLIANCE_ERRORS.FRAMEWORK_NOT_FOUND, {code, version})
    }
    this.assertEnabled(code)
    await this.seedBuiltins()
    const framework = await this.adapter.getFramework(code, version ?? this.config.frameworks.defaultVersion)
      ?? await this.adapter.getFramework(code)
    if (!framework) {
      throw new ComplianceError(COMPLIANCE_ERRORS.FRAMEWORK_NOT_FOUND, {code, version})
    }
    return framework
  }

  async definitions(code: FrameworkCode, version?: string): Promise<ControlDefinition[]> {
    const framework = await this.get(code, version)
    return framework.controls.map(control => ({
      id: controlId(framework, control.code),
      framework: framework.code,
      code: control.code,
      name: control.name,
      description: control.description,
      version: framework.version,
      severity: control.severity,
      automated: control.automated,
      handler: control.handler,
      createdAt: framework.publishedAt,
      updatedAt: framework.publishedAt,
    }))
  }

  async syncControls(framework: Framework): Promise<ControlDefinition[]> {
    const definitions = framework.controls.map(control => ({
      id: controlId(framework, control.code),
      framework: framework.code,
      code: control.code,
      name: control.name,
      description: control.description,
      version: framework.version,
      severity: control.severity,
      automated: control.automated,
      handler: control.handler,
      createdAt: framework.publishedAt,
      updatedAt: new Date(this.now()).toISOString(),
    }))
    for (const definition of definitions) {
      const existing = await this.adapter.getControl(definition.id)
      if (existing) await this.adapter.updateControl(definition)
      else await this.adapter.createControl(definition)
    }
    return definitions
  }

  async register(input: RegisterFrameworkInput): Promise<Framework> {
    if (!this.config.frameworks.allowCustom) {
      throw new ComplianceError(COMPLIANCE_ERRORS.CONFIG_INVALID, {
        field: "frameworks.allowCustom",
        hint: "Activez frameworks.allowCustom pour enregistrer un mapping personnalisé.",
      })
    }
    if (!(FRAMEWORK_CODES as readonly string[]).includes(input.code)) {
      throw new ComplianceError(COMPLIANCE_ERRORS.CONFIG_INVALID, {
        field: "framework.code",
        value: input.code,
        allowed: FRAMEWORK_CODES,
      })
    }
    if (!input.version?.trim()) {
      throw new ComplianceError(COMPLIANCE_ERRORS.CONFIG_INVALID, {field: "framework.version"})
    }
    if (!Array.isArray(input.controls) || input.controls.length === 0) {
      throw new ComplianceError(COMPLIANCE_ERRORS.CONFIG_INVALID, {field: "framework.controls"})
    }
    const seen = new Set<string>()
    for (const control of input.controls) {
      if (!control.code?.trim() || !control.name?.trim()) {
        throw new ComplianceError(COMPLIANCE_ERRORS.CONFIG_INVALID, {field: "framework.controls", code: control.code})
      }
      if (seen.has(control.code)) {
        throw new ComplianceError(COMPLIANCE_ERRORS.CONFIG_INVALID, {
          field: "framework.controls",
          duplicate: control.code,
        })
      }
      seen.add(control.code)
    }
    const framework: Framework = {
      code: input.code,
      name: input.name,
      version: input.version,
      description: input.description,
      controls: input.controls,
      source: "custom",
      publishedAt: input.publishedAt ?? new Date(this.now()).toISOString(),
      metadata: input.metadata,
    }
    await this.adapter.upsertFramework(framework)
    await this.syncControls(framework)
    await this.options.audit.record({
      action: "framework.register",
      outcome: "success",
      resourceType: "framework",
      resourceId: `${framework.code}@${framework.version}`,
      actor: input.actor,
      context: {controls: framework.controls.length},
    })
    await this.emit("ComplianceFrameworkRegistered", {
      code: framework.code,
      version: framework.version,
      controls: framework.controls.length,
    }, input.actor)
    return framework
  }

  async diff(code: FrameworkCode, fromVersion: string, toVersion: string): Promise<FrameworkDiff> {
    const from = await this.get(code, fromVersion)
    const to = await this.get(code, toVersion)
    const fromCodes = new Map(from.controls.map(control => [control.code, control]))
    const toCodes = new Map(to.controls.map(control => [control.code, control]))
    const added = [...toCodes.keys()].filter(item => !fromCodes.has(item)).sort()
    const removed = [...fromCodes.keys()].filter(item => !toCodes.has(item)).sort()
    const changed = [...fromCodes.keys()]
      .filter(item => {
        const before = fromCodes.get(item)
        const after = toCodes.get(item)
        if (!after || !before) return false
        return before.name !== after.name || before.description !== after.description || before.handler !== after.handler
      })
      .sort()
    return {code, fromVersion, toVersion, added, removed, changed}
  }

  private async seedBuiltins(): Promise<void> {
    for (const framework of BUILTIN_FRAMEWORKS) {
      const key = `${framework.code}@${framework.version}`
      if (this.seeded.has(key)) continue
      const existing = await this.adapter.getFramework(framework.code, framework.version)
      if (!existing) await this.adapter.upsertFramework(framework)
      await this.syncControls(framework)
      this.seeded.add(key)
    }
  }

  private assertEnabled(code: FrameworkCode): void {
    if (!this.config.frameworks.enabled.includes(code)) {
      throw new ComplianceError(COMPLIANCE_ERRORS.FRAMEWORK_DISABLED, {code})
    }
  }
}
