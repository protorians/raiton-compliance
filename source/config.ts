import fs from "node:fs"
import path from "node:path"
import {pathToFileURL} from "node:url"
import {
  CAPABILITIES,
  CAPABILITY_BY_CODE,
  CAPABILITY_BY_ID,
  CAPABILITY_DEFINITIONS,
  FRAMEWORK_CODES,
  IMPLEMENTED_CAPABILITIES,
  type CapabilityId,
  type CapabilityInput,
  type ClassificationLevel,
  type ComplianceConfig,
  type ComplianceConfigInput,
  type ComplianceMode,
  type FrameworkCode,
  type RetentionAction,
  type MaskingStrategy,
} from "./types.ts"
import {COMPLIANCE_ERRORS, ComplianceError} from "./errors.ts"

export const CONTRACT_VERSION = "1.0.0"
export const RAITON_SUPPORTED_RANGE = ">=6.20.0-beta.41 <7.0.0"
export const CONFIG_VERSION = 1
export const CONFIG_FILE = "raiton-compliance.config.json"

export const PRESETS = ["local", "team", "regulated"] as const
export type Preset = (typeof PRESETS)[number]

const MODES: ComplianceMode[] = ["single", "multi"]
const LEVELS: ClassificationLevel[] = ["public", "internal", "pii", "sensitive", "secret"]
const MASKINGS: MaskingStrategy[] = ["none", "partial", "full", "email", "hash"]
const ACTIONS: RetentionAction[] = ["delete", "anonymize", "archive"]
const DIALECTS = ["postgres", "mysql", "sqlite"]

export const DEFAULT_COMPLIANCE_CONFIG: ComplianceConfig = {
  mode: "single",
  capabilities: [...IMPLEMENTED_CAPABILITIES],
  classification: {
    defaultLevel: "internal",
    requirePurpose: true,
    requireLegalBasis: true,
    propagation: {contract: true, storage: true, logs: true, hooks: true},
  },
  retention: {
    scanIntervalHours: 24,
    graceDays: 7,
    defaultAction: "delete",
    maxDurationDays: 3650,
  },
  dsr: {
    dueDays: 30,
    identityVerification: true,
    exportFormat: "json",
    maxExportItems: 10_000,
  },
  policies: {
    strict: true,
    minimumEvidence: 1,
  },
  evidence: {
    signing: "local",
    retentionDays: 2555,
    hashAlgorithm: "sha256",
  },
  reports: {
    defaultPeriodDays: 365,
    requireEvidence: true,
  },
  frameworks: {
    enabled: [...FRAMEWORK_CODES],
    defaultVersion: "1.0.0",
    allowCustom: true,
  },
  residency: {
    defaultRegion: "eu",
    enforce: false,
    allowedRegions: ["eu"],
  },
  persistence: {
    orm: null,
    dialect: "postgres",
    directory: "source/database",
  },
}

const PRESET_VALUES: Record<Preset, ComplianceConfigInput> = {
  local: {},
  team: {
    mode: "multi",
    classification: {requirePurpose: true, requireLegalBasis: true},
    retention: {scanIntervalHours: 24, graceDays: 7},
    dsr: {dueDays: 30, identityVerification: true},
    evidence: {retentionDays: 3650},
    reports: {defaultPeriodDays: 365},
  },
  regulated: {
    mode: "multi",
    classification: {requirePurpose: true, requireLegalBasis: true},
    retention: {scanIntervalHours: 6, graceDays: 3, defaultAction: "archive"},
    dsr: {dueDays: 15, identityVerification: true, maxExportItems: 50_000},
    policies: {strict: true, minimumEvidence: 2},
    evidence: {retentionDays: 3650},
    reports: {defaultPeriodDays: 365, requireEvidence: true},
    residency: {enforce: true, allowedRegions: ["eu"]},
  },
}

export function presetConfig(preset: Preset): ComplianceConfigInput {
  const value = PRESET_VALUES[preset]
  return JSON.parse(JSON.stringify(value)) as ComplianceConfigInput
}

function isPlainObject(value: unknown): value is Record<string, any> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value)
}

function mergeDefined<T extends Record<string, any>>(base: T, patch?: Record<string, any>): T {
  const result: Record<string, any> = {...base}
  if (!patch) return result as T
  for (const [key, value] of Object.entries(patch)) {
    if (value === undefined) continue
    if (isPlainObject(value) && isPlainObject(base[key])) {
      result[key] = mergeDefined(base[key], value)
    } else {
      result[key] = value
    }
  }
  return result as T
}

export function normalizeCapability(input: CapabilityInput): CapabilityId {
  const raw = String(input ?? "").trim().toLowerCase()
  if (!raw) throw new ComplianceError(COMPLIANCE_ERRORS.CAPABILITY_UNKNOWN, {capability: input})
  if ((CAPABILITIES as readonly string[]).includes(raw)) return raw as CapabilityId
  const byCode = CAPABILITY_BY_CODE[raw]
  if (byCode) return byCode.id
  const byAlias = CAPABILITY_DEFINITIONS.find(definition =>
    definition.aliases.some(alias => alias.toLowerCase() === raw),
  )
  if (byAlias) return byAlias.id
  throw new ComplianceError(COMPLIANCE_ERRORS.CAPABILITY_UNKNOWN, {
    capability: input,
    available: CAPABILITIES,
  })
}

export function resolveCapabilities(input: CapabilityInput[] = [...IMPLEMENTED_CAPABILITIES]): CapabilityId[] {
  const selected = new Set<CapabilityId>()
  const visit = (capability: CapabilityId): void => {
    if (selected.has(capability)) return
    selected.add(capability)
    for (const dependency of CAPABILITY_BY_ID[capability].requires) visit(dependency)
  }
  for (const value of input) visit(normalizeCapability(value))
  return CAPABILITIES.filter(capability => selected.has(capability))
}

export interface CapabilityValidationOptions {
  /** Allow declaring capabilities that are not implemented yet (planning mode). */
  allowUnimplemented?: boolean
}

export function validateCapabilityComposition(
  config: ComplianceConfig,
  options: CapabilityValidationOptions = {},
): void {
  for (const capability of config.capabilities) {
    const definition = CAPABILITY_BY_ID[capability]
    if (!definition) throw new ComplianceError(COMPLIANCE_ERRORS.CAPABILITY_UNKNOWN, {capability})
    for (const dependency of definition.requires) {
      if (!config.capabilities.includes(dependency)) {
        throw new ComplianceError(COMPLIANCE_ERRORS.CAPABILITY_DEPENDENCY, {
          capability,
          missing: dependency,
        })
      }
    }
    if (!options.allowUnimplemented && !IMPLEMENTED_CAPABILITIES.includes(capability)) {
      throw new ComplianceError(COMPLIANCE_ERRORS.CAPABILITY_NOT_IMPLEMENTED, {
        capability,
        implemented: IMPLEMENTED_CAPABILITIES,
        hint: "Activez uniquement les capacités implémentées ou attendez la spec correspondante.",
      })
    }
  }
}

function assertRange(value: number, field: string, min: number, max: number): void {
  if (!Number.isFinite(value) || value < min || value > max) {
    throw new ComplianceError(COMPLIANCE_ERRORS.CONFIG_INVALID, {field, value, min, max})
  }
}

function assertStringList(value: unknown, field: string): string[] {
  if (!Array.isArray(value) || value.some(item => typeof item !== "string" || !item.trim())) {
    throw new ComplianceError(COMPLIANCE_ERRORS.CONFIG_INVALID, {field, value})
  }
  return value.map(item => String(item).trim())
}

export function resolveComplianceConfig(
  input: ComplianceConfigInput = {},
  options: CapabilityValidationOptions = {},
): ComplianceConfig {
  const mode = input.mode ?? DEFAULT_COMPLIANCE_CONFIG.mode
  if (!MODES.includes(mode)) {
    throw new ComplianceError(COMPLIANCE_ERRORS.CONFIG_INVALID, {field: "mode", value: mode})
  }

  const config = mergeDefined(DEFAULT_COMPLIANCE_CONFIG as any, input as any) as ComplianceConfig
  config.mode = mode
  config.capabilities = resolveCapabilities(input.capabilities ?? DEFAULT_COMPLIANCE_CONFIG.capabilities)

  if (!LEVELS.includes(config.classification.defaultLevel)) {
    throw new ComplianceError(COMPLIANCE_ERRORS.CONFIG_INVALID, {
      field: "classification.defaultLevel",
      value: config.classification.defaultLevel,
      allowed: LEVELS,
    })
  }
  for (const [key, value] of Object.entries(config.classification.propagation)) {
    if (typeof value !== "boolean") {
      throw new ComplianceError(COMPLIANCE_ERRORS.CONFIG_INVALID, {
        field: `classification.propagation.${key}`,
        value,
      })
    }
  }

  assertRange(config.retention.scanIntervalHours, "retention.scanIntervalHours", 1, 720)
  assertRange(config.retention.graceDays, "retention.graceDays", 0, 365)
  assertRange(config.retention.maxDurationDays, "retention.maxDurationDays", 1, 36_500)
  if (!ACTIONS.includes(config.retention.defaultAction)) {
    throw new ComplianceError(COMPLIANCE_ERRORS.CONFIG_INVALID, {
      field: "retention.defaultAction",
      value: config.retention.defaultAction,
      allowed: ACTIONS,
    })
  }

  assertRange(config.dsr.dueDays, "dsr.dueDays", 1, 365)
  assertRange(config.dsr.maxExportItems, "dsr.maxExportItems", 1, 100_000)
  if (!["json", "csv"].includes(config.dsr.exportFormat)) {
    throw new ComplianceError(COMPLIANCE_ERRORS.CONFIG_INVALID, {
      field: "dsr.exportFormat",
      value: config.dsr.exportFormat,
    })
  }

  assertRange(config.policies.minimumEvidence, "policies.minimumEvidence", 1, 10)
  assertRange(config.evidence.retentionDays, "evidence.retentionDays", 1, 36_500)
  if (config.evidence.hashAlgorithm !== "sha256") {
    throw new ComplianceError(COMPLIANCE_ERRORS.CONFIG_INVALID, {
      field: "evidence.hashAlgorithm",
      value: config.evidence.hashAlgorithm,
    })
  }
  if (!["local", "custom"].includes(config.evidence.signing)) {
    throw new ComplianceError(COMPLIANCE_ERRORS.CONFIG_INVALID, {
      field: "evidence.signing",
      value: config.evidence.signing,
    })
  }
  assertRange(config.reports.defaultPeriodDays, "reports.defaultPeriodDays", 1, 3650)

  config.frameworks.enabled = assertStringList(config.frameworks.enabled, "frameworks.enabled") as FrameworkCode[]
  for (const code of config.frameworks.enabled) {
    if (!(FRAMEWORK_CODES as readonly string[]).includes(code)) {
      throw new ComplianceError(COMPLIANCE_ERRORS.CONFIG_INVALID, {
        field: "frameworks.enabled",
        value: code,
        allowed: FRAMEWORK_CODES,
      })
    }
  }
  config.residency.allowedRegions = assertStringList(
    config.residency.allowedRegions,
    "residency.allowedRegions",
  )
  if (!config.residency.defaultRegion.trim()) {
    throw new ComplianceError(COMPLIANCE_ERRORS.CONFIG_INVALID, {field: "residency.defaultRegion"})
  }
  if (!DIALECTS.includes(config.persistence.dialect)) {
    throw new ComplianceError(COMPLIANCE_ERRORS.CONFIG_INVALID, {
      field: "persistence.dialect",
      value: config.persistence.dialect,
    })
  }

  validateCapabilityComposition(config, options)
  return config
}

export function configPath(workdir: string): string | null {
  const candidates = [CONFIG_FILE, "raiton.compliance.json"]
  for (const candidate of candidates) {
    const target = path.join(workdir, candidate)
    if (fs.existsSync(target)) return target
  }
  return null
}

export async function loadProjectConfig(workdir: string): Promise<ComplianceConfigInput> {
  const file = configPath(workdir)
  if (file) {
    try {
      const parsed = JSON.parse(fs.readFileSync(file, "utf-8"))
      if (!isPlainObject(parsed)) {
        throw new Error("La configuration doit être un objet JSON.")
      }
      const version = parsed.configVersion
      if (version !== undefined && version !== CONFIG_VERSION) {
        throw new ComplianceError(COMPLIANCE_ERRORS.CONTRACT_INCOMPATIBLE, {
          file: path.relative(workdir, file),
          configVersion: version,
          supported: CONFIG_VERSION,
        })
      }
      return parsed as ComplianceConfigInput
    } catch (error: any) {
      if (error instanceof ComplianceError) throw error
      throw new ComplianceError(COMPLIANCE_ERRORS.CONFIG_INVALID, {
        file: path.relative(workdir, file),
        message: error?.message ?? String(error),
      })
    }
  }
  for (const candidate of ["raiton.config.ts", "raiton.config.js", "raiton.config.mjs"]) {
    const target = path.join(workdir, candidate)
    if (!fs.existsSync(target)) continue
    try {
      const module = await import(pathToFileURL(target).href)
      const value = module.default ?? module.config ?? {}
      const compliance = value.compliance ?? value.module ?? {}
      return isPlainObject(compliance) ? compliance : {}
    } catch (error: any) {
      throw new ComplianceError(COMPLIANCE_ERRORS.CONFIG_INVALID, {
        file: candidate,
        message: error?.message ?? String(error),
      })
    }
  }
  return {}
}

export async function loadResolvedConfig(workdir: string): Promise<ComplianceConfig> {
  return resolveComplianceConfig(await loadProjectConfig(workdir))
}

export function writeProjectConfig(workdir: string, config: ComplianceConfigInput): string {
  const target = path.join(workdir, CONFIG_FILE)
  const payload = {configVersion: CONFIG_VERSION, ...config}
  fs.writeFileSync(target, `${JSON.stringify(payload, null, 2)}\n`, "utf-8")
  return target
}

export function capabilitySummary(
  config: ComplianceConfig,
): Array<{id: CapabilityId; enabled: boolean; implemented: boolean}> {
  return CAPABILITIES.map(id => ({
    id,
    enabled: config.capabilities.includes(id),
    implemented: IMPLEMENTED_CAPABILITIES.includes(id),
  }))
}
