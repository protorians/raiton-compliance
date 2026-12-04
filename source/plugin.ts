import "reflect-metadata"
import fs from "node:fs"
import path from "node:path"
import {pathToFileURL} from "node:url"
import {Plugin} from "raiton/framework"
import {Application, RaitonConfig} from "raiton/core"
import type {PluginScope} from "raiton/core"
import type {ComplianceAdapter, ComplianceConfigInput, ComplianceHealthReport, EvidenceSigner} from "./types.ts"
import {MemoryComplianceAdapter} from "./adapters/memory.ts"
import {ComplianceKernel, ComplianceRuntime} from "./kernel.ts"
import {CONTRACT_VERSION, loadProjectConfig, resolveComplianceConfig} from "./config.ts"
import {COMPLIANCE_EVENTS} from "./events.ts"
import {COMPLIANCE_ERRORS, ComplianceError} from "./errors.ts"

let providedAdapter: ComplianceAdapter | (() => ComplianceAdapter) | null = null
let providedSigner: EvidenceSigner | (() => EvidenceSigner) | null = null
let lastKernel: ComplianceKernel | null = null

export function setComplianceAdapter(adapter: ComplianceAdapter | (() => ComplianceAdapter) | null): void {
  providedAdapter = adapter
}

export function getComplianceAdapter(): ComplianceAdapter {
  if (!providedAdapter) return new MemoryComplianceAdapter()
  return typeof providedAdapter === "function" ? providedAdapter() : providedAdapter
}

export function setEvidenceSigner(signer: EvidenceSigner | (() => EvidenceSigner) | null): void {
  providedSigner = signer
}

export function getEvidenceSigner(): EvidenceSigner | undefined {
  if (!providedSigner) return undefined
  return typeof providedSigner === "function" ? providedSigner() : providedSigner
}

export function getComplianceKernel(): ComplianceKernel | null {
  return lastKernel
}

async function moduleConfig(project: Record<string, any>): Promise<ComplianceConfigInput> {
  const compliance = project.compliance ?? {}
  const nested = compliance.module ?? project.complianceModule ?? {}
  const adapter = compliance.adapter
  if (adapter && typeof adapter === "object" && Array.isArray(adapter.capabilities)) {
    providedAdapter = adapter as ComplianceAdapter
  }
  const signer = compliance.evidenceSigner
  if (signer && typeof signer === "object" && typeof signer.sign === "function") {
    providedSigner = signer as EvidenceSigner
  }
  const fileConfig = await loadProjectConfig(process.cwd())
  return {...fileConfig, ...nested} as ComplianceConfigInput
}

async function generatedAdapter(
  config: ReturnType<typeof resolveComplianceConfig>,
  project: Record<string, any>,
): Promise<ComplianceAdapter | undefined> {
  if (providedAdapter) return undefined
  const orm = config.persistence.orm
  if (!orm) return undefined
  const candidates = [
    path.join("source", "compliance", "persistence", String(orm), "adapter.ts"),
    path.join(config.persistence.directory, "compliance", "persistence", String(orm), "adapter.ts"),
    path.join(config.persistence.directory, "adapter.ts"),
  ]
  for (const candidate of candidates) {
    if (!fs.existsSync(candidate)) continue
    try {
      const module = await import(pathToFileURL(path.resolve(candidate)).href)
      const factoryName = Object.keys(module).find(key => /^create.*ComplianceAdapter$/.test(key))
      const token = (typeof project.orm === "string" ? project.orm : project.orm?.token) ?? orm
      const provider = Application.container.get(token) as any
      const db = provider?.db ?? provider?.client ?? provider?.connection ?? provider
      if (module.default && Array.isArray(module.default.capabilities)) return module.default as ComplianceAdapter
      if (factoryName && typeof module[factoryName] === "function") {
        if (!db) throw new Error(`Le provider ORM "${token}" est introuvable dans le conteneur.`)
        const adapter = module[factoryName](db)
        if (adapter && Array.isArray(adapter.capabilities)) return adapter as ComplianceAdapter
      }
      throw new Error(`Le fichier ${candidate} n'expose pas de fabrique d'adaptateur.`)
    } catch (error: any) {
      throw new ComplianceError(COMPLIANCE_ERRORS.ADAPTER_INCOMPLETE, {
        file: candidate,
        message: error?.message ?? String(error),
        hint: "Générez le kit ORM Raiton et vérifiez le token du provider.",
      })
    }
  }
  return undefined
}

/** Idempotent module plugin: configures the kernel and publishes lifecycle events. */
@Plugin({name: "raiton-compliance"})
export class CompliancePlugin {
  async setup(scope: PluginScope): Promise<void> {
    const project = RaitonConfig.toObject() as Record<string, any>
    const input = await moduleConfig(project)
    const config = resolveComplianceConfig(input)

    const configuredAdapter = await generatedAdapter(config, project)
    const adapter = configuredAdapter ?? getComplianceAdapter()
    const kernel = new ComplianceKernel(config, {
      adapter,
      signer: getEvidenceSigner(),
    }).validate()
    lastKernel = kernel
    ComplianceRuntime.use(kernel)

    scope.addHook("onStart", async () => {
      await kernel.logEvent("ComplianceStarted", {
        capabilities: config.capabilities,
        adapter: kernel.adapter.name,
        signer: kernel.signer.name,
        contractVersion: CONTRACT_VERSION,
      }, {})
    })

    if (typeof (scope as any).use === "function") {
      ;(scope as any).use(async ({context, next}: any) => {
        context.state.complianceModule = {
          name: "@raiton/compliance",
          capabilities: config.capabilities,
          adapter: kernel.adapter.name,
          signer: kernel.signer.name,
        }
        return next()
      })
    }
  }
}

export async function complianceHealth(
  kernel: ComplianceKernel | null = ComplianceRuntime.current,
): Promise<ComplianceHealthReport> {
  if (!kernel) {
    return {
      status: "unhealthy",
      mode: "single",
      adapter: "none",
      signer: "none",
      capabilities: [],
      contractVersion: CONTRACT_VERSION,
      migrations: {applied: 0, pending: ["kernel"]},
      counts: {
        assets: 0,
        classifications: 0,
        retentionPolicies: 0,
        dsr: 0,
        controls: 0,
        evidence: 0,
        reports: 0,
      },
      checks: [{
        name: "kernel",
        status: "fail",
        message: "Kernel non configuré",
        remediation: "Montez CompliancePlugin ou appelez ComplianceRuntime.use(kernel).",
      }],
    }
  }
  return kernel.health()
}

export {COMPLIANCE_EVENTS}
