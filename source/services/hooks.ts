import type {
  ClassificationHookInput,
  ComplianceModuleHooks,
  DsrCollectResult,
  DsrEraseResult,
  DsrHookInput,
  DsrObjectResult,
  Evidence,
  RetentionHookInput,
  RetentionHookResult,
} from "../types.ts"

/**
 * Registry of the hooks exposed by instrumented modules.
 *
 * The compliance core never scans arbitrary databases: a module declares how to
 * classify, collect, erase, object and retain its own resources. Registration
 * is idempotent per module name, which makes hot reload safe.
 */
export class ComplianceHookRegistry {
  private readonly hooks = new Map<string, ComplianceModuleHooks>()

  register(hooks: ComplianceModuleHooks): () => void {
    const module = String(hooks.module ?? "").trim()
    if (!module) throw new Error("ComplianceModuleHooks.module is required")
    this.hooks.set(module, hooks)
    return () => {
      if (this.hooks.get(module) === hooks) this.hooks.delete(module)
    }
  }

  unregister(module: string): boolean {
    return this.hooks.delete(module)
  }

  get(module: string): ComplianceModuleHooks | null {
    return this.hooks.get(module) ?? null
  }

  list(): ComplianceModuleHooks[] {
    return [...this.hooks.values()]
  }

  has(module: string): boolean {
    return this.hooks.has(module)
  }

  clear(): void {
    this.hooks.clear()
  }

  async notifyClassification(input: ClassificationHookInput): Promise<string[]> {
    const targets: string[] = []
    for (const hook of this.hooks.values()) {
      if (!hook.classify) continue
      await hook.classify(input)
      targets.push(hook.module)
    }
    return targets
  }

  async notifyEvidence(evidence: Evidence): Promise<void> {
    for (const hook of this.hooks.values()) {
      if (hook.evidence) await hook.evidence(evidence)
    }
  }

  /** Call the retention hook of the module owning the policy or execution. */
  async retain(input: RetentionHookInput, module?: string): Promise<{module: string; result: RetentionHookResult} | null> {
    const hook = module ? this.hooks.get(module) : null
    const candidate = hook ?? this.defaultHook()
    if (!candidate?.retain) return null
    return {module: candidate.module, result: await candidate.retain(input)}
  }

  async collect(
    input: DsrHookInput,
    modules?: string[],
  ): Promise<Array<{module: string; result: DsrCollectResult}>> {
    const selected = this.select(modules)
    const results: Array<{module: string; result: DsrCollectResult}> = []
    for (const hook of selected) {
      if (!hook.collect) continue
      const result = await hook.collect(input)
      results.push({module: hook.module, result})
    }
    return results
  }

  async erase(
    input: DsrHookInput,
    modules?: string[],
  ): Promise<{results: Array<{module: string; result: DsrEraseResult}>; missing: string[]}> {
    const selected = this.select(modules)
    const results: Array<{module: string; result: DsrEraseResult}> = []
    const missing: string[] = []
    const requested = modules && modules.length > 0 ? modules : selected.map(hook => hook.module)
    for (const module of requested) {
      const hook = this.hooks.get(module)
      if (!hook?.erase) {
        missing.push(module)
        continue
      }
      results.push({module, result: await hook.erase(input)})
    }
    if (requested.length === 0) missing.push("no-module")
    return {results, missing}
  }

  async object(
    input: DsrHookInput,
    modules?: string[],
  ): Promise<{results: Array<{module: string; result: DsrObjectResult}>; missing: string[]}> {
    const selected = this.select(modules)
    const results: Array<{module: string; result: DsrObjectResult}> = []
    const missing: string[] = []
    const requested = modules && modules.length > 0 ? modules : selected.map(hook => hook.module)
    for (const module of requested) {
      const hook = this.hooks.get(module)
      if (!hook?.object) {
        missing.push(module)
        continue
      }
      results.push({module, result: await hook.object(input)})
    }
    if (requested.length === 0) missing.push("no-module")
    return {results, missing}
  }

  private select(modules?: string[]): ComplianceModuleHooks[] {
    if (!modules || modules.length === 0) return this.list()
    return modules
      .map(module => this.hooks.get(module))
      .filter((hook): hook is ComplianceModuleHooks => Boolean(hook))
  }

  private defaultHook(): ComplianceModuleHooks | null {
    // A single registered module can own the execution without an explicit
    // `module` on the policy; with several modules the policy must name it.
    const all = this.list()
    return all.length === 1 ? all[0] : null
  }
}
