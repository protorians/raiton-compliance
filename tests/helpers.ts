import "reflect-metadata"
import {MemoryComplianceAdapter} from "../source/adapters/memory.ts"
import {ComplianceKernel, ComplianceRuntime, createComplianceKernel} from "../source/kernel.ts"
import {
  IMPLEMENTED_CAPABILITIES,
  type ComplianceAdapter,
  type ComplianceConfigInput,
  type ComplianceModuleHooks,
  type EvidenceSigner,
} from "../source/types.ts"

export class TestClock {
  current: number

  constructor(start = Date.parse("2026-01-01T00:00:00.000Z")) {
    this.current = start
  }

  now = (): number => this.current

  advance(ms: number): number {
    this.current += ms
    return this.current
  }
}

export function config(input: ComplianceConfigInput = {}): ComplianceConfigInput {
  return {
    mode: "single",
    capabilities: [...IMPLEMENTED_CAPABILITIES],
    ...input,
  }
}

export interface KernelHarness {
  kernel: ComplianceKernel
  adapter: MemoryComplianceAdapter
  clock: TestClock
}

export function makeKernel(
  input: ComplianceConfigInput = {},
  options: {adapter?: ComplianceAdapter; signer?: EvidenceSigner; clock?: TestClock} = {},
): KernelHarness {
  const adapter = options.adapter instanceof MemoryComplianceAdapter ? options.adapter : new MemoryComplianceAdapter()
  const clock = options.clock ?? new TestClock()
  const kernel = createComplianceKernel(config(input), {
    adapter: options.adapter ?? adapter,
    signer: options.signer,
    now: clock.now,
  })
  ComplianceRuntime.use(kernel)
  return {kernel, adapter, clock}
}

export interface RecordedHook extends ComplianceModuleHooks {
  classified: number
  retained: number
  collected: number
  erased: number
  objected: number
}

export function moduleHook(module = "crm", overrides: Partial<ComplianceModuleHooks> = {}): RecordedHook {
  const hook: RecordedHook = {
    module,
    classified: 0,
    retained: 0,
    collected: 0,
    erased: 0,
    objected: 0,
    classify() {
      hook.classified += 1
    },
    retain() {
      hook.retained += 1
      return {handled: true, affected: 1, message: "retained"}
    },
    collect() {
      hook.collected += 1
      return {module, items: [{email: "user@example.com"}, {phone: "+33123456789"}], count: 2}
    },
    erase() {
      hook.erased += 1
      return {module, deleted: 2, complete: true}
    },
    object() {
      hook.objected += 1
      return {recorded: true}
    },
    ...overrides,
  }
  return hook
}

export function clean(): void {
  ComplianceRuntime.reset()
}
