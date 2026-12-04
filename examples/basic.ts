import "reflect-metadata"
import {
  ComplianceRuntime,
  MemoryComplianceAdapter,
  createComplianceKernel,
} from "../source/index.ts"

/**
 * End-to-end demo: classification, retention, DSR, residency and a signed
 * report. Run with `bun examples/basic.ts`.
 */
const adapter = new MemoryComplianceAdapter()
const kernel = createComplianceKernel({mode: "single"}, {adapter})
ComplianceRuntime.use(kernel)

kernel.hooks.register({
  module: "crm",
  classify({classification}) {
    console.log("classification propagated", classification.module, classification.resource)
  },
  retain({execution}) {
    console.log("retention executed", execution.resourceType, execution.resourceId)
    return {handled: true, affected: 1}
  },
  collect() {
    return {module: "crm", items: [{email: "user@example.com", phone: "+33123456789"}]}
  },
  erase() {
    return {module: "crm", deleted: 1, complete: true}
  },
  object() {
    return {recorded: true}
  },
})

const classification = await kernel.classification.classify({
  module: "crm",
  resource: "customers",
  field: "email",
  level: "pii",
  purpose: "support",
  legalBasis: "consent",
  retentionDays: 365,
})
console.log("masked:", kernel.classification.mask(classification, "user@example.com"))

const policy = await kernel.retention.declare({
  name: "crm-365d",
  module: "crm",
  resource: "customers",
  legalBasis: "consent",
  durationDays: 365,
  action: "delete",
})
await kernel.retention.track({policy: policy.id, resourceType: "customer", resourceId: "cust-1"})

const request = await kernel.dsr.open({
  type: "access",
  requesterId: "user-1",
  legalBasis: "consent",
  scope: {modules: ["crm"]},
})
await kernel.dsr.verifyIdentity({request: request.id, method: "email", verifiedBy: "dpo"})
const processed = await kernel.dsr.process({request: request.id})
console.log("dsr export:", processed.export?.itemCount, processed.export?.checksum)

await kernel.residency.declareRule({region: "eu", allowedRegions: ["eu"], enforce: true})
await kernel.residency.declareLocation({module: "crm", resource: "customers", region: "eu"})
console.log("transfer:", await kernel.residency.check({region: "eu", targetRegion: "us"}))

const report = await kernel.reports.generate({framework: "GDPR"})
console.log("report:", report.status, report.gaps.length, "gap(s)")
console.log("report valid:", (await kernel.reports.verify(report.id)).valid)
console.log("health:", (await kernel.health()).status)
