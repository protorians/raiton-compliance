import "reflect-metadata"
import type {
  ClassificationLevel,
  ClassificationPropagation,
  MaskingStrategy,
  RetentionAction,
  RetentionTrigger,
} from "./types.ts"

export interface ClassifiedOptions {
  level: ClassificationLevel
  purpose: string
  legalBasis: string
  retentionDays?: number
  masking?: MaskingStrategy
  encrypted?: boolean
  propagation?: Partial<ClassificationPropagation>
}

export interface ClassifiedFieldMetadata extends ClassifiedOptions {
  property: string
}

const CLASSIFIED_METADATA = Symbol.for("@raiton/compliance:classified-fields")

/**
 * Mark an entity or DTO property as classified. The decorator only records
 * metadata: contracts and generated ORM adapters read it to propagate the
 * classification. Values are never transformed at decoration time.
 */
export function Classified(options: ClassifiedOptions): PropertyDecorator {
  return (target: object, propertyKey: string | symbol) => {
    if (typeof propertyKey !== "string") return
    const fields = classifiedFields(target.constructor)
    fields[propertyKey] = {...options, property: propertyKey}
    Reflect.defineMetadata(CLASSIFIED_METADATA, fields, target.constructor)
  }
}

export function classifiedFields(target: Function): Record<string, ClassifiedFieldMetadata> {
  return {...(Reflect.getMetadata(CLASSIFIED_METADATA, target) ?? {})}
}

export function hasClassifiedFields(target: Function): boolean {
  return Object.keys(classifiedFields(target)).length > 0
}

export function classifiedField(target: Function, property: string): ClassifiedFieldMetadata | null {
  return classifiedFields(target)[property] ?? null
}

export interface RetainedOptions {
  policy?: string
  durationDays: number
  action?: RetentionAction
  trigger?: RetentionTrigger
  legalBasis?: string
}

export interface RetainedFieldMetadata extends RetainedOptions {
  property: string
}

const RETAINED_METADATA = Symbol.for("@raiton/compliance:retained-fields")

/** Declare the retention semantics consumed by generated adapters and scanners. */
export function Retained(options: RetainedOptions): PropertyDecorator {
  return (target: object, propertyKey: string | symbol) => {
    if (typeof propertyKey !== "string") return
    const fields = retainedFields(target.constructor)
    fields[propertyKey] = {...options, property: propertyKey}
    Reflect.defineMetadata(RETAINED_METADATA, fields, target.constructor)
  }
}

export function retainedFields(target: Function): Record<string, RetainedFieldMetadata> {
  return {...(Reflect.getMetadata(RETAINED_METADATA, target) ?? {})}
}

export interface DsrScopeOptions {
  module?: string
  resource?: string
  collect?: boolean
  erase?: boolean
  object?: boolean
}

export interface DsrScopeFieldMetadata extends DsrScopeOptions {
  property: string
}

const DSR_METADATA = Symbol.for("@raiton/compliance:dsr-fields")

/** Mark a field as part of a DSR collection, erasure or objection scope. */
export function DsrScoped(options: DsrScopeOptions = {}): PropertyDecorator {
  return (target: object, propertyKey: string | symbol) => {
    if (typeof propertyKey !== "string") return
    const fields = dsrFields(target.constructor)
    fields[propertyKey] = {
      collect: true,
      erase: true,
      object: true,
      ...options,
      property: propertyKey,
    }
    Reflect.defineMetadata(DSR_METADATA, fields, target.constructor)
  }
}

export function dsrFields(target: Function): Record<string, DsrScopeFieldMetadata> {
  return {...(Reflect.getMetadata(DSR_METADATA, target) ?? {})}
}

export interface ResidencyOptions {
  region: string
  allowedRegions?: string[]
  transferBasis?: string
}

export interface ResidencyFieldMetadata extends ResidencyOptions {
  property: string
}

const RESIDENCY_METADATA = Symbol.for("@raiton/compliance:residency-fields")

/** Declare the expected location of a resource or field. */
export function Residency(options: ResidencyOptions): PropertyDecorator {
  return (target: object, propertyKey: string | symbol) => {
    if (typeof propertyKey !== "string") return
    const fields = residencyFields(target.constructor)
    fields[propertyKey] = {...options, property: propertyKey}
    Reflect.defineMetadata(RESIDENCY_METADATA, fields, target.constructor)
  }
}

export function residencyFields(target: Function): Record<string, ResidencyFieldMetadata> {
  return {...(Reflect.getMetadata(RESIDENCY_METADATA, target) ?? {})}
}
