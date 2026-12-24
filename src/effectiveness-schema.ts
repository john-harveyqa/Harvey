import type { AuditModule } from "./audit-coverage.js";
import type { FindingFamilyKind } from "./findings.js";
import type { ProducerAssessmentReceipt, ProducerExecutionReceipt, ProducerRouteEdgeKind } from "./producer-execution-receipt.js";

/** Version of the deterministic producer-inventory contract consumed by downstream metrics. */
export const EFFECTIVENESS_INVENTORY_SCHEMA = 4 as const;

export const PRODUCER_POPULATION_CLASSES = [
  "true-finding-producer",
  "disclosure-only",
  "typed-not-assessed",
  "conservation-plant",
  "adapter",
  "synthesizer",
] as const;

export const PRODUCER_TIERS = ["free", "connected", "dynamic", "paid"] as const;

export type ProducerPopulationClass = (typeof PRODUCER_POPULATION_CLASSES)[number];
export type ProducerTier = (typeof PRODUCER_TIERS)[number];

export interface ProducerImplementation {
  readonly file: string;
  /** Export, rule id, probe id, or other stable source identity within `file`. */
  readonly symbol: string;
  readonly kind: "function" | "rule" | "probe" | "adapter" | "synthesizer" | "plant";
}

export interface ProducerFindingFamily {
  readonly idPattern: string;
  readonly taxonomyPattern: string;
  readonly module: AuditModule;
  readonly kind: FindingFamilyKind;
}

/**
 * Metadata carried by a live production registry entry. These bindings are not a reporting
 * allowlist: AUDIT_RUNNERS owns non-mechanical rows and MECHANICAL_REGISTRY owns mechanical rows;
 * the effectiveness exporter only normalizes and validates them.
 */
export interface ProductionProducerBinding {
  readonly id: string;
  readonly modules: readonly AuditModule[];
  readonly tiers: readonly ProducerTier[];
  readonly populationClass: ProducerPopulationClass;
  readonly implementations: readonly ProducerImplementation[];
  readonly findingFamilies: readonly ProducerFindingFamily[];
  readonly deliveryKind: "semantic-call" | "registry-dispatch" | "artifact-ingest" | "conservation";
}

/** Required runtime observation for a declaration's dispatch style. It is not itself evidence. */
export const REQUIRED_RUNTIME_EDGE: Readonly<Record<ProductionProducerBinding["deliveryKind"], ProducerRouteEdgeKind>> = Object.freeze({
  "semantic-call": "semantic-call",
  "registry-dispatch": "registry-iteration",
  "artifact-ingest": "artifact-ingest",
  conservation: "conservation-consume",
});

export interface EffectivenessCallReceipt {
  readonly id: string;
  readonly kind: "call" | "registry" | "command" | "artifact";
  readonly consumerFile: string;
  readonly targetFile: string;
  readonly targetSymbol: string;
}

export interface EffectivenessConsumerReceipt {
  readonly id: string;
  readonly producerId: string;
  readonly implementationId: string;
  readonly callReceiptId: string;
}

export interface EffectivenessRouteReceipt {
  readonly id: string;
  readonly producerId: string;
  readonly implementationId: string;
  readonly rootId: string;
  readonly callReceiptIds: readonly string[];
  readonly consumerReceiptId: string;
  readonly endpoint: "client-finding-delivery" | "coverage-disclosure" | "conservation";
}

export interface EffectivenessScoredFamilyBinding {
  readonly venueId: string;
  readonly corpusIds: readonly string[];
  readonly callReceiptIds: readonly string[];
}

export interface EffectivenessFamilyCoverageReceipt {
  readonly id: string;
  readonly producerId: string;
  readonly familyId: string;
  readonly kind: "scored-family-binding" | "exempt-family-binding";
  readonly scoredBindings: readonly EffectivenessScoredFamilyBinding[];
  readonly exemptionId?: string;
}

export interface EffectivenessConservationReceipt {
  readonly id: string;
  readonly producerId: string;
  readonly executionReceiptIds: readonly string[];
}

export interface EffectivenessVenue {
  readonly id: string;
  /** The SCORED_GATES id this venue is resolved against. */
  readonly gateId: string;
  readonly modules: readonly AuditModule[];
  readonly producerClasses: readonly ProducerPopulationClass[];
  readonly command: string;
  readonly cadence: {
    readonly kind: "verify" | "workflow";
    readonly description: string;
  };
  /** Source-level proof that the named venue invokes the scored gate. */
  readonly provenance: string;
  readonly rootId: string;
  readonly callReceiptIds: readonly string[];
  readonly corpusIds: readonly string[];
  readonly coveredFamilyIds: readonly string[];
}

export interface EffectivenessExemption {
  readonly id: string;
  readonly kind: "empirical" | "structural" | "not-a-producer";
  /**
   * What the exemption says about its families, so a check can hold it against the tree (GitLab #3420):
   * `unscored` no planted example scores them; `scored-outside-gates` no registered gate does and the
   * effectiveness result does; `coverage-notice` they are notices of a detector, not detections; and
   * `not-a-producer` their producer detects nothing itself.
   */
  readonly claim: "unscored" | "scored-outside-gates" | "coverage-notice" | "not-a-producer";
  readonly applicableProducerIds: readonly string[];
  readonly applicableFamilyIds: readonly string[];
  readonly provenance: string;
  readonly owner: string;
  readonly decision: string;
  readonly reason: string;
  /** How often the score the exemption points at is produced; `none` when it points at no score. */
  readonly cadence: "none" | "verify";
  readonly falsifier: string;
}

export interface EffectivenessProducerFindingFamily extends ProducerFindingFamily {
  readonly id: string;
  readonly venueIds: readonly string[];
  readonly exemptionId?: string;
}

export interface EffectivenessProducer extends Omit<ProductionProducerBinding, "findingFamilies"> {
  readonly findingFamilies: readonly EffectivenessProducerFindingFamily[];
  readonly routeIds: readonly string[];
  readonly venueIds: readonly string[];
  readonly exemptionId?: string;
  /** Exact successful runtime receipts supplied to this inventory build; empty means not witnessed. */
  readonly executionReceiptIds: readonly string[];
  /** Exact non-success applicability observations; never count as successful execution. */
  readonly assessmentReceiptIds: readonly string[];
}

export interface EffectivenessPopulationSummary {
  readonly producers: number;
  readonly trueFindingProducers: number;
  readonly disclosureOnly: number;
  readonly typedNotAssessed: number;
  readonly conservationPlants: number;
  readonly adapters: number;
  readonly synthesizers: number;
  readonly findingFamilies: number;
  readonly disclosureFamilies: number;
  readonly notAssessedFamilies: number;
  /** Disjoint producer classes must sum to the producer total. */
  readonly denominatorConserved: boolean;
}

export interface EffectivenessDiscoveryReceipt {
  readonly mechanicalDefinitions: number;
  readonly mechanicalProducerIds: readonly string[];
  readonly localSemgrepFamilies: number;
  readonly localSemgrepFamilyIds: readonly string[];
  readonly localSemgrepRuleIds: number;
  readonly localSemgrepRules: readonly string[];
  readonly registrySemgrepPacks: number;
  readonly registrySemgrepPackIds: readonly string[];
  readonly auditRunnerBindings: number;
  readonly auditRunnerProducerIds: readonly string[];
  readonly productionRoots: readonly string[];
  readonly calls: readonly EffectivenessCallReceipt[];
  readonly consumers: readonly EffectivenessConsumerReceipt[];
  readonly routes: readonly EffectivenessRouteReceipt[];
  readonly familyCoverage: readonly EffectivenessFamilyCoverageReceipt[];
  readonly conservation: readonly EffectivenessConservationReceipt[];
  readonly unresolvedFindingDispatches: readonly string[];
  readonly producerExecutions: readonly ProducerExecutionReceipt[];
  readonly producerAssessments: readonly ProducerAssessmentReceipt[];
}

export interface EffectivenessInventory {
  readonly schema: typeof EFFECTIVENESS_INVENTORY_SCHEMA;
  readonly producers: readonly EffectivenessProducer[];
  readonly venues: readonly EffectivenessVenue[];
  readonly exemptions: readonly EffectivenessExemption[];
  readonly summary: EffectivenessPopulationSummary;
  readonly receipt: EffectivenessDiscoveryReceipt;
}

/**
 * A result row's own words for the client report (GitLab #3364), written by the producer of the row.
 * The technical fields beside them name files, commands and CI jobs and are never printed to a client.
 * The report refuses a sentence that looks like one of those (isPlainClientText,
 * src/effectiveness-report.ts) and prints a fixed sentence instead, so nothing here is rewritten.
 */
export interface PlainWords {
  /** What was looked at. */
  readonly measured: string;
  /** Where the result comes from and when it is renewed. */
  readonly source: string;
  /** What would change it. */
  readonly change: string;
  /** Why there is no score, or why one side of it is missing. */
  readonly why?: string;
  /** One per venue or substitute gate of the row, in order. */
  readonly standIns: readonly string[];
  /** One per `doesNotEstablish` entry of the row, in order. */
  readonly limits: readonly string[];
}

// A producer's own fixed sentences for want of words; the report counts the rows that print one.
export const UNNAMED_STAND_IN = "Another check stands in for a score; it is named in the machine-readable engagement document.";
export const UNRECORDED_SCHEDULE = "When it runs is recorded in the machine-readable engagement document.";
