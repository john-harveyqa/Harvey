/** Readiness units are independent populations; a shared stage is not another execution. */
export const READINESS_POPULATIONS = ["workspaces", "stages", "workspaceStageEdges", "receiptOccurrences", "artifactReferences"] as const;
export type ReadinessPopulation = typeof READINESS_POPULATIONS[number];
export interface ReadinessUnit { id: string; sha256: string }
export type ReadinessPopulations = Record<ReadinessPopulation, ReadinessUnit[]>;

/** A withheld unit must remain identifiable and carry its client-visible explanation. */
export interface ReadinessDisposition extends ReadinessUnit {
  population: ReadinessPopulation;
  disposition: "withheld";
  reasonCode: string;
  reason: string;
  provenance: string[];
  falsifier: string;
}

export interface ReadinessConservationLedger {
  schemaVersion: 1;
  kind: "harvey-readiness-conservation";
  ok: boolean;
  populations: Record<ReadinessPopulation, { produced: number; delivered: number; accountedFor: number }>;
  dispositions: ReadinessDisposition[];
  errors: string[];
}

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
function text(value: unknown): value is string { return typeof value === "string" && value.trim() !== "" && !value.includes("\0"); }
function unit(value: unknown): value is ReadinessUnit {
  return record(value) && text(value.id) && typeof value.sha256 === "string" && /^[a-f0-9]{64}$/.test(value.sha256);
}
function population(input: ReadinessPopulations, name: ReadinessPopulation, side: string, errors: string[]): Map<string, string> {
  const units = record(input) ? input[name] : undefined;
  if (!Array.isArray(units)) { errors.push(`${side}.${name}: missing population`); return new Map(); }
  const indexed = new Map<string, string>();
  for (const candidate of units) {
    if (!unit(candidate) || Object.keys(candidate).some((key) => !["id", "sha256"].includes(key))) { errors.push(`${side}.${name}: invalid unit`); continue; }
    if (indexed.has(candidate.id)) errors.push(`${side}.${name}: duplicate ${candidate.id}`);
    indexed.set(candidate.id, candidate.sha256);
  }
  return indexed;
}

/** Compare exact identities and content, not only totals; loss, gain and replacement all fail. */
export function readinessConservationLedger(produced: ReadinessPopulations, delivered: ReadinessPopulations, declared: readonly ReadinessDisposition[] = []): ReadinessConservationLedger {
  const errors: string[] = [];
  for (const [side, input] of [["produced", produced], ["delivered", delivered]] as const) {
    if (!record(input) || Object.keys(input).some((key) => !(READINESS_POPULATIONS as readonly string[]).includes(key))) errors.push(`${side}: invalid population fields`);
  }
  const dispositions: ReadinessDisposition[] = [];
  if (!Array.isArray(declared)) errors.push("dispositions: expected an array");
  else for (const candidate of declared as readonly ReadinessDisposition[]) {
    if (!unit(candidate) || !READINESS_POPULATIONS.includes(candidate.population) || candidate.disposition !== "withheld"
      || ![candidate.reasonCode, candidate.reason, candidate.falsifier].every(text)
      || !Array.isArray(candidate.provenance) || !candidate.provenance.length || !candidate.provenance.every(text)
      || Object.keys(candidate).some((key) => !["id", "sha256", "population", "disposition", "reasonCode", "reason", "provenance", "falsifier"].includes(key))) {
      errors.push("dispositions: invalid or unexplained withheld unit");
    } else dispositions.push(structuredClone(candidate));
  }
  const populations = {} as ReadinessConservationLedger["populations"];
  for (const name of READINESS_POPULATIONS) {
    const before = population(produced, name, "produced", errors);
    const after = population(delivered, name, "delivered", errors);
    const withheld = new Map<string, string>();
    for (const disposition of dispositions.filter((row) => row.population === name)) {
      if (withheld.has(disposition.id)) errors.push(`${name}: duplicate disposition for ${disposition.id}`);
      withheld.set(disposition.id, disposition.sha256);
    }
    for (const [id, sha256] of before) {
      if (after.has(id) && withheld.has(id)) errors.push(`${name}: multiply accounted for ${id}`);
      if (!after.has(id) && !withheld.has(id)) errors.push(`${name}: missing ${id}`);
      if (after.has(id) && after.get(id) !== sha256) errors.push(`${name}: changed delivered content ${id}`);
      if (withheld.has(id) && withheld.get(id) !== sha256) errors.push(`${name}: changed withheld content ${id}`);
    }
    for (const id of after.keys()) if (!before.has(id)) errors.push(`${name}: invented ${id}`);
    for (const id of withheld.keys()) if (!before.has(id)) errors.push(`${name}: unproduced disposition ${id}`);
    populations[name] = { produced: before.size, delivered: after.size, accountedFor: withheld.size };
  }
  return { schemaVersion: 1, kind: "harvey-readiness-conservation", ok: errors.length === 0, populations, dispositions, errors };
}
