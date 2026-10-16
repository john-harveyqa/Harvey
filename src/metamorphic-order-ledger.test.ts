// #1155 (first slice) — metamorphic order controls for the conservation ledgers and the assembler's
// dedupe. The example tests beside each function prove one arrangement; these prove the answer does
// not depend on the arrangement. Equality is over identities and reasons, never counts alone: the
// defect this suite found (minimized below) kept every total fixed and moved WHICH finding was
// reported lost.

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { dedupeFindings } from "./audit-report.js";
import type { AuditModule } from "./audit-coverage.js";
import { baselineLedger, conservationLedger, type DeclaredDrop } from "./conservation-ledger.js";
import type { Finding } from "./findings.js";
import { contentIdentity } from "../report-template/dispositions.mjs";

/**
 * Every sequence these assertions permute, with the reason its order carries no meaning. A sequence
 * whose order IS contractual does not belong here; it gets an exact-order assertion instead.
 */
const ORDER_SEMANTICS = {
  "conservationLedger.produced": "non-semantic: runAudit concatenates probe outputs in registry order; the equation is over a multiset",
  "conservationLedger.delivered": "non-semantic: the assembled document is re-ranked downstream; matching is by content and producer",
  "conservationLedger.declared": "non-semantic: each drop is credited against the one finding it names",
  "conservationLedger.byModule[*]": "non-semantic: attribution is a set of modules per id",
  "baselineLedger.before": "non-semantic: applyBaseline tags a set",
  "baselineLedger.after": "non-semantic: applyBaseline tags a set",
  "dedupeFindings.input": "non-semantic for membership; the output keeps first-seen order, which is asserted only as a multiset here",
} as const;

const SEEDS = [1155, 20261016, 7] as const;

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** Identity, reverse, every rotation, then seeded Fisher-Yates shuffles — deterministic per seed. */
function seededDomainPermutations<T>(items: readonly T[], seed: number, shuffles = 12): T[][] {
  const out: T[][] = [[...items], [...items].reverse()];
  for (let r = 1; r < items.length; r++) out.push([...items.slice(r), ...items.slice(0, r)]);
  const random = mulberry32(seed);
  for (let s = 0; s < shuffles; s++) {
    const copy = [...items];
    for (let i = copy.length - 1; i > 0; i--) {
      const j = Math.floor(random() * (i + 1));
      [copy[i], copy[j]] = [copy[j]!, copy[i]!];
    }
    out.push(copy);
  }
  return out;
}

const finding = (id: string, over: Partial<Finding> = {}): Finding => ({
  id, title: "t", severity: "Medium", confidence: "Confirmed", category: "c", taxonomy: "M9 — x",
  location: "app/page.tsx:1", status: "Open", evidence: "e", impact: "i", fix: "f", value: 3, ease: 3, safety: 3,
  ...over,
});
const captured = (id: string, producerId: string, over: Partial<Finding> = {}): Finding => {
  const f = finding(id, over);
  const contentKey = contentIdentity(f);
  return { ...f, origin: { contentKey, occurrenceKey: `${contentKey}:1`, producerId } };
};

// One population carrying every column of the equation plus each failure the ledger must name.
const dup = finding("DUP", { location: "a.ts:2" });
const p1 = captured("P1", "producer-1", { location: "shared.ts:9" });
const p2 = captured("P2", "producer-2", { location: "shared.ts:9" });
const c1 = finding("C", { location: "c.ts:1" });
const c2 = finding("C", { location: "c.ts:2" });
const PRODUCED: Finding[] = [finding("A"), dup, { ...dup }, p1, p2, finding("S", { location: "s.ts:1" }), c1, c2, finding("N", { location: "n.ts:1" }), finding("L", { location: "l.ts:1" })];
const DELIVERED: Finding[] = [finding("A"), dup, p2, c1, finding("M10-ESCALATION-00", { location: "n/a" }), finding("G", { location: "g.ts:1" })];
const DECLARED: DeclaredDrop[] = [
  { id: "S", disposition: "suppressed", reason: "operator suppression", by: "test" },
  { id: "C", contentKey: contentIdentity(c2), disposition: "capped", reason: "per-shape cap", by: "test" },
  { id: "N", disposition: "not-applicable", reason: "architecture", by: "test" },
  { id: "A", disposition: "suppressed", reason: "claims a drop of a finding that still ships", by: "test" },
];
const BY_MODULE: Partial<Record<AuditModule, Finding[]>> = { M1: [finding("A"), p1, p2], M4: [dup], M5: [{ ...dup }, c1, c2], M9: [finding("S", { location: "s.ts:1" }), finding("N", { location: "n.ts:1" }), finding("L", { location: "l.ts:1" })] };

const sortedJson = (values: unknown[]): string[] => values.map((v) => JSON.stringify(v)).sort();

/** Totals AND the identity/reason of every non-delivered row, gain and misdeclaration. */
function normalizedLedger(ledger: ReturnType<typeof conservationLedger>) {
  const { rows, undeclaredGains, misdeclaredDispositions, ...totals } = ledger;
  return {
    totals,
    rows: sortedJson(rows.map((row) => ({ ...row, modules: [...row.modules].sort() }))),
    undeclaredGains: [...undeclaredGains].sort(),
    misdeclaredDispositions: [...misdeclaredDispositions].sort(),
  };
}

function assertLedgerIdentityAndReasonInvariant(seed: number) {
  const reference = normalizedLedger(conservationLedger(PRODUCED, DELIVERED, BY_MODULE, DECLARED));
  const producedOrders = seededDomainPermutations(PRODUCED, seed);
  const deliveredOrders = seededDomainPermutations(DELIVERED, seed + 1);
  const declaredOrders = seededDomainPermutations(DECLARED, seed + 2);
  const cases = Math.max(producedOrders.length, deliveredOrders.length, declaredOrders.length);
  for (let n = 0; n < cases; n++) {
    const byModule = Object.fromEntries(Object.entries(BY_MODULE).map(([module, rows], i) => [module, seededDomainPermutations(rows, seed + 3 + i)[n % (rows.length + 13)]!]));
    const actual = normalizedLedger(conservationLedger(producedOrders[n % producedOrders.length]!, deliveredOrders[n % deliveredOrders.length]!, byModule, declaredOrders[n % declaredOrders.length]!));
    expect(actual, `seed ${seed}, permutation ${n}`).toEqual(reference);
  }
  return reference;
}

describe("metamorphic order controls (#1155)", () => {
  it("inventories every permuted sequence as non-semantic before asserting invariance", () => {
    expect(Object.keys(ORDER_SEMANTICS).sort()).toEqual([
      "baselineLedger.after", "baselineLedger.before", "conservationLedger.byModule[*]", "conservationLedger.declared",
      "conservationLedger.delivered", "conservationLedger.produced", "dedupeFindings.input",
    ]);
    for (const reason of Object.values(ORDER_SEMANTICS)) expect(reason).toMatch(/^non-semantic/);
  });

  it("the generator is deterministic per seed and yields distinct orders, not one order repeated", () => {
    const items = [1, 2, 3, 4, 5, 6];
    for (const seed of SEEDS) {
      const orders = seededDomainPermutations(items, seed).map((order) => order.join());
      expect(seededDomainPermutations(items, seed).map((order) => order.join())).toEqual(orders);
      expect(orders.slice(0, 2)).toEqual(["1,2,3,4,5,6", "6,5,4,3,2,1"]);
      expect(new Set(orders).size).toBeGreaterThanOrEqual(items.length + 4);
    }
    expect(seededDomainPermutations(items, SEEDS[0]).join("|")).not.toBe(seededDomainPermutations(items, SEEDS[1]).join("|"));
  });

  it.each(SEEDS)("conservation ledger: identities, reasons and arithmetic are invariant under permutation (seed %i)", (seed) => {
    const reference = assertLedgerIdentityAndReasonInvariant(seed);
    // The reference itself carries every column, so invariance is not being proved over zeros.
    expect(reference.totals).toMatchObject({ produced: 10, delivered: 6, deliveredFromProduced: 4, deduped: 1, suppressed: 1, capped: 1, notApplicable: 1, unaccounted: 2, synthesized: 2, ok: false });
    expect(reference.totals.produced).toBe(reference.totals.deliveredFromProduced + reference.totals.deduped + reference.totals.suppressed + reference.totals.capped + reference.totals.notApplicable + reference.totals.unaccounted);
    expect(reference.undeclaredGains).toEqual(["G"]);
    expect(reference.misdeclaredDispositions).toEqual(["A"]);
    expect(reference.rows.map((row) => JSON.parse(row) as { id: string; disposition: string }).map(({ id, disposition }) => `${id}:${disposition}`).sort())
      .toEqual(["C:capped", "DUP:deduped", "L:unaccounted", "N:not-applicable", "P1:unaccounted", "S:suppressed"]);
  });

  it.each(SEEDS)("baseline ledger: removed and gained identities are invariant under permutation (seed %i)", (seed) => {
    const before = PRODUCED;
    const after = DELIVERED;
    const reference = baselineLedger(before, after);
    for (const [n, order] of seededDomainPermutations(before, seed).entries()) {
      const other = seededDomainPermutations(after, seed + 1);
      const actual = baselineLedger(order, other[n % other.length]!);
      expect({ ...actual, removed: sortedJson(actual.removed), gained: [...actual.gained].sort() }, `seed ${seed}, permutation ${n}`)
        .toEqual({ ...reference, removed: sortedJson(reference.removed), gained: [...reference.gained].sort() });
    }
    expect(reference.removed.map((row) => row.id).sort()).toEqual(["C", "DUP", "L", "N", "P1", "S"]);
  });

  it.each(SEEDS)("dedupeFindings keeps the same multiset under permutation, and its duplicate policy does not depend on order (seed %i)", (seed) => {
    const reference = sortedJson(dedupeFindings(PRODUCED));
    for (const order of seededDomainPermutations(PRODUCED, seed)) expect(sortedJson(dedupeFindings(order))).toEqual(reference);
    // Byte-identical repeats collapse; a same-id row with different content is kept for validateFindings to reject.
    expect(reference.filter((row) => (JSON.parse(row) as Finding).id === "DUP")).toHaveLength(1);
    expect(reference.filter((row) => (JSON.parse(row) as Finding).id === "C")).toHaveLength(2);
  });

  // The minimum the order controls found, persisted with its replay command. Before the two-pass
  // matcher, listing P1 first let it claim P2's delivered row through the content-only fallback, so
  // the ledger reported the DELIVERED finding (P2) as lost; listing P2 first reported P1. Same totals.
  it("replays the persisted minimized counterexample in both encounter orders", () => {
    const fixture = JSON.parse(readFileSync(new URL("./__fixtures__/metamorphic/order-path-ledger/ledger-fallback-claims-exact-capture.json", import.meta.url), "utf8")) as {
      produced: Finding[]; delivered: Finding[]; expected: { unaccounted: string[]; removed: string[] };
    };
    for (const produced of [fixture.produced, [...fixture.produced].reverse()]) {
      expect(conservationLedger(produced, fixture.delivered).rows.filter((row) => row.disposition === "unaccounted").map((row) => row.id)).toEqual(fixture.expected.unaccounted);
      expect(baselineLedger(produced, fixture.delivered).removed.map((row) => row.id)).toEqual(fixture.expected.removed);
    }
  });
});
