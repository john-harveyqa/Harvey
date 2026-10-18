// A committed, durable record of what each issue sweep decided.
//
// #1428. The 2026-10 sweep's ledger lived at `.git/issue-sweep-ledger.json`, which is not carried
// by a clone and is not protected by anything. It was deleted. MEASURED 2026-10-18, the only
// complete copy of 25 batches, 74 closures and 9 instruction updates survived as an incidental
// side effect of the operator's raw-output capture rule — a tee written for drill-down evidence
// turned out to be the sole backup of the operator's own rulings.
//
// The live ledger now sits at the repository root by operator ruling, gitignored. That is a better
// home than `.git/`, but it is still one deletable file, so this digest exists so the DECISIONS do
// not depend on it surviving at all.
//
// WHAT THIS KEEPS, AND WHAT IT DELIBERATELY DOES NOT. The full ledger is large (the 2026-10 one is
// 67 KB; its GitHub-era predecessor is 9.4 MB) and most of its bulk is dispatch mechanics with no
// value after the sweep ends. The durable part is the part a human decided: the approval text, what
// was closed, what was filed, and the instruction_updates — proposals an executor raised against
// the instruction files. Those are committed here. The full bodies are kept outside the repo in the
// issue archive; `sweeps/README.md` names the location.
//
// The digest records the source file's sha256 so a reader can tell which ledger produced it, and
// so re-deriving it from an archived body is a byte comparison rather than a judgement call.

import { createHash } from "node:crypto";

/** One executor-raised proposal against an instruction file, as the ledger stores it. */
export interface InstructionUpdate {
  file: string;
  section?: string;
  current_text?: string;
  proposed_change?: string;
  reason?: string;
  invalidated?: unknown;
}

export interface SweepDigest {
  schema: 1;
  /** Where the digest came from, so a reader can go back to the full body. */
  source: { file: string; sha256: string; bytes: number };
  generatedAt: string;
  phase: string;
  round: number | null;
  /** The operator's approval exactly as the ledger recorded it. Never paraphrased. */
  approval: unknown;
  counts: { closed: number; filed: number; batches: number; instructionUpdates: number };
  closed: number[];
  filed: number[];
  instructionUpdates: InstructionUpdate[];
}

export function sha256(buf: string | Buffer): string {
  return createHash("sha256").update(buf).digest("hex");
}

const asIssueNumbers = (v: unknown, field: string): number[] => {
  if (v === undefined || v === null) return [];
  if (!Array.isArray(v)) throw new Error(`${field} is ${typeof v}, expected an array of issue numbers`);
  return v
    .map((x) => (typeof x === "number" ? x : Number(typeof x === "object" && x !== null ? (x as { iid?: unknown }).iid : x)))
    .filter((n) => Number.isFinite(n))
    .sort((a, b) => a - b);
};

/**
 * Reduce a sweep ledger to the part worth committing.
 *
 * Throws rather than emitting a hollow digest: a sweep record that silently records zero closures
 * is worse than no record, because it reads as evidence that nothing happened.
 */
export function buildDigest(raw: string, sourceFile: string, now: string): SweepDigest {
  const ledger = JSON.parse(raw) as Record<string, unknown>;

  const phase = typeof ledger.phase === "string" ? ledger.phase : "";
  if (!phase) throw new Error(`${sourceFile} has no "phase" — it does not look like a sweep ledger`);

  const closed = asIssueNumbers(ledger.closed_this_sweep, "closed_this_sweep");
  const filed = asIssueNumbers(ledger.filed_this_sweep, "filed_this_sweep");
  const batches = Array.isArray(ledger.batches) ? ledger.batches.length : 0;
  const instructionUpdates = Array.isArray(ledger.instruction_updates) ? (ledger.instruction_updates as InstructionUpdate[]) : [];

  if (closed.length === 0 && filed.length === 0 && instructionUpdates.length === 0) {
    throw new Error(
      `${sourceFile} yields an empty digest — 0 closed, 0 filed, 0 instruction updates. ` +
        `Either this is the wrong file, or it is a ledger whose schema this does not read. ` +
        `Committing it would record that the sweep decided nothing.`,
    );
  }

  return {
    schema: 1,
    source: { file: sourceFile, sha256: sha256(raw), bytes: Buffer.byteLength(raw) },
    generatedAt: now,
    phase,
    round: typeof ledger.round === "number" ? ledger.round : null,
    approval: ledger.approval ?? null,
    counts: { closed: closed.length, filed: filed.length, batches, instructionUpdates: instructionUpdates.length },
    closed,
    filed,
    instructionUpdates,
  };
}

/** Stable serialisation, so re-deriving an unchanged digest produces an identical file. */
export function serialise(d: SweepDigest): string {
  return `${JSON.stringify(d, null, 2)}\n`;
}
