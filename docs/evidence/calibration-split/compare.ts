// GitLab #1120 — parity.json: before.json against after.json, both produced by characterize.ts.
//
//   tools/harvey-tsx docs/evidence/calibration-split/compare.ts > docs/evidence/calibration-split/parity.json
//
// The behavioural sections (what the facade computes over the committed inputs) must be identical
// except for the intentional differences listed in manifest.json; every differing path is printed
// with both values so a reviewer reads the difference, not a verdict. The structural sections (what
// the files look like and who imports them) are expected to differ — that is the refactor — and are
// summarised side by side rather than diffed path by path.

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
type Json = Record<string, unknown>;
const load = (name: string): Json => JSON.parse(readFileSync(join(HERE, name), "utf8")) as Json;
const before = load("before.json");
const after = load("after.json");

/** Sections whose values are the behaviour under test. Everything else is structure or identity. */
const BEHAVIOUR = ["inputs", "surface.runtimeExports", "constants", "isLiveTier", "corpus", "matrix", "matching", "parity", "errors"];
const STRUCTURE = ["surface.declared", "consumers", "centrality", "modules"];

const at = (root: Json, path: string): unknown => path.split(".").reduce<unknown>((v, k) => (v as Json | undefined)?.[k], root);
const show = (v: unknown): string => {
  const s = JSON.stringify(v);
  return s === undefined ? "undefined" : s.length > 200 ? `${s.slice(0, 200)}…(${s.length} chars)` : s;
};

interface Difference {
  path: string;
  before: string;
  after: string;
}

function diff(x: unknown, y: unknown, path: string, out: Difference[]): void {
  if (x === y) return;
  const kind = (v: unknown): string => (v === null ? "null" : Array.isArray(v) ? "array" : typeof v);
  if (kind(x) !== kind(y) || (kind(x) !== "object" && kind(x) !== "array")) {
    out.push({ path, before: show(x), after: show(y) });
    return;
  }
  if (Array.isArray(x) && Array.isArray(y)) {
    if (x.length !== y.length) out.push({ path: `${path}.length`, before: String(x.length), after: String(y.length) });
    for (let i = 0; i < Math.max(x.length, y.length); i++) diff(x[i], y[i], `${path}[${i}]`, out);
    return;
  }
  const a = x as Json;
  const b = y as Json;
  for (const k of new Set([...Object.keys(a), ...Object.keys(b)])) diff(a[k], b[k], `${path}.${k}`, out);
}

const behaviour: Difference[] = [];
for (const section of BEHAVIOUR) diff(at(before, section), at(after, section), section, behaviour);

interface ModuleSummary {
  path: string;
  role: string;
  lines: number;
  bytes: number;
  exports?: number;
  functions?: number;
  totalComplexity?: number;
  maxComplexity?: number;
}
const summarise = (root: Json): { modules: ModuleSummary[]; centrality: unknown; declaredExports: number; consumerEdges: number } => ({
  modules: (root.modules as (ModuleSummary & { exports?: unknown[]; functions?: unknown[] })[])
    .filter((m) => m.role !== "data")
    .map((m) => ({ path: m.path, role: m.role, lines: m.lines, bytes: m.bytes, exports: m.exports?.length, functions: m.functions?.length, totalComplexity: m.totalComplexity, maxComplexity: m.maxComplexity })),
  centrality: root.centrality,
  declaredExports: (at(root, "surface.declared") as unknown[]).length,
  consumerEdges: (root.consumers as unknown[]).length,
});

const output = {
  schemaVersion: 1,
  before: { head: before.head, script: at(before, "tool.script.sha256") },
  after: { head: after.head, script: at(after, "tool.script.sha256") },
  sameInputs: JSON.stringify(at(before, "inputs.files")) === JSON.stringify(at(after, "inputs.files")),
  behaviour: { sections: BEHAVIOUR, differences: behaviour },
  structure: { sections: STRUCTURE, before: summarise(before), after: summarise(after) },
};
process.stdout.write(`${JSON.stringify(output, null, 2)}\n`);
