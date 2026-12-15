// GitLab #2986: every finding kind Harvey can produce, per module, read from the same sources `pnpm detector-census` reads
// (src/cli/detector-census.ts keeps the owning-file map; this file copies that map and sample-app-key.test.ts fails when
// the two disagree), so the sample app's answer key is held to the code's own registries and not to a list kept by hand.
import { join } from "node:path";
import { isDirectorySafe, readEntriesSafe, readRegularFileText } from "./fs-walk.js";
import { operatorMechanicalScopeRows } from "./scan/mechanical-engine-registry.js";

export const KIND_MODULES = ["M1", "M2", "M3", "M4", "M5", "M6", "M7", "M8", "M9", "M10"] as const;
export type KindModule = (typeof KIND_MODULES)[number];

/** A file or directory (repository-relative) and the module that owns the kinds it defines. */
export const KIND_OWNERS: Readonly<Record<string, KindModule>> = {
  "src/scan/supabase-config.ts": "M1",
  "src/scan/supabase-advisors.ts": "M1",
  "src/scan/supabase-splinter.ts": "M1",
  "src/scan/supabase.ts": "M1",
  "src/scan/ext-coverage.ts": "M1",
  "src/scan/git-history-secret-gate.ts": "M1",
  "src/pentest": "M2",
  "src/hotspot-scan.ts": "M3",
  "src/quality-scan.ts": "M4",
  "src/detectors/slop.ts": "M5",
  "src/detectors/perf-code.ts": "M7",
  "src/detectors/bundle-stats.ts": "M7",
  "src/detectors/asset-weight.ts": "M7",
  "src/detectors/hook-deps.ts": "M7",
  "src/scan/prisma-schema-perf.ts": "M7",
  "src/scan/prisma-app-perf.ts": "M7",
  "src/detectors/test-intent.ts": "M8",
  "src/detectors/vitest-intent.ts": "M8",
  "src/detectors/app-router.ts": "M9",
  "src/detectors/boundary-model.ts": "M9",
  "src/detectors/remix-adapter.ts": "M9",
  "src/detectors/tanstack-adapter.ts": "M9",
  "src/pii-protection-review.ts": "M10",
};

function walk(dir: string, out: string[] = []): string[] {
  for (const { path, isDirectory } of readEntriesSafe(dir).entries) {
    if (isDirectory) walk(path, out);
    else out.push(path);
  }
  return out;
}

/**
 * Each module's kinds, as `semgrep:<rule id>`, `tax:<taxonomy>` and `pii:<label>` strings: the Semgrep rule ids, the
 * taxonomies the mechanical registry declares and the ones the owning files write, and the M10 classifier rows.
 */
export function registryKinds(root: string): ReadonlyMap<KindModule, ReadonlySet<string>> {
  const kinds = new Map<KindModule, Set<string>>(KIND_MODULES.map((m) => [m, new Set<string>()]));
  for (const row of operatorMechanicalScopeRows()) for (const taxonomy of row.taxonomies) kinds.get(row.module as KindModule)?.add(`tax:${taxonomy}`);
  for (const file of walk(join(root, "src/scan/rules/semgrep")).filter((p) => p.endsWith(".yml"))) {
    for (const m of readRegularFileText(file).matchAll(/^\s*-?\s*id:\s*(harvey-[a-z0-9-]+)/gm)) if (m[1]) kinds.get("M1")!.add(`semgrep:${m[1]}`);
  }
  for (const [rel, owner] of Object.entries(KIND_OWNERS)) {
    const abs = join(root, rel);
    const files = isDirectorySafe(abs) ? walk(abs).filter((p) => p.endsWith(".ts") && !p.endsWith(".test.ts")) : [abs];
    for (const file of files) {
      for (const m of readRegularFileText(file).matchAll(/taxonomy:\s*[`"']([^`"']+)/g)) {
        if (!m[1]) continue;
        const taxonomy = m[1].trim();
        const prefixed = /^(M\d+)\b/.exec(taxonomy)?.[1] as KindModule | undefined;
        kinds.get(prefixed !== undefined && kinds.has(prefixed) ? prefixed : owner)!.add(`tax:${taxonomy}`);
      }
    }
  }
  for (const m of readRegularFileText(join(root, "tools/pii-classify.mjs")).matchAll(/^\s*\[\/.*\/[a-z]*,\s*"([A-Z_]+)",\s*"[A-Z_]+"/gm)) if (m[1]) kinds.get("M10")!.add(`pii:${m[1]}`);
  return kinds;
}

/** Each Semgrep rule that declares a `harveyTaxonomy` in its metadata, by rule id: its findings carry that label, not the rule id. */
export function semgrepTaxonomyById(root: string): ReadonlyMap<string, string> {
  const out = new Map<string, string>();
  for (const file of walk(join(root, "src/scan/rules/semgrep")).filter((p) => p.endsWith(".yml"))) {
    for (const block of readRegularFileText(file).split(/^\s*-\s+id:\s*/m).slice(1)) {
      const id = /^(harvey-[a-z0-9-]+)/.exec(block)?.[1];
      const label = /^\s*harveyTaxonomy:\s*"([^"]+)"/m.exec(block)?.[1];
      if (id && label) out.set(id, label);
    }
  }
  return out;
}

/** One finding as `run-audit --findings-out` writes it: the fields the key reads. */
export interface KeyFinding {
  taxonomy?: string;
  title?: string;
  location?: string;
}

/** A registry kind written `<module>|<kind>`, for example `M1|semgrep:harvey-redos`. */
export type KindId = `${KindModule}|${string}`;

export interface KeyConfig {
  /** Kinds a source-tier run cannot produce because the evidence is a live stack, a paid tier or a connected catalog. */
  liveOrPaid: { match: string[]; reason: string }[];
  /** Kinds the app plants where a faithful instance exists and the source-tier run does not report it. */
  plantedNotProduced: { kind: string; where: string; reason: string }[];
  /** Kinds this app does not plant, by family. */
  notPlanted: { match: string[]; reason: string }[];
}

export interface ProducedKinds {
  measuredOn: string;
  rows: { kind: string; locations: string[] }[];
}

export type KeyTable = "produced" | "live-or-paid" | "planted-not-produced" | "not-planted" | "unkeyed";

export interface KeyRow {
  module: KindModule;
  kind: string;
  table: KeyTable;
  where: string[];
  reason: string;
}

const normalise = (s: string): string => s.replace(/^M\d+ — /, "").toLowerCase();

/** True when a finding with this taxonomy is an instance of the registry kind. */
function findingIsKind(finding: KeyFinding, kind: string, labels: ReadonlyMap<string, string>): boolean {
  const taxonomy = finding.taxonomy ?? finding.title ?? "";
  if (kind.startsWith("semgrep:")) {
    const rule = kind.slice("semgrep:".length);
    return taxonomy === `src.scan.rules.semgrep.${rule}` || (labels.has(rule) && taxonomy === labels.get(rule));
  }
  if (kind.startsWith("pii:")) return taxonomy.startsWith("M10") && new RegExp(`[(, ]${kind.slice("pii:".length)}[,)]`).test(finding.title ?? "");
  if (!kind.startsWith("tax:")) return false;
  const want = normalise(kind.slice("tax:".length));
  const have = normalise(taxonomy);
  if (/\$\{[^}]*\}|\*/.test(want)) {
    const pattern = want.split(/\$\{[^}]*\}|\*/).map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join(".+");
    return new RegExp(`^${pattern}`).test(have);
  }
  return have === want || have.startsWith(want) || want.startsWith(have);
}

function cleanLocation(location: string | undefined): string {
  return (location ?? "").replace(/^\[source\] /, "").replace(/^targets\/sample-app\//, "").replace(/\s*↔.*$/, "").trim();
}

/** The registry kinds a run produced, each with the sorted distinct locations of its findings. */
export function producedFromFindings(registry: ReadonlyMap<KindModule, ReadonlySet<string>>, findings: readonly KeyFinding[], measuredOn: string, labels: ReadonlyMap<string, string>): ProducedKinds {
  const rows: ProducedKinds["rows"] = [];
  for (const module of KIND_MODULES) {
    for (const kind of [...(registry.get(module) ?? [])].sort()) {
      const hits = findings.filter((f) => findingIsKind(f, kind, labels));
      if (hits.length === 0) continue;
      rows.push({ kind: `${module}|${kind}`, locations: [...new Set(hits.map((f) => cleanLocation(f.location)).filter(Boolean))].sort() });
    }
  }
  return { measuredOn, rows };
}

const patternMatches = (pattern: string, id: string): boolean => (pattern.endsWith("*") ? id.startsWith(pattern.slice(0, -1)) : id === pattern);

/** Puts every registry kind in exactly one table. A kind in none is `unkeyed`, which the key's check refuses. */
export function classifyKinds(registry: ReadonlyMap<KindModule, ReadonlySet<string>>, produced: ProducedKinds, config: KeyConfig): KeyRow[] {
  const byKind = new Map(produced.rows.map((r) => [r.kind, r.locations]));
  const rows: KeyRow[] = [];
  for (const module of KIND_MODULES) {
    for (const kind of [...(registry.get(module) ?? [])].sort()) {
      const id = `${module}|${kind}`;
      const planted = config.plantedNotProduced.find((p) => p.kind === id);
      const live = config.liveOrPaid.find((p) => p.match.some((m) => patternMatches(m, id)));
      const absent = config.notPlanted.find((p) => p.match.some((m) => patternMatches(m, id)));
      if (byKind.has(id)) rows.push({ module, kind, table: "produced", where: byKind.get(id) ?? [], reason: "" });
      else if (planted) rows.push({ module, kind, table: "planted-not-produced", where: [planted.where], reason: planted.reason });
      else if (live) rows.push({ module, kind, table: "live-or-paid", where: [], reason: live.reason });
      else if (absent) rows.push({ module, kind, table: "not-planted", where: [], reason: absent.reason });
      else rows.push({ module, kind, table: "unkeyed", where: [], reason: "" });
    }
  }
  return rows;
}

const cell = (s: string): string => s.replace(/\|/g, "/");

/** The generated half of ANSWER-KEY.md: four tables, rendered only from `rows`. */
export function renderKeyTables(rows: readonly KeyRow[], measuredOn: string): string {
  const lines: string[] = [];
  const of = (table: KeyTable) => rows.filter((r) => r.table === table);
  lines.push(`Generated by \`tools/harvey-tsx src/cli/sample-app-key.ts\` from a source-tier run measured on ${measuredOn} and from the registries; do not edit by hand.`, "");
  lines.push("### Produced by a source-tier run", "", "| Module | Kind | Where |", "|---|---|---|");
  for (const r of of("produced")) {
    const shown = r.where.slice(0, 4).map((w) => `\`${w}\``).join(", ");
    lines.push(`| ${r.module} | ${cell(r.kind)} | ${shown}${r.where.length > 4 ? ` (+${r.where.length - 4} more)` : ""} |`);
  }
  lines.push("", "### Needs a live stack, a paid tier or a connected catalog", "", "| Module | Kinds | Why a source-tier run does not report them |", "|---|---|---|");
  const group = (table: KeyTable) => {
    const groups = new Map<string, KeyRow[]>();
    for (const r of of(table)) groups.set(`${r.module}\u0000${r.reason}`, [...(groups.get(`${r.module}\u0000${r.reason}`) ?? []), r]);
    return [...groups.values()];
  };
  for (const g of group("live-or-paid")) lines.push(`| ${g[0]!.module} | ${g.map((r) => cell(r.kind)).join("; ")} | ${cell(g[0]!.reason)} |`);
  lines.push("", "### Planted, not produced by a source-tier run", "", "| Module | Kind | Where | Why it is not reported |", "|---|---|---|---|");
  for (const r of of("planted-not-produced")) lines.push(`| ${r.module} | ${cell(r.kind)} | ${r.where.map((w) => `\`${w}\``).join(", ")} | ${cell(r.reason)} |`);
  lines.push("", "### Not planted, by family", "", "| Module | Kinds | Why this app does not plant them |", "|---|---|---|");
  for (const g of group("not-planted")) lines.push(`| ${g[0]!.module} | ${g.map((r) => cell(r.kind)).join("; ")} | ${cell(g[0]!.reason)} |`);
  const unkeyed = of("unkeyed");
  if (unkeyed.length > 0) lines.push("", "### Unkeyed", "", ...unkeyed.map((r) => `- ${r.module} ${r.kind}`));
  return lines.join("\n");
}

export const KEY_BEGIN = "<!-- BEGIN GENERATED KEY TABLES -->";
export const KEY_END = "<!-- END GENERATED KEY TABLES -->";

/** `file:line` references in a document: a path with a known extension, a colon and a line number. */
export function fileLineReferences(text: string): { file: string; line: number }[] {
  return [...text.matchAll(/([A-Za-z0-9_./[\]()@-]+\.(?:ts|tsx|js|jsx|mjs|sql|toml|json|yml|yaml|md)):(\d+)/g)].map((m) => ({ file: m[1]!, line: Number(m[2]) }));
}
