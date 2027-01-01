// GitLab #2986: every finding kind Harvey can produce, per module, read from the same sources `pnpm detector-census` reads
// (src/cli/detector-census.ts keeps the owning-file map; this file copies that map and sample-app-key.test.ts fails when
// the two disagree), so the sample app's answer key is held to the code's own registries and not to a list kept by hand.
import { existsSync } from "node:fs";
import { join } from "node:path";
import { isDirectorySafe, readEntriesSafe, readNamesSafe, readRegularFileText } from "./fs-walk.js";
import { RECORDED_ADVISOR_EVIDENCE } from "./perf-scan.js";
import { operatorMechanicalScopeRows } from "./scan/mechanical-engine-registry.js";

const KIND_MODULES = ["M1", "M2", "M3", "M4", "M5", "M6", "M7", "M8", "M9", "M10"] as const;
type KindModule = (typeof KIND_MODULES)[number];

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

// GitLab #4274: these patterns read Harvey's own rule files, and each leading run of white space stays on its line
// (`[^\S\n\r\u2028\u2029]`). A `\s*` there crossed the blank lines, so a long run was rescanned from every line in it.

/** The `harvey-*` rule ids a Semgrep rule file declares, in file order. */
export function semgrepRuleIds(text: string): string[] {
  return [...text.matchAll(/^[^\S\n\r\u2028\u2029]*(?:-\s*)?id:\s*(harvey-[a-z0-9-]+)/gm)].map((m) => m[1]!);
}

/** The labels of the M10 classifier rows in `tools/pii-classify.mjs`: `[/regex/flags, "LABEL", "CATEGORY"`. */
export function piiClassifierLabels(text: string): string[] {
  return [...text.matchAll(/^[^\S\n\r\u2028\u2029]*\[\/.*\/[a-z]*,\s*"([A-Z_]+)",\s*"[A-Z_]+"/gm)].map((m) => m[1]!);
}

/**
 * Each module's kinds, as `semgrep:<rule id>`, `tax:<taxonomy>` and `pii:<label>` strings: the Semgrep rule ids, the
 * taxonomies the mechanical registry declares and the ones the owning files write, and the M10 classifier rows.
 */
export function registryKinds(root: string): ReadonlyMap<KindModule, ReadonlySet<string>> {
  const kinds = new Map<KindModule, Set<string>>(KIND_MODULES.map((m) => [m, new Set<string>()]));
  // The key's produced kinds are measured from a run (answer-key.produced.json), and the committed measurement was
  // taken while M1 owned the workflow producer that M11 owns since GitLab #3499. Its kinds stay keyed under M1 here, as
  // measured, until the key is measured again with the sample's capture (GitLab #3504); KIND_MODULES gains M11 then.
  const keyModule = (module: string): KindModule => (module === "M11" ? "M1" : module as KindModule);
  for (const row of operatorMechanicalScopeRows()) for (const taxonomy of row.taxonomies) kinds.get(keyModule(row.module))?.add(`tax:${taxonomy}`);
  for (const file of walk(join(root, "src/scan/rules/semgrep")).filter((p) => p.endsWith(".yml"))) {
    for (const id of semgrepRuleIds(readRegularFileText(file))) kinds.get("M1")!.add(`semgrep:${id}`);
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
  for (const label of piiClassifierLabels(readRegularFileText(join(root, "tools/pii-classify.mjs")))) kinds.get("M10")!.add(`pii:${label}`);
  return kinds;
}

/** Each Semgrep rule that declares a `harveyTaxonomy` in its metadata, by rule id: its findings carry that label, not the rule id. */
export function semgrepTaxonomyById(root: string): ReadonlyMap<string, string> {
  const out = new Map<string, string>();
  for (const file of walk(join(root, "src/scan/rules/semgrep")).filter((p) => p.endsWith(".yml"))) {
    for (const block of readRegularFileText(file).split(/^[^\S\n\r\u2028\u2029]*-\s+id:\s*/m).slice(1)) {
      const id = /^(harvey-[a-z0-9-]+)/.exec(block)?.[1];
      const label = /^[^\S\n\r\u2028\u2029]*harveyTaxonomy:\s*"([^"]+)"/m.exec(block)?.[1];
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
  evidence?: string;
}

export interface KeyConfig {
  /** Kinds whose evidence is a live stack, a paid tier or a connected catalog, which a source-tier run does not have. */
  liveOrPaid: { match: string[]; reason: string }[];
  /** Kinds the app plants where a faithful instance exists and the source-tier run does not report it. */
  plantedNotProduced: { kind: string; where: string; reason: string }[];
  /** Kinds this app does not plant, by family. */
  notPlanted: { match: string[]; reason: string }[];
  /** Finding labels the registries do not enumerate (stock Semgrep rules, per-run detector rows), each family with its reason. */
  unregistered: { match: string[]; reason: string }[];
}

export interface ProducedKinds {
  measuredOn: string;
  rows: { kind: string; locations: string[] }[];
  /** Registry kinds a finding matched exactly but only at places that are no place of the app (a repository-wide row, a disclosure). */
  unlocated: { kind: string; locations: string[] }[];
  /** Taxonomy labels of findings no registry kind accounts for, with how many findings carried each. */
  /** `recorded` counts the findings of the label made from a recorded advisor input, read off each finding's own evidence; absent when none was. */
  unmatched: { taxonomy: string; count: number; recorded?: number }[];
}

export type KeyTable = "produced" | "repository-level" | "live-or-paid" | "planted-not-produced" | "not-planted" | "unkeyed";

interface KeyRow {
  module: KindModule;
  kind: string;
  table: KeyTable;
  where: string[];
  reason: string;
}

const normalise = (s: string): string => s.replace(/^M\d+ — /, "").toLowerCase();

/**
 * True when a finding is an instance of the registry kind. The match is exact on the kind's identity: a Semgrep rule id, a
 * taxonomy label equal after case folding, a template or wildcard label matched whole, or a classifier label named in the
 * finding's title. A finding with no taxonomy matches nothing. Where a match is not provably exact the kind is not produced.
 */
function findingIsKind(finding: KeyFinding, kind: string, labels: ReadonlyMap<string, string>): boolean {
  const taxonomy = finding.taxonomy ?? "";
  if (taxonomy === "") return false;
  if (kind.startsWith("semgrep:")) {
    const rule = kind.slice("semgrep:".length);
    return taxonomy === `src.scan.rules.semgrep.${rule}` || (labels.has(rule) && taxonomy === labels.get(rule));
  }
  if (kind.startsWith("pii:")) return normalise(taxonomy) === "data classification (pii/phi/pci)" && new RegExp(`[(, ]${kind.slice("pii:".length)}[,)]`).test(finding.title ?? "");
  if (!kind.startsWith("tax:")) return false;
  const want = normalise(kind.slice("tax:".length));
  const have = normalise(taxonomy);
  if (/\$\{[^}]*\}|\*/.test(want)) {
    const escape = (part: string): string => part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const pattern = want.split(/(\$\{[^}]*\}|\*)/).map((part) => (part === "*" ? ".*" : /^\$\{/.test(part) ? ".+" : escape(part))).join("");
    return new RegExp(`^${pattern}$`).test(have);
  }
  return have === want;
}

/**
 * The registry kind (`<module>|<kind>`) a finding is an instance of, or undefined when no kind holds it. A kind of the finding's
 * own module wins over a sibling module's kind that carries the same label (X-Powered-By is a kind of both M1 and M2); within one
 * module the first kind in sorted order wins, so the answer does not depend on the order or number of findings in a run.
 */
export function kindOfFinding(registry: ReadonlyMap<KindModule, ReadonlySet<string>>, finding: KeyFinding, module: string, labels: ReadonlyMap<string, string>): string | undefined {
  const order = [...KIND_MODULES].sort((a, b) => Number(b === module) - Number(a === module) || KIND_MODULES.indexOf(a) - KIND_MODULES.indexOf(b));
  for (const m of order) {
    const kind = [...(registry.get(m) ?? [])].sort().find((k) => findingIsKind(finding, k, labels));
    if (kind !== undefined) return `${m}|${kind}`;
  }
  return undefined;
}

/** The findings no registry kind accounts for, which the key's check refuses rather than guess a kind for. */
function unmatchedFindings(registry: ReadonlyMap<KindModule, ReadonlySet<string>>, findings: readonly KeyFinding[], labels: ReadonlyMap<string, string>): KeyFinding[] {
  const kinds = [...registry.values()].flatMap((set) => [...set]);
  return findings.filter((f) => !kinds.some((kind) => findingIsKind(f, kind, labels)));
}

export function cleanLocation(location: string | undefined): string {
  return (location ?? "").replace(/^\[source\] /, "").replace(/^targets\/sample-app\//, "").replace(/\s*↔.*$/, "").trim();
}

/** True when every place a finding's location names (a file, a folder, a database table; `a <> b` names two) is a place of the app. */
export function locationInApp(location: string, isAppPlace: (place: string) => boolean): boolean {
  const places = location.split(" <> ").map((part) => part.replace(/\s+\(.*\)$/, "").replace(/:\d+(-\d+)?$/, "").trim());
  return places.every((place) => place !== "" && isAppPlace(place));
}

/** The places of the app a location may name: any path under `appDir`, and any table its migrations create. */
export function appPlaces(appDir: string): (place: string) => boolean {
  const tables = new Set<string>();
  const migrations = join(appDir, "supabase", "migrations");
  for (const name of readNamesSafe(migrations)) {
    if (!name.endsWith(".sql")) continue;
    for (const m of readRegularFileText(join(migrations, name)).matchAll(/create\s+table\s+(?:if\s+not\s+exists\s+)?(?:[a-z_]+\.)?"?([a-z_0-9]+)"?/gi)) tables.add(m[1]!.toLowerCase());
  }
  // A route such as "/" is an address of the running app, not a file of it: joined onto the app's folder it would name the folder.
  return (place) => (!place.startsWith("/") && existsSync(join(appDir, place))) || tables.has(place.toLowerCase());
}

/** The registry kinds a run produced, each with the sorted distinct app locations of its findings, and the findings no kind accounts for. */
export function producedFromFindings(registry: ReadonlyMap<KindModule, ReadonlySet<string>>, findings: readonly KeyFinding[], measuredOn: string, labels: ReadonlyMap<string, string>, isAppPlace: (place: string) => boolean): ProducedKinds {
  const rows: ProducedKinds["rows"] = [];
  const unlocated: ProducedKinds["unlocated"] = [];
  for (const module of KIND_MODULES) {
    for (const kind of [...(registry.get(module) ?? [])].sort()) {
      const hits = findings.filter((f) => findingIsKind(f, kind, labels));
      if (hits.length === 0) continue;
      const locations = [...new Set(hits.map((f) => cleanLocation(f.location)).filter(Boolean))].sort();
      const inApp = locations.filter((l) => locationInApp(l, isAppPlace));
      if (inApp.length > 0) rows.push({ kind: `${module}|${kind}`, locations: inApp });
      else unlocated.push({ kind: `${module}|${kind}`, locations });
    }
  }
  const counts = new Map<string, { count: number; recorded: number }>();
  for (const f of unmatchedFindings(registry, findings, labels)) {
    const entry = counts.get(f.taxonomy ?? "") ?? { count: 0, recorded: 0 };
    entry.count += 1;
    if (f.evidence?.startsWith(RECORDED_ADVISOR_EVIDENCE)) entry.recorded += 1;
    counts.set(f.taxonomy ?? "", entry);
  }
  const unmatched = [...counts].sort(([a], [b]) => a.localeCompare(b)).map(([taxonomy, { count, recorded }]) => ({ taxonomy, count, ...(recorded ? { recorded } : {}) }));
  return { measuredOn, rows, unlocated, unmatched };
}

/** A config pattern: `re:<regular expression>` matched whole, a trailing `*` for a prefix, else an exact id. */
const patternMatches = (pattern: string, id: string): boolean => (pattern.startsWith("re:") ? new RegExp(`^(?:${pattern.slice(3)})$`).test(id) : pattern.endsWith("*") ? id.startsWith(pattern.slice(0, -1)) : id === pattern);

/** Puts every registry kind in exactly one table. A kind in none is `unkeyed`, which the key's check refuses. */
export function classifyKinds(registry: ReadonlyMap<KindModule, ReadonlySet<string>>, produced: ProducedKinds, config: KeyConfig): KeyRow[] {
  const byKind = new Map(produced.rows.map((r) => [r.kind, r.locations]));
  const atRepository = new Map(produced.unlocated.map((r) => [r.kind, r.locations]));
  const rows: KeyRow[] = [];
  for (const module of KIND_MODULES) {
    for (const kind of [...(registry.get(module) ?? [])].sort()) {
      const id = `${module}|${kind}`;
      const planted = config.plantedNotProduced.find((p) => p.kind === id);
      const live = config.liveOrPaid.find((p) => p.match.some((m) => patternMatches(m, id)));
      const absent = config.notPlanted.find((p) => p.match.some((m) => patternMatches(m, id)));
      if (byKind.has(id)) rows.push({ module, kind, table: "produced", where: byKind.get(id) ?? [], reason: "" });
      else if (atRepository.has(id)) rows.push({ module, kind, table: "repository-level", where: atRepository.get(id) ?? [], reason: "" });
      else if (planted) rows.push({ module, kind, table: "planted-not-produced", where: [planted.where], reason: planted.reason });
      else if (live) rows.push({ module, kind, table: "live-or-paid", where: [], reason: live.reason });
      else if (absent) rows.push({ module, kind, table: "not-planted", where: [], reason: absent.reason });
      else rows.push({ module, kind, table: "unkeyed", where: [], reason: "" });
    }
  }
  return rows;
}

/** The findings' labels no registry kind accounts for, with the config's reason, or an empty reason when none names them. */
export function unmatchedRows(produced: ProducedKinds, config: KeyConfig): { taxonomy: string; count: number; reason: string }[] {
  return produced.unmatched.map(({ taxonomy, count, recorded }) => {
    const base = config.unregistered.find((c) => c.match.some((m) => patternMatches(m, taxonomy)))?.reason ?? "";
    // Where a row came from is a fact of the row, read from its own evidence, not a reason written for the label.
    const provenance = recorded ? ` Provenance by row: ${recorded} of ${count} come from the recorded advisor input (report-template/sample-advisor-input.json, read by src/perf-scan.ts)${recorded < count ? `; the other ${count - recorded} are written from the live local stack` : ""}.` : "";
    return { taxonomy, count, reason: base === "" ? "" : `${base}${provenance}` };
  });
}

const cell = (s: string): string => s.replace(/\|/g, "/");

/** The generated half of ANSWER-KEY.md: four tables, rendered only from `rows`. */
export function renderKeyTables(rows: readonly KeyRow[], measuredOn: string, unmatched: readonly { taxonomy: string; count: number; reason: string }[] = []): string {
  const lines: string[] = [];
  const of = (table: KeyTable) => rows.filter((r) => r.table === table);
  lines.push(`Generated by \`tools/harvey-tsx src/cli/sample-app-key.ts\` from a source-tier run measured on ${measuredOn} and from the registries; do not edit by hand.`, "");
  lines.push("### Produced by a source-tier run", "", "| Module | Kind | Where |", "|---|---|---|");
  for (const r of of("produced")) {
    const shown = r.where.slice(0, 4).map((w) => `\`${w}\``).join(", ");
    lines.push(`| ${r.module} | ${cell(r.kind)} | ${shown}${r.where.length > 4 ? ` (+${r.where.length - 4} more)` : ""} |`);
  }
  lines.push("", "### Reported by a source-tier run at the repository level", "", "A finding matched these kinds exactly, but its location is the repository or the engagement, not a file, folder or table of the app (a coverage or scope disclosure).", "", "| Module | Kind | Location it names |", "|---|---|---|");
  for (const r of of("repository-level")) lines.push(`| ${r.module} | ${cell(r.kind)} | ${r.where.slice(0, 3).map((w) => `\`${w}\``).join(", ")} |`);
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
  lines.push("", "### Findings the registries do not enumerate", "", "| Label | Findings | Why no registry kind holds it |", "|---|---|---|");
  for (const u of unmatched) lines.push(`| ${cell(u.taxonomy)} | ${u.count} | ${cell(u.reason === "" ? "UNKEYED" : u.reason)} |`);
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
