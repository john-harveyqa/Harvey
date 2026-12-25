// GitLab #3462 and #3560 — what a not-scored reason says about the practice applications (every folder of targets/),
// a recorded run or an answer key is held to the files. PR 282's review twice found a client sentence the repository
// contradicted. Every part of a client sentence is now a fact evaluated here, an entry of `unchecked` with why, or a
// reviewed phrase that says nothing about a file.

import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import { scanAssetWeight } from "./detectors/asset-weight.js";
import { loadSources } from "./detectors/load-sources.js";
import { familyCredits, findingAttributor } from "./effectiveness-coverage.js";
import { effectivenessProducerBindings, patternMatches } from "./effectiveness-registry.js";
import { UNSCORED_PRODUCERS, type TreeFact, type TreeQuery, type UnscoredProducer } from "./effectiveness-unscored.js";
import { isDirectorySafe, readNamesSafe, readRecursiveSafe } from "./fs-walk.js";
import { parseClassifiableColumns, parseMentionedTableNames } from "./migration-sql-parse.js";
import { DELETE_BOOL_COL, DELETE_TS_COL } from "./pentest/data-residue.js";
import { resolveInvitationSurfaces } from "./pentest/invitation-probe.js";
import type { Introspection } from "./pentest/schema-introspect.js";
import { resolveShareSurfaces } from "./pentest/share-probe.js";
import { resolveTokenSurfaces } from "./pentest/token-identity-probe.js";
import type { Finding as ScanFinding } from "./findings.js";
import { noCoverageFindings, summarizeMutationReport, type StrykerReport } from "./mutation-scan.js";
import { parsePrismaSchema } from "./prisma-schema-parse.js";
import { relevantFindings } from "./scan/calibration/matching.js";
import { CORPUS } from "./scan/calibration/registry.js";
import type { CorpusEntry, HeuristicEntry } from "./scan/calibration/types.js";
import { detectEnvSchemaFindings } from "./scan/env-schema.js";
import { HEURISTIC_CORPUS } from "./scan/heuristic-precision.js";

const BUILT = /(^|\/)(node_modules|\.next|\.git)(\/|$)/;
const MENTIONS = /\bapplications?\b|\btargets?\b|targets\/|\bsample (run|app)\b/i;
const UNIVERSAL = /\b(none|any) of (Harvey's |the )?practice applications\b|\bno target\b|\bno practice application\b/i;

type Finding = { id: string; taxonomy: string; evidence?: string };
type PlantedRow = CorpusEntry | HeuristicEntry;
const parsedJson = new Map<string, unknown>();
const parsed = (path: string): unknown => {
  if (!parsedJson.has(path)) parsedJson.set(path, JSON.parse(readFileSync(path, "utf8")));
  return parsedJson.get(path);
};
const PLANTED: readonly PlantedRow[] = [...CORPUS, ...HEURISTIC_CORPUS].filter((row) => row.kind === "positive");
const rowText = (row: PlantedRow): string => "dir" in row
  ? [row.module, row.id, "heuristic", row.cls, row.dir, row.taxonomy].join("\t")
  : [row.module ?? "M1", row.id, row.expectedTier, row.cls, row.location, (row.match ?? []).join("|")].join("\t");
const satisfied = new Map<string, readonly ScanFinding[]>();
/** The saved scan's findings that satisfy a planted row. */
const satisfying = (row: PlantedRow): readonly ScanFinding[] => {
  if ("dir" in row) return [];
  if (!satisfied.has(row.id)) satisfied.set(row.id, relevantFindings(row, parsed("dry-run/findings.json") as ScanFinding[]));
  return satisfied.get(row.id)!;
};

/** What a control takes out, or changes, before asking, to show a fact rests on it. */
type Removed = {
  finding?: (app: string, finding: Finding) => boolean;
  file?: (app: string, path: string) => boolean;
  /** A recording as it would read after an edit, by its path under the root. */
  recording?: (path: string, value: unknown) => unknown;
  rows?: (rows: readonly PlantedRow[]) => readonly PlantedRow[];
};

let categories: Map<string, readonly string[]> | undefined;
const registeredCategories = (producerId: string): readonly string[] => {
  categories ??= new Map(effectivenessProducerBindings().map((b) => [b.id, b.findingFamilies.filter((f) => f.kind === "finding").map((f) => f.taxonomyPattern)]));
  return categories.get(producerId) ?? [];
};

function applications(root: string, removed: Removed = {}) {
  const targets = join(root, "targets");
  const names = readNamesSafe(targets).filter((name) => isDirectorySafe(join(targets, name))).sort();
  const json = (path: string): unknown => removed.recording ? removed.recording(path.slice(root.length + 1), structuredClone(parsed(path))) : parsed(path);
  const rows = removed.rows?.(PLANTED) ?? PLANTED;
  const under = (dir: string): string[] => isDirectorySafe(join(root, dir)) ? readRecursiveSafe(join(root, dir)).filter((file) => !BUILT.test(file) && !isDirectorySafe(join(root, dir, file))) : [];
  const listed = new Map<string, string[]>();
  const filesOf = (app: string): string[] => {
    if (!listed.has(app)) listed.set(app, readRecursiveSafe(join(targets, app)).filter((file) => !BUILT.test(file) && !removed.file?.(app, file) && !isDirectorySafe(join(targets, app, file))).sort());
    return listed.get(app)!;
  };
  const textOf = (app: string, file: string): string => readFileSync(join(targets, app, file), "utf8");

  const schemas = new Map<string, { raw: Introspection; tables: string[]; unread: string[] }>();
  const schemaOf = (app: string) => {
    let schema = schemas.get(app);
    if (schema) return schema;
    const sql = filesOf(app).filter((f) => f.endsWith(".sql")).map((f) => textOf(app, f)).join("\n");
    const parsed = parseClassifiableColumns(sql);
    const columns = [...parsed.columns, ...parsed.unknownType, ...filesOf(app).filter((f) => f.endsWith(".prisma")).flatMap((f) => parsePrismaSchema(textOf(app, f)))];
    const withColumns = new Set(columns.map((c) => c.table_name.toLowerCase()));
    // The probes match on a table name, so a table whose body yields no column keeps its name.
    const unread = parseMentionedTableNames(sql).map((t) => t.table).filter((table) => !withColumns.has(table.toLowerCase()));
    const raw: Introspection = {
      columns: [...columns.map((c) => ({ table: c.table_name, column: c.column_name, udt: c.data_type ?? "" })), ...unread.map((table) => ({ table, column: "", udt: "" }))]
        .map((c) => ({ ...c, ordinal: 0, data_type: c.udt, not_null: false, has_default: false })),
      constraints: [], types: [],
    };
    schema = { raw, tables: [...new Set(raw.columns.map((c) => c.table))], unread };
    schemas.set(app, schema);
    return schema;
  };

  /** The committed records of a run over an application: the saved scan, the sample run and the recorded probe runs. */
  const scans: Record<string, () => Finding[]> = {
    calibration: () => json(join(root, "dry-run/findings.json")) as Finding[],
    "sample-app": () => (json(join(root, "report-template/sample-capture.json")) as { rows: { finding: Finding }[] }).rows.map((row) => row.finding),
  };
  type Capture = { target: string; recordedBy: string; passes: { pass: string; config: { appUrl: string; apiUrl: string }; exchanges: { url: string; response: { status: number } }[] }[] };
  const CAPTURES = "src/pentest/__fixtures__/m2-dynamic-capture";
  const recordings = <T,>(suffix: string): T[] => readNamesSafe(join(root, CAPTURES)).filter((f) => f.endsWith(suffix)).map((f) => json(join(root, CAPTURES, f)) as T);
  const captures = (): Capture[] => recordings<Capture>(".capture.json");
  const onThisMachine = (url: string): boolean => /^(127\.0\.0\.1|localhost)$/.test(new URL(url).hostname);
  const local = (capture: Capture): boolean => capture.passes.every((p) => onThisMachine(p.config.appUrl) && onThisMachine(p.config.apiUrl));
  const recorded = (): string[] => {
    const sample = (json(join(root, "report-template/sample-capture.json")) as { target: { path: string } }).target.path;
    return ["calibration", ...[sample, ...captures().map((c) => c.target)].map((path) => path.replace(/^targets\//, ""))];
  };
  const scanOf = (app: string): Finding[] => {
    const scan = scans[app];
    if (!scan) throw new Error(`no committed scan of targets/${app}`);
    return scan().filter((f) => !removed.finding?.(app, f));
  };

  const planted = (query: Extract<TreeQuery, { in: "key" }>): number => {
    const has = (findings: readonly ScanFinding[], match: string): boolean => findings.some((f) => new RegExp(match).test(`${f.id}\t${f.taxonomy}`));
    const named = (row: PlantedRow, category: string): boolean => new RegExp(category.replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replaceAll("\\*", "[^\t]*")).test(rowText(row))
      || satisfying(row).some((f) => patternMatches(category, f.taxonomy));
    if (query.of !== undefined && registeredCategories(query.of).length === 0) throw new Error(`${query.of} registers no category`);
    return rows.filter((row) =>
      (query.rows === undefined || new RegExp(query.rows, "i").test(rowText(row)))
      && (query.not === undefined || !new RegExp(query.not, "i").test(rowText(row)))
      && (query.of === undefined || registeredCategories(query.of).some((category) => named(row, category)))
      && (query.finding === undefined || has(satisfying(row), query.finding))
      && (query.also === undefined || has(satisfying(row), query.also))
      && (query.without === undefined || !has(satisfying(row), query.without))).length;
  };
  const credited = (category: string): number => {
    // Only rows with a finding of the category can credit it, and attributing the rest takes seconds.
    const evidence = rows.filter((row) => satisfying(row).some((f) => f.taxonomy === category)).flatMap((row) => satisfying(row).map((finding) => ({ rowId: row.id, finding })));
    const credits = familyCredits(evidence, findingAttributor(process.cwd(), effectivenessProducerBindings()));
    return new Set(credits.filter((c) => c.familyId.endsWith(`::${category}`)).map((c) => c.producerId)).size;
  };
  const loadTests = (): boolean[] => under("src/scan/__fixtures__/m7-capacity").filter((f) => f.endsWith("contract.json"))
    .map((f) => onThisMachine((json(join(root, "src/scan/__fixtures__/m7-capacity", f)) as { target: { origin: string } }).target.origin));
  const mutationRuns = (): StrykerReport[] => under("src/scan/__fixtures__/stryker").filter((f) => f.endsWith(".json"))
    .map((f) => json(join(root, "src/scan/__fixtures__/stryker", f)) as StrykerReport);

  const count = (app: string, query: TreeQuery): number => {
    if (query.in === "key") return planted(query);
    if (query.in === "producers-credited") return credited(query.category);
    if (query.in === "scored-recordings") return (app === "calibration" ? 1 : 0) + captures().filter((c) => c.target === `targets/${app}`).length;
    if (query.in === "replayed") {
      const findings = recordings<{ findings: Finding[] }>(".replay.json").flatMap((r) => r.findings);
      if (!captures().some((c) => c.target === `targets/${app}`) || findings.length === 0) throw new Error(`no scored probe run of targets/${app}`);
      return findings.filter((f) => new RegExp(query.match).test(`${f.id}\t${f.taxonomy}`)).length;
    }
    if (query.in === "self-started") return captures().filter((c) => c.target === `targets/${app}` && /dynamic-validate --execute/.test(c.recordedBy) && local(c)).length;
    if (query.in === "recorded-elsewhere") return captures().filter((c) => !isDirectorySafe(join(root, c.target)) || !/^targets\/[^/]+$/.test(c.target) || !local(c)).length;
    if (query.in === "load-tests") return loadTests().filter((here) => here === (query.of === "this-machine")).length;
    if (query.in === "mutation-runs") {
      const runs = mutationRuns();
      if (query.with === undefined) return runs.length;
      if (query.with === "no-result") return runs.flatMap((run) => Object.values(run.files)).filter((file) => file.mutants.length === 0).length;
      return runs.flatMap((run) => noCoverageFindings(summarizeMutationReport(run))).length;
    }
    if (query.in === "advisor-input") {
      const { lints } = json(join(root, "report-template/sample-advisor-input.json")) as { lints: { metadata: { name: string } }[] };
      const tables = new Set(schemaOf(app).tables.map((t) => t.toLowerCase()));
      return lints.filter((lint) => tables.has(lint.metadata.name.toLowerCase()) === (query.table === "of-the-application")).length;
    }
    if (query.in === "repo") {
      const path = new RegExp(query.path);
      const named = under(query.dir).filter((file) => path.test(file) && !removed.file?.(app, `${query.dir}/${file}`));
      if (query.text === undefined) return named.length;
      const text = new RegExp(query.text, "g");
      return named.reduce((sum, file) => sum + (readFileSync(join(root, query.dir, file), "utf8").match(text)?.length ?? 0), 0);
    }
    if (query.in === "recordings") return recorded().filter((name) => name === app).length;
    if (query.in === "assets") return scanAssetWeight(join(targets, app), { imageThresholdBytes: 0, mediaThresholdBytes: 0 }).length;
    if (query.in === "env-schema") {
      // The detector reports nothing without a schema module, so an undeclared read shows whether there is one.
      const read = { path: "harvey-probe.ts", text: "export const value = process.env.HARVEY_UNDECLARED_PROBE;" };
      return detectEnvSchemaFindings([...loadSources(join(targets, app)), read]).filter((f) => f.id.includes("HARVEY_UNDECLARED_PROBE")).length;
    }
    if (query.in === "scan") {
      const match = new RegExp(query.match);
      return scanOf(app).filter((f) => match.test(`${f.id}\t${f.taxonomy}\t${f.evidence ?? ""}`)).length;
    }
    if (query.in === "scan-categories") {
      const registered = registeredCategories(query.of), found = scanOf(app);
      const present = registered.filter((category) => found.some((f) => patternMatches(category, f.taxonomy))).length;
      return present > registered.length / 2 ? present : 0;
    }
    if (query.in === "requests" || query.in === "passes") {
      const passes = captures().filter((c) => c.target === `targets/${app}`).flatMap((c) => c.passes);
      if (passes.length === 0) throw new Error(`no recorded probe run of targets/${app}`);
      if (query.in === "passes") return passes.filter((p) => new RegExp(query.name, "i").test(p.pass)).length;
      const path = new RegExp(query.path);
      return passes.flatMap((p) => p.exchanges).filter((e) => path.test(new URL(e.url).pathname) && (!query.succeeded || e.response.status < 300)).length;
    }
    if (query.in === "schema") {
      const { raw } = schemaOf(app);
      if ("column" in query) return raw.columns.filter((c) => DELETE_BOOL_COL.test(c.column) || DELETE_TS_COL.test(c.column)).length;
      const resolve = { invitation: resolveInvitationSurfaces, "share-link": resolveShareSurfaces, "credential-store": resolveTokenSurfaces }[query.table];
      const found = resolve(raw);
      return found.surfaces.length + found.unresolved.length;
    }
    const path = new RegExp(query.path, "i");
    const named = filesOf(app).filter((file) => path.test(file));
    if (query.text === undefined) return named.length;
    const text = new RegExp(query.text, "gim");
    return named.reduce((sum, file) => sum + (textOf(app, file).match(text)?.length ?? 0), 0);
  };
  const answered = new Map<string, number>();
  /** How many matches the query has in one application. */
  const matches = (app: string, query: TreeQuery): number => {
    const key = `${app} ${JSON.stringify(query)}`;
    if (!answered.has(key)) answered.set(key, count(app, query));
    return answered.get(key)!;
  };

  return { names, matches, schemaOf, filesOf };
}

type Applications = ReturnType<typeof applications>;

function refutations(apps: Applications, fact: TreeFact): string[] {
  const named = fact.targets === "every" ? apps.names : fact.targets === "repository" ? ["repository"] : fact.targets;
  const exact = "count" in fact.query ? fact.query.count : undefined;
  let between = 0;
  const each = named.flatMap((app) => {
    if (fact.targets !== "repository" && !apps.names.includes(app)) return [`targets/${app} does not exist`];
    const at = fact.targets === "repository" ? "the repository" : `targets/${app}`;
    const found = apps.matches(app, fact.query);
    between += found;
    if (fact.holds === "none") return found === 0 ? [] : [`${at} has ${found} of what "${fact.says}" says it has none of`];
    if (found === 0) return [`${at} has nothing of what "${fact.says}" says it has`];
    if (fact.atLeast !== undefined && found < fact.atLeast) return [`${at} has ${found}, fewer than the ${fact.atLeast} that "${fact.says}" needs`];
    return exact !== undefined && found !== exact ? [`${at} has ${found}, not the ${exact} that "${fact.says}" says`] : [];
  });
  return fact.total !== undefined && between !== fact.total ? [...each, `the applications hold ${between}, not the ${fact.total} that "${fact.says}" says`] : each;
}

/** Words a clause of a claim may hold beside its checked statements: what follows from them, and whether a scorer reads the thing. */
const CONNECTING: readonly string[] = [
  "nothing is stated",
  "the check has nothing to compare there",
  "this probe has nothing to test in them",
  "neither problem is planted there",
  "it has nothing to report there",
  "there is no schema for this detector to read",
  "nothing can be judged there",
  "which is what the probe looks for",
  "its run is outside every scorer",
  "outside every scorer",
  "is outside every scorer",
  "is read by no scorer",
  "that no scored row keys on",
  "no positive answer-key row keys on it",
  "no positive row keys on its id or its message",
  "no answer-key row carries its taxonomies",
];

/** What the rest of those clauses of a claim says about the detector, the probe, the recorder or the scorers. */
const ABOUT_SOMETHING_ELSE: readonly string[] = [
  "the recorder keeps HTTP exchanges only, so no recorded run can replay the probe",
  "It needs a working credential of an automated account",
  "It needs a written description of the message and of its lasting effect",
  "the suite stays not assessed without an explicit webhook contract and effect oracle",
  "the detector weighs committed image and media files",
  "parseLighthouseFindings is run over recorded reports by unit suites",
];

/**
 * The parts of a client sentence that state nothing about a file: what the detector does, needs or reads, and what
 * follows from the checked statements beside them.
 */
const STATES_NO_FILE: readonly string[] = [
  "The scheduled live check runs the main database scan and does not run this separate review of functions",
  "This part reads a finished build",
  "This check no longer raises this kind of finding itself",
  "nothing is stated",
  "losing them would change no score",
  "the check has nothing to compare there",
  "This probe listens on a live connection",
  "this probe has nothing to test in them",
  "It needs a working credential of an automated account",
  "neither problem is planted there",
  "It needs a written description of the message and of its lasting effect",
  "A trend needs two analyses of the same code at different times",
  "which is what this part reports",
  "it has nothing to report there",
  "It reads the size report of a finished build",
  "It reads the output of a separate analysis tool",
  "It weighs the output folder of a finished Vite build",
  "there is no schema for this detector to read",
  "It reads queries together with the Prisma schema they use",
  "nothing can be judged there",
  "This detector reports a file where they do not",
  "no failing start is on record to score",
  "It reads values from a connected database",
];

/** The stretches of a clause that no statement's words cover, without the joining words around them. */
function uncovered(clause: string, said: readonly string[]): string[] {
  const covered = new Array<boolean>(clause.length).fill(false);
  for (const words of said) {
    if (words.includes(clause)) covered.fill(true);
    for (let at = clause.indexOf(words); at >= 0; at = clause.indexOf(words, at + 1)) covered.fill(true, at, at + words.length);
  }
  return clause.split("").map((ch, i) => (covered[i] ? "\u0000" : ch)).join("").split("\u0000")
    .map((rest) => rest.replace(/^[\s,;.]*(?:(?:and|but|so)\b)?[\s,;.]*/, "").replace(/(?:[\s,;.]|\b(?:and|but|so)\b)*$/, ""))
    .filter((rest) => /\w/.test(rest));
}

const clausesOf = (text: string): string[] => text.split(/(?<=[.;])\s+/);
const clientClauses = (entry: UnscoredProducer): string[] => clausesOf(entry.why);
const mentionClauses = (entry: UnscoredProducer): string[] => [entry.why, entry.claim].flatMap(clausesOf).filter((clause) => MENTIONS.test(clause));
const statementsOf = (entry: UnscoredProducer): string[] => [...(entry.facts ?? []), ...(entry.unchecked ?? [])].map((s) => s.says);

/** Every way the entries' statements about the practice applications are unaccounted for or untrue, each naming its entry. */
function problems(apps: Applications, entries: readonly UnscoredProducer[]): string[] {
  const reviewed: readonly string[] = [...CONNECTING, ...ABOUT_SOMETHING_ELSE];
  return entries.flatMap((entry) => {
    const facts = entry.facts ?? [], unchecked = entry.unchecked ?? [];
    const said = statementsOf(entry);
    const own: string[] = [];
    for (const words of said) if (!entry.why.includes(words) && !entry.claim.includes(words)) own.push(`a statement is checked that the reason no longer makes: "${words}"`);
    for (const clause of clientClauses(entry)) {
      for (const rest of uncovered(clause, said)) if (!(STATES_NO_FILE as readonly string[]).includes(rest)) own.push(`tells the client something that nothing checks: "${rest}"`);
    }
    for (const clause of mentionClauses(entry)) {
      for (const rest of uncovered(clause, said)) if (!clientClauses(entry).includes(clause) && !reviewed.includes(rest)) own.push(`says something about an application that nothing checks: "${rest}"`);
      const covers = (s: { says: string }) => clause.includes(s.says) || s.says.includes(clause);
      if (UNIVERSAL.test(clause) && !unchecked.some(covers) && !facts.some((f) => covers(f) && f.targets === "every")) own.push(`speaks for every practice application and is not checked against every one: "${clause}"`);
    }
    own.push(...facts.flatMap((fact) => refutations(apps, fact)));
    return own.map((problem) => `${entry.producerId}: ${problem}`);
  });
}

describe("what a not-scored mutation reason says about the recorded runs is true of them", () => {
  const files = ["calibration", "vacuous"].flatMap((name) =>
    Object.entries((JSON.parse(readFileSync(`src/scan/__fixtures__/stryker/stryker-9.6.1-m8-${name}.json`, "utf8")) as StrykerReport).files)
      .map(([path, file]) => ({ total: file.mutants.length, uncovered: file.mutants.filter((m) => m.status === "NoCoverage").length, path })));
  const claimOf = (id: string): string => UNSCORED_PRODUCERS.find((entry) => entry.producerId === id)!.claim;

  it("names the largest uncovered share any recorded file has", () => {
    const most = files.reduce((a, b) => (b.uncovered / b.total > a.uncovered / a.total ? b : a));
    expect(claimOf("mutation:no-coverage")).toContain(`has ${most.uncovered} of ${most.total};`);
  });

  it("says both recorded runs completed only while every file of theirs holds results", () => {
    expect(claimOf("mutation:dry-run-failure")).toContain("both scored captures completed");
    expect(files.filter((file) => file.total === 0)).toEqual([]);
    expect(files.length).toBeGreaterThan(1);
  });
});

describe("what a not-scored reason says about the practice applications is true of the tree", () => {
  let apps: ReturnType<typeof applications>;
  beforeAll(() => {
    apps = applications(process.cwd());
  });

  it("holds for every reason against every application it names", () => {
    expect(apps.names).toEqual(expect.arrayContaining(["calibration", "prisma-xtenant-app", "sample-app", "vuln-seam-app"]));
    expect(problems(apps, UNSCORED_PRODUCERS)).toEqual([]);
  });

  it("reads a schema, SQL or Prisma, in every application that commits one", () => {
    const withSchema = apps.names.filter((app) => apps.filesOf(app).some((f) => /\.(sql|prisma)$/.test(f)));
    expect(withSchema).toContain("prisma-xtenant-app");
    for (const app of withSchema) expect(apps.schemaOf(app).tables.length, app).toBeGreaterThan(0);
    expect(apps.schemaOf("prisma-xtenant-app").tables).toContain("ApiKey");
  });

  it("lists no phrase that no reason holds beside its checked statements", () => {
    const left = (clauses: (entry: UnscoredProducer) => string[]) => new Set(UNSCORED_PRODUCERS.flatMap((entry) => clauses(entry).flatMap((clause) => uncovered(clause, statementsOf(entry)))));
    const claimed = left(mentionClauses), told = left(clientClauses);
    expect([...CONNECTING, ...ABOUT_SOMETHING_ELSE].filter((phrase) => !claimed.has(phrase))).toEqual([]);
    expect(STATES_NO_FILE.filter((phrase) => !told.has(phrase))).toEqual([]);
  });

  it("fails when an untrue half is added to a clause that is already checked, naming the entry", () => {
    const halves: Record<string, [string, string]> = {
      "m2:storage": ["plants both faults,", "plants both faults, has no table of invoices,"],
      "detector:prisma-app-perf": ["no schema file,", "no schema file and no database migrations,"],
      "m2:business-logic-suite": ["and none has been written.", "and one has been written."],
    };
    const edited = UNSCORED_PRODUCERS.map((entry) => (halves[entry.producerId] ? { ...entry, why: entry.why.replace(...halves[entry.producerId]!) } : entry));
    expect(edited.filter((entry, i) => entry.why !== UNSCORED_PRODUCERS[i]!.why)).toHaveLength(3);
    for (const run of [edited, [...edited].reverse()]) {
      expect([...new Set(problems(apps, run).map((p) => p.split(": ")[0]))].sort()).toEqual(Object.keys(halves).sort());
    }
  });

  it("lists every statement it has no way to evaluate, with why", () => {
    const listed = UNSCORED_PRODUCERS.flatMap((entry) => (entry.unchecked ?? []).map((u) => ({ producerId: entry.producerId, ...u })));
    for (const u of listed) expect(u.because.length, `${u.producerId}: ${u.says}`).toBeGreaterThan(20);
    expect(listed.map((u) => u.producerId)).toEqual(["mechanical:configuration:architecture-router", "detector:perf-code"]);
  });
});

describe("the check fails on the two sentences PR 282's review refuted", () => {
  let apps: ReturnType<typeof applications>;
  beforeAll(() => {
    apps = applications(process.cwd());
  });
  const restored = [
    {
      producerId: "detector:prisma-schema-perf",
      why: "The practice application does not use Prisma, so there is no schema for this detector to read.",
      fact: { says: "The practice application does not use Prisma", targets: ["calibration"], holds: "none", query: { in: "files", path: "^src/.*\\.ts$", text: "prisma\\.\\w+\\.find" } },
      refutedBy: "targets/calibration has",
    },
    {
      producerId: "m2:token-identity",
      why: "None of Harvey's practice applications has a table made for the credentials of automated accounts, so this probe has nothing to test in them.",
      fact: { says: "None of Harvey's practice applications has a table made for the credentials of automated accounts", targets: "every", holds: "none", query: { in: "schema", table: "credential-store" } },
      refutedBy: "targets/prisma-xtenant-app has",
    },
  ] as const;
  const edit = (change: (entry: UnscoredProducer, old: (typeof restored)[number]) => UnscoredProducer) =>
    UNSCORED_PRODUCERS.map((entry) => { const old = restored.find((r) => r.producerId === entry.producerId); return old ? change(entry, old) : entry; });
  const named = (found: string[]) => [...new Set(found.map((p) => p.split(": ")[0]))].sort();
  const both = restored.map((r) => r.producerId).sort();

  it("when the sentence alone is put back, naming each entry", () => {
    const found = problems(apps, edit((entry, old) => ({ ...entry, why: old.why })));
    expect(named(found)).toEqual(both);
    for (const id of both) expect(found).toContainEqual(expect.stringMatching(new RegExp(`^${id}: tells the client something that nothing checks`)));
  });

  it("and when it is put back with the fact it states, naming the application that refutes it, in either order", () => {
    const entries = edit((entry, old) => ({ ...entry, why: old.why, facts: [old.fact], claim: "restored", unchecked: [] }));
    for (const run of [entries, [...entries].reverse()]) {
      const found = problems(apps, run);
      expect(named(found)).toEqual(both);
      for (const r of restored) expect(found).toContainEqual(expect.stringContaining(`${r.producerId}: ${r.refutedBy}`));
    }
  });

  it("and when a sentence about every application is backed by a fact about one", () => {
    const narrowed = UNSCORED_PRODUCERS.map((entry) => (entry.producerId === "m2:invitation" ? { ...entry, facts: entry.facts!.map((f) => ({ ...f, targets: ["vuln-seam-app"] })) } : entry));
    expect(named(problems(apps, narrowed))).toEqual(["m2:invitation"]);
  });
});

describe("a fact fails when what its sentence describes is taken away", () => {
  const all = ["m2:active-exploit-suite", "m2:auth-and-session-suites", "semgrep:registry:javascript.express.security.audit.xss.direct-response-write.direct-response-write"];
  const entries = UNSCORED_PRODUCERS.filter((entry) => all.includes(entry.producerId));
  const named = (removed: Removed) => [...new Set(problems(applications(process.cwd(), removed), entries).map((p) => p.split(": ")[0]))].sort();
  /** Every finding the match takes but the first in each run. */
  const butOne = (match: (f: Finding) => boolean) => {
    const kept = new Map<string, Finding>();
    return (app: string, f: Finding): boolean => {
      if (!match(f)) return false;
      if (!kept.has(app)) kept.set(app, f);
      return kept.get(app)!.id !== f.id;
    };
  };

  it("names the entry when one of many is left", () => {
    expect(named({ finding: butOne((f) => f.id.startsWith("M2-AUTH-")) })).toEqual(["m2:auth-and-session-suites"]);
    expect(named({ finding: butOne((f) => f.taxonomy.includes("direct-response-write")) })).toEqual(["semgrep:registry:javascript.express.security.audit.xss.direct-response-write.direct-response-write"]);
  });

  it("names the entry when the vulnerable routes are gone and only the safe twins are left", () => {
    const vulnerable = /^(app\/api\/(run-cmd|fetch-url)\/route|pages\/api\/echo)\.js$/;
    expect(named({ file: (app, path) => app === "active-exploit-app" && vulnerable.test(path) })).toEqual(["m2:active-exploit-suite"]);
    expect(named({})).toEqual([]);
  });
});

describe("a client sentence about a recorded run or an answer key is read against that file", () => {
  const namedIn = (found: string[]): string[] => [...new Set(found.map((p) => p.split(": ")[0]!))].sort();
  const entriesFor = (...ids: string[]): UnscoredProducer[] => UNSCORED_PRODUCERS.filter((entry) => ids.includes(entry.producerId));
  const worded = (id: string, from: string, to: string): UnscoredProducer[] => {
    const [entry] = entriesFor(id);
    expect(entry!.why).toContain(from);
    return [{ ...entry!, why: entry!.why.replace(from, to) }];
  };

  it("fails on an untrue edit of the m2:graphql sentence about the recorded run", () => {
    const edited = worded("m2:graphql", "does not include this probe", "does include this probe");
    expect(problems(applications(process.cwd()), edited)).toContainEqual('m2:graphql: tells the client something that nothing checks: "The recorded test run that is scored does include this probe"');
  });

  it.each([
    ["m2:rest-explore", "and its test run is not scored", "and its test run is scored too"],
    ["mechanical:dependency-advisory:next-curated-cves", "all three are scored", "all four are scored"],
    ["detector:hook-deps", "The answer key that is scored has none.", "The answer key that is scored has one."],
    ["m7:capacity-budget-verdicts", "No load test of a connected system has been recorded.", "A load test of a connected system has been recorded."],
    ["mutation:no-coverage", "tests reach most of the code", "tests reach none of the code"],
    ["m10:data-map", "No planted example is scored", "A planted example is scored"],
    ["quality:diverged-security-clones", "has drifted.", "is exact."],
  ])("fails when the wording of %s is made untrue", (id, from, to) => {
    expect(namedIn(problems(applications(process.cwd()), worded(id, from, to)))).toEqual([id]);
  });

  type Json = Record<string, unknown>;
  const onCapture = (change: (capture: Json) => Json): Removed => ({ recording: (path, value) => (path.endsWith(".capture.json") ? change(value as Json) : value) });
  const planted = (cls: string, keyword: string): Removed => ({ rows: (rows) => [...rows, { id: "P-CONTROL", kind: "positive", cls, location: "nowhere", match: [keyword], expectedTier: "review", note: "control", module: "M10" }] });
  const changed = (suffix: string, change: (value: never) => void): Removed => ({ recording: (path, value) => { if (path.endsWith(suffix)) change(value as never); return value; } });

  it.each<[string, string, Removed]>([
    ["the recorded run gains the probe's finding", "m2:graphql", changed(".replay.json", (replay: { findings: Finding[] }) => { replay.findings.push({ id: "M2-GRAPHQL-control", taxonomy: "control" }); })],
    ["the recorded run is of the sample application", "m2:rest-explore", onCapture((capture) => ({ ...capture, target: "targets/sample-app" }))],
    ["a recording is of an application outside targets/", "m2:route-result-converters", onCapture((capture) => ({ ...capture, target: "https://example.invalid" }))],
    ["the answer key gains a row of the detector", "detector:hook-deps", planted("control", "M7 — Missing hook dependencies")],
    ["the answer key gains a live protection row", "m10:protection-evidence", planted("control", "M10-PROT")],
    ["the answer key loses the row another rule shares", "semgrep:local:harvey-crypto-createcipher", { rows: (rows) => rows.filter((row) => row.id !== "P-CIPHER-NO-IV") }],
    ["a load test is of a connected system", "m7:capacity-budget-verdicts", changed("healthy/contract.json", (contract: { target: { origin: string } }) => { contract.target.origin = "https://example.invalid"; })],
    ["a mutation run leaves a file uncovered", "mutation:no-coverage", changed("vacuous.json", (run: StrykerReport) => { for (const file of Object.values(run.files)) for (const mutant of file.mutants) mutant.status = "NoCoverage"; })],
    ["the adviser input names another application's table", "detector:supabase-performance-advisors", changed("sample-advisor-input.json", (input: { lints: { metadata: { name: string } }[] }) => { input.lints[0]!.metadata.name = "no_such_table"; })],
    ["the recorded run's database answered nothing", "m2:standup-provisioning", onCapture((capture) => ({ ...capture, passes: (capture.passes as { exchanges: { response: { status: number } }[] }[]).map((p) => ({ ...p, exchanges: p.exchanges.map((e) => ({ ...e, response: { ...e.response, status: 500 } })) })) }))],
    ["a recorded report is gone", "detector:lighthouse", { file: (_, path) => path.endsWith("lighthouse-report-fast-page.json") }],
  ])("fails when %s", (_, id, removed) => {
    expect(problems(applications(process.cwd()), entriesFor(id))).toEqual([]);
    expect(namedIn(problems(applications(process.cwd(), removed), entriesFor(id)))).toEqual([id]);
  });
});

describe("a statement about every application is evaluated against each one, SQL and Prisma", () => {
  let root: string | undefined;
  afterEach(() => { if (root) rmSync(root, { recursive: true, force: true }); });

  it("names each application that refutes it, whichever way its schema is written", () => {
    root = mkdtempSync(join(tmpdir(), "harvey-unscored-"));
    const files = {
      "targets/a-sql/supabase/migrations/1.sql": "create table public.invitations (\n  id uuid,\n  token text\n);\n",
      "targets/b-prisma/schema.prisma": "model Invitation {\n  id String @id\n  token String\n}\n",
      "targets/c-one-line/schema.sql": "create table invites (id uuid, token text);\n",
      "targets/d-none/schema.sql": "create table notes (\n  id uuid\n);\n",
    };
    for (const [path, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, path)), { recursive: true });
      writeFileSync(join(root, path), text);
    }
    const fact: TreeFact = { says: "no target's schema has an invitation table", targets: "every", holds: "none", query: { in: "schema", table: "invitation" } };
    expect(refutations(applications(root), fact).map((p) => p.split(" has ")[0])).toEqual(["targets/a-sql", "targets/b-prisma", "targets/c-one-line"]);
  });

  // Each "none" question is shown a tree where the answer is yes.
  it("can answer yes to each question the committed applications all answer no to", () => {
    root = mkdtempSync(join(tmpdir(), "harvey-unscored-"));
    const files = {
      "targets/app/schema.sql": "create table share_links (\n  token text\n);\ninsert into public.pii_calibration_fixture values (1);\n",
      "targets/app/hooks.json": '{ "webhookContracts": [] }',
      "targets/app/public/hero.png": "x",
      "targets/app/public/favicon.ico": "x",
    };
    for (const [path, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, path)), { recursive: true });
      writeFileSync(join(root, path), text);
    }
    const apps = applications(root);
    const universal = UNSCORED_PRODUCERS.flatMap((entry) => entry.facts ?? []).filter((f) => f.targets === "every" && !("table" in f.query && f.query.table === "invitation"));
    expect(universal.length).toBeGreaterThan(0);
    for (const fact of universal) expect(apps.matches("app", fact.query), fact.says).toBeGreaterThan(0);
    expect(applications(process.cwd()).matches("sample-app", { in: "env-schema" })).toBeGreaterThan(0);
  });
});
