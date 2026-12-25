// GitLab #3462 — what a not-scored reason says about the practice applications (every folder of targets/) is held to
// the tree. PR 282's review twice found a client sentence the repository contradicted; each statement is now either a
// fact evaluated here or listed as unchecked with why.

import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import { scanAssetWeight } from "./detectors/asset-weight.js";
import { loadSources } from "./detectors/load-sources.js";
import { effectivenessProducerBindings, patternMatches } from "./effectiveness-registry.js";
import { UNSCORED_PRODUCERS, type TreeFact, type TreeQuery, type UnscoredProducer } from "./effectiveness-unscored.js";
import { isDirectorySafe, readNamesSafe, readRecursiveSafe } from "./fs-walk.js";
import { parseClassifiableColumns, parseMentionedTableNames } from "./migration-sql-parse.js";
import { DELETE_BOOL_COL, DELETE_TS_COL } from "./pentest/data-residue.js";
import { resolveInvitationSurfaces } from "./pentest/invitation-probe.js";
import type { Introspection } from "./pentest/schema-introspect.js";
import { resolveShareSurfaces } from "./pentest/share-probe.js";
import { resolveTokenSurfaces } from "./pentest/token-identity-probe.js";
import type { StrykerReport } from "./mutation-scan.js";
import { parsePrismaSchema } from "./prisma-schema-parse.js";
import { detectEnvSchemaFindings } from "./scan/env-schema.js";

const BUILT = /(^|\/)(node_modules|\.next|\.git)(\/|$)/;
const MENTIONS = /\bapplications?\b|\btargets?\b|targets\/|\bsample (run|app)\b/i;
const UNIVERSAL = /\b(none|any) of (Harvey's |the )?practice applications\b|\bno target\b|\bno practice application\b/i;

type Finding = { id: string; taxonomy: string; evidence?: string };
const parsedJson = new Map<string, unknown>();
const json = (path: string): unknown => {
  if (!parsedJson.has(path)) parsedJson.set(path, JSON.parse(readFileSync(path, "utf8")));
  return parsedJson.get(path);
};

/** What a control takes out of an application before asking, to show a fact rests on it. */
type Removed = { finding?: (app: string, finding: Finding) => boolean; file?: (app: string, path: string) => boolean };

let categories: Map<string, readonly string[]> | undefined;
const registeredCategories = (producerId: string): readonly string[] => {
  categories ??= new Map(effectivenessProducerBindings().map((b) => [b.id, b.findingFamilies.filter((f) => f.kind === "finding").map((f) => f.taxonomyPattern)]));
  return categories.get(producerId) ?? [];
};

function applications(root: string, removed: Removed = {}) {
  const targets = join(root, "targets");
  const names = readNamesSafe(targets).filter((name) => isDirectorySafe(join(targets, name))).sort();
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
  type Capture = { target: string; passes: { pass: string; exchanges: { url: string }[] }[] };
  const captures = (): Capture[] => {
    const folder = join(root, "src/pentest/__fixtures__/m2-dynamic-capture");
    return readNamesSafe(folder).filter((f) => f.endsWith(".capture.json")).map((f) => json(join(folder, f)) as Capture);
  };
  const recorded = (): string[] => {
    const sample = (json(join(root, "report-template/sample-capture.json")) as { target: { path: string } }).target.path;
    return ["calibration", ...[sample, ...captures().map((c) => c.target)].map((path) => path.replace(/^targets\//, ""))];
  };
  const scanOf = (app: string): Finding[] => {
    const scan = scans[app];
    if (!scan) throw new Error(`no committed scan of targets/${app}`);
    return scan().filter((f) => !removed.finding?.(app, f));
  };

  const count = (app: string, query: TreeQuery): number => {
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
      return passes.flatMap((p) => p.exchanges).filter((e) => path.test(new URL(e.url).pathname)).length;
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
  const named = fact.targets === "every" ? apps.names : fact.targets;
  const exact = "count" in fact.query ? fact.query.count : undefined;
  let between = 0;
  const each = named.flatMap((app) => {
    if (!apps.names.includes(app)) return [`targets/${app} does not exist`];
    const found = apps.matches(app, fact.query);
    between += found;
    if (fact.holds === "none") return found === 0 ? [] : [`targets/${app} has ${found} of what "${fact.says}" says it has none of`];
    if (found === 0) return [`targets/${app} has nothing of what "${fact.says}" says it has`];
    if (fact.atLeast !== undefined && found < fact.atLeast) return [`targets/${app} has ${found}, fewer than the ${fact.atLeast} that "${fact.says}" needs`];
    return exact !== undefined && found !== exact ? [`targets/${app} has ${found}, not the ${exact} that "${fact.says}" says`] : [];
  });
  return fact.total !== undefined && between !== fact.total ? [...each, `the applications hold ${between}, not the ${fact.total} that "${fact.says}" says`] : each;
}

/** Words a clause may hold beside its checked statements: what follows from them, and whether a scorer reads the thing. */
const CONNECTING = [
  "nothing is stated",
  "the check has nothing to compare there",
  "this probe has nothing to test in them",
  "neither problem is planted there",
  "it has nothing to report there",
  "there is no schema for this detector to read",
  "nothing can be judged there",
  "which is what the probe looks for",
  "its scan is not scored",
  "its test run is not scored",
  "its run is outside every scorer",
  "outside every scorer",
  "is outside every scorer",
  "is read by no scorer",
  "that no scored row keys on",
  "no planted example expects either, so losing them would change no score",
  "no positive answer-key row keys on it",
  "no planted example expects them from this rule",
  "no positive row keys on its id or its message",
  "no answer-key row carries its taxonomies",
] as const;

/** What the rest of those clauses says about the detector, the probe, the recorder or the scorers, not about an application. */
const ABOUT_SOMETHING_ELSE = [
  "This probe listens on a live connection, which the recording of web requests does not hold",
  "the probe uses a live connection that the recording of web requests does not hold",
  "the recorder keeps HTTP exchanges only, so no recorded run can replay the probe",
  "It needs a working credential of an automated account",
  "It needs a written description of the message and of its lasting effect",
  "the suite stays not assessed without an explicit webhook contract and effect oracle",
  "the image example that is scored uses it",
  "the detector weighs committed image and media files",
  "parseLighthouseFindings is run over recorded reports by unit suites",
] as const;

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

const mentionClauses = (entry: UnscoredProducer): string[] => [entry.why, entry.claim].flatMap((text) => text.split(/(?<=[.;])\s+/)).filter((clause) => MENTIONS.test(clause));
const statementsOf = (entry: UnscoredProducer): string[] => [...(entry.facts ?? []), ...(entry.unchecked ?? [])].map((s) => s.says);

/** Every way the entries' statements about the practice applications are unaccounted for or untrue, each naming its entry. */
function problems(apps: Applications, entries: readonly UnscoredProducer[]): string[] {
  const reviewed: readonly string[] = [...CONNECTING, ...ABOUT_SOMETHING_ELSE];
  return entries.flatMap((entry) => {
    const facts = entry.facts ?? [], unchecked = entry.unchecked ?? [];
    const said = statementsOf(entry);
    const own: string[] = [];
    for (const words of said) if (!entry.why.includes(words) && !entry.claim.includes(words)) own.push(`a statement is checked that the reason no longer makes: "${words}"`);
    for (const clause of mentionClauses(entry)) {
      for (const rest of uncovered(clause, said)) if (!reviewed.includes(rest)) own.push(`says something about an application that nothing checks: "${rest}"`);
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
    const rest = new Set(UNSCORED_PRODUCERS.flatMap((entry) => mentionClauses(entry).flatMap((clause) => uncovered(clause, statementsOf(entry)))));
    expect([...CONNECTING, ...ABOUT_SOMETHING_ELSE].filter((phrase) => !rest.has(phrase))).toEqual([]);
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
    expect(listed.map((u) => u.producerId)).toEqual([
      "mechanical:configuration:architecture-router",
      "m2:route-result-converters", "m2:route-result-converters",
      "m2:standup-provisioning", "m2:standup-provisioning",
      "detector:perf-code",
      "detector:supabase-performance-advisors",
    ]);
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
    for (const id of both) expect(found).toContainEqual(expect.stringMatching(new RegExp(`^${id}: says something about an application that nothing checks`)));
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
