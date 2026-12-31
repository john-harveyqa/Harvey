// #450 — dynamic validation: stand up a public repo LOCALLY and pen-test it (M2), so validation
// includes the tier that proves exploitability instead of only flagging shapes. Dynamic needs
// nothing from the repo owner — we bring our own local Supabase — so it belongs in validation.
//
// #508/#514 extend this to a COLD client that ships none of ATC's assets: migration discovery now
// finds nested `apps/*/supabase/migrations` (a monorepo's real schema, #508), Harvey provisions its
// OWN local stack and applies the CLIENT's migrations, seeds two tenants with a Harvey-owned generic
// seed (two-tenant-seed.ts), and runs Harvey's own pentest.ts. The client's own security suite is a
// BONUS signal, gated on proof it actually exercised the DB (never counted if it skipped, #508). If
// the client's migrations don't apply cleanly to a fresh stack, that is itself an M2 finding, never
// a silent skip (#514).
//
// This module is the TESTABLE core: the "can we even stand this up?" assessment, the provisioning
// plan, the seed derivation, the orchestration, and the M2 pass-artifact emission (#448). The actual
// Docker/supabase/build execution is behind the injected StandUpRunner seam (like RunContext.exec)
// so the decision logic runs offline. The live runner is now AUTONOMOUS — src/pentest/live-standup.ts
// (createLiveStandUp) really does `supabase start`, applies the client migrations, creates two auth
// users, seeds two tenants, and runs the PostgREST matrix with no operator step (#159/#161).

import { existsSync, readFileSync, realpathSync } from "node:fs";
import { basename, dirname, isAbsolute, join, relative, sep } from "node:path";
import { readBytesInside, readEntriesSafe, readFileInside, RefusedTargetFileError, type SafeDirEntry, statSafe, WalkedFolders } from "./fs-walk.js";
import { checkedTargetName, operatorFileName, targetRelativeName } from "./pentest/target-links.js";
import { encodedTargetPath } from "./scan/target-path-identity.js";
import { parseJsonObject } from "./workspaces.js";
import { buildPassArtifact, writeNotAssessedRecord, writePassArtifact } from "./audit-pass-artifact.js";
import { ingestPassArtifactReceipts } from "./audit-pass-artifact.js";
import { assertUniqueProducerExecutionReceipts, extendProducerExecutionReceipt, remapProducerExecutionReceiptFindingIds, type ProducerExecutionReceipt } from "./producer-execution-receipt.js";
import type { Finding } from "./findings.js";
import { mechanicalFinding } from "./scan/common.js";
import { heldRedactor, NOTHING_REMOVED, redactTerminalText, stripTerminalControls } from "./terminal-controls.js";
import { childOutputExcerpt, childOutputText, joinedExcerpt, pathSpellings, relativizeChildOutput } from "./terminal-text.js";
import { environmentCredentialValues, hideQuotedValuesThrough, isOrdinaryHeld, redactSecretsKeepingNames, redactSecretsWithoutQuotedValues } from "./secret-redact.js";
import { identityDoorOutcomes, reconcileIdentityRowsWithDoors } from "./pentest/identity-classes.js";
import { redactArtifact } from "./pentest/report.js";
import { settleOutcomes } from "./pentest/surface-outcomes.js";
import { buildScopeLedger, type AppBehaviorProbed, type ScopeRow } from "./pentest/scope-ledger.js";
import { buildM2ScopeProject, type SurfaceOutcome } from "./m2-scope-receipt.js";
import { readDriftPassEvidence, type DriftPassEvidence } from "./scan/supabase-drift.js";
import { buildTwoTenantSeed, type SeedSkip, type TwoTenantSeed } from "./pentest/two-tenant-seed.js";

// The facts about a repo that decide whether — and how fully — we can stand it up for M2.
export interface RepoLayout {
  migrationDirs: string[]; // every supabase/migrations dir with ≥1 .sql (top-level AND nested apps/*) — the RLS surface to apply
  schemaFiles: string[]; // #574 — standalone schema .sql files (root schema.sql / conventional) used when there is NO migrations dir (Vite/no-code exports ship one committed schema)
  scripts: Record<string, string>; // package.json scripts (dev/build/start let us run the app)
  externalSeamDeps: string[]; // deps naming a separate backend we can't stand up locally
  manifestNote?: string; // GitLab #1681: package.json exists but could not be read, so scripts/deps above are empty by default, not by observation
  // GitLab #2954: the schema sources found but not read (a folder or file whose real path leaves the audited tree, or a file
  // that is not a regular file), each already client text: the name relative to the audited tree and encoded, then the cause.
  refusedSources?: string[];
  // 127-R1-1: a second path to a project already found (the same real app folder and migrations folder), stood up once.
  aliasedSources?: string[];
}

// Deps that imply a SEPARATE backend service the app calls — cross-service seam probes need it, and
// we can't stand it up from this repo. Not a hard blocker (core RLS still works); a disclosed limit.
// Extend per engagement — kept small and explicit rather than guessing.
const EXTERNAL_SEAM_DEP = /^(@aws-sdk\/|@pinecone-database\/|@qdrant\/|weaviate-|@elastic\/)/;

// Dirs a bounded migration walk never descends into — build output, deps, VCS internals.
const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "build", ".next", "coverage", ".turbo", ".vercel"]);

export type Coverage = "full" | "postgrest-only" | "none";

interface StandUpVerdict {
  canStandUp: boolean; // can we stand up the DB at all? (false ⇒ no migrations, nothing to probe)
  coverage: Coverage; // full = app + DB; postgrest-only = DB but app not runnable; none = can't stand up
  reason: string;
  limitations: string[]; // reduced-coverage disclosures — never a silent drop (the repo's fail-loud rule)
}

// GitLab #2954: the schema the stand-up applies, seeds from and describes is read only from inside the AUDITED TREE (the
// root the runner audits: the checkout root, else the target), never from the folder handed in. A listed folder or file whose
// real path leaves that tree, or whose real path is not computed, is not followed or read, and neither is a file that is not
// a regular file (a FIFO would block the read). Each is named as found, relative to the tree and encoded, with its true cause,
// so a refused `supabase/migrations` reads as present and not read, never as a project with no migrations. A link that does
// not resolve at all is not listed by readEntriesSafe and still reads as absent (GitLab #2963).
interface RefusedSource {
  path: string; // identifies the source: two withheld names can read alike, and each is still listed
  text: string;
  migrations: boolean; // a refused Supabase migrations source: the standalone schema-file fallback must not stand in for it
}

type Containment = "inside" | "outside" | "unresolved";

function containment(tree: string, path: string): Containment {
  let rel: string;
  try {
    rel = relative(realpathSync.native(tree), realpathSync.native(path));
  } catch {
    return "unresolved";
  }
  return rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel) ? "outside" : "inside";
}

const CAUSE: Record<Exclude<Containment, "inside">, string> = {
  outside: "present, a link that leaves the audited tree, not read",
  unresolved: "present, its real path could not be resolved, not read",
};
const NOT_REGULAR = "present, not a regular file (a FIFO, socket or device), not read";
// 127-R1-3: a folder is not a FIFO, socket or device; a caller that looks for a file treats one as no file at all.
const FOLDER = "present, a folder, not a file, not read";

// GitLab #3489: a refused or aliased source's name is withheld when a redactor would change it as written, because the
// percent-encoding hides a credential's shape from every later pass. No stand-up exists yet, so it holds no values.
const sourceName = (tree: string, path: string): string => checkedTargetName(tree, path, heldNameMask([]));

// Why the file at `path` is not read, or undefined when it is a regular file inside the tree. Nothing is opened here.
function refusedFileCause(tree: string, path: string): string | undefined {
  const where = containment(tree, path);
  if (where !== "inside") return CAUSE[where];
  let stat;
  try {
    stat = statSafe(path);
  } catch {
    return CAUSE.unresolved;
  }
  if (stat?.isFile()) return undefined;
  return stat?.isDirectory() ? FOLDER : NOT_REGULAR;
}

// 127-R1-2 / 127-R2-1 / 127-S3-1: a standalone schema file is applied with `psql -f`, and psql runs a backslash command from
// it (an include resolved beside Harvey's copy, a shell escape on the operator's host). How psql reads a backslash depends on
// its lexer and on server state the file itself can change (the string-escape setting, the client encoding, whether COPY
// mode started), so no reading from outside can say which backslash psql would run. psql runs no command from a file that
// holds no backslash at all, whatever its state. So the file is applied only when its BYTES hold no backslash (0x5C) except
// on a line that is, in full, one of pg_dump's two marker lines (`\restrict <key>` or `\unrestrict <key>`, one space, a key
// of ASCII letters and digits, nothing else; lines split on LF, one trailing CR allowed), and no NUL byte. The bytes are not
// decoded, so a Latin-1 comment is applied as written. The cost, by design until GitLab #2962 replaces the apply path: a dump
// with table data in COPY form (its null markers and end lines are backslashes) and a schema with a backslash in a string,
// a comment or a function body are NOT ASSESSED. Migration files are not checked: Supabase applies them itself, with no
// client-tool command processing, so a backslash there is a real failure to apply, which is the M2-PROVISION-MIGRATE finding.
const MARKER_LINE = /^\\(?:restrict|unrestrict) [A-Za-z0-9]+$/;
const BACKSLASH_CAUSE = "uses a backslash, which the database client can read as one of its own commands; the audit applies a standalone schema file only when it holds none (the two pg_dump marker lines apart)";

/** Why a standalone schema file is not applied, as a phrase for client text, or undefined when it may be (see above). */
export function schemaFileRefusal(bytes: Buffer): string | undefined {
  if (bytes.includes(0)) return "holds a NUL byte, so it is not schema text the audit applies";
  if (!bytes.includes(0x5c)) return undefined;
  let start = 0;
  while (start <= bytes.length) {
    const lf = bytes.indexOf(0x0a, start);
    const end = lf < 0 ? bytes.length : lf;
    const line = bytes.subarray(start, end);
    if (line.includes(0x5c)) {
      const body = line.length && line[line.length - 1] === 0x0d ? line.subarray(0, line.length - 1) : line;
      if (!MARKER_LINE.test(body.toString("latin1"))) return BACKSLASH_CAUSE;
    }
    if (lf < 0) break;
    start = lf + 1;
  }
  return undefined;
}

const isMigrationsDir = (dir: string): boolean => basename(dir) === "migrations" && basename(dirname(dir)) === "supabase";

function realOrSelf(path: string): string {
  try {
    return realpathSync.native(path);
  } catch {
    return path;
  }
}

// #508 — a monorepo's real migrations live under apps/*/supabase/migrations, not the (empty)
// top-level supabase/migrations. Bounded recursive walk finding every `supabase/migrations` dir
// holding ≥1 .sql, skipping build/dep/VCS dirs so the scan is cheap and can't wander. Depth is
// capped because a Supabase project's migrations are near the app root, never buried deep.
// GitLab #2954: `tree` is the audited tree (default: `targetDir`). A folder link that leaves it is named in `refused` and
// not descended; a migrations folder holding a .sql file that is refused is not applied at all, because a schema missing
// one of its migrations is not the project's; a link back into the walk (a loop) is not descended twice (WalkedFolders).
// 127-R1-1: two paths are one only when they are the same PROJECT, the real app folder with the real migrations folder, so
// two apps that share one schema folder through links are each stood up with their own app folder; a second path to the same
// project is stood up once and named in `aliased`.
export function discoverMigrationDirs(targetDir: string, opts: { tree?: string; refused?: RefusedSource[]; aliased?: string[]; maxDepth?: number } = {}): string[] {
  const { tree = targetDir, refused = [], aliased = [], maxDepth = 5 } = opts;
  const found: string[] = [];
  const walked = new WalkedFolders(targetDir);
  const walk = (dir: string, depth: number): void => {
    let entries: SafeDirEntry[];
    try {
      entries = readEntriesSafe(dir).entries;
    } catch {
      return; // unreadable dir — nothing to discover here
    }
    if (isMigrationsDir(dir)) {
      const sql = entries.filter((e) => !e.isDirectory && e.name.endsWith(".sql"));
      const notRead = sql.flatMap((e) => {
        const cause = refusedFileCause(tree, e.path);
        return cause ? [{ path: e.path, text: `${sourceName(tree, e.path)} (${cause}, so ${sourceName(tree, dir)}/ was not applied: a schema missing one of its migrations is not the project's)`, migrations: true }] : [];
      });
      if (notRead.length) refused.push(...notRead);
      else if (sql.length) found.push(dir);
      return; // a migrations dir has no nested migrations dirs to find
    }
    if (depth >= maxDepth) return;
    for (const e of entries) {
      if (!e.isDirectory || SKIP_DIRS.has(e.name)) continue;
      if (e.isLink) {
        const where = containment(tree, e.path);
        if (where !== "inside") {
          refused.push({ path: e.path, text: `${sourceName(tree, e.path)}/ (${CAUSE[where]})`, migrations: e.name === "supabase" || isMigrationsDir(e.path) });
          continue;
        }
      }
      if (walked.enter(e)) walk(e.path, depth + 1);
    }
  };
  walk(targetDir, 0);
  const seen = new Map<string, string>();
  return found.sort().filter((dir) => {
    const project = `${realOrSelf(join(dir, "..", ".."))}\0${realOrSelf(dir)}`;
    const first = seen.get(project);
    if (first === undefined) {
      seen.set(project, dir);
      return true;
    }
    aliased.push(`${sourceName(tree, dir)}/ (a second path to the project at ${sourceName(tree, join(first, "..", ".."))}/, stood up once there)`);
    return false;
  });
}

// #574 — conventional locations a single committed schema lives in when a target has no
// supabase/migrations dir (Vite / v0 / Lovable / Bolt exports commit one root schema.sql). Probed in
// order; the first that exists AND declares a table is the schema fed to the local stack.
const SCHEMA_FILE_CANDIDATES = [
  "schema.sql",
  "db/schema.sql",
  "sql/schema.sql",
  "database/schema.sql",
  "supabase/schema.sql",
  "prisma/schema.sql",
];

function declaresTable(file: string, tree?: string): boolean {
  try {
    return /create\s+table/i.test(tree === undefined ? readFileSync(file, "utf8") : readFileInside(tree, file));
  } catch {
    return false;
  }
}

// Find the standalone schema .sql file(s) to apply when there is NO migrations dir. Tries the
// conventional paths first; failing that, a bounded shallow scan for any *.sql (not a seed file,
// not inside a migrations dir) that declares a table. Returns [] for a genuinely schema-less repo —
// the caller then records an honest NO-GO listing what it probed. `probed` reports the locations
// checked so a NO-GO can name them.
// GitLab #2954: `scope` holds the reads to the audited tree for the stand-up (readRepoLayout); a file or folder link refused
// is named in `scope.refused`. Without it (M10's schema tier, src/audit-runners.ts) no read is held to a tree, as before; a
// link back into the walk (a loop) is descended once either way (WalkedFolders).
export function discoverSchemaFiles(targetDir: string, maxDepth = 3, scope?: { tree: string; refused: RefusedSource[] }): { files: string[]; probed: string[] } {
  const probed: string[] = [...SCHEMA_FILE_CANDIDATES];
  // 127-R1-3: a folder at a schema path is no schema file, as before; 127-R1-2: neither is a file psql would run commands from.
  const admitted = (p: string): boolean => {
    if (!scope) return true;
    let cause = refusedFileCause(scope.tree, p);
    if (cause === FOLDER) return false;
    if (!cause && declaresTable(p, scope.tree)) {
      const refusal = schemaFileRefusal(readBytesInside(scope.tree, p));
      if (refusal) cause = `present, ${refusal}, not applied`;
    }
    if (cause) scope.refused.push({ path: p, text: `${sourceName(scope.tree, p)} (${cause})`, migrations: false });
    return !cause;
  };
  const conventional = SCHEMA_FILE_CANDIDATES.map((rel) => join(targetDir, rel)).filter((p) => existsSync(p) && admitted(p) && declaresTable(p, scope?.tree));
  if (conventional.length) return { files: conventional.sort(), probed };
  const found: string[] = [];
  const walked = new WalkedFolders(targetDir);
  const walk = (dir: string, depth: number): void => {
    let entries: SafeDirEntry[];
    try {
      entries = readEntriesSafe(dir).entries;
    } catch {
      return;
    }
    for (const e of entries) {
      const p = join(dir, e.name);
      if (e.isDirectory) {
        if (SKIP_DIRS.has(e.name) || e.name === "migrations" || depth >= maxDepth) continue;
        if (scope && e.isLink) {
          const where = containment(scope.tree, p);
          if (where !== "inside") {
            scope.refused.push({ path: p, text: `${sourceName(scope.tree, p)}/ (${CAUSE[where]})`, migrations: false });
            continue;
          }
        }
        if (walked.enter(e)) walk(p, depth + 1);
      } else if (e.name.endsWith(".sql") && !/seed/i.test(e.name) && admitted(p) && declaresTable(p, scope?.tree)) {
        found.push(p);
      }
    }
  };
  walk(targetDir, 0);
  probed.push(`shallow *.sql scan (depth ≤ ${maxDepth}, excluding migrations/ and seed files)`);
  return { files: found.sort(), probed };
}

// GitLab #2954: the one sentence naming every folder or file that was found and not read, for the M2 row and scope ledger.
const REFUSED_NAMED = 10;
const named = (items: readonly string[]): string => `${items.slice(0, REFUSED_NAMED).join("; ")}${items.length > REFUSED_NAMED ? `; +${items.length - REFUSED_NAMED} more` : ""}`;
function refusedSourcesNote(refused: readonly string[]): string {
  return `folders or files found and not read, so nothing behind them was applied to the local stack, seeded or probed: ${named(refused)}`;
}

// What the M2 row carries about the layout's sources beyond what was stood up: the refused ones, and (127-R1-1) a second path
// to a project that was stood up once under its first path.
function sourcesNote(layout: RepoLayout): string | undefined {
  const parts = [
    ...(layout.refusedSources?.length ? [refusedSourcesNote(layout.refusedSources)] : []),
    ...(layout.aliasedSources?.length ? [`folders stood up once under another path to the same project: ${named(layout.aliasedSources)}`] : []),
  ];
  return parts.length ? parts.join("; ") : undefined;
}

// The scope ledger row (M2-SCOPE-RECONSTRUCTION) for those sources on a run that did stand up: the reconstruction it
// describes is missing them, so the statement says so beside what was replayed.
// GitLab #2946 (388-R1-1): the same for the example environment files and source folders the stand-up's environment readers
// refused. The row goes into the scope statement and the sentence into the pass summary the M2 row names, so a run whose
// app booted without them does not read as an ordinary pass. Coverage is left as probed: the routes and the matrix did run.
export function environmentSourcesRow(note: string | undefined): ScopeRow[] {
  return note ? [{ surface: "example environment files or source folders found and not read", status: "not probed", detail: note }] : [];
}

function refusedSourcesRows(layout: RepoLayout): ScopeRow[] {
  const refused = layout.refusedSources ?? [];
  return refused.length ? [{ surface: "folders or files found and not read", status: "not probed", detail: refusedSourcesNote(refused) }] : [];
}

// The decision: given a repo's layout, can we stand it up, and how fully?
// GitLab #3481: the limitations reach client text, so a file in them is named against `tree`, the audited tree the layout was
// read under; `alsoMasks` is the stand-up's redaction, once there is one (GitLab #3480, heldNameMask).
export function assessStandUpAbility(layout: RepoLayout, tree: string, alsoMasks?: (name: string) => string): StandUpVerdict {
  if (layout.migrationDirs.length === 0 && layout.schemaFiles.length === 0) {
    const refused = layout.refusedSources ?? [];
    return {
      canStandUp: false,
      coverage: "none",
      // GitLab #2954: a source that was found and refused is the reason, never "no schema": the project's schema is NOT
      // ASSESSED, which is not the same as a project without one.
      reason: refused.length
        ? `no schema was applied to a local stack: ${refusedSourcesNote(refused)}. The project's schema and its RLS surface are NOT ASSESSED; this is not a finding that the project has no migrations`
        : `no schema to apply to a local stack (no supabase/migrations top-level or nested apps/*, and no standalone schema .sql) — nothing to provision, so there is no RLS surface to probe. Probed: supabase/migrations, ${SCHEMA_FILE_CANDIDATES.join(", ")}, and a shallow *.sql scan`,
      limitations: layout.manifestNote ? [layout.manifestNote] : [],
    };
  }
  const limitations: string[] = layout.manifestNote ? [layout.manifestNote] : [];
  if (layout.migrationDirs.length === 0 && layout.schemaFiles.length > 0) {
    limitations.push(`no supabase/migrations dir — applying the standalone schema file(s) directly to the local stack: ${layout.schemaFiles.map((file) => operatorFileName(tree, file, alsoMasks)).join(", ")} (#574)`);
  }
  const canRunApp = Boolean(layout.scripts.dev || layout.scripts.build || layout.scripts.start);
  if (!canRunApp) {
    limitations.push(`${layout.manifestNote ? "no dev/build/start script could be read from the unreadable package.json" : "no dev/build/start script"} — the app can't be run, so custom API-route and seam probes are skipped; the PostgREST RLS matrix still runs against the local DB`);
  }
  if (layout.externalSeamDeps.length) {
    limitations.push(`depends on external backend(s) we can't stand up locally (${layout.externalSeamDeps.join(", ")}) — cross-service seam probes are skipped`);
  }
  if (layout.migrationDirs.length > 1) {
    limitations.push(`${layout.migrationDirs.length} separate Supabase projects discovered (${layout.migrationDirs.map((d) => basename(join(d, "..", ".."))).join(", ")}) — each is a distinct backend; stand up and probe each in turn`);
  }
  return {
    canStandUp: true,
    coverage: canRunApp ? "full" : "postgrest-only",
    reason: canRunApp ? "stand-up-able: local Supabase + app run" : "stand-up-able for PostgREST RLS probing (the app is not runnable)",
    limitations,
  };
}

// Read the layout facts off a target directory.
// GitLab #2954: `tree` is the audited tree `targetDir` belongs to (the checkout root, else the target itself); every read is
// held to it. A target folder whose real path leaves it is named and nothing under it is read.
export function readRepoLayout(targetDir: string, tree: string = targetDir): RepoLayout {
  const where = containment(tree, targetDir);
  if (where !== "inside") {
    return { migrationDirs: [], schemaFiles: [], scripts: {}, externalSeamDeps: [], refusedSources: [`${sourceName(tree, targetDir)}/ (${CAUSE[where]})`] };
  }
  let scripts: Record<string, string> = {};
  let deps: string[] = [];
  let manifestNote: string | undefined;
  const pkgPath = join(targetDir, "package.json");
  if (existsSync(pkgPath)) {
    let text: string | undefined;
    try {
      text = readFileInside(tree, pkgPath);
    } catch (error) {
      if (!(error instanceof RefusedTargetFileError)) throw error;
    }
    const pkg = text === undefined ? undefined : parseJsonObject(text);
    if (text === undefined) manifestNote = `package.json is ${refusedFileCause(tree, pkgPath) ?? "present, not read"}, so its dev/build/start scripts and dependencies were not read`;
    else if (!pkg) manifestNote = "package.json is not a JSON object (invalid JSON or the wrong shape), so its dev/build/start scripts and dependencies were not read";
    else {
      const section = (value: unknown): Record<string, unknown> | undefined => (typeof value === "object" && value !== null && !Array.isArray(value) ? value as Record<string, unknown> : undefined);
      const declaredScripts = section(pkg.scripts);
      const declaredDeps = section(pkg.dependencies);
      if ((pkg.scripts !== undefined && !declaredScripts) || (pkg.dependencies !== undefined && !declaredDeps)) manifestNote = "package.json has a scripts or dependencies section that is not an object, so that section was not read";
      scripts = Object.fromEntries(Object.entries(declaredScripts ?? {}).filter((entry): entry is [string, string] => typeof entry[1] === "string"));
      deps = Object.keys(declaredDeps ?? {});
    }
  }
  // Migrations take precedence; only a target with NO migrations dir falls back to a standalone
  // schema file (#574), so the two are never both applied.
  // GitLab #2954: nor does a schema file stand in for a migrations source that was found and refused.
  const refused: RefusedSource[] = [];
  const aliasedSources: string[] = [];
  const migrationDirs = discoverMigrationDirs(targetDir, { tree, refused, aliased: aliasedSources });
  const schemaFiles = migrationDirs.length === 0 && !refused.some((r) => r.migrations) ? discoverSchemaFiles(targetDir, 3, { tree, refused }).files : [];
  const refusedSources = [...new Map(refused.map((r) => [`${r.path}\0${r.text}`, r.text])).values()];
  return { migrationDirs, schemaFiles, scripts, externalSeamDeps: deps.filter((d) => EXTERNAL_SEAM_DEP.test(d)), ...(manifestNote ? { manifestNote } : {}), ...(refusedSources.length ? { refusedSources } : {}), ...(aliasedSources.length ? { aliasedSources } : {}) };
}

// Concatenate every discovered migration dir's SQL, in dir + filename order, so the seed derivation
// (buildTwoTenantSeed) sees the whole schema. Deterministic ordering keeps the seed stable.
// GitLab #2954: each file is read through readFileInside held to the audited tree, so one swapped for a link out or a FIFO
// after discovery throws instead of being read.
// 127-R1-3: the files are listed as discovery lists them, a folder named *.sql left out (migrationSqlFiles).
function readMigrationSql(migrationDirs: string[], tree: string): string {
  const parts: string[] = [];
  for (const dir of migrationDirs) {
    for (const f of migrationSqlFiles(dir)) parts.push(readFileInside(tree, join(dir, f)));
  }
  return parts.join("\n");
}

/** The .sql names in a migrations folder that are not folders, sorted: the listing discovery, the seed and the stand-up's copy share. */
export function migrationSqlFiles(dir: string): string[] {
  return readEntriesSafe(dir).entries.filter((e) => !e.isDirectory && e.name.endsWith(".sql")).map((e) => e.name).sort();
}

// The concatenated schema for a layout: its migrations if it has them, else its standalone schema
// file(s) (#574). This is what the seed derivation sees and what the live runner applies.
// `tree`: the audited tree the layout was read under (readRepoLayout's).
export function readSchemaSql(layout: RepoLayout, tree: string): string {
  if (layout.migrationDirs.length) return readMigrationSql(layout.migrationDirs, tree);
  return layout.schemaFiles.map((f) => readFileInside(tree, f)).join("\n");
}

// ---- provisioning plan (#514) ----------------------------------------------

export interface ProvisioningStep {
  kind: "start" | "apply-migrations" | "seed" | "pentest";
  detail: string;
}

export interface ProvisioningPlan {
  projectRoot: string; // #574 — the target dir; the live runner's workdir when there is no supabase/migrations to derive it from
  migrationDirs: string[]; // the client migrations the live runner applies to the fresh stack
  schemaFiles: string[]; // #574 — standalone schema files applied via psql when there is no migrations dir
  seed: TwoTenantSeed; // the Harvey-owned two-tenant seed derived from those migrations
  steps: ProvisioningStep[];
  tables: string; // HARVEY_TABLES spec for pentest.ts (name:tenantKey list) — the pentest wiring
}

// Build the ordered plan that stands up a Harvey-owned stack for a cold client: start → apply the
// client's own migrations → seed two tenants generically → run Harvey's pentest.ts. Pure: the live
// runner executes each step; this just assembles what to do and the seed to do it with.
export function buildProvisioningPlan(layout: RepoLayout, migrationSql: string, projectRoot: string): ProvisioningPlan {
  const seed = buildTwoTenantSeed(migrationSql);
  const applyDetail = layout.migrationDirs.length
    ? `apply the client's ${layout.migrationDirs.length} migration dir(s): ${layout.migrationDirs.join(", ")}`
    : `apply the standalone schema file(s) via psql (no migrations dir): ${layout.schemaFiles.join(", ")}`;
  const steps: ProvisioningStep[] = [
    { kind: "start", detail: "supabase start — a Harvey-owned local stack (the client provides no DB)" },
    { kind: "apply-migrations", detail: applyDetail },
    { kind: "seed", detail: `seed two ${seed.dataModel === "user" ? "users" : "tenants"} across ${seed.scopedTables.length} scoped table(s)${seed.warnings.length ? ` (warnings: ${seed.warnings.length})` : ""}` },
    { kind: "pentest", detail: "run Harvey's own pentest.ts against the stood-up stack (the mechanism; the client's suite is only a bonus)" },
  ];
  return { projectRoot, migrationDirs: layout.migrationDirs, schemaFiles: layout.schemaFiles, seed, steps, tables: seed.tablesSpec };
}

// ---- the client's OWN security suite: a bonus signal, gated on it not skipping (#508) ------------

export interface ClientSecuritySuite {
  present: boolean;
  command: string[]; // how the live runner invokes it
  detail: string; // human note of what/where it is
  envGate?: string; // an env var the suite gates its DB-backed tests behind (e.g. CROSS_TENANT_FIXTURES)
}

const SECURITY_SCRIPT = /(cross.?tenant|isolation|security|pentest|rls)/i;
const SECURITY_TEST_DIRS = [join("tests", "security"), join("test", "security"), join("e2e", "security")];

// Detect whether the client ships its own cross-tenant/security suite. Presence only — the live DB
// creds and the decision to run it are the operator's; this just tells the runner there's a bonus
// signal to try. Returns present:false with no command when nothing matches.
export function detectClientSecuritySuite(targetDir: string): ClientSecuritySuite {
  const pkgPath = join(targetDir, "package.json");
  if (existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(readFileSync(pkgPath, "utf8")) as { scripts?: Record<string, string> };
      const script = Object.keys(pkg.scripts ?? {}).find((s) => SECURITY_SCRIPT.test(s));
      if (script) return { present: true, command: ["npm", "run", script], detail: `package.json script "${script}"` };
    } catch { /* not JSON — fall through to dir probe */ }
  }
  const dir = SECURITY_TEST_DIRS.find((d) => existsSync(join(targetDir, d)));
  if (dir) return { present: true, command: ["npx", "vitest", "run", dir], detail: `test directory ${dir}` };
  return { present: false, command: [], detail: "no client security/cross-tenant suite found" };
}

// Did the client's suite actually EXERCISE the DB, or did its DB-backed tests skip (the ATC failure:
// the meaningful assertion is it.skip unless CROSS_TENANT_FIXTURES=true with seeded creds)? Parse the
// runner's pass/skip/fail counts. Anything that executed (passed OR failed) proves it exercised; only
// skips (or nothing) proves it did not. A suite that skipped is NEVER counted as M2 evidence (#508).
export function interpretClientSuiteRun(output: string): { exercised: boolean; reason: string } {
  const num = (re: RegExp): number => {
    const m = output.match(re);
    return m ? Number(m[1]) : 0;
  };
  const passed = num(/(\d+) passed/);
  const failed = num(/(\d+) failed/);
  const skipped = num(/(\d+) skipped/);
  const executed = passed + failed;
  if (executed > 0) return { exercised: true, reason: `${passed} passed, ${failed} failed — the suite ran against the DB` };
  if (skipped > 0) return { exercised: false, reason: `${skipped} skipped, 0 executed — the DB-backed tests were gated off (likely a fixtures/creds env gate); not counted as evidence` };
  return { exercised: false, reason: "no tests executed and none reported skipped — could not confirm the suite exercised the DB; not counted as evidence" };
}

// ---- findings synthesized by the provisioning path -------------------------

// #514 — the client's migrations not applying to a fresh local stack is a real M2 finding (the app
// is not reproducibly provisionable), captured with the failure, not swallowed as an environment gap.
function migrationApplyFinding(location: string, output: string): Finding {
  return mechanicalFinding({
    id: "M2-PROVISION-MIGRATE",
    title: "Client migrations do not apply cleanly to a fresh local stack",
    severity: "Medium",
    category: "Dynamic pen-test (M2)",
    taxonomy: "M2 — Provisioning / reproducibility",
    location,
    evidence: `Applying the discovered migrations to a fresh \`supabase start\` stack failed:\n${output.slice(0, 500)}`,
    impact: "The schema is not reproducibly provisionable from its own migrations, so a from-scratch environment (CI, a new engineer, disaster recovery, or this pen-test) cannot be stood up. It also blocks dynamic isolation probing.",
    fix: "Make the migration set apply cleanly to an empty database (ordering, missing extensions, or environment-specific objects). Verify with `supabase db reset` on a clean stack.",
    precisionTier: "high",
  });
}

// A client's OWN cross-tenant/security test failing against the seeded stack is direct dynamic
// evidence — surfaced as an M2 finding, distinct from Harvey's independent pentest.ts findings.
function clientSuiteFailureFinding(location: string, output: string): Finding {
  return mechanicalFinding({
    id: "M2-CLIENT-SUITE",
    title: "Client's own cross-tenant/security suite failed against the seeded two-tenant stack",
    severity: "High",
    category: "Dynamic pen-test (M2)",
    taxonomy: "M2 — Tenant isolation",
    location,
    evidence: `The client's own security suite executed (did not skip) and reported failures:\n${output.slice(0, 500)}`,
    impact: "The client's own isolation assertions fail on a clean seeded stack — a cross-tenant leak the client's tests already encode but that is not holding.",
    fix: "Investigate the failing assertions; they encode the client's own tenancy invariants.",
    precisionTier: "high",
  });
}

// #1672 — a dependency the stand-up REMOVED from the manifest before installing, so the app could
// boot at all. Operator ruling 2026-07-31: the prune is allowed, and it must be visible in the
// output. A stand-up that quietly drops dependencies is probing a codebase that does not exist.
export interface PrunedDep {
  name: string;
  spec: string;
  reason: string;
}

// GitLab #1461 — the app-route and seam replays need a running app. When it did not run, the reason
// (a failed build, an occupied port, no server surface) used to reach only the stand-up's console
// `limitation:` lines, and the deliverable carried no app-route row at all: MEASURED 2026-10-27 on a
// live stand-up of a vuln-seam-app copy whose route did not compile, the assembled M2 rows named the
// four app-behaviour suites as not probed and said nothing about the twelve replay classes.
// GitLab #1908 — `refused`: the app did serve, and Harvey refused it before any probe (app-bind.ts).
// 266-S1-4 — the reason, not this row, says whether the stop was confirmed: a process the app started
// outside its own process group can outlive it.
function appRouteNotRunFinding(location: string, coverage: string, reason: string, refused = false): Finding {
  return mechanicalFinding({
    // None of the replays sent a request: the step did not run (GitLab#3045).
    coverageClass: "core-not-run",
    id: "M2-APP-ROUTE-COVERAGE",
    title: refused ? "App-route/seam probes: not run, Harvey refused to probe the application" : "App-route/seam probes: not run, the application did not serve",
    severity: "Info",
    category: "Dynamic pen-test (M2)",
    taxonomy: "M2 — Scope disclosure",
    location,
    evidence: `NOT ASSESSED: the app-route and inter-service seam replays (rate limiting, missing auth, object-level authorization, CSRF, mass assignment, admin-function access, shadow API versions, cross-user caching, and service-to-service trust) need the target application running, and ${refused ? "Harvey refused to probe it" : "it was not"}, so none of them sent a request. Coverage was ${coverage}. Reason: ${reason}`,
    impact: "On an application whose API routes are the tenancy and authorization gate, these classes are the M2 surface. A run that never reached them has not assessed them, which is different from assessing them and finding nothing.",
    fix: "Resolve the reason above (fix the build, free the port, or supply the start command) and re-run the M2 stand-up.",
    precisionTier: "high",
    confidence: "N/A",
  });
}

// The disclosure the ruling's condition requires: `confidence: "N/A"` so it lands in the rendered
// report's "Checked & ruled out (not applicable)" section, naming EVERY pruned dependency and why,
// rather than living only in the stand-up log.
function prunedDepsFinding(manifest: string, pruned: PrunedDep[]): Finding {
  return mechanicalFinding({
    // The stand-up ran, on the app minus the dependencies it had to drop to boot: a limit of the method (GitLab#3045).
    coverageClass: "method-limit",
    id: "M2-DEPPRUNE-00",
    title: `Dependencies removed from the manifest before the live stand-up could install (${pruned.length})`,
    severity: "Info",
    category: "Dynamic pen-test (M2)",
    taxonomy: "M2 — Scope disclosure",
    location: manifest,
    evidence: `The app under test was NOT installed from its manifest as committed. ${pruned.length} declared dependenc${pruned.length === 1 ? "y was" : "ies were"} removed before \`npm install\` so the app could boot: ${pruned
      .map((d) => `"${d.name}": "${d.spec}" (${d.reason})`)
      .join("; ")}. Every M2 result in this report therefore describes the app MINUS ${pruned.length === 1 ? "that dependency" : "those dependencies"}; any behaviour they would have contributed at runtime was not exercised. The static supply-chain tier still reads the unmodified manifest, so their presence is assessed there.`,
    impact:
      "A live probe is only evidence about the code it actually ran. A dependency dropped to make the install succeed is a silent narrowing of the target unless it is stated, and a narrowed target reads exactly like a clean one.",
    fix: "If a pruned dependency is a deliberate scan fixture, nothing to change. If it is real application code, the M2 verdict for any route touching it describes the app without that dependency — resolve the dependency and re-run the stand-up.",
    precisionTier: "high",
    confidence: "N/A",
  });
}

// The live-execution seam. The real runner shells out to `supabase start`, applies the client
// migrations, seeds two tenants, runs the app, drives pentest.ts, and (bonus) the client's own
// suite; a test injects a fake. `pentest` returns the M2 findings so the harness can bank them.
export interface StandUpResult {
  ok: boolean;
  output: string;
  // true ⇒ the DB engine came up but the CLIENT's migrations failed to apply. Distinguishes a real
  // M2 finding (schema won't provision) from an operator/env gap (Docker/CLI missing ⇒ ok:false,
  // this false) so the former emits evidence and the latter honestly records requires-live-run.
  migrationApplyFailed?: boolean;
  // true ⇒ the client's migrations applied cleanly but HARVEY'S OWN two-tenant seed.sql failed. A
  // harness/seed issue (#598), NOT a client schema defect — must never surface as M2-PROVISION-
  // MIGRATE. Recorded as a distinct, honest reason (requires-live-run), never a false client finding.
  seedApplyFailed?: boolean;
  // #649 — tables the per-table SAVEPOINT seed had to skip (a bespoke cross-column CHECK a generic
  // seed can't satisfy). The rest seeded and were probed; these are disclosed (fail-loud) and were
  // NOT probed for cross-tenant isolation. Never a silent narrowing of the surface.
  seedSkips?: SeedSkip[];
  // #875 — the target checkout's commit, so the scope disclosure names WHICH schema was replayed.
  // Absent ⇒ the disclosure says the revision was not captured, never that it does not matter.
  revision?: string;
  // GitLab #2418: git's or the launcher's reason, when git refused to read the target rather than answering that it is
  // not a repository. The scope statement names it instead of "not a git checkout".
  revisionRefusal?: string;
  // #1743 — facts about the stand-up itself that the scope statement must state (e.g. an extension
  // Harvey enabled to mirror the hosted default), so a verdict is read against the stack as built.
  reconstructionNotes?: string[];
  // #876/#877 — surface + identity-class rows the runner observed (which access paths and which API
  // surfaces this stand-up could exercise, and which it could not). Folded into the scope ledger.
  scopeRows?: ScopeRow[];
  // GitLab #3002 — what the stand-up's own steps reported for the families they wrote rows for (storage object seeding).
  surfaceOutcomes?: SurfaceOutcome[];
  // #907 — scoped tables with a soft-delete column the data-residue probe received; when present the
  // scope ledger's DATA_RESIDUE_ROW flips from "not probed" to "probed" for the soft-delete class.
  softDeleteTables?: string[];
}

export interface StandUpRunner {
  standUpDb: (targetDir: string, plan: ProvisioningPlan) => StandUpResult;
  // GitLab #1784 — `manifestNote`: the app's own package.json could not be read as a JSON object.
  // GitLab #1908 — `refused`: the app served, and Harvey refused it unprobed (see app-bind.ts).
  // 438-S6-1 — `installNote`: --checkout-root let the install's copy take a root above the target (checkoutRootCopyNote), or
  // the install left processes running (GitLab #4049).
  runApp: (targetDir: string) => { ok: boolean; output: string; prunedDeps?: PrunedDep[]; manifestNote?: string; refused?: boolean; installNote?: string };
  // GitLab #1786 — `scopeRows`: ledger rows only the pentest step can know (the app-route URL derivation).
  // GitLab #2946 — `sourcesNotRead`: example environment files or source folders the stand-up found and refused (a link
  // out of the audited tree); the M2 row carries the sentence as a limitation.
  pentest: (targetDir: string, coverage: Coverage) => { ok: boolean; findings: Finding[]; output: string; appBehaviorProbed?: AppBehaviorProbed; producerExecutionReceipts?: ProducerExecutionReceipt[]; scopeRows?: ScopeRow[]; surfaceOutcomes?: SurfaceOutcome[]; sourcesNotRead?: string };
  clientSuite?: (targetDir: string, suite: ClientSecuritySuite) => { ok: boolean; output: string };
  // GitLab #2082 — the environment the stand-up gives its children (HARVEY_APP_COOKIE_A/B, the session JWTs, the keys),
  // so text quoted from a child's output is redacted by those values as well as by pattern.
  credentialEnvironment?: () => Readonly<Record<string, string | undefined>>;
}

// GitLab #2082: a failing child's output is quoted into the M2 not-assessed reason and into M2 findings, and the child
// held the stand-up's engagement sessions (a cookie matches no pattern) and the process's own credentials. It is
// redacted by the stand-up's credential values, the process's, and the shared patterns.
// GitLab #2191 — and the Supabase anon key the stand-up read (`SUPABASE_ANON_KEY`), which no secret variable name
// marks because a browser holds it too: MEASURED, a made-up non-JWT anon key a child printed reached the reason whole.
const STAND_UP_ANON_KEY = /ANON_KEY$/;
export const standUpCredentials = (runner: Pick<StandUpRunner, "credentialEnvironment">): string[] => {
  const environment = runner.credentialEnvironment?.() ?? {};
  const anonKeys = Object.entries(environment).flatMap(([name, value]) => (STAND_UP_ANON_KEY.test(name) && typeof value === "string" && value.length >= 8 ? [value] : []));
  return [...environmentCredentialValues(environment), ...anonKeys];
};
// GitLab #2495 (461-S2-1's rule): main's redaction (the quoted-value pass off). The stand-ups cut what this returns in
// many places (`.slice(-400)`, `.slice(0, 300)`), and a cut made on a redaction that hides more is made at another
// place, so it could keep text main's cut left out; on main's redaction every cut is main's.
// The text keeps the length it has without what other readings hide on top, since callers cut it. `then` is a caller's
// own rewrite of the redacted text (its paths), made before anything is hidden on top.
export function redactChildOutput(output: string, credentialValues: readonly string[], then: (redacted: string) => string = (redacted) => redacted): string {
  return redactTerminalText(output, heldRedactor([...credentialValues, ...environmentCredentialValues(process.env)], redactSecretsWithoutQuotedValues), { rewrite: then, sameLength: true, ends: true });
}

// GitLab #3480: a file name is judged as written, before percent-encoding hides from every later pass a value the stand-up
// holds, or a shape only the pentest CLI's redactor knows (a signed link's parameter, a Basic or Cookie value; 291-S1-1).
// Returns something else than the name when either would change it; dropping control characters is not that.
export const heldNameMask = (credentialValues: readonly string[]) => (name: string): string => {
  const written = stripTerminalControls(name);
  return redactChildOutput(name, credentialValues) === written && redactArtifact(written) === written ? name : "[REDACTED]";
};

export interface DynamicValidationResult {
  target: string;
  standUp: boolean;
  coverage: Coverage;
  reason: string;
  limitations: string[];
  notes: string[]; // operator-facing, non-limitation disclosures (e.g. the bonus client-suite outcome)
  artifactPath: string | null; // null whenever we produced no evidence — a no-go never writes a pass
  notAssessedPath?: string; // GitLab #1583 — the M2.not-assessed.json carrying the measured reason, when no pass was written
  findings: Finding[];
  producerExecutionReceipts?: ProducerExecutionReceipt[];
}

// The outcome of probing ONE Supabase project (one stood-up DB). The artifact-writing decision lives
// in the caller so the same probe body serves the single-project path and the per-DB monorepo loop.
interface ProbeResult {
  standUp: boolean;
  coverage: Coverage;
  reason: string;
  limitations: string[];
  notes: string[];
  findings: Finding[];
  producedEvidence: boolean; // stood up + probed, OR a migration-apply M2 finding — warrants an artifact
  sourcesNotRead?: string; // GitLab #2946: the probe step's sentence, for the pass summary
  artifactSummary?: string; // the summary to use when this project's evidence is the whole artifact
  producerExecutionReceipts?: ProducerExecutionReceipt[];
  scopeRows?: ScopeRow[]; // GitLab #3002 — the ledger rows the scope receipt carries; absent when no ledger was built
  surfaceOutcomes?: SurfaceOutcome[]; // GitLab #3002 — what each family's own probe reported, beside those rows
}

const errorText = (error: unknown): string => error instanceof Error ? error.message : String(error);

// Probe one Supabase project: assess → stand up its DB (apply its migrations + seed two tenants) →
// (run its app) → pen-test → (bonus: the client's own suite). Pure over the injected runner; the
// caller (single-project or per-DB loop) decides what artifact to write. `appDir` is the project's
// own app root (== targetDir for a single-project repo; the app dir beside `supabase/` in a monorepo).
function probeOneProject(opts: {
  targetDir: string;
  appDir: string;
  layout: RepoLayout;
  plan: ProvisioningPlan;
  runner: StandUpRunner;
  clientSuite?: ClientSecuritySuite;
  driftPass?: DriftPassEvidence;
  // GitLab #2977: the audited tree every finding location and scope path is named against; absent, the folder the stand-up was given.
  tree?: string;
}): ProbeResult {
  const { targetDir, appDir, layout, plan, runner, clientSuite, driftPass, tree } = opts;
  const appName = targetRelativeName(tree ?? targetDir, appDir);
  const scrub = (output: string): string => redactChildOutput(output, standUpCredentials(runner), (redacted) => relativizeChildOutput(redacted, tree ?? targetDir));

  const root = tree ?? targetDir;
  const verdict = assessStandUpAbility(layout, root);
  if (!verdict.canStandUp) {
    return { standUp: false, coverage: "none", reason: `could not stand up ${targetDir}: ${verdict.reason}`, limitations: verdict.limitations, notes: [], findings: [], producedEvidence: false };
  }

  const db = runner.standUpDb(appDir, plan);
  if (!db.ok) {
    if (db.seedApplyFailed) {
      // Harvey's OWN two-tenant seed failed to apply — the client's migrations DID apply, so this is
      // NOT M2-PROVISION-MIGRATE and carries no client finding. Fail loud with the real seed error so
      // M2 reads as requires-live-run for a harness reason, not a false "schema won't provision" (#598).
      return { standUp: false, coverage: "none", reason: `Harvey's two-tenant seed failed to apply (a harness/seed issue, not a client migration defect): ${scrub(db.output)}`, limitations: verdict.limitations, notes: [], findings: [], producedEvidence: false };
    }
    if (db.migrationApplyFailed) {
      const finding = migrationApplyFinding(appName, scrub(db.output));
      return { standUp: false, coverage: "none", reason: `client migrations failed to apply (recorded as an M2 finding, not skipped): ${scrub(db.output)}`, limitations: verdict.limitations, notes: [], findings: [finding], producedEvidence: true, artifactSummary: "client migrations did not apply cleanly to a fresh local stack — recorded as an M2 finding" };
    }
    return { standUp: false, coverage: "none", reason: `stand-up failed for ${targetDir}: ${scrub(db.output)}`, limitations: verdict.limitations, notes: [], findings: [], producedEvidence: false };
  }

  let coverage = verdict.coverage;
  // Worded again now that the stand-up holds its values: these are the limitations that reach the deliverable.
  const alsoMasks = heldNameMask(standUpCredentials(runner));
  const described = assessStandUpAbility(layout, root, alsoMasks).limitations;
  const limitations = [...described];
  const notes: string[] = [];
  for (const w of plan.seed.warnings) limitations.push(`seed: ${w}`);
  // #649 — every table the per-table SAVEPOINT seed skipped is disclosed as a limitation (fail-loud):
  // its cross-tenant isolation was NOT probed, so it can't read as a clean pass. The rest DID seed and
  // were probed — a partial isolation proof over the seeded surface, never zero.
  for (const s of db.seedSkips ?? []) {
    limitations.push(`seed: table "${s.table}" was SKIPPED — its INSERT violated ${s.constraint || "a constraint"} (${s.reason}); a generic two-tenant seed can't satisfy this table's bespoke invariant, so its cross-tenant isolation was NOT probed`);
  }
  if (db.seedSkips?.length) {
    const scopedSkipped = db.seedSkips.filter((s) => plan.seed.scopedTables.some((t) => t.toLowerCase() === s.table.toLowerCase())).length;
    notes.push(`seed: ${plan.seed.scopedTables.length - scopedSkipped}/${plan.seed.scopedTables.length} scoped table(s) seeded and probed; ${db.seedSkips.length} table(s) skipped-and-disclosed (per-table SAVEPOINT, #649)`);
  }

  // #1672 — pruned deps are disclosed whether or not the app then booted: the install DID happen
  // against a modified manifest, so the narrowing is a fact about the run either way.
  let prunedDeps: PrunedDep[] = [];
  let appNotRun = coverage === "full" ? undefined : described.join("; ") || `the stand-up verdict was ${coverage}`;
  let appRefused = false;
  if (coverage === "full") {
    const app = runner.runApp(appDir);
    prunedDeps = app.prunedDeps ?? [];
    appRefused = app.refused === true;
    if (app.installNote) notes.push(app.installNote);
    // GitLab #1784 — on a failed run the unreadable-manifest note joins the NOT ASSESSED reason that
    // M2-APP-ROUTE-COVERAGE carries into M2.pass.json. MEASURED 2026-11-08 (npm 11): every shape
    // readAppManifest refuses fails there, at `npm install` (EJSONPARSE) or `npm run build` (null:
    // npm reports it has no content to normalize; []: Missing script "build").
    if (!app.ok) {
      coverage = "postgrest-only";
      appNotRun = `${appRefused ? "the app was refused" : "the app failed to run"} (${scrub(app.output)})${app.manifestNote ? `; app manifest: ${app.manifestNote}` : ""}`;
      limitations.push(`${appNotRun} — degraded to PostgREST-only probing`);
    } else if (app.manifestNote) {
      limitations.push(`app manifest: ${app.manifestNote}`);
    }
  }

  const pt = runner.pentest(appDir, coverage);
  if (!pt.ok) {
    return { standUp: false, coverage, reason: `pen-test failed against the local stack: ${scrub(pt.output)}`, limitations, notes, findings: [], producedEvidence: false };
  }
  if (pt.producerExecutionReceipts) assertUniqueProducerExecutionReceipts(pt.producerExecutionReceipts);
  const sourcesNotRead = pt.sourcesNotRead ? scrub(pt.sourcesNotRead) : undefined;
  if (sourcesNotRead) limitations.push(sourcesNotRead);

  const findings = [...pt.findings];
  if (appNotRun !== undefined) findings.push(appRouteNotRunFinding(appName, coverage, appNotRun, appRefused));

  if (prunedDeps.length) {
    findings.push(prunedDepsFinding(targetRelativeName(tree ?? targetDir, join(appDir, "package.json")), prunedDeps));
    limitations.push(
      `app install: ${prunedDeps.length} declared dependenc${prunedDeps.length === 1 ? "y was" : "ies were"} PRUNED from the manifest before \`npm install\` (${prunedDeps.map((d) => `${d.name}@${d.spec}`).join(", ")}) — the app probed is the target MINUS ${prunedDeps.length === 1 ? "it" : "them"} (M2-DEPPRUNE-00)`,
    );
  }

  // #875 — every M2 run that actually probed ships the scope statement WITH its results: what was
  // stood up, from which schema at which commit, which surfaces/identities were exercised, and that
  // production configuration was not observed. Without it a clean matrix reads as a clean production.
  // GitLab #3002 — a runner that reports each family's outcome (the live stand-up reads them from its probes' envelopes) decides every
  // row from them, the invitation, share and token classes included. Only a runner that reports none keeps the earlier reading of the
  // door's own scope row (#1833), which flips a row to "not probed" from the row's wording and records that reconciled status.
  const structured = pt.surfaceOutcomes !== undefined;
  const identityRows = structured ? (db.scopeRows ?? []) : reconcileIdentityRowsWithDoors(db.scopeRows ?? [], pt.findings);
  const surfaceOutcomes = settleOutcomes([...(db.surfaceOutcomes ?? []), ...(pt.surfaceOutcomes ?? []), ...(structured ? [] : identityDoorOutcomes(identityRows))]);
  const scope = buildScopeLedger({
    targetDir,
    ...(tree === undefined ? {} : { auditedTree: tree }),
    alsoMasks,
    stack: "a Harvey-owned local Supabase stack (`supabase start`)",
    sources: [...plan.migrationDirs, ...plan.schemaFiles],
    revision: db.revision ?? null,
    ...(db.revisionRefusal ? { revisionRefusal: db.revisionRefusal } : {}),
    coverage,
    rows: [...identityRows, ...(pt.scopeRows ?? []), ...refusedSourcesRows(layout), ...environmentSourcesRow(sourcesNotRead)], // #1833: a door's own outcome overrides the seed-time "probed"
    ...(pt.surfaceOutcomes || db.surfaceOutcomes ? { surfaceOutcomes } : {}), // a runner that reports no outcomes leaves the ledger as given; the receipt then records none, which is not assessed
    standUpNotes: db.reconstructionNotes,
    softDeleteProbed: db.softDeleteTables,
    driftPass,
    appBehaviorProbed: pt.appBehaviorProbed, // #1686 — flips the race/business-logic/upload rows when probed
  });
  findings.push(scope.finding);
  limitations.push(...scope.limitations);

  // Bonus signal only (#514: the client's suite is never the mechanism). Counted as evidence ONLY
  // if it proved it exercised the DB; a skipped suite is disclosed, never trusted (#508).
  if (clientSuite?.present && runner.clientSuite) {
    const res = runner.clientSuite(appDir, clientSuite);
    const outcome = interpretClientSuiteRun(res.output);
    if (!outcome.exercised) {
      limitations.push(`client's own security suite (${clientSuite.detail}) was present but did not exercise the DB — ${outcome.reason}; not counted as M2 evidence (Harvey's own pentest.ts is the mechanism)`);
    } else if (!res.ok) {
      findings.push(clientSuiteFailureFinding(appName, scrub(res.output)));
      notes.push(`client's own security suite ran and FAILED — captured as an M2 finding (${outcome.reason})`);
    } else {
      notes.push(`client's own security suite ran and passed against the seeded stack (bonus signal: ${outcome.reason})`);
    }
  }

  return { standUp: true, coverage, reason: `dynamic validation ran (${coverage})`, limitations, notes, findings, producedEvidence: true, producerExecutionReceipts: pt.producerExecutionReceipts ?? [], scopeRows: scope.rows, surfaceOutcomes, ...(sourcesNotRead ? { sourcesNotRead } : {}) };
}

// Orchestrate one target: assess → stand up DB (apply client migrations + seed two tenants) →
// (run app) → pen-test → (bonus: the client's own suite) → emit M2.pass.json. A step that can't
// complete returns a reasoned failure and writes NO artifact — a target we couldn't stand up must
// never read as a clean `ran` (the guard the whole coverage system exists to enforce) — EXCEPT a
// clean-migration failure, which IS an M2 finding and so DOES emit an artifact carrying it (#514).
export function runDynamicValidation(opts: {
  targetDir: string;
  layout: RepoLayout;
  plan: ProvisioningPlan;
  artifactsDir: string;
  now: () => string; // injected clock (ISO string) so the result is deterministic under test
  runner: StandUpRunner;
  clientSuite?: ClientSecuritySuite; // detected client suite to try as a bonus signal
  stop?: () => void; // production single-project lifecycle: cleanup completes before evidence emits
  writeArtifact?: typeof writePassArtifact;
  tree?: string; // GitLab #2977: the audited tree, when the stand-up was given a folder inside it
}): DynamicValidationResult {
  const { targetDir, layout, plan, artifactsDir, now, runner, clientSuite, stop, writeArtifact = writePassArtifact, tree } = opts;
  let probed: ProbeResult | undefined;
  let credentialValues: string[] = [];
  let primaryFailure: unknown;
  let cleanupFailure: unknown;
  try {
    const driftPass = readDriftPassEvidence(artifactsDir, targetDir, Date.parse(now()));
    probed = probeOneProject({ targetDir, appDir: targetDir, layout, plan, runner, clientSuite, driftPass, tree });
    credentialValues = standUpCredentials(runner);
  } catch (error) {
    primaryFailure = error;
  }
  if (stop) {
    try {
      stop();
    } catch (error) {
      cleanupFailure = error;
    }
  }
  if (primaryFailure && cleanupFailure) throw new AggregateError([primaryFailure, cleanupFailure], `dynamic validation failed: ${errorText(primaryFailure)}; cleanup also failed: ${errorText(cleanupFailure)}`);
  if (cleanupFailure) throw new Error(`dynamic validation cleanup failed after probing ${targetDir}: ${errorText(cleanupFailure)}`, { cause: cleanupFailure });
  if (primaryFailure) throw primaryFailure;
  return emitDynamicPass(probed!, targetDir, artifactsDir, now, writeArtifact, credentialValues, sourcesNote(layout));
}

// GitLab #2954: the refused schema sources reach the M2 row whatever the outcome: the not-assessed reason when no pass is
// written, the pass summary the row names when one is (passLabel, src/audit-pass-artifact.ts).
const withRefusedNote = (text: string, note: string | undefined): string => (note && !text.includes(note) ? `${text}; ${note}` : text);

// GitLab #1583 — the run wrote no M2 pass, so it says why in a record run-audit's M2 row reads,
// instead of only on the console. Never a pass: M2 stays Not assessed (audit-pass-artifact.ts).
// GitLab #2082 — `credentialValues`: the stand-up's own (standUpCredentials), held when the reason was built; the reason
// is redacted by them, the process's and the shared patterns, whatever path built it. GitLab #2155: the target root and
// temp scratch paths are written stably.
export function recordM2NotAssessed(opts: { artifactsDir: string; targetDir: string; now: () => string; path: "Supabase" | "Prisma"; reason: string; credentialValues?: readonly string[] }): string {
  const held = [...(opts.credentialValues ?? []), ...environmentCredentialValues(process.env)];
  const reason = redactTerminalText(opts.reason, heldRedactor(held, redactSecretsWithoutQuotedValues), {
    ends: true,
    rewrite: (whole) => childOutputText(relativizeChildOutput(whole, opts.targetDir), opts.targetDir),
    cut: (whole) => joinedExcerpt(whole, 1500),
    finish: (shown, text, redacted) => hideQuotedValuesThrough(text, redacted, (whole) => (whole === redacted ? shown() : childOutputExcerpt(relativizeChildOutput(whole, opts.targetDir), 1500, opts.targetDir))),
  });
  return writeNotAssessedRecord(opts.artifactsDir, {
    module: "M2",
    target: opts.targetDir,
    generatedAt: opts.now(),
    reason: `M2 dynamic validation (${opts.path} path) produced no probe evidence on this target: ${reason}. Nothing was probed, so the app-route probes — including the authenticated cross-tenant BOLA probe (M2-APP-XTENANT-BOLA)${opts.path === "Supabase" ? " — and the PostgREST cross-tenant matrix" : ""} — did NOT run: cross-tenant isolation through the app's routes is NOT ASSESSED on this engagement, not clean`,
    provenance: "MEASURED",
    falsifier: `fix the cause above and re-run \`tools/harvey-tsx src/cli/dynamic-validate.ts ${opts.targetDir} --execute --out <artifacts-dir>\`; a fresh M2.pass.json takes precedence over this record on the next run-audit`,
  });
}

// GitLab #3014 (165-S1-1): the findings a pass file carries are redacted by the stand-up's own credential values on every path, whatever
// path a value took into a finding (a child's row, a quoted database error). Exact values only, and only those of 16 characters or more:
// a held short word (a database password of `password`, GitLab #2411) would otherwise blank that word throughout the evidence.
function redactFindingsByValue<T>(findings: T, credentialValues: readonly string[]): T {
  const held = [...new Set([...credentialValues, ...environmentCredentialValues(process.env)].filter((v) => v.length >= 16))].sort((a, b) => b.length - a.length);
  if (held.length === 0) return findings;
  const hide = (v: unknown): unknown => {
    if (typeof v === "string") return held.reduce((text, value) => text.split(value).join("[REDACTED]"), v);
    if (Array.isArray(v)) return v.map(hide);
    if (v !== null && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, inner]) => [k, hide(inner)]));
    return v;
  };
  return hide(findings) as T;
}

function emitDynamicPass(
  r: ProbeResult,
  targetDir: string,
  artifactsDir: string,
  now: () => string,
  writeArtifact: typeof writePassArtifact,
  credentialValues: readonly string[],
  refusedNote?: string,
): DynamicValidationResult {
  const limitations = refusedNote ? [...r.limitations, refusedNote] : r.limitations;
  if (!r.producedEvidence) {
    const notAssessedPath = recordM2NotAssessed({ artifactsDir, targetDir, now, path: "Supabase", reason: withRefusedNote(r.reason, refusedNote), credentialValues });
    return { target: targetDir, standUp: r.standUp, coverage: r.coverage, reason: r.reason, limitations, notes: r.notes, artifactPath: null, notAssessedPath, findings: r.findings, producerExecutionReceipts: r.producerExecutionReceipts ?? [] };
  }
  let artifactPath: string | null = null;
  if (r.producedEvidence) {
    r.findings = redactFindingsByValue(r.findings, credentialValues);
    const artifact = buildPassArtifact({
      module: "M2", target: targetDir, pass: "dynamic", generatedAt: now(),
      summary: withRefusedNote(withRefusedNote(r.artifactSummary ?? `dynamic validation (${r.coverage} coverage); ${r.findings.length} finding(s)`, refusedNote), r.sourcesNotRead),
      findings: r.findings,
      producerExecutionReceipts: r.producerExecutionReceipts,
      m2Scope: { version: 1, projects: [buildM2ScopeProject(basename(targetDir), r.coverage, r.scopeRows ?? [], r.surfaceOutcomes ?? [])] },
    });
    artifactPath = writeArtifact(artifactsDir, artifact);
    if (artifact.producerExecutionReceipts?.length) {
      r.producerExecutionReceipts = ingestPassArtifactReceipts(artifact, "dynamic-validation:artifact-consumer").map((receipt) => extendProducerExecutionReceipt(
        receipt,
        { kind: "client-delivery", from: "dynamic-validation:artifact-consumer", to: "venue:run-audit" },
        { findingIds: r.findings.map((finding) => finding.id) },
      ));
    }
  }
  return { target: targetDir, standUp: r.standUp, coverage: r.coverage, reason: r.reason, limitations, notes: r.notes, artifactPath, findings: r.findings, producerExecutionReceipts: r.producerExecutionReceipts ?? [] };
}

// ---- monorepo: stand up + probe EVERY Supabase project (#610) ---------------

// A single Supabase project inside a (possibly mono-) repo: its own migrations/schema, its own app
// dir, and a stable label for the per-DB coverage rows.
interface ProjectLayout {
  label: string; // path relative to the repo root, or the repo basename for a single-project target
  appDir: string; // the app root beside this project's supabase/ dir (the dir we build/boot + probe)
  layout: RepoLayout; // scoped to THIS project's migrations only — so its seed matches its applied schema
}

// Split a repo's layout into one entry per Supabase project. A monorepo (>1 migrations dir) yields one
// project per `apps/*/supabase/migrations`, each scoped to its OWN migrations so the derived seed
// matches the DB that is actually stood up (the concatenated-seed-vs-single-DB mismatch, #610). A
// single-project or schema-file target yields exactly one project covering the whole repo.
export function splitLayoutByProject(targetDir: string, layout: RepoLayout): ProjectLayout[] {
  if (layout.migrationDirs.length <= 1) {
    return [{ label: basename(targetDir) || targetDir, appDir: targetDir, layout }];
  }
  return layout.migrationDirs.map((dir) => {
    const appDir = join(dir, "..", ".."); // <app>/supabase/migrations → <app>
    return {
      // A project at the root of a monorepo is never labelled by the operator's folder name: the label reaches finding ids.
      label: relative(targetDir, appDir) || "(repository root)",
      appDir,
      layout: { migrationDirs: [dir], schemaFiles: [], scripts: layout.scripts, externalSeamDeps: layout.externalSeamDeps, ...(layout.manifestNote ? { manifestNote: layout.manifestNote } : {}), ...(layout.refusedSources ? { refusedSources: layout.refusedSources } : {}), ...(layout.aliasedSources ? { aliasedSources: layout.aliasedSources } : {}) },
    };
  });
}

const slugify = (text: string): string => text.replace(/[^a-zA-Z0-9]+/g, "-").replace(/^-+|-+$/g, "");

// Prefix a rolled-up finding with its DB's slug so two projects that emit the same finding id (e.g. each
// failing to provision → M2-PROVISION-MIGRATE) stay distinct and the location names which DB.
function tagFindingWithProject(f: Finding, slug: string, folder: string): Finding {
  return { ...f, id: `${f.id}-${slug}`, location: `${folder}: ${f.location}` };
}

// How one project of a multi-project run is printed: its label, its folder below the audited tree, and its ids' suffix.
interface PrintedProject {
  label: string;
  folder: string;
  slug: string;
}

// GitLab #3661: a project's folder name can be a value a stand-up holds, and labels, prefixes, locations and quoted paths
// printed it. Decided once every project's stand-up has run, because one project's value can be another's folder. A
// name that holds a word-shaped value inside a longer name is kept (GitLab #2416). `hide` rewrites the paths to a
// withheld folder inside text a project's own run wrote.
function printedProjects(tree: string, targetDir: string, projects: readonly ProjectLayout[], credentialValues: readonly string[]): { printed: PrintedProject[]; hide: (text: string) => string } {
  const held = [...credentialValues, ...environmentCredentialValues(process.env)];
  // Each name is read as written and without its terminal controls, which a later pass removes.
  const readers = [heldRedactor(held, (text, values) => redactSecretsKeepingNames(text, values, () => true)), { redact: (text: string) => redactArtifact(text), read: (text: string) => redactArtifact(text) }];
  const isHeld = (name: string): boolean => readers.some((reader) => redactTerminalText(name, reader, { removes: NOTHING_REMOVED }) !== name);
  const inTree = projects.map((p) => targetRelativeName(tree, p.appDir).split("/").map(decodeURIComponent));
  const parent = (segments: readonly string[], at: number): string => segments.slice(0, at).join("/");
  // Withheld names that share a folder are numbered in name order, so two projects never share a label or an id.
  const siblings = (folder: string): string[] => [...new Set(inTree.flatMap((segments) => segments.flatMap((name, at) => (parent(segments, at) === folder && isHeld(name) ? [name] : []))))].sort();
  const paths = new Map<string, string>();
  // A quoted output has lost its terminal controls before `hide` reads it, so a path is looked up in that spelling too.
  const quotedPaths = new Map<string, string>();
  const printed = projects.map((project, i): PrintedProject => {
    const segments = inTree[i]!;
    const shown = segments.map((name, at) => {
      if (!isHeld(name)) return { name, withheld: false, id: slugify(name) };
      const alike = siblings(parent(segments, at));
      const number = alike.length > 1 ? `-${alike.indexOf(name) + 1}` : "";
      return { name: `(name-withheld${number})`, withheld: true, id: `[REDACTED]${number}` };
    });
    const own = shown.slice(shown.length - project.label.split("/").length);
    const folder = shown.map((s) => (s.withheld ? s.name : encodedTargetPath(s.name))).join("/");
    const label = own.some((s) => s.withheld) ? own.map((s) => s.name).join("/") : project.label;
    const slug = own.some((s) => s.withheld) ? own.map((s) => s.id).filter(Boolean).join("-") : slugify(project.label) || "db";
    if (shown.some((s) => s.withheld)) {
      // The path below the tree and below the target, and each folder above the project from the first withheld one
      // down: Harvey names those alone, and other things under them.
      for (const [real, printed] of [[segments, shown], [project.label.split("/"), own]] as const) {
        for (let end = printed.findIndex((s) => s.withheld) + 1; end > 0 && end <= real.length; end++) {
          const path = real.slice(0, end).join("/");
          const as = printed.slice(0, end).map((s) => s.name).join("/");
          paths.set(path, as).set(encodedTargetPath(path), encodedTargetPath(as));
          quotedPaths.set(stripTerminalControls(path), as);
        }
      }
    }
    return { label, folder, slug };
  });
  for (const [path, as] of quotedPaths) if (!paths.has(path)) paths.set(path, as);
  const tops = ["<target>", "<checkout>", ...pathSpellings(tree), ...pathSpellings(targetDir)];
  const rules = [...paths].sort(([a], [b]) => b.length - a.length).map(([path, shown]) => [pathRule(path, tops), shown] as const);
  return { printed, hide: (text) => paths.get(text) ?? rules.reduce((out, [rule, shown]) => out.replace(rule, () => shown), text) };
}

// Harvey's own words that put a folder's name alone: the scope statement's `target:` line (src/pentest/scope-ledger.ts)
// and the install rule's folder names (src/client-install.ts).
const HARVEY_NAMES_FOLDER = "(?<=^  target:     |the target's folder |the checkout's folder )";

// What stands right before a quoted output's tail, whose cut can fall inside the scratch copy's own folder.
const BEFORE_TAIL = "(?:failed|FAILED to run|a verdict): |log tail:\\s|\\[\\.\\.\\.\\] |elided\\] …";

// Finds a withheld folder's path inside text. A folder directly under the tree is one segment, and one that is a word
// (isOrdinaryHeld, `postgres`) also names tables, packages, files and routes. So it is rewritten only at the top of one
// of `tops` (the tree, the target, as written or as relativizeChildOutput writes them), in Harvey's scratch copy, at the
// start of a relative path, or where HARVEY_NAMES_FOLDER puts it (a whole field Harvey composed from it is matched by
// `hide` itself). Any other name is rewritten wherever it stands.
function pathRule(path: string, tops: readonly string[]): RegExp {
  const literal = (text: string): string => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const name = literal(path);
  const [start, end] = ["(?<![A-Za-z0-9_-])", "(?![A-Za-z0-9_-])"];
  if (path.includes("/") || !isOrdinaryHeld(path)) return new RegExp(`${start}${name}${end}`, "gm");
  // A bundler writes a path relative to the folder it was started in: `./name/app/page.jsx`, `[project]/name/app`.
  // Another project's own import of a folder with that name is written the same way, and is rewritten too.
  const relative = "(?<![A-Za-z0-9_./-])|(?<![A-Za-z0-9_.-])(?:\\.{1,2}/)+|\\[project\\]/";
  // A sandboxed install or build runs in a copy of the tree, in a scratch folder of Harvey's own whose name ends `-*` once
  // relativizeChildOutput has written it. The copy can start above the target, so folders can stand before the name.
  const above = "(?:(?!node_modules/)[^/\\s]+/){0,32}";
  const scratch = `(?:<tmp>/harvey-[^/\\s]+|[A-Za-z0-9]-\\*|(?:${BEFORE_TAIL})-?\\*)/${above}`;
  const places = [
    `(?<=(?:${[...tops.map(literal), "<tmp>/harvey-[^/\\s]+"].join("|")})/)${name}${end}`,
    // Below other folders the word can be a file's name too (`lib/customers.ts`), which stays.
    `(?<=${scratch})${name}(?![A-Za-z0-9_-]|\\.[A-Za-z0-9])`,
    `(?<=${relative}|(?:${BEFORE_TAIL})/)${name}(?=/)`,
    `${HARVEY_NAMES_FOLDER}${name}${end}`,
  ];
  // The name is looked for first: looking back from every character of a long path would read it over and over.
  return new RegExp(`(?=${name})(?:${places.join("|")})`, "gm");
}

// A finding's own text with each path to a withheld folder rewritten; its id is Harvey's and stays.
function hideInFinding(finding: Finding, hide: (text: string) => string): Finding {
  const walk = (v: unknown): unknown => {
    if (typeof v === "string") return hide(v);
    if (Array.isArray(v)) return v.map(walk);
    return v !== null && typeof v === "object" ? Object.fromEntries(Object.entries(v).map(([k, inner]) => [k, walk(inner)])) : v;
  };
  return { ...(walk(finding) as Finding), id: finding.id };
}

// Overall coverage across the per-DB rows: full only when EVERY project stood up at full coverage,
// none when NONE stood up, else the honest middle (postgrest-only) — never rounded up.
function rollUpCoverage(results: ProbeResult[]): Coverage {
  if (results.every((r) => !r.standUp)) return "none";
  if (results.every((r) => r.standUp && r.coverage === "full")) return "full";
  return "postgrest-only";
}

// Stand up and probe EVERY Supabase project in a (mono-)repo, one isolated stack at a time, and roll
// the per-DB outcomes into a single M2 deliverable (#610). Each project gets its own runner + teardown
// from `makeProject` (the CLI hands back a fresh createLiveStandUp per plan, on its own project-id/
// ports); a project that can't stand up is recorded as an honest per-DB partial, never dropped, and
// the others still run. One rolled-up M2.pass.json carries the union of findings so run-audit derives
// a single `ran` for the whole engagement. For a single-project repo this is exactly one project.
export function runMultiProjectDynamicValidation(opts: {
  targetDir: string;
  layout: RepoLayout;
  artifactsDir: string;
  now: () => string;
  makeProject: (project: ProjectLayout, plan: ProvisioningPlan) => { runner: StandUpRunner; clientSuite?: ClientSecuritySuite; stop: () => void };
  writeArtifact?: typeof writePassArtifact;
  // GitLab #2954: the audited tree the layout was read under (readRepoLayout's `tree`); every schema read is held to it.
  tree?: string;
}): DynamicValidationResult {
  const { targetDir, layout, artifactsDir, now, makeProject, writeArtifact = writePassArtifact, tree = targetDir } = opts;
  const projects = splitLayoutByProject(targetDir, layout);
  if (projects.length === 1) {
    const project = projects[0]!;
    const plan = buildProvisioningPlan(project.layout, readSchemaSql(project.layout, tree), project.appDir);
    const made = makeProject(project, plan);
    const result = runDynamicValidation({
      targetDir: project.appDir,
      layout: project.layout,
      plan,
      artifactsDir,
      now,
      runner: made.runner,
      clientSuite: made.clientSuite,
      stop: () => made.stop(),
      writeArtifact,
      tree,
    });
    return {
      ...result,
      limitations: [`coverage=${result.coverage}${result.standUp ? "" : " (not stood up)"} — ${result.reason}`, ...result.limitations],
    };
  }
  // Resolved once against the ENGAGEMENT's target, not per project: the connected pass is recorded
  // for the repo, while each project's scope statement is keyed on its own app dir.
  const driftPass = readDriftPassEvidence(artifactsDir, targetDir, Date.parse(now()));

  const results: ProbeResult[] = [];
  const findings: Finding[] = [];
  const limitations: string[] = [];
  const notes: string[] = [];
  const producerExecutionReceipts: ProducerExecutionReceipt[] = [];
  const credentialValues: string[] = [];

  for (const project of projects) {
    const sql = readSchemaSql(project.layout, tree);
    const plan = buildProvisioningPlan(project.layout, sql, project.appDir);
    let made: ReturnType<typeof makeProject> | undefined;
    let r: ProbeResult | undefined;
    let primaryFailure: unknown;
    let cleanupFailure: unknown;
    try {
      made = makeProject(project, plan);
      r = probeOneProject({ targetDir: project.appDir, appDir: project.appDir, layout: project.layout, plan, runner: made.runner, clientSuite: made.clientSuite, driftPass, tree });
    } catch (error) {
      primaryFailure = error;
    }
    if (made) {
      // Read whether or not the probe finished: a value the stand-up holds can be a project folder's name.
      try {
        credentialValues.push(...standUpCredentials(made.runner));
      } catch (error) {
        primaryFailure ??= error;
      }
      try {
        made.stop(); // exactly once, and before the next project binds its ports
      } catch (error) {
        cleanupFailure = error;
      }
    }
    if (primaryFailure || cleanupFailure) {
      const diagnostics = [primaryFailure ? `harness exception: ${errorText(primaryFailure)}` : undefined, cleanupFailure ? `cleanup exception: ${errorText(cleanupFailure)}` : undefined].filter(Boolean).join("; ");
      r = { standUp: false, coverage: "none", reason: diagnostics, limitations: [diagnostics], notes: [], findings: [], producedEvidence: false };
    }
    if (!r) throw new Error(`dynamic validation lifecycle for ${project.label} produced no result`);
    results.push(r);
  }

  const { printed, hide } = printedProjects(tree, targetDir, projects, credentialValues);
  for (const [i, project] of printed.entries()) {
    const probed = results[i]!;
    const r = { ...probed, reason: hide(probed.reason), limitations: probed.limitations.map(hide), notes: probed.notes.map(hide), ...(probed.sourcesNotRead ? { sourcesNotRead: hide(probed.sourcesNotRead) } : {}), findings: probed.findings.map((finding) => hideInFinding(finding, hide)) };
    results[i] = r;
    // Only tag/prefix in the multi-project case; a single-project repo keeps its findings verbatim.
    const taggedFindings = r.findings.map((finding) => projects.length > 1 ? tagFindingWithProject(finding, project.slug, project.folder) : finding);
    for (const finding of taggedFindings) findings.push(finding);
    const findingIdMapping = Object.fromEntries(r.findings.map((finding, index) => [finding.id, taggedFindings[index]!.id]));
    producerExecutionReceipts.push(...(r.producerExecutionReceipts ?? []).map((receipt) => remapProducerExecutionReceiptFindingIds(receipt, findingIdMapping)));
    const prefix = projects.length > 1 ? `DB "${project.label}": ` : "";
    limitations.push(`${prefix}coverage=${r.coverage}${r.standUp ? "" : " (not stood up)"} — ${r.reason}`);
    for (const l of r.limitations) limitations.push(`${prefix}${l}`);
    for (const n of r.notes) notes.push(`${prefix}${n}`);
  }

  const sources = sourcesNote(layout);
  const refusedNote = sources === undefined ? undefined : hide(sources);
  if (refusedNote) limitations.push(refusedNote);
  const producedEvidence = results.some((r) => r.producedEvidence);
  const coverage = rollUpCoverage(results);
  const standUp = results.some((r) => r.standUp);

  let artifactPath: string | null = null;
  if (producedEvidence) {
    findings.splice(0, findings.length, ...redactFindingsByValue(findings, credentialValues));
    const perDb = printed.map((p, i) => `${p.label}=${results[i]!.coverage}`).join(", ");
    // GitLab #2946: each project's own sentence, under its label when there is more than one.
    const environmentNote = results.flatMap((r, i) => (r.sourcesNotRead ? [`${projects.length > 1 ? `DB "${printed[i]!.label}": ` : ""}${r.sourcesNotRead}`] : [])).join("; ") || undefined;
    const artifact = buildPassArtifact({
      module: "M2", target: targetDir, pass: "dynamic", generatedAt: now(),
      summary: withRefusedNote(withRefusedNote(projects.length > 1
        ? `dynamic validation across ${projects.length} Supabase project(s) [${perDb}]; ${findings.length} finding(s)`
        : `dynamic validation (${coverage} coverage); ${findings.length} finding(s)`, refusedNote), environmentNote),
      findings,
      producerExecutionReceipts,
      m2Scope: { version: 1, projects: printed.map((p, i) => buildM2ScopeProject(p.label, results[i]!.coverage, results[i]!.scopeRows ?? [], results[i]!.surfaceOutcomes ?? [])) },
    });
    artifactPath = writeArtifact(artifactsDir, artifact);
    if (artifact.producerExecutionReceipts?.length) {
      producerExecutionReceipts.splice(0, producerExecutionReceipts.length, ...ingestPassArtifactReceipts(artifact, "dynamic-validation:artifact-consumer").map((receipt) => extendProducerExecutionReceipt(
        receipt,
        { kind: "client-delivery", from: "dynamic-validation:artifact-consumer", to: "venue:run-audit" },
        { findingIds: findings.map((finding) => finding.id) },
      )));
    }
  }

  const reason = projects.length > 1
    ? `dynamic validation across ${projects.length} Supabase project(s): ${printed.map((p, i) => `${p.label} (${results[i]!.coverage})`).join(", ")}`
    : results[0]!.reason;
  const notAssessedPath = artifactPath ? undefined : recordM2NotAssessed({ artifactsDir, targetDir, now, path: "Supabase", reason: withRefusedNote(printed.map((p, i) => `${p.label}: ${results[i]!.reason}`).join("; "), refusedNote), credentialValues });
  return { target: targetDir, standUp, coverage, reason, limitations, notes, artifactPath, ...(notAssessedPath ? { notAssessedPath } : {}), findings, producerExecutionReceipts };
}
