// M4 (duplication) + M5 (dead code) — shapes jscpd and knip JSON reports into
// Finding[] (src/findings.ts) for §3b of the audit report. Pure transforms only;
// src/cli/quality-scan.ts does the process invocation and file I/O.

import { elevateForSecurityPath, severityForClone, touchesSecurityPath } from "./clone-severity.js";
import { cloneEvidence, IGNORED_VALUE_LENGTH, quoteClones, type CloneComparison, type CloneSource, type CredentialFileReadings, type CredentialFileUnread } from "./clone-evidence.js";
import type { Finding } from "./findings.js";
import { TENANT_KEY_RE } from "./scan/scope-vocabulary.js";
import { posix } from "node:path";
import { readWorkspaceYaml } from "./client-workspace-yaml.js";
import type { ProductSourceInventory, SourceInventoryGap } from "./source-inventory.js";
import { distinctPrinted, printedPath, redactedBeforeCut, redactedPath } from "./scan/evidence-label.js";

// #1804: the clone ladder and the security-path test moved unchanged to the import-free
// src/clone-severity.ts so the diverged pass can share them; callers keep importing the test here.
export { touchesSecurityPath };

// #1470 — M4 and M5 finding ids are POSITIONAL (`M4-01`, `M4-02`, …), and the same two modules also
// mint FIXED sentinel ids in the very same namespace: M4-97 (the diverged-clone scope disclosure),
// M4-98 (the whole-repo volume cap), M4-99 (jscpd did not complete), M5-98 (knip's reduced no-deps
// tier), M5-99 (knip ran but looks uncertain). The sentinels were picked high on the assumption
// that no real target reaches them. MEASURED 2026-07-28 on JakeLeoDev/proposit @ 82838cef: jscpd
// found 142 significant clone clusters, so the 97th was minted `M4-97`, the assembled deliverable
// failed report-schema validation on the duplicate id, and a 589-finding ten-module engagement
// exported NOTHING while every ledger printed PASS.
//
// The sentinels are referenced BY ID from probes (audit-runners.ts reads for M4-99/M5-00), from the
// external-corpus baselines and from client reports, so they keep their names and the positional
// counter yields instead: `positionalId` skips every reserved number, and the numbering stays
// strictly increasing and stable. The gap it leaves in the sequence is the point — an id is a
// handle, not a census.
//
// `M4-00`/`M5-00` are NOT reserved: positional numbering starts at 1, so they are unreachable.
export const RESERVED_POSITIONAL_IDS = ["M4-97", "M4-98", "M4-99", "M5-98", "M5-99"] as const;

const reservedOrdinals = (prefix: string): number[] =>
  RESERVED_POSITIONAL_IDS.filter((id) => id.startsWith(`${prefix}-`))
    .map((id) => Number(id.slice(prefix.length + 1)))
    .sort((a, b) => a - b);

/** The `nth` (1-based) positional id for `prefix`, skipping every reserved sentinel number. */
function positionalId(prefix: "M4" | "M5", nth: number): string {
  let n = nth;
  for (const reserved of reservedOrdinals(prefix)) if (reserved <= n) n += 1;
  return `${prefix}-${String(n).padStart(2, "0")}`;
}

interface JscpdFileRef {
  name: string;
  start: number;
  end: number;
  // GitLab #2400: where the copy starts, 1-based, the column in UTF-16 units. Optional because a report built by hand
  // may leave it out; the clone quote then judges the copied text alone.
  startLoc?: { line: number; column: number };
}

export interface JscpdDuplicate {
  format: string;
  lines: number;
  tokens: number;
  fragment: string;
  firstFile: JscpdFileRef;
  secondFile: JscpdFileRef;
  /**
   * GitLab #2457: the settings of the run that decide which tokens jscpd compared (runJscpd writes them). Absent from a
   * report built by hand, whose clones are then quoted as before that issue.
   */
  compared?: CloneComparison;
}

export interface JscpdReport {
  statistics: {
    total: { percentage: number; duplicatedLines: number; lines: number };
    /**
     * Per format, the files jscpd compared (`sources`, keyed by path). MEASURED 2026-12-01 through runJscpd (jscpd 4.3.0):
     * a file over its default 1,000 lines or 100 kB, and a file under its minimum, is not a key. Absent from a report built
     * by hand and from a merge of reports that lack it.
     */
    formats?: Record<string, { sources?: Record<string, unknown> }>;
  };
  duplicates: JscpdDuplicate[];
  /**
   * GitLab #2446: the credential-named files jscpd was asked to consider (its ignore rules, pattern and format step applied),
   * whether or not it compared them (runJscpd). Absent from a report built by hand.
   */
  credentialFilesInTarget?: readonly string[];
  /**
   * GitLab #2469: true when runJscpd could not list them (the listing threw or its modules did not load). Every literal of
   * every clone quoted from its files is then hidden, and M4-CRED-00 says why.
   */
  credentialFilesUnlisted?: true;
  /**
   * GitLab #2455: the credential-named files that only the target's own .gitignore or .git/info/exclude kept from jscpd,
   * outside tool copies (runJscpd). Absent from a report built by hand, and when credentialFilesInTarget is.
   */
  credentialFilesIgnoredByTarget?: IgnoredCredentialFiles;
  /** GitLab #2455: the client's jscpd settings in force that can leave a file out of the comparison (runJscpd). */
  credentialCheckClientExcludes?: readonly string[];
}

/** The credential-named files only the target's own ignore rules kept from jscpd, or why they were not listed (GitLab #2455). */
export interface IgnoredCredentialFiles {
  /** Undefined when the listing did not finish: then none of them is read, and `unlisted` says why. */
  files?: readonly string[];
  unlisted?: "entries" | "time" | "unavailable";
  /** The limits the listing ran under, when it stopped at one. */
  limits?: { entries: number; milliseconds: number };
  /** Folders the listing could not read, relative to the target with a trailing `/`: a file in one is not read. */
  unreadable: readonly string[];
  /**
   * 453-R4-1: the plain dotenv files of `files` that git did not confirm it leaves out (no git checkout, or git gave no
   * answer). They are read all the same, and M4-CRED-00 does not call them files the .gitignore leaves out.
   */
  unconfirmed?: readonly string[];
}

interface KnipExportIssue {
  name: string;
  line: number;
}

// #1050: knip's per-file issue record also carries the unused-dependency verdicts it derives from
// package.json (MEASURED against knip 5.88.1 on a two-unused-dep fixture, 2026-07-25: the reporter
// emits `dependencies` and `devDependencies` as [{ name, line, col, pos }] on the package.json
// entry). They were absent from this type, so they were dropped at the type boundary and M5
// under-reported a scope brief `briefs/audit-modules.md` names explicitly — with no disclosure, so
// the absence read as a clean result. Optional because a merged/legacy report may predate them.
// #1080: the six IssueRecords keys #1050 left behind (MEASURED against knip 5.88.1's json reporter,
// node_modules/knip/dist/reporters/json.js: `initRow` builds all of these, and
// get-included-issue-types.js's defaults exclude only classMembers/nsExports/nsTypes — Harvey passes
// no --include/--exclude, so the rest are on and were silently dropped at this type boundary the
// same way dependencies/devDependencies were). `binaries` carries only `{name}` (the reporter pushes
// it directly, not through `convert()`); `duplicates` is one array of symbols PER duplicate cluster;
// `enumMembers` is keyed by the enum's own name. `owners` is the CODEOWNERS enrichment knip attaches
// to the row when the target ships a CODEOWNERS file — not an issue type, threaded into evidence
// below rather than its own finding.
export interface KnipIssue {
  file: string;
  owners?: { name: string }[];
  // Absent when the client turned the type off (rules, include, exclude): knip's json reporter adds each only when included.
  exports?: KnipExportIssue[];
  types?: KnipExportIssue[];
  dependencies?: KnipExportIssue[];
  devDependencies?: KnipExportIssue[];
  optionalPeerDependencies?: KnipExportIssue[];
  unlisted?: KnipExportIssue[];
  unresolved?: KnipExportIssue[];
  binaries?: { name: string }[];
  duplicates?: KnipExportIssue[][];
  enumMembers?: Record<string, KnipExportIssue[]>;
  catalog?: { name: string; line?: number }[];
}

// knip names ONE file for a catalog issue, chosen by which files exist (util/catalog.js: a
// pnpm-workspace.yaml first, then .yarnrc.yml, else the root package.json), not by where the catalog
// it read lives, and it picks the default catalog and the named catalogs by two separate fallback
// chains of that kind. A Bun project whose catalogs are in package.json is therefore cited at a
// catalog-less pnpm-workspace.yaml or a leftover .yarnrc.yml (MEASURED, knip 5.88.1), and a YAML
// `catalog:` beside package.json `catalogs:` (or the reverse) mixes the two. An entry is named for a
// package manager only when that is certain:
//   - cited at package.json: Bun's;
//   - cited at a YAML file, with a line: that file's manager (knip found it there);
//   - cited at a YAML file, with no line, and the file holds neither `catalog` nor `catalogs`: the
//     YAML holds no catalog, so the entry is package.json's (Bun);
//   - cited at a YAML file, with no line, the file holds a catalog and the package.json beside it holds
//     none (neither `catalog`/`catalogs` nor `workspaces.catalog(s)`): the entry is the YAML's, whose
//     manager is named. A flow-style catalog, a blank line or a four-space indent produces such an entry;
//   - anything else (a lineless entry beside a YAML catalog and a package.json catalog, a mixed project,
//     or a file that could not be read): the row says where knip reported the entry and names no manager.
type CatalogHome = "pnpm" | "yarn" | "bun" | "unknown";

// The CLI reads a cited file only up to this size (KNIP_CITED_FILE_LIMIT in src/cli/quality-scan.ts);
// a text longer than that is treated as absent here too, which keeps the parse bounded for any caller.
const CATALOG_TEXT_LIMIT = 2 * 1024 * 1024;

// The YAML of one report is parsed within this many characters in all: two texts of the largest size. One parse grows
// with the length of the text alone (src/client-workspace-yaml.ts).
const CATALOG_PARSE_BUDGET = 4 * 1024 * 1024;

// The only two files knip reads a catalog from besides package.json (util/catalog.js; `.yarnrc.yaml`
// is not one). Any other cited file is neither read nor parsed.
const CATALOG_YAML_HOME: Record<string, CatalogHome> = { "pnpm-workspace.yaml": "pnpm", ".yarnrc.yml": "yarn" };

export function isCatalogYamlFile(file: string): boolean {
  return Object.hasOwn(CATALOG_YAML_HOME, file.split("/").pop() ?? file);
}

// A cited path as one string however it was written, the key of the text map and of the parse cache.
export function catalogFileKey(file: string): string {
  return posix.normalize(file);
}

// Whether the YAML holds a `catalog` or a `catalogs` section, or undefined when its text is absent, over the cap or
// refused by the parser (not YAML, or a key written twice, which knip's own parse of the file throws on too).
function yamlHoldsCatalog(text: string | undefined): boolean | undefined {
  if (text === undefined || text.length > CATALOG_TEXT_LIMIT) return undefined;
  const parsed = readWorkspaceYaml(text, ["catalog", "catalogs"]);
  if (parsed.refused) return undefined;
  return Object.values(parsed.entries ?? {}).some((section) => section !== null);
}

interface ManifestFacts {
  /** The names under `dependencies`. */
  dependencies: ReadonlySet<string>;
  /** Whether the manifest holds `catalog`, `catalogs`, `workspaces.catalog` or `workspaces.catalogs`. */
  holdsCatalog: boolean;
}

// What the two M5 rows that read package.json need from it, or undefined when its text is absent, over the cap or not a
// JSON object. JSON.parse costs the text's length and reads no alias, so the shared parse budget bounds it.
function manifestFacts(text: string): ManifestFacts | undefined {
  if (text.length > CATALOG_TEXT_LIMIT) return undefined;
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch {
    return undefined;
  }
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) return undefined;
  const { dependencies, catalog, catalogs, workspaces } = doc as Record<string, unknown>;
  const object = (value: unknown): Record<string, unknown> | undefined =>
    value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : undefined;
  const nested = object(workspaces);
  return {
    dependencies: new Set(Object.keys(object(dependencies) ?? {})),
    holdsCatalog: [catalog, catalogs, nested?.catalog, nested?.catalogs].some((value) => value !== undefined && value !== null),
  };
}

function catalogHome(file: string, entry: { line?: number }, yamlHolds: boolean | undefined, manifestHolds: boolean | undefined): CatalogHome {
  const base = file.split("/").pop() ?? file;
  if (base === "package.json") return "bun";
  const home = isCatalogYamlFile(file) ? CATALOG_YAML_HOME[base] : undefined;
  if (home === undefined) return "unknown";
  if (entry.line !== undefined) return home;
  // A lineless entry is in one of the two files, and a file that holds no catalog is not the one. The flow-style, blank-line
  // and four-space catalogs knip reports with no line are therefore the YAML's when package.json holds none (GitLab #2479).
  // With both files holding a catalog (a mixed project), or either answer unknown, no manager is named.
  if (yamlHolds === false) return manifestHolds === false ? "unknown" : "bun";
  return yamlHolds === true && manifestHolds === false ? home : "unknown";
}

// `placement` is how the title places the entry: a row whose manager is uncertain says where knip reported the entry, not
// that the file declares it, because the entry may be in package.json (GitLab #2479).
function catalogSource(home: CatalogHome, citedFile: string): { label: string; file: string; where: string; placement: "declared in" | "reported at" } {
  const dir = citedFile.includes("/") ? citedFile.slice(0, citedFile.lastIndexOf("/") + 1) : "";
  if (home === "pnpm") return { label: "pnpm catalog", file: citedFile, where: `the catalog in ${redactedPath(citedFile)} (pnpm)`, placement: "declared in" };
  if (home === "yarn") return { label: "yarn catalog", file: citedFile, where: `the catalog in ${redactedPath(citedFile)} (yarn)`, placement: "declared in" };
  if (home === "bun") {
    const file = `${dir}package.json`;
    return { label: "bun catalog", file, where: `the \`catalog\`/\`workspaces.catalog\` field in ${redactedPath(file)} (bun)`, placement: "declared in" };
  }
  return { label: "catalog", file: citedFile, where: `the catalog knip reported at ${redactedPath(citedFile)}, which holds it or stands in for the package.json catalog (this scan could not tell which package manager's catalog it is)`, placement: "reported at" };
}

export interface KnipReport {
  files: string[];
  issues: KnipIssue[];
}

// A plugins-disabled Knip run skips target framework/test/build configuration. Most issue
// classes remain source-local, but an "unlisted import" emitted from a config file or a type-only
// import is resolver-contingent: plugins commonly register the config consumer, and TS/framework
// config controls type-package/workspace resolution. The source alone proves that the reference
// exists, not that its package declaration is missing. Keep this pure so the CLI can classify the
// real report using the exact source text and tests can falsify the evidence boundary directly.
const CONFIG_SOURCE = /(?:^|\/)[^/]*config\.[cm]?[jt]sx?$/i;

export function unlistedImportNeedsResolvedConfig(
  issue: KnipIssue,
  source: string | undefined,
  workspacePackageNames: ReadonlySet<string>,
): boolean {
  if (!issue.unlisted?.length || source === undefined) return false;
  // Missing direct declarations for external packages and runtime imports are source-supported
  // even in the reduced tier. The unreliable shape is narrower: a workspace-internal package used
  // only through plugin-owned config or TS type resolution, where disabling the target's resolver
  // removes the ownership/path context that decides which workspace manifest owns the declaration.
  if (!issue.unlisted.every(({ name }) => workspacePackageNames.has(name))) return false;
  if (CONFIG_SOURCE.test(issue.file)) return true;
  return issue.unlisted.every(({ name }) => {
    const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    return new RegExp(
      `(?:\\b(?:import|export)\\s+type\\b[^;]{0,2000}?\\bfrom\\s*["']${escaped}(?:/[^"']*)?["']|<reference\\s+types=["']${escaped}(?:/[^"']*)?["'])`,
      "m",
    ).test(source);
  });
}

const FRAGMENT_PREVIEW_LEN = 240;

// #232: paths jscpd should never treat as hand-maintained duplication, on top of the standard
// build/dep dirs — the three FP-triage classes an evidenced 6-repo calibration sweep named:
// generated code (including Supabase's two common CLI-generated-types filenames), vendored
// fork-mirror directories, and demo/mock-labeled files or directories. Starting list from that
// evidence; extend as new FP shapes surface.
// GitLab#3179: jscpd compares every format it supports (Harvey gives it no format list), so a Python, Go or C# app's copies
// are compared too, and the files those languages' code generators write are left out on the same terms. A name is listed
// only when its generator writes that name by default and marks the file as generated; each carries the reason M4-SCOPE-00
// prints beside its count. Shapes that are generated only sometimes (migrations, mocks, `*_string.go`) stay compared.
export const JSCPD_GENERATED_GLOB_REASONS: Readonly<Record<string, string>> = {
  "**/*_pb2.py": "Python code the protocol buffer compiler (protoc) generates",
  "**/*_pb2_grpc.py": "Python gRPC stubs the gRPC code generator (grpcio-tools) generates",
  "**/*.pb.go": "Go code the protocol buffer compiler's Go plugins (protoc-gen-go, protoc-gen-go-grpc) generate",
  "**/*.pb.gw.go": "Go code the gRPC-Gateway generator (protoc-gen-grpc-gateway) generates",
  "**/zz_generated*.go": "Go code the Kubernetes code generators (deepcopy-gen and the others) generate",
  "**/*.Designer.cs": "C# code the Visual Studio designers and resource generator write",
  "**/*.g.cs": "C# code build-time generators (XAML compilation, source generators) write",
};

export const JSCPD_IGNORE_GLOBS = [
  "**/node_modules/**",
  "**/*.gen.ts",
  "**/database.types.ts",
  "**/types_db.ts",
  "**/.git/**",
  ...Object.keys(JSCPD_GENERATED_GLOB_REASONS),
];

// #1080: the project-scope subset of JSCPD_IGNORE_GLOBS worth a disclosed file count. The
// build-artifact directories (node_modules/dist/.next) are the universal, expected exclusion every
// tool applies and are never walked for a count here — walking node_modules on a real target is
// O(10^5) files for a fact nobody finds surprising. These five are Harvey-specific product-scope
// DECISIONS that silently narrow what "M4 duplication" means for the repo, which is exactly what
// read as a whole-repo figure with no disclosure (#1080) — most notably `**/*demo*/**`, a SUBSTRING
// glob that also excludes a shipped `demos/` product directory, not just mock/test-labeled paths.
export const JSCPD_DISCLOSED_GLOBS = JSCPD_IGNORE_GLOBS.filter((g) => !["**/node_modules/**", "**/.git/**"].includes(g));

// Minimal glob→RegExp translator scoped to the shapes JSCPD_IGNORE_GLOBS actually uses: a leading
// "**/" (zero or more leading path segments), a trailing "/**" (zero or more trailing path segments),
// and "*" within a segment (any run of non-separator characters). Anchored full-match against a
// POSIX-relative path. Not a general globber — deliberately narrow to what this list needs, so it
// stays auditable against the patterns above rather than pulling in a transitive glob dependency
// undeclared in package.json (the exact "unlisted" defect #1080's knip fix discloses).
function globToRegExp(glob: string): RegExp {
  let g = glob;
  let prefix = "";
  let suffix = "";
  if (g.startsWith("**/")) {
    prefix = "(?:.*/)?";
    g = g.slice(3);
  }
  if (g.endsWith("/**")) {
    suffix = "(?:/.*)?";
    g = g.slice(0, -3);
  }
  // A backslash-escaped character is literal (literalGlob in src/source-inventory.ts writes them for a path holding
  // glob characters, GitLab !348 348-R2-1); every other character but `*` is literal already.
  const body = g.replace(/\\(.)|\*|([.+^${}()|[\]\\?])/g, (match, escaped: string | undefined, special: string | undefined) => {
    if (escaped !== undefined) return escaped.replace(/[.+^${}()|[\]\\?*]/, "\\$&");
    return special !== undefined ? `\\${special}` : "[^/]*";
  });
  return new RegExp(`^${prefix}${body}${suffix}$`);
}

/** Does `relPath` match this specific glob? For per-glob tallying (jscpdIgnoreScopeFinding). */
export function matchesGlob(glob: string, relPath: string): boolean {
  return globToRegExp(glob).test(relPath);
}

export interface JscpdGlobMatch {
  glob: string;
  count: number;
  example?: string;
  reason?: string;
}

// #1080: one Info row naming the exclusion globs and the file count each matched, per the
// INFRA-SCOPE-00 disclosure precedent (src/scan/infra-scope.ts) — `matches` is caller-supplied
// (the CLI walks the target and tallies per JSCPD_DISCLOSED_GLOBS, src/cli/quality-scan.ts) so
// this stays a pure, testable transform.
export function jscpdIgnoreScopeFinding(matches: JscpdGlobMatch[]): Finding | undefined {
  const withHits = matches.filter((m) => m.count > 0);
  if (withHits.length === 0) return undefined;
  const total = withHits.reduce((sum, m) => sum + m.count, 0);
  // GitLab#4091: over the bound, the entries covering the most files are named, so a large folder is not lost among links.
  const shown = withHits.length > ROW_PATHS_NAMED ? [...withHits].sort((a, b) => b.count - a.count).slice(0, ROW_PATHS_NAMED) : withHits;
  const unnamed = withHits.length - shown.length;
  const unnamedFiles = total - shown.reduce((sum, m) => sum + m.count, 0);
  const rest = unnamed > 0 ? `; and ${unnamed} more excluded path(s), covering ${unnamedFiles} file(s), are not named here, so that this row stays short enough to read (${withHits.length} paths in all; the ${shown.length} named cover the most files)` : "";
  // The glob, the example and the reason each repeat a folder or file name the client chose.
  const summary = shown.map((m) => `\`${rowText(m.glob, ROW_NAME_CHARS)}\`: ${m.count} file${m.count === 1 ? "" : "s"}${m.example ? ` (e.g. ${rowText(m.example, ROW_NAME_CHARS)})` : ""}${m.reason ? ` — ${rowText(m.reason)}` : ""}`).join("; ");
  return {
    // Same collision-avoidance reasoning as M4-SELF-00 above — outside jscpdToFindings' sequential
    // per-clone id space.
    id: "M4-SCOPE-00",
    // Files excluded by evidenced ignore globs (dependency stores, build output, installation copies) are not product
    // source: the duplication pass ran over the listed inventory and this states its boundary (GitLab #3046).
    coverageClass: "method-limit",
    title: `${total} file(s) excluded from M4 duplication scope by ignore globs`,
    severity: "Info",
    confidence: "N/A",
    category: "Maintainability",
    taxonomy: "M4 — Duplication",
    location: "(repo-wide)",
    status: "Open",
    evidence: `M4's jscpd pass excludes files matching these exact evidenced paths: ${summary}${rest}. Directory names alone do not narrow the product population.`,
    impact:
      "The M4 duplication percentage and clone findings elsewhere in this report are computed over the listed product inventory. Each exclusion is tied to project configuration or static installation-copy provenance so product code under similarly named directories remains measured.",
    fix: "If an exclusion no longer matches the target's declared output, dependency store, or staged installation overlay, correct that provenance and rerun M4.",
    value: 1,
    ease: 3,
    safety: 5,
    precisionTier: "high",
  };
}

const SETTINGS_SHOWN = 10;

/**
 * GitLab #2316: the client's jscpd settings runJscpd (src/scan/duplication.ts) did not apply, in the words the free
 * scorecard's M4 row and quality-scan's M4-CONFIG-00 both carry. The names are the client's own keys, quoted and bounded.
 */
function shownSettingNames(names: readonly string[]): string {
  return names.slice(0, SETTINGS_SHOWN).map((name) => {
    const quoted = JSON.stringify(name);
    return quoted.length <= 40 ? quoted : `${quoted.slice(0, 36)}..."`;
  }).join(", ") + (names.length > SETTINGS_SHOWN ? `, and ${names.length - SETTINGS_SHOWN} more` : "");
}

export function jscpdSettingsNotAppliedSentence(names: readonly string[]): string | undefined {
  if (names.length === 0) return undefined;
  const shown = shownSettingNames(names);
  return `Settings in the project's jscpd configuration (.jscpd.json or the jscpd key of package.json) this scan did not apply: ${shown}. The duplication result was measured as if they were absent, because the scan chooses where the duplication engine reads and writes and which of its clones are reported.`;
}

const IGNORE_FILES_SHOWN = 5;

/** Up to IGNORE_FILES_SHOWN paths, each quoted and cut to 60 characters, and how many more there are. */
function quotedPaths(files: readonly string[]): string {
  return files.slice(0, IGNORE_FILES_SHOWN).map((file) => {
    const quoted = JSON.stringify(file);
    return quoted.length <= 60 ? quoted : `${quoted.slice(0, 56)}..."`;
  }).join(", ") + (files.length > IGNORE_FILES_SHOWN ? `, and ${files.length - IGNORE_FILES_SHOWN} more` : "");
}

/**
 * GitLab #2395 (operator ruling 2026-11-29): the `.gitignore` files above the audited folder, inside the checkout the operator
 * named, which this scan does not apply (src/scan/duplication.ts). The paths are relative to the checkout's root and bounded.
 */
function jscpdIgnoreAboveTargetSentence(files: readonly string[] | "unchecked"): string | undefined {
  // Operator ruling 2026-11-30: with no checkout folder known Harvey does not look above the folder, so it says what a
  // reader needs and asserts nothing about what exists there.
  if (files === "unchecked") return "This scan applies only the audited folder's own ignore rules. Ignore rules above the audited folder, if any exist, were not applied to this measurement, so build output, generated files or vendored code inside the folder may have been compared, which can raise the duplication percentage and the number of clones reported.";
  if (files.length === 0) return undefined;
  return `This scan applies only the audited folder's own ignore rules, so the ignore rules above it, inside the client's checkout, were not applied: ${quotedPaths(files)} (paths from the checkout's root). Build output, generated files or vendored code that those files ignore, where it is present in the folder, may have been compared, which can raise the duplication percentage and the number of clones reported.`;
}

export function jscpdSettingsFinding(names: readonly string[], ignoreFilesAbove: readonly string[] | "unchecked" = []): Finding | undefined {
  const settings = jscpdSettingsNotAppliedSentence(names);
  const above = jscpdIgnoreAboveTargetSentence(ignoreFilesAbove);
  if (!settings && !above) return undefined;
  const settingsTitle = `${names.length} setting(s) in the project's jscpd configuration`;
  const aboveTitle = "the ignore rules above the audited folder";
  const impacts = [
    ...(settings ? ["The M4 duplication percentage and clone findings in this report do not reflect these settings. The settings that choose which files and clones are compared (pattern, ignore, minimum and maximum sizes, formats, mode, and the .gitignore and symbolic-link switches) are applied when they keep the scan inside the project."] : []),
    ...(above ? ["The M4 duplication percentage and clone findings in this report were measured without the ignore rules above the audited folder, so files those rules ignore may be included in the comparison."] : []),
  ];
  const fixes = [
    ...(settings ? ["No change is needed for this audit. To narrow which files are compared, use an ignore entry or a pattern relative to the project root."] : []),
    ...(above ? ["To keep build output out of the comparison, list it in the audited folder's own .gitignore or in an ignore entry of its jscpd configuration, or audit from the checkout's root, then rerun M4."] : []),
  ];
  return {
    id: "M4-CONFIG-00",
    // The duplication pass ran; this names settings and ignore rules it measured without (GitLab #3046).
    coverageClass: "method-limit",
    title: `${settings && above ? `${settingsTitle} and ${aboveTitle}` : settings ? settingsTitle : aboveTitle} not applied`,
    severity: "Info",
    confidence: "N/A",
    category: "Maintainability",
    taxonomy: "M4 — Duplication",
    location: "(repo-wide)",
    status: "Open",
    evidence: [settings, above].filter(Boolean).join(" "),
    impact: impacts.join(" "),
    fix: fixes.join(" "),
    value: 1,
    ease: 3,
    safety: 5,
    precisionTier: "high",
  };
}

// #232 excluded self-file clones on the assumption they were internally-repetitive DATA (SVG
// icon-path tables, enum/lookup literal blocks) that "extract into a shared module" doesn't apply
// to. #1080 RETRACTED that assumption as measured-false: run against a real 2755-file production
// target (2026-07-25, `pnpm exec tsx` ad hoc jscpd invocation, not a stored fixture), self-file
// clones were dominated by copy-pasted test setup/mock chains (327/431 clusters, 76%; 3178/4372
// duplicated lines, 73%) and repeated JSX render blocks (32/431, 7%) — both genuinely extractable
// (a shared test helper, a row-renderer component), not data. No SVG-icon-table or enum-literal
// cluster appeared in the sample.
//
// #1095 (operator ruling 2026-07-26) finishes the retraction: self-file clones now earn SCORED
// findings on the same terms as cross-file ones — same MIN_SIGNIFICANT_LINES floor, same severity
// ladder, same security-path elevation. The residual objection #1080 recorded ("no cross-file
// 'which copy is canonical' story") was withdrawn: someone who edits the first copy they find and
// misses the second is the #1081 failure mode, and it is HARDER to spot in one file, not easier.
// The remaining honest concern was volume, and volume is answered by a threshold plus #935's
// disclosed presentation rollup — never by demoting the band (CLAUDE.md: there is no security
// report; all ten modules carry equal weight).
function isCrossFileClone(dup: JscpdDuplicate): boolean {
  return dup.firstFile.name !== dup.secondFile.name;
}

function isSelfFileClone(dup: JscpdDuplicate): boolean {
  return !isCrossFileClone(dup);
}

// jscpd's own default gate (minLines 5 / minTokens 50) still lets through clusters the #232
// triage named explicitly as noise: shared import headers, tiny boilerplate overlaps. This raises
// the bar for what counts as real duplicated logic vs. incidental short overlap.
//
// #365 revisited this floor against the AI-era small-block duplication trend (GitClear 2025:
// 5+-line duplicated-block commits rose 8x during 2024). MEASURED 2026-07-16 on the #222 external
// corpus at production settings (minTokens 50): on the AI-authored target (proposit) 44 of 148
// cross-file clones — 30% — fall in the 5-9-line band this floor drops, and a fragment review
// found roughly three quarters of them genuine per-entity logic duplication (the lib/ai/tools/* and
// lib/stores/* copy-paste families, several containing organisation_id tenant-scoping), not
// boilerplate; import headers were a ~1/4 minority. On the conventional target (mvp-boilerplate)
// the band was 1 of 8. DECISION: keep the floor for individual findings (44 extra sub-10-line
// findings would triple the M4 report for little per-item action, and the #232 noise classes live
// in the same band), and DISCLOSE the dropped band as one aggregate M4-00 finding
// (subThresholdDisclosureFinding) so it is visible in the report instead of silently absorbed.
const MIN_SIGNIFICANT_LINES = 10;

// #1095: the line floor is now the ONLY gate — a same-file clone above it is scored exactly like a
// cross-file one. MIN_SIGNIFICANT_LINES is the volume threshold the ruling asked for.
function isSignificantClone(dup: JscpdDuplicate): boolean {
  return dup.lines >= MIN_SIGNIFICANT_LINES;
}

// #365: clones jscpd DID see (they cleared its minTokens/minLines gate) but that fall under
// MIN_SIGNIFICANT_LINES. The cross-file and self-file sub-threshold bands are disclosed SEPARATELY
// (M4-00 / M4-SELF-00) because their fix text differs — one helper module vs. one in-file helper —
// and because #1080's measurement of what the self-file band actually contains is band-specific.
function isSubThresholdClone(dup: JscpdDuplicate): boolean {
  return isCrossFileClone(dup) && dup.lines < MIN_SIGNIFICANT_LINES;
}

function isSubThresholdSelfClone(dup: JscpdDuplicate): boolean {
  return isSelfFileClone(dup) && dup.lines < MIN_SIGNIFICANT_LINES;
}

function subThresholdDisclosureFinding(smallClones: JscpdDuplicate[]): Finding {
  const worst = [...smallClones].sort((a, b) => b.lines - a.lines);
  const totalLines = smallClones.reduce((sum, d) => sum + d.lines, 0);
  const examples = worst
    .slice(0, 3)
    .map((d) => `${d.firstFile.name}:${d.firstFile.start}-${d.firstFile.end} ↔ ${d.secondFile.name}:${d.secondFile.start}-${d.secondFile.end} (${d.lines} lines)`)
    .join("; ");
  return {
    id: "M4-00",
    title: `${smallClones.length} small cross-file clone(s) below the M4 significance floor`,
    severity: "Info",
    confidence: "Confirmed",
    category: "Maintainability",
    taxonomy: "M4 — Duplication",
    location: "(repo-wide)",
    status: "Open",
    evidence: `jscpd found ${smallClones.length} cross-file clone(s) of 5-${MIN_SIGNIFICANT_LINES - 1} duplicated lines (${totalLines} lines total), e.g. ${examples}`,
    impact:
      "Individually below the floor for an actionable duplication finding, but AI-assisted codebases concentrate genuine duplication in exactly this small-block band (#365 measured 30% of one AI-authored corpus target's cross-file clones here, ~3/4 of them real logic, though the band also holds import-header noise). Disclosed as an aggregate so the band is visible rather than silently dropped.",
    fix: "No per-item action required. If this count is large relative to the significant-clone findings above, sample the evidence pairs — repeated small blocks across per-entity files usually mean one helper should exist.",
    value: 1,
    ease: 3,
    safety: 5,
    // Same text-match precision as every other jscpd count — the COUNT is exact even though
    // each member is individually low-value.
    precisionTier: "high",
  };
}

// #1080/#1095: the SUB-THRESHOLD self-file band. Since #1095 the self-file band above
// MIN_SIGNIFICANT_LINES is scored like any other clone, so what remains here is the same
// below-the-floor tail M4-00 discloses for cross-file clones — kept as its own row because the fix
// text and the measured content differ.
function selfFileCloneDisclosureFinding(selfClones: JscpdDuplicate[]): Finding {
  const worst = [...selfClones].sort((a, b) => b.lines - a.lines);
  const totalLines = selfClones.reduce((sum, d) => sum + d.lines, 0);
  const examples = worst
    .slice(0, 3)
    .map((d) => `${d.firstFile.name}:${d.firstFile.start}-${d.firstFile.end} ↔ :${d.secondFile.start}-${d.secondFile.end} (${d.lines} lines)`)
    .join("; ");
  return {
    // Deliberately NOT in the "M4-01"/"M4-02"/… sequential space jscpdToFindings assigns to
    // individual clone findings below — a report with that many significant clusters would collide.
    id: "M4-SELF-00",
    title: `${selfClones.length} small self-file clone(s) below the M4 significance floor`,
    severity: "Info",
    confidence: "Confirmed",
    category: "Maintainability",
    taxonomy: "M4 — Duplication",
    location: "(repo-wide)",
    status: "Open",
    evidence: `jscpd found ${selfClones.length} clone(s) of 5-${MIN_SIGNIFICANT_LINES - 1} duplicated lines where both copies sit in the SAME file (${totalLines} lines total), e.g. ${examples}. Same-file clones AT OR ABOVE the ${MIN_SIGNIFICANT_LINES}-line floor are scored individually above (#1095) and counted in the headline percentage; this row is the below-floor tail.`,
    impact:
      "MEASURED 2026-07-25 (#1080) on a 2755-file production target: self-file clones were dominated by copy-pasted test setup/mock chains (76% of clusters, 73% of duplicated lines) and repeated JSX render blocks (7%), not primarily inert data (SVG icon tables, enum literals) as the original #232 exclusion assumed — that assumption is retracted as measured-false. Individually below the floor for their own finding, but the same in-file discovery problem applies: a second copy 300 lines down in a file you believe you have read is easy to miss when the first copy gets edited.",
    fix: "No per-item action from this aggregate. Sample the evidence pairs above — a large count concentrated in test files usually means one setup helper/fixture should exist; concentrated in JSX usually means one row/row-renderer component should be extracted.",
    value: 1,
    ease: 3,
    safety: 5,
    precisionTier: "high",
  };
}

// jscpd's json reporter always writes duplicates in discovery order, not
// worst-first, so re-sort by duplicated lines to surface the worst clusters.
// GitLab #2400: `source` reads a file of the report by the name the report gives it. With it, each quoted clone is
// judged on what its two files show around the copy (a credential name above it, markup, a string it starts inside);
// without it, or for a file it does not return, on the copied text alone. This stays a pure transform: the caller does
// the reading (cloneSourceIn in src/scan/duplication.ts).
export function jscpdToFindings(report: JscpdReport, source?: CloneSource): Finding[] {
  const worst = report.duplicates.filter(isSignificantClone).sort((a, b) => b.lines - a.lines);
  // 404-R3-1: every clone of the report is given, and only the significant ones are quoted in a finding. A clone under
  // the floor still says which files hold the same text, and a value hidden for one copy is hidden for all of them.
  // GitLab #2446: a clone can name only a file jscpd compared; a credential-named file of the target that it did not compare
  // (over its line or size limit) is read for its values instead. A report that says neither gives no such file.
  const unprefixed = (name: string): string => name.replace(/^\.\//, "");
  const compared = report.statistics.formats === undefined ? undefined
    : new Set(Object.values(report.statistics.formats).flatMap((format) => Object.keys(format.sources ?? {}).map(unprefixed)));
  // GitLab #2469: a listing that failed hides every literal of every clone quoted from its files.
  // Operator ruling 2026-12-05 (narrows the #2455 ruling for this case): a folder this scan failed to list may hold credential-named
  // files, so which values are credentials is unknown and the previews fail closed, as when the listing itself did not complete.
  // GitLab #3178 (operator ruling 2026-12-19 on GitLab #3176): so do they when the listing of the files the target's own rules
  // leave out stopped at its limit or did not complete, as none of those files was read (MEASURED on main 09e71091b: a gitignored
  // `.env` value printed in a clone preview under a stopped listing).
  const skipped = report.credentialFilesUnlisted === true || (report.credentialFilesIgnoredByTarget?.unreadable.length ?? 0) > 0 || report.credentialFilesIgnoredByTarget?.unlisted !== undefined ? "unlisted"
    : compared === undefined || report.credentialFilesInTarget === undefined ? undefined
    : report.credentialFilesInTarget.filter((name) => !compared.has(name));
  // GitLab #2455: and so are the ones only the target's own .gitignore or .git/info/exclude kept from jscpd.
  const ignored = report.credentialFilesIgnoredByTarget?.files ?? [];
  // GitLab #2509: the files jscpd compared, per format, where the rest of a clone that runs on through a third copy is looked for.
  const comparedFiles = report.statistics.formats === undefined ? undefined
    : Object.fromEntries(Object.entries(report.statistics.formats).map(([format, { sources }]) => [format, Object.keys(sources ?? {}).map(unprefixed)]));
  // GitLab #2498: which of those files were read for their values, for M4-CRED-00.
  const readings: CredentialFileReadings = { read: [], unread: [], otherFormat: [], noValue: [], cloneFiles: [] };
  const quotes = quoteClones([...worst, ...report.duplicates.filter((dup) => !isSignificantClone(dup))], source, undefined, skipped, ignored, comparedFiles, readings);

  const findings = worst.map((dup, i): Finding => {
    // #361: same signal M5 already uses for dead code — check BOTH sides, since either copy
    // sitting in a security path makes the pair a patch-divergence risk.
    // #400: a test/spec/e2e file merely naming an auth path (e.g. tests/e2e/auth/*.spec.ts) isn't
    // a per-handler authorization drift risk — exclude it the same way the #360 diverged-clone
    // pass's file selection already does (src/cli/quality-scan.ts SKIP_FILE/SKIP_DIRS).
    const securityPath =
      (touchesSecurityPath(dup.firstFile.name) && !isTestPath(dup.firstFile.name)) ||
      (touchesSecurityPath(dup.secondFile.name) && !isTestPath(dup.secondFile.name));
    const severity = securityPath ? elevateForSecurityPath(severityForClone(dup.lines)) : severityForClone(dup.lines);
    // GitLab #2330: redacted whole and before the cut, so a value the cut would shorten is still recognised. MEASURED on
    // main 933480f09: a cloned `password: <value>` YAML line printed in quality-scan's findings, the rendered report and
    // the SARIF.
    const evidence = cloneEvidence(dup, quotes[i], FRAGMENT_PREVIEW_LEN);
    // #1095: same-file clones are scored on the same terms; only the wording differs, because
    // "extract into a shared module" is the wrong instruction for two copies inside one file and
    // because the in-file case needs its discovery problem said out loud.
    const selfFile = isSelfFileClone(dup);
    const baseImpact = selfFile
      ? `${dup.lines} duplicated lines (${dup.tokens} tokens) repeated WITHIN one file — a fix in one copy is a fix missed in the other, and the second copy has no filename to jog the memory of whoever edits the first.`
      : `${dup.lines} duplicated lines (${dup.tokens} tokens) — a fix in one copy is a fix missed in the other.`;

    return {
      id: positionalId("M4", i + 1),
      title: selfFile
        ? securityPath
          ? `Duplicated code within one security-relevant file: ${dup.firstFile.name}`
          : `Duplicated code within one file: ${dup.firstFile.name}`
        : securityPath
          ? `Duplicated code in security-relevant path: ${dup.firstFile.name} ↔ ${dup.secondFile.name}`
          : `Duplicated code: ${dup.firstFile.name} ↔ ${dup.secondFile.name}`,
      severity,
      confidence: "Confirmed",
      category: "Maintainability",
      taxonomy: "M4 — Duplication",
      location: selfFile
        ? `${dup.firstFile.name}:${dup.firstFile.start}-${dup.firstFile.end} ↔ :${dup.secondFile.start}-${dup.secondFile.end}`
        : `${dup.firstFile.name}:${dup.firstFile.start}-${dup.firstFile.end} ↔ ${dup.secondFile.name}:${dup.secondFile.start}-${dup.secondFile.end}`,
      status: "Open",
      evidence,
      impact: securityPath
        ? `${baseImpact} This duplicated block sits in an auth/guard/security path — if one copy is patched for a security issue, confirm the other copy(ies) were too (cross-check against the M1 authorization review).`
        : baseImpact,
      fix: selfFile
        ? "Extract the repeated block into one function (or a shared test helper/fixture, or a sub-component for a repeated render block) and call it at both sites."
        : "Extract the shared logic into one function/module and have both call sites use it.",
      value: severity === "Medium" ? 4 : severity === "Low" ? 3 : 2,
      ease: 4,
      safety: 4,
      // jscpd's clone-vs-not decision is a text match, ~100% precise (issue #72 calibration).
      precisionTier: "high",
    };
  });

  // #365: the dropped small-clone band, disclosed as one aggregate rather than omitted. Appended
  // after the individual findings (M4-00 is the meta row, same convention as M5-00).
  const smallClones = report.duplicates.filter(isSubThresholdClone);
  if (smallClones.length > 0) findings.push(subThresholdDisclosureFinding(smallClones));

  // #1080/#1095: the sub-threshold self-file tail, disclosed the same way (M4-SELF-00).
  const selfClones = report.duplicates.filter(isSubThresholdSelfClone);
  if (selfClones.length > 0) findings.push(selfFileCloneDisclosureFinding(selfClones));

  // GitLab #2455: what the previews' credential check did not read, said when a preview was quoted from the files. GitLab #3178:
  // and when that check withheld a preview.
  const withheld = worst.filter((_, i) => quotes[i]?.withheld === "copy-unchecked" || quotes[i]?.withheld === "credential-values-unknown").length;
  const unchecked = source !== undefined && (withheld > 0 || worst.some((_, i) => quotes[i]?.text !== undefined)) ? uncheckedCredentialFilesFinding(report, readings, withheld) : undefined;
  if (unchecked) findings.push(unchecked);

  return findings;
}


/**
 * Operator ruling 2026-12-05, GitLab #2499 (457-S5-1): the folders any walk of this scan failed to list, not only the
 * gitignored-files walk, make the previews fail closed. That walk stops at its limit and follows no link, so a folder it
 * never reached (past the stop, or behind a link) is added here from the scan's own walk, which names it in M4-UNREAD-00.
 * GitLab #3178: a walk that merely stopped hides every preview value too (jscpdToFindings), and this names the folders.
 */
export function withUnlistableFolders(report: JscpdReport, folders: readonly string[]): JscpdReport {
  const own = report.credentialFilesIgnoredByTarget;
  const unreadable = [...new Set([...(own?.unreadable ?? []), ...folders])].sort();
  if (unreadable.length === (own?.unreadable.length ?? 0)) return report;
  return { ...report, credentialFilesIgnoredByTarget: { ...own, unreadable } };
}

/** GitLab #2498: why a listed credential-named file was not read for its values, in the words the client reads. */
const NOT_READ_BECAUSE: Record<CredentialFileUnread, string> = {
  "past-limit": "past the most such files this report reads",
  "not-readable": "could not be opened",
  "too-large": "over the size this report reads",
  "not-parsed": "could not be parsed",
  "not-decoded": "holds bytes that are not UTF-8 text, so this report could not decode it",
};

/** 453-R1-4: the files not read, one group per reason, each through quotedPaths' limit of names and a count of the rest. */
function unreadByWhy(unread: CredentialFileReadings["unread"]): string {
  const groups = new Map<CredentialFileUnread, string[]>();
  for (const { name, why } of unread) {
    const names = groups.get(why);
    if (names === undefined) groups.set(why, [name]); else names.push(name);
  }
  return [...groups].map(([why, names]) => `${quotedPaths(names)}: ${NOT_READ_BECAUSE[why]}`).join("; ");
}

/**
 * GitLab #2455 (operator ruling 2026-12-02): the files whose copied values the clone previews' credential check did not
 * read, named for the client. Those the project's own jscpd configuration leaves out are not read by decision; those the
 * project's .gitignore leaves out are read, and when they are read only their longer strings and numbers, and shorter ones
 * under a credential name, count (IGNORED_VALUE_LENGTH, 426-R1-1, GitLab #2493). A folder this scan failed to list hides
 * every preview value instead (operator ruling 2026-12-05, GitLab #2499), and so (GitLab #3178) does a listing of the
 * gitignored files that stopped at its limit or did not complete, so no case where a value can be shown is said then
 * (GitLab #2589). GitLab #2498: `readings` says which listed files were read for their values; a file that was not (its
 * size, a parse that failed, bytes that are not UTF-8 text, the file cap, or a format that is not read) is named with why
 * and is never said to have been read, and a file left out for its size that was read is named too. GitLab #3178: a clone
 * file that could not be read, and the `withheld` significant previews, are said too.
 *
 * GitLab #3176 (operator ruling 2026-12-19): when the check could not read some files it needed (a listing, a folder, a
 * credential-named file or a clone's own file), the row is a core step that did not run, and M4 reads Partial; the clone
 * findings and the percentage stay complete, and the row says so. Otherwise it is a method note, as GitLab #3046 classed it.
 * Undefined when none of these applies or the report does not say (one built by hand).
 */
function uncheckedCredentialFilesFinding(report: JscpdReport, readings: CredentialFileReadings, withheld: number): Finding | undefined {
  const excludes = report.credentialCheckClientExcludes ?? [];
  const ignored = report.credentialFilesIgnoredByTarget;
  const ignoredFiles = new Set(ignored?.files ?? []);
  // 453-R4-1: a dotenv file git did not confirm it leaves out is named in a sentence of its own.
  const unconfirmed = new Set(ignored?.unconfirmed ?? []);
  const readIgnored = readings.read.filter((name) => ignoredFiles.has(name) && !unconfirmed.has(name));
  const readUnconfirmed = readings.read.filter((name) => unconfirmed.has(name));
  const readSkipped = readings.read.filter((name) => !ignoredFiles.has(name));
  const unread = readings.unread;
  // GitLab #2589 (457-R6-1): a listed file that was not read hides every preview value too, as clone-evidence hides every copy.
  // GitLab #3178: and so does a listing of the gitignored files that stopped or did not complete (jscpdToFindings).
  const hidesAll = report.credentialFilesUnlisted === true || (ignored?.unreadable.length ?? 0) > 0 || unread.length > 0 || ignored?.unlisted !== undefined;
  // GitLab #3176 (operator ruling 2026-12-19): the check could not read some files it needed.
  const notRead = hidesAll || readings.cloneFiles.length > 0;
  const consequence = "a credential value that such a file holds, and that two compared files copy, can appear in a clone preview in this report unless another check hides it";
  const files = (count: number): string => count === 1 ? "One credential-named file" : `${count} credential-named files`;
  const allHidden = "every string, number and comment of every clone preview read from its two files is hidden in this report, and the words and structure of the code are still shown";
  const stopped = ignored?.unlisted === "entries" && ignored.limits ? `stopped at its limit of ${ignored.limits.entries.toLocaleString("en-US")} folder entries`
    : ignored?.unlisted === "time" && ignored.limits ? `failed: it ran past its safety time limit of ${(ignored.limits.milliseconds / 1000).toLocaleString("en-US")} seconds`
    : ignored?.unlisted !== undefined ? "did not complete" : undefined;
  // The sentences after which a credential value can still be shown in a preview: none while every preview value is hidden.
  const leaks = hidesAll ? [] : [
    ...(excludes.length > 0 ? [`The project's jscpd configuration (.jscpd.json or the jscpd key of package.json) leaves files out of the duplication comparison with its ${excludes.join(", ")} setting${excludes.length === 1 ? "" : "s"}, and by decision the previews' credential check does not read the files that configuration excludes: ${consequence}.`] : []),
    // 426-R1-1, GitLab #2493: a gitignored file is read for its longer strings and numbers and the shorter ones a credential
    // name owns, so what it does not count is said.
    // 453-S1-1: a file read through that gave no value is named as such, never as read for its values.
    ...(readings.noValue.length > 0 ? [`${files(readings.noValue.length)} left out of the duplication comparison ${readings.noValue.length === 1 ? "was" : "were"} read, and no string or number in ${readings.noValue.length === 1 ? "it" : "them"} counts as a value here (${quotedPaths(readings.noValue)}): ${consequence}.`] : []),
    // GitLab #2498: a listed file in a format that is not read is named, as its values print.
    ...(readings.otherFormat.length > 0 ? [`${files(readings.otherFormat.length)} left out of the duplication comparison ${readings.otherFormat.length === 1 ? "is" : "are"} in a format this report does not read for values (${quotedPaths(readings.otherFormat)}), so none of ${readings.otherFormat.length === 1 ? "its" : "their"} values was checked against the clones: ${consequence}.`] : []),
    ...(readUnconfirmed.length > 0 ? [`${files(readUnconfirmed.length)} with no format the duplication engine compares ${readUnconfirmed.length === 1 ? "was" : "were"} read for ${readUnconfirmed.length === 1 ? "its" : "their"} values (${quotedPaths(readUnconfirmed)}) as the project's .gitignore or .git/info/exclude rules appear to leave ${readUnconfirmed.length === 1 ? "it" : "them"} out, but git did not confirm which files it leaves out on this scan (the scanned folder is not the top of a git checkout, or git gave no answer), so a file the project keeps, such as a template its rules take back, may be among them. Only ${readUnconfirmed.length === 1 ? "its" : "their"} strings and numbers of at least ${IGNORED_VALUE_LENGTH} characters, and shorter ones under a credential name, count as values: a shorter value under no such name, a comment or any other text copied from ${readUnconfirmed.length === 1 ? "it" : "one of them"} into two compared files can appear in a clone preview in this report unless another check hides it, and a value of ${readUnconfirmed.length === 1 ? "it" : "them"} copied into a clone hides that clone's preview even when the project keeps the file.`] : []),
    ...(readIgnored.length > 0 ? [`${files(readIgnored.length)} that only the project's .gitignore or .git/info/exclude leaves out ${readIgnored.length === 1 ? "was" : "were"} read for ${readIgnored.length === 1 ? "its" : "their"} values (${quotedPaths(readIgnored)}), and only ${readIgnored.length === 1 ? "its" : "their"} strings and numbers of at least ${IGNORED_VALUE_LENGTH} characters, and shorter ones under a credential name (a variable, key or function whose name names a credential, written in the file's code or JSON keys rather than in a comment), count as values: a shorter value under no such name, a comment or any other text copied from ${readIgnored.length === 1 ? "it" : "one of them"} into two compared files can appear in a clone preview in this report unless another check hides it.`] : []),
  ];
  const sentences = [
    // GitLab #2469: said first, as it decides every preview quoted from the files.
    ...(report.credentialFilesUnlisted === true ? ["The listing of the credential-named files the duplication engine was asked to consider did not complete on this scan, so whether a value of such a file is copied into a clone is not known: every string, number and comment of every clone preview read from its two files is hidden in this report, and the words and structure of the code are still shown."] : []),
    // GitLab #2499, #2589: so does a folder this scan failed to list.
    ...(ignored !== undefined && ignored.unreadable.length > 0 ? [`${ignored.unreadable.length === 1 ? "One folder" : `${ignored.unreadable.length} folders`} of the project could not be listed by this scan (${quotedPaths(ignored.unreadable)}), so Harvey cannot tell which values in the files inside ${ignored.unreadable.length === 1 ? "it are" : "them are"} credentials: every string, number and comment of every clone preview read from its two files is hidden in this report, and the words and structure of the code are still shown.`] : []),
    // GitLab #3178: so does a listing of the gitignored files that stopped or did not complete.
    ...(stopped !== undefined ? [`The listing of the files the project's .gitignore and .git/info/exclude leave out ${stopped}, so which values those files hold is not known on this scan: ${allHidden}.`] : []),
    // GitLab #2498: so does a listed file that was not read.
    ...(unread.length > 0 ? [`${files(unread.length)} left out of the duplication comparison ${unread.length === 1 ? "was" : "were"} not read for ${unread.length === 1 ? "its" : "their"} values (${unreadByWhy(unread)}), so none of ${unread.length === 1 ? "its" : "their"} values was checked against the clones: ${allHidden}.`] : []),
    // GitLab #3178: a clone's own file that the check could not read, and the previews it withheld.
    ...(readings.cloneFiles.length > 0 ? [`${readings.cloneFiles.length === 1 ? "One file" : `${readings.cloneFiles.length} files`} that a clone is in could not be read by this check, or no longer held the copy where the duplication engine found it (${quotedPaths(readings.cloneFiles)}), so the preview of each clone in ${readings.cloneFiles.length === 1 ? "it" : "them"} is withheld.`] : []),
    ...(withheld > 0 ? [`${withheld === 1 ? "One clone preview is" : `${withheld} clone previews are`} withheld because this check could not compare ${withheld === 1 ? "its" : "their"} copied text with the values of the project's credential-named files${hidesAll ? ", whose values are not known on this scan," : ""} (only the copied text was at hand, not its two files read whole): each such finding names its two files, line ranges and size, and says why its text is not quoted.`] : []),
    ...leaks,
    ...(readSkipped.length > 0 ? [`${files(readSkipped.length)} that the duplication engine left out for its size or line limits ${readSkipped.length === 1 ? "was" : "were"} read for ${readSkipped.length === 1 ? "its" : "their"} values (${quotedPaths(readSkipped)}), and a clone preview that copies one of them whole has every string, number and comment hidden.`] : []),
  ];
  if (sentences.length === 0) return undefined;
  const checked = leaks.length === 0 && !notRead;
  // GitLab #3176: what the check could not read, counted for the title.
  const fileCount = unread.length + readings.cloneFiles.length;
  const folderCount = ignored?.unreadable.length ?? 0;
  const missed = [
    ...(fileCount > 0 ? [`${fileCount} file${fileCount === 1 ? "" : "s"}`] : []),
    ...(folderCount > 0 ? [`${folderCount} folder${folderCount === 1 ? "" : "s"}`] : []),
    ...(report.credentialFilesUnlisted === true || stopped !== undefined ? ["the full list of the files it reads"] : []),
  ].join(" and ");
  return {
    id: "M4-CRED-00",
    // GitLab #3176 (operator ruling 2026-12-19): a core step that did not run when the check could not read some files it
    // needed; otherwise a method note (GitLab #3046). The clone findings and the percentage are unaffected either way.
    coverageClass: notRead ? "core-not-run" : "method-limit",
    title: notRead ? `Clone previews: values withheld because the credential check on clone previews could not read ${missed}`
      : checked ? "Clone previews: credential-named files left out of the comparison were read for their values"
      : "Clone previews: the credential check reads some files left out of the comparison in part, or by decision not at all",
    severity: "Info",
    confidence: "N/A",
    category: "Maintainability",
    taxonomy: "M4 — Duplication",
    location: "(repo-wide)",
    status: "Open",
    // !435 security review, round 1: with the listing failed no credential-named file is read, so what is checked is not said.
    evidence: hidesAll ? sentences.join(" ") : `${sentences.join(" ")} What the previews do check: a credential-named file that the duplication engine left out for its size or line limits is read for each of its strings, numbers and comments; one that only the project's .gitignore or .git/info/exclude leaves out (outside build output, dependency folders and tool copies such as a nested checkout, and not through a symbolic link), and a dotenv file such as .env that they leave out, is read for its strings and numbers of at least ${IGNORED_VALUE_LENGTH} characters and its shorter ones under a credential name, and for nothing else; each is read in JSON, JSONC, JSON5, YAML, a dotenv file or a programming language this report reads, and one of those that fails to read hides every string, number and comment of every clone preview read from its two files. A clone that copies one of those values whole has every string, number and comment of its preview hidden, and so does one that has inside a longer string, number or comment a string or number of such a file that has at least ${IGNORED_VALUE_LENGTH} characters, or a shorter one under a credential name.`,
    impact: `${hidesAll
      ? "The clone previews read from their files show no strings, numbers or comments in this report."
      : leaks.length === 0
      ? "A clone preview read from its two files that copies a value this report read from the files named above shows no strings, numbers or comments."
      : "A credential value can be shown in a clone preview in the cases named above."}${withheld > 0 ? ` ${withheld === 1 ? "One clone preview is" : `${withheld} clone previews are`} withheld, ${withheld === 1 ? "its finding naming its" : "each finding naming its"} two files, line ranges and size instead.` : ""} The duplication percentage and the clone findings themselves are unaffected.`,
    // 453-S5-1: no all-clear: a value a file holds in a form this report's readings do not take would still print.
    fix: checked ? "Review the clone previews in this report for credential values before sharing it further: the files named above were read for their values, and a value one of them holds in a form this report's reading of it did not take would print."
      : `Review the clone previews in this report for credential values before sharing it further.${report.credentialFilesUnlisted === true ? " Rerun the scan to have the listing of credential-named files complete and the previews' values shown." : ""}${readings.cloneFiles.length > 0 ? " Rerun the scan with the files named readable and unchanged to have their clones' previews shown." : ""} To have such files checked, keep them in the duplication comparison (narrow the jscpd ignore, pattern or format setting), give this scan read access to the folders named, or rerun on a checkout with fewer ignored files, such as a fresh clone.`,
    value: 1,
    ease: 3,
    safety: 5,
    precisionTier: "high",
  };
}

// #232: jscpd's own statistics.total counts every raw clone it found, including the sub-threshold
// clusters jscpdToFindings still excludes — recompute so the reported percentage
// matches what the findings above actually claim. Reimplements jscpd's own
// Statistic.calculatePercentage (round(cloned/total*10000)/100, verified against
// @jscpd/core's source) rather than guessing a formula.
export function duplicationSummary(
  report: JscpdReport,
): { percentage: number; duplicatedLines: number; totalLines: number; subThresholdCloneCount: number; selfFileCloneCount: number } {
  const totalLines = report.statistics.total.lines;
  const duplicatedLines = report.duplicates.filter(isSignificantClone).reduce((sum, d) => sum + d.lines, 0);
  const percentage = totalLines ? Math.round((10000 * duplicatedLines) / totalLines) / 100 : 0;
  // #365: not part of the headline percentage (that stands behind the significant findings), but
  // surfaced so the small-clone band is visible wherever the summary is printed.
  const subThresholdCloneCount = report.duplicates.filter(isSubThresholdClone).length;
  // #1080/#1095: the self-file tail below the floor. Self-file clones AT OR ABOVE the floor are in
  // the percentage now, exactly like cross-file ones — this counts only what M4-SELF-00 discloses.
  const selfFileCloneCount = report.duplicates.filter(isSubThresholdSelfClone).length;
  return { percentage, duplicatedLines, totalLines, subThresholdCloneCount, selfFileCloneCount };
}

/** GitLab#3179: how many files jscpd compared in each format, from its own report; undefined when the report does not say. */
export function comparedFilesByFormat(report: JscpdReport): Record<string, number> | undefined {
  if (report.statistics.formats === undefined) return undefined;
  return Object.fromEntries(Object.entries(report.statistics.formats)
    .map(([format, { sources }]) => [format, Object.keys(sources ?? {}).length] as const)
    .filter(([, count]) => count > 0)
    .sort(([a], [b]) => a.localeCompare(b)));
}

/**
 * What an inventory of a folder above the audit target could not resolve: each row in the target, and those elsewhere. A
 * link the target leads to has its one row wherever it lies, so it is looked for by its name in the target (GitLab #3908).
 */
export function gapsInTarget(
  inventory: Pick<ProductSourceInventory, "unresolvedConfigurations" | "unfollowedLinks">, prefix: string | undefined,
): { named: ReadonlyArray<SourceInventoryGap>; elsewhere: ReadonlyArray<SourceInventoryGap> } {
  const gaps = inventory.unresolvedConfigurations;
  if (prefix === undefined) return { named: gaps, elsewhere: [] };
  const linkOf = (gap: { kind?: string; path: string }): string | undefined => gap.kind === "source-alias" ? inventory.unfollowedLinks.at(gap.path)?.links.at(-1) : undefined;
  const inside = gaps.filter((gap) => `${gap.path}/`.startsWith(prefix));
  const known = new Set(inside.map(linkOf));
  const linked = inventory.unfollowedLinks.below(prefix, () => true).filter((link) => !known.has(link.links.at(-1)));
  const reached = new Set(linked.map((link) => link.links.at(-1)));
  return { named: [...inside, ...linked.map((link) => ({ ...link, kind: "source-alias" as const }))], elsewhere: gaps.filter((gap) => !inside.includes(gap) && !reached.has(linkOf(gap) ?? "")) };
}

/** GitLab#4091, GitLab#4210: how many gaps of one kind, excluded paths, or covered workspaces, one row names. */
export const ROW_PATHS_NAMED = 20;
/** GitLab#4210: how many characters of one name a row prints. */
export const ROW_NAME_CHARS = 160;
/** The same for one gap's sentence, which holds names: longer than any sentence Harvey writes around them. */
export const ROW_TEXT_CHARS = 800;

/**
 * GitLab#4210: `text` with its middle replaced by a count when it is longer than `limit`. The masking is done first, here:
 * a cut made before it could leave part of a credential-shaped or held name that no later pass recognises.
 */
export function rowText(text: string, limit = ROW_TEXT_CHARS): string {
  const shown = redactedPath(text);
  if (shown.length <= limit) return shown;
  const masked = redactedBeforeCut(shown);
  if (masked.length <= limit) return masked;
  const half = limit / 2;
  // A character written as two code units is not split.
  const head = masked.slice(0, half).replace(/[\uD800-\uDBFF]$/, "");
  const tail = masked.slice(-half).replace(/^[\uDC00-\uDFFF]/, "");
  return `${head}…[${masked.length - head.length - tail.length} characters not shown]…${tail}`;
}

/** Workspace labels as one row prints them: the first ROW_PATHS_NAMED, and how many more. */
export function rowScopes(scopes: readonly string[]): string {
  const named = scopes.slice(0, ROW_PATHS_NAMED).map((scope) => rowText(scope, ROW_NAME_CHARS)).join(", ");
  return scopes.length > ROW_PATHS_NAMED ? `${named}, and ${scopes.length - ROW_PATHS_NAMED} more (${scopes.length} workspaces in all)` : named;
}

/** One gap as a row holds it: `reason` is already the printed text, and `key` tells two gaps that print alike apart. */
export interface RowGap {
  scope?: string;
  kind: string;
  reason: string;
  key?: string;
}

const GAP_KIND_NAMES: Readonly<Record<string, string>> = {
  "source-alias": "source alias(es)",
  unreadable: "unreadable folder or file gap(s)",
  configuration: "unresolved source configuration gap(s)",
};

// What is said of the gaps a row does not name, where "not assessed" would be the wrong word.
const GAP_KIND_TAILS: Readonly<Record<string, string>> = {
  "source-alias": "what they lead to is not assessed either",
  "reduced-mode": "the workspaces they cover ran in the same reduced mode",
  "uncertain-entry": "the results they cover are uncertain in the same way",
};

/**
 * GitLab#4210: the gaps as the entries of a row's reason. A gap that several workspaces share is written once, each kind
 * names its first ROW_PATHS_NAMED gaps and counts the rest, and the gaps the same workspaces share stand under one list of
 * them: a list in front of each gap passed the capture limit on a tree of long workspace names.
 */
export function gapEntries(gaps: readonly RowGap[]): string[] {
  const kinds = new Map<string, Map<string, { reason: string; scopes: Set<string> }>>();
  for (const gap of gaps) {
    let held = kinds.get(gap.kind);
    if (!held) kinds.set(gap.kind, (held = new Map()));
    const key = gap.key ?? gap.reason;
    let entry = held.get(key);
    if (!entry) held.set(key, (entry = { reason: gap.reason, scopes: new Set() }));
    if (gap.scope !== undefined) entry.scopes.add(gap.scope);
  }
  // The named gaps by the workspaces they cover, in the order each set was first met.
  const covers = new Map<string, { scopes: string[]; reasons: string[] }>();
  const over: string[] = [];
  for (const [kind, held] of kinds) {
    const all = [...held.values()];
    for (const { reason, scopes } of all.slice(0, ROW_PATHS_NAMED)) {
      const set = JSON.stringify([...scopes]);
      let group = covers.get(set);
      if (!group) covers.set(set, (group = { scopes: [...scopes], reasons: [] }));
      group.reasons.push(reason);
    }
    if (all.length <= ROW_PATHS_NAMED) continue;
    const covered = new Set(all.flatMap(({ scopes }) => [...scopes]));
    const across = covered.size > 1 ? `, across ${covered.size} workspace(s)` : "";
    over.push(`${all.length - ROW_PATHS_NAMED} more ${GAP_KIND_NAMES[kind] ?? `${kind} gap(s)`} are not named here (${all.length} in all${across}), so that this row stays short enough to read; ${GAP_KIND_TAILS[kind] ?? "what they cover is not assessed either"}`);
  }
  // One workspace's name is short enough to stand in front of each of its gaps.
  const entries = [...covers.values()].flatMap(({ scopes, reasons }) => scopes.length > 1
    ? [`${rowScopes(scopes)}: ${reasons.join("; ")}`]
    : reasons.map((reason) => scopes.length === 1 ? `${rowScopes(scopes)}: ${reason}` : reason));
  return [...entries, ...over];
}

/** The source inventory's gaps as row gaps, each name masked and then bounded. */
export function sourceRowGaps(gaps: readonly SourceInventoryGap[]): RowGap[] {
  return gaps.map((gap) => ({
    kind: gap.kind ?? "configuration",
    key: `${gap.path}\0${gap.reason}`,
    reason: `${rowText(gap.path, ROW_NAME_CHARS)}: ${rowText(gap.reason)}`,
  }));
}

/** The source inventory's gaps as the entries of a row's reason. */
export function sourceGapEntries(gaps: readonly SourceInventoryGap[]): string[] {
  return gapEntries(sourceRowGaps(gaps));
}

// #223/#505: knip throws (rather than reporting) when it can't resolve a target's config/plugin
// imports — most often because the target's own node_modules isn't installed, or (on a monorepo)
// because a per-workspace run timed out (#505: the whole-repo run hung indefinitely in knip's
// workspace-resolution stage; quality-scan now runs knip per workspace with a hard timeout
// instead). M4 (jscpd) has no such dependency, so a knip gap shouldn't cost the engagement its
// duplication findings too. The CLI catches the throw/timeout per workspace and substitutes this
// disclosure finding for the M5-* findings the affected workspace(s) would otherwise have
// produced — a visible partial, not a silent skip or a silent stall, matching the coverage gap
// disclosure pattern already used for M7's Turbopack bundle-manifest gap
// (src/detectors/bundle-stats.ts, id M7B-03). `reason` may name a single cause (whole-repo target)
// or list several workspace:cause pairs (monorepo target, partial coverage).
export function knipUnavailableFinding(reason: string): Finding {
  return {
    id: "M5-00",
    // Emitted only for a workspace, file or whole target that knip did not examine, so a step of M5 did not run (GitLab #3046).
    coverageClass: "core-not-run",
    title: "M5 dead-code scan (knip) did not complete for every workspace",
    severity: "Info",
    confidence: "N/A",
    category: "Maintainability",
    taxonomy: "M5 — Slop / dead code",
    location: "(repo-wide)",
    status: "Open",
    evidence: `knip did not complete: ${reason}`,
    impact: "Dead-code coverage for this engagement is incomplete for this pass — a disclosed coverage gap, not a finding of zero dead code.",
    fix: "Resolve the stated scope gap before rerunning `pnpm quality-scan`: repair a missing dependency or config, include an excluded workspace only if it belongs in the audit, or add a root Knip workspace config for root sources. Raise --timeout only for a measured timeout.",
    value: 1,
    ease: 3,
    safety: 5,
  };
}

const LANGUAGE_NAMES: Readonly<Record<string, string>> = { python: "Python", go: "Go", rust: "Rust", csharp: "C#", c: "C", cpp: "C++" };

/**
 * GitLab#3179 (operator ruling 2026-12-19): on a target whose product source holds no JavaScript or TypeScript file, M5-00
 * is a method note. knip follows the imports of JavaScript and TypeScript files from the entry points package.json names,
 * so an app written in other languages gives it nothing to follow; that is how the engine works, not a step that failed.
 * `otherLanguages` counts the target's other source files by the language the shared source inventory names
 * (sourceLanguage, src/detectors/load-sources.ts), as quality-scan's own walk found them. The CLI emits this only when that
 * walk listed every folder and resolved every source configuration; a knip failure on a target that holds JavaScript or
 * TypeScript stays knipUnavailableFinding.
 */
export function knipNoJavaScriptSourceFinding(otherLanguages: Readonly<Record<string, number>>): Finding {
  const held = Object.entries(otherLanguages).filter(([, count]) => count > 0).sort(([a], [b]) => a.localeCompare(b));
  const total = held.reduce((sum, [, count]) => sum + count, 0);
  const languages = held.length > 0
    ? `Its source is in other languages: ${held.map(([language, count]) => `${LANGUAGE_NAMES[language] ?? language} ${count} file${count === 1 ? "" : "s"}`).join(", ")} (${total} source file${total === 1 ? "" : "s"} in all), and dead code in them is outside what this engine reads.`
    : "It holds no Python, Go, Rust, C#, C or C++ source file either.";
  return {
    id: "M5-00",
    coverageClass: "method-limit",
    title: "M5 dead-code engine (knip) reads JavaScript and TypeScript, and this app holds none",
    severity: "Info",
    confidence: "N/A",
    category: "Maintainability",
    taxonomy: "M5 — Slop / dead code",
    location: "(repo-wide)",
    status: "Open",
    evidence: `The dead-code engine (knip) builds the import graph of an app's JavaScript and TypeScript files from the entry points its package.json and framework configuration name, and reports the files, exports and dependencies nothing in that graph reaches. This app's product source holds no JavaScript or TypeScript file. ${languages}`,
    impact: "This engine reports no unused file or export for this app, because none of its source is in a language the engine reads. The other M5 checks in this report state, in their own rows, what they read in each language.",
    fix: "No change is needed for this audit.",
    value: 1,
    ease: 3,
    safety: 5,
    precisionTier: "high",
  };
}

/**
 * GitLab #2324: the client's knip settings quality-scan wrote its own value over (KNIP_HARVEY_VALUES in
 * src/scan/knip-settings.ts), the M5 counterpart of M4-CONFIG-00. A setting that would take knip outside the project is
 * not here: it is refused, and M5-00 carries that sentence.
 */
export function knipSettingsFinding(names: readonly string[]): Finding | undefined {
  if (names.length === 0) return undefined;
  const shown = shownSettingNames(names);
  return {
    id: "M5-CONFIG-00",
    // Settings that only decide knip's exit status; the dead-code result was measured as if they were absent (GitLab #3046).
    coverageClass: "method-limit",
    title: `${names.length} setting(s) in the project's knip configuration not applied`,
    severity: "Info",
    confidence: "N/A",
    category: "Maintainability",
    taxonomy: "M5 — Slop / dead code",
    location: "(repo-wide)",
    status: "Open",
    evidence: `Settings in the project's knip configuration (a knip configuration file or the knip key of package.json) this scan did not apply: ${shown}. The dead-code result was measured as if they were absent, because they decide only whether knip reports failure through its exit status, which this scan does not use.`,
    impact:
      "The M5 dead-code findings in this report do not reflect these settings. The settings that choose which files, dependencies and issue types are examined (entry, project, paths, workspaces, the plugin settings, the ignore settings, rules, include and exclude) are applied when they keep the scan inside the project.",
    fix: "No change is needed for this audit.",
    value: 1,
    ease: 3,
    safety: 5,
    precisionTier: "high",
  };
}

/**
 * GitLab #2351 / #2371 (operator ruling 2026-11-29: redact and disclose): knip's result is not confined to the audit
 * target. It runs the project's configuration code, and like the TypeScript compiler it follows the project's TypeScript
 * configuration and imports wherever they point, so it can read files outside the target, and one it reads there can
 * change the result. MEASURED 2026-11-30 on a made-up target whose src/rel.ts imports a file beside the target that
 * imports the target's src/lib.ts: run without a sandbox (and in the reduced tier, which has none on Linux) knip read
 * that file and did not report src/lib.ts as unused; inside the macOS sandbox the read was refused and it did (since
 * GitLab #2383 the sandbox opens nothing above the checkout: no node_modules folder or manifest there either). A file
 * beside the target that does not parse changed nothing. `references` is outwardReferenceSentence's sentence about
 * this project. Every M5 run that produced a result carries this row.
 */
export function knipReachFinding(configurationRan: boolean, references: string, ignoreRulesAboveNotApplied = false): Finding {
  // 410-R1-2: the sandbox reads no .gitignore above the audited folder (GitLab #2351's read-nothing arm names those
  // files), so knip no longer applies the repository's ignore rules to a sub-folder audited on its own. Said as M4 says
  // it (GitLab #2395, operator ruling 2026-11-30): nothing above the folder is looked at to say so.
  const ignored = ignoreRulesAboveNotApplied
    ? " The dead-code engine ran sandboxed with the audited folder as its whole view, so it applied only the audited folder's own ignore rules. Ignore rules above the audited folder, if any exist, were not applied, so build output, generated files or vendored code inside the folder may be reported as unused files; audit from the repository root, which run-audit passes for each app it audits, to apply them."
    : "";
  const ran = configurationRan
    ? "The dead-code engine (knip) ran with its plugins on, so it ran this project's own configuration code: its knip configuration, if it has one, and the configuration files the plugins load, such as vite.config.* and vitest.config.*."
    : "The dead-code engine (knip) ran with its plugins off, so it ran none of this project's configuration code.";
  return {
    id: "M5-SCOPE-00",
    // Every M5 run that produced a result carries this row: what knip may read outside the folder is a limit of the method (GitLab #3046).
    coverageClass: "method-limit",
    title: "M5 dead-code result is not confined to the audited folder",
    severity: "Info",
    confidence: "N/A",
    category: "Maintainability",
    taxonomy: "M5 — Slop / dead code",
    location: "(repo-wide)",
    status: "Open",
    evidence: `${ran} Like the TypeScript compiler, it follows the project's TypeScript configuration and imports wherever they point: tsconfig.json or jsconfig.json \`extends\`, \`compilerOptions.paths\` and \`references\`, and imports that resolve outside the audited folder, can make it read files outside the audited folder. Where the audit machine has a sandbox for it (macOS), every read outside the client checkout is refused, so a setting or import that names a file there finds nothing and packages installed in a folder above the checkout are not found; where it has none, the project's configuration code runs only when the operator vouched for the checkout, but these references are still followed.${ignored} ${references}`,
    impact:
      "A file read outside the audited folder can change the M5 dead-code findings in this report: a file there that imports one of this project's files makes it count as used, so it is not reported as unused. The findings describe the audited folder together with what knip read outside it.",
    fix: "To measure the audited folder on its own, point the settings and imports named above inside it, or audit the folder that holds both as the target, then re-run `pnpm quality-scan`. No change is needed when the files outside belong to the same repository.",
    value: 1,
    ease: 3,
    safety: 5,
    precisionTier: "high",
  };
}

// #505: the M4 mirror of knipUnavailableFinding — jscpd has no node_modules dependency, but a
// per-workspace run can still time out (the same whole-repo hang the issue reports, just on the
// duplication side) or crash on one workspace without losing the others' results. `M4-99` (not
// `M4-00`, which jscpdToFindings already uses for the #365 sub-threshold-clone disclosure) keeps
// this a distinct, non-colliding meta row.
export function jscpdUnavailableFinding(reason: string): Finding {
  return {
    id: "M4-99",
    // Emitted only for a workspace or target whose jscpd run did not complete, so a step of M4 did not run (GitLab #3046).
    coverageClass: "core-not-run",
    title: "M4 duplication scan (jscpd) did not complete for every workspace",
    severity: "Info",
    confidence: "N/A",
    category: "Maintainability",
    taxonomy: "M4 — Duplication",
    location: "(repo-wide)",
    status: "Open",
    evidence: `jscpd did not complete: ${reason}`,
    impact: "Duplication coverage for this engagement is incomplete for this pass — a disclosed coverage gap, not a finding of zero duplication.",
    fix: "Re-run `pnpm quality-scan` with a longer --timeout, or investigate the affected workspace(s) individually.",
    value: 1,
    ease: 3,
    safety: 5,
  };
}

/**
 * GitLab#3179: jscpd ran to the end and its report counts no line compared, so M4 examined nothing. It is emitted on that
 * measurement alone, whatever language the target is written in: a Python or Go app that jscpd compared is examined,
 * and the JavaScript/TypeScript count of quality-scan's own source walk no longer decides it. The audit runner reads the
 * same zero as not assessed (an Examined with no unit is refused, src/audit-runner.ts), so the row and this notice agree.
 */
export function jscpdComparedNothingFinding(): Finding {
  return {
    id: "M4-99",
    coverageClass: "core-not-run",
    title: "M4 duplication scan (jscpd) compared no file",
    severity: "Info",
    confidence: "N/A",
    category: "Maintainability",
    taxonomy: "M4 — Duplication",
    location: "(repo-wide)",
    status: "Open",
    evidence: "The duplication engine (jscpd) ran over the target and compared no file, so no duplication was measured. It compares source in JavaScript, TypeScript, Python, Go, Rust, Java, C#, PHP, Ruby and many other languages, and markup and configuration files; a file is left out of the comparison when an ignore rule named in this report matches it, when it is in no format the engine reads, or when it is outside the engine's size limits.",
    impact: "Duplication was not measured for this target — a disclosed coverage gap, not a finding of zero duplication.",
    fix: "If the target holds source code, check that no ignore rule named in this report matches it, then re-run `pnpm quality-scan`.",
    value: 1,
    ease: 3,
    safety: 5,
  };
}

/**
 * GitLab#3199 (operator ruling 2026-12-20): jscpd compared files, but none in a programming language (manifests, lockfiles,
 * configuration, data, markup, templates, styles or prose; SQL and shell scripts are code, NON_CODE_FORMATS). The line
 * total it reports then counts those lines, and "0% duplication" would read as a result about code that is not there, so M4
 * is not assessed. The clones it found in those files are still listed, as findings of the module. The audit runner reads
 * the stderr marker of the same measurement (NO_CODE_COMPARED_MARKER), so the row and the module status agree.
 */
export const NO_CODE_COMPARED_MARKER = "compared no file in a programming language";
export function jscpdComparedNoCodeFinding(comparedByFormat: Readonly<Record<string, number>>, cloneCount = 0): Finding {
  const files = (count: number): string => `${count} file${count === 1 ? "" : "s"}`;
  const listed = Object.entries(comparedByFormat).filter(([, count]) => count > 0).map(([format, count]) => `${format} ${files(count)}`).join(", ");
  const found = cloneCount > 0 ? ` The ${cloneCount} duplicate block${cloneCount === 1 ? "" : "s"} it found in those files ${cloneCount === 1 ? "is" : "are"} listed as findings, and the duplication percentage counts their lines; it is not a measure of the duplication of code.` : "";
  return {
    id: "M4-99",
    coverageClass: "core-not-run",
    title: "M4 duplication scan (jscpd) compared no file in a programming language",
    severity: "Info",
    confidence: "N/A",
    category: "Maintainability",
    taxonomy: "M4 — Duplication",
    location: "(repo-wide)",
    status: "Open",
    evidence: `The duplication engine (jscpd) ${NO_CODE_COMPARED_MARKER}: it compared ${listed || "no file"}, which are manifest, lockfile, configuration, data, markup, template, style or prose formats, so no code was compared.${found} It reads source in JavaScript, TypeScript, Python, Go, Rust, Java, C#, PHP, Ruby, shell, SQL and many other languages; a source file is left out of the comparison when an ignore rule named in this report matches it, when it is in no format the engine reads, or when it is outside the engine's size limits.`,
    impact: "Duplication of code was not measured for this target: it holds no source code the engine compared. Any duplication percentage printed for it counts the lines of the files named above and is not a finding of zero duplication in code.",
    fix: "If the target holds source code, check that no ignore rule named in this report matches it, then re-run `pnpm quality-scan`.",
    value: 1,
    ease: 3,
    safety: 5,
  };
}

// #931: jscpd writing NO report is genuinely ambiguous — it's #505's clean "fewer than 2 comparable
// source files" shape, OR jscpd analysed nothing despite files being present (MEASURED on
// documenso/documenso, 3,395 files: the same commit/flags produced 0 findings at one absolute
// clone path and 1,256 at another). `comparableFileCount` is the scope's own source-file count,
// computed independently of jscpd's own file discovery — this doesn't explain the report's
// absence, it only decides whether that absence is disclosable as a coverage gap or safe to treat
// as a real zero-duplication result.
export function jscpdAnalysedNothingReason(comparableFileCount: number): string | undefined {
  if (comparableFileCount < 2) return undefined;
  return `jscpd wrote no report despite ${comparableFileCount} comparable source file(s) present under this scope — it analysed nothing`;
}

// #580: a knip run that completes without throwing can still have silently mis-resolved entry
// points — knip auto-detects the Vite plugin from the target's installed deps, and if that
// activation fails (vite not in deps, or declared but not actually installed) knip falls back to
// its default index.*-only entry resolution and can report most of a real Vite app's src/ as
// unused. Two independent signals, MEASURED against a synthetic Vite fixture (2026-07-18): (1) a
// mis-resolved run (no vite install at all) reported 5/7 = 71% of scanned source files unused,
// including vite.config.ts itself; the same fixture with `vite` genuinely installed dropped to
// 4/7 with vite.config.ts correctly excluded — so an implausibly high unused-file ratio is a real,
// measured tell, not a guess. (2) the scope carries Vite's own entry markers
// (vite.config.*/index.html) with vite NOT resolvable from that directory (walking node_modules up
// the tree the way Node's own resolution does) — the exact "plugin didn't activate" precondition.
// Either signal alone is enough to distrust the number (the issue's "prefer disclosure at minimum"
// bar); a target with neither is unaffected. totalSourceFiles/hasViteMarkers/viteResolvable are
// filesystem facts the CLI supplies, so this stays a pure, testable transform over them.
const UNUSED_FILE_RATIO_THRESHOLD = 0.5;
const MIN_FILES_FOR_RATIO_SIGNAL = 5;

export function knipEntryUncertainReason(
  report: KnipReport,
  totalSourceFiles: number,
  hasViteMarkers: boolean,
  viteResolvable: boolean,
): string | undefined {
  const reasons: string[] = [];
  if (totalSourceFiles >= MIN_FILES_FOR_RATIO_SIGNAL) {
    const ratio = report.files.length / totalSourceFiles;
    if (ratio > UNUSED_FILE_RATIO_THRESHOLD) {
      reasons.push(
        `${report.files.length}/${totalSourceFiles} source files (${Math.round(ratio * 100)}%) reported unused — implausibly high, a signal of mis-resolved entry points rather than genuine dead code`,
      );
    }
  }
  if (hasViteMarkers && !viteResolvable) {
    reasons.push(
      "target has vite.config.*/index.html but `vite` isn't resolvable from this scope — knip's Vite plugin auto-detection likely didn't activate, so entry resolution is unverified",
    );
  }
  return reasons.length ? reasons.join("; ") : undefined;
}

// #580: mirrors knipUnavailableFinding's spot (M5-00, "did not complete") one row down — M5-99
// covers the opposite shape: knip DID complete, but the result looks untrustworthy. Distinct from
// M4-99 (M4's own did-not-complete gap) and M5-00 by taxonomy, not just id.
export function knipEntryUncertainFinding(reason: string): Finding {
  return {
    id: "M5-99",
    // knip completed and produced a result; this says its entry resolution may over- or under-state it (GitLab #3046).
    coverageClass: "method-limit",
    title: "M5 dead-code result may be unreliable for one or more scopes",
    severity: "Info",
    confidence: "N/A",
    category: "Maintainability",
    taxonomy: "M5 — Slop / dead code",
    location: "(repo-wide)",
    status: "Open",
    evidence: `knip completed but entry resolution looks uncertain: ${reason}`,
    impact:
      "The M5 unused-file/export counts above may be significantly over- or under-stated for the affected scope(s) rather than a trustworthy measurement — a disclosed uncertainty, not a finding of confirmed dead code.",
    fix: "Add an explicit knip config for the scope (e.g. entry: index.html for a Vite app) or install the target's dependencies so knip's plugin auto-detection can activate, then re-run `pnpm quality-scan` and compare the unused-file count.",
    value: 1,
    ease: 3,
    safety: 5,
  };
}

// #810: knip normally needs the TARGET's node_modules installed, because it LOADS the target's own
// knip config and every framework plugin config (vite.config.ts, next.config.ts, ...) — and those
// config files import packages that don't resolve without the deps, so knip aborts and M5 produced
// only the M5-00 "did not complete" gap (zero dead-code findings). quality-scan now RE-RUNS knip
// with every knip plugin disabled and Harvey-inferred entry points (buildDegradedKnipConfig) so no
// target config file is loaded at all — it produces dead-code findings from source alone. Those
// findings are review-tier (the unused-FILE ones are entry-graph-contingent, same as #696's
// inferred-entry path) and this M5-98 row discloses that the scope ran in that reduced mode rather
// than a clean, deps-resolved run — a visible partial per the coverage guard, not a silent degrade.
// Distinct id from M5-00 (didn't complete AT ALL) and M5-99 (completed but entry resolution looks
// untrustworthy) so the three failure/limitation shapes stay legible in the report.
export function knipReducedTierFinding(reason: string): Finding {
  return {
    id: "M5-98",
    // knip ran with its plugins off and Harvey-inferred entries and produced findings: a reduced run of a step that ran (GitLab #3046).
    coverageClass: "method-limit",
    title: "M5 dead-code scan ran in reduced (no-dependencies) mode for one or more scopes",
    severity: "Info",
    confidence: "N/A",
    category: "Maintainability",
    taxonomy: "M5 — Slop / dead code",
    location: "(repo-wide)",
    status: "Open",
    evidence: `knip ran with all plugins disabled and Harvey-inferred entry points instead of the target's own configuration, for the reason that follows: ${reason}`,
    impact:
      "The M5 findings for the affected scope(s) come from a source-only run with no dependency/plugin resolution. Framework-contract entries preserve known route graphs, inferred unused files stay review-tier, and resolver-contingent workspace imports from config/type-only sources stay informational. Source-local unused exports and ordinary runtime imports remain actionable.",
    fix: "Install the target repo's dependencies (npm/pnpm/yarn install) so knip can load the target's own config and framework plugin configs, then re-run `pnpm quality-scan` for confirmed (non-review) file findings. Where the reason is that the machine has no sandbox, re-run on one that has (macOS).",
    value: 1,
    ease: 3,
    safety: 5,
  };
}

// Knip reports can come from separate member runs or one root-configured workspace run. Merge
// them before the existing finding transforms; CLI paths are already target-relative.
export function mergeJscpdReports(reports: JscpdReport[]): JscpdReport {
  return {
    statistics: {
      total: {
        percentage: 0, // recomputed from the merged duplicates by duplicationSummary; not meaningful pre-merge
        duplicatedLines: reports.reduce((sum, r) => sum + r.statistics.total.duplicatedLines, 0),
        lines: reports.reduce((sum, r) => sum + r.statistics.total.lines, 0),
      },
      // The files compared are known for the merge only when every run says which it compared.
      ...(reports.length > 0 && reports.every((r) => r.statistics.formats !== undefined) ? {
        formats: Object.fromEntries([...new Set(reports.flatMap((r) => Object.keys(r.statistics.formats!)))].map((format) => [
          format, { sources: Object.assign({}, ...reports.map((r) => r.statistics.formats![format]?.sources ?? {})) as Record<string, unknown> },
        ])),
      } : {}),
    },
    duplicates: reports.flatMap((r) => r.duplicates),
    ...(reports.length > 0 && reports.every((r) => r.credentialFilesInTarget !== undefined)
      ? { credentialFilesInTarget: [...new Set(reports.flatMap((r) => r.credentialFilesInTarget!))] } : {}),
    // GitLab #2469: one run whose listing failed speaks for the merge.
    ...(reports.some((r) => r.credentialFilesUnlisted === true) ? { credentialFilesUnlisted: true as const } : {}),
    // GitLab #2455: the merge lists the ignored files only when every run listed them; a run that stopped speaks for it.
    ...(reports.length > 0 && reports.every((r) => r.credentialFilesIgnoredByTarget !== undefined) ? {
      credentialFilesIgnoredByTarget: {
        ...(reports.every((r) => r.credentialFilesIgnoredByTarget!.files !== undefined)
          ? { files: [...new Set(reports.flatMap((r) => r.credentialFilesIgnoredByTarget!.files!))] }
          : (({ unlisted, limits }) => ({ unlisted, ...(limits ? { limits } : {}) }))(reports.find((r) => r.credentialFilesIgnoredByTarget!.files === undefined)!.credentialFilesIgnoredByTarget!)),
        unreadable: [...new Set(reports.flatMap((r) => r.credentialFilesIgnoredByTarget!.unreadable))].sort(),
        // 453-R4-1: a dotenv file any run read without git's confirmation stays named so.
        ...(reports.some((r) => (r.credentialFilesIgnoredByTarget!.unconfirmed ?? []).length > 0)
          ? { unconfirmed: [...new Set(reports.flatMap((r) => r.credentialFilesIgnoredByTarget!.unconfirmed ?? []))].sort() } : {}),
      },
    } : {}),
    ...(reports.some((r) => r.credentialCheckClientExcludes !== undefined)
      ? { credentialCheckClientExcludes: [...new Set(reports.flatMap((r) => r.credentialCheckClientExcludes ?? []))] } : {}),
  };
}

export function mergeKnipReports(reports: KnipReport[]): KnipReport {
  return {
    files: reports.flatMap((r) => r.files),
    issues: reports.flatMap((r) => r.issues),
  };
}

// #400: same test-path shape src/cli/quality-scan.ts's SKIP_FILE/SKIP_DIRS already excludes from
// the #360 diverged-clone pass's file selection — a test naming an auth path (e.g.
// tests/e2e/auth/idp-initiated.spec.ts) is not itself a per-handler authorization check.
function isTestPath(path: string): boolean {
  return /(\.test\.|\.spec\.)|(^|\/)(__tests__|e2e)(\/|$)/.test(path);
}

// #399: v2 widening of the #360 diverged-clone pass's file-selection scope. touchesSecurityPath
// is deliberately narrow (auth/guard/middleware/security path vocabulary) and misses the AI-
// duplication vein #399 measured on proposit: per-entity copies (lib/ai/tools/*-tools.ts,
// lib/stores/*.store.ts) whose paths say nothing about security but whose bodies scope a supabase
// query by a tenant key (organisation_id, tenant_id, ...) — the same "patched one copy, missed
// the other" risk #360 targets, just outside the path vocabulary. Requires BOTH signals (not
// either alone) to keep the pass's false-positive rate defensible: a tenant-key literal alone is
// common in plain data shapes, and a supabase call alone is most of the app.
const SUPABASE_QUERY_RE = /\.(from|rpc)\(|supabase\.(from|rpc|auth)\b|createClient\(|createServerClient\(|createClientComponentClient\(/;

export function touchesTenantSupabasePath(source: string): boolean {
  return TENANT_KEY_RE.test(source) && SUPABASE_QUERY_RE.test(source);
}

// fileLineCounts is caller-supplied (read from disk) so this stays a pure,
// testable transform — and so the reported line count is measured, not guessed.
// #696: inferredEntryFiles names files whose scope had NO knip config, so Harvey inferred the entry
// graph. A file "unused" under an inferred graph is not confirmed dead code — it could be a
// dynamically-registered entry Harvey's globs missed — so those FILE findings drop to review tier.
// Unused EXPORTS/TYPES are not entry-contingent in the same way and are unaffected.
export function knipToFindings(
  report: KnipReport,
  fileLineCounts: Record<string, number> = {},
  inferredEntryFiles: Set<string> = new Set(),
  // #1050: the package.json paths whose scope ran without resolving the target's own config and
  // plugins. Their unused-dependency verdicts are review tier — see the dependency block below.
  unresolvedDepScopes: Set<string> = new Set(),
  // #1871: package.json paths from a no-lockfile preparation failure. There is no installed or
  // reproducibly resolved dependency surface, so package/config-dependent claims are visible but
  // informational. A normal reduced retry or lockfile-backed failed install does not enter this
  // set and retains the established M5 review-tier semantics.
  unresolvedDependencySurfacePaths: Set<string> = new Set(),
  // Unlisted-import rows whose originating config/type-only source was examined while target
  // plugins/config were disabled. The reference is visible, but its resolver/declaration context
  // is not; keep the row visible and informational until the full tier runs.
  unresolvedUnlistedImportPaths: Set<string> = new Set(),
  // The text of the files a row is placed or worded by, keyed by the path as knip cited it (normalised by
  // catalogFileKey): each catalog-citing YAML file and the package.json beside it, so a lineless catalog entry can be
  // placed in the YAML or in package.json (see catalogHome), and each package.json that cites a devDependency, so a
  // package listed in both dependencies and devDependencies is told from an unused one (GitLab #2480).
  // Each text comes with its file identity (device and inode), which keys the parse cache, so that one file under
  // several names is parsed once.
  citedFileText: ReadonlyMap<string, { identity: string; text: string }> = new Map(),
  // package.json paths whose scope declares a dependency that is not installed there. Knip learns which program a
  // package provides from its installed copy, so a binary "provided by no dependency" may be one of these (GitLab #2463).
  uninstalledDependencyPaths: Set<string> = new Set(),
  // GitLab #2499 (457-R4-1): for each file a row is drawn from (a file row's own path, an issue's file), the source files
  // in the scope knip ran over that the audit could not read. Knip never saw their imports, so any row drawn from such a
  // scope may be wrong in either direction; each is review tier with a sentence of its own, whatever kind it is. Not the
  // inferred-entry or unresolved-config sets above, whose reasons are other conditions.
  unreadableScopeFiles: ReadonlyMap<string, readonly string[]> = new Map(),
): Finding[] {
  const findings: Finding[] = [];
  let n = 0;
  let marked: { from: number; path: string } | undefined;
  const flushUnreadable = (): void => {
    if (marked === undefined) return;
    const files = unreadableScopeFiles.get(marked.path);
    if (files !== undefined && files.length > 0) {
      const listed = distinctPrinted(files, printedPath).slice(0, 3).join(", ");
      const names = files.length <= 3 ? listed : `${listed} and ${files.length - 3} more`;
      const sentence = `Harvey could not read ${names}, so a use inside ${files.length === 1 ? "it is" : "them is"} not seen; check before acting on this row.`;
      for (let i = marked.from; i < findings.length; i += 1) {
        const row = findings[i]!;
        if (row.confidence === "Confirmed") row.confidence = "Review";
        if (row.precisionTier === "high") row.precisionTier = "review";
        row.evidence = `${row.evidence} ${sentence}`;
        row.impact = `${row.impact} ${sentence} The row is shown at review tier.`;
        row.fix = `Restore read access to ${names} (see M5-00) and rerun; then ${row.fix.charAt(0).toLowerCase()}${row.fix.slice(1)}`;
      }
    }
    marked = undefined;
  };

  // #1101: M5 ids are positional, and knip's own file/issue order is not stable run-to-run
  // (MEASURED 2026-07-26: 8 identical `pnpm quality-scan targets/calibration` runs produced 3
  // distinct orderings). Unsorted, "M5-22" names a different finding on each run — churn in the
  // client's deliverable and spurious drift in the committed artifacts. Sorting by path makes the
  // id a stable handle on the finding rather than on the position knip happened to emit it in.
  const sortedFiles = [...report.files].sort();
  const sortedIssues = [...report.issues].sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : 0));

  for (const file of sortedFiles) {
    flushUnreadable();
    marked = { from: findings.length, path: file };
    n += 1;
    const lines = fileLineCounts[file];
    const securityPath = touchesSecurityPath(file);
    const inferred = inferredEntryFiles.has(file);
    const unreferenced = lines === undefined ? "Entire file is unreferenced." : `Entire file (${lines} lines) is unreferenced.`;
    const securityImpact = securityPath
      ? `${unreferenced} Sits in an auth/guard/security path — confirm where authorization is actually enforced before assuming this is dead weight (cross-check against the M1 authorization review).`
      : unreferenced;
    findings.push({
      id: positionalId("M5", n),
      title: securityPath ? `Unused security-relevant file: ${redactedPath(file)}` : `Unused file: ${redactedPath(file)}`,
      severity: securityPath ? "Medium" : "Low",
      confidence: inferred ? "Review" : "Confirmed",
      category: "Maintainability",
      taxonomy: "M5 — Slop / dead code",
      location: file,
      status: "Open",
      evidence: inferred
        ? "knip: file is never imported given Harvey-inferred entry points (target ships no knip config)."
        : "knip: file is never imported from any entry point.",
      impact: inferred
        ? `${securityImpact} Unreachable given Harvey-inferred entry points — the target ships no knip config, so this is a review candidate, not confirmed dead code.`
        : securityImpact,
      fix: inferred
        ? "Confirm the file isn't a dynamically-registered entry (route handler, plugin, config-referenced module) Harvey's inferred entry graph missed; if it's genuinely unreferenced, delete it."
        : "Delete the file (confirm it isn't a planned/unwired entry point first).",
      value: securityPath ? 4 : 2,
      ease: 5,
      safety: 4,
      // knip's dead-file detection is deterministic given its entry config — ~100% precise once the
      // framework/dynamic-ref FP class is configured (issue #72). With Harvey-inferred entries the
      // graph itself is uncertain, so those file findings are review tier, not high (#696).
      precisionTier: inferred ? "review" : "high",
    });
  }

  // A file is parsed at most once in this call, however many issues, entries and file names it comes with (the cache is
  // keyed by the file's identity, not by its text, whose hash V8 computes from the length alone past 16,383 characters),
  // and the texts parsed in all stay within CATALOG_PARSE_BUDGET characters: a file past it is not parsed, and a row it
  // would have placed or worded says it could not be read.
  const parsedFiles = new Map<string, boolean | ManifestFacts | undefined>();
  let parsedChars = 0;
  const parsedOnce = <T extends boolean | ManifestFacts>(kind: "yaml" | "manifest", key: string, parse: (text: string) => T | undefined): T | undefined => {
    const held = citedFileText.get(key);
    if (held === undefined) return undefined;
    const cacheKey = `${kind}:${held.identity}`;
    if (!parsedFiles.has(cacheKey)) {
      const withinBudget = parsedChars + held.text.length <= CATALOG_PARSE_BUDGET;
      if (withinBudget) parsedChars += held.text.length;
      parsedFiles.set(cacheKey, withinBudget ? parse(held.text) : undefined);
    }
    return parsedFiles.get(cacheKey) as T | undefined;
  };
  flushUnreadable();
  for (const issue of sortedIssues) {
    flushUnreadable();
    marked = { from: findings.length, path: issue.file };
    const securityPath = touchesSecurityPath(issue.file);
    // #1080: knip's CODEOWNERS enrichment on this row (present only when the target ships a
    // CODEOWNERS file) — appended to every finding built from this issue below rather than its own
    // finding, since it's routing metadata for an existing issue, not an issue of its own.
    const ownerNote = issue.owners?.length ? ` Owned by: ${issue.owners.map((o) => o.name).join(", ")}.` : "";

    // Unused VALUE exports — genuine dead code once entry config is set (#72): confirmed and
    // grade-counted, "delete or inline".
    if (issue.exports?.length) {
      const names = issue.exports!.map((e) => e.name);
      n += 1;
      const partialImpact = `${names.length} unused export${names.length === 1 ? "" : "s"} — exact line reduction needs a manual look (knip reports the declaration, not its body size).`;
      findings.push({
        id: positionalId("M5", n),
        title: securityPath ? `Unused exports in security-relevant file: ${redactedPath(issue.file)}` : `Unused exports in ${redactedPath(issue.file)}`,
        severity: securityPath ? "Medium" : "Low",
        confidence: "Confirmed",
        category: "Maintainability",
        taxonomy: "M5 — Slop / dead code",
        location: issue.file,
        status: "Open",
        evidence: `knip: unreferenced export(s) ${names.join(", ")}.`,
        impact:
          (securityPath
            ? `${partialImpact} Defined but never called in an auth/guard/security path — confirm where authz is actually enforced before dismissing as dead weight (cross-check against the M1 authorization review).`
            : partialImpact) + ownerNote,
        fix: "Delete the unused exports, or inline them if they're only used internally.",
        value: securityPath ? 4 : 2,
        ease: 4,
        safety: 4,
        // Deterministic given entry config (#72) — but this "~100% precise" claim covers files and
        // VALUE exports only. Exported types are handled below at review tier, not here (#693).
        precisionTier: "high",
      });
    }

    // Unused exported TYPES — NOT dead code by default (#693 / AoP#566). A component `Props`/
    // options interface is normally used in-file (annotating its own component) and exported by
    // convention; knip flags the redundant `export`, not an unused type. Report as a review-tier
    // triage item — never a grade-counted "delete this".
    if (issue.types?.length) {
      const names = issue.types!.map((t) => t.name);
      n += 1;
      findings.push({
        id: positionalId("M5", n),
        title: `Exported-but-unreferenced type(s) in ${redactedPath(issue.file)}`,
        severity: "Low",
        confidence: "Review",
        category: "Maintainability",
        taxonomy: "M5 — Slop / dead code",
        location: issue.file,
        status: "Open",
        evidence: `knip: exported type(s) not imported by name elsewhere: ${names.join(", ")}.`,
        impact: `${names.length} exported type${names.length === 1 ? "" : "s"} with no external importer. Often not dead: component Props/option types are commonly exported by convention and used only within their own file.${ownerNote}`,
        fix: "Remove the `export` keyword if the type is only used in this file; leave it exported (with a one-line note) if it's an intentional public/convention surface — don't delete without checking.",
        value: 1,
        ease: 4,
        safety: 4,
        precisionTier: "review",
      });
    }

    // #1050: unused DEPENDENCIES — split prod from dev because they are different problems. An
    // unused runtime dependency is installed into the shipped tree, so it is supply-chain surface
    // (one more package whose maintainer, transitive tree and CVEs you carry for nothing), not just
    // tidiness; an unused devDependency is install/build weight and CI time.
    // GitLab #2480: knip reports a devDependency in two cases, that no code imports it and that the same package is also
    // listed in dependencies (DependencyDeputy.settleDependencyIssues), the second whether or not code imports it. The
    // manifest tells them apart; a package listed in both has its own row below, and is not called unused.
    const manifest = issue.devDependencies?.length ? parsedOnce("manifest", catalogFileKey(issue.file), manifestFacts) : undefined;
    const listedTwice = (issue.devDependencies ?? []).filter((d) => manifest?.dependencies.has(d.name));
    const depClasses = [
      { entries: issue.dependencies, dev: false },
      { entries: issue.devDependencies?.filter((d) => !listedTwice.includes(d)), dev: true },
    ];
    for (const { entries, dev } of depClasses) {
      if (!entries?.length) continue;
      const names = entries.map((d) => d.name);
      const label = dev ? "devDependencies" : "dependencies";
      // knip decides "unused" from the resolved import graph. A scope whose own config/plugins
      // could not be loaded (#696 inferred entries, #810's plugins-disabled retry) never saw the
      // config files that reference build-time deps, so those rows are review candidates, not
      // confirmed — the same honesty the file findings already apply.
      const unresolved = unresolvedDepScopes.has(issue.file);
      const unresolvedDependencySurface = unresolvedDependencySurfacePaths.has(issue.file);
      const uncertain = unresolved || unresolvedDependencySurface;
      n += 1;
      findings.push({
        id: positionalId("M5", n),
        title: `Unused ${label} declared in ${redactedPath(issue.file)}`,
        severity: unresolvedDependencySurface ? "Info" : "Low",
        confidence: uncertain ? "Review" : "Confirmed",
        category: "Maintainability",
        taxonomy: "M5 — Slop / dead code",
        location: issue.file,
        status: "Open",
        evidence: `knip: ${label} declared but never imported: ${names.join(", ")}.${unresolved ? " Entry/plugin resolution was incomplete for this scope, so config-only usages may be invisible." : ""}${unresolvedDependencySurface ? " Dependency preparation had no lockfile-backed resolved surface, so the row is informational until the full tier runs." : ""}${dev && manifest === undefined ? " package.json could not be read here to rule out that a package is also listed in dependencies, which knip reports the same way." : ""}`,
        impact:
          (dev
            ? `${names.length} declared devDependenc${names.length === 1 ? "y" : "ies"} nothing imports — install time, lockfile churn and CI minutes spent on packages the build doesn't use.`
            : `${names.length} declared runtime dependenc${names.length === 1 ? "y" : "ies"} nothing imports — each ships into the installed tree with its own transitive packages and CVE exposure, for no functionality. Unused runtime deps are supply-chain surface, not just tidiness.`) +
          ownerNote,
        fix: uncertain
          ? `Install the target's dependencies so knip can resolve its config and plugins, re-run \`pnpm quality-scan\`, then remove whichever of ${names.join(", ")} is still reported.`
          : `Remove ${names.join(", ")} from ${label} in ${redactedPath(issue.file)} (check for config-file-only or CLI-only usage first — knip sees imports, not shell scripts).`,
        value: dev ? 1 : 2,
        ease: 5,
        safety: 4,
        precisionTier: uncertain ? "review" : "high",
      });
    }
    if (listedTwice.length > 0) {
      const names = listedTwice.map((d) => d.name);
      n += 1;
      findings.push({
        id: positionalId("M5", n),
        title: `Package(s) listed in both dependencies and devDependencies in ${redactedPath(issue.file)}`,
        severity: "Low",
        confidence: "Confirmed",
        category: "Maintainability",
        taxonomy: "M5 — Slop / dead code",
        location: issue.file,
        status: "Open",
        evidence: `knip: ${names.length === 1 ? "package is" : "packages are"} listed in both dependencies and devDependencies of ${redactedPath(issue.file)}: ${names.join(", ")}. knip reports the devDependencies entry of a package that is also a dependency whether or not code imports it.`,
        impact: `${names.length} package${names.length === 1 ? "" : "s"} declared twice in one manifest: the dependencies entry already installs ${names.length === 1 ? "it" : "them"}, so the devDependencies entry adds nothing, and the two version ranges can drift apart.${ownerNote}`,
        fix: `Keep one declaration of ${names.join(", ")} in ${redactedPath(issue.file)}: remove it from devDependencies (the runtime copy is already installed), or from dependencies if only builds and tests use it.`,
        value: 1,
        ease: 5,
        safety: 4,
        precisionTier: "high",
      });
    }

    // #1080: unlisted — imported in source but ABSENT from package.json (MEASURED against knip
    // 5.88.1, #1080). A supply-chain/build-reproducibility fact, not just tidiness: the import
    // resolves today only because some OTHER declared dependency happens to provide the same
    // package (a transitive hoist) or a global install — a stricter installer or a lockfile change
    // can break the build with no declared cause.
    if (issue.unlisted?.length) {
      const names = issue.unlisted.map((u) => u.name);
      const unresolvedConfig = unresolvedUnlistedImportPaths.has(issue.file);
      n += 1;
      findings.push({
        id: positionalId("M5", n),
        title: `Unlisted import(s) in ${redactedPath(issue.file)}`,
        severity: unresolvedConfig ? "Info" : "Medium",
        confidence: unresolvedConfig ? "Review" : "Confirmed",
        category: "Maintainability",
        taxonomy: "M5 — Slop / dead code",
        location: issue.file,
        status: "Open",
        evidence: `knip: import(s) resolved with no matching package.json entry: ${names.join(", ")}.${unresolvedConfig ? " Target plugins/config were disabled, and this config/type-only reference needs their resolver context, so the declaration verdict is informational." : ""}`,
        impact: `${names.length} import${names.length === 1 ? "" : "s"} resolve today only because another declared dependency happens to provide the same package (a transitive hoist) or a global install — a supply-chain and build-reproducibility gap, not just tidiness.${ownerNote}`,
        fix: unresolvedConfig
          ? `Restore dependency preparation and re-run the full Knip tier before deciding whether ${names.join(", ")} needs a direct package.json declaration.`
          : `Add ${names.join(", ")} to package.json directly (dependencies, or devDependencies if it's build/test-only) instead of relying on transitive resolution.`,
        value: 3,
        ease: 4,
        safety: 4,
        precisionTier: unresolvedConfig ? "review" : "high",
      });
    }

    // #1080: unresolved — an import knip could not resolve to any file/package at all.
    if (issue.unresolved?.length) {
      const names = issue.unresolved.map((u) => u.name);
      n += 1;
      findings.push({
        id: positionalId("M5", n),
        title: `Unresolved import(s) in ${redactedPath(issue.file)}`,
        severity: "Medium",
        confidence: "Confirmed",
        category: "Maintainability",
        taxonomy: "M5 — Slop / dead code",
        location: issue.file,
        status: "Open",
        evidence: `knip: import specifier(s) that resolve to nothing: ${names.join(", ")}.`,
        impact: `${names.length} import${names.length === 1 ? "" : "s"} point at a module/package that does not exist from this file's location — likely a typo, a moved/renamed file, or a dependency removed without updating every call site.${ownerNote}`,
        fix: `Fix or remove the unresolved import(s): ${names.join(", ")}.`,
        value: 3,
        ease: 4,
        safety: 4,
        precisionTier: "high",
      });
    }

    // #1080: duplicates — the same symbol exported twice from one file. Not dead code, but a
    // tidiness/drift-risk signal knip surfaces separately from unused exports.
    if (issue.duplicates?.length) {
      const groups = issue.duplicates.map((g) => g.map((s) => s.name).join(" / "));
      n += 1;
      findings.push({
        id: positionalId("M5", n),
        title: `Duplicate export(s) in ${redactedPath(issue.file)}`,
        severity: "Low",
        confidence: "Confirmed",
        category: "Maintainability",
        taxonomy: "M5 — Slop / dead code",
        location: issue.file,
        status: "Open",
        evidence: `knip: the same symbol is exported under more than one name: ${groups.join("; ")}.`,
        impact: `A caller can import either name for the same value — no functional bug, but two names for one symbol invites drift (one gets renamed/removed, the other doesn't) and confuses which is canonical.${ownerNote}`,
        fix: "Pick one canonical export name per symbol and update importers, or re-export the alias explicitly with a comment stating why both exist.",
        value: 1,
        ease: 4,
        safety: 4,
        precisionTier: "high",
      });
    }

    // #1080: enumMembers — enum members never referenced anywhere. Dead code inside a live enum.
    if (issue.enumMembers && Object.keys(issue.enumMembers).length > 0) {
      const parts = Object.entries(issue.enumMembers).map(([parent, members]) => `${parent}.${members.map((m) => m.name).join("/")}`);
      n += 1;
      findings.push({
        id: positionalId("M5", n),
        title: `Unused enum member(s) in ${redactedPath(issue.file)}`,
        severity: "Low",
        confidence: "Confirmed",
        category: "Maintainability",
        taxonomy: "M5 — Slop / dead code",
        location: issue.file,
        status: "Open",
        evidence: `knip: enum member(s) never referenced: ${parts.join(", ")}.`,
        impact: `Dead enum members ship in the bundle and widen the type's surface with values nothing produces or consumes.${ownerNote}`,
        fix: "Remove the unused member(s), or confirm they're a deliberate public/reserved surface.",
        value: 1,
        ease: 4,
        safety: 4,
        precisionTier: "high",
      });
    }

    // optionalPeerDependencies: knip's own title for this type is "Referenced optional
    // peerDependencies" (knip/dist/constants.js ISSUE_TYPE_TITLE; DependencyDeputy.js reports it only
    // when the code DOES reference the package and no dependencies/devDependencies entry installs
    // it). The row used to say the opposite ("declared but never imported").
    if (issue.optionalPeerDependencies?.length) {
      const names = issue.optionalPeerDependencies.map((d) => d.name);
      const kind = names.length === 1 ? "optional peer dependency" : "optional peer dependencies";
      const unresolvedDependencySurface = unresolvedDependencySurfacePaths.has(issue.file);
      n += 1;
      findings.push({
        id: positionalId("M5", n),
        title: `Referenced ${kind} not installed for development in ${redactedPath(issue.file)}`,
        severity: unresolvedDependencySurface ? "Info" : "Low",
        confidence: unresolvedDependencySurface ? "Review" : "Confirmed",
        category: "Maintainability",
        taxonomy: "M5 — Slop / dead code",
        location: issue.file,
        status: "Open",
        evidence: `knip: ${kind} that code in this scope references but that is not listed in dependencies or devDependencies: ${names.join(", ")}.${unresolvedDependencySurface ? " Dependency preparation had no lockfile-backed resolved surface, so consumer/config-only usages may be invisible." : ""}`,
        impact: `${names.length} ${kind} used by this package's code but installed from nowhere in its own manifest — the package builds and tests only if a consumer or a hoist happens to provide ${names.length === 1 ? "it" : "them"}.${ownerNote}`,
        fix: unresolvedDependencySurface
          ? `Restore dependency preparation and re-run the full Knip tier before changing how ${names.join(", ")} is declared in peerDependencies/peerDependenciesMeta.`
          : `Add ${names.join(", ")} to devDependencies so it is installed for development and tests (keep the optional peer entry), or stop referencing it from code that always runs.`,
        value: 1,
        ease: 5,
        safety: 4,
        precisionTier: unresolvedDependencySurface ? "review" : "high",
      });
    }

    // #1080: catalog — a catalog entry no workspace manifest references. The manager is decided
    // per entry, not from the file knip cites (see catalogHome).
    if (issue.catalog?.length) {
      const groups = new Map<string, { source: ReturnType<typeof catalogSource>; names: string[] }>();
      // The files are read only for a lineless entry cited at a catalog YAML file (parsedOnce bounds the parse).
      const key = catalogFileKey(issue.file);
      const lineless = issue.catalog.some((entry) => entry.line === undefined) && isCatalogYamlFile(key);
      const yamlHolds = lineless ? parsedOnce("yaml", key, yamlHoldsCatalog) : undefined;
      const manifestHolds = lineless ? parsedOnce("manifest", catalogFileKey(posix.join(posix.dirname(key), "package.json")), manifestFacts)?.holdsCatalog : undefined;
      for (const entry of issue.catalog) {
        const source = catalogSource(catalogHome(issue.file, entry, yamlHolds, manifestHolds), issue.file);
        const group = groups.get(source.label) ?? { source, names: [] };
        group.names.push(entry.name);
        groups.set(source.label, group);
      }
      for (const { source, names } of groups.values()) {
        const kind = names.length === 1 ? `${source.label} entry` : `${source.label} entries`;
        const unresolvedDependencySurface = unresolvedDependencySurfacePaths.has(issue.file) || unresolvedDependencySurfacePaths.has(source.file);
        n += 1;
        findings.push({
          id: positionalId("M5", n),
          title: `Unused ${kind} ${source.placement} ${redactedPath(source.file)}`,
          severity: unresolvedDependencySurface ? "Info" : "Low",
          confidence: unresolvedDependencySurface ? "Review" : "Confirmed",
          category: "Maintainability",
          taxonomy: "M5 — Slop / dead code",
          location: source.file,
          status: "Open",
          evidence: `knip: ${kind} declared but never referenced by a catalog: protocol dependency: ${names.join(", ")}.${unresolvedDependencySurface ? " Dependency preparation had no lockfile-backed resolved surface, so consumer/config-only usages may be invisible." : ""}`,
          impact: `${names.length} declared ${kind} nothing in this scope references — a stale declaration, or a consumer-facing surface no longer used.${ownerNote}`,
          fix: unresolvedDependencySurface
            ? `Restore dependency preparation and re-run the full Knip tier before removing ${names.join(", ")} from ${source.where}.`
            : `Remove ${names.join(", ")} from ${source.where} if genuinely unused, or confirm it's kept for a downstream consumer.`,
          value: 1,
          ease: 5,
          safety: 4,
          precisionTier: unresolvedDependencySurface ? "review" : "high",
        });
      }
    }

    // #1080: binaries — knip's type is "Unlisted binaries" (constants.js ISSUE_TYPE_TITLE): a program
    // a script or config RUNS that no dependency in package.json provides. This row used to say the
    // reverse ("never invoked ... remove the backing package"), which would delete a used tool.
    if (issue.binaries?.length) {
      const names = issue.binaries.map((b) => b.name);
      const unresolvedDependencySurface = unresolvedDependencySurfacePaths.has(issue.file);
      const notInstalled = uninstalledDependencyPaths.has(issue.file);
      const uncertain = unresolvedDependencySurface || notInstalled;
      n += 1;
      findings.push({
        id: positionalId("M5", n),
        title: `Unlisted binary/binaries invoked from ${redactedPath(issue.file)}`,
        severity: uncertain ? "Info" : "Low",
        confidence: uncertain ? "Review" : "Confirmed",
        category: "Maintainability",
        taxonomy: "M5 — Slop / dead code",
        location: issue.file,
        status: "Open",
        evidence: `knip: binary/binaries run by a script or config knip scanned but provided by no ${notInstalled ? "installed " : ""}dependency in package.json: ${names.join(", ")}.${unresolvedDependencySurface ? " Dependency preparation had no lockfile-backed resolved surface, so this is not a complete view of what the installed packages provide." : ""}${notInstalled ? " This scope declares dependencies that are not installed, and knip learns which program a package provides from its installed copy, so a declared package may provide it." : ""}`,
        impact: `${names.length} CLI binar${names.length === 1 ? "y" : "ies"} this scope's scripts/config run but no declared dependency provides — the command works only where a global install or another package's hoisted binary supplies it, so a clean install can fail.${ownerNote}`,
        fix: unresolvedDependencySurface
          ? `Restore dependency preparation and re-run the full Knip tier before deciding which package should provide ${names.join(", ")}.`
          : notInstalled
          ? `Install the target's dependencies and re-run \`pnpm quality-scan\`; if ${names.join(", ")} is still reported, add the package that provides it to package.json (devDependencies if only scripts/CI use it), or stop invoking it. A binary that is a system tool (for example git or docker) is not a package: confirm that before adding anything.`
          : `Add the package that provides ${names.join(", ")} to package.json (devDependencies if only scripts/CI use it), or stop invoking it. A binary that is a system tool (for example git or docker) is not a package: confirm that before adding anything.`,
        value: 1,
        ease: 4,
        safety: 4,
        precisionTier: "review",
      });
    }
  }
  flushUnreadable();

  return findings;
}
