import "./sync-stdio.js";

// #1689 / #1800 — provenance-bound target×class path-scope census over the pinned corpus.
//
//   tools/harvey-tsx src/cli/path-scope-census.ts [--cache <dir>] [--json]
//
// Network + minutes per run, like corpus-drift: not part of `pnpm verify`. A zero is a measured
// fact, not a failing exit; the delivered NotAssessed row is owned by pathScopeNotAssessedRows.
// A pin whose fetch fails is neither: it is published as an unreachable target with the fetch
// error, the census covers the remaining pins, and the exit is 1 (GitLab #1009: two pins
// sit on the suspended GitHub account, #1399, and a run that aborted at the first of them
// published nothing for the fifteen it had already read).

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { cloneAtPinCached } from "../scan/corpus-clone.js";
import { EXTERNAL_CORPUS, type ExternalTarget } from "../scan/external-corpus.js";
import type { TargetFramework } from "../scan/framework-detect.js";
import { MechanicalScanContext } from "../scan/mechanical-context.js";
import {
  PATH_SCOPE_CLASS_GROUPS,
  PATH_SCOPED_DETECTORS,
  pathScopeCensus,
  type PathScopeCensusRow,
} from "../scan/path-scope.js";
import { arg, assertKnownFlags } from "./args.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");

function sha256(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

function git(args: string[]): string {
  return execFileSync("git", args, { cwd: REPO_ROOT, encoding: "utf8" }).trim();
}

function toolVersion(): string {
  const pkg = JSON.parse(readFileSync(join(REPO_ROOT, "package.json"), "utf8")) as { version?: unknown };
  return typeof pkg.version === "string" ? pkg.version : "unversioned";
}

const corpusPins = EXTERNAL_CORPUS.map((target) => ({
  slug: target.slug,
  repo: target.repo,
  commit: target.commit,
}));

const registryReceipt = PATH_SCOPE_CLASS_GROUPS.map((group) => ({
  ownerFile: group.ownerFile,
  exportName: group.exportName,
  rows: group.classes.map((row) => ({
    rowId: row.rowId,
    detector: row.detector,
    classId: row.classId,
    ownerFile: row.ownerFile,
    selectorSymbol: row.selectorSymbol,
    inventory: row.inventory ?? "loaded-sources",
    convention: row.convention,
    hasApplicabilityGate: row.applicable !== undefined,
  })),
}));

export interface PathScopeTargetClassRow extends PathScopeCensusRow {
  target: string;
  repo: string;
  pin: string;
  framework: TargetFramework;
  loadedFiles: number;
}

export interface UnreachableCorpusTarget {
  target: string;
  repo: string;
  pin: string;
  /** First line of the fetch failure, so the report says why rather than only that. */
  reason: string;
}

export interface PathScopeCensusOptions {
  targets?: readonly ExternalTarget[];
  clone?: typeof cloneAtPinCached;
}

export interface PathScopeCensusReport {
  schemaVersion: 1;
  generatedAt: string;
  date: string;
  tool: {
    name: "harvey-path-scope-census";
    version: string;
    entrypoint: "src/cli/path-scope-census.ts";
    node: string;
  };
  source: {
    revision: string;
    workingTreeClean: boolean;
  };
  corpus: {
    targetCount: number;
    pinDigestSha256: string;
    pins: typeof corpusPins;
  };
  registry: {
    classCount: number;
    selectorCount: number;
    receiptDigestSha256: string;
    groups: typeof registryReceipt;
  };
  completeness: {
    /** Pins the census read; `unreachable` names the rest, so the two always sum to the corpus. */
    reachableTargets: number;
    expectedTargetClassRows: number;
    observedTargetClassRows: number;
  };
  unreachable: UnreachableCorpusTarget[];
  rows: PathScopeTargetClassRow[];
}

export function runPathScopeCensus(cache?: string, options: PathScopeCensusOptions = {}): PathScopeCensusReport {
  const targets = options.targets ?? EXTERNAL_CORPUS;
  const clone = options.clone ?? cloneAtPinCached;
  const generatedAt = new Date().toISOString();
  const rows: PathScopeTargetClassRow[] = [];
  const unreachable: UnreachableCorpusTarget[] = [];

  for (const target of targets) {
    const dir = mkdtempSync(join(tmpdir(), `harvey-pathscope-${target.slug}-`));
    let context: MechanicalScanContext | undefined;
    try {
      try {
        clone(target.repo, target.commit, dir, cache);
      } catch (error) {
        const reason = (error instanceof Error ? error.message : String(error)).split("\n")[0] ?? String(error);
        unreachable.push({ target: target.slug, repo: target.repo, pin: target.commit, reason });
        console.error(`  ${target.slug}: UNREACHABLE at ${target.repo}@${target.commit.slice(0, 8)} — ${reason}`);
        continue;
      }
      // The production context owns the distinct legacy, environment, loaded, and polyglot views.
      context = new MechanicalScanContext(dir);
      for (const row of pathScopeCensus(context.loadedSources, context)) {
        rows.push({
          target: target.slug,
          repo: target.repo,
          pin: target.commit,
          framework: context.framework,
          loadedFiles: context.loadedSources.length,
          ...row,
        });
      }
    } finally {
      context?.dispose();
      rmSync(dir, { recursive: true, force: true });
    }
  }

  const reachableTargets = targets.length - unreachable.length;
  const expectedTargetClassRows = reachableTargets * PATH_SCOPED_DETECTORS.length;
  if (rows.length !== expectedTargetClassRows) {
    throw new Error(`Path-scope census incomplete: expected ${expectedTargetClassRows} target×class rows, observed ${rows.length}`);
  }

  return {
    schemaVersion: 1,
    generatedAt,
    date: generatedAt.slice(0, 10),
    tool: {
      name: "harvey-path-scope-census",
      version: toolVersion(),
      entrypoint: "src/cli/path-scope-census.ts",
      node: process.version,
    },
    source: {
      revision: git(["rev-parse", "HEAD"]),
      workingTreeClean: git(["status", "--porcelain", "--untracked-files=no"]) === "",
    },
    corpus: {
      targetCount: targets.length,
      pinDigestSha256: sha256(JSON.stringify(corpusPins)),
      pins: corpusPins,
    },
    registry: {
      classCount: PATH_SCOPED_DETECTORS.length,
      selectorCount: new Set(PATH_SCOPED_DETECTORS.map((row) => row.select)).size,
      receiptDigestSha256: sha256(JSON.stringify(registryReceipt)),
      groups: registryReceipt,
    },
    completeness: {
      reachableTargets,
      expectedTargetClassRows,
      observedTargetClassRows: rows.length,
    },
    unreachable,
    rows,
  };
}

function markdownCell(value: string): string {
  return value.replace(/\|/g, "\\|").replace(/\n/g, " ");
}

function printHuman(report: PathScopeCensusReport): void {
  console.log(`Path-scoped class census — ${report.date}`);
  console.log(`Tool: ${report.tool.name}@${report.tool.version} (${report.tool.entrypoint}; ${report.tool.node})`);
  console.log(`Source revision: ${report.source.revision}${report.source.workingTreeClean ? " (clean)" : " (DIRTY — registry digest retained below)"}`);
  console.log(`Corpus: ${report.corpus.targetCount} pinned targets; SHA-256 ${report.corpus.pinDigestSha256}`);
  console.log(
    `Registry: ${report.registry.classCount} classes / ${report.registry.selectorCount} distinct production selectors; ` +
      `SHA-256 ${report.registry.receiptDigestSha256}`,
  );
  console.log(
    `Completeness: ${report.completeness.observedTargetClassRows}/${report.completeness.expectedTargetClassRows} target×class rows ` +
      `over ${report.completeness.reachableTargets}/${report.corpus.targetCount} reachable pins`,
  );
  for (const row of report.unreachable) {
    console.log(`UNREACHABLE: ${row.target} (${row.repo}@${row.pin.slice(0, 8)}) — ${markdownCell(row.reason)}`);
  }
  console.log("");
  console.log("| Target | Pin | Framework | Loaded files | Row ID | Applicable | Files read | Class |");
  console.log("| --- | --- | --- | ---: | --- | --- | ---: | --- |");
  for (const row of report.rows) {
    console.log(
      `| ${markdownCell(row.target)} | \`${row.pin}\` | ${row.framework} | ${row.loadedFiles} | \`${row.rowId}\` | ` +
        `${row.applicable ? "yes" : "no"} | ${row.filesRead} | ${markdownCell(row.classId)} |`,
    );
  }
}

export function main(argv: string[] = process.argv): void {
  assertKnownFlags(["--cache", "--json"] as const, argv.slice(2));
  const report = runPathScopeCensus(arg("--cache", argv));
  if (argv.includes("--json")) console.log(JSON.stringify(report, null, 2));
  else printHuman(report);
  if (report.unreachable.length > 0) {
    console.error(
      `Path-scope census INCOMPLETE: ${report.unreachable.length} of ${report.corpus.targetCount} pinned targets unreachable ` +
        `(${report.unreachable.map((row) => row.target).join(", ")}); the rows above cover the other ${report.completeness.reachableTargets}.`,
    );
    process.exitCode = 1;
  }
}

if (process.argv[1] !== undefined && fileURLToPath(import.meta.url) === resolve(process.argv[1])) main();
