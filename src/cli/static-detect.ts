// Runs the static AST detector modules — M9 App Router (src/detectors/app-router.ts) and
// M7 code-level performance (src/detectors/perf-code.ts) — over a target repo and writes
// the merged Finding[]. This is the engagement entry point for both detector sets (they
// take in-memory sources, so tests never needed a CLI; audits do).
//
//   pnpm detect-static <target-dir> [--out findings.static.json] [--build <path-to-.next>]...
//     [--stats <path-to-bundle-analyzer-stats.json>]...
//
// `--build` points at a `next build` artifact for the [B] bundle tier (repeatable for
// monorepos); with no flag, <target>/.next and <target>/apps/*/.next are auto-detected.
// `--stats` points at a webpack/bundle-analyzer stats JSON (repeatable) for the [B] depth
// tier — duplicate-modules-across-chunks, dependency attribution, and per-route first-load
// on Turbopack builds; optional, no auto-detection (the artifact isn't part of `.next`).
//
// Thin untested I/O wrapper per the repo convention — the detectors themselves are the
// tested pure transforms. Test/story/fixture files are excluded from the product-code
// detectors (perf and boundary findings in test code aren't audit findings) but ARE loaded
// for the M8 test-intent pass (#372) — its subject matter is the test files themselves.

import "./sync-stdio.js";
import { existsSync, writeFileSync } from "node:fs";
import { basename, join, resolve } from "node:path";
import { listingSpeller, readNamesSafe } from "../fs-walk.js";
import type { Finding } from "../findings.js";
import { detectAppRouterFindings } from "../detectors/app-router.js";
import { scanAssetWeight } from "../detectors/asset-weight.js";
import { parseBundleAnalyzerStats, parseBundleStats, parseViteBundleStats, unreadBuildFileRows } from "../detectors/bundle-stats.js";
import { detectHandrolledFindings } from "../detectors/handrolled.js";
import { detectHookDepFindings } from "../detectors/hook-deps.js";
import { CONFIG_FILE, isTestSourcePath, loadMarkupFiles, loadSourceInventory, loadSourcesScreened, loadStyleSheets, loadUnreadClassBearingPaths, NON_PRODUCT, SOURCE_FILE, unwalkableUnion } from "../detectors/load-sources.js";
import { detectUnwalkableSourceFindings, type UnwalkableSource } from "../scan/walk-depth.js";
import { PATH_SCOPE_CLASS_GROUPS, pathScopeNotAssessedRows } from "../scan/path-scope.js";
import { detectM1ExceptionFlowFindings, detectM5ExceptionFlowFindings } from "../detectors/m5-exception-flow.js";
import { detectM5HardcodedDeploymentFindings } from "../detectors/m5-hardcoded-deployment.js";
import { detectM5TypeEscapeFindings } from "../detectors/m5-type-escape.js";
import { detectM5UnusedCssFindings, m5UnusedCssReferences } from "../detectors/m5-unused-css.js";
import { detectM8VacuousAssertionFindings } from "../detectors/m8-vacuous-assertion.js";
import { detectPerfCodeFindings } from "../detectors/perf-code.js";
import { detectSlopFindings } from "../detectors/slop.js";
import { detectTestIntentFindings } from "../detectors/test-intent.js";
import { detectVitestIntentFindings } from "../detectors/vitest-intent.js";
import { detectOrm, detectTargetFramework, isViteTooling, nonNextWorkspaces } from "../scan/framework-detect.js";
import { scanPrismaAppPerf } from "../scan/prisma-app-perf.js";
import { scanPrismaSchemaPerf } from "../scan/prisma-schema-perf.js";
import { checkUnreadablePaths, checkWideDirectories } from "../scan/path-identity-coverage.js";
import { resolveScanScope, unheldByCopy } from "../scan/scan-scope.js";
import { checkUnreadSourceExtensions } from "../scan/ext-coverage.js";
import { importGraphNotAssessedRows } from "../scan/import-graph-scope.js";
import {
  detectM5PolyglotQualityAndCoverageFindings,
  detectM6PolyglotCoverageFindings,
  formatSourcePopulationReceipt,
  sourcePopulationReceipt,
  withLeftOutDirectories,
} from "../scan/polyglot-quality.js";
import { checkUnassessedSfcFiles } from "../scan/sfc-coverage.js";
import { digestObservedPaths, writeCorpusScannerScope } from "../corpus-scanner-scope.js";
import { productSourceInventoryForTarget } from "../source-inventory.js";
import { heldCredentials } from "../secret-redact.js";

const args = process.argv.slice(2);
const targetArg = args.find((a) => !a.startsWith("--"));
const outIdx = args.indexOf("--out");
const outPath = outIdx >= 0 ? args[outIdx + 1] : undefined;
const scopeOutIdx = args.indexOf("--scope-out");
const scopeOutPath = scopeOutIdx >= 0 ? args[scopeOutIdx + 1] : undefined;
const m6ExaminedIdx = args.indexOf("--m6-examined-out");
const m6ExaminedPath = m6ExaminedIdx >= 0 ? args[m6ExaminedIdx + 1] : undefined;

if (!targetArg) {
  console.error("usage: pnpm detect-static <target-dir> [--out findings.static.json]");
  process.exit(2);
}

const targetDir = resolve(targetArg);
// GitLab #2152: a file or directory the audit may not read is skipped, not fatal, so M5-M9 still deliver for every
// readable file. This run names the skip in its own row: the M1 capture (quick-scan) writes M1-UNREAD-00, and the M9
// collector takes every unowned detect-static row, so reusing that id would deliver the same row twice.
// GitLab #1440 (39-R1-1): a directory wider than the per-directory bound is left out of this copy too, so every detector
// below misses it; this run names it in M1-WIDE-STATIC-00 and the population receipts count it as left out.
const staged = resolveScanScope(targetDir, { skipUnreadable: true, leaveOutWideDirectories: true });
const { scanDir, cleanup, unreadablePaths, wideDirectories, unreadConfigurations } = staged;
try {
  // The scratch tree has its own compiler inputs; reuse its inventory only across these
  // synchronous readers, after the original-target scope has been copied and filtered.
  const sourceScope = { root: scanDir, inventory: productSourceInventoryForTarget(scanDir, unreadConfigurations), unheldPaths: unheldByCopy(staged) };
  // GitLab !324 324-R1-1: a file too deeply nested for the tree walks is left out of the population and
  // named in its own coverage row below, so no M5-M9 detector here counts it as examined.
  const { sources: allSources, unwalkable } = loadSourcesScreened(scanDir, sourceScope);
  const { sources: identifiedSources, unwalkable: inventoryUnwalkable } = loadSourceInventory(scanDir, sourceScope);
  const productSourceInventory = identifiedSources.filter((file) => !isTestSourcePath(file.path));
  // #1184: the M5 unused-CSS pass reads a third surface — stylesheets, plus markup/SFC files as
  // reference text — that no other static detector loads. Same scratch inventory, same scope.
  const styleSheets = loadStyleSheets(scanDir, sourceScope);
  const markupFiles = loadMarkupFiles(scanDir, sourceScope);
  const unreadClassBearing = loadUnreadClassBearingPaths(scanDir, sourceScope);
  // Product-code detectors skip test/story/fixture files; the M8 test-intent pass reads the
  // full set (test files are its subject; non-test files feed its cross-file resolution).
  const sources = allSources.filter((f) => !NON_PRODUCT.test(f.path));
  // #1065: the orchestrator's anti-silent-skip guard reads the PRODUCT SOURCE count, not the total
  // — package.json and next.config.js are loaded on every target (for `paths` alias resolution),
  // so a total-file guard can never reach 0 and never fired.
  const productSources = sources.filter((f) => !CONFIG_FILE.test(basename(f.path)));
  console.log(
    `loaded ${allSources.length} source files (${productSources.length} product source, ${sources.length - productSources.length} config, ${allSources.length - sources.length} test/story) from ${targetDir}`,
  );
  console.log(`identified ${identifiedSources.length} source files across the polyglot inventory`);
  console.log(formatSourcePopulationReceipt(withLeftOutDirectories(sourcePopulationReceipt("M5", productSourceInventory), wideDirectories, "M1-WIDE-STATIC-00")));
  console.log(formatSourcePopulationReceipt(withLeftOutDirectories(sourcePopulationReceipt("M6", productSourceInventory), wideDirectories, "M1-WIDE-STATIC-00")));

  // M9 assumes a Next.js App Router shape; on a Vite/SPA target it is N/A (see detectAppRouterFindings).
  // M7's client-JS tiers and bundle reader also branch on it (#577).
  const framework = detectTargetFramework(scanDir, sourceScope);
  const orm = detectOrm(scanDir, sourceScope);
  // #872: every recognised non-Next framework builds on Vite and has no App Router surface, so both
  // the M9 suppression and M7's Vite-mode tiers key on that, not on the `vite` value alone.
  const isVite = isViteTooling(framework);
  console.log(`target framework: ${framework}${isVite ? " — M9 App Router checks N/A (not Next); M7 in Vite mode" : ""}`);

  // #597: at a monorepo root the root verdict is `other` (vite.config lives in apps/*), so the
  // whole-target Vite short-circuit above never fires. Resolve a framework per workspace so M9
  // suppresses the SSR family for each Vite app's files rather than false-firing on them.
  // #1682: a Vite-tooling ROOT app (Remix...) has workspaces too; they run their own adapters.
  const nonNextWs = nonNextWorkspaces(scanDir, sourceScope);
  if (nonNextWs.length) {
    console.log(`non-Next workspaces (M9 App Router checks N/A): ${nonNextWs.map((w) => `${w.rel} (${w.framework})`).join(", ")}`);
  }

  // Bundle tier: explicit --build flags, or auto-detected build dirs. Build artifacts live in the
  // REAL target dir — they're gitignored, so the scoped copy never contains them. A Next target's
  // artifact is `.next/` (build-manifest.json); a Vite target's is `dist/` (index.html).
  const explicitBuilds = args.flatMap((a, i) => {
    const next = args[i + 1];
    return a === "--build" && next ? [resolve(next)] : [];
  });
  const buildDirs = [...explicitBuilds];
  if (buildDirs.length === 0) {
    const marker = isVite ? "index.html" : "build-manifest.json";
    const candidates = [join(targetDir, isVite ? "dist" : ".next")];
    const appsDir = join(targetDir, "apps");
    if (existsSync(appsDir)) {
      for (const app of readNamesSafe(appsDir)) candidates.push(join(appsDir, app, isVite ? "dist" : ".next"));
    }
    buildDirs.push(...candidates.filter((c) => existsSync(join(c, marker))));
  }

  // Stats tier: explicit --stats flags only — the artifact isn't part of `.next` so there's
  // nothing to auto-detect it from. Next-only (webpack/bundle-analyzer shape).
  const statsPaths = args.flatMap((a, i) => {
    const next = args[i + 1];
    return a === "--stats" && next ? [resolve(next)] : [];
  });

  // GitLab #2203: the Prisma app-code pass walks the tree itself, outside the screened loader, so it screens its own
  // population and the files it leaves out join this run's deep-nesting row.
  const prismaUnwalkable: UnwalkableSource[] = [];
  const prismaFindings = orm === "prisma" ? [...scanPrismaSchemaPerf(scanDir), ...scanPrismaAppPerf(scanDir, prismaUnwalkable)] : [];
  const unreadBuildFiles = new Set<string>();
  const findings: Finding[] = [
    ...detectAppRouterFindings(sources, framework, nonNextWs, orm),
    ...detectPerfCodeFindings(sources, framework),
    ...detectHookDepFindings(sources),
    ...detectSlopFindings(sources),
    ...detectM1ExceptionFlowFindings(sources),
    ...detectM5ExceptionFlowFindings(sources),
    ...detectM5TypeEscapeFindings(sources),
    ...detectM5HardcodedDeploymentFindings(sources, { productSourceInventory, leftOutDirectories: wideDirectories, leftOutRowId: "M1-WIDE-STATIC-00" }),
    ...detectM5UnusedCssFindings({
      stylesheets: styleSheets,
      references: m5UnusedCssReferences({ envSourceFiles: allSources, identifiedSourceFiles: identifiedSources, markupFiles, styleSheetFiles: styleSheets }),
      unreadClassBearing,
      framework,
    }),
    ...detectM5PolyglotQualityAndCoverageFindings(productSourceInventory, wideDirectories, "M1-WIDE-STATIC-00"),
    ...detectHandrolledFindings(sources), // M6 free-tier indicators — Info-only, non-grading (#267)
    ...detectM6PolyglotCoverageFindings(productSourceInventory),
    ...detectTestIntentFindings(allSources), // M8 free tier (#372) — needs the test files too
    ...detectVitestIntentFindings(allSources), // M8 vitest-specific (#629) — runner-gated
    ...detectM8VacuousAssertionFindings(identifiedSources),
    ...detectUnwalkableSourceFindings(unwalkableUnion(unwalkable, inventoryUnwalkable, prismaUnwalkable), "MECH-DEEP-NESTING-STATIC-00"),
    ...checkUnreadablePaths(unreadablePaths, "M1-UNREAD-STATIC-00"),
    ...checkWideDirectories(wideDirectories, "M1-WIDE-STATIC-00", {
      impact: "None of the static code-health checks (code quality M5, reinvented utilities M6, performance M7, test intent M8, App Router M9, and the M1 checks that run with them) read anything beneath these directories, so an absence of findings there is not assessed, not clean. Every other directory was copied and read.",
    }),
    // This entry point invokes the src/detectors owners above, but not the scan-only M1 owners.
    ...pathScopeNotAssessedRows(allSources, { framework, identifiedSourceFiles: identifiedSources, styleSheetFiles: styleSheets },
      PATH_SCOPE_CLASS_GROUPS.filter((group) => group.ownerFile.startsWith("src/detectors/")).flatMap((group) => group.classes)),
    // scoped copy = committed files only; `allSources` lets it separate an asset a page serves
    // from one nothing references, which is repo bloat and not page weight (#1480).
    ...scanAssetWeight(scanDir, undefined, allSources),
    ...buildDirs.flatMap((b) => (isVite ? parseViteBundleStats(b, { unread: unreadBuildFiles }) : parseBundleStats(b, { unread: unreadBuildFiles }))),
    ...statsPaths.flatMap((p) => parseBundleAnalyzerStats(p, { unread: unreadBuildFiles })),
    // #761 (part of #756): M7's Prisma-schema equivalent of the Supabase connected-tier
    // "unindexed foreign keys" advisor — static schema.prisma parse, no live DB needed.
    // #793 (the #761 remainder): the two app-code cross-referencing heuristics — N+1 query
    // pattern and a `where` filter with no covering index — schema.prisma alone can't see either.
    ...prismaFindings,
    // #919 — .svelte/.vue/.astro source is invisible to every detector call above (all load
    // sources via loadSources, JS/TS only); disclose it rather than let a SvelteKit/
    // Nuxt/Astro target's M5/M6/M7/M9 rows read as a clean scan of a codebase barely read.
    ...checkUnassessedSfcFiles(scanDir),
    // #1065 — the extension half of the same doctrine: what the loader DID read vs. what is there
    // to read. Independent of the loader's own filter, so a future narrowing fires this row instead
    // of silently shrinking the scan.
    ...checkUnreadSourceExtensions(
      scanDir,
      allSources.map((f) => f.path),
      // GitLab #3990: a file this run left out for another reason must not be blamed on its extension.
      {
        excludedBy: (path) => sourceScope.inventory.excludedDirectoryFor(path)?.reason,
        tooDeep: new Set(unwalkableUnion(unwalkable, inventoryUnwalkable).map((file) => file.path)),
      },
    ),
    // #1503 — the same doctrine one level in: the files were read, and the EDGES between them were
    // not resolved. `sources` is the exact set the boundary/perf passes hand to buildImportGraph,
    // so the census counts the edges THIS run's graph is missing.
    ...importGraphNotAssessedRows(sources),
  ];
  findings.push(...unreadBuildFileRows(targetDir, unreadBuildFiles, heldCredentials()));
  if (buildDirs.length === 0) {
    console.log(
      isVite
        ? "bundle tier: no Vite dist/ build found (pass --build <path-to-dist>) — first-load JS unmeasured"
        : "bundle tier: no next build artifact found (pass --build <path-to-.next>) — [B] findings skipped",
    );
  }
  if (statsPaths.length === 0 && !isVite) {
    console.log("bundle-analyzer tier: no --stats path provided — M7B-04/05/06 findings skipped");
  }

  const byTaxonomy = new Map<string, number>();
  for (const f of findings) byTaxonomy.set(f.taxonomy, (byTaxonomy.get(f.taxonomy) ?? 0) + 1);
  console.log(`\n${findings.length} findings across ${byTaxonomy.size} classes:`);
  for (const [tax, count] of [...byTaxonomy.entries()].sort((a, b) => b[1] - a[1])) {
    console.log(`  ${String(count).padStart(4)}  ${tax}`);
  }

  if (outPath) {
    writeFileSync(outPath, `${JSON.stringify(findings, null, 2)}\n`);
    console.log(`\nwritten to ${outPath} — merge into the engagement findings.json and \`pnpm validate:findings\``);
  }
  // GitLab #3998: the files detectHandrolledFindings read, for the comparison with a recorded verdict's packet, spelled as
  // simplify-scan spells them: the copy's names are git's.
  if (m6ExaminedPath) writeFileSync(m6ExaminedPath, `${JSON.stringify(sources.filter((f) => SOURCE_FILE.test(f.path)).map((f) => f.path).map(listingSpeller(targetDir)))}\n`);
  writeCorpusScannerScope(scopeOutPath, "detect-static", {
    unitsExamined: allSources.length,
    description: `${allSources.length} source/config file(s) loaded and parsed by detect-static`,
    observation: {
      scanner: "detect-static",
      loadedSources: { count: allSources.length, pathsDigest: digestObservedPaths(allSources.map((source) => source.path)) },
      ancillary: {
        productSources: productSources.length,
        configSources: sources.length - productSources.length,
        testStorySources: allSources.length - sources.length,
      },
    },
  });
} finally {
  cleanup();
}
