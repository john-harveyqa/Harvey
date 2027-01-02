import { assembleEngagementDocument } from "./audit-report.js";
import { AUDIT_MODULES } from "./audit-coverage.js";
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { readEntriesSafe } from "./fs-walk.js";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import { cloneEvidence, IGNORED_VALUE_LENGTH, quoteClones } from "./clone-evidence.js";
import { comparedProgrammingLanguage, divergedCloneFindings, NON_CODE_FORMATS, divergedLanguageScopeFinding, divergedScopeFinding, wholeRepoDivergedCloneFindings } from "./diverged-clones.js";
import { ROW_PATHS_NAMED } from "./scan/evidence-label.js";
import {
  comparedFilesByFormat,
  duplicationSummary,
  JSCPD_DISCLOSED_GLOBS,
  JSCPD_GENERATED_GLOB_REASONS,
  JSCPD_IGNORE_GLOBS,
  jscpdAnalysedNothingReason,
  jscpdComparedNoCodeFinding,
  jscpdComparedNothingFinding,
  jscpdIgnoreScopeFinding,
  jscpdSettingsFinding,
  RESERVED_POSITIONAL_IDS,
  jscpdToFindings,
  jscpdUnavailableFinding,
  sourceGapEntries,
  gapEntries,
  rowScopes,
  rowText,
  ROW_NAME_CHARS,
  ROW_TEXT_CHARS,
  knipEntryUncertainFinding,
  knipEntryUncertainReason,
  knipNoJavaScriptSourceFinding,
  knipReducedTierFinding,
  knipSettingsFinding,
  knipToFindings,
  knipUnavailableFinding,
  matchesGlob,
  mergeJscpdReports,
  mergeKnipReports,
  touchesSecurityPath,
  touchesTenantSupabasePath,
  unlistedImportNeedsResolvedConfig,
  withUnlistableFolders,
  type JscpdDuplicate,
  type JscpdGlobMatch,
  type JscpdReport,
  type KnipReport,
} from "./quality-scan.js";
import { buildCoverageMatrix } from "./scan/calibration.js";
import { cloneSourceIn, literalIgnoreGlobs, runJscpd } from "./scan/duplication.js";
import { toSarif } from "./sarif.js";
import { stripTerminalControls } from "./terminal-controls.js";
import { buildHtml } from "../report-template/render.mjs";
import { m4m5Entries } from "./scan/calibration/m4-m5.entries.js";

// Real committed jscpd 4.2.5 `--reporters json` capture (see __fixtures__/jscpd/PROVENANCE.md): a
// purpose-built clone corpus engineered so jscpd finds exactly four clones, one per band —
// big1↔big2 (58 lines, Medium), selfclone.ts↔itself (17 lines, Low, same-file), small1↔small2 (10
// lines, Info) and the sub-threshold tiny1↔tiny2 (8 lines, disclosed via M4-00).
const jscpdReport = JSON.parse(
  readFileSync(fileURLToPath(new URL("./scan/__fixtures__/jscpd/jscpd-4.2.5-report.json", import.meta.url)), "utf8"),
) as JscpdReport;

describe("jscpdToFindings", () => {
  it("sorts worst clone clusters first regardless of report order", () => {
    const findings = jscpdToFindings(jscpdReport);
    expect(findings[0]?.location).toContain("big1.ts"); // 58 lines
    expect(findings[1]?.location).toContain("selfclone.ts"); // 17 lines, self-file — ranked on size like any other clone (#1095)
    expect(findings[2]?.location).toContain("small1.ts"); // 10 lines
  });

  it("scales severity with duplicated line count", () => {
    const [big, self, small] = jscpdToFindings(jscpdReport);
    expect(big?.severity).toBe("Medium"); // 58 lines >= 50
    expect(self?.severity).toBe("Low"); // 17 lines: >= 15, < 50 — the SAME ladder cross-file clones use (#1095)
    expect(small?.severity).toBe("Info"); // 10 lines < 15
  });

  it("never carries a long fragment whole, and reports exact line/token counts in impact", () => {
    const [big] = jscpdToFindings(jscpdReport);
    // The 58-line clone's raw fragment is ~1.4 KB. The capture is TypeScript, which a finding no longer quotes (GitLab
    // #2330, ruling 5), so the evidence is the sentence that says so; the cut at the preview length, for the formats
    // that are quoted, is held by "redacts before cutting the preview" below.
    expect(jscpdReport.duplicates[3]!.format).toBe("typescript");
    expect(big?.evidence).toMatch(/^The cloned text is not quoted \(format: typescript\): this is JavaScript-family source code/);
    expect(big!.evidence.length).toBeLessThan(jscpdReport.duplicates[3]!.fragment.length);
    expect(big?.impact).toBe("58 duplicated lines (582 tokens) — a fix in one copy is a fix missed in the other.");
  });

  it("assigns unique sequential M4 ids, with the #365/#1080 meta rows trailing and never colliding with the sequential ids", () => {
    const findings = jscpdToFindings(jscpdReport);
    expect(findings.map((f) => f.id)).toEqual(["M4-01", "M4-02", "M4-03", "M4-00"]);
  });

  it("tags every clone at the high precision tier (issue #72 calibration)", () => {
    const findings = jscpdToFindings(jscpdReport);
    expect(findings.every((f) => f.precisionTier === "high")).toBe(true);
  });

  // #1095 (operator ruling 2026-07-26): #232's exclusion of this band was measured false by #1080.
  // A second copy inside the SAME file is the #1081 failure mode with weaker discovery cues than
  // the cross-file case, so it earns a scored finding on identical terms.
  it("scores a same-file clone above the floor, with in-file fix text and a collapsed location (#1095)", () => {
    const self = jscpdToFindings(jscpdReport).find((f) => f.location.includes("selfclone.ts"));
    expect(self).toBeDefined();
    expect(self!.location).toBe("src/selfclone.ts:23-39 ↔ :1-17"); // path stated once, not repeated
    expect(self!.title).toBe("Duplicated code within one file: src/selfclone.ts");
    expect(self!.fix).toContain("call it at both sites");
    expect(self!.fix).not.toContain("shared logic into one function/module");
    expect(self!.impact).toContain("no filename to jog the memory");
  });

  it("emits no INDIVIDUAL finding for clusters under the significant-lines gate — e.g. the tiny sub-threshold clone (#232)", () => {
    const findings = jscpdToFindings(jscpdReport);
    expect(findings.some((f) => f.location.includes("src/tiny1.ts"))).toBe(false);
  });
});

// #365: the 5-9-line band the significance floor drops is where AI-assisted duplication
// concentrates (measured 2026-07-16 on the external corpus: 30% of proposit's cross-file clones).
// The floor stays, but the band must be DISCLOSED as an aggregate, never silently absorbed.
describe("jscpdToFindings — sub-threshold small-clone disclosure (#365)", () => {
  it("discloses the dropped band in one M4-00 aggregate naming the pairs and their sizes", () => {
    const findings = jscpdToFindings(jscpdReport);
    const disclosure = findings.find((f) => f.id === "M4-00");
    expect(disclosure?.severity).toBe("Info");
    expect(disclosure?.location).toBe("(repo-wide)");
    expect(disclosure?.title).toContain("1 small cross-file clone(s)");
    expect(disclosure?.evidence).toContain("src/tiny1.ts:2-9 ↔ src/tiny2.ts:2-9 (8 lines)");
  });

  it("does not count self-file repetition in the M4-00 sub-threshold disclosure — it gets its own M4-SELF-00 row instead (#1080)", () => {
    const selfOnly: JscpdReport = {
      statistics: { total: { percentage: 0, duplicatedLines: 0, lines: 100 } },
      duplicates: [
        {
          format: "typescript",
          lines: 7,
          tokens: 80,
          fragment: "<path />",
          firstFile: { name: "src/icons.tsx", start: 1, end: 7 },
          secondFile: { name: "src/icons.tsx", start: 20, end: 27 },
        },
      ],
    };
    const findings = jscpdToFindings(selfOnly);
    expect(findings.find((f) => f.id === "M4-00")).toBeUndefined();
    expect(findings.map((f) => f.id)).toEqual(["M4-SELF-00"]);
  });

  it("emits no disclosure row at all when nothing was dropped — an empty band is not a finding", () => {
    // Only the 58-line big clone (index 3), which is above the significance floor — so nothing is
    // dropped into the sub-threshold band and no M4-00 row is emitted.
    const significantOnly: JscpdReport = {
      statistics: { total: { percentage: 0, duplicatedLines: 0, lines: 100 } },
      duplicates: [jscpdReport.duplicates[3]!],
    };
    expect(jscpdToFindings(significantOnly).find((f) => f.id === "M4-00")).toBeUndefined();
  });
});

// #361: a clone in an auth/guard/security path is the code most likely to become an M1 finding
// when one copy is patched and its sibling isn't — mirror M5's #226 elevation for M4.
const securityJscpdReport: JscpdReport = {
  statistics: { total: { percentage: 0, duplicatedLines: 0, lines: 500 } },
  duplicates: [
    // 25 lines -> base Low, elevated to Medium (one side in an auth path is enough).
    {
      format: "typescript",
      lines: 25,
      tokens: 246,
      fragment: "if (session === null) { return problems; }",
      firstFile: { name: "dup/auth/session-check-api.ts", start: 10, end: 35 },
      secondFile: { name: "app/actions/session-check.ts", start: 12, end: 37 },
    },
    // 11 lines -> base Info, elevated to Low (middleware path).
    {
      format: "typescript",
      lines: 11,
      tokens: 120,
      fragment: "const token = header.slice(7);",
      firstFile: { name: "src/middleware/rate-limit.ts", start: 1, end: 11 },
      secondFile: { name: "src/middleware/rate-limit-edge.ts", start: 1, end: 11 },
    },
    // 60 lines -> already Medium; stays Medium but still gets the cross-check note.
    {
      format: "typescript",
      lines: 60,
      tokens: 700,
      fragment: "export function requireRole(role) {}",
      firstFile: { name: "lib/guards/role-a.ts", start: 1, end: 60 },
      secondFile: { name: "lib/guards/role-b.ts", start: 1, end: 60 },
    },
    // 'auth' as a mere substring (authors.ts) must NOT elevate — same tokenizer as M5 (#226).
    {
      format: "typescript",
      lines: 25,
      tokens: 250,
      fragment: "const byline = formatAuthor(post.author);",
      firstFile: { name: "src/blog/authors.ts", start: 1, end: 25 },
      secondFile: { name: "src/blog/contributors.ts", start: 1, end: 25 },
    },
    // #400: a test naming an auth path (tests/e2e/auth/*.spec.ts) is not a per-handler
    // authorization drift risk — must NOT elevate, even though touchesSecurityPath matches "auth".
    {
      format: "typescript",
      lines: 11,
      tokens: 120,
      fragment: "await page.goto('/auth/idp-initiated');",
      firstFile: { name: "tests/e2e/auth/idp-initiated.spec.ts", start: 1, end: 11 },
      secondFile: { name: "tests/e2e/auth/idp-initiated-2.spec.ts", start: 1, end: 11 },
    },
  ],
};

describe("jscpdToFindings — security-path elevation (#361)", () => {
  const findings = jscpdToFindings(securityJscpdReport);
  const byFile = (s: string) => findings.find((f) => f.location.includes(s));

  it("elevates a Low clone touching an auth path to Medium, even when only one side is security-relevant", () => {
    const f = byFile("dup/auth/session-check-api.ts");
    expect(f?.severity).toBe("Medium");
    expect(f?.title).toContain("security-relevant path");
  });

  it("elevates an Info clone in a middleware path to Low", () => {
    expect(byFile("rate-limit.ts")?.severity).toBe("Low");
  });

  it("keeps an already-Medium guard-path clone at Medium but adds the cross-check note", () => {
    const f = byFile("lib/guards/role-a.ts");
    expect(f?.severity).toBe("Medium");
    expect(f?.impact).toContain("M1 authorization review");
  });

  it("appends the patched-one-copy cross-check note to every security-path clone", () => {
    for (const loc of ["dup/auth/session-check-api.ts", "rate-limit.ts", "lib/guards/role-a.ts"]) {
      expect(byFile(loc)?.impact).toContain("confirm the other copy(ies) were too");
    }
  });

  it("does not elevate a clone whose path merely contains 'auth' as a substring (authors.ts)", () => {
    const f = byFile("src/blog/authors.ts");
    expect(f?.severity).toBe("Low"); // plain 25-line severity, no elevation
    expect(f?.impact).not.toContain("M1 authorization review");
  });

  it("does not elevate a clone confined to test/e2e files even though the path contains 'auth' (#400)", () => {
    const f = byFile("tests/e2e/auth/idp-initiated.spec.ts");
    expect(f?.severity).toBe("Info"); // plain 11-line severity, no elevation
    expect(f?.title).not.toContain("security-relevant path");
    expect(f?.impact).not.toContain("M1 authorization review");
  });

  it("raises the BFTB value alongside the elevated severity", () => {
    expect(byFile("dup/auth/session-check-api.ts")?.value).toBe(4);
  });
});

// #399: the v2 widening of the #360 diverged-clone pass's file selection — content-based, not
// path-based, so it needs both signals present (not either alone) to stay defensible.
describe("touchesTenantSupabasePath (#399)", () => {
  it("admits a file that both scopes by a tenant key AND queries supabase", () => {
    const source = `
      const { data } = await supabase.from("customers").select("*").eq("organisation_id", orgId);
    `;
    expect(touchesTenantSupabasePath(source)).toBe(true);
  });

  it("does not admit a tenant-key literal with no supabase query", () => {
    const source = `const filters = { organisation_id: orgId, status: "active" };`;
    expect(touchesTenantSupabasePath(source)).toBe(false);
  });

  it("does not admit a supabase query with no tenant-key literal", () => {
    const source = `const { data } = await supabase.from("public_settings").select("*");`;
    expect(touchesTenantSupabasePath(source)).toBe(false);
  });

  it("does not admit plain source with neither signal", () => {
    expect(touchesTenantSupabasePath("export function add(a: number, b: number) { return a + b; }")).toBe(false);
  });
});

// LIVE corpus measurement for the M4 slice of m4-m5.entries.ts. validate-calibration.ts scores
// only mechanical-scan modules (module === undefined), so without this test the M4 entries would
// be an answer key nothing ever checks. Runs the REAL full M4 layer over targets/calibration/dup
// exactly as src/cli/quality-scan.ts wires it — jscpd (a local node dependency, not an external
// binary) plus the #360 diverged-clone pass over the security-path files — then scores the merged
// findings through the shared calibration harness (the M3 pattern from hotspot-scan.test.ts,
// with live tool output instead of a recorded report).
describe("M4 calibration corpus — measured against a live jscpd + diverged-clone run (#361/#360)", () => {
  const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
  const dupDir = join(repoRoot, "targets", "calibration", "dup");
  // GitLab#3179: the Python and Go rows are planted beside the calibration target (its README says why).
  const polyglotDir = join(repoRoot, "targets", "calibration-polyglot");

  function runJscpdLive(dir: string = dupDir): JscpdReport {
    const outDir = mkdtempSync(join(tmpdir(), "harvey-jscpd-test-"));
    try {
      // GitLab #3782: started as a Node script, not through the `.bin` shell shim: the test tracer enters a Node child and
      // records what it reads, and marks any other program as an untraced reader that runs this file on every change.
      execFileSync(
        process.execPath,
        [
          join(repoRoot, "node_modules", "jscpd", "bin", "jscpd"),
          dir,
          "--reporters",
          "json",
          "--output",
          outDir,
          "--threshold",
          "100",
          "--absolute",
          "--silent",
          "--noTips",
          // #838: gitignore-aware repo-root detection walks up from dupDir into this repo's real
          // .git — in a worktree checkout that's a FILE pointing at the primary checkout's gitdir,
          // and reading it from a sandboxed subprocess throws ENOENT deep inside jscpd's own
          // error-swallowing pipeline, so it silently writes no report at all. `dupDir` is a fixed
          // fixture dir already covered by the explicit --ignore globs below, so gitignore
          // awareness adds nothing here — disabling it sidesteps the repo walk entirely.
          "--no-gitignore",
          "--ignore",
          JSCPD_IGNORE_GLOBS.join(","),
        ],
        { stdio: ["ignore", "ignore", "pipe"] },
      );
      const reportPath = join(outDir, "jscpd-report.json");
      if (!existsSync(reportPath)) {
        throw new Error(`jscpd exited without writing a report to ${reportPath} — expected real M4 findings from ${dir}`);
      }
      const report = JSON.parse(readFileSync(reportPath, "utf8")) as JscpdReport;
      for (const dup of report.duplicates) {
        dup.firstFile.name = relative(dir, resolve(dup.firstFile.name));
        dup.secondFile.name = relative(dir, resolve(dup.secondFile.name));
      }
      return report;
    } finally {
      rmSync(outDir, { recursive: true, force: true });
    }
  }

  // Mirrors src/cli/quality-scan.ts's securityPathFiles exactly: admit on EITHER
  // touchesSecurityPath (path, #360) OR touchesTenantSupabasePath (content, #399).
  function widenedSecurityFiles(dir: string, rel = ""): { path: string; source: string }[] {
    const files: { path: string; source: string }[] = [];
    for (const entry of readEntriesSafe(join(dir, rel)).entries) {
      const relPath = rel ? `${rel}/${entry.name}` : entry.name;
      if (entry.isDirectory) {
        if (entry.name !== "generated") files.push(...widenedSecurityFiles(dir, relPath));
      } else if (/\.tsx?$/.test(entry.name)) {
        const source = readFileSync(join(dir, relPath), "utf8");
        if (touchesSecurityPath(relPath) || touchesTenantSupabasePath(source)) files.push({ path: relPath, source });
      }
    }
    return files;
  }

  // #809: the opt-in whole-repo pass's own fixture subdirectory — kept separate from the rest of
  // dup/ so this measurement stays deterministic (it doesn't have to reason about whether some
  // unrelated M4 fixture elsewhere in the corpus incidentally near-misses another one under the
  // whole-repo pass's wider admission).
  function wideRepoFiles(dir: string, rel = ""): { path: string; source: string }[] {
    const files: { path: string; source: string }[] = [];
    for (const entry of readEntriesSafe(join(dir, rel)).entries) {
      const relPath = rel ? `${rel}/${entry.name}` : entry.name;
      if (entry.isDirectory) files.push(...wideRepoFiles(dir, relPath));
      else if (entry.name.endsWith(".ts")) files.push({ path: relPath, source: readFileSync(join(dir, relPath), "utf8") });
    }
    return files;
  }

  it("catches every planted M4 positive and stays silent on every M4 negative", () => {
    const securityFiles = widenedSecurityFiles(dupDir);
    const wideFiles = wideRepoFiles(join(dupDir, "wide"));
    // As in src/cli/quality-scan.ts, the passes get jscpd's report: a data-only pair jscpd already
    // reports is left to it, so the M4-P-DUPD/DUPDW rows also require that jscpd misses their pairs.
    const report = runJscpdLive();
    const wideClones = report.duplicates.map((d) => ({
      firstFile: { ...d.firstFile, name: d.firstFile.name.replace(/^wide\//, "") },
      secondFile: { ...d.secondFile, name: d.secondFile.name.replace(/^wide\//, "") },
    }));
    const findings = [
      ...jscpdToFindings(report),
      ...jscpdToFindings(runJscpdLive(polyglotDir)),
      ...divergedCloneFindings(securityFiles, { exactClones: report.duplicates }),
      ...wholeRepoDivergedCloneFindings(wideFiles, { exactClones: wideClones }),
    ];
    const m4Entries = m4m5Entries.filter((e) => e.module === "M4");
    expect(m4Entries.length).toBeGreaterThanOrEqual(14); // guards against the corpus silently shrinking
    const matrix = buildCoverageMatrix(findings, m4Entries);
    const failed = matrix.rows.filter((r) => !r.pass).map((r) => `${r.id}: ${r.detail}`);
    expect(failed).toEqual([]);

    // The matrix scores caught-at-tier only; the #361 elevation contract (severity + note) is
    // asserted here against the same live findings so the fixture can't silently degrade.
    const sec = findings.find((f) => f.location.includes("auth/session-check-api.ts"));
    expect(sec?.severity).toBe("Medium");
    expect(sec?.impact).toContain("M1 authorization review");

    // Same for #360/#399/#1095/#1068/#1400/#1444/GitLab #1806: exactly TEN diverged families exist in the
    // security-path fixture set — the require-tenant guards (v1, path-scoped), the customer/order
    // stores (v2, content-scoped), the two workspace-guard copies inside ONE file (#1095), the NestJS
    // handler twin whose guard decorator was dropped (#1068), the refund twin whose route-named
    // strategy was downgraded jwt→anonymous (#1068), the small revocation guard whose copy lost
    // a statement (#1400), the two swapped-check twins the #1400 call-target rule must NOT
    // spare: requireOrgMember→requireUser and a Supabase `.eq("org_id", …)`→`.limit(1)`, the
    // membership write whose payload lost its `org_id` (#1444), and the share-link write whose
    // payload lost members no scope vocabulary names (GitLab #1806) — and
    // nothing else may pair (the session-check clones are a consistent
    // Type-2 rename; api-key-check.ts is structurally distinct; credential-login.controller.ts calls
    // two different services inside one template (#1400), oauth-sign-in.tsx is one call
    // parameterised by OAuth provider (#1402), and request-log-levels.ts / credential-sign-in.tsx
    // pass different PAYLOADS to two different calls (#1444)). Trailing hyphen distinguishes this narrow-pass id
    // family ("M4-DIV-NN") from the wide-pass one ("M4-DIVW-NN") below — both start with "M4-DIV".
    const diverged = findings.filter((f) => f.id.startsWith("M4-DIV-"));
    expect(diverged).toHaveLength(10);
    const statementAdded = diverged.find((f) => f.location.includes("api-token-revoke.ts"));
    expect(statementAdded?.severity).toBe("High");
    expect(statementAdded?.evidence).toContain("% token-identical"); // the structural-edit branch, not a literal diff
    for (const swapped of ["org-records-guard.ts", "invoice-tenant-filter.ts", "member-invite-tenant.ts", "share-link-workspace.ts"]) {
      const f = diverged.find((d) => d.location.includes(swapped));
      expect(f?.severity, swapped).toBe("High");
      expect(f?.location.match(new RegExp(swapped.replace(".", "\\."), "g")), swapped).toHaveLength(2);
    }
    for (const negative of ["credential-login.controller.ts", "oauth-sign-in.tsx", "request-log-levels.ts", "credential-sign-in.tsx"]) {
      expect(diverged.filter((f) => f.location.includes(negative))).toEqual([]);
    }
    expect(diverged.find((f) => f.location.includes("guarded-billing.controller.ts"))?.severity).toBe("High");
    expect(diverged.find((f) => f.location.includes("route-named-strategy.controller.ts"))?.severity).toBe("High");
    const tenantGuard = diverged.find((f) => f.location.includes("require-tenant-api.ts"));
    expect(tenantGuard?.location).toContain("require-tenant-admin.ts");
    const tenantStore = diverged.find((f) => f.location.includes("customer.store.ts"));
    expect(tenantStore?.location).toContain("order.store.ts");
    // #1095: the same-file family. Both copies are in workspace-guard.ts, so the location names
    // that path twice — the pair the pass could not see at all before this change.
    const sameFile = diverged.find((f) => f.location.includes("workspace-guard.ts"));
    expect(sameFile?.severity).toBe("High");
    expect(sameFile?.location.match(/workspace-guard\.ts/g)).toHaveLength(2);

    // #809: exactly ONE whole-repo family — the export-config pair — and notification-format.ts
    // (structurally distinct, similar size) stays unpaired.
    const wideDiverged = findings.filter((f) => f.id.startsWith("M4-DIVW-"));
    expect(wideDiverged).toHaveLength(1);
    expect(wideDiverged[0]!.severity).toBe("Medium"); // not High — no security-path guarantee here
    expect(wideDiverged[0]!.location).toContain("export-config-a.ts");
    expect(wideDiverged[0]!.location).toContain("export-config-b.ts");
    expect(wideDiverged[0]!.location).not.toContain("notification-format.ts");
  });
});

// GitLab #2330: a clone finding quoted jscpd's copy of the block verbatim, and jscpd compares YAML, JSON, INI and properties
// files. MEASURED on main 933480f09: two identical YAML files holding the made-up line below gave an M4 finding quoting it,
// and it printed in the rendered report and the SARIF. Operator rulings 2026-11-29 on !383: a code clone keeps a preview
// with every literal hidden in a statement that names a credential (src/clone-evidence.ts); any other format quotes no
// text. These run real jscpd through runJscpd, as both CLIs do; src/clone-evidence.test.ts holds the generated grid, the
// auth-flow corpus and the work-count rows. Every value below is made up.
describe("jscpdToFindings — clone evidence is redacted (#2330)", () => {
  const MARKER = "FAKEMARKERpw0x7Q9z";
  // 40 filler lines: jscpd's default 50-token floor finds no INI or properties clone in 14 (MEASURED 2026-11-29).
  const filler = Array.from({ length: 40 }, (_, i) => i);
  const META = { client: "Acme", subtitle: "q", date: "2026-11-29", commit: "abc1234", auditor: "Harvey", confidential: true,
    overallHealth: 7, tenantIsolation: "Verified", authModel: "x", headline: "h", scope: "s", methodology: "m", outOfScope: "o" };

  /**
   * One target holding each file at the path given, measured by real jscpd. `read` sees the report while the target is
   * still on disk; after it returns the target is gone.
   */
  function scannedAt<T>(files: Array<[string, string]>, read: (report: JscpdReport, target: string) => T): T {
    const target = mkdtempSync(join(tmpdir(), "harvey-m4-2330-"));
    try {
      for (const [path, text] of files) {
        const at = join(target, path);
        mkdirSync(dirname(at), { recursive: true });
        writeFileSync(at, `${text}\n`);
      }
      return read(runJscpd(target, { timeoutMs: 60_000, sourceFileCount: () => files.length }), target);
    } finally {
      rmSync(target, { recursive: true, force: true });
    }
  }
  /** One target holding two copies of every file in `files`, under a/ and b/ (copy b's own text when given). */
  function scannedIn<T>(files: Array<[string, string, string?]>, read: (report: JscpdReport, target: string) => T): T {
    return scannedAt(files.flatMap(([path, text, other]): Array<[string, string]> => [[`a/${path}`, text], [`b/${path}`, other ?? text]]), read);
  }
  /** The report alone. Its files are gone by the time a finding is built from it, so each clone's text is judged on its own (GitLab #2400). */
  const scanned = (files: Array<[string, string, string?]>): JscpdReport => scannedIn(files, (report) => report);
  /** The files the report says jscpd compared, per format, as jscpdToFindings hands them to quoteClones (GitLab #2509). */
  const comparedFilesOf = (report: JscpdReport): Record<string, string[]> =>
    Object.fromEntries(Object.entries(report.statistics.formats ?? {}).map(([format, { sources }]) => [format, Object.keys(sources ?? {}).map((name) => name.replace(/^\.\//, ""))]));
  const documentsOf = (findings: ReturnType<typeof jscpdToFindings>): string[] =>
    [JSON.stringify(findings), buildHtml({ meta: META, findings }), JSON.stringify(toSarif(findings, { coverage: [] }, {}))];
  const clonesOf = (findings: ReturnType<typeof jscpdToFindings>) => findings.filter((finding) => finding.title.startsWith("Duplicated code"));

  // Data and markup shapes from !383's reviews (383-S1-1, 383-S2-1), each next to an ordinary token (`neighbour_7`), so a
  // pass shows that no text at all was quoted, not only that the value was hidden.
  const NEIGHBOUR = "neighbour_7";
  const DATA: Array<[string, string, string?]> = [
    ["config/settings.yaml", ["database:", `  password: ${MARKER}`, "  passphrase: MKPHRASE", "  private_key: MKPRIV", "  pass: MK4", ...filler.map((i) => `  setting_${i}: neighbour_${i}`)].join("\n")],
    ["config/settings.json", JSON.stringify({ apiKey: MARKER, signing_key: "MKSIGN", access_key: "MKACC", ...Object.fromEntries(filler.map((i) => [`setting_${i}`, `neighbour_${i}`])) }, null, 2)],
    ["config/settings.ini", ["[credentials]", `password = ${MARKER}`, "auth = MK5", ...filler.map((i) => `setting_${i} = neighbour_${i}`)].join("\n")],
    ["config/app.properties", [`db.password=${MARKER}`, "db.credentials=MK6", ...filler.map((i) => `app.setting_${i}=neighbour_${i}`)].join("\n")],
    ["config/web.xml", ["<config>", `  <password>${MARKER}</password>`, '  <property name="password" value="MKPROP"/>', '  <add key="ClientSecret" value="MKADD"/>', ...filler.map((i) => `  <setting id="s${i}">neighbour_${i}</setting>`), "</config>"].join("\n")],
    ["web/page.html", ["<form>", `  <input type="text" name="user" password="${MARKER}">`, ...filler.map((i) => `  <p class="c${i}">neighbour_${i}</p>`), "</form>"].join("\n")],
    ["config/inline.yaml", [`db: { user: app, password: ${MARKER} }`, ...filler.map((i) => `setting_${i}: neighbour_${i}`)].join("\n")],
    ["config/list.yaml", ["services:", "  - first", `  - ${MARKER}`, ...filler.map((i) => `setting_${i}: neighbour_${i}`)].join("\n")],
    // A format jscpd reports that is on no list here.
    ["db/seed.sql", [`INSERT INTO users (name, password) VALUES ('admin', '${MARKER}');`, ...filler.map((i) => `INSERT INTO settings (name, value) VALUES ('neighbour_${i}', 'v${i}');`)].join("\n")],
    // The value without its key: the copies differ only in the first key (MEASURED: the fragment begins `: <value>`).
    ["config/db.yaml", `staging_db_password: ${MARKER}\n${filler.map((i) => `other_${i}: neighbour_${i}`).join("\n")}`, `prod_db_password: ${MARKER}\n${filler.map((i) => `other_${i}: neighbour_${i}`).join("\n")}`],
  ];
  const DATA_ROWS: Array<[string, Array<[string, string, string?]>]> = [...DATA.map((row): [string, Array<[string, string, string?]>] => [row[0], [row]]), ["every data and markup shape in one run", DATA]];
  it.each(DATA_ROWS)("quotes no text from a cloned %s, in the findings, the rendered report or the SARIF", (_label, files) => {
    const report = scanned(files);
    // In one run the shapes also clone each other (their neighbour rows), so there are at least as many clones as files.
    expect(report.duplicates.length).toBeGreaterThanOrEqual(files.length);
    // jscpd's own clone text holds both the value and the neighbour, so their absence below comes from the rule.
    expect(report.duplicates.filter((dup) => dup.fragment.includes(MARKER)).length).toBeGreaterThanOrEqual(files.length);
    expect(report.duplicates.some((dup) => dup.fragment.includes(NEIGHBOUR))).toBe(true);
    const findings = jscpdToFindings(report);
    expect(clonesOf(findings).length).toBeGreaterThanOrEqual(files.length);
    for (const clone of clonesOf(findings)) expect(clone.evidence).toMatch(/^The cloned text is not quoted for this kind of file \(format: [a-z]+\)\. .* the copies match over \d+ lines \(\d+ tokens\)\.$/);
    for (const document of documentsOf(findings)) {
      expect(document).toContain("The cloned text is not quoted for this kind of file");
      for (const text of [MARKER, NEIGHBOUR, "MKPHRASE", "MKPRIV", "MKSIGN", "MKACC", "MKPROP", "MKADD", "MK4", "MK5", "MK6"]) expect(document).not.toContain(text);
    }
  });

  // Code: a literal in a statement that names a credential is hidden, at any length; the rest is quoted as written. A
  // string that itself names a credential (`"Authorization"`) is hidden with the value it labels. These rows are Python,
  // Java and Go: since ruling 5 on GitLab #2330 a finding quotes no JavaScript-family text (see the last tests here).
  const NOTE_NAMED = "(Hidden as [REDACTED] in this quote: each string, number and comment in a statement that names a credential.)";
  const NOTE_HEADLESS = "(Hidden as [REDACTED] in this quote: each string, number and comment in the statement the copy opens partway through, whose name is outside the copied text.)";
  const NOTE_IN_FILES = "(Hidden as [REDACTED] in this quote: each string, number and comment in a statement that names a credential (statements are read whole from the files this text is copied in, so the name can be outside the quoted lines or in another copy).)";
  const pyTail =filler.map((i) => `neighbour_${i} = compute(${i}, "neighbour_${i}")`).join("\n");
  const javaTail = `class Fill {\n${filler.map((i) => `  static final String NEIGHBOUR_${i} = compute(${i}, "neighbour_${i}");`).join("\n")}\n}`;
  it("blanks each credential-named literal in a code clone and quotes the rest", () => {
    const code = ['PASSPHRASE = "MKCODE1"', 'CONFIG = {"user": "app", "private_key": "MKCODE2", "pin": 4821, "password": 12345}', 'headers.set("Authorization", "MKCODE3")', pyTail].join("\n");
    const findings = jscpdToFindings(scanned([["src/creds.py", code]]));
    const [clone] = clonesOf(findings);
    expect(clone!.evidence).toContain('PASSPHRASE = [REDACTED] / CONFIG = {"user": "app", [REDACTED]: [REDACTED], "pin": 4821, [REDACTED]: [REDACTED]} / headers.set([REDACTED], [REDACTED]) / neighbour_0 = compute(0, "neighbour_0")');
    for (const document of documentsOf(findings)) for (const text of ["MKCODE1", "MKCODE2", "MKCODE3", "12345"]) expect(document).not.toContain(text);
  });

  // A clone that starts after a name that differs between the copies: its first line has no name (MEASURED:
  // `= "<value>"`), so that statement's strings are hidden; nothing below it changes.
  it("blanks the string on a keyless first line of a code clone and nothing else", () => {
    const tail = filler.map((i) => `other_${i} = compute(${i}, "neighbour_${i}")`).join("\n");
    const report = scanned([["src/db.py", `staging_password = "MKKEYLESS9"\n${tail}`, `prod_password = "MKKEYLESS9"\n${tail}`]]);
    expect(report.duplicates[0]!.fragment).toMatch(/^= "MKKEYLESS9"/);
    const [clone] = clonesOf(jscpdToFindings(report));
    expect(clone!.evidence).toMatch(/^= \[REDACTED\] \/ other_0 = compute\(0, "neighbour_0"\)/);
  });

  // 383-S3-1: a value that is not on its name's line. Five rounds judged lines and each printed some of these; the
  // statement that names the credential now owns every literal in it, through continuation lines and into its body.
  const SPLIT: Array<[string, string, string?]> = [
    ["src/wrapped.py", `SIGNING_KEY = \\\n    "${MARKER}"\n${pyTail}`],
    ["src/object.py", `CFG = {\n    "private_key":\n        "${MARKER}",\n}\n${pyTail}`],
    ["src/short.py", `PASSWORD = \\\n    "MK5x"\n${pyTail}`],
    // The name differs between the copies and the value is on the next line, so no name is in the clone at all.
    ["src/keyless.py", `STAGING_KEY = \\\n    "${MARKER}"\n${pyTail}`, `PROD_KEY = \\\n    "${MARKER}"\n${pyTail}`],
    ["src/triple.py", `PASSWORD = """\n${MARKER}\n"""\n${pyTail}`],
    ["src/comment.py", `# signing key: ${MARKER}\n${pyTail}`],
    // Round 4's: a function named for a credential, a split or wrapped value, a wrapped `=`.
    ["src/getter.py", `def get_secret_key():\n    return "${MARKER}"\n${pyTail}`],
    ["src/getter.go", `package keys\n\nfunc signingKey() string {\n\treturn "${MARKER}"\n}\n\nvar (\n${filler.map((i) => `\tneighbour${i} = compute(${i}, "neighbour_${i}")`).join("\n")}\n)`],
    ["src/Split.java", `class Split {\n  private static final String PRIVATE_KEY = "MIIEvQIBADANBgkqhkiG9w0" +\n      "${MARKER}";\n}\n${javaTail}`],
    ["src/environ.py", `SECRET_KEY = os.environ.get('DJANGO_SECRET_KEY',\n                            'django-insecure-${MARKER}')\n${pyTail}`],
    ["src/Fallback.java", `class Fallback {\n  static final String SIGNING_KEY = isProd() ? load()\n      : "${MARKER}";\n}\n${javaTail}`],
    ["src/Field.java", `class Field {\n  private final String signingKey\n      = "${MARKER}";\n}\n${javaTail}`],
    // The verifier's: a member of a credential-named object, and a member of a credential-named declaration.
    ["src/member.py", `secrets.stripe = \\\n    "${MARKER}"\n${pyTail}`],
    ["src/holder.py", `class Secrets:\n    webhook = "${MARKER}"\n\n${pyTail}`],
  ];
  const SPLIT_ROWS: Array<[string, Array<[string, string, string?]>]> = [...SPLIT.map((row): [string, Array<[string, string, string?]>] => [row[0], [row]]), ["every such shape in one run", SPLIT]];
  it.each(SPLIT_ROWS)("hides the value in a code clone of %s where it is not on its name's line, and keeps the preview", (_label, files) => {
    const report = scanned(files);
    const holding = report.duplicates.filter((dup) => dup.fragment.includes(MARKER) || dup.fragment.includes("MK5x"));
    expect(holding.length).toBeGreaterThanOrEqual(files.length);
    const findings = jscpdToFindings(report);
    for (const dup of holding) {
      const clone = clonesOf(findings).find((finding) => finding.location.startsWith(`${dup.firstFile.name}:${dup.firstFile.start}-`))!;
      // A preview, with the value hidden and the statements below it still quoted.
      expect(clone.evidence).toMatch(/^(?!The cloned text is not quoted)/);
      expect(clone.evidence).toContain("[REDACTED]");
      expect(clone.evidence).toMatch(/neighbour_\d/);
      expect(clone.evidence.endsWith(NOTE_NAMED) || clone.evidence.endsWith(NOTE_HEADLESS)).toBe(true);
    }
    for (const document of documentsOf(findings)) for (const text of [MARKER, "MK5x"]) expect(document).not.toContain(text);
  });

  // 383-R4-1: a credential-named word with no literal in its statement is ordinary code. Each is quoted exactly as jscpd
  // copied it, with no placeholder and no note.
  // The Java file is not named for its class: a path that names a credential hides every literal by itself (GitLab
  // #2430, the rows at the end of this block), and this row is about the words in the code.
  const VERBATIM: Array<[string, string, string]> = [
    ["a guard and two calls", "src/guard.py", `if not token:\n    raise PermissionDenied()\nuser = use_auth()\nsession = auth()\n${pyTail}`],
    ["a declaration's name", "src/Service.java", `public class AuthService {\n  private final UserStore users;\n}\n${javaTail}`],
    ["an import", "src/imported.py", `from auth import login\n${pyTail}`],
  ];
  it.each(VERBATIM)("quotes a code clone with %s exactly as copied", (_label, path, text) => {
    const report = scanned([[path, text]]);
    const dup = report.duplicates[0]!;
    expect(dup.fragment.startsWith(text.slice(0, 20))).toBe(true);
    expect(clonesOf(jscpdToFindings(report))[0]!.evidence).toBe(`${dup.fragment.slice(0, 240)}…`.replace(/\n/g, " / "));
  });

  // (d) A clone that starts at a bare separator has its name outside the copied text, so every literal of that opening
  // statement is hidden, to its end and through its body, and the note says so. Statements after it are untouched.
  // 383-R2-1 objected to a placeholder that reads as "a secret was here"; the note is what answers it.
  const OPENING: Array<[string, string, string, string, string]> = [
    ["src/counter.py", "count = use_state(0)", "total = use_state(0)", ['region = "eu-west-1"', "retries = 3", 'label = "Sign in"', ...filler.map((i) => `setting_${i} = "neighbour_${i}"`)].join("\n"),
      '= use_state([REDACTED]) / region = "eu-west-1" / retries = 3 / label = "Sign in"'],
    ["src/config.py", "APP_CONFIG = {", "SITE_CONFIG = {", ['    "region": "eu-west-1",', '    "retries": 3,', '    "label": "Sign in",', ...filler.map((i) => `    "setting_${i}": "neighbour_${i}",`)].join("\n"),
      "= { /     [REDACTED]: [REDACTED], /     [REDACTED]: [REDACTED], /     [REDACTED]: [REDACTED],"],
  ];
  it.each(OPENING)("hides the literals of the opening statement of a code clone of %s that starts at its separator", (path, first, other, body, expected) => {
    const report = scanned([[path, `${first}\n${body}`, `${other}\n${body}`]]);
    expect(report.duplicates[0]!.fragment).toMatch(/^= /);
    const evidence = clonesOf(jscpdToFindings(report))[0]!.evidence;
    expect(evidence.startsWith(expected)).toBe(true);
    expect(evidence.endsWith(`… ${NOTE_HEADLESS}`)).toBe(true);
  });

  // Ordinary code stays readable; a literal in a statement that names a credential is hidden, here through the body of
  // the function whose parameter is named for one.
  it("keeps an ordinary code clone verbatim and blanks only credential-named literals in its twin", () => {
    const code = Array.from({ length: 12 }, (_, i) => `def step${i}(value):\n    scaled = value * ${i + 2}\n    return scaled + ${i}`).join("\n");
    const hint = `PASSPHRASE_HINT = "Enter your passphrase"\nLABEL = "Sign in"\ndef check(password):\n    return len(password) > 3\n${code.replace(/step/g, "hstep")}`;
    const report = scanned([["code/plain.py", code], ["code/hint.py", hint]]);
    const evidence = (name: string) => jscpdToFindings(report).find((finding) => finding.location.includes(name))!.evidence;
    const plain = report.duplicates.find((dup) => dup.firstFile.name.endsWith("plain.py"))!;
    expect(evidence("plain.py")).toBe(`${plain.fragment.slice(0, 240)}…`.replace(/\n/g, " / "));
    expect(evidence("hint.py")).toContain('PASSPHRASE_HINT = [REDACTED] / LABEL = "Sign in" / def check(password): /     return len(password) > [REDACTED]');
  });

  it("leaves the duplication measurement as it was: percentage, line counts and file pairs", () => {
    const code = ['export const passphrase = "MKCODE1";', ...filler.map((i) => `export const neighbour${i} = compute(${i}, "neighbour_${i}");`)].join("\n");
    const report = scanned([...DATA, ["src/creds.ts", code]]);
    const unredacted: JscpdReport = { ...report, duplicates: report.duplicates.map((dup) => ({ ...dup, fragment: "no credential here" })) };
    const withoutEvidence = (list: ReturnType<typeof jscpdToFindings>) => list.map((finding) => ({ ...finding, evidence: "" }));
    expect(withoutEvidence(jscpdToFindings(report))).toEqual(withoutEvidence(jscpdToFindings(unredacted)));
    expect(duplicationSummary(report)).toEqual(duplicationSummary(unredacted));
    expect(duplicationSummary(report).duplicatedLines).toBeGreaterThan(0);
    expect(clonesOf(jscpdToFindings(report)).map((finding) => finding.location).sort())
      .toEqual(report.duplicates.map((dup) => `${dup.firstFile.name}:${dup.firstFile.start}-${dup.firstFile.end} ↔ ${dup.secondFile.name}:${dup.secondFile.start}-${dup.secondFile.end}`).sort());
  });

  // The 240-character cut leaves `sk_live_` and eight characters, too short for the vendor-key rule, which needs ten
  // (MEASURED: cutting first, then redacting, kept "sk_live_FAKEMARK").
  it("redacts before cutting the preview, so a key the cut would shorten is still hidden", () => {
    const fragment = `${"x".repeat(214)} stripe = sk_live_${MARKER}AbCd / ${"y".repeat(40)}`;
    const duplicate: JscpdDuplicate = { format: "java", lines: 12, tokens: 90, fragment, firstFile: { name: "A.java", start: 1, end: 12 }, secondFile: { name: "B.java", start: 1, end: 12 } };
    const [finding] = jscpdToFindings({ statistics: { total: { percentage: 50, duplicatedLines: 12, lines: 24 } }, duplicates: [duplicate] });
    expect(finding!.evidence).toContain("stripe = [REDACTED]");
    expect(finding!.evidence).not.toContain(MARKER.slice(0, 8));
    expect(finding!.evidence.endsWith("…")).toBe(true);
  });

  // GitLab #2330, ruling 5 (2026-11-30): a finding quotes no JavaScript-family text from the copied text alone (and,
  // since GitLab #2400, quotes it from the clone's two files when they are readable). The formats that can mix markup
  // with code (jscpd files .js, .mjs and .cjs under `javascript`, .jsx under `jsx`, .tsx under `tsx`) say so; markup
  // text in a copy that shows none of its element's tags reads as code, and a quote mark in it printed a value at
  // a56aeeeef. `typescript` (.ts, .mts, .cts) holds no markup, but three security rounds each found another way to read
  // its `/` wrongly (383-S8-1 printed a value at aa35dd66a), and the ruling's answer to a further leak was no further
  // patch. One row per extension, through real jscpd.
  const MIXES_MARKUP = "this is source code in a format that can mix markup with code, and without the lines above the copy this report has no sure way to tell markup text from the strings in it";
  const SLASH_FAMILY = "this is JavaScript-family source code, in which a `/` starts either a division or a regular expression, and without the lines above the copy this report has no sure way to tell strings from code in it";
  const constants = (prefix: string): string => [`${prefix}const signingKey = "${MARKER}";`, ...filler.map((i) => `${prefix}const neighbour${i} = compute(${i}, "neighbour_${i}");`)].join("\n");
  it.each([
    ["javascript", "src/session.js", MIXES_MARKUP, constants("")],
    ["javascript", "src/session.mjs", MIXES_MARKUP, constants("export ")],
    ["javascript", "src/session.cjs", MIXES_MARKUP, constants("")],
    ["jsx", "src/Form.jsx", MIXES_MARKUP, [`export const hint = <p>don't share the token {mask('${MARKER}')} if you can't</p>;`, ...filler.map((i) => `export const neighbour${i} = <li key="${i}">neighbour_${i}</li>;`)].join("\n")],
    ["tsx", "src/Form.tsx", MIXES_MARKUP, [`export const tree = <AuthProvider token="${MARKER}">{children}</AuthProvider>;`, ...filler.map((i) => `export const neighbour${i} = <li key="${i}">neighbour_${i}</li>;`)].join("\n")],
    ["typescript", "src/session.ts", SLASH_FAMILY, constants("export ")],
    ["typescript", "src/session.mts", SLASH_FAMILY, constants("export ")],
    ["typescript", "src/session.cts", SLASH_FAMILY, constants("export ")],
    // 383-S8-1's smallest input, as a file: a reserved-word property cut off from its `.` by a comment.
    ["typescript", "src/ratio.ts", SLASH_FAMILY, [`const r = obj./* x */in / total; const signingKey = \`/${MARKER}\`;`, ...filler.map((i) => `const neighbour${i} = compute(${i}, "neighbour_${i}");`), "const note = `see: docs, ${r}`;"].join("\n")],
  ])("quotes no text from a cloned %s file (%s) whose files are not readable, and says why; with them, a preview with the value hidden", (format, path, why, text) => {
    const { report, inFiles } = scannedIn([[path, text]], (scannedReport, target) => ({ report: scannedReport, inFiles: jscpdToFindings(scannedReport, cloneSourceIn(target)) }));
    expect(report.duplicates.some((dup) => dup.format === format && dup.fragment.includes(MARKER))).toBe(true);
    // The target is gone by now, so the files are not readable: ruling 5's answer, unchanged.
    const findings = jscpdToFindings(report);
    for (const clone of clonesOf(findings)) {
      expect(clone.evidence.startsWith(`The cloned text is not quoted (format: ${format}): ${why}, so this finding identifies the clone by its two files and line ranges instead: the copies match over `)).toBe(true);
      expect(clone.evidence).toMatch(/: the copies match over \d+ lines \(\d+ tokens\)\.$/);
    }
    for (const document of documentsOf(findings)) for (const gone of [MARKER, NEIGHBOUR]) expect(document).not.toContain(gone);
    // GitLab #2400: with the two files on disk, as quality-scan has them, TypeScript's parser says what is a string,
    // a regular expression and markup text, and the same clones keep a preview: the value hidden, the rest quoted.
    expect(clonesOf(inFiles).length).toBe(clonesOf(findings).length);
    for (const clone of clonesOf(inFiles)) {
      expect(clone.evidence).toMatch(/^(?!The cloned text is not quoted)/);
      expect(clone.evidence).toContain("[REDACTED]");
      expect(clone.evidence).toMatch(/neighbour_?0/);
      expect(clone.evidence.endsWith(NOTE_IN_FILES)).toBe(true);
    }
    for (const document of documentsOf(inFiles)) expect(document).not.toContain(MARKER);
  });

  // 383-R5-2: source code in a language src/clone-evidence.ts has no lexer for quotes no text, and the finding says
  // that this is why. It is not told it is a configuration or data file.
  it.each([
    ["ruby", "app/models/signer.rb", [`SIGNING_KEY = "${MARKER}"`, ...filler.map((i) => `setting_${i} = compute(${i}, "neighbour_${i}")`)].join("\n")],
    ["php", "app/Signer.php", ["<?php", `$signingKey = "${MARKER}";`, ...filler.map((i) => `$setting${i} = compute(${i}, "neighbour_${i}");`)].join("\n")],
  ])("tells a cloned %s file that its language is not read yet, and quotes none of it", (format, path, text) => {
    const report = scanned([[path, text]]);
    expect(report.duplicates.some((dup) => dup.format === format && dup.fragment.includes(MARKER))).toBe(true);
    const findings = jscpdToFindings(report);
    for (const clone of clonesOf(findings)) {
      expect(clone.evidence).toMatch(new RegExp(`^The cloned text is not quoted \\(format: ${format}\\): this is source code in a language whose string and comment syntax this report does not read yet, and code is quoted only after the credential values in it have been hidden, so this finding identifies the clone by its two files and line ranges instead: the copies match over \\d+ lines \\(\\d+ tokens\\)\\.$`));
    }
    for (const document of documentsOf(findings)) {
      expect(document).toContain("does not read yet");
      for (const gone of [MARKER, NEIGHBOUR, "Configuration, data, markup"]) expect(document).not.toContain(gone);
    }
  });

  it("quotes no text when the report names no format", () => {
    const duplicate = { lines: 12, tokens: 90, fragment: `password: ${MARKER}`, firstFile: { name: "a.cfg", start: 1, end: 12 }, secondFile: { name: "b.cfg", start: 1, end: 12 } } as unknown as JscpdDuplicate;
    const [finding] = jscpdToFindings({ statistics: { total: { percentage: 50, duplicatedLines: 12, lines: 24 } }, duplicates: [duplicate] });
    expect(finding!.evidence).toBe("The cloned text is not quoted for this kind of file (format not named). Configuration, data, markup and query files hold credentials in many shapes that a quote may not hide reliably, so this finding identifies the clone by its two files and line ranges instead: the copies match over 12 lines (90 tokens).");
  });

  // GitLab #2400: the copied text alone does not show what is around it. MEASURED 2026-11-30 on main 91d4a6aa7, through
  // real jscpd: a clone that starts inside the body of a credential-named Python, Java or Go function (the header is
  // above the copy, or differs between the files) printed the value it returns; a Python dict copied from its first key
  // hid the first member and printed the second; and no JavaScript-family clone was quoted at all. quality-scan now
  // hands jscpdToFindings a reader for the clone's two files (cloneSourceIn), and each quote is judged on what the
  // files show. Every target below is scanned by real jscpd and read from disk, as quality-scan does it.
  describe("each clone judged on what its two files show (#2400)", () => {
    const NOT_QUOTED = /^The cloned text is not quoted/;
    const UNCERTAIN_START = /the copy closes a brace that it does not open and later holds a multi-line string|the copy starts at a point where a multi-line string from above it could end/;
    const tsFill = (key: string): string => filler.map((i) => `export const ${key}${i} = compute(${i}, "neighbour_${i}");`).join("\n");
    const pyFill = (key: string): string => filler.map((i) => `${key}_${i} = compute(${i}, "neighbour_${i}")`).join("\n");
    // [what is copied, path, the file's text: under a credential's name or an ordinary one, with a first statement that
    // differs by side so the clone starts inside the body]. Each unit has its own filler names, so in one run a file
    // clones only its twin.
    type Unit = [label: string, path: string, text: (named: boolean, side: string) => string];
    const OWNED: Unit[] = [
      ["a TypeScript function body", "src/keys.ts", (named, side) => `export function ${named ? "getSigningKey" : "getLabel"}(): string {\n  log(stage${side});\n  return "${MARKER}";\n}\n${tsFill("fn")}`],
      ["a TypeScript class body", "src/holder.ts", (named, side) => `export class ${named ? "Secrets" : "Labels"} {\n  first = load(stage${side});\n  webhook = "${MARKER}";\n}\n${tsFill("cls")}`],
      ["a TypeScript object body", "src/table.ts", (named, side) => `export const ${named ? "secrets" : "labels"} = {\n  first: stage${side},\n  stripe: "${MARKER}",\n  github: "MKSECOND",\n};\n${tsFill("obj")}`],
      ["a TSX component's body", "src/Hint.tsx", (named, side) => `export function ${named ? "PasswordHint" : "Hint"}() {\n  log(stage${side});\n  const text = "${MARKER}";\n  return <p>{text}</p>;\n}\n${tsFill("tsx")}`],
      ["a JavaScript function body", "src/keys.js", (named, side) => `export function ${named ? "getSigningKey" : "getLabel"}() {\n  log(stage${side});\n  return "${MARKER}";\n}\n${tsFill("js")}`],
      ["a Python function body", "src/keys.py", (named, side) => `def ${named ? "get_signing_key" : "get_label"}():\n    log(stage_${side})\n    return "${MARKER}"\n\n${pyFill("fn")}`],
      ["a Python class body", "src/holder.py", (named, side) => `class ${named ? "Credentials" : "Labels"}:\n    first = load(stage_${side})\n    stripe = "${MARKER}"\n\n${pyFill("cls")}`],
      // The acceptance verifier's row on GitLab #2330: the copy starts at the dict's first key (a comment differs above it).
      ["a Python dict body from its first key", "src/table.py", (named, side) => `${named ? "SECRETS" : "LABELS"} = {  # ${side}\n    "stripe": "${MARKER}",\n    "github": "MKSECOND",\n}\n${pyFill("dict")}`],
      ["a Java method body", "src/Keys.java", (named, side) => `class Keys {\n  String ${named ? "getSigningKey" : "getLabel"}() {\n    log(stage${side});\n    return "${MARKER}";\n  }\n}\nclass Fill {\n${filler.map((i) => `  static final String NEIGHBOUR_${i} = compute(${i}, "neighbour_${i}");`).join("\n")}\n}`],
      ["a Go function body", "src/keys.go", (named, side) => `package keys\n\nfunc ${named ? "signingKey" : "label"}() string {\n\tlog(stage${side})\n\treturn "${MARKER}"\n}\n\nvar (\n${filler.map((i) => `\tneighbour${i} = compute(${i}, "neighbour_${i}")`).join("\n")}\n)`],
    ];
    // Sixty rows of text and containers inside one element: the copy holds none of that element's tags.
    const MARKUP: Unit = ["markup text with none of its element's tags", "src/Panel.tsx", (named, side) => [
      `export const panel${side} = (`, `  <${named ? "TokenBox" : "Box"}>`, "    <div>", `      panel ${side} heading`, "      {show}", `      ${MARKER} more text`,
      ...Array.from({ length: 60 }, (_, i) => `      {item${i}} neighbour_${i} text`), `      end of panel ${side}`, "    </div>", `  </${named ? "TokenBox" : "Box"}>`, ");",
    ].join("\n")];
    const STARTS: Unit[] = [
      ["the closing brace of a template's interpolation", "src/hook.ts", (_named, side) => `export const hook = \`https://x.example/\${stage${side}}/hook?passphrase=${MARKER}\`;\n${tsFill("hook")}`],
      ["a closing brace, with a multi-line string after it", "src/block.py", (_named, side) => `CONFIG = {\n    "region": stage_${side},\n}\nNOTE = """plain"""\nSIGNING_KEY = "${MARKER}"\n${pyFill("block")}`],
      // Kotlin: MEASURED 2026-11-30, jscpd 4.3.0 reads a Python f-string and a C# interpolated string as one token (a
      // clone starts after it), and a Kotlin string template as its pieces.
      ["the inside of a string that carries code", "src/Raw.kt", (_named, side) => `val url = """https://x.example/\${stage${side}}/hook?passphrase=${MARKER}"""\n${filler.map((i) => `val raw${i} = compute(${i}, "neighbour_${i}")`).join("\n")}`],
    ];
    // 404-R1-1 and 404-S1-1: a credential's name inside a `{}` container of a markup tree. MEASURED at ee473a208 through
    // real jscpd, on files shaped like these: `<input name={FIELD_PASSWORD} defaultValue="…" />` and
    // `<Row label={t("api_key")}>` printed the value beside the name, because the statement walk read each container as
    // a block of its own. A tree is now judged whole. Each unit's value is in another attribute, or in the text, of the
    // tree whose container names the credential; the copies differ just before the value, so the clone starts after it.
    const sixty = (row: (i: number) => string): string[] => Array.from({ length: 60 }, (_, i) => row(i));
    const CONTAINERS: Unit[] = [
      ['a call in an attribute\'s container, label={t("api_key")}', "src/Row.tsx", (named, side) => [
        `export const row${side} = (`, "  <Form>", `    <Row label={t("${named ? "api_key" : "region"}")} side="${side}">`, `      <Input defaultValue="${MARKER}" />`,
        ...sixty((i) => `      {row${i}} neighbour_${i} text`), "    </Row>", "  </Form>", ");",
      ].join("\n")],
      ["a constant in an attribute's container, name={FIELD_PASSWORD}", "src/Input.tsx", (named, side) => [
        `export const input${side} = (`, "  <Form>", `    <input name={${named ? "FIELD_PASSWORD" : "FIELD_REGION"}} id="${side}" defaultValue="${MARKER}" />`,
        ...sixty((i) => `    <p>{input${i}} neighbour_${i} text</p>`), "  </Form>", ");",
      ].join("\n")],
      ["a spread, {...passwordProps}", "src/Field.tsx", (named, side) => [
        `export const field${side} = (`, "  <Form>", `    <Field {...${named ? "passwordProps" : "regionProps"}} side="${side}" value="${MARKER}" />`,
        ...sixty((i) => `    <p>{field${i}} neighbour_${i} text</p>`), "  </Form>", ");",
      ].join("\n")],
      ["a child container in the element beside it, {labels.apiKey}", "src/List.tsx", (named, side) => [
        `export const list${side} = (`, `  <dl title="${side}">`, `    <dt>{labels.${named ? "apiKey" : "region"}}</dt>`, `    <dd>${MARKER}</dd>`,
        ...sixty((i) => `    <dd>{entry${i}} neighbour_${i} text</dd>`), "  </dl>", ");",
      ].join("\n")],
    ];
    const SCRIPT = /\.(?:ts|tsx|js)$/;
    const targetOf =(units: Unit[], first: boolean, second: boolean): Array<[string, string, string]> => units.map(([, path, text]) => [path, text(first, "a"), text(second, "b")]);
    const read = (units: Unit[], first: boolean, second: boolean) => scannedIn(targetOf(units, first, second), (report, target) => ({ report, inFiles: jscpdToFindings(report, cloneSourceIn(target)) }));
    /** The clone between the two copies of `path` that holds a value, and what its finding quotes. */
    const pairOf = (report: JscpdReport, findings: ReturnType<typeof jscpdToFindings>, path: string) => {
      const dup = report.duplicates.find((candidate) => candidate.firstFile.name.endsWith(path) && candidate.secondFile.name.endsWith(path) && /FAKEMARKER|MKSECOND/.test(candidate.fragment));
      expect(dup, path).toBeDefined();
      const location = `${dup!.firstFile.name}:${dup!.firstFile.start}-${dup!.firstFile.end} ↔ ${dup!.secondFile.name}:${dup!.secondFile.start}-${dup!.secondFile.end}`;
      const clone = findings.find((finding) => finding.location === location);
      expect(clone, location).toBeDefined();
      return { dup: dup!, evidence: clone!.evidence };
    };
    const expectHidden = (dup: JscpdDuplicate, evidence: string): void => {
      // The copy holds the value and none of the names that own it.
      expect(dup.fragment).not.toMatch(/signing|secret|credential|password|token/i);
      expect(evidence).not.toMatch(NOT_QUOTED);
      expect(evidence).toContain("[REDACTED]");
      expect(evidence).toMatch(/neighbour_\d/);
      expect(evidence.endsWith(NOTE_IN_FILES)).toBe(true);
    };
    /** A tree that names a credential: the value, and every other string and piece of text in the tree, is hidden. */
    const expectTreeHidden = (evidence: string): void => {
      expect(evidence).not.toMatch(NOT_QUOTED);
      expect(evidence).not.toMatch(/FAKEMARKER|neighbour_/);
      expect(evidence).toContain("[REDACTED]");
      expect(evidence).toContain("in a statement that names a credential (statements are read whole from the files this text is copied in");
    };

    it.each(OWNED)("hides the value in %s when the name that owns it is above the copy, in one of the two files", (_label, path, text) => {
      const { report, inFiles } = read([["", path, text]], true, false);
      const { dup, evidence } = pairOf(report, inFiles, path);
      expectHidden(dup, evidence);
      for (const document of documentsOf(inFiles)) for (const gone of [MARKER, "MKSECOND"]) expect(document).not.toContain(gone);
      // The same report once its files are gone, which is every report before the files were read: the JavaScript family
      // quotes no text, and the others print the value (the dict, its second member).
      const alone = jscpdToFindings(report);
      if (SCRIPT.test(path)) expect(pairOf(report, alone, path).evidence).toMatch(NOT_QUOTED);
      else expect(JSON.stringify(alone)).toMatch(/FAKEMARKER|MKSECOND/);
    });

    // Every shape in one target, the credential's name in the a/ copies, then in the b/ copies, then in both: jscpd's
    // first and second file swap roles between runs and between pairs, and one reader serves every clone.
    it.each([[true, false], [false, true], [true, true]])("hides every such value in one run of all the shapes (the name in a/: %s, in b/: %s)", (first, second) => {
      const { report, inFiles } = read([...OWNED, MARKUP, ...CONTAINERS, ...STARTS], first, second);
      for (const [, path] of OWNED) {
        const { dup, evidence } = pairOf(report, inFiles, path);
        expectHidden(dup, evidence);
      }
      for (const [, path] of CONTAINERS) expectTreeHidden(pairOf(report, inFiles, path).evidence);
      expect(clonesOf(inFiles).length).toBeGreaterThanOrEqual(OWNED.length + 1 + CONTAINERS.length + STARTS.length);
      for (const document of documentsOf(inFiles)) for (const gone of [MARKER, "MKSECOND"]) expect(document).not.toContain(gone);
      expect(clonesOf(inFiles).filter((clone) => UNCERTAIN_START.test(clone.evidence))).toEqual([]);
    });

    it("quotes the same clones as written when neither file names a credential: the name is what hides", () => {
      const { report, inFiles } = read(OWNED, false, false);
      for (const [, path] of OWNED) {
        const { evidence } = pairOf(report, inFiles, path);
        expect(evidence).toContain(MARKER);
        expect(evidence).not.toContain("[REDACTED]");
      }
    });

    it("hides markup text whose element's tags are outside the copy when the element tree names a credential", () => {
      const [, path] = MARKUP;
      for (const [first, second] of [[true, false], [false, true]] as const) {
        const { report, inFiles } = read([MARKUP], first, second);
        const { dup, evidence } = pairOf(report, inFiles, path);
        // Text and containers only: no tag of any element is in the copy.
        expect(dup.format).toBe("tsx");
        expect(dup.fragment).not.toMatch(/[<>]/);
        expect(dup.fragment).toContain(`${MARKER} more text`);
        expect(evidence).not.toMatch(NOT_QUOTED);
        expect(evidence).toContain("{show}");
        expect(evidence).not.toMatch(/more text|neighbour_/);
        for (const document of documentsOf(inFiles)) expect(document).not.toContain(MARKER);
      }
      // Under an ordinary element the same text is quoted; only the piece of text the copy starts partway through is hidden.
      const { report, inFiles } = read([MARKUP], false, false);
      expect(pairOf(report, inFiles, path).evidence).toMatch(new RegExp(`^\\[REDACTED\\] / +\\{show\\} / +${MARKER} more text / +\\{item0\\} neighbour_0 text`));
    });

    it.each(CONTAINERS)("hides every value of a markup tree that names a credential in %s, in either file or in both", (_label, path, text) => {
      for (const [first, second] of [[true, false], [false, true], [true, true]] as const) {
        const { report, inFiles } = read([["", path, text]], first, second);
        const { dup, evidence } = pairOf(report, inFiles, path);
        expect(dup.format).toBe("tsx");
        expect(dup.fragment).toContain(MARKER);
        // With the name in one file only, the copy holds the value and not the name: the name is above it, in the tree.
        if (first !== second) expect(dup.fragment).not.toMatch(/password|api_?key|token|secret|credential/i);
        expectTreeHidden(evidence);
        for (const document of documentsOf(inFiles)) expect(document).not.toContain(MARKER);
      }
      // Under an ordinary name the same tree is quoted: the value and the text beside it are as written.
      const { report, inFiles } = read([["", path, text]], false, false);
      const { evidence } = pairOf(report, inFiles, path);
      expect(evidence).not.toMatch(NOT_QUOTED);
      expect(evidence).toContain(MARKER);
      expect(evidence).toContain("neighbour_0 text");
    });

    // 404-R2-1: jscpd reports three matching copies as pairs, and nothing in the report says they are one group.
    // MEASURED through real jscpd, on files shaped like these: with the body under a credential-named function in one
    // file and under an ordinary name in two, the report holds a clone between the two ordinary files, and judged by
    // its own two files that clone printed the value. What a file says of a literal now holds for every clone that
    // copies it. The two ordinary copies are the same file twice, so whichever file jscpd reads first there is a clone
    // between them that starts at the function's own header; the third file's name is in neither.
    const THREE: Array<[string, string, (named: boolean) => string]> = [
      ["TypeScript", "ts", (named) => `export function ${named ? "getSigningKey" : "getLabel"}(): string {\n  log(${named ? "stageA" : "stageB"});\n  return "${MARKER}";\n}\n${tsFill("three")}`],
      ["Python", "py", (named) => `def ${named ? "get_signing_key" : "get_label"}():\n    log(${named ? "stage_a" : "stage_b"})\n    return "${MARKER}"\n\n${pyFill("three")}`],
    ];
    it.each(THREE)("hides the value in the clone between two ordinary %s copies when a third copy is under a credential's name", (_label, extension, text) => {
      const ordinary: Array<[string, string]> = [[`b/store.${extension}`, text(false)], [`c/store.${extension}`, text(false)]];
      const { report, inFiles } = scannedAt([[`a/store.${extension}`, text(true)], ...ordinary], (scanned, target) => ({ report: scanned, inFiles: jscpdToFindings(scanned, cloneSourceIn(target)) }));
      const names = (dup: JscpdDuplicate): string[] => [dup.firstFile.name, dup.secondFile.name];
      const between = report.duplicates.find((dup) => names(dup).every((name) => !name.startsWith("a/")) && dup.fragment.includes(MARKER));
      expect(between, "a clone between the two ordinary copies").toBeDefined();
      expect(report.duplicates.some((dup) => names(dup).some((name) => name.startsWith("a/")))).toBe(true);
      // That clone holds the value and none of the names that own it: the name is in a file it does not mention.
      expect(between!.fragment).not.toMatch(/signing|secret|credential|password|token/i);
      const location = `${between!.firstFile.name}:${between!.firstFile.start}-${between!.firstFile.end} ↔ ${between!.secondFile.name}:${between!.secondFile.start}-${between!.secondFile.end}`;
      const clone = clonesOf(inFiles).find((finding) => finding.location === location);
      expect(clone, location).toBeDefined();
      expect(clone!.evidence).toMatch(/return \[REDACTED\]/);
      // Only the value under the name: the lines after the function are quoted.
      expect(clone!.evidence).toContain(`compute(0, "neighbour_0")`);
      expect(clone!.evidence.endsWith(NOTE_IN_FILES)).toBe(true);
      for (const document of documentsOf(inFiles)) expect(document).not.toContain(MARKER);
      // Without the third copy the same two files give the same clone, quoted as written: the third file's name is what hides.
      const alone = scannedAt(ordinary, (scanned, target) => clonesOf(jscpdToFindings(scanned, cloneSourceIn(target))));
      expect(alone.length).toBeGreaterThanOrEqual(1);
      expect(alone.some((finding) => finding.evidence.includes(`return "${MARKER}"`))).toBe(true);
      for (const finding of alone) expect(finding.evidence).not.toContain("[REDACTED]");
    });

    it("quotes or withholds a copy that starts at a closing brace on what the file shows, and calls no start uncertain", () => {
      const { report, inFiles } = read(STARTS, false, false);
      const [hook, block, inside] = STARTS.map(([, path]) => pairOf(report, inFiles, path));
      // A template's interpolation: the copy starts at its `}`, and the template's last piece names a credential itself.
      expect(hook!.dup.fragment.startsWith(`}/hook?passphrase=${MARKER}\`;`)).toBe(true);
      expect(hook!.evidence.startsWith(`[REDACTED]; / export const hook0 = compute(0, "neighbour_0");`)).toBe(true);
      // A dict's `}` with a triple-quoted string below it: read from the file, the copy starts in code.
      expect(block!.dup.fragment.startsWith(`,\n}\nNOTE = """plain"""`)).toBe(true);
      expect(block!.evidence.startsWith(`, / } / NOTE = """plain""" / SIGNING_KEY = [REDACTED] / block_0 = compute(0, "neighbour_0")`)).toBe(true);
      // A Kotlin raw string's `}`: the copy starts inside the string, which this report reads as one piece.
      expect(inside!.dup.fragment.startsWith(`}/hook?passphrase=${MARKER}"""`)).toBe(true);
      expect(inside!.evidence).toMatch(/^The cloned text is not quoted \(format: kotlin\): read from the start of its file, this copy starts or ends partway through a string or comment, /);
      expect(clonesOf(inFiles).filter((clone) => UNCERTAIN_START.test(clone.evidence))).toEqual([]);
      for (const document of documentsOf(inFiles)) expect(document).not.toContain(MARKER);
      // With its file gone the dict's copy has no sure start, and says so: the sentence is reached only then.
      expect(pairOf(report, jscpdToFindings(report), "src/block.py").evidence).toMatch(/the copy closes a brace that it does not open and later holds a multi-line string/);
    });

    it("judges the copied text alone when a file has gone or leads out of the target, and withholds the quote for one over the size limit", () => {
      const unit = OWNED.find(([, path]) => path === "src/keys.py")!;
      const outside = mkdtempSync(join(tmpdir(), "harvey-m4-2400-outside-"));
      try {
        scannedIn(targetOf([unit], true, true), (report, target) => {
          const alone = pairOf(report, jscpdToFindings(report), "src/keys.py").evidence;
          expect(alone).toContain(MARKER);
          const withFiles = (): string => pairOf(report, jscpdToFindings(report, cloneSourceIn(target)), "src/keys.py").evidence;
          expect(withFiles()).not.toContain(MARKER);
          const twin = join(target, "b", "src", "keys.py");
          const text = readFileSync(twin, "utf8");
          // One byte over the limit: the file is not read, and the finding says why it quotes nothing.
          writeFileSync(twin, `${text}# ${"x".repeat(1_000_000)}\n`);
          expect(withFiles()).toMatch(/^The cloned text is not quoted \(format: python\): a file this clone is in is over 1,000,000 bytes, /);
          // A link to the same text outside the target: not read, so the copied text is judged alone, as before.
          writeFileSync(join(outside, "keys.py"), text);
          rmSync(twin);
          symlinkSync(join(outside, "keys.py"), twin);
          expect(withFiles()).toBe(alone);
          // Gone altogether.
          rmSync(twin);
          expect(withFiles()).toBe(alone);
        });
      } finally {
        rmSync(outside, { recursive: true, force: true });
      }
    });
  });

  // GitLab #2430, operator ruling 2026-12-01 ("Hide by path"): a clone in a file whose path names a credential has every
  // string, number and comment of its quote hidden, in every format, and the finding and its location still report.
  // MEASURED at ee473a208 through jscpdToFindings with the two files: the issue's two rows, `config/secrets.ts` and
  // `config/secrets.py` holding `stripe = "<value>"`, printed the value, because `stripe` names nothing. Every pair below
  // is two identical files at the paths given, scanned by real jscpd and read from disk, as quality-scan does it.
  describe("a clone in a file whose path names a credential (#2430)", () => {
    const NOT_QUOTED = /^The cloned text is not quoted/;
    const NOTE_PATH = "(Hidden as [REDACTED] in this quote: each string, number and comment, because the path of a file this clone is in names a credential.)";
    const NOTE_PATH_SHARED = "(Hidden as [REDACTED] in this quote: each string, number and comment, because this clone shares copied lines, directly or through other clones, with a clone in a file whose path names a credential.)";
    // Each pair has its own filler names, so in one run a file clones only its twin.
    const script = (key: string, value: string): string => [`export const stripe = "${value}";`, ...filler.map((i) => `export const ${key}${i} = compute(${i}, "neighbour_${i}");`)].join("\n");
    const python = (key: string, value: string): string => [`stripe = "${value}"`, ...filler.map((i) => `${key}_${i} = compute(${i}, "neighbour_${i}")`)].join("\n");
    type Pair = [label: string, first: string, second: string, text: string, opens: string];
    const BY_PATH: Pair[] = [
      ["the issue's TypeScript row", "config/secrets.ts", "lib/secrets.ts", script("sec", MARKER), "export const stripe = [REDACTED]; / export const sec0 = compute([REDACTED], [REDACTED]);"],
      ["the issue's Python row", "config/secrets.py", "lib/secrets.py", python("sec", MARKER), "stripe = [REDACTED] / sec_0 = compute([REDACTED], [REDACTED])"],
      ["a folder that names one, auth/keys.js", "auth/keys.js", "lib/keys.js", script("jsf", MARKER), "export const stripe = [REDACTED]; / export const jsf0 = compute([REDACTED], [REDACTED]);"],
      ["one file of the two, src/api-keys.tsx", "src/api-keys.tsx", "src/components/copy.tsx", script("one", MARKER), "export const stripe = [REDACTED]; / export const one0 = compute([REDACTED], [REDACTED]);"],
    ];
    const ORDINARY: Pair[] = [
      ["TSX", "src/components/form.tsx", "src/components/panel.tsx", script("form", "MKORDINARYTSX"), 'export const stripe = "MKORDINARYTSX"; / export const form0 = compute(0, "neighbour_0");'],
      ["TypeScript", "src/settings.ts", "lib/settings.ts", script("set", "MKORDINARYTS"), 'export const stripe = "MKORDINARYTS"; / export const set0 = compute(0, "neighbour_0");'],
      ["Python", "src/settings.py", "lib/settings.py", python("set", "MKORDINARYPY"), 'stripe = "MKORDINARYPY" / set_0 = compute(0, "neighbour_0")'],
    ];
    // `reversed`: the same report with its clones in the opposite order, read by a reader of its own.
    const read = (pairs: Pair[]) => scannedAt(pairs.flatMap(([, first, second, text]): Array<[string, string]> => [[first, text], [second, text]]), (report, target) => ({
      report, inFiles: jscpdToFindings(report, cloneSourceIn(target)), reversed: jscpdToFindings({ ...report, duplicates: [...report.duplicates].reverse() }, cloneSourceIn(target)),
    }));
    /** The clone between the two files of a pair, and its finding. */
    const cloneOf = (report: JscpdReport, findings: ReturnType<typeof jscpdToFindings>, [, first, second]: Pair) => {
      const dup = report.duplicates.find((candidate) => [candidate.firstFile.name, candidate.secondFile.name].sort().join() === [first, second].sort().join());
      expect(dup, first).toBeDefined();
      const location = `${dup!.firstFile.name}:${dup!.firstFile.start}-${dup!.firstFile.end} ↔ ${dup!.secondFile.name}:${dup!.secondFile.start}-${dup!.secondFile.end}`;
      // The finding and its location still report.
      const finding = findings.find((candidate) => candidate.location === location);
      expect(finding, location).toBeDefined();
      expect(finding!.title).toMatch(/^Duplicated code/);
      return { dup: dup!, finding: finding! };
    };
    const expectHiddenByPath = (dup: JscpdDuplicate, evidence: string, opens: string): void => {
      // The copy holds the value under a name that says nothing: only the path names a credential.
      expect(dup.fragment).toContain(`stripe = "${MARKER}"`);
      expect(dup.fragment).not.toMatch(/secret|password|token|credential|auth|api_?key/i);
      expect(evidence.startsWith(opens)).toBe(true);
      expect(evidence).not.toMatch(/FAKEMARKER|neighbour_|"/);
      expect(evidence.endsWith(NOTE_PATH)).toBe(true);
    };

    it.each(BY_PATH)("hides every string and number of %s, and still reports the clone", (...pair) => {
      const { report, inFiles } = read([pair]);
      const { dup, finding } = cloneOf(report, inFiles, pair);
      expectHiddenByPath(dup, finding.evidence, pair[4]);
      for (const document of documentsOf(inFiles)) {
        expect(document).not.toContain(MARKER);
        expect(document).toContain("because the path of a file this clone is in names a credential");
        for (const name of [pair[1], pair[2]]) expect(document).toContain(name);
      }
      // With its files gone the copied text is judged alone: Python is hidden by its path all the same, and the
      // JavaScript family quotes no text, as before.
      const alone = cloneOf(report, jscpdToFindings(report), pair).finding.evidence;
      if (pair[1].endsWith(".py")) expectHiddenByPath(dup, alone, pair[4]);
      else expect(alone).toMatch(NOT_QUOTED);
    });

    it.each(ORDINARY)("quotes the same text as written from %s files at ordinary paths", (...pair) => {
      const { report, inFiles } = read([pair]);
      const { finding } = cloneOf(report, inFiles, pair);
      expect(finding.evidence.startsWith(pair[4])).toBe(true);
      expect(finding.evidence).not.toContain("[REDACTED]");
    });

    // One run for every pair: a clone is hidden by path when one of its own two files is named for a credential (no
    // pair here shares a line with another pair), whatever the clones judged before and after it. The pairs are the
    // same length, so reversing the report reverses the order they are judged in.
    it("hides by path exactly the clones in such a file, in one run of every pair, in jscpd's order and reversed", () => {
      const { report, inFiles: forwards, reversed } = read([...BY_PATH, ...ORDINARY]);
      expect(clonesOf(reversed).map((clone) => clone.location)).toEqual(clonesOf(forwards).map((clone) => clone.location).reverse());
      for (const inFiles of [forwards, reversed]) {
        for (const pair of BY_PATH) {
          const { dup, finding } = cloneOf(report, inFiles, pair);
          expectHiddenByPath(dup, finding.evidence, pair[4]);
        }
        for (const pair of ORDINARY) {
          const { finding } = cloneOf(report, inFiles, pair);
          expect(finding.evidence.startsWith(pair[4])).toBe(true);
          expect(finding.evidence).not.toContain("[REDACTED]");
        }
        expect(clonesOf(inFiles).filter((clone) => clone.evidence.endsWith(NOTE_PATH)).length).toBe(BY_PATH.length);
        for (const document of documentsOf(inFiles)) expect(document).not.toContain(MARKER);
      }
    });

    // 404-R2-1: jscpd reports three matching copies as pairs. MEASURED by the review through real jscpd at 79bb6a713:
    // with the same text in `config/secrets.ts` and two ordinary files, the clone that named the secrets file was
    // hidden and the clone between the two ordinary files printed the value, in the same report. The verdict now
    // belongs to the group of clones that share copied lines. The two ordinary files hold one more line than the
    // secrets file, the same in both, so whichever file jscpd reads first there is a clone between them.
    it.each([
      ["TypeScript", "ts", script("grp", MARKER), "export const lead = start(stage);", "export const lead = start(stage); / export const stripe = [REDACTED]; / export const grp0 = compute([REDACTED], [REDACTED]);", 'export const lead = start(stage); / export const stripe = "FAKEMARKERpw0x7Q9z"; / export const grp0 = compute(0, "neighbour_0");'],
      ["Python", "py", python("grp", MARKER), "lead = start(stage)", "lead = start(stage) / stripe = [REDACTED] / grp_0 = compute([REDACTED], [REDACTED])", 'lead = start(stage) / stripe = "FAKEMARKERpw0x7Q9z" / grp_0 = compute(0, "neighbour_0")'],
    ])("hides the clone between two ordinary %s files when a third copy of its text is in a file whose path names a credential", (_label, extension, held, lead, hidden, written) => {
      const secrets = `config/secrets.${extension}`;
      const ordinary: Array<[string, string]> = [[`src/components/panel.${extension}`, `${lead}\n${held}`], [`src/components/form.${extension}`, `${lead}\n${held}`]];
      const { report, inFiles } = scannedAt([[secrets, held], ...ordinary], (scanned, target) => ({ report: scanned, inFiles: jscpdToFindings(scanned, cloneSourceIn(target)) }));
      const names = (dup: JscpdDuplicate): string[] => [dup.firstFile.name, dup.secondFile.name];
      const between = report.duplicates.find((dup) => !names(dup).includes(secrets));
      expect(between, "a clone between the two ordinary files").toBeDefined();
      expect(between!.fragment).toContain(MARKER);
      expect(report.duplicates.some((dup) => names(dup).includes(secrets))).toBe(true);
      const locationOf = (dup: JscpdDuplicate): string => `${dup.firstFile.name}:${dup.firstFile.start}-${dup.firstFile.end} ↔ ${dup.secondFile.name}:${dup.secondFile.start}-${dup.secondFile.end}`;
      // With the files read, and with the files gone (Python is then judged on the copied text alone, and hidden all
      // the same; the JavaScript family quotes no text without its files).
      for (const findings of [inFiles, jscpdToFindings(report)]) {
        const clones = clonesOf(findings);
        expect(clones.length).toBe(report.duplicates.length);
        const shared = clones.find((clone) => clone.location === locationOf(between!))!;
        if (findings !== inFiles && extension === "ts") expect(shared.evidence).toMatch(NOT_QUOTED);
        else {
          expect(shared.evidence.startsWith(hidden)).toBe(true);
          expect(shared.evidence.endsWith(NOTE_PATH_SHARED)).toBe(true);
        }
        // The clone that names the secrets file gives its own path as the reason; no clone of the three shows a value.
        for (const dup of report.duplicates.filter((each) => names(each).includes(secrets))) {
          const direct = clones.find((clone) => clone.location === locationOf(dup))!;
          expect(NOT_QUOTED.test(direct.evidence) || direct.evidence.endsWith(NOTE_PATH)).toBe(true);
        }
        for (const clone of clones) expect(clone.evidence).not.toMatch(/FAKEMARKER|neighbour_/);
        for (const document of documentsOf(findings)) expect(document).not.toContain(MARKER);
      }
      for (const document of documentsOf(inFiles)) expect(document).toContain("shares copied lines, directly or through other clones, with a clone in a file whose path names a credential");
      // Without the secrets file the two ordinary files give the same clone, quoted as written.
      const alone = scannedAt(ordinary, (scanned, target) => clonesOf(jscpdToFindings(scanned, cloneSourceIn(target))));
      expect(alone.length).toBe(1);
      expect(alone[0]!.evidence.startsWith(written)).toBe(true);
    });

    // 404-R3-1 and 404-S3-1, the reviews' three layouts through real jscpd at fb56d9c5a. In each, one clone names a
    // file that hides the values and another clone of the same text, between two ordinary files, printed them.
    const names = (dup: JscpdDuplicate): string[] => [dup.firstFile.name, dup.secondFile.name];
    const tail = Array.from({ length: 6 }, (_, i) => `export function f${i}() { return g(${i}, "t${i}"); }`).join("\n");
    /** Every finding of the files, in jscpd's order and reversed, with the report. */
    const bothOrders = (files: Array<[string, string]>) => scannedAt(files, (report, target) => ({
      report, runs: [jscpdToFindings(report, cloneSourceIn(target)), jscpdToFindings({ ...report, duplicates: [...report.duplicates].reverse() }, cloneSourceIn(target))],
    }));
    const expectNoValue = (runs: Array<ReturnType<typeof jscpdToFindings>>): void => {
      for (const findings of runs) {
        for (const clone of clonesOf(findings)) expect(clone.evidence).not.toContain(MARKER);
        for (const document of documentsOf(findings)) expect(document).not.toContain(MARKER);
      }
    };
    // Two values a line: seven lines hold the 50 tokens jscpd asks of a clone and stay under the 10-line floor.
    const dense = Array.from({ length: 7 }, (_, i) => `export const k${i} = "${MARKER}${i}"; export const j${i} = "${MARKER}j${i}";`).join("\n");
    const lead = `export const region = "eu-west-1";\nexport const retries = 3;\nexport const label = "x";`;

    it.each(["config/secrets.ts", "zz/secrets.ts"])("hides the clone between two ordinary files when the clone that names %s is under the significance floor", (secrets) => {
      const ordinary: Array<[string, string]> = [["lib/a.ts", `// a\n${lead}\n${dense}\n${tail}`], ["lib/b.ts", `// b\n${lead}\n${dense}\n${tail}`]];
      const { report, runs } = bothOrders([[secrets, `// keys\n${dense}`], ...ordinary]);
      const linked = report.duplicates.filter((dup) => names(dup).includes(secrets));
      expect(linked.length).toBeGreaterThanOrEqual(1);
      // No clone that names the secrets file reaches the floor, so none of them has a finding of its own.
      for (const dup of linked) expect(dup.lines).toBeLessThan(10);
      const between = report.duplicates.find((dup) => !names(dup).includes(secrets) && dup.lines >= 10 && dup.fragment.includes(MARKER));
      expect(between, "a significant clone between the two ordinary files").toBeDefined();
      const location = `${between!.firstFile.name}:${between!.firstFile.start}-${between!.firstFile.end} ↔ ${between!.secondFile.name}:${between!.secondFile.start}-${between!.secondFile.end}`;
      for (const findings of runs) {
        const clone = clonesOf(findings).find((finding) => finding.location === location);
        expect(clone, location).toBeDefined();
        expect(clone!.evidence).toContain("export const k0 = [REDACTED]; export const j0 = [REDACTED];");
        expect(clone!.evidence.endsWith(NOTE_PATH_SHARED)).toBe(true);
      }
      expectNoValue(runs);
      // Without the secrets file the two ordinary files give their clone quoted as written.
      const alone = scannedAt(ordinary, (scanned, target) => clonesOf(jscpdToFindings(scanned, cloneSourceIn(target))));
      expect(alone.some((finding) => finding.evidence.includes(`export const k0 = "${MARKER}0";`))).toBe(true);
    });

    it("hides the clone between two ordinary files when the clone under a credential's name is under the significance floor", () => {
      const entries = Array.from({ length: 7 }, (_, i) => `  k${i}: "${MARKER}${i}", j${i}: "${MARKER}j${i}",`).join("\n");
      const settings = `export const settings = {\n  region: "eu", retries: 3, label: "x",\n${entries}\n};\n${tail}`;
      const ordinary: Array<[string, string]> = [["lib/a.ts", settings], ["lib/b.ts", settings]];
      const { report, runs } = bothOrders([["zz/s.ts", `export const apiKeys = {\n${entries}\n};`], ...ordinary]);
      const linked = report.duplicates.filter((dup) => names(dup).includes("zz/s.ts"));
      expect(linked.length).toBeGreaterThanOrEqual(1);
      for (const dup of linked) expect(dup.lines).toBeLessThan(10);
      expect(report.duplicates.some((dup) => !names(dup).includes("zz/s.ts") && dup.lines >= 10 && dup.fragment.includes(MARKER))).toBe(true);
      for (const findings of runs) expect(clonesOf(findings).some((clone) => clone.evidence.includes("k0: [REDACTED], j0: [REDACTED],"))).toBe(true);
      expectNoValue(runs);
      const alone = scannedAt(ordinary, (scanned, target) => clonesOf(jscpdToFindings(scanned, cloneSourceIn(target))));
      expect(alone.some((finding) => finding.evidence.includes(`k0: "${MARKER}0"`))).toBe(true);
    });

    // GitLab #2428: with the same lines under a lead on one line in one file and spread over 25 in the other, jscpd
    // gave the spread copy an end taken from the secrets file, 25 lines short. Which file it reads first decides
    // whether that happens, so every arrangement of the three is run.
    const keys = Array.from({ length: 12 }, (_, i) => `export const k${i} = "${MARKER}${i}";`).join("\n");
    const compact = `export const region = "eu-west-1"; export const retries = 3; export const label = "x"; export const more = [1, 2, 3, 4, 5, 6];`;
    const spread = compact.split("; ").join(`;${"\n".repeat(8)}`);
    it.each([
      ["zz/secrets.ts", "lib/b.ts", "lib/a.ts"], ["zz/secrets.ts", "lib/a.ts", "lib/b.ts"], ["aa/secrets.ts", "lib/b.ts", "lib/a.ts"], ["aa/secrets.ts", "lib/a.ts", "lib/b.ts"],
    ])("hides the clone between two ordinary files laid out with different line breaks (%s, spread in %s, compact in %s)", (secrets, spreadAt, compactAt) => {
      const ordinary: Array<[string, string]> = [[spreadAt, `// k\n${spread}\n${keys}`], [compactAt, `// p\n${compact}\n${keys}`]];
      const { report, runs } = bothOrders([[secrets, `// keys\n${keys}`], ...ordinary]);
      expect(report.duplicates.some((dup) => names(dup).includes(secrets))).toBe(true);
      const between = report.duplicates.filter((dup) => !names(dup).includes(secrets) && dup.fragment.includes(MARKER));
      expect(between.length).toBeGreaterThanOrEqual(1);
      for (const findings of runs) {
        const clones = clonesOf(findings);
        expect(clones.length).toBe(report.duplicates.filter((dup) => dup.lines >= 10).length);
        // Every clone here holds the keys, so each is hidden by path, its own or the one it shares.
        for (const clone of clones) expect(clone.evidence.endsWith(NOTE_PATH) || clone.evidence.endsWith(NOTE_PATH_SHARED)).toBe(true);
      }
      expectNoValue(runs);
      const alone = scannedAt(ordinary, (scanned, target) => clonesOf(jscpdToFindings(scanned, cloneSourceIn(target))));
      expect(alone.some((finding) => finding.evidence.includes(`export const k0 = "${MARKER}0";`))).toBe(true);
    });

    // 404-S3-1, round 4 at 14a051eaa: a secrets file that is not read through (here a syntax error below the copy) gives
    // no tokens to mark, so the clone between the two ordinary files, which jscpd ends 25 lines short, printed.
    it.each(["ts", "js"])("hides the clone between two ordinary .%s files when the file whose path names a credential has a syntax error", (extension) => {
      const secrets = `zz/secrets.${extension}`, spreadAt = `lib/b.${extension}`, compactAt = `lib/a.${extension}`;
      const ordinary: Array<[string, string]> = [[spreadAt, `// k\n${spread}\n${keys}`], [compactAt, `// p\n${compact}\n${keys}`]];
      const { report, runs } = bothOrders([[secrets, `// keys\n${keys}\nexport const = ;\n`], ...ordinary]);
      const location = (dup: JscpdDuplicate): string => `${dup.firstFile.name}:${dup.firstFile.start}-${dup.firstFile.end} ↔ ${dup.secondFile.name}:${dup.secondFile.start}-${dup.secondFile.end}`;
      const direct = report.duplicates.find((dup) => names(dup).includes(secrets));
      const between = report.duplicates.find((dup) => !names(dup).includes(secrets) && dup.fragment.includes(MARKER));
      expect(direct, "a clone that names the secrets file").toBeDefined();
      expect(between, "a clone between the two ordinary files").toBeDefined();
      // The layout that printed: no line jscpd gives the clone between the two files meets the one that names secrets.
      const spreadSide = (dup: JscpdDuplicate) => (dup.firstFile.name === spreadAt ? dup.firstFile : dup.secondFile);
      expect(spreadSide(between!).end).toBeLessThan(spreadSide(direct!).start);
      for (const findings of runs) {
        const clones = clonesOf(findings);
        expect(clones.find((clone) => clone.location === location(direct!))!.evidence).toMatch(/^The cloned text is not quoted.*has a syntax error/);
        expect(clones.find((clone) => clone.location === location(between!))!.evidence.endsWith(NOTE_PATH_SHARED)).toBe(true);
      }
      expectNoValue(runs);
    });

    // GitLab #2446: jscpd leaves out a file over its default 1,000 lines or 100 kB before it compares anything, so a
    // credential-named file that long is in no clone and the clone between two ordinary copies of its values printed
    // them. MEASURED at origin/main 018f0846d through real jscpd: all four arrangements of each form below printed.
    describe("a credential-named file that jscpd leaves out (#2446)", () => {
      const BULK: Record<string, string> = {
        "over 1,000 lines": `${Array.from({ length: 1200 }, (_, i) => `export const z${i} = ${i};`).join("\n")}\n`,
        "over 100 kB": `export const big = "${"x".repeat(110_000)}";\n`,
      };
      const orderings: Array<[string, string, string]> = [["aa", "lib/a", "lib/b"], ["zz", "lib/a", "lib/b"], ["aa", "lib/b", "lib/a"], ["zz", "lib/b", "lib/a"]];
      it.each(Object.keys(BULK).flatMap((form) => ["ts", "js"].flatMap((ext) => orderings.map(([dir, withPreamble, plain]) => [form, ext, dir, withPreamble, plain] as const))))(
        "hides the values two ordinary copies share when the credential-named file is %s (.%s, %s/secrets, preamble in %s, plain in %s)", (form, ext, dir, withPreamble, plain) => {
          const bulk = BULK[form]!;
          const secrets = `${dir}/secrets.${ext}`;
          const ordinary: Array<[string, string]> = [[`${withPreamble}.${ext}`, `// one\nexport const lead = 1;\n${keys}`], [`${plain}.${ext}`, `// two\n${keys}`]];
          const { report, runs } = bothOrders([[secrets, `${keys}\n${bulk}`], ...ordinary]);
          // The premise: jscpd reports no clone that names the secrets file, only the one between the two ordinary files.
          expect(report.duplicates.some((dup) => names(dup).includes(secrets))).toBe(false);
          expect(report.duplicates.some((dup) => dup.fragment.includes(MARKER) && dup.lines >= 10)).toBe(true);
          for (const findings of runs) {
            const clones = clonesOf(findings);
            expect(clones.length).toBe(report.duplicates.filter((dup) => dup.lines >= 10).length);
            expect(clones.length).toBeGreaterThanOrEqual(1);
            for (const clone of clones) expect(clone.evidence).toContain("a file of this target whose path names a credential, and that jscpd did not compare, holds a string, number or comment of this copy");
          }
          expectNoValue(runs);
          // Without the secrets file the same two files give their clone quoted as written, so the hiding is the file's doing.
          const alone = scannedAt(ordinary, (scanned, target) => clonesOf(jscpdToFindings(scanned, cloneSourceIn(target))));
          expect(alone.some((finding) => finding.evidence.includes(`export const k0 = "${MARKER}0";`))).toBe(true);
        });

      // 412-R1-2: the list of skipped credential-named files reads a path as the clone's own path rule does (#2434), so a long
      // `src/tokenizer.ts` is no credential file there either, and a `src/tokenstore.ts` of the same size still is.
      it.each<[string, string, boolean]>([
        ["src/tokenizer.ts", "prints", true],
        ["compiler/passes/table.ts", "prints", true],
        ["src/tokenstore.ts", "hides", false],
      ])("%s, 1,100 lines and skipped: the values two ordinary copies share %s", (skippedPath, _verb, printed) => {
        const ordinary: Array<[string, string]> = [["lib/a.ts", `// one\nexport const lead = 1;\n${keys}`], ["lib/b.ts", `// two\n${keys}`]];
        const { report, runs } = bothOrders([[skippedPath, `${keys}\n${BULK["over 1,000 lines"]}`], ...ordinary]);
        expect(report.duplicates.some((dup) => names(dup).includes(skippedPath))).toBe(false);
        expect(report.duplicates.some((dup) => dup.fragment.includes(MARKER) && dup.lines >= 10)).toBe(true);
        for (const findings of runs) {
          expect(clonesOf(findings).length).toBeGreaterThanOrEqual(1);
          expect(clonesOf(findings).some((clone) => clone.evidence.includes(MARKER))).toBe(printed);
        }
      });

      // A file over Harvey's own read limit holds values nobody knows, so the quotes of its format lose their literals.
      it("hides every literal of the clone when the credential-named file is too large to read", () => {
        const ordinary: Array<[string, string]> = [["lib/a.ts", `// one\n${keys}`], ["lib/b.ts", `// two\n${keys}`]];
        const { runs } = bothOrders([["zz/secrets.ts", `export const big = "${"x".repeat(1_000_100)}";\n`], ...ordinary]);
        for (const findings of runs) expect(clonesOf(findings).length).toBe(1);
        expectNoValue(runs);
      });

      // The other direction: a credential-named file that holds other values does not hide a clone it shares no literal with.
      it("keeps the quote of a clone that shares no literal with the credential-named file", () => {
        const other = Array.from({ length: 12 }, (_, i) => `export const m${i} = "OTHERVALUE${i}";`).join("\n");
        const ordinary: Array<[string, string]> = [["lib/a.ts", `// one\n${keys}`], ["lib/b.ts", `// two\n${keys}`]];
        const { runs } = bothOrders([["zz/secrets.ts", `${other}\nexport const big = "${"x".repeat(110_000)}";\n`], ...ordinary]);
        for (const findings of runs) {
          const clones = clonesOf(findings);
          expect(clones.length).toBe(1);
          expect(clones[0]!.evidence).toContain(`export const k0 = "${MARKER}0";`);
        }
      });

      // 409-R1-2 and 409-S1-1: the skipped file and the copies need not share a jscpd format, an extension or a quote mark.
      const LINES = BULK["over 1,000 lines"]!;
      const keysAs = (quote: string): string => keys.replaceAll('"', quote);
      const jsonKeys = `{${Array.from({ length: 12 }, (_, i) => `"k${i}": "${MARKER}${i}"`).join(", ")}, "pad": "${"x".repeat(110_000)}"}`;
      it.each<[string, string, string, string, string, string]>([
        ["a .ts file copied into .tsx files", "config/secrets.ts", `${keys}\n${LINES}`, "tsx", "tsx", keys],
        ["a .js file copied into .ts files", "config/secrets.js", `${keys}\n${LINES}`, "ts", "ts", keys],
        ["a .ts file copied into .js files", "config/secrets.ts", `${keys}\n${LINES}`, "js", "js", keys],
        ["a .json file copied into .ts files", "config/secrets.json", jsonKeys, "ts", "ts", keys],
        ["double quotes copied with single quotes", "config/secrets.ts", `${keys}\n${LINES}`, "ts", "ts", keysAs("'")],
        ["double quotes copied with backticks", "config/secrets.ts", `${keys}\n${LINES}`, "ts", "ts", keysAs("`")],
      ])("hides the values two ordinary copies share when %s", (_what, secrets, text, ext, _again, copied) => {
        const ordinary: Array<[string, string]> = [[`lib/a.${ext}`, `// one\nexport const lead = 1;\n${copied}`], [`lib/b.${ext}`, `// two\n${copied}`]];
        const { report, runs } = bothOrders([[secrets, text], ...ordinary]);
        expect(report.duplicates.some((dup) => names(dup).includes(secrets))).toBe(false);
        expect(report.duplicates.some((dup) => dup.fragment.includes(MARKER) && dup.lines >= 10)).toBe(true);
        for (const findings of runs) {
          expect(clonesOf(findings).length).toBeGreaterThanOrEqual(1);
          for (const clone of clonesOf(findings)) expect(clone.evidence).toContain("that jscpd did not compare, holds a string, number or comment of this copy");
        }
        expectNoValue(runs);
      });

      // 409-R1-1: a credential-named file that jscpd was never asked to compare (the target's own ignore rules left it out)
      // is not one it skipped for its size, and must not blank the ordinary clone's quote.
      it.each<[string, string, string, string, string]>([
        ["a gitignored dist/auth.js", "dist/", "dist/auth.js", "js", `${keys}\n${LINES}`],
        ["a gitignored .venv of Python files", ".venv/", ".venv/lib/python3.12/site-packages/google/auth/token.py", "py",
          `${Array.from({ length: 20 }, (_, i) => `K${i} = "${MARKER}${i}"`).join("\n")}\n${Array.from({ length: 1200 }, (_, i) => `Z${i} = ${i}`).join("\n")}`],
      ])("leaves the quote of the ordinary clone as written when %s holds the same values", (_what, rule, excluded, ext, excludedText) => {
        const held = ext === "py" ? Array.from({ length: 20 }, (_, i) => `K${i} = "${MARKER}${i}"`).join("\n") : keys;
        const ordinary: Array<[string, string]> = [[".gitignore", rule], [`lib/a.${ext}`, `${ext === "py" ? "#" : "//"} one\n${held}`], [`lib/b.${ext}`, `${ext === "py" ? "#" : "//"} two\n${held}`]];
        const evidenceOf = (files: Array<[string, string]>): string[] =>
          scannedAt(files, (scanned, target) => clonesOf(jscpdToFindings(scanned, cloneSourceIn(target))).map((finding) => finding.evidence));
        const without = evidenceOf(ordinary);
        expect(without.length).toBeGreaterThanOrEqual(1);
        expect(without.some((evidence) => evidence.includes(`${MARKER}0`))).toBe(true);
        expect(evidenceOf([...ordinary, [excluded, excludedText]])).toEqual(without);
      });

      // 409-R2-1: a file the client's own `format` setting left out was not skipped for its size, and must not blank the quote.
      it("leaves the quote of the ordinary clone as written when the client's format setting leaves out a small credential-named .tsx", () => {
        const ordinary: Array<[string, string]> = [[".jscpd.json", JSON.stringify({ format: ["typescript"] })], ["lib/a.ts", `// one\n${keys}`], ["lib/b.ts", `// two\n${keys}`]];
        const evidenceOf = (files: Array<[string, string]>): string[] =>
          scannedAt(files, (scanned, target) => clonesOf(jscpdToFindings(scanned, cloneSourceIn(target))).map((finding) => finding.evidence));
        const without = evidenceOf(ordinary);
        expect(without.some((evidence) => evidence.includes(`${MARKER}0`))).toBe(true);
        expect(evidenceOf([...ordinary, ["ui/auth-form.tsx", `// form\n${keys}`]])).toEqual(without);
      });

      // GitLab #2455: a file the client's jscpd ignore leaves out is not read (operator ruling 2026-12-02), nor is a gitignored
      // tool sandbox that copies the project, so these leave the quote of an ordinary clone as written. Defect probes
      // 409-R3-1.
      it.each<[string, Array<[string, string]>]>([
        ["a credential-named test file the client's jscpd ignore leaves out", [[".jscpd.json", JSON.stringify({ ignore: ["**/*.test.ts"] })], ["lib/auth.test.ts", `${keys}\n${LINES}`]]],
        ["a gitignored .stryker-tmp copy of the project", [[".gitignore", ".stryker-tmp/"], [".stryker-tmp/sandbox-1/lib/auth.ts", `${keys}\n${LINES}`]]],
      ])("leaves the quote of the ordinary clone as written when %s holds the same strings", (_what, excluded) => {
        const ordinary: Array<[string, string]> = [["lib/a.ts", `// one\n${keys}`], ["lib/b.ts", `// two\n${keys}`]];
        const evidenceOf = (files: Array<[string, string]>): string[] =>
          scannedAt(files, (scanned, target) => clonesOf(jscpdToFindings(scanned, cloneSourceIn(target))).map((finding) => finding.evidence));
        const without = evidenceOf([...excluded.filter(([name]) => name.startsWith(".")), ...ordinary]);
        expect(without.some((evidence) => evidence.includes(`${MARKER}0`))).toBe(true);
        expect(evidenceOf([...excluded, ...ordinary])).toEqual(without);
      });

      // 409-S2-1: a value is matched by what it decodes to, and a number by its spelling.
      const copiedWith = (line: string): string => `${Array.from({ length: 12 }, (_, i) => `export const m${i} = "${MARKER}m${i}";`).join("\n")}\n${line}`;
      const padded = (entries: string): string => `{${entries}, "pad": "${"x".repeat(110_000)}"}`;
      it.each<[string, string, string]>([
        ["a PEM-style newline escape", `"pem": "-----BEGIN ${MARKER}p\\nabc\\n-----END"`, `export const pem = "-----BEGIN ${MARKER}p\\nabc\\n-----END";`],
        ["an escaped slash", `"url": "https:\\/\\/user:${MARKER}u@host"`, `export const url = "https:\\/\\/user:${MARKER}u@host";`],
        ["a \\u escape", `"v": "\\u0041${MARKER}v"`, `export const v = "\\u0041${MARKER}v";`],
        ["a number past 2^53", `"n": 98765432109876543210`, `export const n = 98765432109876543210;`],
        ["a number with a trailing zero", `"n": 4821.50`, `export const n = 4821.50;`],
      ])("hides the values two ordinary .ts copies share when a skipped JSON file holds %s", (_what, jsonEntry, tsLine) => {
        // The twelve other lines match nothing in the JSON, so only the line under test can hide the clone.
        const ordinary: Array<[string, string]> = [["lib/a.ts", `// one\n${copiedWith(tsLine)}`], ["lib/b.ts", `// two\n${copiedWith(tsLine)}`]];
        const { report, runs } = bothOrders([["config/secrets.json", padded(jsonEntry)], ...ordinary]);
        expect(report.duplicates.some((dup) => dup.fragment.includes(MARKER) && dup.lines >= 10)).toBe(true);
        for (const findings of runs) {
          expect(clonesOf(findings).length).toBeGreaterThanOrEqual(1);
          for (const clone of clonesOf(findings)) expect(clone.evidence).not.toMatch(/98765432109876543210|4821\.50|-----BEGIN/);
        }
        expectNoValue(runs);
      });

      // 409-R3-2 and 409-S2-1: raw and verbatim literals of the other lexed languages, and a negative JSON number. A skipped JSON
      // file holds the value and two ordinary files of the language copy it as that language writes it.
      const goValue = String.raw`Zq9\dQm7vRt9xK2zzw`, plainValue = "Qm7vRt9xK9zzw";
      const langBlock = (ext: string, literal: string, tag: string): string => {
        const rows = (make: (i: number, lit: string) => string): string => Array.from({ length: 14 }, (_, i) => make(i, i === 3 ? literal : `"y${i}"`)).join("\n");
        switch (ext) {
          case "go": return `package p\n// ${tag}\nfunc F${tag}() []string {\n${rows((i, l) => `\tx${i} := call("${i}", ${l}, ${i})`)}\n\treturn nil\n}\n`;
          case "kt": return `// ${tag}\nfun f${tag}() {\n${rows((i, l) => `    val x${i} = call("${i}", ${l}, ${i})`)}\n}\n`;
          case "cs": return `// ${tag}\nclass C${tag} { void F() {\n${rows((i, l) => `    var x${i} = Call("${i}", ${l}, ${i});`)}\n} }\n`;
          case "java": return `// ${tag}\nclass J${tag} { void f() {\n${rows((i, l) => `    var x${i} = call("${i}", ${l}, ${i});`)}\n} }\n`;
          case "py": return `# ${tag}\ndef f${tag}():\n${rows((i, l) => `    x${i} = call("${i}", ${l}, ${i})`)}\n`;
          case "rs": return `// ${tag}\nfn f${tag}() {\n${rows((i, l) => `    let x${i} = call("${i}", ${l}, ${i});`)}\n}\n`;
          default: return `// ${tag}\nvoid f${tag}() {\n${rows((i, l) => `    auto x${i} = call("${i}", ${l}, ${i});`)}\n}\n`;
        }
      };
      it.each<[string, string, string, string]>([
        ["a Go backtick string", "go", goValue, "`" + goValue + "`"],
        ["a Kotlin triple-quoted string", "kt", goValue, `"""${goValue}"""`],
        ["a C# verbatim string", "cs", plainValue, `@"${plainValue}"`],
        ["a Rust raw string", "rs", plainValue, `r#"${plainValue}"#`],
        ["a C++ raw string", "cpp", plainValue, `R"(${plainValue})"`],
        ["a C++ u8R raw string", "cpp", plainValue, `u8R"(${plainValue})"`],
        ["a Java text block", "java", plainValue, `"""\n        ${plainValue}"""`],
        ["a Python triple-quoted string that starts with a line break and holds an escape", "py", `\n${plainValue}\tz`, `"""\n${plainValue}\\tz"""`],
      ])("hides the values two ordinary copies share when a skipped JSON file holds %s's value", (_what, ext, value, literal) => {
        const json = JSON.stringify({ p: value, pad: "x".repeat(110_000) });
        const { report, runs } = bothOrders([["secrets/credentials.json", json], [`a.${ext}`, langBlock(ext, literal, "a")], [`b.${ext}`, langBlock(ext, literal, "b")]]);
        expect(report.duplicates.some((dup) => dup.fragment.includes("Qm7vRt9xK"))).toBe(true);
        for (const findings of runs) {
          expect(clonesOf(findings).length).toBeGreaterThanOrEqual(1);
          for (const clone of clonesOf(findings)) expect(clone.evidence).not.toContain("Qm7vRt9xK");
        }
      });
      // A C# verbatim string writes a quote as two, an ordinary one as a backslash and a quote: one value, either way round.
      const csSkipped = (literal: string): string => `class S { void F() {\n    var x = Call(${literal});\n} }\n${Array.from({ length: 1200 }, (_, i) => `// pad ${i}`).join("\n")}\n`;
      it.each<[string, string, string]>([
        ["a verbatim string with a doubled quote copied as an escaped one", `@"q""${plainValue}"`, `"q\\"${plainValue}"`],
        ["an escaped quote copied as a verbatim string with a doubled one", `"q\\"${plainValue}"`, `@"q""${plainValue}"`],
      ])("hides the values two ordinary .cs copies share when a skipped .cs file holds %s", (_what, skippedLiteral, copiedLiteral) => {
        const { report, runs } = bothOrders([["config/Secrets.cs", csSkipped(skippedLiteral)], ["a.cs", langBlock("cs", copiedLiteral, "a")], ["b.cs", langBlock("cs", copiedLiteral, "b")]]);
        expect(report.duplicates.some((dup) => dup.fragment.includes("Qm7vRt9xK"))).toBe(true);
        expect(report.duplicates.some((dup) => names(dup).includes("config/Secrets.cs"))).toBe(false);
        for (const findings of runs) {
          expect(clonesOf(findings).length).toBeGreaterThanOrEqual(1);
          for (const clone of clonesOf(findings)) { expect(clone.evidence).not.toContain("Qm7vRt9xK"); expect(clone.evidence).toContain("that jscpd did not compare, holds a string, number or comment of this copy"); }
        }
      });

      // 409-R4-1: a link, not ignored, from the target to a folder outside it. jscpd follows it; the read refuses it, which
      // must not hide every preview. The files print as on main.
      it.each<[string, string]>([
        ["a 1-line", "export const t = \"x\";\n"],
        ["a 1,200-line", `${Array.from({ length: 1200 }, (_, i) => `export const s${i} = "v${i}";`).join("\n")}\n`],
      ])("leaves the quote of the ordinary clone as written when a link out of the target leads to %s credential-named file", (_what, outside) => {
        const evidenceWith = (linked: boolean): string[] => {
          const base = mkdtempSync(join(tmpdir(), "harvey-m4-2446-link-"));
          try {
            const target = join(base, "target"), out = join(base, "outside");
            mkdirSync(join(target, "lib"), { recursive: true });
            mkdirSync(join(out, "auth"), { recursive: true });
            writeFileSync(join(out, "auth", "token.ts"), outside);
            writeFileSync(join(target, "lib/a.ts"), `// one\n${keys}\n`);
            writeFileSync(join(target, "lib/b.ts"), `// two\n${keys}\n`);
            if (linked) symlinkSync(out, join(target, "ext"));
            const report = runJscpd(target, { timeoutMs: 60_000, sourceFileCount: () => 3 });
            return clonesOf(jscpdToFindings(report, cloneSourceIn(target))).map((finding) => finding.evidence);
          } finally {
            rmSync(base, { recursive: true, force: true });
          }
        };
        const without = evidenceWith(false);
        expect(without.some((evidence) => evidence.includes(`${MARKER}0`))).toBe(true);
        expect(evidenceWith(true)).toEqual(without);
      });

      // 409-S5-1: a Python `"""` string keeps its leading line break, so a skipped Python file and an escaped copy agree on the value.
      const pyTriple = (i: number): string => `"""\n${MARKER}${i}\\tX\n"""`;
      const pySkipped = `${Array.from({ length: 30 }, (_, i) => `k${i} = settings.register(${pyTriple(i)}, timeout=${i}, retries=3)`).join("\n")}\n${Array.from({ length: 1100 }, (_, i) => `f${i} = ${i}`).join("\n")}\n`;
      it("hides the values two ordinary .ts copies share when a skipped .py file holds a triple-quoted string with a leading break and an escape", () => {
        const copied = Array.from({ length: 12 }, (_, i) => `export const k${i} = "\\n${MARKER}${i}\\tX\\n";`).join("\n");
        const { report, runs } = bothOrders([["config/secrets.py", pySkipped], ["lib/a.ts", `// one\n${copied}`], ["lib/b.ts", `// two\nexport const lead = 1;\n${copied}`]]);
        expect(report.duplicates.some((dup) => dup.fragment.includes(MARKER))).toBe(true);
        expect(report.duplicates.some((dup) => names(dup).includes("config/secrets.py"))).toBe(false);
        for (const findings of runs) {
          expect(clonesOf(findings).length).toBeGreaterThanOrEqual(1);
          for (const clone of clonesOf(findings)) expect(clone.evidence).toContain("that jscpd did not compare, holds a string, number or comment of this copy");
        }
        expectNoValue(runs);
      });
      it("prints the same Python copies when no skipped file holds the value (the control)", () => {
        const body = Array.from({ length: 30 }, (_, i) => `k${i} = settings.register(${pyTriple(i)}, timeout=${i}, retries=3)`).join("\n");
        const { runs } = bothOrders([["lib/a.py", `# one\n${body}`], ["lib/b.py", `# two\nz = 1\n${body}`]]);
        for (const findings of runs) {
          expect(clonesOf(findings).length).toBeGreaterThanOrEqual(1);
          expect(clonesOf(findings).some((clone) => clone.evidence.includes(MARKER))).toBe(true);
        }
      });

      // The Java text block reading drops trailing spaces and tabs of each line (and only those, by a loop: the regular
      // expression this replaced took time with the square of a long run of blanks, which no assertion here times).
      it("hides the values two ordinary .ts copies share when a skipped .py file holds a triple-quoted string with trailing blanks", () => {
        const skipped = `${Array.from({ length: 30 }, (_, i) => `k${i} = settings.register("""\n    ${MARKER}${i}  \t  \n    """, timeout=${i}, retries=3)`).join("\n")}\n${Array.from({ length: 1100 }, (_, i) => `f${i} = ${i}`).join("\n")}\n`;
        const copied = Array.from({ length: 12 }, (_, i) => `export const k${i} = "${MARKER}${i}\\n";`).join("\n");
        const { report, runs } = bothOrders([["config/secrets.py", skipped], ["lib/a.ts", `// one\n${copied}`], ["lib/b.ts", `// two\nexport const lead = 1;\n${copied}`]]);
        expect(report.duplicates.some((dup) => dup.fragment.includes(MARKER))).toBe(true);
        for (const findings of runs) expect(clonesOf(findings).length).toBeGreaterThanOrEqual(1);
        expectNoValue(runs);
      });

      // 409-R5-1: a """ literal that holds 200,000 lines in a skipped credential-named file must not stop the scan (a spread of
      // that many arguments threw a RangeError).
      it.each<[string, string, string, string]>([
        ["Python", "secrets/credentials.py", `TOKEN = """\n${"\n".repeat(200_000)}"""\n`, "py"],
        ["Java", "config/Secrets.java", `class S { String t = """\n${"\n".repeat(200_000)}"""; }\n`, "java"],
      ])("finishes the scan when a skipped %s file holds a triple-quoted literal of 200,000 lines", (_what, path, text, ext) => {
        const { runs } = bothOrders([[path, text], [`a.${ext}`, langBlock(ext, `"${plainValue}"`, "a")], [`b.${ext}`, langBlock(ext, `"${plainValue}"`, "b")]]);
        for (const findings of runs) expect(clonesOf(findings).some((clone) => clone.evidence.includes("Qm7vRt9xK"))).toBe(true);
      });

      it("hides the values two ordinary .ts copies share when a skipped JSON file holds a negative number", () => {
        const line = "export const n = -7391842;";
        const ordinary: Array<[string, string]> = [["lib/a.ts", `// one\n${copiedWith(line)}`], ["lib/b.ts", `// two\n${copiedWith(line)}`]];
        const { report, runs } = bothOrders([["config/secrets.json", padded('"n": -7391842')], ...ordinary]);
        expect(report.duplicates.some((dup) => dup.fragment.includes(MARKER))).toBe(true);
        for (const findings of runs) for (const clone of clonesOf(findings)) expect(clone.evidence).not.toContain("7391842");
        expectNoValue(runs);
      });

      // 409-S1-1: the copy need not be in the skipped file's language.
      it.each<[string, string, string, string, string]>([
        ["a .ts file copied into .py files", "config/secrets.ts", `${keys}\n${LINES}`, "py", Array.from({ length: 20 }, (_, i) => `k${i} = "${MARKER}${i}"`).join("\n")],
        ["a .py file copied into .ts files", "config/secrets.py", `${Array.from({ length: 20 }, (_, i) => `k${i} = "${MARKER}${i}"`).join("\n")}\n${Array.from({ length: 1200 }, (_, i) => `z${i} = ${i}`).join("\n")}`, "ts", keys],
      ])("hides the values two ordinary copies share when %s", (_what, secrets, text, ext, copied) => {
        const comment = ext === "py" ? "#" : "//";
        const ordinary: Array<[string, string]> = [[`lib/a.${ext}`, `${comment} one\n${copied}`], [`lib/b.${ext}`, `${comment} two\n${copied}`]];
        const { report, runs } = bothOrders([[secrets, text], ...ordinary]);
        expect(report.duplicates.some((dup) => names(dup).includes(secrets))).toBe(false);
        expect(report.duplicates.some((dup) => dup.fragment.includes(MARKER))).toBe(true);
        for (const findings of runs) expect(clonesOf(findings).length).toBeGreaterThanOrEqual(1);
        expectNoValue(runs);
      });

      // GitLab #2455 (issue note of 2026-12-02): a skipped .cs file holds the value as a C# raw string over several lines, and
      // two ordinary .cs copies spell it as an ordinary string. MEASURED by !409's round-5 review (fx5 F2): it printed.
      it("hides the values two ordinary .cs copies share when a skipped .cs file holds them as a C# raw string", () => {
        const raw = `"""\n        ${plainValue}\n        """`;
        const { report, runs } = bothOrders([["config/Secrets.cs", csSkipped(raw)], ["a.cs", langBlock("cs", `"${plainValue}"`, "a")], ["b.cs", langBlock("cs", `"${plainValue}"`, "b")]]);
        expect(report.duplicates.some((dup) => dup.fragment.includes("Qm7vRt9xK"))).toBe(true);
        expect(report.duplicates.some((dup) => names(dup).includes("config/Secrets.cs"))).toBe(false);
        for (const findings of runs) {
          expect(clonesOf(findings).length).toBeGreaterThanOrEqual(1);
          for (const clone of clonesOf(findings)) expect(clone.evidence).not.toContain("Qm7vRt9xK");
        }
      });
    });

    // GitLab #2455: a credential-named file that only the target's .gitignore or .git/info/exclude keeps from jscpd is read
    // for its values like one jscpd skipped for its size. MEASURED at origin/main cbb790b94 through runJscpd: a gitignored
    // secrets.json, or a config/secrets.json in .git/info/exclude, whose values two compared .ts files copy printed them.
    describe("a credential-named file that only the target's own ignore rules keep from jscpd (#2455)", () => {
      const keysOf = (tag: string): string => Array.from({ length: 12 }, (_, i) => `export const k${i} = "${MARKER}${tag}${i}";`).join("\n");
      const jsonOf = (tag: string): string => `{${Array.from({ length: 12 }, (_, i) => `"k${i}": "${MARKER}${tag}${i}"`).join(", ")}}`;
      const pair = (tag: string): Array<[string, string]> => [[`lib/a${tag}.ts`, `// one ${tag}\nexport const lead = 1;\n${keysOf(tag)}`], [`lib/b${tag}.ts`, `// two ${tag}\n${keysOf(tag)}`]];
      const FROM_FILE = "a file of this target whose path names a credential, and that jscpd did not compare, holds a string, number or comment of this copy";
      const CRED_ROW = "M4-CRED-00";
      const SHORT_LIMIT = `strings and numbers of at least ${IGNORED_VALUE_LENGTH} characters, and shorter ones under a credential name (a variable, key or function whose name names a credential, written in the file's code or JSON keys rather than in a comment), count as values: a shorter value under no such name, a comment or any other text copied from`;
      /**
       * Real jscpd over the files, after `setup` (links, modes) and with `options` for runJscpd; the report (after `edit`) and
       * its findings with the clones in both orders, built while the target is on disk. `cleanup` runs before the removal.
       */
      const scanWith = (files: Array<[string, string]>, setup?: (target: string) => void, options: Partial<Parameters<typeof runJscpd>[1]> = {},
        more: { cleanup?: (target: string) => void; edit?: (report: JscpdReport) => JscpdReport } = {}) => {
        const target = mkdtempSync(join(tmpdir(), "harvey-m4-2455-"));
        try {
          for (const [path, text] of files) {
            mkdirSync(dirname(join(target, path)), { recursive: true });
            writeFileSync(join(target, path), `${text}\n`);
          }
          setup?.(target);
          const report = (more.edit ?? ((r) => r))(runJscpd(target, { timeoutMs: 60_000, sourceFileCount: () => files.length, ...options }));
          return { report, runs: [jscpdToFindings(report, cloneSourceIn(target)), jscpdToFindings({ ...report, duplicates: [...report.duplicates].reverse() }, cloneSourceIn(target))] };
        } finally {
          more.cleanup?.(target);
          rmSync(target, { recursive: true, force: true });
        }
      };
      const evidenceOf = (runs: Array<ReturnType<typeof jscpdToFindings>>): string[][] => runs.map((findings) => clonesOf(findings).map((finding) => finding.evidence));
      const credRow = (findings: ReturnType<typeof jscpdToFindings>) => findings.find((finding) => finding.id === CRED_ROW);

      it.each<[string, Array<[string, string]>]>([
        ["a .gitignore entry", [[".gitignore", "secrets.json"], ["secrets.json", jsonOf("")]]],
        ["a .git/info/exclude entry", [[".git/info/exclude", "config/secrets.json"], ["config/secrets.json", jsonOf("")]]],
        ["a gitignored folder of .ts files", [[".gitignore", "local/"], ["local/config/credentials.ts", keysOf("")]]],
      ])("hides the values two compared .ts files copy from a credential-named file left out by %s", (_what, ignored) => {
        const { report, runs } = scanWith([...ignored, ...pair("")]);
        expect(report.credentialFilesIgnoredByTarget?.files).toEqual([ignored[1]![0]]);
        for (const findings of runs) {
          expect(clonesOf(findings).length).toBe(1);
          for (const clone of clonesOf(findings)) expect(clone.evidence).toContain(FROM_FILE);
          expect(credRow(findings)?.evidence).toContain(`${SHORT_LIMIT}`);
        }
        expectNoValue(runs);
        // Without the ignored file the same two files print, so the hiding is that file's doing.
        expect(evidenceOf(scanWith(pair("")).runs).flat().some((evidence) => evidence.includes(`${MARKER}0`))).toBe(true);
      });

      // GitLab #3046: the row states a limit of what the previews print when the check read every file it needed, and leaves the
      // clones alone. GitLab #3176 (operator ruling 2026-12-19): when it could not read some, the row is a core step that did not
      // run and M4 reads Partial, the clones still delivered. Both situations in one test, in both orders.
      it("declares M4-CRED-00 a method limit when a file left out was read, and a core step not run when the listing did not complete", () => {
        const read = scanWith([[".gitignore", "secrets.json"], ["secrets.json", jsonOf("")], ...pair("")]);
        const unlisted = scanWith(pair(""), undefined, {}, { edit: (r) => ({ ...r, credentialFilesUnlisted: true }) });
        for (const [{ runs }, expected] of [[read, "method-limit"], [unlisted, "core-not-run"], [read, "method-limit"]] as const) {
          for (const findings of runs) {
            expect(credRow(findings)?.coverageClass).toBe(expected);
            expect(clonesOf(findings).length).toBe(1);
          }
        }
        expect(credRow(unlisted.runs[0]!)?.title).toBe("Clone previews: values withheld because the credential check on clone previews could not read the full list of the files it reads");
        expect(credRow(unlisted.runs[0]!)?.impact).toContain("The duplication percentage and the clone findings themselves are unaffected.");
        // Beside per-app M4 rows, tagged as the per-app runner tags it, the row lands on the app's row, which alone reads partial.
        const meta = { client: "C", subtitle: "s", date: "2026-12-17", commit: "x", auditor: "a", confidential: true, overallHealth: 7, tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none" };
        const rows = AUDIT_MODULES.flatMap((module) => (module === "M4" ? ["apps/web", "apps/api"] : [undefined]).map((instance) => ({ module, status: "ran" as const, detail: "d", ...(instance ? { instance } : {}) })));
        const tagged = { ...credRow(unlisted.runs[0]!)!, id: "M4-CRED-00@apps/web" };
        const doc = assembleEngagementDocument(rows, { connected: false, dynamic: false, llm: false }, [tagged], meta);
        expect(doc.coverage!.filter((r) => r.module === "M4").map((r) => r.status)).toEqual(["partial", "ran"]);
        const methodNote = { ...credRow(read.runs[0]!)!, id: "M4-CRED-00@apps/web" };
        expect(assembleEngagementDocument(rows, { connected: false, dynamic: false, llm: false }, [methodNote], meta).coverage!.filter((r) => r.module === "M4").map((r) => r.status)).toEqual(["ran", "ran"]);
      });

      // Several units in one run: two gitignored files and one skipped for its size, each holding the values of its own clone,
      // with the files' names in both orders and the report's clones in both orders.
      it.each([["aa", "zz"], ["zz", "aa"]])("hides each clone's values when two gitignored files and a skipped one share the run (%s/, %s/)", (first, second) => {
        const files: Array<[string, string]> = [
          [".gitignore", `${first}/\n${second}/secrets.json`],
          [`${first}/credentials.ts`, keysOf("A")],
          [`${second}/secrets.json`, jsonOf("B")],
          ["mid/tokens.ts", `${keysOf("C")}\n${Array.from({ length: 1200 }, (_, i) => `export const z${i} = ${i};`).join("\n")}`],
          ...pair("A"), ...pair("B"), ...pair("C"),
        ];
        const { report, runs } = scanWith(files);
        expect(report.credentialFilesIgnoredByTarget?.files).toEqual([`${first}/credentials.ts`, `${second}/secrets.json`].sort());
        for (const findings of runs) {
          expect(clonesOf(findings).length).toBe(3);
          for (const clone of clonesOf(findings)) expect(clone.evidence).toContain(FROM_FILE);
        }
        expectNoValue(runs);
      });

      // A short value of a gitignored file is not taken as a credential: AoP's gitignored copy of a compared file holds `0`.
      it("keeps the quote when a gitignored credential-named file shares only values under 8 characters with the clone", () => {
        const short = Array.from({ length: 12 }, (_, i) => `export const k${i} = "v${i}";`).join("\n");
        const files: Array<[string, string]> = [["lib/a.ts", `// one\nexport const lead = 1;\n${short}`], ["lib/b.ts", `// two\n${short}`]];
        const without = evidenceOf(scanWith(files).runs);
        expect(without.flat().some((evidence) => evidence.includes('"v0"'))).toBe(true);
        expect(evidenceOf(scanWith([[".gitignore", "_vendor/"], ["_vendor/secrets.ts", `${short}\n// 0`], ...files]).runs)).toEqual(without);
      });

      // 426-R1-1: a value under the length a gitignored file's values must have prints, as on main, and the report says so
      // in every document; at that length it is hidden. Without the sentence the 7-character report claimed it was hidden.
      it.each<[string, number, boolean]>([["7", 7, true], ["8", 8, false]])("says in every document that a %s-character value of a gitignored credential file prints when it does", (_what, length, prints) => {
        const values = Array.from({ length: 12 }, (_, i) => `Q${String(i).padStart(2, "0")}${"z".repeat(length - 3)}`);
        const keys = values.map((value, i) => `export const k${i} = "${value}";`).join("\n");
        const files: Array<[string, string]> = [
          [".gitignore", "local/"], ["local/secrets.json", JSON.stringify(Object.fromEntries(values.map((value, i) => [`k${i}`, value])))],
          ["lib/a.ts", `// one\nexport const lead = 1;\n${keys}`], ["lib/b.ts", `// two\n${keys}`],
        ];
        const { report, runs } = scanWith(files);
        expect(report.credentialFilesIgnoredByTarget?.files).toEqual(["local/secrets.json"]);
        for (const findings of runs) {
          expect(clonesOf(findings).length).toBe(1);
          expect(clonesOf(findings).some((clone) => clone.evidence.includes(values[0]!))).toBe(prints);
          expect(credRow(findings)?.evidence).toContain(`One credential-named file that only the project's .gitignore or .git/info/exclude leaves out was read for its values ("local/secrets.json")`);
          for (const document of documentsOf(findings)) expect(document).toContain(SHORT_LIMIT);
        }
      });

      // GitLab #2493: a short value that a credential name in the gitignored file's code or JSON keys owns is a value. Each row
      // printed on main e71c35a04 (the 7-character values of the row above, under a name that names a credential).
      const SEVEN = Array.from({ length: 12 }, (_, i) => `Q${String(i).padStart(2, "0")}zzzz`);
      const sevenCopied = SEVEN.map((value, i) => `export const k${i} = "${value}";`).join("\n");
      it.each<[string, string, string]>([
        ["its own JSON key", "local/secrets.json", JSON.stringify(Object.fromEntries(SEVEN.map((value, i) => [`apiToken${i}`, value])))],
        ["a JSON key around it", "local/secrets.json", JSON.stringify({ passwords: Object.fromEntries(SEVEN.map((value, i) => [`k${i}`, value])) })],
        ["a declaration in a .ts file", "local/secrets.ts", SEVEN.map((value, i) => `export const password${i} = "${value}";`).join("\n")],
      ])("hides a 7-character value of a gitignored credential-named file when %s names a credential", (_what, path, text) => {
        const { report, runs } = scanWith([[".gitignore", "local/"], [path, text], ["lib/a.ts", `// one\nexport const lead = 1;\n${sevenCopied}`], ["lib/b.ts", `// two\n${sevenCopied}`]]);
        expect(report.credentialFilesIgnoredByTarget?.files).toEqual([path]);
        for (const findings of runs) {
          expect(clonesOf(findings).length).toBe(1);
          for (const clone of clonesOf(findings)) expect(clone.evidence).toContain(FROM_FILE);
          for (const document of documentsOf(findings)) for (const value of SEVEN) expect(document).not.toContain(value);
        }
      });

      // AoP's shape: the gitignored file is a copy of a compared one, and `secret` is named only in the comment above a function
      // whose body holds `0` and `''`. A name in a comment owns nothing, so the clones that hold those literals keep their quotes.
      it("keeps the quote when a short literal of a gitignored copy is under a credential name only in a comment", () => {
        const helper = `/** Compares two secret strings in constant time. */\nexport function timingSafeEqual(a: string, b: string): boolean {\n  let diff = 0;\n  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);\n  return diff === 0 && a !== '';\n}`;
        const body = Array.from({ length: 12 }, (_, i) => `export const k${i} = pick(0, '', "v${i}");`).join("\n");
        const files: Array<[string, string]> = [["packages/shared/secrets.ts", helper], ["lib/a.ts", `// one\nexport const lead = 1;\n${body}`], ["lib/b.ts", `// two\n${body}`]];
        const without = evidenceOf(scanWith(files).runs);
        expect(without.flat().some((evidence) => evidence.includes("pick(0, '', \"v0\")"))).toBe(true);
        const { report, runs } = scanWith([[".gitignore", "_vendor/"], ["_vendor/shared/secrets.ts", helper], ...files]);
        expect(report.credentialFilesIgnoredByTarget?.files).toEqual(["_vendor/shared/secrets.ts"]);
        expect(evidenceOf(runs)).toEqual(without);
      });

      // GitLab #2488: a dotenv-style JSON file counts as credential-named for this reading. Each row printed on main e71c35a04.
      it.each<[string, Array<[string, string]>, "ignored" | "skipped"]>([
        ["a gitignored .env.json", [[".gitignore", ".env.json"], [".env.json", jsonOf("")]], "ignored"],
        ["a gitignored .env.local.json", [[".gitignore", ".env.local.json"], [".env.local.json", jsonOf("")]], "ignored"],
        ["a gitignored config/.env.production.json", [[".gitignore", "config/*.json"], ["config/.env.production.json", jsonOf("")]], "ignored"],
        ["a .env.json over jscpd's 1,000-line limit", [[".env.json", `{${Array.from({ length: 12 }, (_, i) => `\n"k${i}": "${MARKER}${i}"`).join(",")},${Array.from({ length: 1100 }, (_, i) => `\n"z${i}": ${i}`).join(",")}\n}`]], "skipped"],
      ])("hides the values two compared .ts files copy from %s", (_what, held, how) => {
        const { report, runs } = scanWith([...held, ...pair("")]);
        const name = held[held.length - 1]![0];
        if (how === "ignored") expect(report.credentialFilesIgnoredByTarget?.files).toEqual([name]);
        else expect(report.credentialFilesInTarget).toEqual([name]);
        for (const findings of runs) {
          expect(clonesOf(findings).length).toBe(1);
          for (const clone of clonesOf(findings)) expect(clone.evidence).toContain(FROM_FILE);
        }
        expectNoValue(runs);
      });

      // GitLab #2498: a credential-named file in a format M4 did not read (YAML, JSON5, a dotenv file) was listed, skipped, and
      // named in no report row, so the values two compared files copy from it printed. Each row printed on main 6a4060816.
      const yamlOf = (tag: string): string => `production:\n${Array.from({ length: 12 }, (_, i) => `  k${i}: ${MARKER}${tag}${i}`).join("\n")}`;
      const json5Of = (tag: string): string => `// keys\n{\n${Array.from({ length: 12 }, (_, i) => `  k${i}: '${MARKER}${tag}${i}',`).join("\n")}\n}`;
      const jsoncOf = (tag: string): string => `// keys\n{\n${Array.from({ length: 12 }, (_, i) => `  "k${i}": "${MARKER}${tag}${i}",`).join("\n")}\n}`;
      const dotenvOf = (tag: string): string => `# local\n${Array.from({ length: 12 }, (_, i) => `K${i}=${i % 2 === 0 ? `"${MARKER}${tag}${i}"` : `${MARKER}${tag}${i}`}`).join("\n")}`;
      const longYaml = `${yamlOf("")}\n${Array.from({ length: 1100 }, (_, i) => `z${i}: ${i}`).join("\n")}`;
      // The sentence up to the file's name, which a document writes with its quote marks escaped, and the sentence with it.
      const readLead = (how: "ignored" | "skipped"): string => how === "ignored"
        ? "One credential-named file that only the project's .gitignore or .git/info/exclude leaves out was read for its values ("
        : "One credential-named file that the duplication engine left out for its size or line limits was read for its values (";
      const readSaid = (name: string, how: "ignored" | "skipped"): string => `${readLead(how)}${JSON.stringify(name)})`;
      it.each<[string, Array<[string, string]>, "ignored" | "skipped"]>([
        ["a gitignored secrets.yml", [[".gitignore", "local/"], ["local/secrets.yml", yamlOf("")]], "ignored"],
        ["a gitignored config/credentials.yaml in .git/info/exclude", [[".git/info/exclude", "config/credentials.yaml"], ["config/credentials.yaml", yamlOf("")]], "ignored"],
        ["a gitignored secrets.json5", [[".gitignore", "local/"], ["local/secrets.json5", json5Of("")]], "ignored"],
        // 453-R5-2: jscpd has no format for JSONC, so at 68bf78d11 the file was never listed and its values printed.
        ["a gitignored secrets.jsonc", [[".gitignore", "local/"], ["local/secrets.jsonc", jsoncOf("")]], "ignored"],
        ["a gitignored .env", [[".gitignore", ".env"], [".env", dotenvOf("")]], "ignored"],
        ["a gitignored config/production.env", [[".gitignore", "*.env"], ["config/production.env", dotenvOf("")]], "ignored"],
        ["a secrets.yml over jscpd's 1,000-line limit", [["secrets.yml", longYaml]], "skipped"],
      ])("hides the values two compared .ts files copy from %s, and says in every document that it was read", (_what, held, how) => {
        // 453-R4-1, 453-R6-1: git confirms a gitignored dotenv or JSONC file only in a checkout; without one it is named apart.
        const { report, runs } = scanWith([...held, ...pair("")], /\.env$|\.jsonc$/.test(held[held.length - 1]![0]) ? (target) => { execFileSync("git", ["init", "-q", target]); } : undefined);
        const name = held[held.length - 1]![0];
        if (how === "ignored") expect(report.credentialFilesIgnoredByTarget?.files).toEqual([name]);
        else expect(report.credentialFilesInTarget).toEqual([name]);
        for (const findings of runs) {
          expect(clonesOf(findings).length).toBe(1);
          for (const clone of clonesOf(findings)) expect(clone.evidence).toContain(FROM_FILE);
          expect(credRow(findings)?.evidence).toContain(readSaid(name, how));
          for (const document of documentsOf(findings)) expect(document).toContain(readLead(how));
        }
        expectNoValue(runs);
      });

      // 453-S1-1: a dotenv-shaped name that jscpd reads as source (`secrets/.env.ts`) is a credential-named source file, as on
      // main. At 9100db1cc the skipped one was dropped from the list and the gitignored one parsed as dotenv: both printed.
      const bulk = Array.from({ length: 1100 }, (_, i) => `export const z${i} = ${i};`).join("\n");
      it.each<[string, "skipped" | "ignored"]>([["aa", "skipped"], ["zz", "skipped"], ["aa", "ignored"], ["zz", "ignored"]])(
        "hides the values two compared .ts files copy from %s/secrets/.env.ts when it is %s, as on main", (dir, how) => {
          const name = `${dir}/secrets/.env.ts`;
          const held: Array<[string, string]> = how === "skipped" ? [[name, `${keysOf("")}\n${bulk}`]] : [[".gitignore", name], [name, keysOf("")]];
          const { report, runs } = scanWith([...held, ...pair("")]);
          if (how === "skipped") expect(report.credentialFilesInTarget).toEqual([name]);
          else expect(report.credentialFilesIgnoredByTarget?.files).toEqual([name]);
          for (const findings of runs) {
            expect(clonesOf(findings).length).toBe(1);
            for (const clone of clonesOf(findings)) expect(clone.evidence).toContain(FROM_FILE);
            expect(credRow(findings)?.evidence).toContain(`was read for its values (${JSON.stringify(name)})`);
          }
          expectNoValue(runs);
        });

      // The controls: a dotenv-shaped source file whose path names no credential is no credential-named file on main either.
      it.each<[string, Array<[string, string]>]>([
        ["skipped src/.env.ts", [["src/.env.ts", `${keysOf("")}\n${bulk}`]]],
        ["gitignored src/.env.ts", [[".gitignore", "src/.env.ts"], ["src/.env.ts", keysOf("")]]],
      ])("lists no %s and prints the values as main does", (_what, held) => {
        const { report, runs } = scanWith([...held, ...pair("")]);
        expect(report.credentialFilesInTarget).toEqual([]);
        expect(report.credentialFilesIgnoredByTarget?.files ?? []).toEqual([]);
        for (const findings of runs) expect(clonesOf(findings).some((clone) => clone.evidence.includes(`${MARKER}0`))).toBe(true);
      });

      // 453-R2-1, 453-R3-1, 453-S3-2: a plain dotenv file is read as a gitignored secret file exactly when git, asked in the
      // checkout, leaves it out as an ignored untracked file; each row also takes git's own verdict (`git status --ignored`).
      // At 91c4be901 a converted-glob rule decided instead: it read files git keeps (a nested .gitignore's negation, a
      // .gitignore negation over an exclude line, a tracked file: carbon's shape) and skipped files git ignores (an excluded
      // parent folder, a negation ending in `/`, an anchored negation, an exclude negation that .gitignore overrides).
      const gitIgnoredDotenv = (target: string): string[] =>
        execFileSync("git", ["-C", target, "status", "--porcelain", "--ignored", "--untracked-files=all", "-z"], { encoding: "utf8" })
          .split("\0").filter((entry) => entry.startsWith("!! ")).map((entry) => entry.slice(3)).filter((path) => /(^|\/)\.env/.test(path)).sort();
      it.each<[string, Array<[string, string]>, { exclude?: string; tracked?: string[] }, string[]]>([
        ["a .env* rule", [[".gitignore", ".env*"], [".env.production", dotenvOf("")]], {}, [".env.production"]],
        ["a .gitignore negation of the template", [[".gitignore", ".env*\n!.env.example"], [".env", dotenvOf("")], [".env.example", dotenvOf("")]], {}, [".env"]],
        ["a negation ignored again by a later line", [[".gitignore", ".env*\n!.env.example\n.env.example"], [".env", dotenvOf("")], [".env.example", dotenvOf("")]], {}, [".env", ".env.example"]],
        ["a negation under an excluded parent folder", [[".gitignore", "config/\n!config/.env.production"], ["config/.env.production", dotenvOf("")]], {}, ["config/.env.production"]],
        ["an excluded parent folder alone", [[".gitignore", "config/"], ["config/.env.production", dotenvOf("")]], {}, ["config/.env.production"]],
        ["a negation ending in /", [[".gitignore", ".env*\n!.env.production/"], [".env.production", dotenvOf("")]], {}, [".env.production"]],
        ["an anchored negation", [[".gitignore", ".env*\n!config/.env"], ["config/.env", dotenvOf("")], ["packages/x/config/.env", dotenvOf("")]], {}, ["packages/x/config/.env"]],
        ["a .env* rule over a nested file", [[".gitignore", ".env*"], ["packages/x/config/.env", dotenvOf("")]], {}, ["packages/x/config/.env"]],
        ["an exclude negation that .gitignore overrides", [[".gitignore", ".env*"], [".env.production", dotenvOf("")]], { exclude: "!.env.production" }, [".env.production"]],
        ["a nested .gitignore negation", [[".gitignore", ".env*"], ["sub/.gitignore", "!.env.example"], ["sub/.env", dotenvOf("")], ["sub/.env.example", dotenvOf("")]], {}, ["sub/.env"]],
        ["a .gitignore negation over an exclude rule", [[".gitignore", "!.env.example"], [".env", dotenvOf("")], [".env.example", dotenvOf("")]], { exclude: ".env*" }, [".env"]],
        ["carbon's shape, a nested !.env over a tracked file", [[".gitignore", ".env"], [".env", dotenvOf("")], ["sub/.gitignore", "!.env"], ["sub/.env", dotenvOf("")]], { tracked: ["sub/.env"] }, [".env"]],
      ])("reads exactly the dotenv files git leaves out under %s", (_what, files, how, ignoredByGit) => {
        const dotenv = files.map(([path]) => path).filter((path) => /(^|\/)\.env/.test(path)).sort();
        let verdict: string[] = [];
        const { report, runs } = scanWith([...files, ...pair("")], (target) => {
          execFileSync("git", ["init", "-q", target]);
          if (how.exclude !== undefined) writeFileSync(join(target, ".git", "info", "exclude"), `${how.exclude}\n`);
          if (how.tracked !== undefined) execFileSync("git", ["-C", target, "add", "--", ...how.tracked]);
          verdict = gitIgnoredDotenv(target);
        });
        expect(verdict).toEqual(ignoredByGit);
        expect((report.credentialFilesIgnoredByTarget?.files ?? []).filter((path) => dotenv.includes(path)).sort()).toEqual(verdict);
        expect(report.credentialFilesIgnoredByTarget?.unconfirmed).toBeUndefined();
        for (const findings of runs) {
          for (const name of dotenv) {
            if (verdict.includes(name)) expect(credRow(findings)?.evidence).toContain(JSON.stringify(name));
            else expect(credRow(findings)?.evidence ?? "").not.toContain(JSON.stringify(name));
          }
        }
        expectNoValue(runs);
      });

      // 453-R4-1: with no checkout to ask git in, every listed dotenv file is still read, as at 06b5f9409, but it is named as
      // one git did not confirm, never as a file "that only the project's .gitignore ... leaves out": with `.env*` then
      // `!.env.example` that would be false of the template. At 50afb5d7c the row said it.
      const UNCONFIRMED = "git did not confirm which files it leaves out on this scan";
      it.each<[string, Array<[string, string]>, string[]]>([
        ["a template the root .gitignore takes back", [[".gitignore", ".env*\n!.env.example"], [".env.example", dotenvOf("")]], [".env.example"]],
        ["carbon's shape, a nested !.env", [[".gitignore", ".env"], [".env", dotenvOf("")], ["sub/.gitignore", "!.env"], ["sub/.env", dotenvOf("")]], [".env", "sub/.env"]],
      ])("reads, and names as not confirmed by git, the dotenv files listed under %s when the target is no git checkout", (_what, files, listed) => {
        const { report, runs } = scanWith([...files, ...pair("")]);
        expect(report.credentialFilesIgnoredByTarget?.files).toEqual(listed);
        expect(report.credentialFilesIgnoredByTarget?.unconfirmed).toEqual(listed);
        for (const findings of runs) {
          const evidence = credRow(findings)!.evidence;
          expect(evidence).toContain(UNCONFIRMED);
          expect(evidence).toContain(`read for ${listed.length === 1 ? "its" : "their"} values (${listed.map((name) => JSON.stringify(name)).join(", ")}) as the project's`);
          expect(evidence).not.toContain(`that only the project's .gitignore or .git/info/exclude leaves out ${listed.length === 1 ? "was" : "were"} read for`);
        }
        expectNoValue(runs);
      });

      // 453-R5-1: git answers from the checkout it finds, a parent's included. Under a parent checkout that ignores the folder
      // holding the target, git called every file ignored, and at 68bf78d11 the row said the project's .gitignore leaves out
      // the template the project's own `!.env.example` keeps. Only a scanned folder that is the top of its checkout takes
      // git's answer now. A monorepo sub-folder is not that top either: its files are named as not confirmed by git, which
      // is true there too, as rules above the sub-folder may decide.
      it.each<[string, string | undefined]>([
        ["a parent checkout that ignores the folder holding the target", "work/"],
        ["a monorepo whose sub-folder is the target", undefined],
      ])("names the dotenv files as not confirmed by git under %s", (_what, parentRule) => {
        const parent = mkdtempSync(join(tmpdir(), "harvey-m4-parent-"));
        try {
          execFileSync("git", ["init", "-q", parent]);
          if (parentRule !== undefined) writeFileSync(join(parent, ".gitignore"), `${parentRule}\n`);
          const target = join(parent, "work", "target");
          for (const [path, text] of [[".gitignore", ".env*\n!.env.example"], [".env.example", dotenvOf("")], ...pair("")] as Array<[string, string]>) {
            mkdirSync(dirname(join(target, path)), { recursive: true });
            writeFileSync(join(target, path), `${text}\n`);
          }
          const report = runJscpd(target, { timeoutMs: 60_000, sourceFileCount: () => 3 });
          expect(report.credentialFilesIgnoredByTarget?.files).toEqual([".env.example"]);
          expect(report.credentialFilesIgnoredByTarget?.unconfirmed).toEqual([".env.example"]);
          const runs = [jscpdToFindings(report, cloneSourceIn(target)), jscpdToFindings({ ...report, duplicates: [...report.duplicates].reverse() }, cloneSourceIn(target))];
          for (const findings of runs) {
            const evidence = credRow(findings)!.evidence;
            expect(evidence).toContain(UNCONFIRMED);
            expect(evidence).toContain("the scanned folder is not the top of a git checkout");
            expect(evidence).not.toContain("that only the project's .gitignore or .git/info/exclude leaves out was read for");
          }
          expectNoValue(runs);
        } finally {
          rmSync(parent, { recursive: true, force: true });
        }
      });

      // 453-S4-2: git prints a name in NFC where macOS git precomposes Unicode, and the folder listing gives the spelling on
      // disk (NFD here), so a gitignored `.env.café` was taken for a file git keeps and its values printed at 50afb5d7c. Both
      // sides are compared in NFC now. Where git does not precompose, both sides are NFD and the row holds either way.
      it("reads a gitignored dotenv file whose name git spells in another Unicode form", () => {
        const name = ".env.café";
        let verdict: string[] = [];
        const { report, runs } = scanWith([[".gitignore", ".env*"], [name, dotenvOf("")], ...pair("")], (target) => {
          execFileSync("git", ["init", "-q", target]);
          verdict = gitIgnoredDotenv(target).map((path) => path.normalize("NFC"));
        });
        expect(verdict).toEqual([name.normalize("NFC")]);
        expect((report.credentialFilesIgnoredByTarget?.files ?? []).map((path) => path.normalize("NFC"))).toEqual(verdict);
        expect(report.credentialFilesIgnoredByTarget?.unconfirmed).toBeUndefined();
        expectNoValue(runs);
      });

      // The control: a template git keeps, with nothing else to hide the copy, prints as on main and is named nowhere.
      it("prints the values of a dotenv template git keeps, as main does", () => {
        let verdict: string[] = [];
        const { report, runs } = scanWith([[".gitignore", ".env*\n!.env.example"], [".env.example", dotenvOf("")], ...pair("")], (target) => {
          execFileSync("git", ["init", "-q", target]);
          verdict = gitIgnoredDotenv(target);
        });
        expect(verdict).toEqual([]);
        expect(report.credentialFilesIgnoredByTarget?.files).toEqual([]);
        for (const findings of runs) {
          expect(clonesOf(findings).some((clone) => clone.evidence.includes(`${MARKER}0`))).toBe(true);
          expect(credRow(findings)).toBeUndefined();
        }
      });

      // A value on a dotenv line that is no NAME=value assignment prints, as on main, and M4-CRED-00 says that line was not
      // checked instead of calling the file read for its values.
      // 453-S5-1: a line that is no NAME=value assignment is read by the plain line reading too (round 2 named it as unchecked
      // and its value printed; dotenv 17.4.2 reads `KEY: value` as an assignment).
      it("hides a value on a dotenv line that is no NAME=value assignment", () => {
        const env = `OTHER_SETTING=plainvalue12345\nWAREHOUSE_KEY: ${MARKER}0`;
        const { runs } = scanWith([[".gitignore", "secrets/.env"], ["secrets/.env", env], ...pair("")], (target) => { execFileSync("git", ["init", "-q", target]); });
        for (const findings of runs) expect(credRow(findings)?.evidence).toContain(readSaid("secrets/.env", "ignored"));
        expectNoValue(runs);
      });

      // 453-R6-1: jscpd never compares a JSONC file either, so whether git leaves it out decides template or secret, as for a
      // dotenv file. At de33255e7 a template the project's .gitignore takes back was read and named as left out by it.
      it("reads no JSONC template the project's .gitignore takes back, and names it nowhere", () => {
        let verdict = "";
        const { report, runs } = scanWith([[".gitignore", "local/*\n!local/secrets.example.jsonc"], ["local/secrets.example.jsonc", jsoncOf("")], ...pair("")], (target) => {
          execFileSync("git", ["init", "-q", target]);
          verdict = execFileSync("git", ["-C", target, "status", "--porcelain", "--ignored", "--untracked-files=all"], { encoding: "utf8" });
        });
        expect(verdict).toContain("?? local/secrets.example.jsonc");
        expect(report.credentialFilesIgnoredByTarget?.files).toEqual([]);
        for (const findings of runs) {
          expect(clonesOf(findings).some((clone) => clone.evidence.includes(`${MARKER}0`))).toBe(true);
          expect(credRow(findings)?.evidence ?? "").not.toContain("secrets.example.jsonc");
        }
      });

      // 453-S5-1: forms a format's parser read here without one of the values its own reader gives. At de33255e7 each file
      // was named as read for its values and every value printed in findings JSON, HTML and SARIF.
      const lines12 = (f: (i: number) => string): string => Array.from({ length: 12 }, (_, i) => f(i)).join("\n");
      it.each<[string, string, string]>([
        ["a YAML `|` block", "local/secrets.yml", `prod:\n${lines12((i) => `  k${i}: |\n    ${MARKER}${i}`)}\n`],
        ["a YAML `>` block", "local/secrets.yml", `prod:\n${lines12((i) => `  k${i}: >\n    ${MARKER}${i}`)}\n`],
        ["a YAML !!binary value whose bytes are the value", "local/secrets.yml", `prod:\n${lines12((i) => `  k${i}: !!binary ${Buffer.from(`${MARKER}${i}`).toString("base64")}`)}\n`],
        ["a dotenv file with lone-CR line ends", ".env", `${lines12((i) => `K${i}=${MARKER}${i}`).replace(/\n/g, "\r")}\r`],
        ["a dotenv value followed by #note", ".env", `${lines12((i) => `K${i}=${MARKER}${i}#note`)}\n`],
      ])("hides the values of %s and names the file as read", (_what, name, text) => {
        const ignore = name === ".env" ? ".env" : "local/";
        const { runs } = scanWith([[".gitignore", ignore], [name, text], ...pair("")], (target) => { execFileSync("git", ["init", "-q", target]); });
        for (const findings of runs) expect(credRow(findings)?.evidence).toContain(readSaid(name, "ignored"));
        expectNoValue(runs);
      });

      // 453-S5-1 (b): a YAML file jscpd left out for its line limit, holding `|` blocks. At de33255e7 its values printed and
      // M4-CRED-00 said "Nothing to do for the clone previews"; that sentence is gone, whatever was read.
      it("hides the values of a skipped YAML file with `|` blocks and gives no all-clear", () => {
        const text = `prod:\n${lines12((i) => `  k${i}: |\n    ${MARKER}${i}`)}\n${Array.from({ length: 1100 }, (_, i) => `z${i}: ${i}`).join("\n")}\n`;
        const { runs } = scanWith([["secrets.yml", text], ...pair("")]);
        for (const findings of runs) {
          expect(credRow(findings)?.evidence).toContain(readSaid("secrets.yml", "skipped"));
          expect(JSON.stringify(credRow(findings))).not.toContain("Nothing to do");
        }
        expectNoValue(runs);
      });

      // 453-S5-2: yaml's uniqueKeys check is quadratic in keys (80,000 keys took 27 s through runJscpd at de33255e7). With it
      // off a key that comes twice is no parse error: both values are read. Past YAML_READ_LIMIT a file is not read at all.
      it("reads both values of a YAML key that comes twice", () => {
        const text = `${lines12((i) => `k${i}: ${MARKER}${i}`)}\n${lines12((i) => `k${i}: other${MARKER}${i}`)}\n`;
        const { runs } = scanWith([[".gitignore", "local/"], ["local/secrets.yml", text], ...pair(""), ["lib/c.ts", `// three\n${keysOf("").replaceAll(MARKER, `other${MARKER}`)}`], ["lib/d.ts", `// four\nexport const lead = 2;\n${keysOf("").replaceAll(MARKER, `other${MARKER}`)}`]]);
        for (const findings of runs) {
          expect(credRow(findings)?.evidence).toContain(readSaid("local/secrets.yml", "ignored"));
          expect(credRow(findings)?.evidence).not.toContain("could not be parsed");
        }
        expectNoValue(runs);
      });
      it("names a YAML file over the read limit as not read, and hides every literal", () => {
        const text = `${lines12((i) => `k${i}: ${MARKER}${i}`)}\n${Array.from({ length: 50_000 }, (_, i) => `z${i}: v${i}`).join("\n")}\n`;
        const { runs } = scanWith([[".gitignore", "local/"], ["local/secrets.yml", text], ...pair("")]);
        for (const findings of runs) expect(credRow(findings)?.evidence).toContain(`("local/secrets.yml": over the size this report reads)`);
        expectNoValue(runs);
      });

      // A dotenv file the target does not ignore is a template jscpd never compares (`.env.example`): not read, as on main.
      it("leaves the quote as written when only a .env.example the target does not ignore holds the values", () => {
        const { report, runs } = scanWith([[".gitignore", ".env"], [".env.example", dotenvOf("")], ...pair("")]);
        expect(report.credentialFilesIgnoredByTarget?.files).toEqual([]);
        expect(report.credentialFilesInTarget).toEqual([]);
        for (const findings of runs) {
          expect(clonesOf(findings).some((clone) => clone.evidence.includes(`${MARKER}0`))).toBe(true);
          expect(credRow(findings)).toBeUndefined();
        }
      });

      // Several units in one run: a gitignored YAML file, a gitignored .env and a skipped YAML file, each holding the values of
      // its own clone, with the files' folders in both orders and the report's clones in both orders.
      it.each([["aa", "zz"], ["zz", "aa"]])("hides each clone's values when a gitignored YAML file, a gitignored .env and a skipped YAML file share the run (%s/, %s/)", (first, second) => {
        const files: Array<[string, string]> = [
          [".gitignore", `${first}/\n${second}/.env`],
          [`${first}/secrets.yml`, yamlOf("A")],
          [`${second}/.env`, dotenvOf("B")],
          ["mid/credentials.yml", `${yamlOf("C")}\n${Array.from({ length: 1100 }, (_, i) => `z${i}: ${i}`).join("\n")}`],
          ...pair("A"), ...pair("B"), ...pair("C"),
        ];
        const { report, runs } = scanWith(files, (target) => { execFileSync("git", ["init", "-q", target]); });
        expect(report.credentialFilesIgnoredByTarget?.files).toEqual([`${first}/secrets.yml`, `${second}/.env`].sort());
        expect(report.credentialFilesInTarget).toEqual(["mid/credentials.yml"]);
        for (const findings of runs) {
          expect(clonesOf(findings).length).toBe(3);
          for (const clone of clonesOf(findings)) expect(clone.evidence).toContain(FROM_FILE);
          expect(credRow(findings)?.evidence).toContain(`2 credential-named files that only the project's .gitignore or .git/info/exclude leaves out were read for their values (${[`${first}/secrets.yml`, `${second}/.env`].sort().map((name) => JSON.stringify(name)).join(", ")})`);
          expect(credRow(findings)?.evidence).toContain(readSaid("mid/credentials.yml", "skipped"));
        }
        expectNoValue(runs);
      });

      // A YAML value under a credential key is a value at any length, as a JSON one is (GitLab #2493).
      it("hides a 7-character value of a gitignored YAML file when its key names a credential", () => {
        const yaml = `production:\n${SEVEN.map((value, i) => `  apiToken${i}: "${value}"`).join("\n")}`;
        const { runs } = scanWith([[".gitignore", "local/"], ["local/secrets.yml", yaml], ["lib/a.ts", `// one\nexport const lead = 1;\n${sevenCopied}`], ["lib/b.ts", `// two\n${sevenCopied}`]]);
        for (const findings of runs) for (const document of documentsOf(findings)) for (const value of SEVEN) expect(document).not.toContain(value);
      });

      // GitLab #2615: a secret stored as a mapping KEY of a file over jscpd's 1,000-line limit. On main 993d0b9c each row but the
      // quoted JSON5 one printed it, and M4-CRED-00 said the file was read for its values.
      const twelve = (tag: string, line: (key: string, i: number) => string): string => Array.from({ length: 12 }, (_, i) => line(`${MARKER}${tag}${i}`, i)).join("\n");
      const fill = (line: (i: number) => string): string => Array.from({ length: 1100 }, (_, i) => line(i)).join("\n");
      const KEYED: Record<string, { name: string; text: (tag: string) => string }> = {
        "a JSON file": { name: "secrets.json", text: (tag) => `{ "accounts": {\n${twelve(tag, (key, i) => `"${key}": ${i},`)}\n"last": 0 },\n${fill((i) => `"z${i}": ${i},`)}\n"end": 0 }` },
        "a JSON file with an escape in each key": { name: "secrets.json", text: (tag) => `{\n${twelve(tag, (key) => `"\\u0046${key.slice(1)}": true,`)}\n${fill((i) => `"z${i}": ${i},`)}\n"end": 0 }` },
        "a JSON5 file with quoted keys": { name: "secrets.json5", text: (tag) => `{\n${twelve(tag, (key, i) => `'${key}': ${i},`)}\n${fill((i) => `z${i}: ${i},`)}\n}` },
        "a JSON5 file with keys without quote marks": { name: "secrets.json5", text: (tag) => `{\n${twelve(tag, (key, i) => `${key}: ${i},`)}\n${fill((i) => `z${i}: ${i},`)}\n}` },
        "a YAML file": { name: "secrets.yml", text: (tag) => `accounts:\n${twelve(tag, (key, i) => `  ${key}: ${i}`)}\n${fill((i) => `z${i}: ${i}`)}` },
        "a YAML file with quoted keys": { name: "secrets.yaml", text: (tag) => `accounts:\n${twelve(tag, (key, i) => `  "${key}": ${i}`)}\n${fill((i) => `z${i}: ${i}`)}` },
        "a YAML file with inline maps and explicit keys": { name: "secrets.yml", text: (tag) => `accounts:\n${twelve(tag, (key, i) => i % 2 === 0 ? `  - { ${key}: ${i} }` : `  - ? ${key}\n    : ${i}`)}\n${fill((i) => `z${i}: ${i}`)}` },
      };
      it.each(Object.keys(KEYED))("hides the keys two compared .ts files copy from %s over jscpd's line limit (#2615)", (what) => {
        const { name, text } = KEYED[what]!;
        const copied: Array<[string, string]> = [["lib/a.ts", `// one\nexport const lead = 1;\nexport const owners = {\n${twelve("", (key, i) => `  "${key}": ${i},`)}\n};`], ["lib/b.ts", `// two\nexport const owners = {\n${twelve("", (key, i) => `  "${key}": ${i},`)}\n};`]];
        for (const files of [pair(""), copied]) {
          const { report, runs } = scanWith([[name, text("")], ...files]);
          expect(report.credentialFilesInTarget).toEqual([name]);
          expect(report.duplicates.some((dup) => dup.fragment.includes(MARKER))).toBe(true);
          for (const findings of runs) {
            expect(clonesOf(findings).length).toBe(1);
            expect(clonesOf(findings)[0]!.evidence).toContain(FROM_FILE);
            expect(credRow(findings)?.evidence).toContain(readSaid(name, "skipped"));
          }
          expectNoValue(runs);
        }
      });

      it("hides a number two compared .ts files copy from a JSON and a YAML key (#2615)", () => {
        const numbered = `// n\nexport const pins = {\n${Array.from({ length: 12 }, (_, i) => `  ${7391840 + i}: "row",`).join("\n")}\n};`;
        for (const [name, text] of [
          ["secrets.json", `{\n${Array.from({ length: 12 }, (_, i) => `"${7391840 + i}": true,`).join("\n")}\n${fill((i) => `"z${i}": true,`)}\n"end": true }`],
          ["secrets.yml", `${Array.from({ length: 12 }, (_, i) => `${7391840 + i}: true`).join("\n")}\n${fill((i) => `z${i}: true`)}`],
        ] as const) {
          const { runs } = scanWith([[name, text], ["lib/a.ts", `// one\nexport const lead = 1;\n${numbered}`], ["lib/b.ts", `// two\n${numbered}`]]);
          for (const findings of runs) {
            expect(clonesOf(findings).length).toBe(1);
            for (const document of documentsOf(findings)) expect(document).not.toContain("739184");
          }
        }
      });

      // Three files and a clone of each one's keys in one run, the folders and the report's clones in both orders, beside a clone
      // that copies no key, which stays quoted.
      it.each([["aa", "zz"], ["zz", "aa"]])("hides each clone's keys when a JSON, a JSON5 and a YAML file share the run, and quotes a clone that copies none (%s/, %s/, #2615)", (first, second) => {
        const { report, runs } = scanWith([
          [`${first}/secrets.json`, KEYED["a JSON file"]!.text("A")], [`${second}/secrets.json5`, KEYED["a JSON5 file with keys without quote marks"]!.text("B")],
          ["mid/secrets.yml", KEYED["a YAML file"]!.text("C")], ...pair("A"), ...pair("B"), ...pair("C"),
          ...pair("D").map(([name, text]): [string, string] => [name, text.replaceAll(MARKER, "ORDINARYTEXT")]),
        ]);
        expect([...report.credentialFilesInTarget!].sort()).toEqual([`${first}/secrets.json`, `${second}/secrets.json5`, "mid/secrets.yml"].sort());
        for (const findings of runs) {
          expect(clonesOf(findings).length).toBe(4);
          expect(clonesOf(findings).filter((clone) => clone.evidence.includes(FROM_FILE)).length).toBe(3);
          expect(clonesOf(findings).some((clone) => clone.evidence.includes('"ORDINARYTEXTD0"'))).toBe(true);
        }
        expectNoValue(runs);
      });

      // A gitignored file's keys follow the rule its values do: 8 characters, or shorter under a credential name around them. The
      // key's own name is not such a name: `apiKey` says what its value is.
      it.each<[string, string, string]>([
        ["JSON", "local/secrets.json", `{ "apiKey": null, "passwords": { ${["pw7Q0a", "pw7Q1b", "pw7Q2c"].map((key) => `"${key}": 1`).join(", ")} } }`],
        ["JSON5", "local/secrets.json5", `{ apiKey: null, passwords: { pw7Q0a: 1, pw7Q1b: 1, pw7Q2c: 1 } }`],
        ["YAML", "local/secrets.yml", `apiKey: null\npasswords:\n  pw7Q0a: 1\n  pw7Q1b: 1\n  pw7Q2c: 1`],
      ])("hides a short key under a credential name in a gitignored %s file, and not one that is a credential name (#2615)", (_what, name, text) => {
        const block = (values: string[], tag: string): string => Array.from({ length: 12 }, (_, i) => `export const ${tag}${i} = "${values[i % values.length]}";`).join("\n");
        const both = (values: string[], tag: string): Array<[string, string]> => [[`lib/a${tag}.ts`, `// one\nexport const lead = 1;\n${block(values, tag)}`], [`lib/b${tag}.ts`, `// two\n${block(values, tag)}`]];
        const { runs } = scanWith([[".gitignore", "local/"], [name, text], ...both(["pw7Q0a", "pw7Q1b", "pw7Q2c"], "m"), ...both(["apiKey", "ordinary text"], "n")]);
        for (const findings of runs) {
          expect(clonesOf(findings).length).toBe(2);
          for (const document of documentsOf(findings)) expect(document).not.toContain("pw7Q");
          expect(clonesOf(findings).some((clone) => clone.evidence.includes('n1 = "ordinary text"'))).toBe(true);
        }
      });

      // GitLab #2615: M4-CRED-00 says a skipped file is read for its comments; a YAML comment after a value was not.
      it("hides the comments two compared .py files copy from the ends of a skipped YAML file's lines, and not text after a # in a value (#2615)", () => {
        const yaml = `${twelve("", (key, i) => i % 2 === 0 ? `k${i}: "a # b" # ${key}` : `k${i}: | # ${key}\n  # inblock${i}`)}\n${fill((i) => `z${i}: ${i}`)}`;
        const py = twelve("", (key, i) => `m${i} = load(${i + 5000})  # ${key}`);
        const block = Array.from({ length: 12 }, (_, i) => `n${i} = send(${i + 7000})  # b" # other${i}`).join("\n");
        const { runs } = scanWith([["secrets.yml", yaml], ["lib/a.py", `# one\nlead = 1\n${py}`], ["lib/b.py", `# two\n${py}`], ["lib/c.py", `# three\nlead = 1\n${block}`], ["lib/d.py", `# four\n${block}`]]);
        for (const findings of runs) {
          expect(clonesOf(findings).length).toBe(2);
          expect(clonesOf(findings).some((clone) => clone.evidence.includes("other0"))).toBe(true);
        }
        expectNoValue(runs);
      });

      // GitLab #3601: a value inside a longer string, number or comment of the copies. Whole literals were compared, so each of these
      // printed on main 7d24f7ca, whichever way the file was left out.
      const EMBEDDED: Record<string, (value: string, i: number) => string> = {
        "the middle of a path": (value, i) => `export const m${i} = "/files/${value}/part${i}";`,
        "a host name": (value, i) => `export const m${i} = 'node${i}.${value}.internal';`,
        "the start of a string": (value, i) => `export const m${i} = "${value}-${i}-suffix";`,
        "the end of a string, in capitals": (value, i) => `export const m${i} = "prefix ${i} ${value.toUpperCase()}";`,
        "a piece of a template": (value, i) => `export const m${i} = \`/a/\${base}/${value}/\${end}/${i}\`;`,
        "a string with an escape in the value": (value, i) => `export const m${i} = "/files/\\x${value.charCodeAt(0).toString(16)}${value.slice(1)}/${i}";`,
        "a comment": (value, i) => `export const m${i} = call(k${i}); // was ${value} before`,
        "a quoted property name": (value, i) => `export const m${i} = { "x-${value}-y": k${i} };`,
      };
      const twoOf = (tag: string, line: (value: string, i: number) => string, value = (i: number): string => `${MARKER}${tag}${i}`): Array<[string, string]> => {
        const text = Array.from({ length: 12 }, (_, i) => line(value(i), i)).join("\n");
        return [[`lib/a${tag}.ts`, `// one ${tag}\nexport const lead = 1;\n${text}`], [`lib/b${tag}.ts`, `// two ${tag}\n${text}`]];
      };
      const longJson = (tag: string): string => `{\n${twelve(tag, (value, i) => `"k${i}": "${value}",`)}\n${fill((i) => `"z${i}": ${i},`)}\n"end": 0 }`;
      it.each(Object.keys(EMBEDDED))("hides a value two compared .ts files hold in %s (#3601)", (where) => {
        const copies = twoOf("", EMBEDDED[where]!);
        // Without the file the copies print, so what hides them below is the file.
        expect(evidenceOf(scanWith(copies).runs).flat().every((evidence) => /FAKEMARKERpw0x7Q9z|x46AKEMARKER/i.test(evidence))).toBe(true);
        for (const held of [
          [["secrets.json", longJson("")]], [["secrets.json", KEYED["a JSON file"]!.text("")]], [["secrets.yml", longYaml]],
          [["config/secrets.ts", `${keysOf("")}\n${fill((i) => `export const z${i} = ${i};`)}`]],
          [[".gitignore", "local/"], ["local/secrets.json", jsonOf("")]], [[".gitignore", "local/"], ["local/.env", dotenvOf("")]],
        ] as Array<Array<[string, string]>>) {
          const { runs } = scanWith([...held, ...copies]);
          for (const findings of runs) {
            expect(clonesOf(findings).length).toBe(1);
            expect(clonesOf(findings)[0]!.evidence).toContain(`${FROM_FILE}, or a value that is inside one`);
            for (const document of documentsOf(findings)) expect(document).not.toMatch(/FAKEMARKERpw0x7Q9z|x46AKEMARKER/i);
          }
        }
      });

      // The length rule a gitignored file's values have, for a value inside a longer literal of either kind of file: 8
      // characters, or shorter under a credential name. A skipped file's shorter literals still hide a copy of the whole literal.
      it.each<[string, string, string, boolean]>([
        ["7 characters under an ordinary name", "k", "Qw7zzz", false],
        ["8 characters under an ordinary name", "k", "Qw7zzzz", true],
        ["7 characters under a credential name", "apiToken", "Qw7zzz", true],
      ])("hides a value of %s inside a longer string, or prints it and says so (#3601)", (_what, key, stem, hides) => {
        const value = (i: number): string => `${stem}${"abcdefghijkl"[i]}`;
        const json = Array.from({ length: 12 }, (_, i) => `"${key}${i}": "${value(i)}",`).join("\n");
        for (const [how, held] of [
          ["skipped", [["secrets.json", `{\n${json}\n${fill((i) => `"z${i}": ${i},`)}\n"end": 0 }`]]],
          ["ignored", [[".gitignore", "local/"], ["local/secrets.json", `{\n${json}\n"end": 0 }`]]],
        ] as Array<["skipped" | "ignored", Array<[string, string]>]>) {
          const { runs } = scanWith([...held, ...twoOf("", (one, i) => `export const m${i} = "/files/${one}/part";`, value)]);
          for (const findings of runs) {
            expect(clonesOf(findings).length).toBe(1);
            expect(clonesOf(findings)[0]!.evidence.includes(value(0))).toBe(!hides);
            expect(credRow(findings)?.evidence).toContain(`so does one that has inside a longer string, number or comment a string or number of such a file that has at least ${IGNORED_VALUE_LENGTH} characters, or a shorter one under a credential name.`);
          }
          const whole = scanWith([...held, ...twoOf("", (one, i) => `export const m${i} = "${one}";`, value)]);
          for (const findings of whole.runs) expect(clonesOf(findings)[0]!.evidence.includes(value(0))).toBe(how === "ignored" && !hides);
        }
      });

      // Three files and a clone of each one's values in one run, the folders and the report's clones in both orders, beside a clone
      // that holds none, which stays quoted.
      it.each([["aa", "zz"], ["zz", "aa"]])("hides each clone's embedded values when three files share the run, and quotes a clone that holds none (%s/, %s/, #3601)", (first, second) => {
        const { runs } = scanWith([
          [".gitignore", `${second}/`], [`${first}/secrets.json`, longJson("A")], [`${second}/secrets.yml`, yamlOf("B")], ["mid/secrets.json", longJson("C")],
          ...twoOf("A", EMBEDDED["a host name"]!), ...twoOf("B", EMBEDDED["a comment"]!), ...twoOf("C", EMBEDDED["the middle of a path"]!),
          ...twoOf("D", EMBEDDED["the middle of a path"]!, (i) => `ORDINARYTEXT${i}`),
        ]);
        for (const findings of runs) {
          expect(clonesOf(findings).length).toBe(4);
          expect(clonesOf(findings).filter((clone) => clone.evidence.includes(FROM_FILE)).length).toBe(3);
          expect(clonesOf(findings).some((clone) => clone.evidence.includes('"/files/ORDINARYTEXT0/part0"'))).toBe(true);
        }
        expectNoValue(runs);
      });

      // 369-R1-1: the plain line reading of a data file gives pieces of its syntax (`{`, `[`, `|`, `>`, `=`, `="`) under a credential
      // name, and looked for inside literals they hid the first clone here, which holds none of the files' values.
      const PADDED = Buffer.from(`${MARKER}a`).toString("base64");
      const pem = (indent: string): string => Array.from({ length: 3 }, (_, i) => `${indent}${MARKER}${i}`).join("\n");
      const SYNTAX: Record<string, { name: string; text: string; value: string }> = {
        "a nested object": { name: "secrets.json", text: `{\n"credentials": {\n"login": "${MARKER}0"\n},\n`, value: `${MARKER}0` },
        "a list": { name: "secrets.json", text: `{\n"tokens": [\n"${MARKER}0"\n],\n`, value: `${MARKER}0` },
        "a literal block": { name: "secrets.yml", text: `privateKey: |\n${pem("  ")}\n`, value: `${MARKER}1` },
        "a folded block": { name: "secrets.yml", text: `privateKey: >\n${pem("  ")}\n`, value: `${MARKER}1` },
        "padded base64 in YAML": { name: "secrets.yml", text: `password: ${PADDED}\n`, value: PADDED },
        "padded base64 in JSON": { name: "secrets.json", text: `{\n"password": "${PADDED}",\n`, value: PADDED },
        "a short dotenv value with a quote mark and a tail": { name: "secrets.env", text: `API_TOKEN=${MARKER}0#note\nPASSWORD="{#"\n`, value: `${MARKER}0` },
      };
      it.each(Object.keys(SYNTAX).flatMap((what) => (["skipped", "ignored"] as const).filter((how) => how === "ignored" || !what.includes("dotenv")).map((how) => [what, how] as const)))(
        "quotes a clone that holds only the syntax of a file with %s (%s), and hides one that holds its value (#3601, 369-R1-1)", (what, how) => {
          const { name, text, value } = SYNTAX[what]!;
          const json = name.endsWith(".json");
          const rest = name.endsWith(".env") ? "" : `${how === "skipped" ? `${fill((i) => json ? `"z${i}": ${i},` : `z${i}: ${i}`)}\n` : ""}${json ? '"end": 0 }' : ""}`;
          const plain = ["`{ ${q} }`", '"{ x: [1] }"', '"a[b]"', '"x => y | z"', '"?p=5&q=6"', "'<a href=\"#\">'", '"a == b"'];
          const { runs } = scanWith([
            ...(how === "ignored" ? [[".gitignore", "local/"] as [string, string]] : []), [`${how === "ignored" ? "local/" : ""}${name}`, `${text}${rest}`],
            ...twoOf("P", (_, i) => `export const p${i} = ${what.includes("dotenv") ? '"x: [1] => y"' : plain[i % plain.length]!}; // => { ${i} } |`),
            ...twoOf("V", (_, i) => `export const v${i} = "/files/${value}/part${i}";`),
          ]);
          for (const findings of runs) {
            const clones = clonesOf(findings);
            expect(clones.length).toBe(2);
            const [syntax, held] = ["p0", "v0"].map((id) => clones.find((clone) => clone.evidence.includes(id))!.evidence);
            expect(syntax).not.toContain("[REDACTED]");
            expect(held).toContain(FROM_FILE);
            for (const document of documentsOf(findings)) expect(document).not.toContain(value);
          }
        });

      // A listed file in a format that is not read prints as on main, and the report names it (it was named nowhere on main).
      it("names a gitignored secrets.toml as not read for values, in every document, and its values print as on main", () => {
        const toml = Array.from({ length: 12 }, (_, i) => `k${i} = "${MARKER}${i}"`).join("\n");
        const { report, runs } = scanWith([[".gitignore", "local/"], ["local/secrets.toml", toml], ...pair("")]);
        expect(report.credentialFilesIgnoredByTarget?.files).toEqual(["local/secrets.toml"]);
        for (const findings of runs) {
          expect(clonesOf(findings).some((clone) => clone.evidence.includes(`${MARKER}0`))).toBe(true);
          expect(credRow(findings)?.evidence).toContain(`One credential-named file left out of the duplication comparison is in a format this report does not read for values ("local/secrets.toml"), so none of its values was checked against the clones: a credential value`);
          expect(credRow(findings)?.evidence).not.toContain(`read for its values ("local/secrets.toml")`);
          for (const document of documentsOf(findings)) expect(document).toContain("is in a format this report does not read for values (");
        }
      });

      // A file in a format that is read but that could not be read hides every literal and is named with why; it is never
      // said to have been read (criterion 3: invalid JSON, too large, past the file cap).
      const NONE_CHECKED = "so none of its values was checked against the clones: every string, number and comment of every clone preview read from its two files is hidden in this report";
      it.each<[string, Array<[string, string]>, string]>([
        ["a gitignored secrets.json that is not valid JSON", [[".gitignore", "local/"], ["local/secrets.json", `${jsonOf("")}, broken`]], `("local/secrets.json": could not be parsed)`],
        ["a gitignored secrets.yml that is not valid YAML", [[".gitignore", "local/"], ["local/secrets.yml", `${yamlOf("")}\n  - [unclosed`]], `("local/secrets.yml": could not be parsed)`],
        ["a skipped secrets.ts too large to read", [["zz/secrets.ts", `export const big = "${MARKER}${"x".repeat(1_000_100)}";`]], `("zz/secrets.ts": over the size this report reads)`],
      ])("hides every literal, and names the file as not read, for %s", (_what, held, said) => {
        const { runs } = scanWith([...held, ...pair("")]);
        const name = held[held.length - 1]![0];
        for (const findings of runs) {
          expect(clonesOf(findings).length).toBe(1);
          expect(credRow(findings)?.evidence).toContain(`One credential-named file left out of the duplication comparison was not read for its values ${said}, ${NONE_CHECKED}`);
          expect(credRow(findings)?.evidence).not.toContain(`read for its values (${JSON.stringify(name)})`);
          for (const document of documentsOf(findings)) expect(document).toContain(`${said.split('"').at(-1)}, ${NONE_CHECKED}`);
        }
        expectNoValue(runs);
      });

      it("names the files past the cap as not read, and none of them as read", () => {
        const many: Array<[string, string]> = Array.from({ length: 101 }, (_, i) => [`local/k${String(i).padStart(3, "0")}/secrets.json`, `{"v": "${MARKER}${i}"}`]);
        const { report, runs } = scanWith([[".gitignore", "local/"], ...many, ...pair("")]);
        expect(report.credentialFilesIgnoredByTarget?.files?.length).toBe(101);
        for (const findings of runs) {
          const row = credRow(findings)!;
          // GitLab #2589: the file past the cap hides every preview value, so the sentence on the 100 read files, which ends
          // in "can appear", is not written.
          expect(row.evidence).not.toContain("were read for their values");
          expect(row.evidence).not.toMatch(/can be shown|can appear/);
          expect(row.evidence).toContain(`One credential-named file left out of the duplication comparison was not read for its values ("local/k100/secrets.json": past the most such files this report reads)`);
        }
        expectNoValue(runs);
      });

      // Tool copies and nested checkouts are not read: each of these holds the clone's values and leaves its quote as written.
      it.each<[string, Array<[string, string]>, Partial<Parameters<typeof runJscpd>[1]>]>([
        ["a gitignored .stryker-tmp sandbox", [[".gitignore", ".stryker-tmp/"], [".stryker-tmp/sandbox-1/config/secrets.json", jsonOf("")]], {}],
        ["a gitignored nested worktree (a .git file)", [[".gitignore", "wt/"], ["wt/agent-1/.git", "gitdir: /elsewhere"], ["wt/agent-1/config/secrets.json", jsonOf("")]], {}],
        ["a gitignored nested clone (a .git folder)", [[".gitignore", "clones/"], ["clones/copy/.git/HEAD", "ref: refs/heads/main"], ["clones/copy/config/secrets.json", jsonOf("")]], {}],
        ["gitignored coverage output", [[".gitignore", "coverage/"], ["coverage/lcov-report/config/secrets.json", jsonOf("")]], {}],
        ["a gitignored folder the inventory excludes", [[".gitignore", "generated-out/"], ["generated-out/config/secrets.json", jsonOf("")]], { ignoreGlobs: literalIgnoreGlobs(["generated-out/"]) }],
      ])("leaves the quote of the ordinary clone as written when %s holds the same values", (_what, excluded, options) => {
        const rules = excluded.filter(([name]) => name === ".gitignore");
        const without = evidenceOf(scanWith([...rules, ...pair("")], undefined, options).runs);
        expect(without.flat().some((evidence) => evidence.includes(`${MARKER}0`))).toBe(true);
        const { report, runs } = scanWith([...excluded, ...pair("")], undefined, options);
        expect(report.credentialFilesIgnoredByTarget?.files).toEqual([]);
        expect(evidenceOf(runs)).toEqual(without);
      });

      // Operator ruling 2026-12-02: a file the client's own jscpd configuration leaves out is not read, and the report says so.
      it.each<[string, object, string]>([
        ["ignore", { ignore: ["config/**"] }, "ignore setting"],
        ["pattern", { pattern: "lib/**" }, "pattern setting"],
        ["format", { format: ["typescript"] }, "format setting"],
      ])("names the residual in M4-CRED-00, in every document, and reads nothing the client's jscpd %s leaves out", (_what, config, named) => {
        const files: Array<[string, string]> = [[".jscpd.json", JSON.stringify(config)], [".gitignore", "config/secrets.json"], ["config/secrets.json", jsonOf("")], ...pair("")];
        const { report, runs } = scanWith(files);
        expect(report.credentialFilesIgnoredByTarget?.files).toEqual([]);
        for (const findings of runs) {
          expect(clonesOf(findings).some((clone) => clone.evidence.includes(`${MARKER}0`))).toBe(true);
          const row = credRow(findings);
          expect(row?.evidence).toContain(`leaves files out of the duplication comparison with its ${named}`);
          expect(row?.evidence).toContain("by decision the previews' credential check does not read the files that configuration excludes");
          expect(row?.coverageClass).toBe("method-limit");
          for (const document of documentsOf(findings)) expect(document).toContain("does not read the files that configuration excludes");
        }
      });

      it("writes no M4-CRED-00 when nothing was left unread", () => {
        for (const findings of scanWith(pair("")).runs) expect(credRow(findings)).toBeUndefined();
      });

      // The listing is bounded. GitLab #3178: each way it ends early leaves the gitignored files unread, so every preview value is
      // hidden and the row is a core step that did not run (MEASURED on main 09e71091b: the values printed, as this test asserted).
      it.each<[string, { entries: number; milliseconds: number }, string]>([
        ["an entry limit", { entries: 3, milliseconds: 600_000 }, "stopped at its limit of 3 folder entries"],
        ["a time limit", { entries: 1_000_000, milliseconds: 0 }, "failed: it ran past its safety time limit of 0 seconds"],
      ])("hides every preview value, and says so, when the listing stops at %s", (_what, limits, said) => {
        const { report, runs } = scanWith([[".gitignore", "secrets.json"], ["secrets.json", jsonOf("")], ...pair("")], undefined, { ignoredListingLimits: limits });
        expect(report.credentialFilesIgnoredByTarget?.files).toBeUndefined();
        for (const findings of runs) {
          expect(clonesOf(findings).length).toBe(1);
          expect(credRow(findings)?.evidence).toContain(`${said}, so which values those files hold is not known on this scan: every string, number and comment of every clone preview read from its two files is hidden`);
          expect(credRow(findings)?.coverageClass).toBe("core-not-run");
        }
        expectNoValue(runs);
      });

      // GitLab #3194 (operator ruling 2026-12-20): the same tree gives the same status however slow the host is. The walk's
      // clock is injected: one read of a folder costs 2 s, 40 s or 10 minutes, and the entry count decides alone until the
      // safety time limit, which is a failed step and says so.
      it("gives the same M4 status for the same tree under a slow clock, and reads the safety time limit as a failed step", () => {
        const tree: Array<[string, string]> = [[".gitignore", "secrets.json\nlocal/"], ["secrets.json", jsonOf("")], ["local/a/b.txt", "x"], ...pair("")];
        const under = (stepMs: number) => {
          let now = 0;
          return scanWith(tree, undefined, { ignoredListingClock: () => (now += stepMs) });
        };
        const outcome = (result: ReturnType<typeof under>) => ({ files: result.report.credentialFilesIgnoredByTarget?.files, rows: result.runs.map((findings) => { const row = credRow(findings); return row ? { id: row.id, coverageClass: row.coverageClass } : undefined; }) });
        const fast = outcome(under(0));
        expect(fast.files).toEqual(["secrets.json"]);
        for (const stepMs of [2_000, 10_000]) expect(outcome(under(stepMs))).toEqual(fast);
        const failed = under(600_000);
        expect(failed.report.credentialFilesIgnoredByTarget?.unlisted).toBe("time");
        for (const findings of failed.runs) {
          expect(credRow(findings)?.coverageClass).toBe("core-not-run");
          expect(credRow(findings)?.evidence).toContain("failed: it ran past its safety time limit of 60 seconds");
        }
        expectNoValue(failed.runs);
      });

      // A listing whose modules did not load or that threw: the report says so, and every preview value is hidden (GitLab #3178).
      it("says the listing did not complete when the report records that, and hides every preview value", () => {
        const { runs } = scanWith([[".gitignore", "secrets.json"], ["secrets.json", jsonOf("")], ...pair("")], undefined, {}, {
          edit: (report) => ({ ...report, credentialFilesIgnoredByTarget: { unlisted: "unavailable", unreadable: [] } }),
        });
        for (const findings of runs) {
          expect(credRow(findings)?.evidence).toContain("leave out did not complete, so which values those files hold is not known on this scan");
          expect(credRow(findings)?.coverageClass).toBe("core-not-run");
        }
        expectNoValue(runs);
      });

      it("does not follow a gitignored link out of the target, nor loop on links in a gitignored folder, and still reads what is inside", () => {
        const outside = mkdtempSync(join(tmpdir(), "harvey-m4-2455-out-"));
        try {
          mkdirSync(join(outside, "config"), { recursive: true });
          writeFileSync(join(outside, "config", "secrets.json"), `${jsonOf("O")}\n`);
          const linked = (target: string): void => {
            symlinkSync(outside, join(target, "ext"));
            mkdirSync(join(target, "loop"));
            symlinkSync("..", join(target, "loop", "up"));
            symlinkSync("../loop", join(target, "loop", "self"));
          };
          const rules: Array<[string, string]> = [[".gitignore", "ext\nloop/\nsecrets.json"]];
          const outsideOnly = scanWith([...rules, ...pair("O")], linked);
          expect(outsideOnly.report.credentialFilesIgnoredByTarget).toEqual({ files: [], unreadable: [] });
          expect(evidenceOf(outsideOnly.runs).flat().some((evidence) => evidence.includes(`${MARKER}O0`))).toBe(true);
          const inside = scanWith([...rules, ["secrets.json", jsonOf("")], ...pair(""), ...pair("O")], linked);
          expect(inside.report.credentialFilesIgnoredByTarget?.files).toEqual(["secrets.json"]);
          for (const findings of inside.runs) {
            expect(clonesOf(findings).find((clone) => clone.location.includes("lib/a.ts"))?.evidence).toContain(FROM_FILE);
            expect(clonesOf(findings).some((clone) => clone.evidence.includes(`${MARKER}O0`))).toBe(true);
          }
        } finally {
          rmSync(outside, { recursive: true, force: true });
        }
      });

      // A folder this process may not list is skipped and named. Operator ruling 2026-12-05 (narrowing the #2455 "disclose and
      // print" ruling for this case): what a folder holds is not known, so every preview fails closed and the row says why.
      // Root lists any folder.
      it.skipIf(process.getuid?.() === 0)("skips and names a gitignored folder it may not read, and hides every preview value", () => {
        const { report, runs } = scanWith(
          [[".gitignore", "private/\nsecrets.json"], ["private/x/note.ts", "export const n = 1;"], ["secrets.json", jsonOf("")], ...pair("")],
          (target) => chmodSync(join(target, "private"), 0o000),
          {},
          { cleanup: (target) => chmodSync(join(target, "private"), 0o755) },
        );
        expect(report.credentialFilesIgnoredByTarget).toEqual({ files: ["secrets.json"], unreadable: ["private/"] });
        for (const findings of runs) {
          for (const clone of clonesOf(findings)) {
            expect(clone.evidence).not.toContain(FROM_FILE);
            expect(clone.evidence).toContain("the listing of this target's credential-named files that jscpd did not compare did not complete");
          }
          expect(credRow(findings)?.evidence).toContain('One folder of the project could not be listed by this scan ("private/"), so Harvey cannot tell which values in the files inside it are credentials');
        }
        expectNoValue(runs);
      });

      // 457-S5-1 (security round 5): the walk over gitignored files stops at its limit and records no folder after the stop,
      // and follows no link, so a folder it never reached is only known to the scan's own walk (M4-UNREAD-00). That list
      // is added (withUnlistableFolders) and the previews hide all. A stop with no folder known to be unlistable keeps the
      // disclosure of #2455: the walk's rule is "a folder this scan failed to list", not "a listing that stopped".
      it.skipIf(process.getuid?.() === 0)("hides every preview value when the gitignored walk stopped before a folder the scan's own walk names, and says which", () => {
        let raw: JscpdReport | undefined;
        const { report, runs } = scanWith(
          [[".gitignore", "aaa/\nprivate/"], ["aaa/1.ts", "export const a = 1;"], ["aaa/2.ts", "export const b = 2;"], ["private/x/note.ts", "export const n = 1;"], ["secrets.json", jsonOf("")], ...pair("")],
          (target) => chmodSync(join(target, "private", "x"), 0o000),
          { ignoredListingLimits: { entries: 1, milliseconds: 5_000 } },
          {
            cleanup: (target) => chmodSync(join(target, "private", "x"), 0o755),
            edit: (r) => {
              raw = r;
              return withUnlistableFolders(r, ["private/x/"]);
            },
          },
        );
        // The premise: the walk stopped and its own list is empty, so only the scan's list knows the folder.
        expect(raw?.credentialFilesIgnoredByTarget).toMatchObject({ unlisted: "entries", unreadable: [] });
        expect(report.credentialFilesIgnoredByTarget?.unreadable).toEqual(["private/x/"]);
        for (const findings of runs) {
          for (const clone of clonesOf(findings)) expect(clone.evidence).toContain("did not complete");
          const evidence = credRow(findings)?.evidence ?? "";
          expect(evidence).toContain('One folder of the project could not be listed by this scan ("private/x/"), so Harvey cannot tell which values');
        }
        expectNoValue(runs);
      });

      // GitLab #3178: a walk that stopped with no folder known to be unlistable hides every preview value too; it kept the #2455
      // disclosure (a value can appear) before.
      it.skipIf(process.getuid?.() === 0)("hides every preview value, not the #2455 disclosure, when the walk stopped and no folder is known to be unlistable", () => {
        const { report, runs } = scanWith([[".gitignore", "aaa/"], ["aaa/1.ts", "export const a = 1;"], ["secrets.json", jsonOf("")], ...pair("")], undefined, { ignoredListingLimits: { entries: 1, milliseconds: 5_000 } });
        expect(report.credentialFilesIgnoredByTarget).toMatchObject({ unlisted: "entries", unreadable: [] });
        for (const findings of runs) {
          expect(credRow(findings)?.evidence).toContain("stopped at its limit of 1 folder entries");
          expect(credRow(findings)?.impact).toContain("show no strings, numbers or comments");
          expect(credRow(findings)?.impact).not.toContain("A credential value can be shown in a clone preview");
        }
        expectNoValue(runs);
      });

      it("adds the folders, sorted and once each, and returns the same report when it adds none", () => {
        const base = { duplicates: [], statistics: { total: {}, formats: {} } } as unknown as JscpdReport;
        expect(withUnlistableFolders(base, [])).toBe(base);
        const merged = withUnlistableFolders({ ...base, credentialFilesIgnoredByTarget: { files: ["a.json"], unreadable: ["z/"] } }, ["b/", "z/", "b/"]);
        expect(merged.credentialFilesIgnoredByTarget).toEqual({ files: ["a.json"], unreadable: ["b/", "z/"] });
        expect(withUnlistableFolders(base, ["q/"]).credentialFilesIgnoredByTarget).toEqual({ unreadable: ["q/"] });
      });

      // GitLab #2589 (457-R5-1): no field of the row says a value can be shown while every preview value is hidden, and a
      // file that fails to read is not described as read.
      it.skipIf(process.getuid?.() === 0)("says in no field that a value can be shown when every preview value is hidden, whatever else the row reports", () => {
        const { runs } = scanWith(
          [[".gitignore", "private/"], ["private/x/note.ts", "export const n = 1;"], ...pair("")],
          (target) => chmodSync(join(target, "private"), 0o000),
          {},
          { cleanup: (target) => chmodSync(join(target, "private"), 0o755), edit: (r) => ({ ...r, credentialCheckClientExcludes: ["ignore"] }) },
        );
        for (const findings of runs) {
          const row = credRow(findings)!;
          expect(row.evidence).toContain("could not be listed by this scan");
          for (const text of [row.evidence, row.impact, row.fix]) expect(text).not.toMatch(/can be shown|can appear/);
          expect(row.impact).toContain("show no strings, numbers or comments");
        }
      });

      // GitLab #2589 criterion 1, second trigger (457-R6-1): a gitignored credential file that is not read (a trailing
      // comma, a file too large) hides every preview value just as an unlistable folder does, so with a sentence that
      // would otherwise say a value can appear (a jscpd exclude) no field says one can be shown.
      it.each<[string, Array<[string, string]>, string]>([
        ["a gitignored secrets.json with a trailing comma", [[".gitignore", "local/"], ["local/secrets.json", `${jsonOf("").slice(0, -1)},}`]], `("local/secrets.json": could not be parsed)`],
        ["a gitignored secrets.json over the size read", [[".gitignore", "local/"], ["local/secrets.json", `{"v": "${MARKER}${"x".repeat(1_000_100)}"}`]], `("local/secrets.json": over the size this report reads)`],
      ])("says in no field that a value can be shown when %s was not read and hid every preview value", (_what, held, said) => {
        const { runs } = scanWith([...held, ...pair("")], undefined, {}, { edit: (r) => ({ ...r, credentialCheckClientExcludes: ["ignore"] }) });
        for (const findings of runs) {
          expect(clonesOf(findings).length).toBe(1);
          const row = credRow(findings)!;
          expect(row.evidence).toContain(`One credential-named file left out of the duplication comparison was not read for its values ${said}, ${NONE_CHECKED}`);
          for (const text of [row.title, row.evidence, row.impact, row.fix]) expect(text).not.toMatch(/can be shown|can appear|would print|were read for|was read for/);
          expect(row.impact).toContain("show no strings, numbers or comments");
        }
        expectNoValue(runs);
      });

      // GitLab #2589 criterion 2: the unlistable-folder sentence is a hide-all case, never one of the cases after which a value
      // can still be shown (on !453 before its rebase over !457 it was one, worded "...were not read for their values: a
      // credential value ... can appear"). With every other sentence the row can write present in the tree, the row says
      // only the hide-all sentence and never that a file was read or checked: a gitignored YAML file, a dotenv file git
      // did not confirm, a listing stopped at its limit and a jscpd exclude.
      it.skipIf(process.getuid?.() === 0)("names an unlistable folder only as a hide-all case, with every other M4-CRED-00 case present", () => {
        const { report, runs } = scanWith(
          [[".gitignore", "aaa/\nprivate/\nlocal/\n.env"], ["aaa/1.ts", "export const a = 1;"], ["aaa/2.ts", "export const b = 2;"], ["private/x/note.ts", "export const n = 1;"],
            ["local/secrets.yml", `production:\n${Array.from({ length: 12 }, (_, i) => `  k${i}: ${MARKER}${i}`).join("\n")}`], [".env", `K0=${MARKER}0`], ...pair("")],
          (target) => chmodSync(join(target, "private", "x"), 0o000),
          { ignoredListingLimits: { entries: 1, milliseconds: 5_000 } },
          { cleanup: (target) => chmodSync(join(target, "private", "x"), 0o755), edit: (r) => withUnlistableFolders({ ...r, credentialCheckClientExcludes: ["ignore"] }, ["private/x/"]) },
        );
        expect(report.credentialFilesIgnoredByTarget?.unreadable).toEqual(["private/x/"]);
        for (const findings of runs) {
          const row = credRow(findings)!;
          // GitLab #3178: the listing that stopped at its limit is a hide-all case too, said after the folder.
          expect(row.evidence).toBe('One folder of the project could not be listed by this scan ("private/x/"), so Harvey cannot tell which values in the files inside it are credentials: every string, number and comment of every clone preview read from its two files is hidden in this report, and the words and structure of the code are still shown. The listing of the files the project\'s .gitignore and .git/info/exclude leave out stopped at its limit of 1 folder entries, so which values those files hold is not known on this scan: every string, number and comment of every clone preview read from its two files is hidden in this report, and the words and structure of the code are still shown.');
          expect(row.title).toBe("Clone previews: values withheld because the credential check on clone previews could not read 1 folder and the full list of the files it reads");
          for (const text of [row.evidence, row.impact, row.fix]) expect(text).not.toMatch(/can be shown|can appear|would print|were read for|was read for/);
        }
        expectNoValue(runs);
      });
    });

    // GitLab #3178: each way the previews' credential check can fail to read, or fully check, a file a preview is built from, through
    // real jscpd and cloneSourceIn into the findings, the HTML report and the SARIF. The value is put together at run time and sits in
    // a statement that names no credential, so only the reading of the gitignored `.env` that holds it can hide it. MEASURED on main
    // 09e71091b: every row below printed it in all three documents.
    describe("a preview the credential check could not read or fully check fails closed (GitLab #3178)", () => {
      const VALUE = ["Qx7", "mV2", "pL9", "zR4", "tK8", "wN3"].join("");
      /** A Python body of 32 lines holding `value` under a name that names no credential, the same in every file of `group`. */
      const body = (group: string, value: string): string => [`endpoint_suffix = "${value}"`, ...Array.from({ length: 30 }, (_, i) => `${group}_${i} = compute(${i}, "${group}${i}")`)].join("\n");
      const py = (group: string, file: string, value = VALUE): string => `${body(group, value)}\n# ${file}\n`;
      const md = (group: string, file: string, value = VALUE): string => `# Setup ${file}\n\n\`\`\`python\n${body(group, value)}\n\`\`\`\n`;
      const ENV: Array<[string, string]> = [[".gitignore", ".env\n"], [".env", `SERVICE_TOKEN=${VALUE}\n`]];
      const PAIR: Array<[string, string]> = [["lib/a.py", py("pair", "a")], ["lib/b.py", py("pair", "b")]];
      const DOCS: Array<[string, string]> = [["docs/a.md", md("docs", "a")], ["docs/b.md", md("docs", "b")]];
      const UNCHECKED = "The cloned text is not quoted (format: python): this copy was not read from its two files";
      const UNKNOWN = "The cloned text is not quoted (format: python): the check that hides credential values could not read every credential-named file of the project on this scan";
      type Findings = ReturnType<typeof jscpdToFindings>;
      /** Real jscpd over the files after `setup`; `between` runs after the duplication pass and before the check; the clones in both orders. */
      const scan = (files: Array<[string, string | Buffer]>, hooks: { setup?: (target: string) => void; between?: (target: string) => void; restore?: (target: string) => void } = {}) => {
        const target = mkdtempSync(join(tmpdir(), "harvey-m4-3178-"));
        try {
          for (const [path, text] of files) {
            mkdirSync(dirname(join(target, path)), { recursive: true });
            writeFileSync(join(target, path), text);
          }
          hooks.setup?.(target);
          const report = runJscpd(target, { timeoutMs: 60_000, sourceFileCount: () => files.length });
          hooks.between?.(target);
          return { report, runs: [jscpdToFindings(report, cloneSourceIn(target)), jscpdToFindings({ ...report, duplicates: [...report.duplicates].reverse() }, cloneSourceIn(target))] };
        } finally {
          hooks.restore?.(target);
          rmSync(target, { recursive: true, force: true });
        }
      };
      const credOf = (findings: Findings) => findings.find((finding) => finding.id === "M4-CRED-00");
      const expectAbsent = (runs: Findings[]): void => {
        for (const findings of runs) for (const document of documentsOf(findings)) expect(document).not.toContain(VALUE);
      };

      it("hides the value in a clone read from its two files, and prints it when no credential-named file holds it (the controls)", () => {
        const read = scan([...ENV, ...PAIR]);
        for (const findings of read.runs) expect(clonesOf(findings).map((clone) => clone.evidence.startsWith("endpoint_suffix = [REDACTED]"))).toEqual([true]);
        expectAbsent(read.runs);
        // With nothing to check against, a copy judged on its own text prints as on main: the rule is about the check's own reach.
        const alone = scan(PAIR, { between: (target) => rmSync(join(target, "lib/b.py")) });
        for (const findings of alone.runs) {
          expect(clonesOf(findings)[0]!.evidence).toContain(`endpoint_suffix = "${VALUE}"`);
          expect(credOf(findings)).toBeUndefined();
        }
      });

      const root = process.getuid?.() === 0;
      it.each<[string, Array<[string, string | Buffer]>, Parameters<typeof scan>[1], string, "core-not-run" | "method-limit", string]>([
        ["a clone's file removed between the duplication pass and the check", [...ENV, ...PAIR], { between: (target) => rmSync(join(target, "lib/b.py")) },
          UNCHECKED, "core-not-run", 'One file that a clone is in could not be read by this check, or no longer held the copy where the duplication engine found it ("lib/b.py"), so the preview of each clone in it is withheld.'],
        ...(root ? [] : [["a clone's file this process may not read", [...ENV, ...PAIR], { between: (target: string) => chmodSync(join(target, "lib/b.py"), 0o000), restore: (target: string) => chmodSync(join(target, "lib/b.py"), 0o644) },
          UNCHECKED, "core-not-run", '("lib/b.py"), so the preview of each clone in it is withheld.'] as [string, Array<[string, string | Buffer]>, Parameters<typeof scan>[1], string, "core-not-run" | "method-limit", string]]),
        ["a clone in Markdown code blocks, which no reader here reads from start to end", [...ENV, ...DOCS], {},
          UNCHECKED, "method-limit", "One clone preview is withheld because this check could not compare its copied text with the values of the project's credential-named files (only the copied text was at hand, not its two files read whole)"],
        ...(root ? [] : [["a clone in Markdown code blocks while the .env may not be read", [...ENV, ...DOCS], { between: (target: string) => chmodSync(join(target, ".env"), 0o000), restore: (target: string) => chmodSync(join(target, ".env"), 0o644) },
          UNKNOWN, "core-not-run", '(".env": could not be opened)'] as [string, Array<[string, string | Buffer]>, Parameters<typeof scan>[1], string, "core-not-run" | "method-limit", string]]),
        ["a clone read from its two files while the .env is UTF-16 text", [[".gitignore", ".env\n"], [".env", Buffer.from(`\uFEFFSERVICE_TOKEN=${VALUE}\n`, "utf16le")], ...PAIR], {},
          "endpoint_suffix = [REDACTED]", "core-not-run", '(".env": holds bytes that are not UTF-8 text, so this report could not decode it)'],
        // Hidden on main too (its assignment still parsed); the row now says the file was not decoded rather than read.
        ["a clone read from its two files while the .env holds binary bytes", [[".gitignore", ".env\n"], [".env", Buffer.concat([Buffer.from(`SERVICE_TOKEN=${VALUE}\n`), Buffer.from([0, 159, 146, 150, 0])])], ...PAIR], {},
          "endpoint_suffix = [REDACTED]", "core-not-run", '(".env": holds bytes that are not UTF-8 text, so this report could not decode it)'],
      ])("withholds what it could not check when %s", (_what, files, hooks, evidence, coverageClass, said) => {
        const { report, runs } = scan(files, hooks);
        expect(report.duplicates.some((dup) => dup.fragment.includes(VALUE))).toBe(true);
        for (const findings of runs) {
          const clones = clonesOf(findings);
          expect(clones.length).toBe(1);
          expect(clones[0]!.evidence.startsWith(evidence)).toBe(true);
          // Withheld or hidden, the finding still names its files, line ranges and size.
          expect(clones[0]!.location).toMatch(/^\S+:\d+-\d+ ↔ \S+:\d+-\d+$/);
          expect(credOf(findings)?.coverageClass).toBe(coverageClass);
          expect(credOf(findings)?.evidence).toContain(said);
        }
        expectAbsent(runs);
      });

      it("withholds the clone of a file that is a link out of the target", () => {
        const outside = mkdtempSync(join(tmpdir(), "harvey-m4-3178-out-"));
        try {
          writeFileSync(join(outside, "b.py"), py("pair", "b"));
          const { report, runs } = scan([...ENV, ["lib/a.py", py("pair", "a")]], { setup: (target) => symlinkSync(join(outside, "b.py"), join(target, "lib", "b.py")) });
          expect(report.duplicates.some((dup) => dup.fragment.includes(VALUE))).toBe(true);
          for (const findings of runs) {
            expect(clonesOf(findings).map((clone) => clone.evidence.startsWith(UNCHECKED))).toEqual([true]);
            expect(credOf(findings)?.coverageClass).toBe("core-not-run");
          }
          expectAbsent(runs);
        } finally {
          rmSync(outside, { recursive: true, force: true });
        }
      });

      // Several units in one run, the report's clones in both orders and either file of the second pair removed: a clone read from its
      // files is hidden by the value it shares, and the two the check could not read whole are withheld, each with its own reason.
      it.each(["lib/c.py", "lib/d.py"])("keeps each clone to its own answer when three share the run and %s is removed, and delivers the row as a core step not run", (removed) => {
        const files: Array<[string, string]> = [
          [".gitignore", ".env\n"], [".env", `SERVICE_TOKEN=${VALUE}A\nOTHER_TOKEN=${VALUE}B\nTHIRD_TOKEN=${VALUE}C\n`],
          ["lib/a.py", py("first", "a", `${VALUE}A`)], ["lib/b.py", py("first", "b", `${VALUE}A`)],
          ["lib/c.py", py("second", "c", `${VALUE}B`)], ["lib/d.py", py("second", "d", `${VALUE}B`)],
          ["docs/a.md", md("third", "a", `${VALUE}C`)], ["docs/b.md", md("third", "b", `${VALUE}C`)],
        ];
        const { runs } = scan(files, { between: (target) => rmSync(join(target, removed)) });
        for (const findings of runs) {
          const byFile = (name: string) => clonesOf(findings).find((clone) => clone.location.includes(name))!.evidence;
          expect(clonesOf(findings).length).toBe(3);
          expect(byFile("lib/a.py").startsWith("endpoint_suffix = [REDACTED]")).toBe(true);
          expect(byFile("lib/c.py").startsWith(UNCHECKED)).toBe(true);
          expect(byFile("docs/a.md").startsWith(UNCHECKED)).toBe(true);
          const row = credOf(findings)!;
          expect(row.coverageClass).toBe("core-not-run");
          expect(row.title).toBe("Clone previews: values withheld because the credential check on clone previews could not read 1 file");
          expect(row.evidence).toContain(`("${removed}"), so the preview of each clone in it is withheld.`);
          expect(row.evidence).toContain("2 clone previews are withheld because this check could not compare their copied text");
          expect(row.impact).toContain("2 clone previews are withheld, each finding naming its two files, line ranges and size instead. The duplication percentage and the clone findings themselves are unaffected.");
          // Assembled and rendered: M4 reads partial, and the row sits under the core steps that did not run.
          const meta = { client: "C", subtitle: "s", date: "2026-12-19", commit: "x", auditor: "a", confidential: true, overallHealth: 7, tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none" };
          const doc = assembleEngagementDocument(AUDIT_MODULES.map((module) => ({ module, status: "ran" as const, detail: "d" })), { connected: false, dynamic: false, llm: false }, findings, meta);
          expect(doc.coverage!.find((r) => r.module === "M4")).toMatchObject({ status: "partial", notices: [expect.objectContaining({ id: "M4-CRED-00", class: "core-not-run" })] });
          const html = buildHtml(doc);
          const core = html.slice(html.indexOf('<h2 data-coverage-group="core-not-run">'), html.indexOf("<h2", html.indexOf('<h2 data-coverage-group="core-not-run">') + 1));
          expect(core).toContain('data-finding-id="M4-CRED-00"');
          expect(html).not.toContain(VALUE);
          for (const document of documentsOf(findings)) expect(document).not.toContain(VALUE);
        }
      });
    });
  });

  // GitLab #2457, #2464: the walk that says which literals of two copies are the same ones read this module's own tokens,
  // and jscpd compared other ones (a text block is a run of tokens to it, white space and `jscpd:ignore` regions are left
  // out, `weak` leaves out a comment inside a text block). Where the two readings parted, a later value whose partner sits
  // in a statement that names a credential printed. Every shape below is one the !409 and !412 reviews MEASURED through real
  // jscpd; each runs here through runJscpd with the client's own .jscpd.json, with its two files both ways round, and with
  // the report's clones in both orders. A value is looked for in every clone's WHOLE quote, not only in a finding's preview.
  describe("two copies are matched on the tokens jscpd compared (GitLab #2457, #2464)", () => {
    const LATER = "Zk9vQm7RtPw";
    const NOT_QUOTED = "The cloned text is not quoted";
    const NOTE_UNPAIRED = "this report did not have the duplication engine's own reading of these files";
    const lines = (n: number, f: (i: number) => string): string => Array.from({ length: n }, (_, i) => f(i)).join("\n");
    const WIDE = "        ", NARROW = "    ", MIDDLE = "      ";
    const calls = lines(12, (i) => `    var x${i} = call("${i}", "y${i}", ${i});`);
    const tail = `"${LATER}", 1, 2, 3, "q", "r", "s", 4, 5, 6, "t", "u", "v", 7, 8, 9);\n${calls}\n} }\n`;
    const pascal = (text: string): string => text.replaceAll("void f()", "void F()").replaceAll("call(", "Call(").replaceAll("g(", "G(").replaceAll("aa(", "Aa(").replaceAll("trace(", "Trace(");
    // #2457's own shape (review-409 r6, span6.mts): one statement holds a text block and then the value.
    const held = (indent: string, id: string): string =>
      `// x\nclass C { void f() {\n    var ${id} = make(\n        """\n${indent}alpha beta\n${indent}""",\n        "${LATER}", 1, 2, 3, "q", "r", "s",\n        4, 5, 6, "t", "u", "v", 7, 8, 9);\n${calls}\n} }\n`;
    const inner = (text: string, id: string): string =>
      `// x\nclass C { void f() {\n    var ${id} = make(\n        """\n${text}\n        """,\n        "${LATER}", 1, 2, 3, "q", "r", "s",\n        4, 5, 6, "t", "u", "v", 7, 8, 9);\n${calls}\n} }\n`;
    // The copy starts at a text block (the token before it differs), then holds a second block, `mid`, and the value.
    const twoBlocks = (indent: string, id: string, op: string, second: string, mid = ""): string =>
      `class C { void f() {\n    var ${id} = 1 ${op} """\n${indent}alpha beta\n${indent}gamma\n${indent}""" + g(\n    """\n${second}\n    """,${mid} ${tail}`;
    // The copy starts at a text block, then `between` on lines of its own, then the value.
    const oneBlock = (indent: string, id: string, op: string, between: string): string =>
      `class C { void f() {\n    var ${id} = 1 ${op} """\n${indent}alpha beta\n${indent}gamma\n${indent}""" + g(\n${between}    ${tail}`;
    const csBlocks = (indent: string, id: string, op: string, between: string): string =>
      pascal(`class C { void f() {\n    var ${id} = 1 ${op} """\n${indent}alpha beta\n${indent}gamma\n${indent}""" + g(\n    """\n      select id from t\n    """,\n${between}    ${tail}`);
    const ignoredLines = (body: string): string => `    // jscpd:ignore-start\n${body}\n    // jscpd:ignore-end\n`;
    const ignoredMid = (body: string): string => `\n    // jscpd:ignore-start\n    ${body},\n    // jscpd:ignore-end\n   `;
    // The value is the last token of the quoted copy: the other copy has one more line just before it.
    const tall = (indent: string, id: string, op: string): string =>
      `class C { void f() {\n    var ${id} = 1 ${op} """\n${indent}a b\n${indent}""" + g(a,\n${lines(9, (i) => `  a${i}, b, c, d,`)}\n  z) +\n`;
    const sums = lines(10, (i) => `    call("${i}", "y${i}", ${i}) +`);
    const summed = (indent: string, id: string, op: string): string => `class C { void f() {\n    var ${id} = 1 ${op} """\n${indent}alpha beta\n${indent}gamma\n${indent}""" +\n${sums}\n`;
    const csTop = (indent: string, id: string, op: string): string => pascal(`var ${id} = 1 ${op} """\n${indent}alpha beta\n${indent}gamma\n${indent}""" +\n${sums}\n`);
    const kotlin = (indent: string, id: string, op: string, second: string): string =>
      `fun f() {\n    val ${id} = 1 ${op} """\n${indent}alpha beta\n${indent}gamma\n${indent}""".trimIndent() + g(\n    """\n${second}\n    """, "${LATER}", 1, 2, 3, "q", "r", "s", 4, 5, 6, "t", "u", "v", 7, 8, 9)\n${lines(12, (i) => `    val x${i} = call("${i}", "y${i}", ${i})`)}\n}\n`;
    const SQL_A = "      select /* idx_a */ id from t", SQL_B = "      select /* idx_b */ id from t";
    const WEAK = { mode: "weak" };
    const NOTE_PARTED = "stop matching as the duplication engine compared them";
    // GitLab #2477: five blocks of statements. jscpd reads the files last name first (MEASURED), so with C.java holding X Y Q
    // and B.java P Y Z it meets A.java's X Y Z last, matches X and Y to C.java and carries the clone on through B.java's Z:
    // the report names A.java and C.java, and A.java's text runs on past what C.java holds.
    const chainX = lines(8, (i) => `    var a${i} = one("${i}", "p${i}", ${i});`);
    const chainY = lines(12, (i) => `    var y${i} = call("${i}", "y${i}", ${i});`);
    const chainZ = `    var z = keep("${LATER}");\n${lines(8, (i) => `    var w${i} = last("${i}", "q${i}", ${i});`)}`;
    const chainQ = lines(8, (i) => `    var q${i} = other(${i}, "r${i}");`);
    const chainP = lines(8, (i) => `    var p${i} = first(${i}, "s${i}");`);
    const chained = (method: string, after = ""): string[] => [
      `class A { void label() {\n${chainX}\n${chainY}\n${chainZ}\n} }\n`,
      `class B { void ${method}() {\n${chainP}\n${chainY}\n${chainZ}\n} }\n${after}`,
      `class C { void label() {\n${chainX}\n${chainY}\n${chainQ}\n} }\n`,
    ];
    // GitLab #2516 (437-S2-2 N3): text jscpd left out of its comparison (a jscpd:ignore region, a comment in weak mode), between
    // enough equal lines on each side to clone. No compared token touches the value in it.
    const aroundLeftOut = (text: string): string => `${lines(14, (i) => `f(a${i});`)}\n${text}\n${lines(6, (i) => `g(b${i});`)}`;
    const markedOut = (body: string): string => aroundLeftOut(`k(1); // jscpd:ignore-start\n${body}\nk(2); // jscpd:ignore-end`);
    const X1_TEXTS = [oneBlock(WIDE, "value", "+", ""), oneBlock(NARROW, "password", "-", ignoredLines("    trace(1),")), oneBlock(MIDDLE, "other", "*", "")];
    const X1N_TEXTS = [oneBlock(WIDE, "value", "+", ""), oneBlock(WIDE, "password", "-", ignoredLines("    trace(1),")), oneBlock(WIDE, "other", "*", "")];
    const X2_TEXTS = [twoBlocks(WIDE, "value", "+", SQL_A), twoBlocks(NARROW, "password", "-", SQL_B), twoBlocks(MIDDLE, "other", "*", SQL_A)];

    /**
     * Every clone's whole evidence and every finding's preview, for the files as given and with the first two swapped
     * (so each copy is the quoted one in turn), and for the report's clones in both orders.
     */
    function evidenceOf(texts: string[], extension: string, config?: Record<string, unknown>): { clones: number; whole: string[]; previews: string[]; documents: string[] } {
      const out = { clones: Infinity, whole: [] as string[], previews: [] as string[], documents: [] as string[] };
      for (const order of [texts, [texts[1]!, texts[0]!, ...texts.slice(2)]]) {
        const files: Array<[string, string]> = order.map((text, i) => [`${"ABC"[i]}.${extension}`, text]);
        if (config !== undefined) files.push([".jscpd.json", JSON.stringify(config)]);
        scannedAt(files, (report, target) => {
          out.clones = Math.min(out.clones, report.duplicates.length);
          for (const duplicates of [report.duplicates, [...report.duplicates].reverse()]) {
            const quotes = quoteClones(duplicates, cloneSourceIn(target), undefined, undefined, [], comparedFilesOf(report));
            out.whole.push(...duplicates.map((dup, i) => cloneEvidence(dup, quotes[i], 100_000)));
            const findings = jscpdToFindings({ ...report, duplicates }, cloneSourceIn(target));
            out.previews.push(...clonesOf(findings).map((finding) => finding.evidence));
            // What the client is handed: the findings file, the rendered report and the SARIF.
            if (duplicates === report.duplicates) out.documents.push(...documentsOf(findings));
          }
        });
      }
      return out;
    }

    // "name": the value is hidden in a quote that is shown, for the credential name its partner's statement holds, and jscpd's
    // own tokens were the ones walked (no clone carries the other sentence). These printed on main 864062916.
    // "kept": main gave no quote (the copies begin at text blocks indented differently, which its walk could not match) or
    // hid the value already, and the value stays out of every quote.
    // "unpaired": jscpd's tokens are not to be had, and the rest of the copy is hidden under a sentence that names no credential.
    // "parted": the copies part on jscpd's tokens, no file read holds the rest, and the rest is hidden under a sentence that
    // names no credential.
    // "prints": no statement names a credential, so nothing is hidden.
    type Outcome = "name" | "kept" | "unpaired" | "parted" | "prints";
    const CASES: Array<[string, Outcome, string, string[], Record<string, unknown>?]> = [
      ["#2457 M1: a text block indented differently, the name in the other copy", "name", "java", [held(WIDE, "value"), held(NARROW, "password")]],
      ["#2457 M1c: the same indentation", "kept", "java", [held(WIDE, "value"), held(WIDE, "password")]],
      // The same two files as M1, the other way round first: each of the two rows quotes each copy in turn.
      ["#2457 M1r: the name in the quoted copy", "name", "java", [held(WIDE, "password"), held(NARROW, "value")]],
      ["#2457: no statement names a credential, indentation differing", "prints", "java", [held(WIDE, "value"), held(NARROW, "count")]],
      ["M2: the blocks differ in relative indentation", "name", "java", [inner("        alpha\n          beta", "value"), inner("        alpha\n            beta", "password")]],
      ["M3: the blocks differ in inner spaces", "name", "java", [inner("        alpha beta", "value"), inner("        alpha    beta", "password")]],
      ["M4: the blocks differ in a line break", "name", "java", [inner("        alpha beta", "value"), inner("        alpha\n        beta", "password")]],
      ["S2: the copy starts at an indented block and a second block differs in relative indentation", "kept", "java", [twoBlocks(WIDE, "value", "+", "      one\n        two"), twoBlocks(NARROW, "password", "-", "      one\n          two")]],
      ["W1: weak mode, a block comment inside the second block differs", "kept", "java", [twoBlocks(WIDE, "value", "+", SQL_A), twoBlocks(NARROW, "password", "-", SQL_B)], WEAK],
      ["W2: weak mode, a line comment inside the second block differs", "kept", "java", [twoBlocks(WIDE, "value", "+", "      select id from t // by a"), twoBlocks(NARROW, "password", "-", "      select id from t // by b")], WEAK],
      ["W3: weak mode, the first block indented the same, a comment inside the second differs", "name", "java", [twoBlocks(WIDE, "value", "+", SQL_A), twoBlocks(WIDE, "password", "-", SQL_B)], WEAK],
      ["K1: Kotlin, weak mode, a comment inside a raw string differs", "name", "kt", [kotlin(WIDE, "value", "+", SQL_A), kotlin(NARROW, "password", "-", SQL_B)], WEAK],
      ["J1: an ignored line that starts with an identifier, in one copy", "kept", "java", [oneBlock(WIDE, "value", "+", ignoredLines("    trace(1),")), oneBlock(NARROW, "password", "-", "")]],
      ["J1n: an ignored line that starts with a number, in one copy", "kept", "java", [oneBlock(WIDE, "value", "+", ignoredLines("    42,")), oneBlock(NARROW, "password", "-", "")]],
      ["J2: the ignored line in the credential-named copy", "kept", "java", [oneBlock(WIDE, "value", "+", ""), oneBlock(NARROW, "password", "-", ignoredLines("    trace(1),"))]],
      ["J3: an ignored line in one copy, the first block indented the same", "name", "java", [oneBlock(WIDE, "value", "+", ignoredLines("    trace(1),")), oneBlock(WIDE, "password", "-", "")]],
      ["J4: an ignored line in both copies, with different content", "kept", "java", [oneBlock(WIDE, "value", "+", ignoredLines("    traceA(1),")), oneBlock(NARROW, "password", "-", ignoredLines("    traceB(2, 3),"))]],
      ["CS-J1: C#, an ignored line in one copy", "kept", "cs", [csBlocks(WIDE, "value", "+", ignoredLines("    Trace(1),")), csBlocks(NARROW, "password", "-", "")]],
      ["NS:I1: ignored numbers that differ", "kept", "java", [twoBlocks(WIDE, "value", "+", "      one", ignoredMid("11, 12")), twoBlocks(NARROW, "password", "-", "      one", ignoredMid("98, 99"))]],
      ["NS:I2: ignored identifiers that differ", "kept", "java", [twoBlocks(WIDE, "value", "+", "      one", ignoredMid("alpha, beta")), twoBlocks(NARROW, "password", "-", "      one", ignoredMid("gamma, delta"))]],
      ["NS:I4 (#2464): ignored numbers that differ, the first block indented the same", "name", "java", [twoBlocks(WIDE, "value", "+", "      one", ignoredMid("11, 12")), twoBlocks(WIDE, "password", "-", "      one", ignoredMid("98, 99"))]],
      ["NS:I5: ignored numbers that differ, weak mode", "kept", "java", [twoBlocks(WIDE, "value", "+", "      one", ignoredMid("11, 12")), twoBlocks(NARROW, "password", "-", "      one", ignoredMid("98, 99"))], WEAK],
      ["CS-E8: C#, only the credential-named copy ends at the end of its file, after an ignored line", "kept", "cs", [`${csTop(WIDE, "value", "+")}    "${LATER}";\nConsole.WriteLine(1);`, `${csTop(NARROW, "password", "-")}${ignoredLines("    Trace(1) +")}    "${LATER}"`]],
      ["E15: the value is the copy's last token, one more line before it in the other copy", "kept", "java", [`${tall(WIDE, "value", "+")}  "${LATER}" + aa(1);\n} }`, `${tall(NARROW, "password", "-")}  trace(1) +\n  "${LATER}" + aa(1);\n} }`]],
      ["E15n: the same, the first block indented the same", "name", "java", [`${tall(WIDE, "value", "+")}  "${LATER}" + aa(1);\n} }`, `${tall(WIDE, "password", "-")}  trace(1) +\n  "${LATER}" + aa(1);\n} }`]],
      ["CS-E15: C#, the value is the copy's last token", "kept", "cs", [pascal(`${tall(WIDE, "value", "+")}  "${LATER}" + aa(1);\n} }`), pascal(`${tall(NARROW, "password", "-")}  trace(1) +\n  "${LATER}" + aa(1);\n} }`)]],
      ["E15d: the value is the copy's last token and the other copy holds another value there", "kept", "java", [`${tall(WIDE, "value", "+")}  "${LATER}" + aa(1);\n} }`, `${tall(NARROW, "password", "-")}  "OtherValue99" - bb(2);\n} }`]],
      ["X1: three files, an ignored line in the credential-named one", "kept", "java", X1_TEXTS],
      ["X1n: three files, the first blocks indented the same", "name", "java", X1N_TEXTS],
      ["X2: three files, weak mode, a comment inside the second block differs in the credential-named one", "kept", "java", X2_TEXTS, WEAK],
      // GitLab #2477 (418-S1-1): with minTokens 1 jscpd chains these three files through the credential-named one, and the
      // walk over its tokens agrees on 2 tokens, enough to count as verified. These printed on main 9c16b2d42.
      ["X1, minTokens 1 (#2477)", "name", "java", X1_TEXTS, { minTokens: 1 }],
      ["X1n, minTokens 1 (#2477)", "name", "java", X1N_TEXTS, { minTokens: 1 }],
      ["X2, minTokens 1 (#2477)", "name", "java", X2_TEXTS, { mode: "weak", minTokens: 1 }],
      // GitLab #2481: a client ignorePattern leaves the quote without jscpd's tokens, and the rest of BOTH copies is hidden.
      // Printed on main 9c16b2d42 in the A.java <-> C.java clone.
      ["X1n-IP (#2481): X1n with a client ignorePattern that matches nothing", "unpaired", "java", X1N_TEXTS, { ignorePattern: ["zz_matches_nothing"] }],
      // GitLab #2477: the chain through a third file. The first row printed on main 9c16b2d42.
      ["#2477 chain: the clone jscpd reports runs on through a third file that holds the value under a credential name", "name", "java", chained("getSigningKey")],
      // The third file is not read through (its brackets do not pair), so where the rest came from is not known.
      ["#2477 chain, the third file not read through", "parted", "java", chained("getSigningKey", "}\n")],
      ["#2477 chain, the third file not read through and no credential name in any file", "parted", "java", chained("label", "}\n")],
      // GitLab #2516: each printed on main e71c35a04 with the plain copy quoted.
      ["#2516 N3: a value inside jscpd:ignore markers, returned by getSigningKey() between the same markers in the other copy", "name", "ts", [markedOut(`h("${LATER}");`), markedOut(`export function getSigningKey() { return "${LATER}"; }`)]],
      ["#2516: weak mode, a comment that holds the value, the other copy's comment there names a signing key", "name", "ts", [aroundLeftOut(`run(); /* ${LATER} */`), aroundLeftOut(`run(); /* signing key ${LATER} */`)], WEAK],
      // Only the gapNames hide handles this: the other copy's region names a credential but holds no literal, so the gap union
      // (which needs the value in both copies) hides nothing, and without gapNames the plain copy's quote prints the value.
      ["#2516: the other copy's region names a credential and holds no literal", "name", "ts", [markedOut(`h("${LATER}");`), markedOut(`useSigningKey(cfg);`)]],
      // 444-S1-2 (B): three copies of one region. jscpd reports a<->c and b<->c; with the name in a.ts (or, the files swapped, in
      // b.ts) the b<->c quote printed the value on head 14d4a790, as the gap was checked against its own clone's other copy only.
      ["444-S1-2 B: three copies of one jscpd:ignore region, the credential name in one copy, the other two plain", "name", "ts", [markedOut(`export function getSigningKey() { return "${LATER}"; }`), markedOut(`h("${LATER}");`), markedOut(`h("${LATER}");`)]],
      ["#2516 control: the same markers, no credential name in either copy", "prints", "ts", [markedOut(`h("${LATER}");`), markedOut(`export function getLabel() { return "${LATER}"; }`)]],
      ["#2516 control: weak mode, no credential name in either comment", "prints", "ts", [aroundLeftOut(`run(); /* ${LATER} */`), aroundLeftOut(`run(); /* label ${LATER} */`)], WEAK],
      ["IP1 (#2464): a client ignorePattern, one more line before the value in the credential-named copy", "unpaired", "java", [`${summed(WIDE, "value", "+")}    "${LATER}" + aa(1);\n} }`, `${summed(WIDE, "password", "-")}    trace(1) +\n    "${LATER}" + aa(1);\n} }`], { ignorePattern: ["trace\\(\\d\\) \\+"] }],
    ];
    it.each(CASES)("%s: %s", (_what, outcome, extension, texts, config) => {
      const { clones, whole, previews, documents } = evidenceOf(texts, extension, config);
      expect(clones).toBeGreaterThanOrEqual(1);
      const all = [...whole, ...previews];
      if (outcome === "prints") {
        expect(whole.some((evidence) => evidence.includes(LATER))).toBe(true);
        expect(documents.some((document) => document.includes(LATER))).toBe(true);
        expect(all.some((evidence) => evidence.includes(NOTE_UNPAIRED) || evidence.includes(NOTE_PARTED))).toBe(false);
        return;
      }
      for (const evidence of all) expect(evidence).not.toContain(LATER);
      for (const document of documents) expect(document).not.toContain(LATER);
      // A quote is shown with the value hidden in it: the row does not pass because nothing was quoted.
      if (outcome !== "kept") expect(whole.some((evidence) => !evidence.startsWith(NOT_QUOTED) && evidence.includes("[REDACTED]"))).toBe(true);
      expect(all.some((evidence) => evidence.includes(NOTE_UNPAIRED))).toBe(outcome === "unpaired");
      expect(all.some((evidence) => evidence.includes(NOTE_PARTED))).toBe(outcome === "parted");
    });

    // GitLab #2474, !437: shapes where a quote built on jscpd's own reading under a client ignorePattern (or, in the text
    // block row, a stricter pairing rule with no pattern) printed a value that main's quoting hides. #2474 left the quote
    // as main has it, so each passes on main's quoting by construction; they guard the work split to GitLab #2517.
    const cutOpen = (line: string): string => `${lines(14, (i) => `f(a${i});`)}\n${line}\n${lines(6, (i) => `g(b${i});`)}`;
    const restChain = (aZ: string, bZ: string): string[] => {
      const rest = (zline: string): string => `${zline}\n${lines(8, (i) => `    var w${i} = last("${i}", "q${i}", ${i});`)}`;
      return [`class A { void label() {\n${chainX}\n${chainY}\n${rest(aZ)}\n} }\n`, `class B { void label() {\n${chainP}\n${chainY}\n${rest(bZ)}\n} }\n`, `class C { void label() {\n${chainX}\n${chainY}\n${chainQ}\n} }\n`];
    };
    const commentBlock = (indent: string, id: string): string =>
      `// x\nclass C { void f() {\n    var ${id} = make(\n        """\n${indent}alpha beta\n${indent}""" /* ${LATER} */);\n${lines(12, (i) => `    var x${i} = call("${i}", "y${i}", ${i});`)}\n} }`;
    const IP = { ignorePattern: ["trace\\(\\d\\) \\+"] };
    const HIDDEN_ON_MAIN: Array<[string, string, string[], Record<string, unknown>]> = [
      ["IP1r: the matched line in the value's own copy", "java", [`${summed(WIDE, "value", "+")}    trace(1) +\n    "${LATER}" + aa(1);\n} }`, `${summed(WIDE, "password", "-")}    "${LATER}" + aa(1);\n} }`], IP],
      ["IP2: a pattern that matches every string, the value included", "java", [`${summed(WIDE, "value", "+")}    "${LATER}" + aa(1);\n} }`, `${summed(WIDE, "password", "-")}    trace(1) +\n    "${LATER}" + aa(1);\n} }`], { ignorePattern: ['"[^"]*"'] }],
      ["IP3: X1n with a pattern that matches the ignored line", "java", X1N_TEXTS, { ignorePattern: ["trace\\(\\d\\),"] }],
      ["IP4: X2 in weak mode with a pattern that matches inside the text block", "java", X2_TEXTS, { mode: "weak", ignorePattern: ["idx_[ab]"] }],
      ["IP5: three patterns, one matching nothing", "java", [`${summed(WIDE, "value", "+")}    "${LATER}" + aa(1);\n} }`, `${summed(WIDE, "password", "-")}    trace(1) +\n    "${LATER}" + aa(1);\n} }`], { ignorePattern: ["zz_none", "trace\\(\\d\\) \\+", "aa\\(1\\)"] }],
      ["437-S1-1 D4: weak mode, a pattern cutting a string open, the value returned by getSigningKey() in the other copy", "ts", [cutOpen(`const cdn = t("x//${LATER}");`), cutOpen(`const cdn = t("x//"); export function getSigningKey() { return "${LATER}"; }`)], { mode: "weak", ignorePattern: ['t\\("x'] }],
      ["437-S1-1 D1: weak mode, a pattern opening a string, the value under const password in the other copy", "ts", [cutOpen(`const s = "x//${LATER}";`), cutOpen(`const s = "x//"; const password = "${LATER}";`)], { mode: "weak", ignorePattern: ['"x'] }],
      ["437-R2-1: weak mode, no pattern, a text block indented differently, the value in a comment, the name in the other copy", "java", [commentBlock(WIDE, "value"), commentBlock(NARROW, "password")], { mode: "weak" }],
      ["437-S2-1 P1: a three-file chain whose rest is found through a cut-open string", "java", restChain(`    var z = keep("x//${LATER}");`, `    var z = keep("x//"); String password = "${LATER}";`), { mode: "weak", ignorePattern: ['"x'] }],
      ["437-S2-2 E1: the value in a statement jscpd leaves out, the name under const password", "ts", [cutOpen(`g("x//"); h("${LATER}");`), cutOpen(`g("x//"); const password = "${LATER}";`)], { mode: "weak", ignorePattern: ['"x'] }],
      ["437-S2-2 E2: the value in a statement jscpd leaves out, returned by getSigningKey() in the other copy", "ts", [cutOpen(`g("x//"); h("${LATER}");`), cutOpen(`g("x//"); export function getSigningKey() { return "${LATER}"; }`)], { mode: "weak", ignorePattern: ['"x'] }],
    ];
    it.each(HIDDEN_ON_MAIN)("%s: the value is not printed in any file order or clone order", (_what, extension, texts, config) => {
      const { clones, whole, previews, documents } = evidenceOf(texts, extension, config);
      expect(clones).toBeGreaterThanOrEqual(1);
      for (const evidence of [...whole, ...previews]) expect(evidence).not.toContain(LATER);
      for (const document of documents) expect(document).not.toContain(LATER);
    });

    // The chain rows test what they say only while jscpd chains: a clone that names A.java and C.java copies the value,
    // which C.java does not hold.
    it("jscpd chains the #2477 files: its clone of A.java and C.java runs on into text only B.java holds", () => {
      const texts = chained("getSigningKey");
      const chainedClones = scannedAt(texts.map((text, i): [string, string] => [`${"ABC"[i]}.java`, text]), (report) =>
        report.duplicates.filter((dup) => [dup.firstFile.name, dup.secondFile.name].sort().join() === "A.java,C.java" && dup.fragment.includes(LATER)));
      expect(chainedClones.length).toBe(1);
      expect(texts[2]).not.toContain(LATER);
    });

    // The control: with no credential name in any file, the third file found leaves the value as written. It is past the
    // finding's preview, so it is looked for in the clone's whole quote.
    it("#2477 chain control: no credential name in any file, the value prints in the whole quote, under no sentence", () => {
      const { whole } = evidenceOf(chained("label"), "java");
      expect(whole.some((evidence) => evidence.includes(LATER))).toBe(true);
      expect(whole.some((evidence) => evidence.includes(NOTE_UNPAIRED) || evidence.includes(NOTE_PARTED))).toBe(false);
    });

    // 435-R1-1: the sentence under a hidden value says why it is hidden, and only what the code established. Shapes from the
    // !435 round-1 defect review's confirm pass (scratch review-435-confirm/a-probe.mts and b-probe.mts).
    describe("each hiding note states the cause the code established (!435 435-R1-1)", () => {
      const TOO_MANY = "hold that text in more than 32 places";
      const ROUNDS = "ran on through more copies in a row than the 4 this report follows";
      const NOT_FOUND = "that this report did not find in any file the duplication engine compared";
      const SHARED_UNPAIRED = "that is, or is matched directly or through other clones to, one that this report hides for another clone, past the point where this report's reading of that clone's two copies stops matching";
      const dense = Array.from({ length: 12 }, (_, i) => `t=t*${i + 2}+a${i % 3}-o;`);
      /** Every clone finding's evidence and the three client documents, for the report's clones in both orders, and every clone's whole quote. */
      const read = (files: Array<[string, string]>) => scannedAt(files, (report, target) => {
        const out = { clones: report.duplicates, evidence: [] as string[], documents: [] as string[], whole: [] as string[] };
        for (const duplicates of [report.duplicates, [...report.duplicates].reverse()]) {
          const findings = jscpdToFindings({ ...report, duplicates }, cloneSourceIn(target));
          out.evidence.push(...clonesOf(findings).map((finding) => `${finding.location} :: ${finding.evidence}`));
          out.documents.push(...documentsOf(findings));
          const quotes = quoteClones(duplicates, cloneSourceIn(target), undefined, undefined, [], comparedFilesOf(report));
          out.whole.push(...duplicates.map((dup, i) => `${dup.firstFile.name} <-> ${dup.secondFile.name} :: ${cloneEvidence(dup, quotes[i], 100_000)}`));
        }
        return out;
      });

      // main.ts holds X then Y; lib/b_first.ts holds X; each of N third files holds X's last 8 statements then Y, so jscpd
      // carries the clone of main.ts and lib/b_first.ts on through a third file. Every third file is named by a clone and read.
      it.each<[number, boolean]>([[1, true], [32, true], [33, false]])("with %i third copies of the rest, all read: prints %s, and over the 32-place limit says so", (copies, prints) => {
        const tail = Array.from({ length: 10 }, (_, i) => `l${i}="tail-${i}";`);
        const files: Array<[string, string]> = [["lib/b_first.ts", [...dense, "q=1;", "r=2;", "s=3;", "u=t+q+r+s;", "v=u*u;", "w=v-u;", "z=w/2;"].join("\n")], ["main.ts", [...dense, ...tail].join("\n")]];
        for (let i = 0; i < copies; i++) files.push([`lib/c_third${String(i).padStart(2, "0")}.ts`, [`m${i}=0;`, ...dense.slice(4), ...tail].join("\n")]);
        const { clones, evidence, documents } = read(files);
        expect(clones.some((dup) => [dup.firstFile.name, dup.secondFile.name].sort().join() === "lib/b_first.ts,main.ts" && dup.fragment.includes("tail-0"))).toBe(true);
        const chained = evidence.filter((text) => text.includes("main.ts") && text.includes("b_first.ts"));
        expect(chained.length).toBe(2);
        for (const text of chained) expect(text.includes('"tail-0"')).toBe(prints);
        // The third files' own clones of Y print it in every case, so the documents are read for the chained finding's form.
        for (const document of documents) {
          expect(document.includes("l0=[REDACTED]")).toBe(!prints);
          expect(document.includes(TOO_MANY)).toBe(!prints);
          expect(document).not.toContain(NOT_FOUND);
        }
      });

      // main.ts holds S0 to S5; lib/b_first.ts holds S0; lib/c_i.ts holds S(i-1)'s last 8 statements then Si. Four copies in a
      // row are found and walked, and the fifth is past the round limit.
      it("hides a rest that runs on through more third copies in a row than the round limit, and says so", () => {
        const segment = (s: number): string[] => Array.from({ length: 12 }, (_, i) => `s${s}x${i}=s${s}x${i}*${i + 2}+b${(i + s) % 3}-p;`);
        const files: Array<[string, string]> = [["lib/b_first.ts", [...segment(0), "q=1;", "r=2;", "u=q+r;", "v=u*u;", "w=v-u;"].join("\n")], ["main.ts", [0, 1, 2, 3, 4, 5].flatMap(segment).join("\n")]];
        for (let i = 1; i < 6; i++) files.push([`lib/c_${i}.ts`, [`m${i}=0;`, ...segment(i - 1).slice(4), ...segment(i)].join("\n")]);
        const { whole } = read(files);
        const quoted = whole.filter((text) => text.startsWith("main.ts <-> lib/b_first.ts"));
        expect(quoted.length).toBe(2);
        for (const text of quoted) {
          expect(text).toContain("s4x11=s4x11*13+b0-p;");
          expect(text).toContain("s5x0=s5x0*[REDACTED]+b2-p;");
          expect(text).toContain(ROUNDS);
          expect(text).not.toContain(NOT_FOUND);
        }
      });

      // Under a client ignorePattern no walk is verified. The clone of main.ts and lib/b_q.ts stops where V and W differ and
      // hides lib/b_q.ts's W (#2481); the clone of lib/b_q.ts and lib/c_r.ts copies the same W all the way through, so its own
      // walk never stops, and its note says the hide came from another clone.
      it("says a hide carried in from another clone's walk is shared, not this clone's copies parting", () => {
        const V = Array.from({ length: 10 }, (_, i) => `v${i}=g*${i + 3}-h;`);
        const W = Array.from({ length: 16 }, (_, i) => `w${i}=f("path-${i}","seg-${i}");`);
        const { evidence, documents } = read([
          ["lib/c_r.ts", ["k=0;", ...W, "k=1;"].join("\n")], ["lib/c_t.ts", ["n=0;", ...dense.slice(4), ...V, "n=1;"].join("\n")],
          ["lib/b_q.ts", [...dense, ...W].join("\n")], ["main.ts", [...dense, ...V].join("\n")],
          [".jscpd.json", JSON.stringify({ ignorePattern: ["qqNeverMatchesAnythingQQ"] })],
        ]);
        const carried = evidence.filter((text) => text.includes("lib/b_q.ts") && text.includes("lib/c_r.ts"));
        expect(carried.length).toBe(2);
        for (const text of carried) {
          expect(text).not.toContain('"path-0"');
          expect(text).toContain(SHARED_UNPAIRED);
          expect(text).not.toContain(NOTE_UNPAIRED);
        }
        // The clone whose own walk stopped keeps its own sentence.
        for (const text of evidence.filter((entry) => entry.includes("main.ts"))) expect(text).toContain(NOTE_UNPAIRED);
        for (const document of documents) expect(document).toContain(SHARED_UNPAIRED);
      });
    });

    // GitLab #2509 (!435 round-1 security review, 435-S1-1): jscpd carries the clone of A.java and Z.java on through R.java, whose
    // copy of the rest is under getSigningKey() and which no clone names (its runs shared with the others are under the line
    // floor), and a plain copy of the same tokens is in a file that is read: the quoted file, or a fourth file a clone names.
    // Each printed the value on main e71c35a04, the plain copy being taken for the rest.
    describe("the rest of a parted copy is looked for in every file jscpd compared (GitLab #2509)", () => {
      const VALUE = "Qx7Lm2Vp9RtA";
      const rows = (n: number, f: (i: number) => string): string => Array.from({ length: n }, (_, i) => f(i)).join("\n");
      const Xs = rows(8, (i) => `    var a${i} = one("${i}", "p${i}", ${i});`);
      const Yl = Array.from({ length: 12 }, (_, i) => `var y${i} = call("${i}", "y${i}", ${i});`);
      const Ys = Yl.map((line) => `    ${line}`).join("\n"), Ytail = Yl.slice(7).map((line) => `    ${line}`).join("\n");
      // With jscpd's defaults the shared runs fit under 5 lines when packed.
      const YtailPacked = `    ${Yl.slice(7, 10).join(" ")}\n    ${Yl.slice(10).join(" ")}`;
      const Zl = [`var z = keep("${VALUE}");`, `var w0 = last("0", "q0", 0);`, `var w1 = last("1", "q1", 1);`];
      const Zs = Zl.map((line) => `    ${line}`).join("\n"), ZPacked = `    ${Zl.join(" ")}`;
      const Qs = rows(8, (i) => `    var q${i} = other(${i}, "r${i}");`), Ps = rows(8, (i) => `    var p${i} = first(${i}, "s${i}");`);
      const Es = rows(12, (i) => `    var e${i} = elsewhere(${i}, "t${i}", ${i});`);
      const method = (name: string, ...parts: string[]): string => `  void ${name}() {\n${parts.join("\n")}\n  }`;
      const cls = (name: string, ...methods: string[]): string => `class ${name} {\n${methods.join("\n")}\n}\n`;
      /** Z holds X Y Q; R holds the rest under the method `held`; A holds X Y Z, and A or D a plain copy of the rest as `decoy` says. */
      const layout = (held: string | undefined, decoy: "A" | "D" | undefined, packed: boolean): Array<[string, string]> => {
        const tail = packed ? [YtailPacked, ZPacked] : [Ytail, Zs];
        const files: Array<[string, string]> = [["Z.java", cls("Z", method("label", Xs, Ys, Qs))]];
        if (held !== undefined) files.push(["R.java", cls("R", method(held, Ps, ...tail))]);
        if (decoy === "D") files.push(["F.java", cls("F", method("label", Es))], ["D.java", cls("D", method("label", Es), method("other", ...tail))]);
        files.push(["A.java", cls("A", method("label", Xs, Ys, Zs), ...(decoy === "A" ? [method("other", ...tail)] : []))]);
        return files;
      };
      // The same shapes in dense TypeScript, so the value falls inside a finding's 240-character preview and the findings, the
      // rendered report and the SARIF are read for it too: a.ts holds D then T, z.ts holds D, r.ts holds D's last half and T
      // packed on 6 lines under `held`.
      const dense = Array.from({ length: 12 }, (_, i) => `t=t*${i + 2}+a${i % 3}-o;`);
      const denseTail = [`l0="${VALUE}";`, ...Array.from({ length: 9 }, (_, i) => `l${i + 1}="tail-${i + 1}";`)];
      const packed = (list: string[]): string[] => Array.from({ length: Math.ceil(list.length / 6) }, (_, i) => list.slice(6 * i, 6 * i + 6).join(" "));
      const denseRest = [...packed(dense.slice(6)), ...packed(denseTail)];
      const fn = (name: string, body: string[]): string => [`function ${name}() {`, ...body, "}"].join("\n");
      const Es2 = Array.from({ length: 12 }, (_, i) => `e${i}=f(${i},"t${i}",${i});`);
      // jscpd reads a fenced block in Markdown under its language with a tokenizer of its own, so its tokens are not to be had.
      const fenced = (body: string): string => `# Notes\n\n\`\`\`ts\n${body}\n\`\`\`\n`;
      const UNRELATED_MD: [string, string] = ["m.md", fenced("export const unrelated = load('x');")];
      /** As above; `restIn` "md" puts r.ts's text in a fenced block of m.md instead, and `extra` adds files. */
      const denseLayout = (held: string, decoy: "A" | "D" | undefined, restIn: "ts" | "md" = "ts", extra: Array<[string, string]> = []): Array<[string, string]> => [
        ["z.ts", [...dense, "q=1;", "r=2;", "s=3;", "u=t+q+r+s;", "v=u*u;", "w=v-u;", "z=w/2;"].join("\n")],
        restIn === "ts" ? ["r.ts", fn(held, ["p=0;", ...denseRest])] : ["m.md", fenced(fn(held, ["p=0;", ...denseRest]))],
        ...extra,
        ...(decoy === "D" ? [["f.ts", Es2.join("\n")], ["d.ts", [...Es2, fn("other", denseRest)].join("\n")]] as Array<[string, string]> : []),
        ["a.ts", [...dense, ...denseTail, ...(decoy === "A" ? [fn("other", denseRest)] : [])].join("\n")],
      ];
      /**
       * Every clone's whole quote and the three client documents, for the report's clones in both orders. `pair` names the
       * quoted and the other file of the chained clone, and `unnamed` the file holding the rest, which no clone may name.
       */
      const read = (files: Array<[string, string]>, config: Record<string, unknown> | undefined, pair: string, unnamed: string) =>
        scannedAt(config === undefined ? files : [...files, [".jscpd.json", JSON.stringify(config)]], (report, target) => {
          const out = { chained: 0, whole: [] as string[], documents: [] as string[] };
          for (const duplicates of [report.duplicates, [...report.duplicates].reverse()]) {
            const quotes = quoteClones(duplicates, cloneSourceIn(target), undefined, undefined, [], comparedFilesOf(report));
            out.whole.push(...duplicates.map((dup, i) => cloneEvidence(dup, quotes[i], 100_000)));
            out.documents.push(...documentsOf(jscpdToFindings({ ...report, duplicates }, cloneSourceIn(target))));
          }
          // The shape holds only while jscpd chains: the clone `pair` names copies the value, which its other file does not
          // hold, and no clone names the file that holds the rest.
          out.chained = report.duplicates.filter((dup) => [dup.firstFile.name, dup.secondFile.name].sort().join() === pair && dup.fragment.includes(VALUE)).length;
          expect(report.duplicates.some((dup) => [dup.firstFile.name, dup.secondFile.name].includes(unnamed))).toBe(false);
          return out;
        });
      const MIN_LINES = { minLines: 10 };
      const JAVA = ["A.java,Z.java", "R.java", "var z = keep([REDACTED]);", `var z = keep("${VALUE}");`] as const;
      const TS = ["a.ts,z.ts", "r.ts", "l0=[REDACTED];", `l0="${VALUE}";`] as const;
      it.each<[string, Array<[string, string]>, Record<string, unknown> | undefined, readonly [string, string, string, string]]>([
        ["a plain copy in the quoted file, jscpd's defaults (Java)", layout("getSigningKey", "A", true), undefined, JAVA],
        ["a plain copy in a fourth file a clone names, jscpd's defaults (Java)", layout("getSigningKey", "D", true), undefined, JAVA],
        ["a plain copy in the quoted file, a client minLines of 10 (Java)", layout("getSigningKey", "A", false), MIN_LINES, JAVA],
        ["a plain copy in a fourth file a clone names, a client minLines of 10 (Java)", layout("getSigningKey", "D", false), MIN_LINES, JAVA],
        ["a plain copy in the quoted file, jscpd's defaults (dense TypeScript)", denseLayout("getSigningKey", "A"), undefined, TS],
        ["a plain copy in a fourth file a clone names, jscpd's defaults (dense TypeScript)", denseLayout("getSigningKey", "D"), undefined, TS],
        ["a plain copy in a fourth file, and a Markdown file of the comparison that holds none of the frame (dense TypeScript)", denseLayout("getSigningKey", "D", "ts", [UNRELATED_MD]), undefined, TS],
        // jscpd chains through the fenced block (printed on main e71c35a04): its tokens are not to be had, it holds every token
        // of the frame, so the rest is hidden as not searched.
        ["the rest in a fenced block of a Markdown file, under getSigningKey(), a plain copy in the quoted file (dense TypeScript)", denseLayout("getSigningKey", "A", "md"), undefined, ["a.ts,z.ts", "m.md", "l0=[REDACTED];", ""] as const],
      ])("hides the value with %s", (_what, files, config, [pair, unnamed, hidden]) => {
        const { chained, whole, documents } = read(files, config, pair, unnamed);
        expect(chained).toBe(1);
        for (const text of [...whole, ...documents]) expect(text).not.toContain(VALUE);
        expect(whole.some((text) => text.includes(hidden))).toBe(true);
        if (pair === TS[0]) expect(documents.some((text) => text.includes(hidden))).toBe(true);
        if (unnamed === "m.md") expect(whole.some((text) => text.includes("did not search every file the duplication engine compared for that copy"))).toBe(true);
      });
      // 444-S1-1: jscpd reads a Markdown file's line ends as LF. With the file in CRLF and a block comment over two lines in the
      // frame, the check that a file without tokens may hold the frame read CRLF and said no, so the plain copy in a.ts was taken
      // for the rest and the value printed on head 14d4a790. jscpd carries the clone through m.md: a.ts and z.ts are reported past
      // the parting point.
      it("hides the value when the rest is in a CRLF Markdown block whose frame holds a comment over two lines", () => {
        const stepped = dense.map((line, i) => (i === 8 ? `${line} /* step\n  nine */` : line));
        const rest = [...stepped.slice(6), ...packed(denseTail)];
        const crlf = (text: string): string => text.replaceAll("\n", "\r\n");
        const files: Array<[string, string]> = [
          ["z.ts", [...stepped, "q=1;", "r=2;", "s=3;", "u=t+q+r+s;", "v=u*u;", "w=v-u;", "z=w/2;"].join("\n")],
          ["m.md", crlf(fenced(fn("getSigningKey", ["p=0;", ...rest])))],
          ["a.ts", [...stepped, ...denseTail, fn("other", rest)].join("\n")],
        ];
        // m.md is named by a clone of its own; the clone of a.ts and z.ts running on through the value is what shows the chain.
        const { chained, whole, documents } = read(files, undefined, "a.ts,z.ts", "no-such-file.ts");
        expect(chained).toBeGreaterThanOrEqual(1);
        for (const text of [...whole, ...documents]) expect(text).not.toContain(VALUE);
        expect(whole.some((text) => text.includes("did not search every file the duplication engine compared for that copy"))).toBe(true);
      });

      // 444-S1-2 (A): a jscpd:ignore region past the point where a.ts and z.ts part. The rest is found in r.ts, so nothing is hidden
      // as parted; on head 14d4a790 a.ts's h("<value>") printed while r.ts held the value in the same region under a credential name.
      const regionTail = (region: string): string[] => ["l0=k(1); // jscpd:ignore-start", region, "l1=k(2); // jscpd:ignore-end", ...Array.from({ length: 9 }, (_, i) => `l${i + 2}=m(${i});`)];
      const restRegion = (region: string, held: string): Array<[string, string]> => [
        ["z.ts", [...dense, "q=1;", "r=2;", "s=3;", "u=t+q+r+s;", "v=u*u;", "w=v-u;", "z=w/2;"].join("\n")],
        ["r.ts", fn(held, ["p=0;", ...dense.slice(6), ...regionTail(region)])],
        ["a.ts", [...dense, ...regionTail(`h("${VALUE}");`)].join("\n")],
      ];
      const regionRead = (files: Array<[string, string]>) => scannedAt(files, (report, target) => {
        const out = { chained: 0, whole: [] as string[], documents: [] as string[] };
        for (const duplicates of [report.duplicates, [...report.duplicates].reverse()]) {
          const quotes = quoteClones(duplicates, cloneSourceIn(target), undefined, undefined, [], comparedFilesOf(report));
          out.whole.push(...duplicates.map((dup, i) => cloneEvidence(dup, quotes[i], 100_000)));
          out.documents.push(...documentsOf(jscpdToFindings({ ...report, duplicates }, cloneSourceIn(target))));
        }
        out.chained = report.duplicates.filter((dup) => [dup.firstFile.name, dup.secondFile.name].sort().join() === "a.ts,z.ts" && dup.fragment.includes(VALUE)).length;
        return out;
      });
      it.each<[string, string, string]>([
        ["a declaration that names a credential in r.ts's region", `const signingKey = "${VALUE}";`, "label"],
        ["r.ts's region inside a function that names a credential", `h("${VALUE}");`, "getSigningKey"],
      ])("hides a value jscpd left out past the parting point when %s", (_what, region, held) => {
        const { chained, whole, documents } = regionRead(restRegion(region, held));
        expect(chained).toBe(1);
        for (const text of [...whole, ...documents]) expect(text).not.toContain(VALUE);
      });
      // 444-R3-1: with no name in any copy and no copy outside this report's walk, the value prints, as on main. On f02ee27db it was
      // hidden, as r.ts's own clone of z.ts ends one token past the shared code and its region was left out unconditionally.
      it("prints a value jscpd left out past the parting point when no copy names a credential (the control)", () => {
        const { chained, whole, documents } = regionRead(restRegion(`h("${VALUE}");`, "label"));
        expect(chained).toBe(1);
        expect(whole.some((text) => text.includes(`h("${VALUE}");`))).toBe(true);
        expect(documents.some((text) => text.includes(VALUE))).toBe(true);
      });

      // 444-R3-1: two files, no credential name anywhere and no copy outside this report's walk; the copies differ right after a
      // region jscpd left out (a jscpd:ignore region, or a comment in weak mode). The value prints, as on main; on f02ee27db it
      // was hidden as left out. MEASURED by the !444 round-3 defect review (r3probe/probe.mts twoFileIgnore, twoFileWeak).
      it.each<[string, Array<[string, string]>]>([
        ["a jscpd:ignore region", [
          ["a.ts", [...dense, "// jscpd:ignore-start", `log("${VALUE} plain text");`, "// jscpd:ignore-end", "x=1;", "x=x+2;", "x=x*3;"].join("\n")],
          ["b.ts", [...dense, "// jscpd:ignore-start", `log("other text");`, "// jscpd:ignore-end", "y=9;", "y=y-8;", "y=y/7;"].join("\n")]]],
        ["a comment in weak mode", [
          [".jscpd.json", JSON.stringify({ mode: "weak" })],
          ["a.ts", [...dense, `// ${VALUE} explains the next step`, "x=1;", "x=x+2;", "x=x*3;"].join("\n")],
          ["b.ts", [...dense, "// a different explanation", "y=9;", "y=y-8;", "y=y/7;"].join("\n")]]],
      ])("prints plain text in %s just before the copy's last token when no copy is out of reach", (_what, files) => {
        const { whole, documents } = regionRead(files);
        expect(whole.some((text) => text.includes(VALUE))).toBe(true);
        expect(documents.some((text) => text.includes(VALUE))).toBe(true);
        for (const text of whole) expect(text).not.toContain("left out of its comparison");
      });

      // 444-S3-1 (a): a.ts parts from z.ts on the last statement of the shared code, and a jscpd:ignore region holding the value
      // sits at the start of, or inside, the frame the search does not place in the Vue or Markdown copy jscpd matched it against,
      // which holds the region under `signingKey`. Printed on f02ee27db (the hidden part began only at the parting token). With
      // the region one statement before that frame it is compared against z.ts alone, and prints on every head (the control).
      const NAMED_REGION = `const signingKey = "${VALUE}";`;
      const sharedB = [...dense, "t=t*99+a0-o;", ...Array.from({ length: 11 }, (_, j) => `l${j}=m(${j});`)];
      const sharedZ = [...dense, "t=t*99+a0-o+1;", "q=1;", "r=2;", "s=3;", "u=t+q+r+s;", "v=u*u;", "w=v-u;", "z=w/2;"];
      const withRegion = (lines: string[], i: number, region: string): string[] => [...lines.slice(0, i), "// jscpd:ignore-start", region, "// jscpd:ignore-end", ...lines.slice(i)];
      const frameLayout = (kind: "vue" | "md", i: number): Array<[string, string]> => {
        const rest = fn("label", ["p=0;", ...withRegion(sharedB, i, NAMED_REGION).slice(6)]);
        return [
          ["z.ts", withRegion(sharedZ, i, `h("${VALUE}");`).join("\n")],
          kind === "vue" ? ["p.vue", `<template><div/></template>\n<script lang="ts">\n${rest}\n</script>\n`] : ["m.md", fenced(rest)],
          ["a.ts", withRegion(sharedB, i, `h("${VALUE}");`).join("\n")],
        ];
      };
      it.each<[string, Array<[string, string]>]>([
        ["a Vue copy, the region at the frame's first token", frameLayout("vue", 8)],
        ["a Vue copy, the region inside the frame", frameLayout("vue", 9)],
        ["a Vue copy, the region later inside the frame", frameLayout("vue", 10)],
        ["a Vue copy, the region just before the parting token", frameLayout("vue", 12)],
        ["a Markdown copy, the region at the frame's first token", frameLayout("md", 8)],
      ])("hides a value jscpd left out in the frame matched against %s", (_what, files) => {
        const { whole, documents } = regionRead(files);
        expect(whole.length).toBeGreaterThan(0);
        for (const text of [...whole, ...documents]) expect(text).not.toContain(VALUE);
      });
      it("prints a value jscpd left out one statement before that frame, compared against z.ts alone (the control)", () => {
        const { whole } = regionRead(frameLayout("vue", 7));
        expect(whole.some((text) => text.includes(`h("${VALUE}");`))).toBe(true);
      });

      // 444-S3-1 (b): the rest is found in r.ts up to the copy's last token, and the region just before that token is r.ts's
      // region in the same place, under `signingKey`. Printed on f02ee27db: a found place's gaps were joined only between its own
      // tokens. Plain in every copy it prints (the control), and so it does with one compared statement between.
      const endLayout = (region: string, last: string, between: string[] = []): Array<[string, string]> => {
        const body = (r: string, l: string): string[] => [...dense, ...Array.from({ length: 11 }, (_, j) => `l${j}=m(${j});`), "// jscpd:ignore-start", r, "// jscpd:ignore-end", ...between, l];
        return [
          ["z.ts", [...dense, "q=1;", "r=2;", "s=3;", "u=t+q+r+s;", "v=u*u;", "w=v-u;", "z=w/2;"].join("\n")],
          ["r.ts", fn("label", ["p=0;", ...body(region, "yy(9);").slice(6)])],
          ["a.ts", body(`h("${VALUE}");`, last).join("\n")],
        ];
      };
      it.each<[string, Array<[string, string]>]>([
        ["the last token a call", endLayout(NAMED_REGION, "zz(0);")],
        ["the last token a word", endLayout(NAMED_REGION, "zz;")],
        ["the last token an assignment", endLayout(NAMED_REGION, "x = 1;")],
        ["one compared statement between the region and the last token", endLayout(NAMED_REGION, "zz(0);", ["k9(1);"])],
      ])("hides a value jscpd left out beside a found rest that names it, %s", (_what, files) => {
        const { whole, documents } = regionRead(files);
        expect(whole.length).toBeGreaterThan(0);
        for (const text of [...whole, ...documents]) expect(text).not.toContain(VALUE);
      });
      it.each<[string, Array<[string, string]>]>([
        ["just before the last token", endLayout(`h("${VALUE}");`, "zz(0);")],
        ["one statement before the last token", endLayout(`h("${VALUE}");`, "zz(0);", ["k9(1);"])],
      ])("prints a value jscpd left out beside a found rest when no copy names it, %s (the control)", (_what, files) => {
        const { whole } = regionRead(files);
        expect(whole.some((text) => text.includes(`h("${VALUE}");`))).toBe(true);
      });

      // 444-S2-1: a jscpd:ignore region right after the code a.ts shares with z.ts. jscpd carries a.ts on through a copy of that
      // code and region in a Markdown, Vue or Svelte file, whose region holds the value under `signingKey`; that file gives no
      // tokens to search. On head fe96efc34 a.ts's h("<value>") printed in each: for Vue and Svelte the hidden part began at
      // the first token not covered, after the region; for Markdown jscpd ended the clone one token past the shared code, so
      // nothing was parted and the region lay before the copy's last token. `lead` puts one compared statement before it.
      const leftOutTail = (region: string, lead: string[]): string[] => [...lead, "l0=k(1); // jscpd:ignore-start", region, "l1=k(2); // jscpd:ignore-end", ...Array.from({ length: 9 }, (_, i) => `l${i + 2}=m(${i});`)];
      const leftOutLayout = (kind: "md" | "vue" | "svelte" | "ts", region: string, lead: string[] = []): Array<[string, string]> => {
        const body = fn("label", ["p=0;", ...dense.slice(6), ...leftOutTail(region, lead)]);
        const held: [string, string] = kind === "md" ? ["m.md", fenced(body)]
          : kind === "vue" ? ["p.vue", `<template><div/></template>\n<script lang="ts">\n${body}\n</script>\n`]
          : kind === "svelte" ? ["p.svelte", `<script lang="ts">\n${body}\n</script>\n<div>hi</div>\n`]
          : ["r.ts", body];
        return [["z.ts", [...dense, "q=1;", "r=2;", "s=3;", "u=t+q+r+s;", "v=u*u;", "w=v-u;", "z=w/2;"].join("\n")], held, ["a.ts", [...dense, ...leftOutTail(`h("${VALUE}");`, lead)].join("\n")]];
      };
      const SIGNING = `const signingKey = "${VALUE}";`;
      it.each<[string, Array<[string, string]>]>([
        ["a Markdown block, the region right after the shared code", leftOutLayout("md", SIGNING)],
        ["a Vue script block, the region right after the shared code", leftOutLayout("vue", SIGNING)],
        ["a Svelte script block, the region right after the shared code", leftOutLayout("svelte", SIGNING)],
        // The controls: one compared statement before the region (hidden on fe96efc34 as well: the region lay past the parted point).
        ["a Markdown block, one statement later", leftOutLayout("md", SIGNING, ["x0=n(7);"])],
        ["a Vue script block, one statement later", leftOutLayout("vue", SIGNING, ["x0=n(7);"])],
        ["a Svelte script block, one statement later", leftOutLayout("svelte", SIGNING, ["x0=n(7);"])],
      ])("hides a value jscpd left out beside a rest in %s, which names it", (_what, files) => {
        const { whole, documents } = regionRead(files);
        expect(whole.length).toBeGreaterThan(0);
        for (const text of [...whole, ...documents]) expect(text).not.toContain(VALUE);
      });
      it("names the reason in the quote when the region lies before the copy's last token", () => {
        const { whole } = regionRead(leftOutLayout("md", SIGNING));
        expect(whole.some((text) => text.includes("left out of its comparison (a jscpd:ignore region, or a comment in its weak mode) just before the copy's last token, where a compared file whose tokens this report could not read may hold the same text beside it, and that copy was not checked for a credential name"))).toBe(true);
      });
      // The rest in r.ts is found and walked, so its region is joined to a.ts's: with no name in it the value prints. One compared
      // statement comes first: with none, r.ts's own clone of z.ts ends one token past the shared code, its region is left out
      // there, and that hide reaches a.ts's joined region too.
      it("prints the value beside a rest in r.ts that the search walked, when no copy names it (the control)", () => {
        const { whole } = regionRead(leftOutLayout("ts", `h("${VALUE}");`, ["x0=n(7);"]));
        expect(whole.some((text) => text.includes(`h("${VALUE}");`))).toBe(true);
      });

      // Controls: with no credential name in any file the value prints, the rest's own copy or the plain copy being found for it.
      it.each<[string, Array<[string, string]>, Record<string, unknown> | undefined, readonly [string, string, string, string]]>([
        ["R.java's copy under no credential name and a plain copy in a fourth file, jscpd's defaults (Java)", layout("label", "D", true), undefined, JAVA],
        ["a plain copy in a fourth file and no R.java, a client minLines of 10 (Java)", layout(undefined, "D", false), MIN_LINES, JAVA],
        ["R.java's copy under no credential name, a client minLines of 10 (Java)", layout("label", undefined, false), MIN_LINES, JAVA],
        ["r.ts's copy under no credential name and a plain copy in a fourth file, jscpd's defaults (dense TypeScript)", denseLayout("label", "D"), undefined, TS],
        // A Markdown file of the comparison that holds none of the frame does not stop the search.
        ["r.ts's copy under no credential name and a Markdown file that holds none of the frame (dense TypeScript)", denseLayout("label", undefined, "ts", [UNRELATED_MD]), undefined, TS],
      ])("prints the value with %s", (_what, files, config, [pair, unnamed, , shown]) => {
        const { chained, whole, documents } = read(files, config, pair, unnamed);
        expect(chained).toBe(1);
        expect(whole.some((text) => text.includes(shown))).toBe(true);
        // The documents escape quote marks, so the value is looked for alone.
        if (pair === TS[0]) expect(documents.some((text) => text.includes(VALUE))).toBe(true);
      });
    });

    it("writes on every clone of a run how jscpd compared it, from the client's settings and jscpd's defaults", () => {
      const texts: Array<[string, string]> = [["A.java", held(WIDE, "value")], ["B.java", held(WIDE, "password")]];
      expect(scannedAt(texts, (report) => report.duplicates.map((dup) => dup.compared))).toEqual([{ mode: "mild", ignoreCase: false, minTokens: 50, ignorePattern: [], formatsExts: undefined, formatsNames: undefined }]);
      const client = { mode: "weak", ignoreCase: true, minTokens: 30, ignorePattern: ["zz+"], formatsExts: { java: ["java", "jav"] } };
      expect(scannedAt([...texts, [".jscpd.json", JSON.stringify(client)]], (report) => report.duplicates[0]!.compared)).toEqual({ ...client, formatsNames: undefined });
    });
  });
});

describe("duplicationSummary", () => {
  it("recomputes the percentage from every significant cluster, cross-file or self-file, excluding only the sub-threshold band (#232/#1095)", () => {
    // The 58-, 17- and 10-line clusters count — the self-file 17-liner among them, since #1095
    // scores it; only the 8-line tiny clone is excluded. round(10000 * 85/186) / 100 = 45.7.
    const summary = duplicationSummary(jscpdReport);
    expect(summary.duplicatedLines).toBe(85);
    expect(summary.percentage).toBe(45.7);
  });

  it("counts the dropped small-clone band separately without polluting the headline percentage (#365)", () => {
    const summary = duplicationSummary(jscpdReport);
    expect(summary.subThresholdCloneCount).toBe(1); // the tiny1.ts/tiny2.ts clone
    expect(summary.selfFileCloneCount).toBe(0); // the self-file 17-liner is scored now, not disclosed as a dropped band
  });
});

describe("JSCPD_IGNORE_GLOBS", () => {
  it("keeps only stable generated-file and dependency exclusions; directory output is contextual", () => {
    expect(JSCPD_IGNORE_GLOBS).toEqual(expect.arrayContaining(["**/node_modules/**", "**/.git/**"]));
    expect(JSCPD_IGNORE_GLOBS.some((g) => g.includes("database.types.ts"))).toBe(true);
    // A folder is left out only on evidence (the source inventory); the two universal stores are the only folder globs here.
    expect(JSCPD_IGNORE_GLOBS.filter((g) => g.endsWith("/**"))).toEqual(["**/node_modules/**", "**/.git/**"]);
    expect(JSCPD_IGNORE_GLOBS.some((g) => /(?:dist|vendor|demo)/.test(g))).toBe(false);
  });

  // GitLab#3179: jscpd compares every format it supports, so the generated files of other languages' code generators are
  // left out by name, each with the reason M4-SCOPE-00 prints. Each glob takes its generator's own name and leaves the
  // hand-written file beside it compared.
  it.each([
    ["**/*_pb2.py", "api/orders_pb2.py", "api/orders.py"],
    ["**/*_pb2_grpc.py", "api/orders_pb2_grpc.py", "api/orders_grpc.py"],
    ["**/*.pb.go", "gen/orders.pb.go", "svc/orders.go"],
    ["**/*.pb.go", "gen/orders_grpc.pb.go", "svc/orders_grpc.go"],
    ["**/*.pb.gw.go", "gen/orders.pb.gw.go", "gen/orders.gw.go"],
    ["**/zz_generated*.go", "apis/v1/zz_generated.deepcopy.go", "apis/v1/generated_types.go"],
    ["**/*.Designer.cs", "Forms/Main.Designer.cs", "Forms/Main.cs"],
    ["**/*.g.cs", "obj/App.g.cs", "App.cs"],
  ])("leaves out %s files such as %s and compares %s", (glob, generated, written) => {
    expect(JSCPD_IGNORE_GLOBS).toContain(glob);
    expect(JSCPD_DISCLOSED_GLOBS).toContain(glob);
    expect(JSCPD_GENERATED_GLOB_REASONS[glob]).toMatch(/generat|designer/i);
    expect(matchesGlob(glob, generated)).toBe(true);
    expect(JSCPD_IGNORE_GLOBS.some((g) => matchesGlob(g, written))).toBe(false);
  });

  it("names each such glob's reason in M4-SCOPE-00 beside its count", () => {
    const row = jscpdIgnoreScopeFinding([{ glob: "**/*_pb2.py", count: 2, example: "api/orders_pb2.py", reason: JSCPD_GENERATED_GLOB_REASONS["**/*_pb2.py"] }]);
    expect(row?.evidence).toContain("`**/*_pb2.py`: 2 files (e.g. api/orders_pb2.py) — Python code the protocol buffer compiler (protoc) generates");
  });
});

// GitLab#3179: the rows that say what M4 and M5 read on a target with no JavaScript or TypeScript.
describe("M4 and M5 rows on a target with no JavaScript or TypeScript (GitLab#3179)", () => {
  it("counts the files jscpd compared per format from its own report", () => {
    expect(comparedFilesByFormat({ statistics: { total: { percentage: 0, duplicatedLines: 0, lines: 68 }, formats: {
      python: { sources: { "app/a.py": {}, "app/b.py": {}, "app/c.py": {} } }, markdown: { sources: {} }, go: { sources: { "x.go": {} } },
    } }, duplicates: [] })).toEqual({ go: 1, python: 3 });
    expect(comparedFilesByFormat({ statistics: { total: { percentage: 0, duplicatedLines: 0, lines: 0 } }, duplicates: [] })).toBeUndefined();
  });

  it("says jscpd compared no file as a core step that did not run, not as a failure to complete", () => {
    const row = jscpdComparedNothingFinding();
    expect(row).toMatchObject({ id: "M4-99", coverageClass: "core-not-run", taxonomy: "M4 — Duplication", title: "M4 duplication scan (jscpd) compared no file" });
    expect(row.evidence).toContain("compared no file");
    expect(row.evidence).not.toContain("did not complete");
  });

  // GitLab#3199 (operator ruling 2026-12-20, "SQL and shell count"): every format jscpd's tokenizer names is classified here, so an
  // upgrade that adds one fails this test until the format is put in NON_CODE_FORMATS or listed as code below. An extension
  // shared between code and data (.edn under clojure, LaTeX .cls under apex, .gradle under groovy) leaves the format code.
  it("classifies every format jscpd's tokenizer knows as code or not, and counts only code as compared", () => {
    const jscpdPackage = realpathSync(resolve(dirname(fileURLToPath(import.meta.url)), "..", "node_modules", "jscpd", "package.json"));
    const tokenizer = createRequire(createRequire(jscpdPackage).resolve("@jscpd/finder"))("@jscpd/tokenizer") as { getSupportedFormats: () => string[] };
    const known = tokenizer.getSupportedFormats().sort();
    const code = ["abap", "actionscript", "ada", "apl", "applescript", "arduino", "asm6502", "aspnet", "autohotkey", "autoit", "basic", "bash", "batch", "bison", "brainfuck", "bro", "c", "c-header", "clike", "clojure", "coffeescript", "cpp", "cpp-header", "crystal", "csharp", "d", "dart", "docker", "eiffel", "elm", "erlang", "flow", "fortran", "fsharp", "gdscript", "glsl", "go", "graphql", "groovy", "haskell", "haxe", "icon", "inform7", "io", "j", "java", "javascript", "jolie", "jsx", "julia", "kotlin", "lisp", "livescript", "lolcode", "lua", "makefile", "matlab", "mel", "mizar", "monkey", "n4js", "nasm", "nim", "nix", "objectivec", "ocaml", "opencl", "oz", "parigp", "pascal", "perl", "php", "plsql", "powershell", "processing", "prolog", "protobuf", "pure", "python", "q", "qore", "r", "reason", "renpy", "rip", "ruby", "rust", "sas", "scala", "scheme", "smalltalk", "sql", "svelte", "swift", "tcl", "tsx", "typescript", "vbnet", "verilog", "vhdl", "vim", "visual-basic", "vue", "wasm", "xeora", "xquery", "abnf", "agda", "antlr4", "apex", "aql", "armasm", "astro", "awk", "bicep", "bnf", "cfml", "cfscript", "cmake", "cobol", "cypher", "dhall", "dot", "ebnf", "factor", "gcode", "hcl", "hlsl", "idris", "jq", "kusto", "lilypond", "linker-script", "llvm", "mongodb", "n1ql", "odin", "openqasm", "powerquery", "promql", "puppet", "purescript", "qsharp", "racket", "rego", "rescript", "robotframework", "shell-session", "smali", "solidity", "sparql", "stata", "typoscript", "unrealscript", "vala", "wgsl", "wolfram", "zig", "elixir", "gml", "ichigojam", "nsis", "xojo"];
    expect(code.filter((format) => !known.includes(format)), "formats listed as code that jscpd never names").toEqual([]);
    expect([...NON_CODE_FORMATS].filter((format) => !known.includes(format)), "formats listed as not code that jscpd never names").toEqual([]);
    expect(known.filter((format) => !code.includes(format) && !NON_CODE_FORMATS.has(format)), "a format jscpd names that is classified nowhere").toEqual([]);
    expect(code.filter((format) => NON_CODE_FORMATS.has(format)), "a format classified twice").toEqual([]);
    for (const format of ["typescript", "tsx", "javascript", "jsx", "python", "go", "csharp", "c-header", "sql", "bash", "powershell", "coffeescript", "pascal", "racket", "ada", "purescript", "plsql", "batch"]) expect(comparedProgrammingLanguage({ json: 3, [format]: 1 }), format).toBe(true);
    for (const only of [{}, { json: 3, yaml: 2 }, { markup: 1, css: 4, scss: 1, markdown: 2, toml: 1, ini: 1, json5: 1, "go-module": 1 }, { python: 0, json: 2 }] as Array<Record<string, number>>) expect(comparedProgrammingLanguage(only), JSON.stringify(only)).toBe(false);
  });

  it("says jscpd compared no file in a programming language as a core step that did not run, naming what it compared", () => {
    const row = jscpdComparedNoCodeFinding({ yaml: 2, json: 1 });
    expect(row).toMatchObject({ id: "M4-99", coverageClass: "core-not-run", taxonomy: "M4 — Duplication", title: "M4 duplication scan (jscpd) compared no file in a programming language" });
    expect(row.evidence).toContain("compared no file in a programming language");
    expect(row.evidence).toContain("it compared yaml 2 files, json 1 file");
    expect(row.evidence).not.toContain("duplicate block");
    // Clones found in those files are said to be listed, so the row never reads "nothing measured" beside a percentage (197-R1-1).
    expect(jscpdComparedNoCodeFinding({ yaml: 2 }, 1).evidence).toContain("The 1 duplicate block it found in those files is listed as findings");
    expect(jscpdComparedNoCodeFinding({ yaml: 2 }, 3).evidence).toContain("The 3 duplicate blocks it found in those files are listed as findings");
    expect(row.impact).toContain("not a finding of zero duplication in code");
  });

  it("makes M5-00 a method note that names what knip reads and the languages the app holds", () => {
    const row = knipNoJavaScriptSourceFinding({ python: 3, go: 1, "javascript/typescript": 0 });
    expect(row).toMatchObject({ id: "M5-00", coverageClass: "method-limit", taxonomy: "M5 — Slop / dead code" });
    expect(row.evidence).toContain("This app's product source holds no JavaScript or TypeScript file.");
    expect(row.evidence).toContain("Go 1 file, Python 3 files (4 source files in all)");
    expect(knipNoJavaScriptSourceFinding({}).evidence).toContain("It holds no Python, Go, Rust, C#, C or C++ source file either.");
    // The words a method note may not say about its own step (the method-limit wording rule).
    for (const text of [row.title, row.evidence, row.impact, row.fix]) {
      expect(text).not.toMatch(/\bnot[- ]assessed\b|\bnot (?:been )?run\b|\b(?:was|were|been|did|had) not read\b|\bskipped\b|\bnot applicable\b|\bcould not be\b/i);
    }
  });

  it("notes the near-miss layer's languages only when jscpd compared files in another language", () => {
    expect(divergedLanguageScopeFinding(12, { typescript: 10, tsx: 2, json: 4, markdown: 1, css: 3 })).toBeUndefined();
    // targets/sample-app's own shape: the shell script and SQL migrations of a JavaScript app are not its code in another language.
    expect(divergedLanguageScopeFinding(233, { typescript: 200, tsx: 33, bash: 1, sql: 9, yaml: 2 })).toBeUndefined();
    const row = divergedLanguageScopeFinding(0, { python: 3, go: 2, yaml: 1 })!;
    expect(row).toMatchObject({ id: "M4-LANG-00", coverageClass: "method-limit", taxonomy: "M4 — Duplication" });
    expect(row.evidence).toContain("compared 5 files in other languages for exact and renamed copies (Go 2 files, Python 3 files)");
    expect(row.evidence).toContain("of which this scan found none.");
    expect(divergedLanguageScopeFinding(1, { kotlin: 1, typescript: 1 })!.evidence).toContain("(Kotlin 1 file)");
    for (const text of [row.title, row.evidence, row.impact, row.fix]) {
      expect(text).not.toMatch(/\bnot[- ]assessed\b|\bnot (?:been )?run\b|\b(?:was|were|been|did|had) not read\b|\bskipped\b|\bnot applicable\b|\bcould not be\b/i);
    }
  });
});

// #1080: the ignore globs are never disclosed to the reader — this exercises the glob matcher and
// the M4-SCOPE-00 disclosure row built from it.
describe("matchesGlob (#1080)", () => {
  it("matches a build-artifact path via a leading **/ + trailing /** glob", () => {
    expect(matchesGlob("**/node_modules/**", "apps/main/node_modules/foo/bar.ts")).toBe(true);
    expect(matchesGlob("**/node_modules/**", "src/normal/file.ts")).toBe(false);
  });

  it("requires an exact basename match for a literal glob, not a substring", () => {
    expect(matchesGlob("**/database.types.ts", "src/database.types.ts")).toBe(true);
    expect(matchesGlob("**/database.types.ts", "src/foodatabase.types.ts")).toBe(false);
  });

  it("shows why generic demo globs cannot define product scope", () => {
    expect(matchesGlob("**/*demo*/**", "apps/demos/product-tour.tsx")).toBe(true);
    expect(matchesGlob("**/*demo*/**", "apps/main/src/app/api/reports/route.ts")).toBe(false);
  });
});

describe("jscpdIgnoreScopeFinding (#1080)", () => {
  it("returns undefined when nothing matched any disclosed glob", () => {
    const matches = JSCPD_DISCLOSED_GLOBS.map((glob) => ({ glob, count: 0 }));
    expect(jscpdIgnoreScopeFinding(matches)).toBeUndefined();
  });

  it("names the matched configured path, count, example, and exclusion reason", () => {
    const matches: JscpdGlobMatch[] = JSCPD_DISCLOSED_GLOBS.map((glob) => ({ glob, count: 0 }));
    matches.push({ glob: "**/.pnpm-store/**", count: 3, example: ".pnpm-store/v3/pkg/index.js", reason: "pnpm package store declared by workspace/package-manager metadata" });
    const finding = jscpdIgnoreScopeFinding(matches);
    expect(finding?.id).toBe("M4-SCOPE-00");
    expect(finding?.evidence).toContain(".pnpm-store/v3/pkg/index.js");
    expect(finding?.evidence).toContain("3 files");
    expect(finding?.evidence).toContain("pnpm package store");
  });

  it("names the entries covering the most files and counts the rest (GitLab#4091)", () => {
    const links = Array.from({ length: 1_500 }, (_, n) => ({ glob: `links/l${n}.ts`, count: 1, reason: `Source alias links/l${n}.ts resolves outside the selected source tree` }));
    const evidence = jscpdIgnoreScopeFinding([...links, { glob: "dist/**", count: 40, reason: "build output declared by package scripts" }])!.evidence;
    expect(evidence).toContain("`dist/**`: 40 files");
    expect(evidence.match(/`links\/l\d+\.ts`: 1 file/g)).toHaveLength(ROW_PATHS_NAMED - 1);
    expect(evidence).toContain(`and ${1_501 - ROW_PATHS_NAMED} more excluded path(s), covering ${1_500 - (ROW_PATHS_NAMED - 1)} file(s), are not named here`);
    expect(evidence).toContain("(1501 paths in all");
  });

  it("explains installation overlays as evidenced scope without granting directory-name exclusions", () => {
    const finding = jscpdIgnoreScopeFinding([{
      glob: "optional/overlay/**",
      count: 2,
      example: "optional/overlay/live/one.ts",
      reason: "2 staged overlay files are copied over backed-up live product files by optional/install.sh",
    }]);
    expect(finding?.evidence).toContain("exact evidenced paths");
    expect(finding?.evidence).toContain("optional/install.sh");
    expect(finding?.evidence).toContain("Directory names alone do not narrow");
    expect(finding?.impact).toContain("static installation-copy provenance");
  });
});

// GitLab #2316: the client's jscpd settings runJscpd did not apply reach the engagement report as an M4 disclosure row.
describe("jscpdSettingsFinding (#2316)", () => {
  const meta = {
    client: "Acme", subtitle: "q", date: "2026-11-27", commit: "abc1234", auditor: "Harvey", confidential: true,
    overallHealth: 7, tenantIsolation: "Verified", authModel: "x", headline: "h", scope: "s", methodology: "m", outOfScope: "o",
  };
  const htmlText = (html: string) => html.replace(/&quot;/g, '"').replace(/&amp;/g, "&").replace(/&#39;/g, "'").replace(/<[^>]*>/g, " ").replace(/\s+/g, " ");

  it("is absent when every setting was applied", () => {
    expect(jscpdSettingsFinding([])).toBeUndefined();
  });

  it("names each setting, and the rendered report carries the row whole", () => {
    const finding = jscpdSettingsFinding(["output", "store"])!;
    expect(finding).toMatchObject({ id: "M4-CONFIG-00", taxonomy: "M4 — Duplication", severity: "Info", title: "2 setting(s) in the project's jscpd configuration not applied" });
    expect(finding.evidence).toBe(`Settings in the project's jscpd configuration (.jscpd.json or the jscpd key of package.json) this scan did not apply: "output", "store". The duplication result was measured as if they were absent, because the scan chooses where the duplication engine reads and writes and which of its clones are reported.`);
    // A coverage-disclosure row renders as its id, title and evidence (the report's not-reached list), so the evidence
    // carries the whole statement.
    const html = htmlText(buildHtml({ meta, findings: [finding] }));
    expect(html).toContain(`M4-CONFIG-00 ${finding.title} — ${finding.evidence}`);
  });

  // GitLab #2395: the repository's .gitignore files above the audited folder are not applied; the row says so and what it means.
  it("names the ignore files above the audited folder, and the rendered report carries the row whole", () => {
    const finding = jscpdSettingsFinding([], [".gitignore", "apps/.gitignore"])!;
    expect(finding).toMatchObject({ id: "M4-CONFIG-00", title: "the ignore rules above the audited folder not applied" });
    expect(finding.evidence).toContain(`the ignore rules above it, inside the client's checkout, were not applied: ".gitignore", "apps/.gitignore" (paths from the checkout's root)`);
    expect(finding.evidence).not.toContain("Git repository");
    expect(finding.evidence).toContain("Build output, generated files or vendored code that those files ignore");
    expect(finding.evidence).toContain("raise the duplication percentage");
    expect(finding.evidence).not.toContain("jscpd configuration");
    expect(htmlText(buildHtml({ meta, findings: [finding] }))).toContain(`M4-CONFIG-00 ${finding.title} — ${finding.evidence}`);
  });

  // Operator ruling 2026-11-30: with no checkout folder known nothing above the folder was looked at, so nothing is asserted.
  it("says conditionally that rules above the folder, if any, were not applied when none were looked for, and the rendered report carries it", () => {
    const finding = jscpdSettingsFinding([], "unchecked")!;
    expect(finding).toMatchObject({ id: "M4-CONFIG-00", title: "the ignore rules above the audited folder not applied" });
    expect(finding.evidence).toContain("Ignore rules above the audited folder, if any exist, were not applied to this measurement, so build output, generated files or vendored code inside the folder may have been compared");
    expect(finding.evidence).not.toMatch(/\.gitignore|checkout|Git repository/);
    expect(finding.fix).toContain("audit from the checkout's root");
    expect(htmlText(buildHtml({ meta, findings: [finding] }))).toContain(`M4-CONFIG-00 ${finding.title} — ${finding.evidence}`);
    expect(jscpdSettingsFinding(["store"], "unchecked")!.evidence).toContain('this scan did not apply: "store".');
  });

  it("keeps both statements in one row when settings and ignore files are both unapplied, and bounds a long list", () => {
    const both = jscpdSettingsFinding(["store"], [".gitignore"])!;
    expect(both.title).toBe("1 setting(s) in the project's jscpd configuration and the ignore rules above the audited folder not applied");
    expect(both.evidence).toContain('this scan did not apply: "store".');
    expect(both.evidence).toContain(`the ignore rules above it, inside the client's checkout, were not applied: ".gitignore"`);
    const many = jscpdSettingsFinding([], Array.from({ length: 8 }, (_, i) => `d${i}/.gitignore`))!;
    expect(many.evidence).toContain(', and 3 more (paths from');
    expect(many.evidence).not.toContain("d5/.gitignore");
  });
});

// GitLab #2324: the knip settings quality-scan did not apply, and a refused one, reach the engagement report whole.
describe("knipSettingsFinding (#2324)", () => {
  const meta = {
    client: "Acme", subtitle: "q", date: "2026-11-28", commit: "abc1234", auditor: "Harvey", confidential: true,
    overallHealth: 7, tenantIsolation: "Verified", authModel: "x", headline: "h", scope: "s", methodology: "m", outOfScope: "o",
  };
  const htmlText = (html: string) => html.replace(/&quot;/g, '"').replace(/&amp;/g, "&").replace(/&#39;/g, "'").replace(/<[^>]*>/g, " ").replace(/\s+/g, " ");

  it("is absent when every setting was applied", () => {
    expect(knipSettingsFinding([])).toBeUndefined();
  });

  it("names the setting as an M5 disclosure, and the rendered report carries the row whole", () => {
    const finding = knipSettingsFinding(["treatConfigHintsAsErrors"])!;
    expect(finding).toMatchObject({ id: "M5-CONFIG-00", taxonomy: "M5 — Slop / dead code", severity: "Info", confidence: "N/A", title: "1 setting(s) in the project's knip configuration not applied" });
    expect(finding.evidence).toBe(`Settings in the project's knip configuration (a knip configuration file or the knip key of package.json) this scan did not apply: "treatConfigHintsAsErrors". The dead-code result was measured as if they were absent, because they decide only whether knip reports failure through its exit status, which this scan does not use.`);
    const html = htmlText(buildHtml({ meta, findings: [finding] }));
    expect(html).toContain(`M5-CONFIG-00 ${finding.title} — ${finding.evidence}`);
  });

  it("carries a refused setting's sentence through M5-00 into the rendered report", () => {
    const refusal = `the knip setting project "../knip-sibling/**/*.ts" holds "..", which this scan does not apply, so the dead-code pass was not run; write it inside the project, or remove it, in the project's knip configuration`;
    const finding = knipUnavailableFinding(`(repo root): ${refusal}`);
    const html = htmlText(buildHtml({ meta, findings: [finding] }));
    expect(html).toContain(`M5-00 ${finding.title} — knip did not complete: (repo root): ${refusal}`);
  });
});

// Real committed knip 5.88.1 `--reporter json` capture (see __fixtures__/knip/PROVENANCE.md): a
// mini TS project with one fully-dead file (src/dead.ts) and one reachable file whose value export
// (neverImported, line 4) and type export (UnusedType, line 9) are unreferenced (src/mixed.ts).
const knipReport = JSON.parse(
  readFileSync(fileURLToPath(new URL("./scan/__fixtures__/knip/knip-5.88.1-report.json", import.meta.url)), "utf8"),
) as KnipReport;

describe("knipToFindings", () => {
  it("reports a fully-unused file with a measured line count when supplied", () => {
    const findings = knipToFindings(knipReport, { "src/dead.ts": 12 });
    const fileFinding = findings.find((f) => f.location === "src/dead.ts");
    expect(fileFinding?.impact).toBe("Entire file (12 lines) is unreferenced.");
  });

  it("never fabricates a line count when none was measured", () => {
    const findings = knipToFindings(knipReport);
    const fileFinding = findings.find((f) => f.location === "src/dead.ts");
    expect(fileFinding?.impact).toBe("Entire file is unreferenced.");
  });

  it("keeps an inferred unused file review-tier and countable when the source graph still supports it (#1871)", () => {
    const path = "src/dead.ts";
    const findings = knipToFindings(knipReport, {}, new Set([path]), new Set(), new Set([path]));
    const fileFinding = findings.find((f) => f.location === path);
    expect(fileFinding).toMatchObject({ severity: "Low", confidence: "Review", precisionTier: "review" });
    expect(fileFinding?.evidence).toContain("Harvey-inferred entry points");
  });

  it("splits value exports (confirmed dead code) from exported types (review-tier), skipping clean files (#693)", () => {
    // A fully-used file never appears in knip's own report, so add an all-empty issue record for one
    // (the shape a merged/legacy report can still carry) to prove the transform emits no finding for it.
    const withCleanFile: KnipReport = {
      ...knipReport,
      issues: [...knipReport.issues, { file: "src/clean.ts", exports: [], types: [] }],
    };
    const findings = knipToFindings(withCleanFile);
    const valueExport = findings.find((f) => f.location === "src/mixed.ts" && f.confidence === "Confirmed");
    const typeExport = findings.find((f) => f.location === "src/mixed.ts" && f.confidence === "Review");
    // The unused VALUE export is confirmed dead code, grade-counted.
    expect(valueExport?.evidence).toContain("neverImported");
    expect(valueExport?.evidence).not.toContain("UnusedType");
    // The exported TYPE is a separate review-tier triage item, not "delete this dead code".
    expect(typeExport?.evidence).toContain("UnusedType");
    expect(typeExport?.title).toContain("Exported-but-unreferenced type");
    expect(findings.find((f) => f.location === "src/clean.ts")).toBeUndefined();
  });

  it("does not claim a precise line reduction for partial dead value exports", () => {
    const findings = knipToFindings(knipReport);
    const valueExport = findings.find((f) => f.location === "src/mixed.ts" && f.confidence === "Confirmed");
    expect(valueExport?.impact).toContain("manual look");
  });

  it("tags files and value exports at high precision, but exported types at review tier — not grade-counted (#693)", () => {
    const findings = knipToFindings(knipReport);
    const highTier = findings.filter((f) => f.precisionTier === "high");
    const reviewTier = findings.filter((f) => f.precisionTier === "review");
    // The unused file and the value export stay high/confirmed.
    expect(highTier.every((f) => f.confidence === "Confirmed")).toBe(true);
    expect(highTier.some((f) => f.location === "src/dead.ts")).toBe(true);
    // The exported type is review-tier and does NOT tell the reader to delete it.
    expect(reviewTier).toHaveLength(1);
    expect(reviewTier[0]?.confidence).toBe("Review");
    expect(reviewTier[0]?.fix).not.toContain("Delete");
    expect(reviewTier[0]?.fix).toContain("export");
  });

  // #1101: M5 ids are positional, so before the sort they named a POSITION in knip's output rather
  // than a finding — and knip's order is not stable run-to-run (MEASURED 2026-07-26: 8 identical
  // `pnpm quality-scan targets/calibration` runs produced 3 distinct orderings). M4 and M5 each
  // invoke quality-scan separately, so the two invocations minted the same id for two different
  // findings and the assembled deliverable was rejected for duplicate ids. Deliberately exercises
  // only the pure transform, so it cannot depend on which deps happen to be installed.
  it("assigns each id from the finding, not from knip's emission order (#1101)", () => {
    // The real shape: sibling routes whose rows are identical apart from their location, which knip
    // emits in either order, plus two unreferenced files in either order.
    const report = (order: string[]): KnipReport => ({
      files: [...order],
      issues: order.map((file) => ({ file, exports: [], types: [], unlisted: [{ name: "jsonwebtoken", line: 1 }] })),
    });
    const rows = (r: KnipReport): string[][] => knipToFindings(r).map((f) => [f.id, f.location, f.title]);
    expect(rows(report(["app/api/b/route.ts", "app/api/a/route.ts"]))).toEqual(rows(report(["app/api/a/route.ts", "app/api/b/route.ts"])));
    // And each id names the same finding whichever order arrived — not merely a matching pair of lists.
    expect(rows(report(["app/api/b/route.ts", "app/api/a/route.ts"])).map((r) => `${r[0]}=${r[1]}`)).toEqual([
      "M5-01=app/api/a/route.ts",
      "M5-02=app/api/b/route.ts",
      "M5-03=app/api/a/route.ts",
      "M5-04=app/api/b/route.ts",
    ]);
  });
});

// #1050: knip's unused-dependency verdicts come from the resolved import graph, so a scope whose
// own config and plugins could not be loaded (#696/#810) never saw the config files that reference
// build-time deps. Those rows must be review candidates, not a confident "delete this".
describe("knipToFindings — unused dependencies (#1050)", () => {
  const depReport: KnipReport = {
    files: [],
    issues: [{ file: "package.json", exports: [], types: [], dependencies: [{ name: "left-pad", line: 6 }], devDependencies: [{ name: "rimraf", line: 10 }] }],
  };

  it("reports prod and dev unused deps as separate findings, confirmed when the scope resolved", () => {
    const findings = knipToFindings(depReport);
    expect(findings).toHaveLength(2);
    expect(findings.every((f) => f.confidence === "Confirmed" && f.precisionTier === "high")).toBe(true);
    expect(findings.find((f) => f.title.includes("Unused dependencies"))?.evidence).toContain("left-pad");
    expect(findings.find((f) => f.title.includes("Unused devDependencies"))?.evidence).toContain("rimraf");
  });

  it("drops to review tier for a scope whose config/plugins could not be resolved", () => {
    const findings = knipToFindings(depReport, {}, new Set(), new Set(["package.json"]));
    expect(findings.every((f) => f.confidence === "Review" && f.precisionTier === "review")).toBe(true);
    expect(findings.every((f) => f.severity === "Low")).toBe(true);
    expect(findings[0]?.fix).toContain("Install the target's dependencies");
  });

  it("keeps manifest-only dependency candidates visible but informational until the full tier runs (#1871)", () => {
    const findings = knipToFindings(
      depReport,
      {},
      new Set(),
      new Set(),
      new Set(["package.json"]),
    );
    expect(findings.every((f) => f.confidence === "Review" && f.precisionTier === "review" && f.severity === "Info")).toBe(true);
    expect(findings.every((f) => f.evidence.includes("no lockfile-backed resolved surface"))).toBe(true);
  });

  it.each([
    { evidence: "lockfile-backed source graph", files: 1, unresolvedDependencySurface: false, expectedCounted: 5 },
    { evidence: "manifest-only graph after no-lock install failure", files: 0, unresolvedDependencySurface: true, expectedCounted: 1 },
  ])("classifies reduced-tier evidence from the available $evidence, not a target name", ({ files, unresolvedDependencySurface, expectedCounted }) => {
    const packagePath = "package.json";
    const report: KnipReport = {
      files: files ? ["src/dead.ts"] : [],
      issues: [
        { file: "src/live.ts", exports: [{ name: "deadExport", line: 2 }], types: [] },
        {
          file: packagePath,
          exports: [],
          types: [],
          dependencies: [{ name: "runtime-package", line: 4 }],
          devDependencies: [{ name: "build-package", line: 8 }],
          binaries: [{ name: "build-cli" }],
        },
      ],
    };
    const inferredFiles = files ? new Set(["src/dead.ts"]) : new Set<string>();
    const unresolvedDeps = new Set([packagePath]);
    const manifestOnly = unresolvedDependencySurface ? new Set([packagePath]) : new Set<string>();
    const findings = knipToFindings(report, {}, inferredFiles, unresolvedDeps, manifestOnly);
    expect(findings.filter((finding) => finding.severity !== "Info")).toHaveLength(expectedCounted);
    const packageRows = findings.filter((finding) => finding.location === packagePath);
    expect(packageRows).toHaveLength(3);
    expect(packageRows.every((finding) => finding.severity === (unresolvedDependencySurface ? "Info" : "Low"))).toBe(true);
  });

  it("keeps resolver-contingent unlisted imports informational while runtime imports remain counted", () => {
    const report: KnipReport = {
      files: [],
      issues: [
        { file: "tests/api.spec.ts", exports: [], types: [], unlisted: [{ name: "@workspace/types", line: 1 }] },
        { file: "src/runtime.ts", exports: [], types: [], unlisted: [{ name: "runtime-package", line: 1 }] },
      ],
    };
    const findings = knipToFindings(report, {}, new Set(), new Set(), new Set(), new Set(["tests/api.spec.ts"]));
    expect(findings.find((finding) => finding.location === "tests/api.spec.ts")).toMatchObject({
      severity: "Info",
      confidence: "Review",
      precisionTier: "review",
    });
    expect(findings.find((finding) => finding.location === "src/runtime.ts")).toMatchObject({
      severity: "Medium",
      confidence: "Confirmed",
      precisionTier: "high",
    });
  });
});

describe("unlistedImportNeedsResolvedConfig — degraded resolver evidence", () => {
  const issue = (file: string, name: string) => ({ file, exports: [], types: [], unlisted: [{ name, line: 1 }] });
  const workspaceNames = new Set(["@workspace/ui", "@workspace/types", "@workspace/env"]);

  it("identifies config and type-only references whose package verdict needs disabled resolver context", () => {
    expect(unlistedImportNeedsResolvedConfig(issue("tailwind.config.ts", "@workspace/ui"), `const ui = require("@workspace/ui");`, workspaceNames)).toBe(true);
    expect(
      unlistedImportNeedsResolvedConfig(
        issue("tests/api.spec.ts", "@workspace/types"),
        `import type { Api } from "@workspace/types/api";\nexport const value: Api | undefined = undefined;\n`, workspaceNames,
      ),
    ).toBe(true);
    expect(
      unlistedImportNeedsResolvedConfig(
        issue("src/env.ts", "@workspace/env"),
        `/// <reference types="@workspace/env/process.d.ts" />\nexport const env = process.env;\n`, workspaceNames,
      ),
    ).toBe(true);
  });

  it("does not demote runtime source imports or mixed runtime/type rows", () => {
    expect(unlistedImportNeedsResolvedConfig(issue("src/runtime.ts", "@workspace/ui"), `import value from "@workspace/ui";`, workspaceNames)).toBe(false);
    expect(unlistedImportNeedsResolvedConfig(issue("tailwind.config.ts", "external-plugin"), `import plugin from "external-plugin";`, workspaceNames)).toBe(false);
    expect(
      unlistedImportNeedsResolvedConfig(
        { file: "src/mixed.ts", exports: [], types: [], unlisted: [{ name: "types-only", line: 1 }, { name: "runtime-package", line: 2 }] },
        `import type { T } from "types-only";\nimport value from "runtime-package";\n`, workspaceNames,
      ),
    ).toBe(false);
  });
});

// #1080: the six IssueRecords keys #1050 left dropped at the KnipIssue type boundary — MEASURED
// against knip 5.88.1's json reporter (node_modules/knip/dist/reporters/json.js). Not captured tool
// output; hand-built to cover each new category's own emission path.
describe("knipToFindings — #1080 (unlisted/unresolved/duplicates/enumMembers/optionalPeerDependencies/catalog/binaries/owners)", () => {
  const report: KnipReport = {
    files: [],
    issues: [
      {
        file: "src/lib/report.ts",
        owners: [{ name: "@team-platform" }],
        exports: [],
        types: [],
        unlisted: [{ name: "chalk", line: 2 }],
        unresolved: [{ name: "./missing-module", line: 4 }],
        duplicates: [[{ name: "helper", line: 5 }, { name: "default", line: 5 }]],
        enumMembers: { Status: [{ name: "ARCHIVED", line: 9 }] },
        optionalPeerDependencies: [{ name: "react-dom", line: 1 }],
        catalog: [{ name: "typescript", line: 1 }],
        binaries: [{ name: "some-cli" }],
      },
    ],
  };

  it("reports an unlisted import as a supply-chain-flagged Medium finding", () => {
    const findings = knipToFindings(report);
    const f = findings.find((r) => r.title.includes("Unlisted import"));
    expect(f?.severity).toBe("Medium");
    expect(f?.evidence).toContain("chalk");
    expect(f?.impact).toContain("supply-chain");
    expect(f?.impact).toContain("@team-platform"); // owners enrichment threaded through
  });

  it("reports an unresolved import as a broken-import finding", () => {
    const findings = knipToFindings(report);
    const f = findings.find((r) => r.title.includes("Unresolved import"));
    expect(f?.severity).toBe("Medium");
    expect(f?.evidence).toContain("./missing-module");
  });

  it("reports duplicate exports of the same symbol", () => {
    const findings = knipToFindings(report);
    const f = findings.find((r) => r.title.includes("Duplicate export"));
    expect(f?.evidence).toContain("helper / default");
  });

  it("reports unused enum members", () => {
    const findings = knipToFindings(report);
    const f = findings.find((r) => r.title.includes("Unused enum member"));
    expect(f?.evidence).toContain("Status.ARCHIVED");
  });

  it("reports unused optional peer dependencies and catalog entries as separate findings", () => {
    const findings = knipToFindings(report);
    expect(findings.find((r) => r.title.includes("optional peer dependency"))?.evidence).toContain("react-dom");
    expect(findings.find((r) => r.title.includes("catalog"))?.evidence).toContain("typescript");
  });

  it("reports an unused declared binary at review tier", () => {
    const findings = knipToFindings(report);
    const f = findings.find((r) => r.title.includes("binary"));
    expect(f?.evidence).toContain("some-cli");
    expect(f?.precisionTier).toBe("review");
  });

  it("does not present config-dependent package metadata as actionable in the degraded source tier (#1871)", () => {
    const findings = knipToFindings(report, {}, new Set(), new Set(), new Set(["src/lib/report.ts"]));
    const configDependent = findings.filter((f) =>
      f.title.includes("optional peer") || f.title.includes("catalog") || f.title.includes("binary"),
    );
    expect(configDependent).toHaveLength(3);
    expect(configDependent.every((f) => f.severity === "Info" && f.confidence === "Review" && f.precisionTier === "review")).toBe(true);
    expect(configDependent.every((f) => f.fix.includes("full Knip tier"))).toBe(true);
    expect(findings.find((f) => f.title.includes("Unlisted import"))).toMatchObject({ severity: "Medium", confidence: "Confirmed" });
    expect(findings.find((f) => f.title.includes("Duplicate export"))).toMatchObject({ severity: "Low", confidence: "Confirmed" });
  });

  it("emits nothing for any of the six categories when absent (back-compat with a merged/legacy report)", () => {
    const bare: KnipReport = { files: [], issues: [{ file: "src/clean.ts", exports: [], types: [] }] };
    expect(knipToFindings(bare)).toEqual([]);
  });
});

// #226: dead code in auth/guard/security paths is a stronger signal than routine slop — the
// atc cross-tenant Critical was preceded by exactly this shape (a guard helper written and never
// wired in). Not shaped from a captured knip run; hand-built to cover the elevation paths.
const securityKnipReport: KnipReport = {
  files: ["src/middleware/AuthGuard.tsx", "src/blog/authors.ts"],
  issues: [
    {
      file: "lib/security/guards.ts",
      exports: [{ name: "requireTenantMatch", line: 3 }],
      types: [],
    },
  ],
};

describe("knipToFindings — security-path elevation (#226)", () => {
  it("elevates unused exports in a security-relevant file above routine Low and cross-links the authz review", () => {
    const findings = knipToFindings(securityKnipReport);
    const guard = findings.find((f) => f.location === "lib/security/guards.ts");
    expect(guard?.severity).toBe("Medium");
    expect(guard?.impact).toContain("authz");
    expect(guard?.impact).toContain("M1 authorization review");
  });

  it("elevates a fully-unused file in an auth/guard path, including camelCase/PascalCase names", () => {
    const findings = knipToFindings(securityKnipReport, { "src/middleware/AuthGuard.tsx": 40 });
    const authGuard = findings.find((f) => f.location === "src/middleware/AuthGuard.tsx");
    expect(authGuard?.severity).toBe("Medium");
    expect(authGuard?.impact).toContain("authorization is actually enforced");
  });

  it("does not false-positive elevate a file that merely contains 'auth' as a substring (authors.ts)", () => {
    const findings = knipToFindings(securityKnipReport);
    const authors = findings.find((f) => f.location === "src/blog/authors.ts");
    expect(authors?.severity).toBe("Low");
  });

  it("leaves routine (non-security-path) unused exports at Low, unchanged", () => {
    const findings = knipToFindings(knipReport);
    const mixed = findings.find((f) => f.location === "src/mixed.ts");
    expect(mixed?.severity).toBe("Low");
  });
});

// #223: a knip failure (e.g. target's node_modules isn't installed) must not crash the whole
// quality-scan and drop M4's jscpd findings — the CLI substitutes this disclosure finding instead.
describe("knipUnavailableFinding", () => {
  it("discloses the M5 coverage gap without claiming zero dead code", () => {
    const finding = knipUnavailableFinding("Cannot find module 'vitest/config'");
    expect(finding.severity).toBe("Info");
    expect(finding.confidence).toBe("N/A");
    expect(finding.taxonomy).toContain("M5");
    expect(finding.evidence).toContain("Cannot find module 'vitest/config'");
    expect(finding.impact).toContain("incomplete");
  });
});

// #505: the M4 mirror — a jscpd timeout/crash on one workspace of a monorepo target must not drop
// the other workspaces' duplication findings, so the CLI substitutes this disclosure instead of
// crashing the whole run.
describe("jscpdUnavailableFinding", () => {
  it("discloses the M4 coverage gap, distinct from the M4-00 sub-threshold meta row, without claiming zero duplication", () => {
    const finding = jscpdUnavailableFinding("apps/rag: did not complete within 120s (timed out)");
    expect(finding.id).toBe("M4-99");
    expect(finding.id).not.toBe("M4-00");
    expect(finding.severity).toBe("Info");
    expect(finding.confidence).toBe("N/A");
    expect(finding.taxonomy).toContain("M4");
    expect(finding.evidence).toContain("apps/rag: did not complete within 120s (timed out)");
    expect(finding.impact).toContain("incomplete");
  });
});

// GitLab#4091: a tree can hold thousands of links that are not followed, and a row that names each one is too long to carry.
describe("sourceGapEntries (GitLab#4091)", () => {
  const alias = (n: number) => ({ kind: "source-alias" as const, path: `links/l${n}.ts`, reason: `Source alias links/l${n}.ts resolves outside the selected source tree` });
  const unreadable = { kind: "unreadable" as const, path: "locked/", reason: "the audit could not list this directory" };
  const config = { path: "tsconfig.json", reason: "TypeScript configuration is not statically readable" };

  it("names ROW_PATHS_NAMED source aliases and counts the rest, whatever their number", () => {
    for (const total of [ROW_PATHS_NAMED + 1, 1_500, 5_000]) {
      const entries = sourceGapEntries(Array.from({ length: total }, (_, n) => alias(n)));
      expect(entries).toHaveLength(ROW_PATHS_NAMED + 1);
      expect(entries.at(-1)).toBe(`${total - ROW_PATHS_NAMED} more source alias(es) are not named here (${total} in all), so that this row stays short enough to read; what they lead to is not assessed either`);
    }
  });

  it("keeps every gap that is not a source alias, before and after the bound, and adds no count at or under it", () => {
    const aliases = Array.from({ length: ROW_PATHS_NAMED }, (_, n) => alias(n));
    expect(sourceGapEntries(aliases)).toHaveLength(ROW_PATHS_NAMED);
    expect(sourceGapEntries(aliases).join("; ")).not.toContain("not named here");
    const mixed = sourceGapEntries([config, ...aliases, alias(ROW_PATHS_NAMED), unreadable]);
    expect(mixed).toHaveLength(ROW_PATHS_NAMED + 3);
    expect(mixed[0]).toBe(`${config.path}: ${config.reason}`);
    expect(mixed.at(-2)).toBe(`${unreadable.path}: ${unreadable.reason}`);
    expect(mixed.at(-1)).toMatch(/^1 more source alias\(es\)/);
  });
});

// GitLab#4210: a bound on how many gaps a row names is not enough while one name, one gap kind or one shared gap per
// workspace can still make the row pass run-audit's capture limit.
describe("the gaps a quality-scan row names (GitLab#4210)", () => {
  const gaps = (total: number) => Array.from({ length: total }, (_, n) => ({ path: `p${n}/tsconfig.json`, reason: "TypeScript configuration is not statically readable" }));

  it.each([undefined, "unreadable", "source-alias"] as const)("names ROW_PATHS_NAMED gaps of kind %s and states how many there are", (kind) => {
    for (const total of [ROW_PATHS_NAMED + 1, 3_000]) {
      const entries = sourceGapEntries(gaps(total).map((gap) => ({ ...gap, kind })));
      expect(entries).toHaveLength(ROW_PATHS_NAMED + 1);
      expect(entries.at(-1)).toContain(`${total - ROW_PATHS_NAMED} more `);
      expect(entries.at(-1)).toContain(`(${total} in all)`);
    }
  });

  it("writes a gap that many workspaces share once, and counts the workspaces of the gaps it does not name", () => {
    const scopes = Array.from({ length: 200 }, (_, n) => `packages/w${n}`);
    const shared = scopes.flatMap((scope) => Array.from({ length: 30 }, (_, n) => ({ scope, kind: "source-alias", key: `l${n}`, reason: `l${n}: not assessed` })));
    const entries = gapEntries(shared);
    // The 20 named gaps cover the same workspaces, so their names are written once for all of them.
    expect(entries).toHaveLength(2);
    const list = `${scopes.slice(0, ROW_PATHS_NAMED).join(", ")}, and ${200 - ROW_PATHS_NAMED} more (200 workspaces in all)`;
    expect(entries[0]).toBe(`${list}: ${Array.from({ length: ROW_PATHS_NAMED }, (_, n) => `l${n}: not assessed`).join("; ")}`);
    expect(entries.at(-1)).toContain("10 more source alias(es) are not named here (30 in all, across 200 workspace(s))");
    // One gap of each workspace's own stays its own entry, up to the bound.
    const own = gapEntries(scopes.map((scope) => ({ scope, kind: "knip-failure", reason: `${scope} stopped` })));
    expect(own).toHaveLength(ROW_PATHS_NAMED + 1);
    expect(own[0]).toBe("packages/w0: packages/w0 stopped");
    expect(own.at(-1)).toContain("180 more knip-failure gap(s) are not named here (200 in all, across 200 workspace(s))");
  });

  it("keeps two gaps that print alike apart, so neither leaves the count", () => {
    expect(gapEntries([{ kind: "configuration", key: "a", reason: "same" }, { kind: "configuration", key: "b", reason: "same" }])).toEqual(["same", "same"]);
    expect(rowScopes(["apps/web"])).toBe("apps/web");
  });

  it("bounds the printed length of a name and says how much is not shown", () => {
    const long = `${"d".repeat(3_900)}/l0.ts`;
    const [entry] = sourceGapEntries([{ kind: "source-alias", path: long, reason: `Source alias ${long} resolves outside the selected source tree` }]);
    expect(entry!.length).toBeLessThan(ROW_NAME_CHARS + ROW_TEXT_CHARS + 100);
    expect(entry).toContain("characters not shown");
    expect(entry).toContain("/l0.ts resolves outside the selected source tree");
    expect(rowScopes([long]).length).toBeLessThan(ROW_NAME_CHARS + 50);
    const row = jscpdIgnoreScopeFinding([{ glob: long, count: 1, example: long, reason: long }])!;
    expect(row.evidence.length).toBeLessThan(2 * ROW_NAME_CHARS + ROW_TEXT_CHARS + 500);
    // A character of two code units at the cut is kept whole or left out.
    expect(rowText(`a${"\u{1F600}".repeat(200)}`, ROW_NAME_CHARS)).not.toMatch(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/);
  });

  it("counts the workspaces of a kind over all of its gaps, the named ones included", () => {
    const gaps = Array.from({ length: 25 }, (_, n) => ({ scope: `apps/a${n}`, kind: "excluded-workspace", key: `a${n}`, reason: "not assessed" }));
    expect(gapEntries(gaps).at(-1)).toContain("5 more excluded-workspace gap(s) are not named here (25 in all, across 25 workspace(s))");
  });

  // Cut first, the half of a credential left at the edge of the cut matches no rule and no held value.
  it.each(["head", "tail"] as const)("masks a credential-shaped and a held name before the cut at the %s can split them", (edge) => {
    const held = "Zq8vHeld4Value7Kd2mNx5Rt9Lp3Bw6";
    const word = "quiet-harbor-meadow-lantern";
    const shaped = `ghp_${"A1b2C3d4E5f6G7h8I9j0".repeat(2).slice(0, 36)}`;
    // A terminal control inside a value hides it from a reading that does not drop controls first.
    const broken = (value: string): string => `${value.slice(0, 6)}\u0001${value.slice(6)}`;
    const cases = [
      { written: shaped, value: shaped, env: held, names: 20 },
      { written: held, value: held, env: held, names: 20 },
      { written: broken(held), value: held, env: held, names: 20 },
      { written: broken(shaped), value: shaped, env: held, names: 20 },
      // A held word stays in a short name; a later pass hides it in one past 512 characters.
      { written: word, value: word, env: word, names: 200 },
    ];
    try {
      for (const { written, value, env, names } of cases) {
        vi.stubEnv("ACME_API_KEY", env);
        const around = "x/".repeat(30);
        // The secret straddles the cut: 12 of its characters on one side of it.
        const pad = "y".repeat(ROW_NAME_CHARS / 2 - 12 - 1);
        const name = edge === "head" ? `${pad}/${written}/${around.repeat(names)}` : `${around.repeat(names)}/${written}/${pad}`;
        const printed = stripTerminalControls(rowText(name, ROW_NAME_CHARS));
        expect(printed, written).toContain("characters not shown");
        expect(printed, written).not.toContain(value.slice(0, 11));
        expect(printed, written).not.toContain(value.slice(-11));
      }
    } finally {
      vi.unstubAllEnvs();
    }
  });
});

// #580: knip completing without error is not proof its entry resolution was correct — on a Vite
// target whose plugin didn't auto-activate, knip falls back to default index.*-only resolution and
// can report most of src/ as unused. Ratios below are the numbers MEASURED (2026-07-18) against a
// real synthetic Vite fixture: a mis-resolved run (no `vite` install) reported 5/7 = 71% of scanned
// files unused; the same fixture with `vite` genuinely installed dropped to 4/7 with vite.config.ts
// correctly excluded from the unused list.
describe("knipEntryUncertainReason (#580)", () => {
  it("discloses on an implausibly high unused-file ratio, even with vite resolvable", () => {
    const report: KnipReport = { files: ["vite.config.ts", "src/utils/b.ts", "src/utils/c.ts", "src/utils/d.ts", "src/utils/e.ts"], issues: [] };
    const reason = knipEntryUncertainReason(report, 7, true, true);
    expect(reason).toContain("5/7 source files");
    expect(reason).toContain("71%");
    expect(reason).toContain("mis-resolved entry points");
  });

  it("discloses when vite entry markers are present but vite isn't resolvable from the scope, even at a low ratio", () => {
    const report: KnipReport = { files: ["src/one-stale-file.ts"], issues: [] };
    const reason = knipEntryUncertainReason(report, 20, true, false);
    expect(reason).toContain("vite.config.*/index.html");
    expect(reason).toContain("isn't resolvable");
  });

  it("does not fire on a normal, well-resolved Vite target (low ratio, vite resolvable)", () => {
    const report: KnipReport = { files: ["src/utils/orphan.ts"], issues: [] };
    const reason = knipEntryUncertainReason(report, 8, true, true);
    expect(reason).toBeUndefined();
  });

  it("does not fire on a non-Vite target with no entry markers, even at a high ratio, below the minimum-file floor", () => {
    // Too few scanned files for the ratio to mean anything (MIN_FILES_FOR_RATIO_SIGNAL guard) and
    // no Vite markers at all — nothing here should read as "Vite entry resolution uncertain".
    const report: KnipReport = { files: ["a.ts", "b.ts", "c.ts"], issues: [] };
    const reason = knipEntryUncertainReason(report, 3, false, true);
    expect(reason).toBeUndefined();
  });
});

// #931: jscpd writing no report is ambiguous between #505's genuine "<2 comparable files" clean
// zero and jscpd analysing nothing on a real target (measured on documenso/documenso: the same
// commit/flags scored 0 findings at one absolute clone path and 1,256 at another). This is the
// pre-fix regression: a bare `< 2 ? clean zero : clean zero` would report the same silent zero for
// both, exactly the "an unstated limitation reads as a clean bill of health" failure CLAUDE.md
// forbids.
describe("jscpdAnalysedNothingReason (#931)", () => {
  it("does not fire when the scope genuinely has fewer than 2 comparable source files", () => {
    expect(jscpdAnalysedNothingReason(0)).toBeUndefined();
    expect(jscpdAnalysedNothingReason(1)).toBeUndefined();
  });

  it("discloses a coverage gap when jscpd wrote no report despite >=2 comparable source files", () => {
    const reason = jscpdAnalysedNothingReason(3395);
    expect(reason).toBeDefined();
    expect(reason).toContain("3395");
    expect(reason).toContain("analysed nothing");
  });
});

// #810: the reduced-mode disclosure — knip couldn't load the target's config (no node_modules), so
// M5 re-ran with plugins disabled. A distinct row from both M5-00 (didn't complete) and M5-99
// (completed but untrustworthy), because the cause and remediation differ.
describe("knipReducedTierFinding (#810)", () => {
  it("discloses the reduced no-deps run as M5-98, distinct from the M5-00 gap and M5-99 uncertain rows", () => {
    const finding = knipReducedTierFinding("apps/web: Cannot find module '@vitejs/plugin-react'");
    expect(finding.id).toBe("M5-98");
    expect(finding.id).not.toBe("M5-00");
    expect(finding.id).not.toBe("M5-99");
    expect(finding.severity).toBe("Info");
    expect(finding.confidence).toBe("N/A");
    expect(finding.taxonomy).toContain("M5");
    expect(finding.evidence).toContain("@vitejs/plugin-react");
    expect(finding.evidence).toContain("plugins disabled");
    // tells the operator how to get confirmed (non-review) findings back
    expect(finding.fix).toContain("dependencies");
  });
});

describe("knipEntryUncertainFinding (#580)", () => {
  it("discloses the uncertainty as a distinct row from M5-00 (did-not-complete)", () => {
    const finding = knipEntryUncertainFinding("apps/web: 5/7 source files (71%) reported unused — implausibly high, a signal of mis-resolved entry points rather than genuine dead code");
    expect(finding.id).toBe("M5-99");
    expect(finding.id).not.toBe("M5-00");
    expect(finding.severity).toBe("Info");
    expect(finding.confidence).toBe("N/A");
    expect(finding.taxonomy).toContain("M5");
    expect(finding.evidence).toContain("apps/web: 5/7 source files");
    expect(finding.impact).toContain("may be significantly over- or under-stated");
  });
});

// #505: quality-scan runs jscpd/knip per workspace on a monorepo target, then merges their reports
// back into one before the existing (already-tested) jscpdToFindings/knipToFindings transforms run.
describe("mergeJscpdReports (#505)", () => {
  it("concatenates duplicates and sums the line totals from every workspace's report", () => {
    const a: JscpdReport = { statistics: { total: { percentage: 10, duplicatedLines: 20, lines: 200 } }, duplicates: [jscpdReport.duplicates[0]!] };
    const b: JscpdReport = { statistics: { total: { percentage: 5, duplicatedLines: 5, lines: 100 } }, duplicates: [jscpdReport.duplicates[1]!] };
    const merged = mergeJscpdReports([a, b]);
    expect(merged.duplicates).toEqual([a.duplicates[0], b.duplicates[0]]);
    expect(merged.statistics.total.lines).toBe(300);
    expect(merged.statistics.total.duplicatedLines).toBe(25);
  });

  // GitLab #2469: one workspace whose credential-file listing failed hides every preview of the merge, in either order.
  it("keeps a failed credential-file listing of any one run, whatever the other runs listed", () => {
    const listed: JscpdReport = { statistics: { total: { percentage: 0, duplicatedLines: 0, lines: 1 } }, duplicates: [], credentialFilesInTarget: ["config/secrets.ts"] };
    const unlisted: JscpdReport = { statistics: { total: { percentage: 0, duplicatedLines: 0, lines: 1 } }, duplicates: [], credentialFilesUnlisted: true };
    for (const runs of [[listed, unlisted], [unlisted, listed]]) {
      expect(mergeJscpdReports(runs).credentialFilesUnlisted).toBe(true);
      expect(mergeJscpdReports(runs).credentialFilesInTarget).toBeUndefined();
    }
    expect(mergeJscpdReports([listed, listed]).credentialFilesUnlisted).toBeUndefined();
  });

  it("merging zero reports (every workspace gapped out) yields an empty, valid report", () => {
    const merged = mergeJscpdReports([]);
    expect(merged.duplicates).toEqual([]);
    expect(merged.statistics.total.lines).toBe(0);
    expect(jscpdToFindings(merged)).toEqual([]);
  });
});

describe("mergeKnipReports (#505)", () => {
  it("concatenates files and issues from every workspace's report", () => {
    const a: KnipReport = { files: ["apps/main/src/dead.ts"], issues: [] };
    const b: KnipReport = { files: [], issues: [{ file: "apps/rag/src/mixed.ts", exports: [{ name: "x", line: 1 }], types: [] }] };
    const merged = mergeKnipReports([a, b]);
    expect(merged.files).toEqual(["apps/main/src/dead.ts"]);
    expect(merged.issues).toEqual(b.issues);
  });
});

// #1470 — the sentinel/positional collision. M4-97/M4-98/M4-99 and M5-98/M5-99 are FIXED ids minted
// by the same two modules whose ordinary findings are numbered positionally, so the sentinels were
// only ever safe while no real target reached them. proposit reached them: MEASURED 2026-07-28 @
// 82838cef, jscpd found 142 significant clone clusters, the 97th was minted `M4-97`, the assembled
// deliverable failed schema validation on the duplicate and a 589-finding engagement exported
// nothing. The guard has to be a VOLUME test, because that is the only thing that distinguishes the
// broken code from the fixed code — every existing fixture in this file is far below 97.
describe("positional M4/M5 ids never collide with the fixed sentinel ids (#1470)", () => {
  // A clone cluster large enough to clear isSignificantClone, repeated so numbering runs past 99.
  const clone = (n: number): JscpdDuplicate => ({
    format: "typescript",
    lines: 20,
    tokens: 200,
    fragment: `const x${n} = 1;\n`,
    firstFile: { name: `a${n}.ts`, start: 1, end: 20 },
    secondFile: { name: `b${n}.ts`, start: 1, end: 20 },
  });
  const bigReport: JscpdReport = {
    statistics: { total: { percentage: 5, duplicatedLines: 4000, lines: 80000 } },
    duplicates: Array.from({ length: 150 }, (_, i) => clone(i)),
  };
  const bigKnip: KnipReport = { files: Array.from({ length: 150 }, (_, i) => `dead/f${String(i).padStart(3, "0")}.ts`), issues: [] };

  const SENTINELS = [
    jscpdUnavailableFinding("timed out").id, // M4-99
    divergedScopeFinding(3, 400).id, // M4-97
    knipReducedTierFinding("root: no node_modules").id, // M5-98
    knipEntryUncertainFinding("root: entry ratio").id, // M5-99
  ];

  it("RESERVED_POSITIONAL_IDS covers every numeric sentinel these modules actually emit", () => {
    // Read off the real factories, not a hand-copied list: a sixth sentinel added next month is in
    // scope the moment its factory is added here, and an id dropped from the reserve fails loud.
    for (const id of SENTINELS) expect(RESERVED_POSITIONAL_IDS as readonly string[], id).toContain(id);
  });

  it("mints 150 M4 clone ids without ever landing on M4-97/98/99", () => {
    const ids = jscpdToFindings(bigReport).map((f) => f.id);
    expect(ids).toHaveLength(150);
    expect(new Set(ids).size).toBe(150);
    for (const reserved of ["M4-97", "M4-98", "M4-99"]) expect(ids).not.toContain(reserved);
    // The skip is a yield, not a truncation: numbering continues past the reserved block.
    expect(ids.slice(95, 98)).toEqual(["M4-96", "M4-100", "M4-101"]);
  });

  it("mints 150 M5 dead-file ids without ever landing on M5-98/99", () => {
    const ids = knipToFindings(bigKnip).map((f) => f.id);
    expect(ids).toHaveLength(150);
    expect(new Set(ids).size).toBe(150);
    for (const reserved of ["M5-98", "M5-99"]) expect(ids).not.toContain(reserved);
    expect(ids.slice(96, 99)).toEqual(["M5-97", "M5-100", "M5-101"]);
  });

  it("leaves small reports numbered exactly as before — the fix is inert below the reserve", () => {
    expect(jscpdToFindings(jscpdReport).map((f) => f.id).slice(0, 3)).toEqual(["M4-01", "M4-02", "M4-03"]);
  });
});

// #2438 / #2447: rows built from REAL knip 5.88.1 output (see __fixtures__/knip/PROVENANCE.md), then
// carried through buildHtml, the client deliverable. The wording is held to knip's own meaning of
// each issue type (knip/dist/constants.js ISSUE_TYPE_TITLE), not to what the row used to say.
describe("M5 knip rows: package manager and issue-type meaning (#2438, #2447)", () => {
  const load = (name: string) =>
    JSON.parse(readFileSync(fileURLToPath(new URL(`./scan/__fixtures__/knip/${name}`, import.meta.url)), "utf8")) as KnipReport;
  const meta = {
    client: "Acme", subtitle: "q", date: "2026-12-02", commit: "abc1234", auditor: "Harvey", confidential: true,
    overallHealth: 7, tenantIsolation: "Verified", authModel: "x", headline: "h", scope: "s", methodology: "m", outOfScope: "o",
  };
  const htmlText = (html: string) => html.replace(/&quot;/g, '"').replace(/&amp;/g, "&").replace(/&#39;/g, "'").replace(/&#x27;/g, "'").replace(/<[^>]*>/g, " ").replace(/\s+/g, " ");
  const row = (report: KnipReport, needle: string) => {
    const found = knipToFindings(report).filter((f) => f.title.includes(needle));
    expect(found).toHaveLength(1);
    return found[0]!;
  };
  // The texts of the files that place a row, each with the identity the CLI gives it (its device and inode).
  const held = (files: Record<string, string>) => new Map(Object.entries(files).map(([file, text], i) => [file, { identity: `test:${i}`, text }]));

  it.each([
    { fixture: "knip-5.88.1-pnpm-catalog.json", file: "pnpm-workspace.yaml", label: "pnpm catalog", others: ["bun", "yarn"] },
    { fixture: "knip-5.88.1-yarn-catalog.json", file: ".yarnrc.yml", label: "yarn catalog", others: ["pnpm", "bun"] },
    { fixture: "knip-5.88.1-bun-catalog.json", file: "package.json", label: "bun catalog", others: ["pnpm", "yarn"] },
  ])("names the real catalog source for $label, decided from the cited file", ({ fixture, file, label, others }) => {
    const finding = row(load(fixture), "catalog entry");
    expect(finding.location).toBe(file);
    expect(finding.title).toBe(`Unused ${label} entry declared in ${file}`);
    expect(finding.evidence).toContain("stale-lib");
    expect(finding.fix).toContain(file);
    for (const other of others) {
      expect(`${finding.title} ${finding.evidence} ${finding.impact} ${finding.fix}`).not.toContain(other);
    }
    if (file !== "pnpm-workspace.yaml") expect(finding.fix).not.toContain("pnpm-workspace.yaml");
    const html = htmlText(buildHtml({ meta, findings: [finding] }));
    expect(html).toContain(finding.title);
    expect(html).toContain(finding.evidence);
    expect(html).toContain(finding.fix);
  });

  // knip cites a catalog file by which files exist, not by where the catalog it read lives.
  it.each([
    { fixture: "knip-5.88.1-bun-leftover-pnpm-workspace.json", cited: "pnpm-workspace.yaml", text: "packages: []\n", other: "pnpm" },
    { fixture: "knip-5.88.1-bun-leftover-yarnrc.json", cited: ".yarnrc.yml", text: "nodeLinker: node-modules\n", other: "yarn" },
  ])("attributes a bun catalog to package.json when knip cites a catalog-less $cited", ({ fixture, cited, text, other }) => {
    const report = load(fixture);
    expect(report.issues.find((i) => i.catalog?.length)?.file).toBe(cited);
    for (const texts of [held({ [cited]: text })]) {
      const finding = knipToFindings(report, {}, new Set(), new Set(), new Set(), new Set(), texts).find((f) => f.evidence.includes("stale-lib"))!;
      expect(finding.title).toBe("Unused bun catalog entry declared in package.json");
      expect(finding.location).toBe("package.json");
      expect(finding.fix).toContain("package.json");
      expect(`${finding.title} ${finding.evidence} ${finding.impact} ${finding.fix}`).not.toContain(other);
      expect(finding.fix).not.toContain(cited);
    }
  });

  it("names no manager for the lineless entries of a flow-style pnpm catalog, which are the YAML's but cannot be told from package.json's", () => {
    const report = load("knip-5.88.1-pnpm-flow-catalog.json");
    const text = 'packages: []\ncatalog: {flowlib: 1.0.0, "q-flow": 2}\n';
    const findings = knipToFindings(report, {}, new Set(), new Set(), new Set(), new Set(), held({ "pnpm-workspace.yaml": text }));
    expect(findings.filter((f) => f.title.includes("catalog")).map((f) => f.title)).toEqual(["Unused catalog entries reported at pnpm-workspace.yaml"]);
  });

  it("names no manager when a lineless entry has no file text to be placed by", () => {
    const report = load("knip-5.88.1-pnpm-flow-catalog.json");
    const finding = knipToFindings(report).find((f) => f.title.includes("catalog"))!;
    expect(finding.title).toBe("Unused catalog entries reported at pnpm-workspace.yaml");
    expect(`${finding.title} ${finding.evidence} ${finding.fix}`).not.toMatch(/pnpm catalog|bun catalog|yarn catalog/);
  });

  it("names pnpm for the entry knip located in the YAML and no manager for a lineless one beside it, in either order", () => {
    const issue = (names: { name: string; line?: number }[]): KnipReport => ({
      files: [],
      issues: [{ file: "pnpm-workspace.yaml", exports: [], types: [], catalog: names }],
    });
    const text = "packages: []\ncatalogs:\n  a:\n    inyaml: 1\n";
    for (const names of [[{ name: "inyaml", line: 4 }, { name: "inbun" }], [{ name: "inbun" }, { name: "inyaml", line: 4 }]]) {
      const titles = knipToFindings(issue(names), {}, new Set(), new Set(), new Set(), new Set(), held({ "pnpm-workspace.yaml": text }))
        .map((f) => f.title).sort();
      expect(titles).toEqual(["Unused catalog entry reported at pnpm-workspace.yaml", "Unused pnpm catalog entry declared in pnpm-workspace.yaml"]);
    }
  });

  // 414-R2-1: a name in a comment, in `overrides:` or in another section is not a catalog entry.
  it("keeps a bun catalog on package.json when the leftover pnpm-workspace.yaml names it only in a comment and in overrides", () => {
    const text = "packages: []\n# catalog:\n#   stale-lib: 1.0.0\noverrides:\n  stale-lib: 1.0.0\n";
    const report = load("knip-5.88.1-bun-leftover-pnpm-overrides.json");
    expect(report.issues.find((i) => i.catalog?.length)?.file).toBe("pnpm-workspace.yaml");
    const found = knipToFindings(report, {}, new Set(), new Set(), new Set(), new Set(), held({ "pnpm-workspace.yaml": text })).filter((f) => f.title.includes("catalog"));
    expect(found.map((f) => f.title)).toEqual(["Unused bun catalog entry declared in package.json"]);
  });

  it("names pnpm for the named YAML entry and no manager for the package.json default entry of the same name", () => {
    const text = "packages: []\ncatalogs:\n  legacy:\n    stale-lib: 1.0.0\n";
    const report = load("knip-5.88.1-bun-and-pnpm-named-catalog.json");
    for (const ordered of [report, { ...report, issues: report.issues.map((i) => ({ ...i, catalog: [...(i.catalog ?? [])].reverse() })) }]) {
      const found = knipToFindings(ordered, {}, new Set(), new Set(), new Set(), new Set(), held({ "pnpm-workspace.yaml": text })).filter((f) => f.title.includes("catalog"));
      expect(found.map((f) => f.title).sort()).toEqual(["Unused catalog entry reported at pnpm-workspace.yaml", "Unused pnpm catalog entry declared in pnpm-workspace.yaml"]);
    }
  });

  it("names no manager for a text that is not YAML or is over the size the CLI reads", () => {
    const report = load("knip-5.88.1-bun-leftover-pnpm-workspace.json");
    for (const text of ["a: [unclosed\n  b: : :\n", `# ${"x".repeat(2 * 1024 * 1024)}\n`]) {
      const found = knipToFindings(report, {}, new Set(), new Set(), new Set(), new Set(), held({ "pnpm-workspace.yaml": text })).filter((f) => f.title.includes("catalog"));
      expect(found.map((f) => f.title)).toEqual(["Unused catalog entry reported at pnpm-workspace.yaml"]);
    }
  });

  // 414-R3-1: knip reads package.json's default catalog only when the YAML has no `catalog:` key, so with
  // one, a lineless entry is the YAML's even when a named catalog holds the same name with a line.
  it.each([
    { fixture: "knip-5.88.1-pnpm-blank-line-and-named-catalog.json", text: "packages: []\ncatalog:\n  left-pad: 1.3.0\n\n  stale-lib: 1.0.0\ncatalogs:\n  legacy:\n    stale-lib: 1.0.0\n", shape: "a blank line before the entry" },
    { fixture: "knip-5.88.1-pnpm-four-space-and-named-catalog.json", text: "packages: []\ncatalog:\n    left-pad: 1.3.0\n    stale-lib: 1.0.0\ncatalogs:\n  legacy:\n    stale-lib: 1.0.0\n", shape: "a four-space indent" },
  ])("never names bun when the catalog has $shape and a named catalog repeats the name", ({ fixture, text }) => {
    const report = load(fixture);
    expect(report.issues.find((i) => i.catalog?.length)?.catalog?.map((c) => c.line !== undefined)).toEqual([false, true]);
    for (const ordered of [report, { ...report, issues: report.issues.map((i) => ({ ...i, catalog: [...(i.catalog ?? [])].reverse() })) }]) {
      const found = knipToFindings(ordered, {}, new Set(), new Set(), new Set(), new Set(), held({ "pnpm-workspace.yaml": text })).filter((f) => f.title.includes("catalog"));
      expect(found.map((f) => f.title).sort()).toEqual(["Unused catalog entry reported at pnpm-workspace.yaml", "Unused pnpm catalog entry declared in pnpm-workspace.yaml"]);
    }
  });

  // 414-R4-1: knip picks the default catalog and the named catalogs by two separate fallback chains, so a YAML with
  // one section beside a package.json with the other mixes them. The entry is the YAML's or package.json's; the row
  // says neither.
  it.each([
    { fixture: "knip-5.88.1-pnpm-catalog-and-package-json-named-catalog.json", text: "packages: []\ncatalog:\n  left-pad: 1.3.0\n", shape: "a pnpm catalog and a package.json named catalog", name: "old-lib" },
    { fixture: "knip-5.88.1-package-json-catalog-and-pnpm-named-catalog.json", text: "packages: []\ncatalogs:\n  legacy:\n    stale-lib: 1.0.0\n", shape: "a package.json catalog and a pnpm named catalog", name: "stale-lib" },
  ])("names no manager for a lineless entry of $shape", ({ fixture, text, name }) => {
    const report = load(fixture);
    const found = knipToFindings(report, {}, new Set(), new Set(), new Set(), new Set(), held({ "pnpm-workspace.yaml": text })).filter((f) => f.title.includes("catalog"));
    expect(found.map((f) => f.title)).toEqual(["Unused catalog entry reported at pnpm-workspace.yaml"]);
    expect(found[0]!.evidence).toContain(name);
    expect(`${found[0]!.evidence} ${found[0]!.impact} ${found[0]!.fix}`).not.toMatch(/pnpm catalog|bun catalog|yarn catalog|\(pnpm\)|\(bun\)|\(yarn\)/);
  });

  it("shows several catalogs in one run without carrying one manager's wording to another", () => {
    const merged: KnipReport = {
      files: [],
      issues: [...load("knip-5.88.1-yarn-catalog.json").issues, ...load("knip-5.88.1-pnpm-catalog.json").issues, ...load("knip-5.88.1-bun-catalog.json").issues],
    };
    const titles = knipToFindings(merged).filter((f) => f.title.includes("catalog")).map((f) => f.title);
    expect(titles.sort()).toEqual([
      "Unused bun catalog entry declared in package.json",
      "Unused pnpm catalog entry declared in pnpm-workspace.yaml",
      "Unused yarn catalog entry declared in .yarnrc.yml",
    ]);
  });

  it("says an unlisted binary is invoked but provided by no dependency, and never says it is unused", () => {
    const finding = row(load("knip-5.88.1-unlisted-binaries.json"), "binar");
    expect(finding.title).toBe("Unlisted binary/binaries invoked from package.json");
    expect(finding.evidence).toContain("run by a script or config");
    expect(finding.evidence).toContain("provided by no dependency in package.json: concurrently, nodemon, tsc");
    expect(finding.fix).toContain("Add the package that provides concurrently, nodemon, tsc");
    expect(finding.fix).toContain("or stop invoking it");
    const text = `${finding.title} ${finding.evidence} ${finding.impact} ${finding.fix}`;
    expect(text).not.toMatch(/never invoked|Unused binar|remove the backing package/);
    const html = htmlText(buildHtml({ meta, findings: [finding] }));
    expect(html).toContain(finding.title);
    expect(html).toContain(finding.evidence);
    expect(html).toContain(finding.fix);
  });

  it("says a referenced optional peer dependency is used by code, not that it is never imported", () => {
    const finding = row(load("knip-5.88.1-referenced-optional-peer.json"), "optional peer dependency");
    expect(finding.title).toBe("Referenced optional peer dependency not installed for development in package.json");
    expect(finding.evidence).toContain("references but that is not listed in dependencies or devDependencies: react-dom");
    expect(finding.fix).toContain("Add react-dom to devDependencies");
    expect(`${finding.title} ${finding.evidence} ${finding.impact} ${finding.fix}`).not.toMatch(/never imported|Unused|nothing imports/);
  });

  // GitLab #2480: knip reports a devDependency that is also in dependencies even when code imports it (real knip 5.88.1:
  // `yaml` listed twice and required by the entry file). The row said it was never imported.
  describe("a package listed in both dependencies and devDependencies (#2480)", () => {
    const BOTH = JSON.stringify({ name: "dup", dependencies: { yaml: "2.9.1" }, devDependencies: { yaml: "2.9.1" } });
    const doubleRow = (findings: ReturnType<typeof knipToFindings>) => findings.filter((f) => f.title.includes("both dependencies and devDependencies"));

    it("says the package is listed twice, never that it is never imported, through buildHtml", () => {
      const findings = knipToFindings(load("knip-5.88.1-dev-dependency-also-dependency.json"), {}, new Set(), new Set(), new Set(), new Set(), held({ "package.json": BOTH }));
      expect(findings.map((f) => f.title)).toEqual(["Package(s) listed in both dependencies and devDependencies in package.json"]);
      const [finding] = findings;
      expect(finding!.evidence).toContain("listed in both dependencies and devDependencies of package.json: yaml");
      expect(`${finding!.title} ${finding!.evidence} ${finding!.impact} ${finding!.fix}`).not.toMatch(/never imported|nothing imports|Unused/);
      const html = htmlText(buildHtml({ meta, findings }));
      expect(html).toContain(finding!.title);
      expect(html).toContain(finding!.evidence);
      expect(html).toContain(finding!.fix);
    });

    it("keeps the unused row, with a note that package.json could not be read, when there is no manifest text to tell the two apart", () => {
      const [finding] = knipToFindings(load("knip-5.88.1-dev-dependency-also-dependency.json"));
      expect(finding!.title).toBe("Unused devDependencies declared in package.json");
      expect(finding!.evidence).toContain("package.json could not be read here to rule out that a package is also listed in dependencies");
    });

    // One run, two manifests, each package.json judged by its own text and in either order: a verdict for `yaml` in one
    // file does not carry to the other, and a double-listed name beside an unused one yields both rows.
    it("judges each package.json by its own text, in either order, and keeps an unused devDependency beside a duplicated one", () => {
      const issue = (file: string, names: string[]): KnipReport["issues"][number] => ({ file, exports: [], types: [], devDependencies: names.map((name) => ({ name, line: 1 })) });
      const texts = held({
        "a/package.json": BOTH,
        "b/package.json": JSON.stringify({ name: "b", devDependencies: { yaml: "2.9.1", rimraf: "5.0.0" } }),
        "c/package.json": JSON.stringify({ name: "c", dependencies: { rimraf: "5.0.0" }, devDependencies: { yaml: "2.9.1", rimraf: "5.0.0" } }),
      });
      const issues = [issue("a/package.json", ["yaml"]), issue("b/package.json", ["yaml", "rimraf"]), issue("c/package.json", ["yaml", "rimraf"])];
      for (const ordered of [issues, [...issues].reverse()]) {
        const rows = knipToFindings({ files: [], issues: ordered }, {}, new Set(), new Set(), new Set(), new Set(), texts)
          .map((f) => `${f.title.startsWith("Unused") ? "unused" : "twice"} ${f.location}: ${f.evidence.match(/: ([\w, ]+)\.( |$)/)?.[1]}`).sort();
        expect(rows).toEqual(["twice a/package.json: yaml", "twice c/package.json: rimraf", "unused b/package.json: yaml, rimraf", "unused c/package.json: yaml"]);
      }
      expect(doubleRow(knipToFindings({ files: [], issues }, {}, new Set(), new Set(), new Set(), new Set(), texts))).toHaveLength(2);
    });
  });

  // GitLab #2463: with `typescript` declared and not installed, real knip 5.88.1 reports `tsc` as a binary no dependency
  // provides. The row said Confirmed that the declared tool's program is provided by no dependency.
  describe("an unlisted binary in a scope whose declared dependencies are not installed (#2463)", () => {
    const report = () => load("knip-5.88.1-unlisted-binary-declared-not-installed.json");

    it("is a review row that names the missing install, through buildHtml", () => {
      const findings = knipToFindings(report(), {}, new Set(), new Set(), new Set(), new Set(), new Map(), new Set(["package.json"]));
      const [finding] = findings;
      expect(finding).toMatchObject({ confidence: "Review", severity: "Info", precisionTier: "review" });
      expect(finding!.evidence).toContain("provided by no installed dependency in package.json: tsc");
      expect(finding!.evidence).toContain("declares dependencies that are not installed");
      expect(finding!.fix).toContain("Install the target's dependencies and re-run");
      expect(`${finding!.evidence} ${finding!.fix}`).not.toContain("provided by no dependency in package.json");
      const html = htmlText(buildHtml({ meta, findings }));
      expect(html).toContain(finding!.evidence);
      expect(html).toContain(finding!.fix);
    });

    it("stays Confirmed for a scope that is not in the set, so a true unlisted binary is not lost, and judges each file by its own path", () => {
      const merged: KnipReport = { files: [], issues: [{ ...report().issues[0]!, file: "installed/package.json" }, { ...report().issues[0]!, file: "bare/package.json" }] };
      for (const issues of [merged.issues, [...merged.issues].reverse()]) {
        const rows = knipToFindings({ files: [], issues }, {}, new Set(), new Set(), new Set(), new Set(), new Map(), new Set(["bare/package.json"]))
          .map((f) => `${f.location} ${f.confidence} ${f.severity}`).sort();
        expect(rows).toEqual(["bare/package.json Review Info", "installed/package.json Confirmed Low"]);
      }
    });
  });

  // GitLab #2479 criterion 2: a catalog knip reports with no line (a flow-style, blank-line or four-space pnpm catalog) is the
  // YAML's when package.json holds none, so the manager is certain.
  describe("a lineless catalog entry placed by the package.json beside the YAML (#2479)", () => {
    const NO_CATALOG = JSON.stringify({ name: "p", dependencies: { "left-pad": "catalog:" } });
    it.each([
      { fixture: "knip-5.88.1-pnpm-flow-catalog.json", yaml: 'packages: []\ncatalog: {flowlib: 1.0.0, "q-flow": 2}\n', shape: "flow-style" },
      { fixture: "knip-5.88.1-pnpm-blank-line-and-named-catalog.json", yaml: "packages: []\ncatalog:\n  left-pad: 1.3.0\n\n  stale-lib: 1.0.0\ncatalogs:\n  legacy:\n    stale-lib: 1.0.0\n", shape: "blank-line" },
      { fixture: "knip-5.88.1-pnpm-four-space-and-named-catalog.json", yaml: "packages: []\ncatalog:\n    left-pad: 1.3.0\n    stale-lib: 1.0.0\ncatalogs:\n  legacy:\n    stale-lib: 1.0.0\n", shape: "four-space" },
    ])("names pnpm for a $shape catalog when package.json holds none, and no manager when it holds one", ({ fixture, yaml, shape }) => {
      const titles = (manifest: string | undefined) => knipToFindings(load(fixture), {}, new Set(), new Set(), new Set(), new Set(),
        held({ "pnpm-workspace.yaml": yaml, ...(manifest === undefined ? {} : { "package.json": manifest }) }))
        .filter((f) => f.title.includes("catalog")).map((f) => f.title);
      expect(titles(NO_CATALOG).every((title) => /^Unused pnpm catalog entr(y|ies) declared in pnpm-workspace.yaml$/.test(title)), shape).toBe(true);
      for (const holding of [{ catalog: { a: "1" } }, { catalogs: { n: { a: "1" } } }, { workspaces: { catalog: { a: "1" } } }, { workspaces: { catalogs: { n: { a: "1" } } } }]) {
        expect(titles(JSON.stringify({ name: "p", ...holding })).some((title) => /^Unused catalog entr(y|ies) reported at pnpm-workspace.yaml$/.test(title)), JSON.stringify(holding)).toBe(true);
      }
      expect(titles(undefined).some((title) => /reported at/.test(title))).toBe(true);
    });

    // GitLab #2479 criteria 1 and 3: a mixed project (a YAML catalog and a package.json named catalog) gets a row that
    // says where knip reported the entry, names no manager and does not say the YAML declares it.
    it("says where knip reported an entry of a mixed project, and does not say the YAML declares it", () => {
      const report = load("knip-5.88.1-pnpm-catalog-and-package-json-named-catalog.json");
      const mixed = JSON.stringify({ name: "p", catalogs: { legacy: { "old-lib": "1" } } });
      const found = knipToFindings(report, {}, new Set(), new Set(), new Set(), new Set(), held({ "pnpm-workspace.yaml": "packages: []\ncatalog:\n  left-pad: 1.3.0\n", "package.json": mixed }))
        .filter((f) => f.title.includes("catalog"));
      expect(found.map((f) => f.title)).toEqual(["Unused catalog entry reported at pnpm-workspace.yaml"]);
      expect(found[0]!.title).not.toContain("declared in");
      expect(htmlText(buildHtml({ meta, findings: found }))).toContain("Unused catalog entry reported at pnpm-workspace.yaml");
    });
  });
});

// GitLab #2499 (457-R4-1): once knip ran on a scope holding a source file the audit could not read, any row it draws may be wrong
// because knip never saw that file's imports. Discovery-backed: the fields of KnipIssue are read from the source, so a row
// kind added to knipToFindings without this treatment fails here, and so does a field this table has no value for.
describe("knipToFindings — rows of a scope holding an unreadable source file", () => {
  const SOURCE = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "quality-scan.ts"), "utf8");
  const interfaceBody = /export interface KnipIssue \{([\s\S]*?)\n\}/.exec(SOURCE)![1]!;
  const FIELDS = [...interfaceBody.matchAll(/^\s+(\w+)\??:/gm)].map((match) => match[1]!).filter((name) => name !== "file" && name !== "owners");
  const named = [{ name: "left-pad", line: 1 }];
  const VALUES: Record<string, unknown> = {
    exports: named, types: named, dependencies: named, devDependencies: named, optionalPeerDependencies: named,
    unlisted: named, unresolved: named, binaries: [{ name: "tsc" }], duplicates: [[{ name: "a", line: 1 }, { name: "b", line: 2 }]],
    enumMembers: { Colour: [{ name: "Red", line: 1 }] }, catalog: [{ name: "left-pad", line: 1 }],
  };
  const SENTENCE = "Harvey could not read src/c.ts, so a use inside it is not seen; check before acting on this row.";
  const file = "package.json";

  it("lists every field of KnipIssue in this table", () => {
    expect(FIELDS.length).toBeGreaterThan(5);
    for (const field of FIELDS) expect(VALUES, `a value for KnipIssue.${field}`).toHaveProperty(field);
  });

  for (const field of Object.keys(VALUES)) {
    it(`${field}: every row it draws is review tier with its own sentence, and unchanged without an unreadable file`, () => {
      const report: KnipReport = { files: [], issues: [{ file, [field]: VALUES[field] } as KnipReport["issues"][number]] };
      const plain = knipToFindings(report);
      expect(plain.length, `knipToFindings draws a row for ${field}`).toBeGreaterThan(0);
      const held = knipToFindings(report, {}, new Set(), new Set(), new Set(), new Set(), new Map(), new Set(), new Map([[file, ["src/c.ts"]]]));
      expect(held.length).toBe(plain.length);
      for (const [index, row] of held.entries()) {
        expect(row.confidence, row.title).not.toBe("Confirmed");
        if (row.precisionTier !== undefined) expect(row.precisionTier, row.title).toBe("review");
        for (const text of [row.evidence, row.impact]) expect(text, row.title).toContain(SENTENCE);
        expect(row.fix, row.title).toContain("Restore read access to src/c.ts (see M5-00) and rerun");
        for (const other of ["ships no knip config", "Entry/plugin resolution was incomplete", "Harvey-inferred"]) {
          expect(`${row.evidence} ${row.impact} ${row.fix}`, `${row.title}: ${other}`).not.toContain(other);
        }
        expect(plain[index]!.evidence, row.title).not.toContain("Harvey could not read");
      }
    });
  }

  it("file rows: the same treatment, and the unreadable file's own row is the caller's to drop", () => {
    const plain = knipToFindings({ files: ["src/d.ts"], issues: [] });
    const held = knipToFindings({ files: ["src/d.ts"], issues: [] }, {}, new Set(), new Set(), new Set(), new Set(), new Map(), new Set(), new Map([["src/d.ts", ["src/c.ts"]]]));
    expect(plain[0]!.confidence).toBe("Confirmed");
    expect(held[0]!.confidence).toBe("Review");
    expect(held[0]!.evidence).toContain(SENTENCE);
    expect(held[0]!.precisionTier).toBe("review");
  });
});
