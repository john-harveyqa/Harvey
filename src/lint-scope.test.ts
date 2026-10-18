import { execFileSync } from "node:child_process";
import { ESLint } from "eslint";
import { describe, expect, it } from "vitest";

// #1427. eslint.config.mjs's `ignores` is a deny-list, and a deny-list's danger is that it can
// quietly grow past the scratch trees it was written for and start swallowing real source. Nothing
// would report that: ignored files produce no errors, so the suite goes green and the gate simply
// stops covering them.
//
// This reconciles the ignore list against `git ls-files` using eslint's OWN `isPathIgnored`, so the
// check applies the same semantics the linter does rather than a second reading of the globs.

/**
 * Where a tracked-but-ignored tree is linted instead. A prefix here is a delegation, not a gap.
 *
 * Only trees that actually CONTAIN tracked files belong here — the staleness check below enforces
 * that, and caught `report-template/out/` on the first run: it is generated render output, so it
 * can never hold a tracked file and is an ordinary generated-content ignore, not a delegation.
 */
const DELEGATED: { prefix: string; venue: string }[] = [
  { prefix: "site/", venue: "site/eslint.config.mjs, run by `next lint` in the site-ci job" },
  { prefix: "epic-builder-web/", venue: "epic-builder-web's own eslint config — a separate app" },
  { prefix: "targets/", venue: "calibration fixture projects — deliberately unlinted; their defects are the fixtures" },
];

const trackedLintable = (): string[] =>
  execFileSync("git", ["ls-files"], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 })
    .split("\n")
    .filter((f) => /\.(ts|tsx|mjs|js|cjs)$/.test(f));

describe("the lint ignore list never swallows tracked source (#1427)", () => {
  it("lints every tracked file that no declared venue covers", async () => {
    const eslint = new ESLint();
    const files = trackedLintable();
    const ignored: string[] = [];
    for (const file of files) if (await eslint.isPathIgnored(file)) ignored.push(file);

    const undelegated = ignored.filter((f) => !DELEGATED.some((d) => f.startsWith(d.prefix)));
    expect(
      undelegated,
      `${undelegated.length} TRACKED file(s) are excluded from linting by eslint.config.mjs and no\n` +
        `declared venue lints them instead. An ignore entry has grown past the scratch trees it was\n` +
        `written for, and these files are now unchecked with nothing reporting it:\n  ${undelegated.slice(0, 20).join("\n  ")}\n` +
        `Fix the ignore pattern, or record the venue in DELEGATED if they are linted elsewhere.`,
    ).toEqual([]);
  });

  it("keeps the linted population large enough that a root cannot have silently dropped out", async () => {
    const eslint = new ESLint();
    const files = trackedLintable();
    let linted = 0;
    for (const file of files) if (!(await eslint.isPathIgnored(file))) linted++;
    // A floor, not a pin: src alone is ~980 files and the set grows. This catches an ignore entry
    // that takes a whole root with it, which is the failure worth being loud about.
    expect(linted, `only ${linted} tracked files are linted; an ignore entry may have taken a root with it`).toBeGreaterThan(900);
  });

  // The other direction: the scratch entries must actually suppress the trees they name. These are
  // untracked, so the reconciliation above does not see them — without this, deleting an entry would
  // reintroduce 44,719 errors and no test would notice until someone ran the gate by hand.
  it("suppresses the untracked scratch trees the entries were added for", async () => {
    const eslint = new ESLint();
    for (const stray of [
      "migration-handoff/2026-10-11-gitlab-migration/x/dac-control.cjs",
      "audit-runs/2026-09-08-full-atc-aop/aop/extract-m8-findings.mjs",
      "harvey-readiness-e2e-monorepo-abc123/same-source/source/stage.cjs",
      ".pnpm-store/v11/projects/abc/index.js",
      ".stryker-tmp/sandbox/src/foo.ts",
    ]) {
      expect(await eslint.isPathIgnored(stray), `${stray} should be ignored — #1427`).toBe(true);
    }
  });

  it("does not ignore ordinary source that merely resembles those names", async () => {
    for (const real of ["src/doctrine.ts", "tools/pii-classify.mjs", "ci/gitlab/validate-migration.mjs"]) {
      expect(await new ESLint().isPathIgnored(real), `${real} must stay linted`).toBe(false);
    }
  });

  it("holds no stale delegation", async () => {
    const tracked = trackedLintable();
    const stale = DELEGATED.filter((d) => !tracked.some((f) => f.startsWith(d.prefix)));
    expect(stale.map((d) => d.prefix), "delegated prefix matching no tracked file — delete it or fix it").toEqual([]);
  });
});
