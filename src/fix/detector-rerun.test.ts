// §2.3 detector re-run, proven against the REAL planted calibration source. The class used is the M5
// "Unused parameter" slop planting at targets/calibration/app/api/ar-cors-reflected-safe/route.ts:8
// (the `request` param is never read) — an AST detector that takes only sources, so the re-run is
// hermetic (no external binary). detectorBefore fires; after the mechanical fix (drop the unused
// param) the scoped re-run is clean.

import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { accessSync, constants, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import type { Finding } from "../findings.js";
// #1272: the detector half is now a named function. These assertions are ABOUT that half, and
// computeGreen with an empty clientChecks would be asserting a green nothing earned.
import { detectorHalfClean } from "./verify.js";
import { detectorBefore, rerunDetector, resolvesToDetector } from "./detector-rerun.js";
import type { ValidatedSemgrepRegistryInput } from "../semgrep-registry-input.js";
import type { SemgrepPackReceipt } from "../corpus-mechanical-readiness.js";
import { REGISTRY_PACKS, registryPackIdentity } from "../scan/semgrep.js";

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), "../..");
const PLANTED = "app/api/ar-cors-reflected-safe/route.ts";

const created: string[] = [];
afterEach(() => {
  for (const dir of created.splice(0)) rmSync(dir, { recursive: true, force: true });
});

// #1134/#1792: the in-process AST detector branch remains synchronous, while the Semgrep branches
// now await src/scan/semgrep.ts's execFile-backed async path and yield to the event loop. This file
// still belongs in the heavy suite because its repeated real Semgrep rule loads take ~26s of wall
// time (src/heavy-cli-tests.ts). The registered setup probe reads the worker heartbeat instead of
// mistaking per-test wall time for an uninterrupted event-loop window.

function scratch(rel: string, body: string): string {
  const dir = mkdtempSync(join(tmpdir(), "harvey-rerun-"));
  created.push(dir);
  mkdirSync(dirname(join(dir, rel)), { recursive: true });
  writeFileSync(join(dir, rel), body);
  return dir;
}

function finding(o: Partial<Finding> = {}): Finding {
  return {
    id: "F-slop", title: "Unused parameter", severity: "Low", confidence: "Confirmed",
    category: "Maintainability", taxonomy: "M5 — Unused parameter", location: `${PLANTED}:8`,
    status: "Open", evidence: "GET(request: Request) never reads request", impact: "dead surface",
    fix: "drop the unused parameter", value: 3, ease: 5, safety: 5, ...o,
  };
}

describe("rerunDetector — §2.3 against targets/calibration", async () => {
  const planted = readFileSync(join(REPO_ROOT, "targets/calibration", PLANTED), "utf8");

  it("fires on the real planted class before the fix", async () => {
    const dir = scratch(PLANTED, planted);
    const run = await rerunDetector(finding(), dir);
    expect(run.fired).toBe(true);
    expect(run.notRun).toBeUndefined();
  });

  it("is clean after the mechanical fix (drop the unused param)", async () => {
    const fixed = planted.replace("export async function GET(request: Request) {", "export async function GET() {");
    expect(fixed).not.toEqual(planted); // the planted signature was actually present
    const dir = scratch(PLANTED, fixed);
    const after = await rerunDetector(finding(), dir);
    expect(after.fired).toBe(false);
    expect(after.notRun).toBeUndefined();
    expect(detectorHalfClean(after)).toBe(true);
  });

  it("scopes to the fixed file — an instance of the same class elsewhere does not keep it red", async () => {
    // Same unused-param class planted in a SECOND file; the fix targets only PLANTED, which is clean.
    const fixed = planted.replace("export async function GET(request: Request) {", "export async function GET() {");
    const dir = scratch(PLANTED, fixed);
    mkdirSync(join(dir, "app/api/other"), { recursive: true });
    writeFileSync(join(dir, "app/api/other/route.ts"), "export async function GET(request: Request) {\n  return new Response('x');\n}\n");
    expect((await rerunDetector(finding(), dir)).fired).toBe(false); // the other file's instance is out of scope
  });

  it("reports notRun for a taxonomy with no resolver of any kind — never a false clean", async () => {
    // Not an AST-engine prefix, not a harvey-* rule id, not shaped like a registry-pack check_id
    // (#1368 gave registry rules a real, if online-only, resolver — see the block below).
    const dir = scratch(PLANTED, planted);
    const run = await rerunDetector(finding({ taxonomy: "M5 — A taxonomy no producer emits", location: "pages/api/redirect.js:9" }), dir);
    expect(run.notRun).toContain("no detector re-run resolver");
    expect(run.fired).toBe(false);
    // fail loud: an unrun detector is not clean, so a fix over it can never be green
    expect(detectorHalfClean(run)).toBe(false);
    expect(resolvesToDetector("M5 — A taxonomy no producer emits")).toBe(false);
  });

  it("a harvey-* rule id that no longer exists in the rule directory does NOT resolve — a deleted rule is not a fixed bug", async () => {
    expect(resolvesToDetector("harvey-rule-that-was-deleted")).toBe(false);
    const run = await rerunDetector(finding({ taxonomy: "harvey-rule-that-was-deleted" }), scratch(PLANTED, planted));
    expect(run.notRun).toContain("no detector re-run resolver");
  });

  it("carries detectorBefore verbatim from the scan (§2.4), fired by construction", async () => {
    const before = detectorBefore(finding());
    expect(before).toEqual({ detectorId: "M5 — Unused parameter", fired: true, output: "GET(request: Request) never reads request" });
  });
});

// #1012 — the semgrep resolver. Proven against the REAL planted calibration sources for two §8
// in-scope M1 classes (open redirect, verbose error), same fixture discipline as the M5 block above.
// The `semgrep` binary is external (the CI `verify` job deliberately does not install it, as in
// GitLab `light:verify` in .gitlab-ci.yml), so the firing tests skip with a NAMED reason when it is absent —
// matching src/cli/quick-scan.test.ts's convention. The honesty tests below (semgrep-absent ⇒
// notRun) run unconditionally, because those are the ones that must never regress silently.
function hasBinary(name: string): boolean {
  for (const dir of (process.env.PATH ?? "").split(delimiter)) {
    try {
      accessSync(join(dir, name), constants.X_OK);
      return true;
    } catch {
      // Keep searching PATH; absence is the ordinary skip case on light CI runners.
    }
  }
  return false;
}
const SEMGREP_PRESENT = hasBinary("semgrep");
// Each semgrep invocation loads the whole rule directory and takes seconds, comfortably over
// vitest's 5s default when the full suite runs in parallel.
const SEMGREP_TIMEOUT_MS = 30_000;
// #1365: a registry replay runs all six recorded packs on BOTH the baseline and the fixed tree.
const REGISTRY_TIMEOUT_MS = 120_000;

const REDIRECT = "pages/api/redirect.js";
const VERBOSE = "pages/api/verbose.js";
const redirectFinding = (o: Partial<Finding> = {}): Finding =>
  finding({
    id: "F-redirect", title: "Open redirect", taxonomy: "harvey-open-redirect", location: `${REDIRECT}:18`,
    category: "Next.js/web footgun", evidence: "z.string().url() validates shape, not host", ...o,
  });

describe.skipIf(!SEMGREP_PRESENT)("rerunDetector — the semgrep resolver (#1012), against targets/calibration", async () => {
  const redirectSrc = readFileSync(join(REPO_ROOT, "targets/calibration", REDIRECT), "utf8");
  const verboseSrc = readFileSync(join(REPO_ROOT, "targets/calibration", VERBOSE), "utf8");

  it("fires on the real planted open redirect before the fix", async () => {
    const run = await rerunDetector(redirectFinding(), scratch(REDIRECT, redirectSrc));
    expect(run.notRun).toBeUndefined();
    expect(run.fired).toBe(true);
    expect(run.output).toContain("harvey-open-redirect still firing");
  }, SEMGREP_TIMEOUT_MS);

  it("is clean after the mechanical fix (redirect to a literal chosen by an enum key, no URL from the request)", async () => {
    const fixed = redirectSrc
      .replace("  url: z.string().url(),", '  dest: z.enum(["home", "settings"]),')
      .replace(
        "  res.redirect(302, parsed.data.url);",
        '  if (parsed.data.dest === "settings") {\n    return res.redirect(302, "/settings");\n  }\n  res.redirect(302, "/");',
      );
    expect(fixed).not.toEqual(redirectSrc);
    const after = await rerunDetector(redirectFinding(), scratch(REDIRECT, fixed));
    expect(after.notRun).toBeUndefined(); // the rule really re-ran
    expect(after.fired).toBe(false);
    expect(detectorHalfClean(after)).toBe(true);
  }, SEMGREP_TIMEOUT_MS);

  it("a cosmetic edit that leaves the bug in place still FIRES — the resolver is not an always-clean stub", async () => {
    const noop = redirectSrc.replace("export default function handler(req, res) {", "export default function handler(req, res) { // touched");
    expect(noop).not.toEqual(redirectSrc);
    expect((await rerunDetector(redirectFinding(), scratch(REDIRECT, noop))).fired).toBe(true);
  }, SEMGREP_TIMEOUT_MS);

  it("resolves a second §8 class (verbose error) — fires planted, clean once the stack stops being echoed", async () => {
    const f = (o: Partial<Finding> = {}) =>
      finding({ id: "F-verbose", taxonomy: "harvey-verbose-error", location: `${VERBOSE}:8`, ...o });
    expect((await rerunDetector(f(), scratch(VERBOSE, verboseSrc))).fired).toBe(true);

    const fixed = verboseSrc.replace(
      "    res.status(500).json({ ok: false, stack: err.stack });",
      '    console.error(err);\n    res.status(500).json({ ok: false, error: "Server error" });',
    );
    expect(fixed).not.toEqual(verboseSrc);
    const after = await rerunDetector(f(), scratch(VERBOSE, fixed));
    expect(after.notRun).toBeUndefined();
    expect(after.fired).toBe(false);
  }, SEMGREP_TIMEOUT_MS);

  it("scopes to the fixed file — the same rule firing elsewhere in the target does not keep the fix red", async () => {
    const fixed = redirectSrc.replace("  res.redirect(302, parsed.data.url);", '  res.redirect(302, "/");');
    const dir = scratch(REDIRECT, fixed);
    mkdirSync(join(dir, "pages/api/other"), { recursive: true });
    writeFileSync(join(dir, "pages/api/other/go.js"), "export default function handler(req, res) {\n  res.redirect(302, req.query.next);\n}\n");
    expect((await rerunDetector(redirectFinding(), dir)).fired).toBe(false);
  }, SEMGREP_TIMEOUT_MS);

  it("carries the config-path-prefixed check_id a --config <dir> scan produces (that IS the finding's taxonomy)", async () => {
    const prefixed = "src.scan.rules.semgrep.harvey-open-redirect";
    expect(resolvesToDetector(prefixed)).toBe(true);
    expect((await rerunDetector(redirectFinding({ taxonomy: prefixed }), scratch(REDIRECT, redirectSrc))).fired).toBe(true);
  }, SEMGREP_TIMEOUT_MS);

  // #1021: a rule's own `paths:` filter is matched against the path RELATIVE TO THE SCANNING ROOT.
  // The re-run used to point semgrep straight at the file, which makes that root the file itself and
  // collapses the relative path to a bare basename — so every path-filtered rule matched nothing and
  // was reported CLEAN. A false clean is the worst outcome this gate can produce: it reads as a fixed
  // bug. harvey-void-async (paths: *api*) is the standing case, and this test fails if the re-run
  // ever stops rooting the scan at the target dir.
  it("re-runs a rule that carries a `paths:` filter — a path-scoped rule is not silently clean", async () => {
    const receipt = "pages/api/receipt.js";
    const src = readFileSync(join(REPO_ROOT, "targets/calibration", receipt), "utf8");
    const f = finding({ id: "F-void", taxonomy: "harvey-void-async", location: `${receipt}:12`, category: "Next.js/web footgun" });

    const before = await rerunDetector(f, scratch(receipt, src));
    expect(before.notRun).toBeUndefined();
    expect(before.fired).toBe(true);

    const fixed = src.replace("  void writeReceiptAudit(req.body.orderId);", "  await writeReceiptAudit(req.body.orderId);");
    expect(fixed).not.toEqual(src);
    const after = await rerunDetector(f, scratch(receipt, fixed));
    expect(after.notRun).toBeUndefined();
    expect(after.fired).toBe(false);
  }, SEMGREP_TIMEOUT_MS);

  // Defect review 403-R1-2 (GitLab #2422): the replay selected its file with --include, a pattern to Semgrep, so a
  // Next.js dynamic segment matched nothing and every finding under one read as unverifiable.
  it("re-runs a file under a dynamic route segment, and still fires", async () => {
    const dynamic = "pages/api/[id]/redirect.js";
    const run = await rerunDetector(redirectFinding({ location: `${dynamic}:18` }), scratch(dynamic, redirectSrc));
    expect(run.notRun).toBeUndefined();
    expect(run.fired).toBe(true);
  }, SEMGREP_TIMEOUT_MS);

  // GitLab #2422: rooted at the client's checkout, Semgrep's own `git ls-files` ran the checkout's core.fsmonitor with
  // the parent's environment. The light suite proves the root with a stand-in (src/scan/scanner-root.test.ts); this is
  // the real binary, where the heavy job installs it.
  it("runs nothing a client checkout's own git configuration names, and still fires", async () => {
    const dir = scratch(REDIRECT, redirectSrc);
    const marker = join(dir, "..", `${dir.split("/").pop()}-marker`);
    created.push(marker);
    const git = (...args: string[]) => execFileSync("git", ["-c", "core.hooksPath=/dev/null", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", ...args], { cwd: dir, env: { PATH: process.env.PATH, HOME: tmpdir(), GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null" }, stdio: "ignore" });
    git("init", "-q");
    git("add", "-A");
    git("commit", "-qm", "one");
    git("config", "core.fsmonitor", `echo "fsmonitor HARVEY_FAKE=$HARVEY_FAKE" >> '${marker}'; false`);
    const previous = process.env.HARVEY_FAKE;
    process.env.HARVEY_FAKE = "fake-credential-2422";
    try {
      const run = await rerunDetector(redirectFinding(), dir);
      expect(run.notRun).toBeUndefined();
      expect(run.fired).toBe(true);
    } finally {
      if (previous === undefined) delete process.env.HARVEY_FAKE;
      else process.env.HARVEY_FAKE = previous;
    }
    expect(existsSync(marker) ? readFileSync(marker, "utf8") : "").toBe("");
  }, SEMGREP_TIMEOUT_MS);
});

// #1368 gave registry-pack rules a resolver; #1365 binds it to the ORIGINAL scan's rule bytes. The
// replay runs the recorded snapshot (here the committed dry-run receipt, a real six-pack snapshot)
// on the pre-fix baseline, where it must reproduce the finding, and on the fixed tree. Proven against
// a REAL registry rule and a REAL planted fixture: javascript.browser.security.open-redirect.js-open-redirect
// fires on the existing P-XSS-DANGEROUS-URL planting (components/LocationNav.jsx).
const LOCATION_NAV = "components/LocationNav.jsx";
const REGISTRY_RULE = "javascript.browser.security.open-redirect.js-open-redirect";
const RECEIPT_PATH = join(REPO_ROOT, "src/scan/__fixtures__/dry-run-semgrep-registry-receipt.json");
const locationNavFinding = (o: Partial<Finding> = {}): Finding =>
  finding({
    id: "F-registry", title: "Open redirect via window.location", taxonomy: REGISTRY_RULE, location: `${LOCATION_NAV}:10`,
    category: "Next.js/web footgun", confidence: "Review", evidence: "window.location = params.get(\"to\") with no host allowlist", ...o,
  });

// An "upstream" edit of the one rule: same id, different bytes, no longer matching this sink.
function mutatedSnapshot(original: ValidatedSemgrepRegistryInput): ValidatedSemgrepRegistryInput {
  const receipt = structuredClone(original.receipt);
  // The same rule id is carried by more than one pack; an upstream edit changes every copy.
  for (const file of receipt.files) {
    const pack = Buffer.from(file.bodyBase64, "base64").toString("utf8");
    const start = pack.indexOf(`id: ${REGISTRY_RULE}`);
    if (start < 0) continue;
    const end = pack.indexOf("\n- id:", start);
    const body = pack.slice(0, start) + pack.slice(start, end < 0 ? undefined : end).replaceAll("URLSearchParams", "NeverMatchingParams") + (end < 0 ? "" : pack.slice(end));
    file.bodyBase64 = Buffer.from(body).toString("base64");
    file.bytes = Buffer.byteLength(body);
    file.sha256 = createHash("sha256").update(body).digest("hex");
  }
  receipt.aggregateSha256 = registryPackIdentity(receipt.files.map((f, i) => ({ pack: REGISTRY_PACKS[i]!, body: Buffer.from(f.bodyBase64, "base64").toString("utf8") })));
  return { ...original, identity: receipt.aggregateSha256, receipt };
}

describe.skipIf(!SEMGREP_PRESENT)("rerunDetector — registry-pack replay bound to the original rule bytes (#1368/#1365)", async () => {
  const locationNavSrc = readFileSync(join(REPO_ROOT, "targets/calibration", LOCATION_NAV), "utf8");
  // The replay itself re-checks the bytes (materializeSemgrepRegistryExecution) and fails loud if
  // semgrep rejects them, so the semgrep-backed loader is not needed to admit the fixture here.
  const receipt = JSON.parse(readFileSync(RECEIPT_PATH, "utf8")) as SemgrepPackReceipt;
  const snapshot: ValidatedSemgrepRegistryInput = { source: { kind: "receipt-carrier", path: RECEIPT_PATH, sha256: "0".repeat(64) }, directory: dirname(RECEIPT_PATH), identity: receipt.aggregateSha256, files: [], receipt };
  const bound = (baselineDir: string) => ({ registry: { snapshot, baselineDir } });
  const fixedSrc = locationNavSrc.replace(
    'window.location = params.get("to");',
    'if (params.get("to") === "settings") window.location = "/settings";',
  );

  it("the taxonomy resolves (shape-only; existence is read from the snapshot's own YAML)", async () => {
    expect(resolvesToDetector(REGISTRY_RULE)).toBe(true);
  });

  it("a real fix under unchanged rules is clean, with both sides and the rule bytes on the receipt", async () => {
    expect(fixedSrc).not.toEqual(locationNavSrc);
    const after = await rerunDetector(locationNavFinding(), scratch(LOCATION_NAV, fixedSrc), undefined, bound(scratch(LOCATION_NAV, locationNavSrc)));
    expect(after.notRun).toBeUndefined();
    expect(after.fired).toBe(false);
    expect(detectorHalfClean(after)).toBe(true);
    expect(after.receipt?.snapshotIdentity).toBe(snapshot.identity);
    expect(after.receipt?.before.hitLines.length).toBeGreaterThan(0);
    expect(after.receipt?.after.hitLines).toEqual([]);
    expect(after.receipt?.semgrepVersion).toMatch(/\d+\.\d+/);
    // The native envelope semgrep printed for each side is kept — the hit with its own `extra`.
    expect(after.receipt?.before).toMatchObject({ status: "scanned", native: { paths: { scanned: [expect.stringContaining(LOCATION_NAV)] } } });
    const nativeHit = after.receipt?.before.native.results?.find((r) => r.check_id === REGISTRY_RULE || r.check_id.endsWith(`.${REGISTRY_RULE}`));
    expect(nativeHit?.start?.line).toBe(after.receipt?.before.hitLines[0]);
    expect(nativeHit?.extra).toEqual(expect.any(Object));
    expect(after.receipt?.after).toMatchObject({ status: "scanned", native: { paths: { scanned: [expect.stringContaining(LOCATION_NAV)] } } });
  }, REGISTRY_TIMEOUT_MS);

  it("an upstream rule mutation with UNCHANGED target bytes never reads as resolved", async () => {
    // What the live-fetch replay did: run the mutated rule on the unchanged file and score the no-hit.
    const mutated = mutatedSnapshot(snapshot);
    expect(mutated.identity).not.toBe(snapshot.identity);
    const unchanged = await rerunDetector(locationNavFinding(), scratch(LOCATION_NAV, locationNavSrc), undefined, { registry: { snapshot: mutated, baselineDir: scratch(LOCATION_NAV, locationNavSrc) } });
    expect(unchanged.notRun).toContain("does not reproduce the finding on the pre-fix baseline");
    expect(detectorHalfClean(unchanged)).toBe(false);
    // With the ORIGINAL bytes the same unchanged tree is still firing — persistent, not resolved.
    const original = await rerunDetector(locationNavFinding(), scratch(LOCATION_NAV, locationNavSrc), undefined, bound(scratch(LOCATION_NAV, locationNavSrc)));
    expect(original.notRun).toBeUndefined();
    expect(original.fired).toBe(true);
  }, REGISTRY_TIMEOUT_MS);

  it("an unparseable BASELINE file is notRun and still leaves a receipt for the failed side", async () => {
    const run = await rerunDetector(locationNavFinding(), scratch(LOCATION_NAV, locationNavSrc), undefined, bound(scratch(LOCATION_NAV, `${locationNavSrc}\nexport const broken = (\n`)));
    expect(run.notRun).toContain("pre-fix baseline");
    expect(detectorHalfClean(run)).toBe(false);
    expect(run.receipt?.before).toMatchObject({ status: "file-unparseable", failure: expect.any(String) });
    expect(run.receipt?.before.native.errors?.length).toBeGreaterThan(0);
    expect(run.receipt?.after.status).toBe("scanned");
  }, REGISTRY_TIMEOUT_MS);

  it("a cosmetic edit that leaves the bug in place still FIRES — the resolver is not an always-clean stub", async () => {
    const noop = locationNavSrc.replace("export default function LocationNav() {", "export default function LocationNav() { // touched");
    expect(noop).not.toEqual(locationNavSrc);
    expect((await rerunDetector(locationNavFinding(), scratch(LOCATION_NAV, noop), undefined, bound(scratch(LOCATION_NAV, locationNavSrc)))).fired).toBe(true);
  }, REGISTRY_TIMEOUT_MS);

  it("scopes to the fixed file — the same rule firing elsewhere in the target does not keep the fix red", async () => {
    const dir = scratch(LOCATION_NAV, locationNavSrc.replace('window.location = params.get("to");', 'window.location = "/";'));
    mkdirSync(join(dir, "components/other"), { recursive: true });
    writeFileSync(join(dir, "components/other/Nav.jsx"), "export default function Nav() {\n  window.location = new URLSearchParams(window.location.search).get(\"to\");\n}\n");
    const run = await rerunDetector(locationNavFinding(), dir, undefined, bound(scratch(LOCATION_NAV, locationNavSrc)));
    expect(run.notRun).toBeUndefined(); // the rule really re-ran, it wasn't skipped
    expect(run.fired).toBe(false);
  }, REGISTRY_TIMEOUT_MS);

  it("an unparseable fixed file is notRun, carrying the baseline side it did measure", async () => {
    const run = await rerunDetector(locationNavFinding(), scratch(LOCATION_NAV, `${locationNavSrc}\nexport const broken = (\n`), undefined, bound(scratch(LOCATION_NAV, locationNavSrc)));
    expect(run.notRun).toContain("fixed tree");
    expect(run.receipt?.before.hitLines.length).toBeGreaterThan(0);
    expect(run.receipt?.after.status).toBe("file-unparseable");
    expect(run.receipt?.after.native.errors?.length).toBeGreaterThan(0);
    expect(detectorHalfClean(run)).toBe(false);
  }, REGISTRY_TIMEOUT_MS);
});

describe("rerunDetector — the semgrep resolver never manufactures a clean detector (#1012/#1368)", async () => {
  const redirectSrc = readFileSync(join(REPO_ROOT, "targets/calibration", REDIRECT), "utf8");

  it("a file the fix's location names but that is absent from the worktree is notRun, not clean", async () => {
    const dir = scratch("unrelated.js", "export default 1;\n");
    const run = await rerunDetector(redirectFinding(), dir);
    expect(run.notRun).toContain("does not exist");
    expect(detectorHalfClean(run)).toBe(false);
  });

  it.skipIf(!SEMGREP_PRESENT)("source semgrep cannot parse is notRun — an unevaluated file is not a fixed file", async () => {
    // Semgrep exits 0 on a syntax error, reporting it in `errors` with zero results. Read naively that
    // is indistinguishable from "the rule matched nothing" — the exact shape of the repo's signature defect.
    const dir = scratch(REDIRECT, `${redirectSrc}\nexport default function handler(req, res) { res.redirect(302, req.query.u\n`);
    const run = await rerunDetector(redirectFinding(), dir);
    expect(run.notRun).toContain("could not be re-run");
    expect(run.fired).toBe(false);
    expect(detectorHalfClean(run)).toBe(false);
  }, SEMGREP_TIMEOUT_MS);

  // #1546: the two "semgrep is not runnable" cases that used to live here — one harvey-*, one
  // registry-pack — were `it.skipIf(SEMGREP_PRESENT)` inside this heavy-CLI-only file, so they
  // skipped in CI (which installs the binaries) AND on any dev machine that has semgrep. They ran
  // nowhere. They now live in src/fix/detector-rerun-offline.test.ts, driven by a
  // vi.mock("node:child_process") ENOENT fake in the LIGHT suite, where the result does not depend
  // on what the runner happens to have installed. Do not reintroduce the skipIf convention here.
});
