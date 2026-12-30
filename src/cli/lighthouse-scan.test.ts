// #556: a bad LIGHTHOUSE_CHROME_PATH makes chrome-launcher spawn a nonexistent binary, which Node
// reports as an unhandled 'error' event on the underlying child_process — that event bypasses every
// promise .catch() in between (including main()'s try/catch) and used to crash the whole CLI with an
// uncaught ENOENT exit, instead of degrading through the fail-loud M7L-00 disclosure like every other
// unmeasurable case. This proves the fix on a REAL child-process run of the CLI (the closest an
// offline test gets to the actual failure, mirroring the pentest --mode=coverage child-process test),
// not just a unit test of the wrapper in isolation.

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { readNamesSafe, readRecursiveSafe, statSafe } from "../fs-walk.js";
import { SPILLED_BASE_DISCLOSURE } from "../lighthouse.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const CLI = join(REPO_ROOT, "src", "cli", "lighthouse-scan.ts");

// #839: every test in this file spawns a real tsx child process — 5s (vitest's default) is
// tight enough to flake under a loaded machine (full-suite `pnpm verify`) even though each test
// passes reliably in isolation. Raised once here rather than annotating every `it()`.
vi.setConfig({ testTimeout: 30_000 });

// #1134: awaited spawn, not execFileSync. execFileSync blocks the vitest worker's event loop for the
// call's duration, and a blocked worker cannot service the birpc ack for a task update it already
// sent — vitest hardcodes a 60s window for that ack (see vitest.config.ts's HEAVY_CLI_TESTS comment,
// and #1120/#1133 which found run-audit.test.ts's beforeAll actually over that line). Measured calls
// in this file are ~1s each on this hardware, well under the ceiling either way, but the standing
// constraint is "no single blocking window may approach 60s" for every heavy CLI test.
function run(args: string[], env: Record<string, string>): Promise<{ stdout: string; stderr: string }> {
  return new Promise((res, rej) => {
    const child = spawn("node_modules/.bin/tsx", args, { cwd: REPO_ROOT, env, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    // setEncoding, never `stdout += <Buffer>` (#1759): string-concatenating a Buffer decodes THAT
    // CHUNK in isolation, so a multi-byte character straddling a chunk boundary decodes to U+FFFD.
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (d: string) => (stdout += d));
    child.stderr.on("data", (d: string) => (stderr += d));
    child.on("error", rej);
    child.on("close", (code) => (code === 0 ? res({ stdout, stderr }) : rej(new Error(`lighthouse-scan ${args.join(" ")} exited ${code}: ${stderr}`))));
  });
}

describe("lighthouse-scan: a bad LIGHTHOUSE_CHROME_PATH degrades to M7L-00 (#556)", () => {
  let workDir: string;
  beforeEach(() => (workDir = mkdtempSync(join(tmpdir(), "harvey-lh-"))));
  afterEach(() => rmSync(workDir, { recursive: true, force: true }));

  it("exits 0 and records the fail-loud disclosure instead of an uncaught ENOENT exit", async () => {
    const outPath = join(workDir, "findings.json");
    // --url skips build/serve entirely, so launchChrome() is reached (and fails) before anything
    // network-dependent runs — the bad chromePath is the only thing under test here.
    const env = {
      PATH: process.env.PATH ?? "",
      HOME: process.env.HOME ?? "",
      LIGHTHOUSE_CHROME_PATH: join(workDir, "not-a-real-chrome-binary"),
    };
    // rejects if the child exits non-zero — the pre-fix behavior for this env
    await run([CLI, "--url", "http://localhost:1", "--out", outPath], env);

    const findings = JSON.parse(readFileSync(outPath, "utf8"));
    expect(findings).toHaveLength(1);
    expect(findings[0].id).toBe("M7L-00");
    expect(findings[0].taxonomy).toBe("M7 — Core Web Vitals not measured");
    expect(findings[0].evidence).toMatch(/ENOENT|not-a-real-chrome-binary/);
  });
});

// #274: the unhappy path is where saved evidence matters most — a run that fails before any LHR
// exists must still leave a lighthouse-run.json saying why, not no trace at all.
describe("lighthouse-scan: --lhr-dir records the run even when it fails (#274)", () => {
  let workDir: string;
  beforeEach(() => (workDir = mkdtempSync(join(tmpdir(), "harvey-lh-"))));
  afterEach(() => rmSync(workDir, { recursive: true, force: true }));

  it("writes lighthouse-run.json with the failure reason when no Chrome can launch", async () => {
    const lhrDir = join(workDir, "lhr");
    const env = { PATH: process.env.PATH ?? "", HOME: process.env.HOME ?? "", LIGHTHOUSE_CHROME_PATH: join(workDir, "not-a-real-chrome-binary") };
    await run([CLI, "--url", "http://localhost:1", "--lhr-dir", lhrDir, "--out", join(workDir, "findings.json")], env);

    const manifest = JSON.parse(readFileSync(join(lhrDir, "lighthouse-run.json"), "utf8"));
    expect(manifest.baseUrl).toBe("http://localhost:1");
    expect(manifest.failure).toMatch(/ENOENT|not-a-real-chrome-binary/);
    expect(manifest.lhrs).toEqual([]);
  });

  it("writes no credential from a --url into lighthouse-run.json", async () => {
    const lhrDir = join(workDir, "lhr");
    const env = { PATH: process.env.PATH ?? "", HOME: process.env.HOME ?? "", LIGHTHOUSE_CHROME_PATH: join(workDir, "not-a-real-chrome-binary") };
    await run([CLI, "--url", "http://u:TOKSECRET@localhost:1/?x-vercel-protection-bypass=TOKSECRET", "--lhr-dir", lhrDir, "--out", join(workDir, "findings.json")], env);

    const text = readFileSync(join(lhrDir, "lighthouse-run.json"), "utf8");
    expect(text).not.toContain("SECRET");
    expect(JSON.parse(text).baseUrl).toBe("http://localhost:1/");
  });

  // The catch that emits the M7L-00 disclosure also writes the manifest; an I/O error there used to
  // replace the finding with an uncaught exit.
  it("still emits the M7L-00 disclosure when --lhr-dir cannot be written", async () => {
    const blocker = join(workDir, "a-file");
    writeFileSync(blocker, "not a directory");
    const outPath = join(workDir, "findings.json");
    const env = { PATH: process.env.PATH ?? "", HOME: process.env.HOME ?? "", LIGHTHOUSE_CHROME_PATH: join(workDir, "not-a-real-chrome-binary") };
    await run([CLI, "--url", "http://localhost:1", "--lhr-dir", join(blocker, "lhr"), "--out", outPath], env);

    const findings = JSON.parse(readFileSync(outPath, "utf8"));
    expect(findings[0].id).toBe("M7L-00");
  });
});

// GitLab #1467: the --lhr-dir seam on the path that mattered in the first live run — the first browser
// candidate returns NO_FCP, the next one measures, and BOTH raw LHRs must survive with a manifest
// listing them. HARVEY_LIGHTHOUSE_FAKE_LHRS replays real captured LHRs (src/__fixtures__/
// lighthouse-fake-*.json) in place of Chrome + Lighthouse, so this runs the real CLI end to end
// without a nested Chrome launch (see the #841 note below on why that is unreliable here).
const FAKE_NOFCP = join(REPO_ROOT, "src", "__fixtures__", "lighthouse-fake-nofcp.json");
const FAKE_MEASURED = join(REPO_ROOT, "src", "__fixtures__", "lighthouse-fake-measured.json");
// Raises the LCP and TTFB findings, and the TTFB evidence quotes the audited URL: the case where a
// credential reached the client report on main.
const FAKE_SLOW = join(REPO_ROOT, "src", "__fixtures__", "lighthouse-fake-slow-server.json");

describe("lighthouse-scan: a retried route keeps every attempt's LHR (#1467)", () => {
  let workDir: string;
  beforeEach(() => (workDir = mkdtempSync(join(tmpdir(), "harvey-lh-"))));
  afterEach(() => rmSync(workDir, { recursive: true, force: true }));

  function fakeEnv(lhrs: string[], extra: Record<string, string> = {}): Record<string, string> {
    const list = join(workDir, "fake-lhrs.json");
    writeFileSync(list, JSON.stringify(lhrs));
    return { PATH: process.env.PATH ?? "", HOME: process.env.HOME ?? "", VITEST: "true", HARVEY_LIGHTHOUSE_FAKE_LHRS: list, ...extra };
  }

  // Every byte the run left behind: stdout, stderr, every file name and file body under workDir
  // except the fake-* inputs the test itself wrote.
  function everyOutput(out: { stdout: string; stderr: string }): string {
    const files = readRecursiveSafe(workDir).filter((rel) => !rel.startsWith("fake-") && statSafe(join(workDir, rel))?.isFile());
    return [out.stdout, out.stderr, ...files.flatMap((rel) => [rel, readFileSync(join(workDir, rel), "utf8")])].join("\n");
  }

  function manifestOf(lhrDir: string): { lhrs: { route: string; attempt: number; file: string; sha256: string; runtimeError?: string }[]; failure?: string } {
    return JSON.parse(readFileSync(join(lhrDir, "lighthouse-run.json"), "utf8"));
  }

  it("retried route: keeps both LHRs, lists both in lighthouse-run.json with on-disk sha256, and marks the failed attempt", async () => {
    const lhrDir = join(workDir, "lhr");
    await run([CLI, "--url", "http://localhost:1", "--lhr-dir", lhrDir, "--out", join(workDir, "findings.json")], fakeEnv([FAKE_NOFCP, FAKE_MEASURED]));

    const manifest = manifestOf(lhrDir);
    expect(manifest.failure).toBeUndefined();
    expect(manifest.lhrs.map((l) => [l.route, l.attempt, l.runtimeError])).toEqual([
      ["/", 1, "NO_FCP"],
      ["/", 2, undefined],
    ]);
    for (const l of manifest.lhrs) {
      expect(createHash("sha256").update(readFileSync(join(lhrDir, l.file))).digest("hex")).toBe(l.sha256);
    }
    expect(readNamesSafe(lhrDir).sort()).toEqual([...manifest.lhrs.map((l) => l.file), "lighthouse-run.json"].sort());
    expect(JSON.parse(readFileSync(join(workDir, "findings.json"), "utf8")).at(-1).id).toBe("M7-SCOPE-00");
  });

  // GitLab #1470/#1571: a credential in --url or a route reaches no output on the success path —
  // including the raw LHRs, whose bodies repeat the --url's userinfo on every resource URL.
  const CANARY_URL = "http://canaryuser:TOKSECRETPW@localhost:1";
  const CANARY_ROUTE = "/?x-vercel-protection-bypass=TOKSECRETQ#access_token=TOKSECRETF";

  it("retried route with a credentialed --url: no credential in stdout, stderr, any LHR, file name, manifest or findings", async () => {
    const lhrDir = join(workDir, "lhr");
    const out = await run(
      [CLI, "--url", CANARY_URL, "--route", CANARY_ROUTE, "--route", "/slow", "--lhr-dir", lhrDir, "--out", join(workDir, "findings.json")],
      fakeEnv([FAKE_NOFCP, FAKE_MEASURED, FAKE_SLOW], { HARVEY_LIGHTHOUSE_FAKE_ECHO_URL: "1" }),
    );
    expect(everyOutput(out)).not.toContain("TOKSECRET");
    // The findings file on its own: it is what record-pass carries into the rendered report.
    const findingsText = readFileSync(join(workDir, "findings.json"), "utf8");
    expect(findingsText).not.toContain("TOKSECRET");
    const findings = JSON.parse(findingsText) as { severity: string; title: string; evidence: string }[];
    expect(findings.find((f) => f.title.startsWith("Server response time"))?.evidence).toContain("http://[REDACTED]@localhost:1/slow");
    expect(findings.find((f) => f.title.includes("LCP"))?.severity).toBe("Perf");
    const manifest = manifestOf(lhrDir);
    expect(manifest.lhrs).toHaveLength(3);
    for (const l of manifest.lhrs) {
      expect(createHash("sha256").update(readFileSync(join(lhrDir, l.file))).digest("hex")).toBe(l.sha256);
    }
    // The redaction kept the evidence: the host and the resource paths are still there.
    expect(readFileSync(join(lhrDir, manifest.lhrs[1]!.file), "utf8")).toContain("@localhost:1/a.js");
    expect(out.stderr).not.toMatch(/warning: --url carries credentials/);
    // Ordinary userinfo is no spilled password: no GitLab #1652 notice, and no disclosure on the row.
    expect(out.stderr).not.toContain("reads as carrying a password");
    expect(findingsText).not.toContain("base URL given for this Lighthouse pass");
  });

  // GitLab #2127: a credential in a route's path reached every output whole, and an ordinary query was blanked whole
  // (`/slow[REDACTED]`). Made-up values; the slow-server fixture's TTFB evidence quotes each audited URL.
  it("hides a route's path credential and keeps its ordinary query readable in every output (GitLab #2127)", async () => {
    const lhrDir = join(workDir, "lhr");
    const out = await run(
      [CLI, "--url", "http://localhost:1", "--route", "/reset/MadeUpPathTok0012", "--route", "/u:MadeUpUserPass11@x/slow", "--route", "/slow?page=2&sort=asc", "--lhr-dir", lhrDir, "--out", join(workDir, "findings.json")],
      fakeEnv([FAKE_SLOW, FAKE_SLOW, FAKE_SLOW], { HARVEY_LIGHTHOUSE_FAKE_ECHO_URL: "1" }),
    );
    const all = everyOutput(out);
    expect(all).not.toContain("MadeUpPathTok0012");
    expect(all).not.toContain("MadeUpUserPass11");
    expect(all).not.toContain("/slow[REDACTED]");
    const evidence = (JSON.parse(readFileSync(join(workDir, "findings.json"), "utf8")) as { evidence: string }[]).map((f) => f.evidence).join("\n");
    expect(evidence).toContain("http://localhost:1/reset/[REDACTED]");
    expect(evidence).toContain("/slow?page=2&sort=asc (4.5s observed");
    const manifest = manifestOf(lhrDir);
    expect(manifest.lhrs.map((l) => l.route)).toEqual(["/reset/[REDACTED]", "/[REDACTED]@x/slow", "/slow?page=2&sort=asc"]);
    expect(readFileSync(join(lhrDir, manifest.lhrs[2]!.file), "utf8")).toContain("http://localhost:1/slow?page=2&sort=asc");
  });

  // Review 469-S1-1: a rewrite of the app-written text ran before the value scrub, so a credential the message quoted no
  // longer matched by value. The last form holds a space, where cutting the address alone would leave the value's tail.
  it("scrubs a route credential by value before a finding rewrites the message that quotes it (GitLab #3844)", async () => {
    const value = "MadeUpRouteCred)Tail0042";
    const spaced = "MadeUpSpaced Cred0077";
    const measured = JSON.parse(readFileSync(FAKE_MEASURED, "utf8")) as { audits: Record<string, unknown>; runWarnings?: string[] };
    measured.audits["largest-contentful-paint"] = { scoreDisplayMode: "error", errorMessage: `Could not load /slow?key=${value} from the page` };
    measured.audits["total-blocking-time"] = { scoreDisplayMode: "error", errorMessage: `Could not load wss://live.example.test/(a)/s?key=${value} or ${value} or /slow?pin=${spaced}` };
    const template = join(workDir, "fake-echo.json");
    writeFileSync(template, JSON.stringify(measured));
    const out = await run(
      [CLI, "--url", "http://localhost:1", "--route", `/slow?key=${value}`, "--route", `/slow?pin=${spaced}`, "--out", join(workDir, "findings.json")],
      fakeEnv([template, template]),
    );
    const all = everyOutput(out);
    expect(all).toContain("Could not load /slow");
    for (const part of ["Tail0042", "MadeUpRouteCred", "Cred0077", "MadeUpSpaced"]) expect(all).not.toContain(part);
  });

  it("scrubs a --url credential by value from a runtime error that ends the run (GitLab #3844)", async () => {
    const value = "MadeUpUrlCred)Tail0099";
    const template = join(workDir, "fake-runtime.json");
    writeFileSync(template, JSON.stringify({ runtimeError: { code: "NO_FCP", message: `failed on /x?key=${value} and ${value}` }, audits: {}, categories: {} }));
    const out = await run([CLI, "--url", `http://localhost:1/?key=${value}`, "--out", join(workDir, "findings.json")], fakeEnv([template, template, template]));
    const all = everyOutput(out);
    expect(all).toContain("NO_FCP");
    for (const part of ["Tail0099", "MadeUpUrlCred"]) expect(all).not.toContain(part);
  });

  // GitLab #2187: a token after a camelCase step and two segments after the step (Django's reset link) reached every
  // output whole. Made-up values; `/verifyEmail/sent` stays readable.
  it("hides a route token after a camelCase step or two segments on in every output (GitLab #2187)", async () => {
    const lhrDir = join(workDir, "lhr");
    const out = await run(
      [CLI, "--url", "http://localhost:1", "--route", "/resetPassword/Zq9x7Kp2Lm4NabC", "--route", "/reset/MQ/c3x-1a2b3c4d5e6f7a8b9c0d/", "--route", "/verifyEmail/sent", "--route", "/email/unSubscribe/Zq9UnsubTok77xY", "--lhr-dir", lhrDir, "--out", join(workDir, "findings.json")],
      fakeEnv([FAKE_SLOW, FAKE_SLOW, FAKE_SLOW, FAKE_SLOW], { HARVEY_LIGHTHOUSE_FAKE_ECHO_URL: "1" }),
    );
    const all = everyOutput(out);
    expect(all).not.toContain("Zq9x7Kp2Lm4NabC");
    expect(all).not.toContain("c3x-1a2b3c4d5e6f7a8b9c0d");
    // Review 322-R1-1/322-S1-1: a step word with a case change inside it, which main read case-insensitively.
    expect(all).not.toContain("Zq9UnsubTok77xY");
    const evidence = (JSON.parse(readFileSync(join(workDir, "findings.json"), "utf8")) as { evidence: string }[]).map((f) => f.evidence).join("\n");
    expect(evidence).toContain("http://localhost:1/resetPassword/[REDACTED]");
    expect(evidence).toContain("/reset/MQ/[REDACTED]/ (4.5s observed");
    expect(evidence).toContain("/verifyEmail/sent (4.5s observed");
    expect(manifestOf(lhrDir).lhrs.map((l) => l.route)).toEqual(["/resetPassword/[REDACTED]", "/reset/MQ/[REDACTED]/", "/verifyEmail/sent", "/email/unSubscribe/[REDACTED]"]);
  });

  // Review 317-R1-2 and 317-S1-1 (round 1): a route with a tab Chrome removes, a credential name the round-1 word list
  // missed, and a token in the name position each reached the LHRs, their file names, the manifest and the findings.
  it("keeps round 1's leaking route credentials out of every output (review 317-R1-2, 317-S1-1)", async () => {
    const lhrDir = join(workDir, "lhr");
    const out = await run(
      [CLI, "--url", "http://localhost:1", "--route", "/x?access_token=Ab12\tCd34Ef56", "--route", "/v?otpCode=48213977", "--route", "/cb?dXNlcjpaOXdYN3ZCM25NNQ==", "--lhr-dir", lhrDir, "--out", join(workDir, "findings.json")],
      fakeEnv([FAKE_SLOW, FAKE_SLOW, FAKE_SLOW], { HARVEY_LIGHTHOUSE_FAKE_ECHO_URL: "1" }),
    );
    const all = everyOutput(out);
    for (const secret of ["Cd34Ef56", "48213977", "dXNlcjpaOXdYN3ZCM25NNQ"]) expect(all).not.toContain(secret);
    expect(manifestOf(lhrDir).lhrs).toHaveLength(3);
  });

  // GitLab #1571: main()'s catch prints the failure reason. With the credentialed URL in the reason,
  // that line must still carry no secret.
  it("retried route that then fails: the coverage-disclosure line, the manifest and M7L-00 carry no credential", async () => {
    const lhrDir = join(workDir, "lhr");
    const out = await run(
      [CLI, "--url", CANARY_URL, "--route", CANARY_ROUTE, "--route", "/blank?x-vercel-protection-bypass=TOKSECRETQ", "--lhr-dir", lhrDir, "--out", join(workDir, "findings.json")],
      fakeEnv([FAKE_NOFCP, FAKE_MEASURED, FAKE_NOFCP]),
    );
    const disclosure = out.stderr.split("\n").find((l) => l.startsWith("Lighthouse tier could not run"));
    expect(disclosure).toMatch(/NO_FCP/);
    expect(disclosure).not.toContain("TOKSECRET");
    expect(everyOutput(out)).not.toContain("TOKSECRET");
    expect(manifestOf(lhrDir).failure).toMatch(/could not measure http:\/\/localhost:1\/blank/);
    expect(JSON.parse(readFileSync(join(workDir, "findings.json"), "utf8"))[0].id).toBe("M7L-00");
  });

  // The manifest's own scrub: a failure reason that quotes the URL only percent-encoded holds no
  // scheme:// for redactUrlsInText to parse, so only the value-based pass over lighthouse-run.json
  // removes the password from it.
  it("a failure reason quoting the URL percent-encoded leaves no credential in lighthouse-run.json", async () => {
    const lhrDir = join(workDir, "lhr");
    const encoded = join(workDir, "fake-nofcp-encoded-url.json");
    const nofcp = JSON.parse(readFileSync(FAKE_NOFCP, "utf8")) as { runtimeError: { message: string } };
    nofcp.runtimeError.message = `Navigation failed, requested url=${encodeURIComponent(`${CANARY_URL}/blank`)} (NO_FCP)`;
    writeFileSync(encoded, JSON.stringify(nofcp));
    const out = await run(
      [CLI, "--url", CANARY_URL, "--route", "/", "--route", "/blank", "--lhr-dir", lhrDir, "--out", join(workDir, "findings.json")],
      fakeEnv([FAKE_NOFCP, FAKE_MEASURED, encoded]),
    );
    const failure = manifestOf(lhrDir).failure;
    expect(failure).toMatch(/requested url=http%3A%2F%2F\[REDACTED\]%40localhost%3A1%2Fblank/);
    expect(failure).not.toContain("TOKSECRET");
    expect(everyOutput(out)).not.toContain("TOKSECRET");
  });

  // The route names which page failed: a credential-free route with an @ on a ported base reaches
  // stderr, the manifest and the M7L-00 evidence whole, not as "[REDACTED]".
  it("a credential-free @ route on a ported base is reported whole on the failure path", async () => {
    const lhrDir = join(workDir, "lhr");
    const out = await run(
      [CLI, "--url", "http://localhost:3000", "--route", "/", "--route", "/users/@alice", "--lhr-dir", lhrDir, "--out", join(workDir, "findings.json")],
      fakeEnv([FAKE_NOFCP, FAKE_MEASURED, FAKE_NOFCP]),
    );
    expect(out.stderr).toContain("lighthouse: auditing http://localhost:3000/users/@alice");
    expect(manifestOf(lhrDir).failure).toMatch(/could not measure http:\/\/localhost:3000\/users\/@alice: NO_FCP/);
    const findings = JSON.parse(readFileSync(join(workDir, "findings.json"), "utf8")) as { id: string; evidence: string }[];
    expect(findings[0]!.id).toBe("M7L-00");
    expect(findings[0]!.evidence).toContain("could not measure http://localhost:3000/users/@alice: NO_FCP");
    expect(everyOutput(out)).not.toContain("[REDACTED]");
    expect(out.stderr).not.toContain("reads as carrying a password");
  });

  // GitLab #1642's value half: WHATWG reads the first password as path (port 12) and rejects the
  // second URL (empty username), so neither is userinfo to credentialSecretsFromUrl; the base-only
  // spill reading removes it from stderr, the raw LHRs, lighthouse-run.json and the findings. The
  // first run measures (M7-SCOPE-00), the second NO_FCPs (M7L-00): both rows carry the disclosure.
  it.each([
    ["numeric port, then the password as path", "http://u:12/TOKSPILLEDPW@localhost:1", [FAKE_SLOW], "fake lighthouse: navigating to http://u:12/[REDACTED]@localhost:1/slow", "M7-SCOPE-00"],
    ["empty username (WHATWG rejects it)", "http://:TOKSPILLEDPW/@localhost:1", [FAKE_NOFCP, FAKE_NOFCP, FAKE_NOFCP], "fake lighthouse: navigating to http://[REDACTED]@localhost:1/slow", "M7L-00"],
  ])("a --url password WHATWG reads as path or rejects reaches no output: %s", async (_name, url, lhrs, navigating, row) => {
    const lhrDir = join(workDir, "lhr");
    const out = await run([CLI, "--url", url, "--route", "/slow", "--lhr-dir", lhrDir, "--out", join(workDir, "findings.json")], fakeEnv(lhrs, { HARVEY_LIGHTHOUSE_FAKE_ECHO_URL: "1" }));
    expect(out.stderr).toContain(navigating);
    expect(everyOutput(out)).not.toContain("TOKSPILLEDPW");
    expect(readNamesSafe(lhrDir).length).toBeGreaterThan(1);
    // GitLab #1652 (b): the operator is told how the base was read.
    expect(out.stderr).toContain("lighthouse-scan: the --url base reads as carrying a password after its host");
    const findings = JSON.parse(readFileSync(join(workDir, "findings.json"), "utf8")) as { id: string; evidence: string }[];
    expect(findings.find((f) => f.id === row)?.evidence).toContain(SPILLED_BASE_DISCLOSURE);
  });

  // GitLab #1652, operator ruling 2026-10-31 (option 1, keep it fail-safe): a credential-free base
  // whose path holds an @ reads like a password after a port, so it is redacted as one; the operator
  // gets the stderr notice and the M7 disclosure row says what it cost. Given as --url origin plus
  // --route (the test above), the same page is kept whole and no notice is printed.
  it("a credential-free --url base with an @ in its path is redacted, with the notice and the disclosure", async () => {
    const lhrDir = join(workDir, "lhr");
    const out = await run(
      [CLI, "--url", "http://localhost:3000/users/@alice", "--route", "/", "--route", "/slow", "--lhr-dir", lhrDir, "--out", join(workDir, "findings.json")],
      fakeEnv([FAKE_NOFCP, FAKE_MEASURED, FAKE_NOFCP]),
    );
    expect(out.stderr).toContain("lighthouse: auditing http://localhost:3000/[REDACTED]@alice/slow");
    expect(out.stderr).toContain("lighthouse-scan: the --url base reads as carrying a password after its host");
    expect(out.stderr).toContain("pass the origin as --url and the path as --route instead");
    expect(manifestOf(lhrDir).failure).toMatch(/could not measure http:\/\/localhost:3000\/\[REDACTED\]@alice\/slow: NO_FCP/);
    const findings = JSON.parse(readFileSync(join(workDir, "findings.json"), "utf8")) as { id: string; evidence: string }[];
    expect(findings[0]!.id).toBe("M7L-00");
    expect(findings[0]!.evidence).toContain("could not measure http://localhost:3000/[REDACTED]@alice/slow: NO_FCP");
    expect(findings[0]!.evidence).toContain(`(NO_FCP). ${SPILLED_BASE_DISCLOSURE}`);
    expect(everyOutput(out)).not.toContain("/users/@alice");
  });

  // GitLab #1779: the short spilled piece `t` (after `?`) was redacted wherever `?t` appeared, so a
  // resource URL in the raw LHR read `lib.js[REDACTED]=123`. It is redacted only in the audited URL.
  it("a short spilled password piece leaves an unrelated lib.js?t=123 in the raw LHR whole", async () => {
    const lhrDir = join(workDir, "lhr");
    const withLib = join(workDir, "fake-measured-lib.json");
    const lhr = JSON.parse(readFileSync(FAKE_MEASURED, "utf8")) as { audits: Record<string, { details: { items: { url: string }[] } }> };
    lhr.audits["network-requests"]!.details.items.push({ url: "https://cdn.example/lib.js?t=123" });
    writeFileSync(withLib, JSON.stringify(lhr));
    const out = await run([CLI, "--url", "http://u:/a?t@app.example", "--lhr-dir", lhrDir, "--out", join(workDir, "findings.json")], fakeEnv([withLib]));
    const saved = readFileSync(join(lhrDir, manifestOf(lhrDir).lhrs[0]!.file), "utf8");
    expect(saved).toContain("https://cdn.example/lib.js?t=123");
    expect(saved).not.toContain("lib.js[REDACTED]");
    // The audited URL Chrome reports (`http://u/a?t@app.example/`) is still redacted.
    expect(everyOutput(out)).not.toMatch(/\/\/u\/a\?t|a\?t@app/);
  });

  // GitLab #1643/#1629: forms WHATWG (and Chrome) accept that no layer read as a credentialed URL:
  // no `//` after a special scheme, C0 controls or a tab where WHATWG deletes them, and a password
  // whose dot segments Chrome removes. /slow NO_FCPs and is retried, then /blank NO_FCPs, so the
  // retry, the failure reason, the manifest and the M7L-00 disclosure all quote the URL.
  it.each([
    ["slashless special scheme", "http:u:/TOKSHAPEPW#@localhost:1"],
    ["one slash, backslashes", "http:\\\\u:/TOKSHAPEPW?@localhost:1"],
    ["leading C0 control", "\u0001http://u:TOKSHAPEPW@localhost:1"],
    // The seam gives the LHR Chrome's href, not the typed text, so these two are guards only for a
    // password whose href form differs from the typed one: a plain userinfo password under a scheme
    // with a tab (main finds no credential there), and a \-prefixed password with dot segments, a `/?`
    // and a `#` before the @ (main leaves `TOKSHAPEPW` in the href).
    ["tab inside the scheme", "ht\ttp://u:TOKSHAPEPW@localhost:1"],
    ["dot segments in a \\-prefixed password", "http://u:\\.\\TOKSHAPEPW/?#@localhost:1"],
  ])("a --url WHATWG accepts in a non-canonical form reaches no output: %s", async (_name, url) => {
    const lhrDir = join(workDir, "lhr");
    const out = await run(
      [CLI, "--url", url, "--route", "/slow", "--route", "/blank", "--lhr-dir", lhrDir, "--out", join(workDir, "findings.json")],
      fakeEnv([FAKE_NOFCP, FAKE_SLOW, FAKE_NOFCP], { HARVEY_LIGHTHOUSE_FAKE_ECHO_URL: "1" }),
    );
    expect(out.stderr.match(/fake lighthouse: navigating to/g)).toHaveLength(3);
    expect(out.stderr).toMatch(/Lighthouse tier could not run .*NO_FCP/);
    expect(JSON.parse(readFileSync(join(workDir, "findings.json"), "utf8"))[0].id).toBe("M7L-00");
    expect(everyOutput(out)).not.toContain("TOKSHAPEPW");
  });

  it("findings printed to stdout (no --out) carry no credential", async () => {
    const out = await run([CLI, "--url", CANARY_URL, "--route", "/slow"], fakeEnv([FAKE_SLOW]));
    expect(JSON.stringify(JSON.parse(out.stdout))).toContain("[REDACTED]@localhost:1/slow");
    expect(out.stdout + out.stderr).not.toContain("TOKSECRET");
  });

  it("refuses to fabricate results outside vitest", async () => {
    const env = fakeEnv([FAKE_MEASURED]);
    delete env.VITEST;
    await expect(run([CLI, "--url", "http://localhost:1"], env)).rejects.toThrow(/exited 2: .*test seam/s);
    // Refused before the list is read: a missing file outside vitest is the same refusal, not a crash.
    await expect(run([CLI, "--url", "http://localhost:1"], { ...env, HARVEY_LIGHTHOUSE_FAKE_LHRS: join(workDir, "absent.json") })).rejects.toThrow(/exited 2: .*test seam/s);
  });
});

// #841: launchChrome() falling through on a soft NO_FCP result (not just a hard launch failure) is
// covered as a hermetic unit test of the extracted retry contract — see
// src/lighthouse-chrome-candidates.test.ts. A real nested Chrome launch has proven unreliable to
// even exercise inside a sandboxed child process here (the same class of issue #838 found with
// jscpd: it hangs making zero requests, rather than failing fast, when launched several process
// generations under this environment's sandbox) — real-browser behavior stays untested in THIS
// file per its existing convention (only #556's ENOENT case is a child-process test).

// #818: proves the resolved browser-candidate ORDER without ever launching a browser (no
// system/network dependency in the test itself) via the LIGHTHOUSE_PRINT_CHROME_ORDER dry-run
// seam — the fastest way to pin the fallback chain the header comment documents.
describe("lighthouse-scan: browser-candidate resolution order (#818)", () => {
  async function printOrder(env: Record<string, string>): Promise<string> {
    const { stdout } = await run([CLI], { PATH: process.env.PATH ?? "", HOME: process.env.HOME ?? "", LIGHTHOUSE_PRINT_CHROME_ORDER: "1", ...env });
    return stdout.trim();
  }

  it("tries the bundled Playwright chromium before system Chrome by default", async () => {
    expect(await printOrder({})).toBe("bundled-playwright,system,provisioned");
  });

  it("an explicit LIGHTHOUSE_CHROME_PATH override short-circuits every other candidate", async () => {
    expect(await printOrder({ LIGHTHOUSE_CHROME_PATH: "/some/chrome" })).toBe("override");
  });

  it("LIGHTHOUSE_SKIP_BUNDLED_CHROMIUM skips straight to system Chrome", async () => {
    expect(await printOrder({ LIGHTHOUSE_SKIP_BUNDLED_CHROMIUM: "1" })).toBe("system,provisioned");
  });

  it("both skip flags leave only network-dependent provisioning as a candidate", async () => {
    expect(await printOrder({ LIGHTHOUSE_SKIP_BUNDLED_CHROMIUM: "1", LIGHTHOUSE_SKIP_SYSTEM_CHROME: "1" })).toBe("provisioned");
  });
});

// GitLab #2350: the build runs the target's own script, so it must not see the operator's environment. The build here
// records what it can see into a marker outside the target and fails, so the CLI stops before serving or Chrome.
describe("lighthouse-scan's target build sees no parent credential (GitLab #2350)", () => {
  let workDir: string;
  beforeEach(() => (workDir = mkdtempSync(join(tmpdir(), "harvey-lh-env-"))));
  afterEach(() => rmSync(workDir, { recursive: true, force: true }));

  it("hides a parent credential from the target's npm build", async () => {
    const target = join(workDir, "target");
    const marker = join(workDir, "build-env");
    mkdirSync(target);
    const build = `node -e "require('fs').writeFileSync('${marker}', 'token=' + (process.env.HARVEY_FAKE_ENGAGEMENT_TOKEN || 'hidden')); process.exit(1)"`;
    writeFileSync(join(target, "package.json"), JSON.stringify({ name: "client", private: true, scripts: { build } }));
    // With no sandbox, so the build can write its marker beside the target (GitLab #2450 refuses that write in one).
    await run([CLI, target, "--out", join(workDir, "findings.json")], { PATH: process.env.PATH ?? "", HOME: process.env.HOME ?? "", HARVEY_FAKE_ENGAGEMENT_TOKEN: "harvey-fake-engagement-token-2350", HARVEY_CLIENT_SANDBOX: "unavailable" });
    expect(readFileSync(marker, "utf8")).toBe("token=hidden");
  });
});

// GitLab #2450 marker: where the host has a sandbox the target's build runs in a copy Harvey made, under it. A build that
// writes beside the target and into the target itself is refused both (the disclosure says the sandbox ran it), and the
// same build with no sandbox writes both.
describe.runIf(process.platform === "darwin")("lighthouse-scan builds the target in the sandbox, in a copy (GitLab #2450)", () => {
  let workDir: string;
  beforeEach(() => (workDir = mkdtempSync(join(tmpdir(), "harvey-lh-sandbox-"))));
  afterEach(() => rmSync(workDir, { recursive: true, force: true }));
  const env = (): Record<string, string> => ({ PATH: process.env.PATH ?? "", HOME: process.env.HOME ?? "" });
  // Each case runs the CLI once, so a loaded host keeps it inside the file's per-test bound.

  /** A target whose build writes beside it, into it and into its working folder, then fails. */
  function writingTarget(): { target: string; outside: string; inTarget: string } {
    const target = join(workDir, "target");
    mkdirSync(target);
    const outside = join(workDir, "outside-write");
    const inTarget = join(target, "in-target-write");
    const build = `node -e "const fs = require('fs'); for (const p of ['${outside}', '${inTarget}']) { try { fs.writeFileSync(p, 'x'); } catch (e) { console.error(e.code); } } fs.writeFileSync('copy-write', 'x'); process.exit(1)"`;
    writeFileSync(join(target, "package.json"), JSON.stringify({ name: "client", private: true, scripts: { build } }));
    return { target, outside, inTarget };
  }

  it("refuses the build a write outside its copy", async () => {
    const { target, outside, inTarget } = writingTarget();
    const sandboxed = await run([CLI, target, "--out", join(workDir, "sandboxed.json")], env());
    expect(existsSync(outside) || existsSync(inTarget) || existsSync(join(target, "copy-write"))).toBe(false);
    expect(sandboxed.stderr).toContain("building target (npm run build) in a copy of");
    expect(readFileSync(join(workDir, "sandboxed.json"), "utf8")).toContain("ran inside Harvey's client-code sandbox, in a throwaway copy of the checkout");
  });

  it("lets the same build write all three with no sandbox", async () => {
    const { target, outside, inTarget } = writingTarget();
    await run([CLI, target, "--out", join(workDir, "open.json")], { ...env(), HARVEY_CLIENT_SANDBOX: "unavailable" });
    expect(existsSync(outside) && existsSync(inTarget) && existsSync(join(target, "copy-write"))).toBe(true);
    expect(readFileSync(join(workDir, "open.json"), "utf8")).not.toContain("client-code sandbox");
  });

  /** A target with a clone credential in its .git/config, whose build prints that file, then fails. */
  function tokenTarget(): string {
    const target = join(workDir, "target");
    mkdirSync(join(target, ".git"), { recursive: true });
    writeFileSync(join(target, ".git", "config"), "[remote \"origin\"]\n\turl = https://oauth2:glpat-FAKE2450LH@gitlab.example/x.git\n");
    writeFileSync(join(target, "package.json"), JSON.stringify({ name: "client", private: true, scripts: { build: `cat '${join(target, ".git", "config")}'; exit 1` } }));
    return target;
  }

  // 448-S1-2: the build has port 443 open, so the checkout's .git/config (left out of the copy) must stay unreadable;
  // the client-visible reason names the refused read and the build's grant. 448-S1-P1: and no machine-local path.
  it("keeps the checkout's .git/config from the networked build, names the refusal, and puts no local path in the finding", async () => {
    const target = tokenTarget();
    const sandboxed = await run([CLI, target, "--out", join(workDir, "sandboxed.json")], env());
    const finding = readFileSync(join(workDir, "sandboxed.json"), "utf8");
    expect(sandboxed.stderr + finding).not.toContain("glpat-FAKE2450LH");
    expect(finding).toMatch(/`npm run build` in the target failed — no servable build to audit; the sandbox refused an operation: cat: [^"]*: Operation not permitted The target's build ran inside Harvey's client-code sandbox/);
    expect(finding).toContain("connect to port 443 on any host");
    for (const local of [target, realpathSync(target), workDir]) expect(finding).not.toContain(local);
  });

  // 448-S2-2: a refused write under the operator's home folder reaches M7L-00 with the home folder written `~`.
  it("writes the operator's home folder as ~ in the refusal the finding quotes", async () => {
    const target = join(workDir, "target");
    mkdirSync(target);
    const denied = join(homedir(), ".harvey-2450-denied-probe");
    writeFileSync(join(target, "package.json"), JSON.stringify({ name: "client", private: true, scripts: { build: `touch '${denied}'; exit 1` } }));
    await run([CLI, target, "--out", join(workDir, "home.json")], env());
    const finding = readFileSync(join(workDir, "home.json"), "utf8");
    expect(existsSync(denied)).toBe(false);
    expect(finding).toContain("the sandbox refused an operation: touch: ~/.harvey-2450-denied-probe: Operation not permitted");
    expect(finding).not.toContain(homedir());
  });

  it("reads the same .git/config with no sandbox", async () => {
    const target = tokenTarget();
    const open = await run([CLI, target, "--out", join(workDir, "open.json")], { ...env(), HARVEY_CLIENT_SANDBOX: "unavailable" });
    expect(open.stdout + open.stderr).toContain("glpat-FAKE2450LH");
  });

  /** A workspace whose member's build needs a dependency hoisted to the root; returns the root and the member. */
  function workspace(): { root: string; member: string } {
    const root = join(workDir, "ws");
    mkdirSync(join(root, ".git"), { recursive: true });
    writeFileSync(join(root, "package.json"), JSON.stringify({ name: "zq-2450-lh-ws", private: true, workspaces: ["apps/*"] }));
    mkdirSync(join(root, "node_modules", "dep"), { recursive: true });
    writeFileSync(join(root, "node_modules", "dep", "package.json"), JSON.stringify({ name: "dep", version: "1.0.0", main: "index.js" }));
    writeFileSync(join(root, "node_modules", "dep", "index.js"), 'module.exports = "HOISTED-DEP-2450";');
    const member = join(root, "apps", "web");
    mkdirSync(member, { recursive: true });
    writeFileSync(join(member, "package.json"), JSON.stringify({ name: "web", version: "1.0.0", scripts: { build: `node -e "console.error(require('dep')); process.exit(1)"` } }));
    return { root, member };
  }

  // 448-R1-2: a workspace member whose dependency is hoisted to the root builds from a copy of that root when
  // --checkout-root names it; named alone, the copy is refused with a reason naming the flag.
  it("builds a workspace member against its root's hoisted packages with --checkout-root", async () => {
    const { root, member } = workspace();
    const rooted = await run([CLI, member, "--checkout-root", root, "--out", join(workDir, "rooted.json")], env());
    expect(rooted.stderr).toContain("HOISTED-DEP-2450");
  });

  it("names --checkout-root when a workspace member is named alone", async () => {
    const { member } = workspace();
    await run([CLI, member, "--out", join(workDir, "alone.json")], env());
    expect(readFileSync(join(workDir, "alone.json"), "utf8")).toContain("rerun with --checkout-root naming that folder (../.. from the target) to copy it, or with HARVEY_CLIENT_SANDBOX=unavailable to run the build with no sandbox, in the checkout itself");
  });
});
