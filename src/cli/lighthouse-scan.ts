// M7 [L] tier (#387) — runs Lighthouse against a LOCAL build of the target and shapes the Core
// Web Vitals metrics into Finding[] via src/lighthouse.ts's parseLighthouseFindings. Operator
// decision (#387): run locally — Harvey builds and serves the target itself (`npm run build` +
// `npm run start`) and points Lighthouse at that local server, NOT a client staging URL. Pass
// `--url <base>` to skip build/serve and audit an already-running instance instead.
//
//   pnpm lighthouse-scan <target-dir> [--route /path]... [--port 3000] [--out findings.lh.json] [--checkout-root <dir>]
//   --checkout-root names the client checkout that holds the target, the outer limit of the copy a sandboxed build
//   runs in (GitLab #2450, as dynamic-validate and quality-scan take it): a workspace member builds in a copy of the
//   workspace root that lists it.
//   pnpm lighthouse-scan --url http://localhost:3000 --route / --route /dashboard --out …
//   --lhr-dir <dir> keeps each route's RAW Lighthouse result plus lighthouse-run.json (target git
//   remote/commit/package, sha256 of every LHR) so a measurement stays re-readable (#274). A
//   credential in --url or a route is redacted from every LHR, file name and manifest (GitLab #1470).
//
// Browser resolution (#387, #488, #556, #818), in order:
//   1. LIGHTHOUSE_CHROME_PATH — an explicit override, always wins.
//   2. The Playwright chromium this repo already installs for report-template (#818) — tried
//      FIRST: it needs no system install and no network, so CWV is not gated on either. Skip via
//      LIGHTHOUSE_SKIP_BUNDLED_CHROMIUM=1 (operator/test seam to force steps 3/4). It is a
//      Chrome-for-Testing build, just an older pinned one. MEASURED 2026-10-15 (macOS arm64,
//      headless, the flags below): the bundled HeadlessChrome/149 returned NO_FCP on 2/2 routes
//      of a real Next 16 build (a copy of the ATC app, dummy env), while system HeadlessChrome/155
//      measured both routes — so the `--disable-gpu --disable-dev-shm-usage` flags did NOT cure
//      NO_FCP there and the candidate-verification fallthrough (#841) is what keeps CWV measured.
//      Raw LHRs: ~/.cache/claude-raw-logs/Harvey/2026-10-15-274-atc-lhr-*.json. One host/one
//      build; re-measure before treating this as general. See docs/design/m7-chrome-provisioning.md.
//   3. A system Chrome — chrome-launcher auto-detects one (skip via LIGHTHOUSE_SKIP_SYSTEM_CHROME=1,
//      an operator/test seam to force step 4 on a machine that does have one).
//   4. A PROVISIONED Chrome-for-Testing build (#556) — last resort, since it needs network:
//      `@puppeteer/browsers`' programmatic `install()`, from a LOCKFILE-PINNED devDependency
//      (#1324 — it is no longer a runtime `npm install`, see provisionChrome below), cached under
//      ~/.cache/harvey/chrome-for-testing so repeat runs skip the download. See
//      docs/design/m7-chrome-provisioning.md.
// A run that still measures nothing (NO_FCP on every reachable candidate) is surfaced as the
// fail-loud M7L-00 disclosure, never a silent clean. A chrome that LAUNCHES but yields NO_FCP (or
// any other Lighthouse runtimeError) on the first route is treated the same as a launch failure —
// killed, and the resolution order falls through to the next candidate (#841) — by verifying each
// auto-resolved candidate against that first route as part of selecting it, not just checking that
// it launched. An explicit LIGHTHOUSE_CHROME_PATH override is exempt: it "always wins" (no
// fallthrough), so a soft failure there still propagates as-is.
//
// chrome-launcher spawns Chrome as a raw child_process; a bad path (e.g. a stale
// LIGHTHOUSE_CHROME_PATH) makes Node emit an unhandled 'error' event on that child process, which
// crashes the whole CLI before main()'s try/catch ever sees it (#556). safeLaunch() wraps every
// launch() call with a scoped `uncaughtException` handler so that failure degrades through the same
// M7L-00 disclosure as every other unmeasurable case, instead of an uncaught exit.
//
// Fail-loud (CLAUDE.md coverage doctrine): if the target can't be built, served, or driven, the
// CWV tier is UNMEASURED — this writes lighthouseUnavailableFinding(reason) with the reason and
// exits 0, the same "record the gap, don't silently skip" contract as M5-00/M8-00. It never
// pretends a run happened. The build/serve/parse path is an untested thin I/O wrapper per the repo
// convention (the parse/threshold/degrade logic it calls is unit-tested in src/lighthouse.test.ts);
// the browser-resolution error routing (#556) IS tested as a child process — see
// lighthouse-scan.test.ts.

import "./sync-stdio.js";
import { setTimeout as sleep } from "node:timers/promises";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { availableParallelism, homedir, loadavg } from "node:os";
import { join, resolve } from "node:path";
import { Browser, detectBrowserPlatform, install as installBrowser, resolveBuildId } from "@puppeteer/browsers";
import { launch, type LaunchedChrome, type Options as LaunchOptions } from "chrome-launcher";
import runLighthouse from "lighthouse";
import { runClientStep, sandboxDenialLine, sandboxStepNote, stageBuildCopy, startClientApp } from "../client-app-run.js";
import { checkoutRootProblem, releaseCopy } from "../client-install.js";
import { clientSandbox, type LocalPorts, noteUnsandboxed } from "../client-sandbox.js";
import type { Finding } from "../findings.js";
import { lighthouseRunErrorReason, lighthouseScopeDisclosureFinding, lighthouseUnavailableFinding, parseLighthouseFindings, serveCommand, SPILLED_BASE_DISCLOSURE, type LighthousePageResult, type LighthouseResult } from "../lighthouse.js";
import { tryChromeCandidates, type ChromeCandidate } from "../lighthouse-chrome-candidates.js";
import { buildLhrProvenance, lhrFileName, redactUrl, redactUrlsInText, type SavedLhr } from "../lighthouse-provenance.js";
import { detectTargetFramework } from "../scan/framework-detect.js";
import { credentialSecretsFromUrl, redactConfiguredSecrets, redactJsonStrings, routeCredentialSecrets, spilledBaseSecrets } from "../secret-redact.js";

// Value-flags consume the next token; --route repeats. Anything left over is the target dir.
const VALUE_FLAGS = new Set(["--url", "--out", "--port", "--route", "--lhr-dir", "--checkout-root"]);
const rawArgs = process.argv.slice(2);
const flags: Record<string, string> = {};
const routes: string[] = [];
const positionals: string[] = [];
for (let i = 0; i < rawArgs.length; i++) {
  const a = rawArgs[i]!;
  if (VALUE_FLAGS.has(a)) {
    const val = rawArgs[++i];
    if (val === undefined) break;
    if (a === "--route") routes.push(val);
    else flags[a] = val;
  } else if (!a.startsWith("--")) {
    positionals.push(a);
  }
}
const baseUrl = flags["--url"];
const targetArg = positionals[0];
const outPath = flags["--out"];
const lhrDir = flags["--lhr-dir"];
const port = flags["--port"] ? Number(flags["--port"]) : 3000;
const checkoutRoot = flags["--checkout-root"] === undefined ? undefined : resolve(flags["--checkout-root"]);
if (checkoutRoot !== undefined && targetArg !== undefined) {
  const problem = checkoutRootProblem(resolve(targetArg), checkoutRoot);
  if (problem !== undefined) {
    console.error(problem);
    process.exit(2);
  }
}
if (routes.length === 0) routes.push("/");

// GitLab #1470/#1571: the one redaction path every output of this CLI goes through. A credential in
// the --url (userinfo, a ?token, a #access_token) or in a route's query is collected by VALUE here,
// then removed from stdout and stderr (including Lighthouse's and chrome-launcher's own writes),
// from every raw LHR and its file name, from lighthouse-run.json and from the findings. Raw LHRs
// repeat the --url's userinfo on every resource URL (MEASURED 2026-10-30, Lighthouse 13.4.0), and the
// TTFB opportunity copied that URL into the client-facing findings. The redactUrl calls at each
// message and redactUrlsInText on free text stay as independent layers in front of this one.
// GitLab #2127: a route's own credentials come from routeCredentialSecrets, which reads its path and keeps a query
// parameter that is not credential-shaped (`?page=2`) readable; the base is joined to each route's path only, so the
// base's own credentials are still read in the context of every audited URL.
const spilledBase = baseUrl ? spilledBaseSecrets(baseUrl) : [];
const urlSecrets = [
  ...new Set([
    ...[baseUrl, ...routes.map((r) => `${(baseUrl ?? `http://localhost:${port}`).replace(/\/$/, "")}${(r.startsWith("/") ? r : `/${r}`).replace(/[?#].*$/s, "")}`)].flatMap((u) => (u ? credentialSecretsFromUrl(u) : [])),
    ...routes.flatMap(routeCredentialSecrets),
    ...spilledBase,
  ]),
];
// GitLab #1652 (operator ruling 2026-10-31, option 1): a base read as a spilled password stays
// redacted, the operator is told so on stderr, and the run's disclosure row carries the trade-off.
const spilledBaseNote = spilledBase.length > 0 ? SPILLED_BASE_DISCLOSURE : undefined;
const scrub = (text: string): string => redactConfiguredSecrets(text, urlSecrets);
const scrubJson = <T>(value: T): T => redactJsonStrings(value, urlSecrets) as T;
if (urlSecrets.length > 0) {
  for (const stream of [process.stdout, process.stderr]) {
    const write = stream.write.bind(stream) as (chunk: unknown, ...rest: unknown[]) => boolean;
    stream.write = ((chunk: unknown, ...rest: unknown[]) =>
      write(typeof chunk === "string" ? scrub(chunk) : chunk instanceof Uint8Array ? scrub(Buffer.from(chunk).toString("utf8")) : chunk, ...rest)) as typeof stream.write;
  }
}

// GitLab #1467 test seam: replays canned LHR templates instead of launching Chrome and Lighthouse,
// so the --lhr-dir retry/manifest seam and the redaction path can be tested through this real CLI
// (a real nested Chrome launch is unreliable under the heavy-suite sandbox; see
// lighthouse-scan.test.ts). Each Lighthouse call takes the next file from the JSON array the
// variable names; `__HARVEY_FAKE_URL__` and `__HARVEY_FAKE_ORIGIN__` in it become the audited URL as
// Chrome reports it (WHATWG's href) and its scheme://authority, as a real run embeds them. It fabricates measurements, so it refuses
// to run outside vitest.
if (process.env.HARVEY_LIGHTHOUSE_FAKE_LHRS && !process.env.VITEST) {
  console.error("HARVEY_LIGHTHOUSE_FAKE_LHRS is a test seam that fabricates Lighthouse results; refusing to run outside vitest.");
  process.exit(2);
}
const fakeLhrFiles = process.env.HARVEY_LIGHTHOUSE_FAKE_LHRS ? (JSON.parse(readFileSync(process.env.HARVEY_LIGHTHOUSE_FAKE_LHRS, "utf8")) as string[]) : undefined;

// #818 test/operator seam: prints the resolved browser-candidate order (see the header comment)
// and exits WITHOUT ever launching a browser — the fastest, network-free way to prove the
// fallback ordering is wired as intended, mirroring the LIGHTHOUSE_SKIP_* seams below.
if (process.env.LIGHTHOUSE_PRINT_CHROME_ORDER) {
  const order: string[] = process.env.LIGHTHOUSE_CHROME_PATH ? ["override"] : [];
  if (!order.length) {
    if (!process.env.LIGHTHOUSE_SKIP_BUNDLED_CHROMIUM) order.push("bundled-playwright");
    if (!process.env.LIGHTHOUSE_SKIP_SYSTEM_CHROME) order.push("system");
    order.push("provisioned");
  }
  console.log(order.join(","));
  process.exit(0);
}

if (!baseUrl && !targetArg) {
  console.error("usage: pnpm lighthouse-scan <target-dir> [--route /path]... [--port 3000] [--out file]  (or --url <base>)");
  process.exit(2);
}
if (spilledBaseNote) {
  console.error(
    "lighthouse-scan: the --url base reads as carrying a password after its host (the text between the host and a later @), so that text is redacted from every output. If the base holds no credential and its path holds an @, pass the origin as --url and the path as --route instead (--url <scheme>://<host>:<port> --route <path>).",
  );
}

function emit(findings: Finding[]): void {
  const json = `${JSON.stringify(scrubJson(findings), null, 2)}\n`;
  if (outPath) {
    writeFileSync(outPath, json);
    console.error(`wrote ${findings.length} findings to ${outPath}`);
  } else {
    console.log(json);
  }
}

async function playwrightChromePath(): Promise<string | undefined> {
  try {
    const { chromium } = await import("playwright");
    return chromium.executablePath() || undefined;
  } catch {
    return undefined;
  }
}

function chromeCacheDir(): string {
  return process.env.HARVEY_CHROME_CACHE_DIR || join(homedir(), ".cache", "harvey", "chrome-for-testing");
}

// Provisions a Lighthouse-compatible Chrome (#556) through `@puppeteer/browsers`, a LOCKFILE-PINNED
// devDependency of this repo (#1324). Until 2026-07-28 it shelled out to `npm install --prefix
// <cache> --no-save @puppeteer/browsers` at RUN TIME, and the recorded reason was that
// `package.json` is a supervised path for this repo. It never was — the operator ruled on
// 2026-07-27 and the file itself, checked as it stood the day #556 was worked, never listed it. The
// cost that false constraint bought was concrete and this step is where it lands hardest: an
// unpinned `latest` resolve, with no lockfile and no recorded integrity hash, fetched and EXECUTED
// during a scan, on a client's machine. A pinned devDependency is pnpm-integrity-checked at our
// install time instead. It also retires the parsing of the CLI's stdout for an executable path.
//
// What this does NOT remove is the network: `install()` still downloads ~150 MB of Chrome-for-
// Testing from Google's CDN the first time. That is the step's whole purpose, and it stays the LAST
// resort in the resolution order for exactly that reason. Cached under chromeCacheDir()/browsers —
// the same directory the CLI wrote to, so a machine that already provisioned keeps its cache — and
// `install()` is idempotent, so this is cheap to call on every run.
//
// Returns undefined (never throws) on any failure — the caller falls back to the next resolution
// step rather than treating a failed provision as fatal.
async function provisionChrome(): Promise<string | undefined> {
  if (fakeLhrFiles) return "fake-provisioned-chrome";
  const cacheDir = join(chromeCacheDir(), "browsers");
  try {
    const platform = detectBrowserPlatform();
    if (!platform) {
      console.error(`chrome-for-testing provisioning: @puppeteer/browsers does not recognise this platform`);
      return undefined;
    }
    const buildId = await resolveBuildId(Browser.CHROME, platform, "stable");
    console.error(`provisioning a Lighthouse-compatible Chrome (chrome-for-testing ${buildId}) into ${cacheDir} …`);
    const installed = await installBrowser({ browser: Browser.CHROME, buildId, cacheDir, platform });
    return existsSync(installed.executablePath) ? installed.executablePath : undefined;
  } catch (err) {
    console.error(`chrome-for-testing provisioning failed: ${err instanceof Error ? err.message : String(err)}`);
    return undefined;
  }
}

// chrome-launcher's launch() spawns Chrome as a raw child_process; when that spawn itself fails
// (e.g. ENOENT on a bad chromePath), Node emits an unhandled 'error' event on the ChildProcess
// EventEmitter, which chrome-launcher never listens for — Node then throws it as an uncaughtException
// that bypasses every promise .catch() in between, including main()'s try/catch (#556, observed live:
// a bad LIGHTHOUSE_CHROME_PATH exits the whole CLI with ENOENT instead of degrading to M7L-00).
// This wraps a launch() attempt with a SCOPED, single-use uncaughtException handler so that failure
// surfaces as an ordinary rejected promise instead — the listener is removed as soon as launch()
// settles either way, so it never swallows an unrelated error from later in the run.
function safeLaunch(opts: LaunchOptions): Promise<LaunchedChrome> {
  if (fakeLhrFiles) return Promise.resolve({ port: 0, kill: () => undefined } as unknown as LaunchedChrome);
  return new Promise((resolvePromise, reject) => {
    let settled = false;
    const onUncaught = (err: unknown) => {
      if (settled) return;
      settled = true;
      process.removeListener("uncaughtException", onUncaught);
      reject(err instanceof Error ? err : new Error(String(err)));
    };
    process.once("uncaughtException", onUncaught);
    launch(opts).then(
      (chrome) => {
        if (settled) return;
        settled = true;
        process.removeListener("uncaughtException", onUncaught);
        resolvePromise(chrome);
      },
      (err: unknown) => {
        if (settled) return;
        settled = true;
        process.removeListener("uncaughtException", onUncaught);
        reject(err instanceof Error ? err : new Error(String(err)));
      },
    );
  });
}

// Launches Chrome for Lighthouse and verifies it against `probeRoute` — see the browser-resolution
// order in the header comment and #841 on why verification is part of candidate selection, not a
// separate step. Returns the already-audited first page alongside the chrome so main() doesn't pay
// for a second Lighthouse run against the same route.
async function launchChrome(probeBase: string, probeRoute: string): Promise<{ chrome: LaunchedChrome; firstPage: LighthousePageResult }> {
  // #818: --disable-dev-shm-usage avoids the renderer crashing on the small /dev/shm typical of
  // sandboxed/containerized hosts (a documented root cause of headless Chrome's "page did not
  // paint any content" / NO_FCP, independent of which chromePath below produces the crash);
  // --disable-gpu is the standard headless-on-a-host-with-no-GPU companion flag. Applied to every
  // candidate, not just the bundled one, since any of them can hit the same failure mode.
  const chromeFlags = ["--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage"];
  const override = process.env.LIGHTHOUSE_CHROME_PATH;
  if (override) {
    // An explicit override "always wins" (see header comment) — no fallthrough on a soft failure
    // here, only on the earlier ENOENT-style launch failure (#556, still handled by safeLaunch).
    const chrome = await safeLaunch({ chromeFlags, chromePath: override });
    return { chrome, firstPage: await auditRoute(probeBase, probeRoute, chrome.port) };
  }

  // #841: a candidate that launches but can't measure `probeRoute` (NO_FCP or any other Lighthouse
  // runtimeError) is no more usable than one that failed to launch — kill it and re-throw so
  // tryChromeCandidates (src/lighthouse-chrome-candidates.ts) falls through to the next candidate
  // exactly like it already does for a thrown safeLaunch.
  async function attempt(chromePath: string | undefined): Promise<{ chrome: LaunchedChrome; firstPage: LighthousePageResult }> {
    const chrome = await safeLaunch({ chromeFlags, chromePath });
    try {
      return { chrome, firstPage: await auditRoute(probeBase, probeRoute, chrome.port) };
    } catch (err) {
      await chrome.kill();
      throw err;
    }
  }

  const candidates: ChromeCandidate<{ chrome: LaunchedChrome; firstPage: LighthousePageResult }>[] = [];

  // #818: try the Playwright chromium this repo already vendors FIRST — it needs no system
  // install and no network, so CWV is not gated on either. Skippable via
  // LIGHTHOUSE_SKIP_BUNDLED_CHROMIUM=1 (an operator/test seam to force the steps below on a
  // machine that does have this candidate, mirroring LIGHTHOUSE_SKIP_SYSTEM_CHROME).
  if (!process.env.LIGHTHOUSE_SKIP_BUNDLED_CHROMIUM) {
    const bundled = await playwrightChromePath();
    if (bundled) candidates.push({ label: "bundled-playwright", attempt: () => attempt(bundled) });
  }

  if (!process.env.LIGHTHOUSE_SKIP_SYSTEM_CHROME) {
    candidates.push({ label: "system", attempt: () => attempt(undefined) });
  }

  // Network-dependent provisioning is the last resort now — every earlier candidate is either
  // already on disk (bundled) or already installed (system), so this is the only step that can
  // fail purely because the host has no network access. Resolved lazily (inside attempt(), not
  // here) so it's only ever invoked when reached — an earlier candidate succeeding must not pay
  // for a provisioning check.
  candidates.push({
    label: "provisioned",
    attempt: async () => {
      const provisioned = await provisionChrome();
      if (!provisioned) throw new Error("no Chrome could be provisioned");
      return attempt(provisioned);
    },
  });

  return tryChromeCandidates(candidates);
}

async function waitForServer(url: string, timeoutMs: number): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(2000) });
      if (res.status < 500) return true;
    } catch {
      // not up yet
    }
    await sleep(500);
  }
  return false;
}

// Resolves a running base URL to audit: either the caller-supplied --url, or a local server this
// CLI builds and starts. Returns a cleanup to tear down anything it spun up. Throws (with a
// human reason) when the target can't be built or served — the caller turns that into the
// fail-loud disclosure finding.
async function resolveTarget(): Promise<{ base: string; cleanup: () => void }> {
  if (baseUrl) return { base: baseUrl.replace(/\/$/, ""), cleanup: () => {} };

  const targetDir = resolve(targetArg!);
  // GitLab #2450: with a sandbox, the build and the server run in a copy Harvey makes (stageBuildCopy), under the
  // client-code sandbox: the build may reach the registry network for its downloads, the server only its own port. With
  // none they run in the target itself, as before. GitLab #2350: either way with the client-child allowlist.
  const sandbox = clientSandbox();
  noteUnsandboxed(sandbox, "Lighthouse's build and server of the target");
  // 448-R1-2: the copy is of the target's install root, bounded by --checkout-root as the stand-ups' install copy is.
  const staged = sandbox.kind === "none" ? undefined : stageBuildCopy(targetDir, { target: targetDir, checkoutRoot }, "harvey-lighthouse-build-", "build");
  const cwd = staged?.appDir ?? targetDir;
  const access = { copy: staged?.copy, ...(staged ? staged.access : {}) };
  const buildPorts = { connect: [], registry: true };
  const serverPorts = { listen: [port], connect: [] };
  // 448-S1-3: the note is built from the grant the step had, and names the operation the sandbox refused, if any.
  const sandboxNote = (reason: string, step: string, ports: LocalPorts, output: string): string => {
    if (!staged) return reason;
    const denied = sandboxDenialLine(scrub(output), targetDir);
    return `${reason}${denied ? `; the sandbox refused an operation: ${denied}` : ""} ${sandboxStepNote(step, "checkout-packages", ports)}`;
  };
  // 448-S1-P1: the machine-local path goes to the operator's log only; a reason that reaches the client says "the target".
  console.error(`building target (npm run build) in ${staged ? "a copy of " : ""}${targetDir} …`);
  const build = runClientStep(sandbox, { ...access, ports: buildPorts }, "npm", ["run", "build"], cwd, {});
  process.stderr.write(build.output);
  // GitLab #4049: every reason after the build ends with what it left running.
  const withLeftover = (reason: string): string => (build.leftover === undefined ? reason : `${reason.replace(/\.$/, "")}. ${build.leftover}.`);
  if (!build.ok) {
    if (staged) releaseCopy(staged.copy);
    throw new Error(withLeftover(sandboxNote(build.notRun ? `\`npm run build\` in the target was not run (${build.output.trim()}) — no servable build to audit` : build.unended === "after-success" ? "`npm run build` in the target itself worked, but Harvey could not end every process it left running, so its build was not served or audited" : "`npm run build` in the target failed — no servable build to audit", "The target's build", buildPorts, build.output)));
  }

  // Vite has no `start` script — its build is served by `vite preview --port` (#577).
  const framework = detectTargetFramework(targetDir);
  const serve = serveCommand(framework, port);
  console.error(`starting target (${serve.label}) [framework: ${framework}] …`);
  const started = startClientApp(sandbox, { ...access, ports: serverPorts }, "npm", serve.args, cwd, {}, { detached: false });
  if ("refused" in started) {
    if (staged) releaseCopy(staged.copy);
    throw new Error(withLeftover(sandboxNote(`the target's server was not started: ${started.refused}`, "The target's server", serverPorts, "")));
  }
  const server = started.child;
  // The server's output goes to the operator's log, as it did when it inherited Lighthouse's stdio, and is kept for the
  // reason a server that never answers gets (sandboxDenialLine).
  let serverLog = "";
  server.stdout?.on("data", (data: Buffer) => { serverLog += data.toString("utf8"); });
  server.stderr?.on("data", (data: Buffer) => { serverLog += data.toString("utf8"); });
  server.stdout?.pipe(process.stderr, { end: false });
  server.stderr?.pipe(process.stderr, { end: false });
  const base = `http://localhost:${port}`;
  const cleanup = () => {
    if (!server.killed) server.kill("SIGTERM");
    started.cleanup();
    // A server still shutting down can be writing in the copy; the exit listener tries again (src/client-install.ts).
    try {
      if (staged) releaseCopy(staged.copy);
    } catch (error) {
      console.error(`⚠ Lighthouse's copy of the target was not removed yet (${(error as NodeJS.ErrnoException).code ?? "error"})`);
    }
  };
  server.on("error", (e) => console.error(`server process error: ${e.message}`));

  if (!(await waitForServer(base, 60_000))) {
    cleanup();
    throw new Error(withLeftover(sandboxNote(`target server at ${base} did not become ready within 60s (check its \`${framework === "vite" ? "preview" : "start"}\` script and that port ${port} is free)`, "The target's server", serverPorts, serverLog)));
  }
  return { base, cleanup };
}

const savedLhrs: SavedLhr[] = [];

let fakeLhrCalls = 0;
function fakeLighthouse(url: string): { lhr: unknown } {
  const template = fakeLhrFiles![fakeLhrCalls++];
  if (!template) throw new Error(`HARVEY_LIGHTHOUSE_FAKE_LHRS: no LHR left for call ${fakeLhrCalls}`);
  // Stands in for Lighthouse's own stderr logging, which the CLI never formats, so a test can show
  // that output still passes through the redaction.
  if (process.env.HARVEY_LIGHTHOUSE_FAKE_ECHO_URL) process.stderr.write(`fake lighthouse: navigating to ${url}\n`);
  // Chrome reports WHATWG's href of the URL it was given, not the text typed: a tab or LF is gone,
  // \ is /, dot segments are removed, and a password read as path is serialized as path.
  const reported = URL.canParse(url) ? new URL(url).href : url;
  const origin = /^[a-z][a-z0-9+.-]*:\/\/[^/]*/i.exec(reported)?.[0] ?? reported;
  const json = (s: string): string => JSON.stringify(s).slice(1, -1);
  return { lhr: JSON.parse(readFileSync(template, "utf8").replaceAll("__HARVEY_FAKE_URL__", json(reported)).replaceAll("__HARVEY_FAKE_ORIGIN__", json(origin))) };
}

async function auditRoute(base: string, route: string, chromePort: number): Promise<LighthousePageResult> {
  const url = `${base}${route.startsWith("/") ? route : `/${route}`}`;
  console.error(`lighthouse: auditing ${redactUrl(base, route)} …`);
  const runnerResult = fakeLhrFiles ? fakeLighthouse(url) : await runLighthouse(url, { port: chromePort, output: "json", logLevel: "error", onlyCategories: ["performance"] });
  if (!runnerResult) throw new Error(`Lighthouse returned no result for ${redactUrl(base, route)}`);
  // GitLab #3844: scrubbed by value before anything reads it. A later cut or re-encoding of the app's text would
  // otherwise leave part of an operator credential that no longer matches the value.
  const lhr = scrubJson(runnerResult.lhr) as unknown as LighthouseResult;
  // GitLab #1622: observed timings are this host's own, so the load it carried is recorded with the result.
  const hostLoad = { load1: loadavg()[0] ?? 0, cpus: availableParallelism() };
  // Persist the RAW LHR before the error check: a NO_FCP run's LHR is exactly the evidence a
  // reader needs to tell "unmeasured" from "clean" (#274).
  if (lhrDir) {
    // Saving evidence must never cost the measurement or its disclosure: an unwritable --lhr-dir is
    // logged, and the run carries on.
    try {
      mkdirSync(lhrDir, { recursive: true });
      // The bytes written are the redacted ones, and the manifest hashes exactly those (#1470).
      const body = `${JSON.stringify(lhr, null, 2)}\n`;
      // A route can be audited more than once per run (a browser candidate that NO_FCPs is retried on
      // the next one, #841) — the attempt index keeps the failed attempt's LHR instead of overwriting it.
      // Keyed on the redacted route, which also names the file: a route's ?token must not reach a
      // file name, and two routes that differ only in a token must not share an attempt number.
      const savedRoute = scrub(route);
      const attempt = savedLhrs.filter((s) => s.route === savedRoute).length + 1;
      const file = lhrFileName(savedRoute, attempt);
      writeFileSync(join(lhrDir, file), body);
      savedLhrs.push({ route: savedRoute, attempt, file, sha256: createHash("sha256").update(body).digest("hex"), runtimeError: lhr.runtimeError?.code, lighthouseVersion: lhr.lighthouseVersion, hostUserAgent: lhr.environment?.hostUserAgent, hostLoad });
    } catch (err) {
      console.error(`--lhr-dir: could not save the raw LHR for ${route}: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  // A run that errored (e.g. NO_FCP) or produced no score measured nothing; parseLighthouseFindings
  // would read its absent metrics as a clean pass. Surface it so the caller records the disclosure.
  const errReason = lighthouseRunErrorReason(lhr);
  if (errReason) throw new Error(`Lighthouse could not measure ${redactUrl(base, route)}: ${errReason}`);
  return { route, result: lhr, hostLoad };
}

function writeRunManifest(base: string, failure?: string): void {
  if (!lhrDir) return;
  try {
    mkdirSync(lhrDir, { recursive: true });
    const provenance = buildLhrProvenance({ targetDir: targetArg ? resolve(targetArg) : undefined, baseUrl: base, lhrs: savedLhrs, recordedAt: new Date().toISOString(), failure });
    writeFileSync(join(lhrDir, "lighthouse-run.json"), `${JSON.stringify(scrubJson(provenance), null, 2)}\n`);
    console.error(`saved ${savedLhrs.length} raw LHR(s) + lighthouse-run.json to ${lhrDir}`);
  } catch (err) {
    // Never let a manifest I/O failure replace the finding the run owes: this is called from the
    // catch that emits the M7L-00 disclosure.
    console.error(`--lhr-dir: could not write lighthouse-run.json: ${err instanceof Error ? err.message : String(err)}`);
  }
}

async function main(): Promise<void> {
  let cleanup = () => {};
  try {
    const target = await resolveTarget();
    cleanup = target.cleanup;

    const { chrome, firstPage } = await launchChrome(target.base, routes[0]!);
    try {
      const pages: LighthousePageResult[] = [firstPage];
      for (const route of routes.slice(1)) {
        pages.push(await auditRoute(target.base, route, chrome.port));
      }
      // #1074: onlyCategories: ["performance"] below means a11y/best-practices/SEO never ran —
      // appended unconditionally whenever this tier actually produced a result, so the gap is
      // disclosed rather than silent.
      writeRunManifest(target.base);
      const findings = [...parseLighthouseFindings(pages), lighthouseScopeDisclosureFinding(spilledBaseNote)];
      console.error(`M7 Lighthouse: ${pages.length} page(s) audited -> ${findings.length} finding(s)`);
      emit(findings);
    } finally {
      await chrome.kill();
    }
  } catch (err) {
    // Scrubbed by value first, for the same reason as the LHR above (GitLab #3844).
    const reason = scrub(err instanceof Error ? err.message : String(err));
    // GitLab #1571: the reason can carry any URL a thrown error quoted, not only the ones auditRoute
    // pre-redacted, so it is redacted here rather than trusted.
    console.error(`Lighthouse tier could not run — recording a coverage disclosure: ${redactUrlsInText(reason)}`);
    // The unhappy path is the evidence that matters most: keep whatever LHRs the failed attempts
    // produced (a NO_FCP candidate's LHR) and say why the run ended, instead of leaving no trace.
    writeRunManifest(baseUrl?.replace(/\/$/, "") ?? `http://localhost:${port}`, reason);
    emit([lighthouseUnavailableFinding(reason, spilledBaseNote)]);
  } finally {
    cleanup();
  }
}

await main();
// Explicit exit (repo convention, e.g. mutation-scan.ts/dynamic-validate.ts): chrome-launcher can
// leave an orphaned connection-poll timer running after a launch failure already settled via
// safeLaunch's uncaughtException route (#556) — without this the process lingers on that timer
// instead of exiting once work is actually done.
process.exit(0);
