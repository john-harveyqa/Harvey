// Browser/PDF acceptance runs in CI's bounded build step; fast HTML controls stay in Vitest.
/* global addEventListener, document, getComputedStyle, location, performance, requestAnimationFrame, window, XMLHttpRequest */
import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import http from "node:http";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { resolve, join } from "node:path";
import { clearInterval, clearTimeout, setInterval, setTimeout } from "node:timers";
import { fileURLToPath, pathToFileURL, URL } from "node:url";
import { chromium } from "playwright";
import { loadTs } from "../report-template/load-ts.mjs";
import { assertFindingNavigation } from "../report-template/navigation.mjs";

const { GroupCpuMeter, createCpuBoundJudge } = await loadTs("../src/process-group-cpu.ts", import.meta.url);
const { readNamesVolatile } = await loadTs("../src/fs-walk.ts", import.meta.url);
// Linux's own ceiling on pid values (PID_MAX_LIMIT), so the /proc listing is bounded by a real limit.
const PID_MAX_LIMIT = 4_194_304;

const root = fileURLToPath(new URL("../", import.meta.url));
const output = resolve(process.argv[2] ?? join(root, "tmp/report-pdf-acceptance"));
const fixture = join(root, "src/__fixtures__/report-navigation.json");
const doc = JSON.parse(readFileSync(fixture, "utf8"));
const python = process.env.HARVEY_PDF_PYTHON ?? "python3";
mkdirSync(output, { recursive: true });

function run(command, args, extraEnv = {}) {
  return new Promise((resolveResult, reject) => {
    const child = spawn(command, args, { cwd: root, env: { ...process.env, ...extraEnv }, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "", stderr = "";
    child.stdout.on("data", (chunk) => { stdout += chunk; });
    child.stderr.on("data", (chunk) => { stderr += chunk; });
    const timer = setTimeout(() => child.kill("SIGKILL"), 120_000);
    child.once("error", (error) => { clearTimeout(timer); reject(error); });
    child.once("close", (status) => { clearTimeout(timer); resolveResult({ status, stdout, stderr }); });
  });
}

// A browser wait bounded by page progress, not wall time (#1662, docs/runbooks/flaky-test-policy.md):
// the page counts its own event-loop turns, so a loaded host slows the count but never exhausts the
// budget. A page that stops turning (hung renderer) is caught by the stall watchdog instead.
async function waitForPageProgress(page, label, predicate, { arg = null, turnBudget = 600, stallMs = 30_000 } = {}) {
  const stopped = { done: false };
  const sleep = (ms) => new Promise((done) => setTimeout(done, ms));
  const watchdog = (async () => {
    let last = -1;
    while (!stopped.done) {
      await sleep(stallMs);
      if (stopped.done) return;
      const turns = await Promise.race([page.evaluate(() => window.__progressTurns ?? 0).catch(() => -2), sleep(stallMs).then(() => -3)]);
      if (turns < 0 || turns === last) throw new Error(`${label}: page stalled, no event-loop progress for ${stallMs} ms`);
      last = turns;
    }
  })();
  const waiting = page.evaluate(([source, budget, input]) => new Promise((resolveWait) => {
    const test = () => new Function("input", `return (${source})(input);`)(input);
    let turns = 0;
    const tick = () => {
      window.__progressTurns = ++turns;
      if (test()) return resolveWait({ ok: true, turns });
      if (turns >= budget) return resolveWait({ ok: false, turns });
      setTimeout(tick, 10);
    };
    tick();
  }), [predicate.toString(), turnBudget, arg]);
  try {
    const outcome = await Promise.race([waiting, watchdog]);
    if (!outcome.ok) {
      const state = await page.evaluate(() => ({ hash: location.hash, active: document.activeElement?.outerHTML.slice(0, 120) }));
      throw new Error(`${label}: not reached after ${outcome.turns} page turns; ${JSON.stringify(state)}`);
    }
    return outcome.turns;
  } finally { stopped.done = true; }
}

// A browser the gate can measure: launchServer exposes the browser's pid, and Playwright starts it as the
// leader of its own process group (renderer, GPU and network processes included), which is what
// GroupCpuMeter samples.
async function launchMetered() {
  const server = await chromium.launchServer();
  const browser = await chromium.connect(server.wsEndpoint());
  return { browser, pgid: server.process().pid, kill: () => server.kill().catch(() => {}),
    close: async () => { await browser.close().catch(() => {}); await server.close().catch(() => {}); } };
}

// [[hh:]mm:]ss.cc, as macOS ps prints CPU time.
const psTimeMs = (time) => Math.round(time.split(":").reduce((total, part) => total * 60 + Number(part), 0) * 1000);

function execText(command, args) {
  return new Promise((done, fail) => {
    execFile(command, args, { encoding: "utf8", timeout: 5_000 }, (error, output) => { if (error) fail(error); else done(output); });
  });
}

// CPU of the main thread of each renderer in process group `pgid`, keyed by renderer pid: the sample
// function GroupCpuMeter takes. page.pdf and page.evaluate run on a renderer's main thread: MEASURED
// 2026-11-23 in the CI image (chromium-headless-shell-1248, Linux 6.8), a real page.pdf and a 5 s busy
// evaluate put all their CPU there. The rest of the group is not evidence of progress: while a renderer
// is blocked, Chromium can keep its Compositor and VizCompositor threads ticking (10-45 ms of CPU a second
// in the same measurements). Summed over the whole group, that trickle delayed the stall by minutes in 9 of
// 32 light:delivery runs, 4 of which ended only at the 600 s wall ceiling (GitLab #1790). Linux reads the main thread's
// own utime+stime from /proc/<pid>/task/<pid>/stat; macOS reads the first row of `ps -M`, which is the
// main thread.
async function rendererMainThreadCpu(pgid) {
  const members = new Map();
  if (process.platform === "linux") {
    for (const pid of readNamesVolatile("/proc", PID_MAX_LIMIT, () => new Error("/proc lists more entries than Linux allows pids"))) {
      if (!/^\d+$/.test(pid)) continue;
      const gone = (error) => { if (error.code === "ENOENT" || error.code === "ESRCH") return null; throw error; };
      const stat = await readFile(`/proc/${pid}/task/${pid}/stat`, "utf8").catch(gone);
      if (stat === null) continue;
      // After the parenthesised command name: state, ppid, pgrp, ... then utime and stime at offsets
      // 11 and 12, in USER_HZ ticks (100 a second on Linux).
      const fields = stat.slice(stat.lastIndexOf(")") + 2).split(" ");
      if (Number(fields[2]) !== pgid) continue;
      const command = await readFile(`/proc/${pid}/cmdline`, "utf8").catch(gone);
      // Chromium may rewrite its command line with spaces in place of the NUL separators.
      if (command === null || !/(^|[\0 ])--type=renderer([\0 ]|$)/.test(command)) continue;
      members.set(Number(pid), (Number(fields[11]) + Number(fields[12])) * 10);
    }
    return members;
  }
  const renderers = [];
  for (const line of (await execText("ps", ["-Ao", "pid=,pgid=,command="])).split("\n")) {
    const match = /^\s*(\d+)\s+(\d+)\s+(.*)$/.exec(line);
    if (match !== null && Number(match[2]) === pgid && match[3].split(" ").includes("--type=renderer")) renderers.push(match[1]);
  }
  for (const pid of renderers) {
    const [header, main] = (await execText("ps", ["-M", "-p", pid])).split("\n");
    const columns = header.trim().split(/\s+/), cells = main?.trim().split(/\s+/) ?? [];
    const [user, system] = [cells[columns.indexOf("UTIME")], cells[columns.indexOf("STIME")]];
    if (cells[columns.indexOf("PID")] !== pid || !/^[\d:.]+$/.test(user ?? "") || !/^[\d:.]+$/.test(system ?? "")) {
      throw new Error(`ps -M printed no main-thread row for renderer ${pid}: ${JSON.stringify(main?.slice(0, 80))}`);
    }
    members.set(Number(pid), psTimeMs(user) + psTimeMs(system));
  }
  return members;
}

// page.pdf and a long page.evaluate block the renderer, so the page-turn counter behind waitForPageProgress
// cannot run during them (GitLab #1790). They are bounded by the CPU of the renderers' main threads
// instead (rendererMainThreadCpu, judged by src/process-group-cpu.ts): a loaded host slows those threads
// but a working call keeps them advancing, and a call whose renderer main threads use no CPU for stallMs is
// stuck. Chromium's other threads are not read, because they can tick while the page is stuck. The wall
// ceiling is only a backstop for a renderer that trickles CPU or a sampler that keeps failing.
function boundedByBrowserCpu(label, pgid, work, { stallMs = 30_000, wallCeilingMs = 600_000, sampleMs = 250 } = {}) {
  let bound;
  const stuck = new Promise((_, reject) => { bound = reject; });
  const judge = createCpuBoundJudge({
    limits: { budgetMs: Number.POSITIVE_INFINITY, stallMs, wallCeilingMs },
    meter: new GroupCpuMeter(pgid, rendererMainThreadCpu),
    onBound: (kind, cause) => bound(new Error(`${label}: ${kind}: ${cause} (CPU read: the renderers' main threads)`)),
  });
  const timer = setInterval(() => { void judge.tick(); }, sampleMs);
  work.catch(() => {});
  return Promise.race([work, stuck]).finally(() => clearInterval(timer));
}

// Keyboard step: Enter on the first finding link must land focus on its card. Every click leaves two
// revealFinding calls pending (hashchange and the click handler's zero-delay timer), and either can fire
// late and steal focus to the card named by location.hash. Reloading without a hash drops both, so a
// `drained` step starts from a page with nothing pending (#1662); `drained: false` skips the reload and
// the hash assertion and exists only so the seeded steal control below can prove they matter.
// The first link is reached by real Tab presses, so the ring is checked under keyboard modality.
async function reachFirstLinkByKeyboard(page, firstHref) {
  await page.evaluate(() => {
    window.__linkFocus = [];
    document.addEventListener("focusin", (event) => {
      if (event.target.matches?.("a.finding-link")) window.__linkFocus.push(event.target.getAttribute("href"));
    }, true);
  });
  for (let presses = 1; presses <= 120; presses++) {
    await page.keyboard.press("Tab");
    if ((await page.evaluate(() => window.__linkFocus)).includes(firstHref)) return presses;
  }
  throw new Error("Tab never reached the first finding link");
}

async function assertFocusRing(links) {
  const ring = await links.first().evaluate((el) => ({ width: getComputedStyle(el).outlineWidth, style: getComputedStyle(el).outlineStyle, visible: el.matches(":focus-visible") }));
  assert.deepEqual(ring, { width: "3px", style: "solid", visible: true }, "keyboard focus must draw the 3px outline");
}

async function keyboardNavigation(page, url, { drained = true } = {}) {
  if (drained) {
    await page.goto(url);
    assert.equal(await page.evaluate(() => location.hash), "", "keyboard step must start without a pending reveal");
  }
  const links = page.locator("a.finding-link");
  const firstHref = await links.first().getAttribute("href");
  assert.equal(await links.nth(1).evaluate((el) => getComputedStyle(el).outlineStyle), "none", "an unfocused link has no outline");
  await reachFirstLinkByKeyboard(page, firstHref);
  await waitForPageProgress(page, "first link focused", (href) => document.activeElement?.getAttribute("href") === href, { arg: firstHref });
  await assertFocusRing(links);
  await page.keyboard.press("Enter");
  await waitForPageProgress(page, "Enter on a finding link", (href) => location.hash === href && document.activeElement?.id === href.slice(1), { arg: firstHref });
}

// Seeded steal: keeps the click handler's deferred reveal pending and replays it synchronously the first
// time a finding link takes focus, which is the worst moment for it to land.
function stealFocusOnFirstLink() {
  const pending = [];
  const original = window.setTimeout;
  window.setTimeout = (fn, wait, ...rest) => {
    if (wait === 0 && fn?.name === "revealFinding") { pending.push(fn); return 0; }
    return original(fn, wait, ...rest);
  };
  window.addEventListener("focusin", (event) => {
    if (event.target?.matches?.("a.finding-link")) pending.splice(0).forEach((fn) => fn());
  });
}

// Blocks the page's renderer in a synchronous request and waits until `arrived` says the silent server
// saw it. The request's own failure (refused, reset, renderer crash) is a named error, not a wait with no
// exit, and a deadline turns a request that neither arrives nor fails into a named failure too.
async function holdRendererOnRequest(page, url, arrived, deadlineMs = 60_000) {
  const held = page.evaluate((target) => { const request = new XMLHttpRequest(); request.open("GET", target, false); request.send(); }, url);
  const failed = held.then(
    () => { throw new Error("stuck-renderer control: the synchronous request returned before reaching the silent server"); },
    (cause) => { throw new Error(`stuck-renderer control: the request never reached the silent server: ${cause?.message}`); },
  );
  failed.catch(() => {});
  held.catch(() => {});
  let timer;
  const deadline = new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(`stuck-renderer control: no request reached the silent server within ${deadlineMs} ms`)), deadlineMs); });
  try { await Promise.race([arrived, failed, deadline]); } finally { clearTimeout(timer); }
}

// Stuck pages for the controls below. Each blocks its renderer in a synchronous request to a server that
// never answers, so the renderer's main thread uses no CPU. They differ in what the rest of Chromium does
// meanwhile. `animated` blocks behind a running compositor animation, which keeps Chromium's Compositor
// and VizCompositor threads ticking: the state in which a stuck call met only the wall ceiling while the
// bound read the whole process group (GitLab #1790). MEASURED 2026-11-23 in the CI image: with the
// whole-group meter this control ended at its wall ceiling in 6 of 6 runs, and in 11 runs of this bound the
// group used 70-300 ms of CPU across the control's two stalled calls. `settled` lets two frames and 500 ms
// pass before blocking, so nothing is left to draw. `plain` blocks at once, as the original control did,
// and lands in either state.
const STUCK_PAGES = {
  plain: { html: "<body>stuck</body>" },
  animated: { html: "<style>@keyframes spin { to { transform: rotate(360deg); } } div { width: 50px; height: 50px; background: red; will-change: transform; animation: spin 1s linear infinite; }</style><body><div></div>stuck</body>" },
  settled: { html: "<body>stuck</body>", settle: true },
};
// A stuck call must end in its CPU stall within seconds. The short wall ceiling makes a regression (a stall
// the bound no longer sees) fail the gate in under half a minute rather than ten.
const STUCK_LIMITS = { stallMs: 3_000, wallCeilingMs: 25_000 };

async function stuckControl(variant) {
  const { html, settle = false } = STUCK_PAGES[variant];
  const sockets = new Set();
  let arrive;
  const arrived = new Promise((done) => { arrive = done; });
  const silent = http.createServer((request) => { sockets.add(request.socket); arrive(); });
  await new Promise((done) => silent.listen(0, "127.0.0.1", done));
  const stuck = await launchMetered();
  try {
    const page = await stuck.browser.newPage();
    await page.setContent(html);
    if (settle) await page.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(() => setTimeout(done, 500)))));
    await holdRendererOnRequest(page, `http://127.0.0.1:${silent.address().port}/hold`, arrived);
    if (variant === "plain") {
      // A request that fails before reaching the server must fail fast with the named error, not hang.
      const refusedPort = await new Promise((done) => { const probe = http.createServer(); probe.listen(0, "127.0.0.1", () => { const port = probe.address().port; probe.close(() => done(port)); }); });
      const refusing = await stuck.browser.newPage();
      await refusing.setContent("<body>refused</body>");
      const refused = await holdRendererOnRequest(refusing, `http://127.0.0.1:${refusedPort}/hold`, new Promise(() => {}), 20_000).then(() => null, (error) => error);
      assert.match(String(refused?.message), /the request never reached the silent server/, "A refused request must fail the control with a named error");
    }
    // What the whole process group used meanwhile is reported, not judged: it shows whether this run
    // landed in the ticking state.
    const wholeGroup = new GroupCpuMeter(stuck.pgid);
    await wholeGroup.advance();
    const ended = [];
    for (const [call, work] of [["evaluate", () => page.evaluate(() => 1)], ["page.pdf", () => page.pdf({ format: "A4" })]]) {
      const label = `stuck ${variant} ${call}`;
      const startedAt = performance.now();
      const outcome = await boundedByBrowserCpu(label, stuck.pgid, work(), STUCK_LIMITS).then(() => null, (error) => error);
      assert.ok(String(outcome?.message).startsWith(`${label}: cpu-stall: `), `A ${label} must fail the gate by its CPU stall, not its wall ceiling: ${outcome?.message}`);
      ended.push(`${call} in ${Math.round(performance.now() - startedAt)} ms`);
    }
    console.log(`PASS: stuck ${variant} control: cpu-stall for ${ended.join(", ")}; the whole process group used ${await wholeGroup.advance()} ms of CPU meanwhile`);
  } finally {
    for (const socket of sockets) socket.destroy();
    await stuck.kill();
    silent.close();
  }
}

// Controls for boundedByBrowserCpu. Every stuck page must fail both browser calls by CPU stall. A renderer
// blocked in a busy loop is just as unresponsive to page turns but keeps using CPU, so the same bound must
// let it finish.
async function cpuBoundControls() {
  for (const variant of Object.keys(STUCK_PAGES)) await stuckControl(variant);
  const busy = await launchMetered();
  try {
    const page = await busy.browser.newPage();
    await page.setContent("<body>busy</body>");
    const finished = await boundedByBrowserCpu("busy evaluate", busy.pgid, page.evaluate(() => { const end = performance.now() + 5_000; while (performance.now() < end); return "done"; }), { stallMs: 2_000 });
    assert.equal(finished, "done", "A blocked renderer that keeps using CPU must not be called stuck");
  } finally {
    await busy.close();
  }
}

const rendered = await run(process.execPath, [join(root, "report-template/render.mjs"), fixture, output]);
assert.equal(rendered.status, 0, rendered.stderr);
const pdfPath = join(output, "report.pdf");
assert.match(rendered.stdout, /wrote .*report\.pdf/);
const pdf = readFileSync(pdfPath);
assert.equal(pdf.subarray(0, 5).toString(), "%PDF-");
const html = readFileSync(join(output, "report.html"), "utf8");
assertFindingNavigation(html);

// Fixture expectations are independent of the renderer's selected/link populations.
const linked = [...doc.findings.slice(0, 40), doc.findings[44], doc.findings[45], doc.findings[46]];
const expected = {
  link_count: 49,
  linked_findings: linked.map((f) => ({ id: f.id, detail: f.confidence === "N/A" ? [f.evidence] : [f.evidence, f.fix] })),
  required_text: [...doc.coverage.flatMap((r) => [r.detail, r.reason]), doc.findings[46].evidence,
    "4 more High finding(s) of this shape are not individually rendered", "+ 5 more qualifying action(s)"],
};
const expectedPath = join(output, "expected.json");
writeFileSync(expectedPath, JSON.stringify(expected, null, 2));
const inspect = (path) => run(python, [join(root, "tools/report-pdf-inspect.py"), path, expectedPath]);
const inspected = await inspect(pdfPath);
assert.equal(inspected.status, 0, inspected.stderr);
writeFileSync(join(output, "pdf-receipt.json"), inspected.stdout);

const reportUrl = pathToFileURL(join(output, "report.html")).href;
const metered = await launchMetered();
const { browser } = metered;
try {
  // The wait must still fail when the page never reaches the state, and when the page stops turning.
  const probe = await browser.newPage();
  await probe.setContent("<body>idle</body>");
  const never = await waitForPageProgress(probe, "never", () => false, { turnBudget: 40 }).then(() => null, (error) => error);
  assert.match(String(never?.message), /never: not reached after 40 page turns/, "A render that never reaches the state must fail");
  await probe.evaluate(() => { setTimeout(() => { window.slowFlag = true; }, 600); });
  assert.ok(await waitForPageProgress(probe, "slow", () => window.slowFlag, { turnBudget: 5000 }) > 1, "A slow but progressing page must pass");
  await probe.evaluate(() => { setTimeout(() => { for (;;); }, 50); });
  const hung = await waitForPageProgress(probe, "hung", () => false, { turnBudget: 1e9, stallMs: 1500 }).then(() => null, (error) => error);
  assert.match(String(hung?.message), /hung: page stalled/, "A page that stops turning must fail");
  await probe.close({ runBeforeUnload: false }).catch(() => {});
  // Seeded steal controls. Both clicks leave the deferred reveal pending and replay it when the first link
  // takes focus. The drained step reloads, so nothing is pending and it must pass; the same step without
  // the reload and the hash assertion must fail. Delaying the reveal by a timer cannot fail: a reveal that
  // fires after Enter reads the hash Enter just set and focuses the same card (GitLab #1794).
  for (const drained of [true, false]) {
    const racing = await browser.newPage();
    await racing.addInitScript(stealFocusOnFirstLink);
    await racing.goto(reportUrl);
    await racing.locator("a.finding-link").last().click();
    const outcome = await keyboardNavigation(racing, reportUrl, { drained }).then(() => null, (error) => error);
    if (drained) assert.equal(outcome, null, `The drained keyboard step must survive a pending reveal: ${outcome?.message}`);
    else assert.match(String(outcome?.message), /first link focused: not reached/, "An undrained keyboard step must lose to the pending reveal");
    await racing.close();
  }
  // The ring check must fail when keyboard focus styling is broken.
  const unstyled = await browser.newPage();
  await unstyled.addInitScript(() => addEventListener("DOMContentLoaded", () => {
    const style = document.createElement("style");
    style.textContent = "a.finding-link:focus-visible { outline: none !important; }";
    document.head.append(style);
  }));
  const unstyledOutcome = await keyboardNavigation(unstyled, reportUrl).then(() => null, (error) => error);
  assert.match(String(unstyledOutcome?.message), /keyboard focus must draw the 3px outline/, "Broken keyboard focus styling must fail the ring check");
  await unstyled.close();
  const page = await browser.newPage();
  await page.goto(pathToFileURL(join(output, "report.html")).href);
  const links = page.locator("a.finding-link");
  assert.equal(await links.count(), 49);
  for (let i = 0; i < 49; i++) {
    const link = links.nth(i);
    const intended = await link.getAttribute("data-finding-link");
    const href = await link.getAttribute("href");
    const target = page.locator(href);
    assert.equal(await target.count(), 1);
    assert.equal(await target.getAttribute("data-finding-id"), intended);
    await link.click();
    // The page moves focus to the card on a later turn (revealFinding); a focus() issued before that
    // turn is stolen back, which left the keyboard step below pressing Enter on the wrong element (#1662).
    await waitForPageProgress(page, `focus lands on ${intended}`, (id) => document.activeElement?.id === id, { arg: href.slice(1) });
    await target.waitFor({ state: "visible" });
    const f = doc.findings.find((candidate) => candidate.id === intended);
    assert.ok((await target.innerText()).includes(f.evidence));
    if (f.confidence !== "N/A") assert.ok((await target.innerText()).includes(f.fix));
  }
  await keyboardNavigation(page, reportUrl);

  // Dropping an actual target card must break both HTML navigation and the exported PDF.
  const brokenHtml = await boundedByBrowserCpu("serialise brokenHtml", metered.pgid, page.evaluate(() => {
    document.querySelector('[data-finding-id="GROUP-44"]').remove();
    return document.documentElement.outerHTML;
  }));
  assert.throws(() => assertFindingNavigation(brokenHtml), /no unique intended detail/);
  await page.locator("details.linked-findings").evaluateAll((nodes) => nodes.forEach((node) => { node.open = true; }));
  const missingRow = join(output, "control-missing-row.pdf");
  await boundedByBrowserCpu("page.pdf", metered.pgid, page.pdf({ path: missingRow, format: "A4", printBackground: true }));
  assert.notEqual((await inspect(missingRow)).status, 0, "Dropped detail must fail the independent consumer");
} finally {
  await metered.close();
}
// After the gate's own browser has closed, so each control's browser is the only one running.
await cpuBoundControls();

const truncated = join(output, "control-truncated.pdf");
writeFileSync(truncated, pdf.subarray(0, 128));
assert.notEqual((await inspect(truncated)).status, 0, "Truncated requested PDF must fail");
const failedOutput = join(output, "control-render-failed");
mkdirSync(failedOutput, { recursive: true });
writeFileSync(join(failedOutput, "report.pdf"), pdf);
const failed = await run(process.execPath, [join(root, "report-template/render.mjs"), fixture, failedOutput],
  { PLAYWRIGHT_BROWSERS_PATH: join(output, "missing-browser") });
assert.notEqual(failed.status, 0, "A failed native PDF export must not report success");
assert.throws(() => readFileSync(join(failedOutput, "report.pdf")), /ENOENT/, "A previous PDF must not stand in for a failed export");
console.log(`PASS: native PDF, ${linked.length} destinations, 49 HTML links, keyboard navigation, cross-page PDF links and missing-row/truncated/render-failure controls. ${inspected.stdout.trim()}`);

// These expected populations are acceptance evidence, independent of renderer classification.
const dispositionFixture = JSON.parse(readFileSync(join(root, "src/__fixtures__/dispositions/scenarios.json"), "utf8"));
const rendererSource = readFileSync(join(root, "report-template/render.mjs"), "utf8");
const populationMutants = [
  ["chart-only", "for (const x of f) counts[x.severity]", "for (const x of all) counts[x.severity]", "Rendered donut count mismatch"],
  ["cover-only", 'const sevCount = (s) => f.filter((x) => findingModule(x) === "M1" && x.assessment.disposition === "confirmed" && x.severity === s).length;', 'const sevCount = (s) => all.filter((x) => findingModule(x) === "M1" && x.severity === s).length;', "Rendered M1 severity panel mismatch"],
  ["action-only", "const actionAll = [...f]", "const actionAll = [...all]", "Non-actionable population entered action plan"],
];
for (const [name, before] of populationMutants) assert.equal(rendererSource.split(before).length, 2, `${name} control must mutate exactly one production expression`);
for (const [name, confirmed, pending, inventory, historical, total] of [["ATC", 8, 1312, 90, 83, 1502], ["AoP", 1, 708, 1, 0, 719]]) {
  const findings = dispositionFixture.scenarios[name].flatMap((group) => Array.from({ length: group.count }, (_, index) => ({
    ...dispositionFixture.templates[group.template], id: `${name}-${group.template}-${index}`, location: `src/${group.template}/${index}.ts`,
  })));
  const targetDir = join(output, name); mkdirSync(targetDir, { recursive: true });
  const inputPath = join(targetDir, "input.json");
  const rawPath = join(targetDir, "raw.json");
  const context = { engagementId: `${name}-current`, kind: "client-audit", target: { id: `fixture:${name}`, revision: "current" }, producerVersions: { scanner: "current" }, schemaVersion: "1", assessedScope: ["source", "schema"], scopeComplete: true };
  const current = { meta: { ...dispositionFixture.meta, client: `${name} synthetic disposition acceptance` }, findings, testQuality: dispositionFixture.testQuality, auditContext: context };
  const prior = { ...current, findings: name === "ATC" ? findings.slice(0, 8) : findings.slice(1, 56).map((f, i) => ({ ...f, id: `old-${i}`, taxonomy: `Legacy scanner: ${f.taxonomy}`, location: `legacy-layout/${i}.ts` })), auditContext: name === "ATC" ? { ...context, kind: "same-run-checkpoint", scopeComplete: false } : { ...context, engagementId: `${name}-prior`, producerVersions: { scanner: "legacy" }, assessedScope: ["source"] } };
  writeFileSync(rawPath, JSON.stringify({ ...current, findings: [...findings, ...findings.slice(confirmed, confirmed + 3)] }));
  const priorPath = join(targetDir, "prior.json"); writeFileSync(priorPath, JSON.stringify(prior));
  const compared = await run(process.execPath, ["--import", "tsx", "--input-type=module", "-e", 'import fs from "node:fs"; import { applyBaseline } from "./src/audit-diff.ts"; import { assembleEngagementDocument } from "./src/audit-report.ts"; const [rawPath, priorPath, output] = process.argv.slice(1); const raw = JSON.parse(fs.readFileSync(rawPath)); const doc = { ...assembleEngagementDocument([], { connected:false, dynamic:false, llm:false }, raw.findings, raw.meta, [], {}, raw.testQuality), auditContext: raw.auditContext }; fs.writeFileSync(output, JSON.stringify(applyBaseline(doc, JSON.parse(fs.readFileSync(priorPath)))));', rawPath, priorPath, inputPath]);
  assert.equal(compared.status, 0, compared.stderr);
  const rendered = await run(process.execPath, [join(root, "report-template/render.mjs"), inputPath, targetDir]);
  assert.equal(rendered.status, 0, rendered.stderr);
  const document = JSON.parse(readFileSync(join(targetDir, "findings.report.json"), "utf8"));
  assert.equal(document.findings.length, total);
  assert.deepEqual(document.populations.counts, { confirmed, actionable: 6, "pending-review": pending, "false-positive": 3, inventory, superseded: historical, "not-applicable": 0 });
  const linked = findings.filter((f) => f.id.includes("-confirmed-") || /-M[4-9]-/.test(f.id));
  const expected = {
    link_count: confirmed + 12,
    linked_findings: linked.map((f) => ({ id: f.id, detail: [f.evidence, f.fix] })),
    required_text: ["39.7%", "58.6%", "Pending review", "Data inventory", "False positives", ...(historical ? ["Superseded evidence", "fixture://M8/current-mutation-report", "not a prior client audit"] : ["Producer, rule or schema versions changed"])],
    populations: {
      chart_total: confirmed + 6,
      confirmed_m1_counts: { Critical: 0, High: confirmed, Medium: 0, Low: 0 },
      cover_text: [`Accounted population: ${total}`, `Confirmed defects: ${confirmed}`, `Current health findings: 6`, `Pending review: ${pending}`, `Data inventory: ${inventory}`, `Superseded evidence: ${historical}`, `Current actionable population: ${confirmed + 6}`, `Prior population ${name === "ATC" ? 8 : 55}; current population ${total}`, `Comparison: ${name === "ATC" ? "Same engagement checkpoint" : "Producer or rule changes"}`],
      forbidden_actions: ["Raw scanner candidate", "Classified sensitive table", "Historical surviving mutant", "Independently rejected candidate", "Transitive advisory"],
      required_actions: Array.from({ length: 6 }, (_, i) => `Current M${i + 4} health work`),
    },
  };
  expected.required_text.push(`Produced ${total + 3} = delivered ${total} + deduplicated 3`, "byte-identical duplicate capture(s) collapsed");
  const expectationPath = join(targetDir, "expected.json"); writeFileSync(expectationPath, JSON.stringify(expected, null, 2));
  const inspected = await run(python, [join(root, "tools/report-pdf-inspect.py"), join(targetDir, "report.pdf"), expectationPath]);
  assert.equal(inspected.status, 0, inspected.stderr);
  writeFileSync(join(targetDir, "pdf-receipt.json"), inspected.stdout);
  const controls = [];
  for (const [control, before, after, failure] of [...populationMutants, ["restored", "", "", ""]]) {
    const controlDir = join(targetDir, "population-controls", control);
    mkdirSync(controlDir, { recursive: true });
    const source = control === "restored" ? rendererSource : rendererSource.replace(before, after);
    // Resolve copied imports against the production renderer, keeping its dependency identities.
    // The copy's own module URL stays intact so its real CLI guard still runs.
    const executable = source.replace(/(^import [^\n]*? from )"([^"]+)";/gm, (match, prefix, specifier) => {
      if (specifier.startsWith("node:")) return match;
      const dependency = specifier.startsWith(".")
        ? pathToFileURL(resolve(root, "report-template", specifier)).href : import.meta.resolve(specifier);
      return `${prefix}${JSON.stringify(dependency)};`;
    }).replace(/(tsImport|loadTs)\("(\.\.?\/[^"]+)", import\.meta\.url\)/g,
      (_match, call, specifier) => `${call}(${JSON.stringify(pathToFileURL(resolve(root, "report-template", specifier)).href)}, import.meta.url)`)
      // Dynamic bare imports (e.g. the lazily loaded playwright) resolve against the copy's own
      // directory, which has no node_modules; pin them to the host repo like the static imports above.
      .replace(/\bimport\("([^"]+)"\)/g, (match, specifier) => {
        if (specifier.startsWith("node:")) return match;
        const dependency = specifier.startsWith(".")
          ? pathToFileURL(resolve(root, "report-template", specifier)).href : import.meta.resolve(specifier);
        return `import(${JSON.stringify(dependency)})`;
      });
    const rendererPath = join(controlDir, "render.mjs");
    writeFileSync(rendererPath, executable);
    const exported = await run(process.execPath, [rendererPath, inputPath, controlDir]);
    writeFileSync(join(controlDir, "render.log"), exported.stdout + exported.stderr);
    assert.equal(exported.status, 0, exported.stderr);
    const checked = await run(python, [join(root, "tools/report-pdf-inspect.py"), join(controlDir, "report.pdf"), expectationPath]);
    writeFileSync(join(controlDir, "inspect.log"), checked.stdout + checked.stderr);
    if (control === "restored") assert.equal(checked.status, 0, checked.stderr);
    else {
      assert.notEqual(checked.status, 0, `${name} ${control} must fail the independent PDF consumer`);
      assert.ok(checked.stderr.includes(`AssertionError: ${failure}`), checked.stderr);
    }
    controls.push({ control, sourceSha256: createHash("sha256").update(source).digest("hex"), renderExit: exported.status, inspectorExit: checked.status, expectedFailure: failure || undefined });
  }
  assert.equal(readFileSync(join(root, "report-template/render.mjs"), "utf8"), rendererSource);
  writeFileSync(join(targetDir, "population-controls.json"), JSON.stringify(controls, null, 2));
  console.log(`PASS: ${name} actual PDF populations, action exclusions, current M4–M9 actions and measured M8 scores. ${inspected.stdout.trim()}`);
}
