// GitLab #1118 — the M2 / dynamic effectiveness score, and the proof that each of its ratchets fails.
//
// The committed recording comes from a live run. These tests do not need it: they make a recording
// of their own by driving the same three passes, through the same recorder, against the target's
// real route handlers in-process (the stand-in src/pentest/vuln-seam-app.test.ts uses), then replay
// it through the probes and score it. So the recorder, the replay, the finding converters and the
// scorer are all the production ones; only the HTTP server is absent. The controls then darken a
// planted route, make a benign twin misbehave, and age the recording, and each must turn the row red.
//
// When the live recording is committed, the last block also holds the committed replay to what the
// probes make of the recording at this revision.

import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import { effectivenessProducerBindings } from "./effectiveness-registry.js";
import {
  M2_DYNAMIC_CAPTURE,
  M2_DYNAMIC_KEY,
  M2_DYNAMIC_REPLAY,
  M2_DYNAMIC_SCORED_PRODUCERS,
  M2_DYNAMIC_TARGET,
  m2DynamicObservations,
  m2TargetDigests,
  scoreM2Dynamic,
  type M2DynamicCapture,
  type M2DynamicReplay,
} from "./effectiveness-m2-dynamic.js";
import { buildEffectivenessResult, validateEffectivenessResult, type EffectivenessObservation, type EffectivenessResult } from "./effectiveness-result.js";
import { deriveUploadTargets } from "./pentest/app-behavior-seeds.js";
import { discoverAppProfile } from "./pentest/app-profile.js";
import { runVerify, type HarnessConfig } from "./pentest/engine.js";
import { captureTokens, createHttpRecorder, createReplayClient, type CapturedPass, type CapturePass } from "./pentest/http-capture.js";
import { APP_ROUTE_REPLAY_IDS } from "./pentest/live-standup.js";
import { replayM2Capture, serializeM2Replay } from "./pentest/m2-dynamic-replay.js";
import type { HttpClient, ProbeRequest, ProbeResponse } from "./pentest/types.js";
import { runUploadAttackSuite } from "./pentest/upload-attack.js";
import { applyControlRoutes } from "./pentest/verify.js";

type RecordedCapture = Omit<M2DynamicCapture, "passes"> & { passes: CapturedPass[] };

const ROOT = process.cwd();
const TARGET = resolve(ROOT, M2_DYNAMIC_TARGET);
// Read on first use, never while the file is collected: a throw at collection leaves no test to fail (#1490).
let controlMap: Record<string, string> | undefined;
const controls = (): Record<string, string> => (controlMap ??= JSON.parse(readFileSync(join(TARGET, "harvey-controls.json"), "utf8")) as Record<string, string>);

// What a live stand-up hands the probes: run-scoped ports and real-looking credentials. None of it may reach a recording.
const LIVE = {
  apiUrl: "http://127.0.0.1:55421",
  appUrl: "http://127.0.0.1:3111",
  anonKey: "live-anon-key-9f31c0",
  serviceRoleKey: "live-service-role-key-77aa02",
  jwtA: "live-session-of-tenant-a-51e2",
  jwtB: "live-session-of-tenant-b-c40d",
  tenantA: "3f0f3c7e-9a51-4f0e-8d0b-1c2d3e4f5a6b",
  tenantB: "8b7a6c5d-4e3f-4a2b-9c1d-0e9f8a7b6c5d",
};

function liveConfig(profile: HarnessConfig["profile"]): HarnessConfig {
  return {
    apiUrl: LIVE.apiUrl,
    appUrl: LIVE.appUrl,
    anonKey: LIVE.anonKey,
    serviceRoleKey: LIVE.serviceRoleKey,
    tenants: { tenantA: LIVE.tenantA, tenantB: LIVE.tenantB, admin: LIVE.tenantA },
    jwts: { tenantA: LIVE.jwtA, tenantB: LIVE.jwtB, admin: LIVE.jwtA },
    tables: [],
    safeScope: { allowDestructive: true },
    profile,
  };
}

/** The target's real route handlers behind the probes' client seam: no server, the handler's own answer. */
function handlerClient(profile: NonNullable<HarnessConfig["profile"]>): HttpClient {
  const byPath = new Map(profile.routes.map((r) => [r.route, r.file] as const));
  return {
    async send(req: ProbeRequest): Promise<ProbeResponse> {
      const file = byPath.get(new URL(req.url).pathname);
      if (!file) return { status: 404, headers: {}, body: "" };
      const mod = (await import(pathToFileURL(file).href)) as Record<string, ((r: Request) => Promise<Response>) | undefined>;
      const handler = mod[req.method];
      if (!handler) return { status: 405, headers: {}, body: "" };
      const init: RequestInit = { method: req.method, headers: req.headers };
      if (req.body !== undefined) init.body = typeof req.body === "string" ? req.body : JSON.stringify(req.body);
      const res = await handler(new Request(req.url, init));
      const text = await res.text();
      let body: unknown = text;
      if (text !== "") {
        try { body = JSON.parse(text); } catch { body = text; }
      }
      return { status: res.status, headers: Object.fromEntries(res.headers.entries()), body };
    },
  };
}

/** Records the three passes the live stand-up runs, in the order given. */
async function record(order: readonly CapturePass[]): Promise<string> {
  const profile = discoverAppProfile(TARGET, LIVE.appUrl, [], {}, TARGET);
  const passes: CapturedPass[] = [];
  for (const pass of order) {
    if (pass === "verify-controls") {
      const narrowed = applyControlRoutes(profile, LIVE.appUrl, controls());
      const cfg = liveConfig(narrowed);
      const recorder = createHttpRecorder({ pass, cfg, privilegedRpcs: [] });
      recorder.note({ ids: Object.keys(controls()) });
      await runVerify(recorder.wrap(handlerClient(profile)), cfg, Object.keys(controls()));
      passes.push(recorder.read());
    } else if (pass === "verify") {
      const cfg = liveConfig(profile);
      const recorder = createHttpRecorder({ pass, cfg, privilegedRpcs: [] });
      recorder.note({ ids: [...APP_ROUTE_REPLAY_IDS] });
      await runVerify(recorder.wrap(handlerClient(profile)), cfg, [...APP_ROUTE_REPLAY_IDS]);
      passes.push(recorder.read());
    } else {
      const cfg = liveConfig(profile);
      const recorder = createHttpRecorder({ pass, cfg, privilegedRpcs: [] });
      const targets = deriveUploadTargets(profile, LIVE.appUrl, LIVE.apiUrl, [], { apikey: LIVE.anonKey, Authorization: `Bearer ${LIVE.jwtA}` });
      recorder.note({ uploadTargets: targets });
      await runUploadAttackSuite({ client: recorder.wrap(handlerClient(profile)), safeScope: cfg.safeScope, targets, token: captureTokens() });
      passes.push(recorder.read());
    }
  }
  const capture: M2DynamicCapture = { schema: 1, target: M2_DYNAMIC_TARGET, recordedAt: "2026-12-22", recordedBy: "the target's route handlers in-process (test recording)", targetDigests: m2TargetDigests(), passes };
  return `${JSON.stringify(capture, null, 2)}\n`;
}

const sha = (text: string): string => createHash("sha256").update(text).digest("hex");

async function score(captureText: string, overrides: Partial<Parameters<typeof scoreM2Dynamic>[0]> = {}) {
  const replay = await replayM2Capture(captureText, ROOT);
  return scoreM2Dynamic({ capture: JSON.parse(captureText) as M2DynamicCapture, captureSha256: sha(captureText), replay, targetDigests: m2TargetDigests(), controlMap: controls(), inputs: [{ path: "test recording", sha256: sha(captureText) }], cadence: "test", ...overrides });
}

/** Rewrites every recorded answer of one pass for one route. */
function answer(captureText: string, pass: CapturePass, route: string, response: ProbeResponse): string {
  const capture = JSON.parse(captureText) as RecordedCapture;
  let changed = 0;
  for (const p of capture.passes) {
    if (p.pass !== pass) continue;
    for (const x of p.exchanges) {
      if (new URL(x.url).pathname !== route) continue;
      x.response = response;
      changed += 1;
    }
  }
  if (changed === 0) throw new Error(`the recording holds no ${pass} exchange for ${route}`);
  return `${JSON.stringify(capture, null, 2)}\n`;
}

const ORDER: readonly CapturePass[] = ["verify", "verify-controls", "upload-attack"];
// A file-level beforeEach that records once (#1490): a failure here fails every test, where a file-level beforeAll's would fail none.
let recorded: string;
let recordedOnce = false;
beforeEach(async () => {
  if (recordedOnce) return;
  recorded = await record(ORDER);
  recordedOnce = true;
});

describe("M2 dynamic effectiveness — the answer key", () => {
  it("pairs every planted class with a benign twin of the same class on another route", () => {
    for (const p of M2_DYNAMIC_KEY.filter((r) => r.kind === "positive")) {
      const twins = M2_DYNAMIC_KEY.filter((r) => r.kind === "negative" && r.cls === p.cls);
      expect(twins.map((t) => t.producer), p.id).toEqual([p.producer]);
      expect(twins[0]!.route, p.id).not.toBe(p.route);
    }
    expect(new Set(M2_DYNAMIC_KEY.map((r) => r.id)).size).toBe(M2_DYNAMIC_KEY.length);
    // The control pass requests the routes the target's own map names; the key must name the same ones.
    for (const row of M2_DYNAMIC_KEY) if (row.controlClass) expect(controls()[row.controlClass], row.id).toBe(row.route);
    expect(Object.keys(controls()).sort()).toEqual(M2_DYNAMIC_KEY.flatMap((r) => (r.controlClass ? [r.controlClass] : [])).sort());
  });

  it("names producers the effectiveness inventory registers for M2 at the dynamic tier", () => {
    const m2 = effectivenessProducerBindings().filter((b) => b.populationClass === "true-finding-producer" && b.modules.includes("M2") && b.tiers.includes("dynamic")).map((b) => b.id);
    for (const id of M2_DYNAMIC_SCORED_PRODUCERS) expect(m2, id).toContain(id);
    expect(m2.length).toBeGreaterThan(M2_DYNAMIC_SCORED_PRODUCERS.length);
  });
});

describe("M2 dynamic effectiveness — record, replay, score", () => {
  it("keeps no credential, tenant id or run-scoped address of the recorded run", () => {
    for (const secret of Object.values(LIVE)) expect(recorded.includes(secret), secret).toBe(false);
    const capture = JSON.parse(recorded) as { passes: CapturedPass[] };
    expect(capture.passes.map((p) => p.pass)).toEqual(ORDER);
    for (const p of capture.passes) expect(p.exchanges.length, p.pass).toBeGreaterThan(0);
  });

  it("scores every planted route as caught and every twin as cleared, with nothing stale", async () => {
    const o = await score(recorded);
    expect(o.problems, o.problems.join("\n")).toEqual([]);
    expect(o.rows.filter((r) => !r.pass).map((r) => `${r.id}: ${r.detail}`)).toEqual([]);
    expect([o.confusion.tp, o.confusion.fn, o.confusion.fp, o.confusion.tn]).toEqual([6, 0, 0, 6]);
    expect(o.population).toEqual({ positives: 6, negatives: 6, liveNotScored: 0, noRuleGaps: 0 });
    expect(o.rows.map((r) => r.id)).toEqual(M2_DYNAMIC_KEY.map((r) => r.id));
  });

  it("reaches the same score whichever order the passes were recorded in", async () => {
    for (const order of [["upload-attack", "verify-controls", "verify"], ["verify-controls", "upload-attack", "verify"]] as const) {
      const o = await score(await record(order));
      expect(o.problems, `${order.join(",")}: ${o.problems.join("\n")}`).toEqual([]);
      expect([o.confusion.tp, o.confusion.fn, o.confusion.fp, o.confusion.tn], order.join(",")).toEqual([6, 0, 0, 6]);
    }
  });

  it("replays to the same bytes twice", async () => {
    expect(serializeM2Replay(await replayM2Capture(recorded, ROOT))).toBe(serializeM2Replay(await replayM2Capture(recorded, ROOT)));
  });
});

describe("M2 dynamic effectiveness — the ratchets fail", () => {
  it("a planted route that stops answering as vulnerable is a dark positive", async () => {
    const o = await score(answer(recorded, "verify", "/api/internal/users", { status: 401, headers: { "content-type": "application/json" }, body: { error: "unauthorized" } }));
    expect(o.rows.filter((r) => !r.pass).map((r) => r.id)).toEqual(["M2DYN-P-DIRECT-SERVICE-CALL"]);
    expect([o.confusion.tp, o.confusion.fn, o.confusion.fp, o.confusion.tn]).toEqual([5, 1, 0, 6]);
    expect(o.problems.filter((p) => p.startsWith("dark positive(s): M2DYN-P-DIRECT-SERVICE-CALL"))).toHaveLength(1);
  });

  it("an upload route that starts refusing the disguised file is a dark positive", async () => {
    const o = await score(answer(recorded, "upload-attack", "/api/upload", { status: 415, headers: { "content-type": "application/json" }, body: { error: "unsupported media type" } }));
    expect(o.rows.filter((r) => !r.pass).map((r) => r.id)).toEqual(["M2DYN-P-UPLOAD-DISGUISED-TYPE", "M2DYN-P-UPLOAD-PATH-TRAVERSAL"]);
    expect(o.confusion.fn).toBe(2);
    expect(o.problems.some((p) => p.startsWith("dark positive(s): "))).toBe(true);
  });

  it("a benign twin the probe now proves is a new false positive", async () => {
    const o = await score(answer(recorded, "verify-controls", "/api/internal/reports", { status: 200, headers: { "content-type": "application/json" }, body: [{ id: 1, email: "a@example.test" }] }));
    expect(o.rows.filter((r) => !r.pass).map((r) => r.id)).toEqual(["M2DYN-N-DIRECT-SERVICE-SECRET"]);
    expect([o.confusion.tp, o.confusion.fn, o.confusion.fp, o.confusion.tn]).toEqual([6, 0, 1, 5]);
    expect(o.problems.filter((p) => p.startsWith("noisy benign twin(s): M2DYN-N-DIRECT-SERVICE-SECRET"))).toHaveLength(1);
  });

  it("an upload twin that accepts the disguised file is a new false positive", async () => {
    const o = await score(answer(recorded, "upload-attack", "/api/upload/safe", { status: 201, headers: { "content-type": "application/json" }, body: { stored: true } }));
    expect(o.rows.filter((r) => !r.pass).map((r) => r.id)).toContain("M2DYN-N-UPLOAD-TYPE-VALIDATED");
    expect(o.confusion.fp).toBeGreaterThan(0);
    expect(o.problems.some((p) => p.startsWith("noisy benign twin(s): "))).toBe(true);
  });

  it("a twin that reached no verdict is not counted as cleared", async () => {
    const replay = await replayM2Capture(recorded, ROOT);
    const unprobed: M2DynamicReplay = { ...replay, controls: replay.controls.filter((c) => c.id !== "NO-RATE-LIMIT") };
    const o = await score(recorded, { replay: unprobed });
    expect(o.confusion.tn).toBe(5);
    expect(o.problems.filter((p) => p.startsWith("benign twin(s) not probed, so not cleared: M2DYN-N-RATE-LIMITED"))).toHaveLength(1);
  });

  it("a recording the probes no longer match is stale in both directions", async () => {
    const capture = JSON.parse(recorded) as RecordedCapture;
    const verify = capture.passes.find((p) => p.pass === "verify")!;
    const dropped = verify.exchanges.pop()!;
    const missing = await score(`${JSON.stringify(capture, null, 2)}\n`);
    expect(missing.problems.some((p) => p.startsWith("stale recording: the verify pass") && p.includes("holds no answer for")), missing.problems.join("\n")).toBe(true);
    verify.exchanges.push(dropped, { ...dropped, key: "0".repeat(64), url: "http://127.0.0.1:3000/api/never-asked" });
    const extra = await score(`${JSON.stringify(capture, null, 2)}\n`);
    expect(extra.problems).toEqual(["stale recording: the verify pass no longer sends 1 recorded request(s) (GET http://127.0.0.1:3000/api/never-asked)".replace("GET", dropped.method)]);
  });

  it("a recording of a changed target, and a replay of another recording, are stale", async () => {
    const digests = m2TargetDigests();
    const aged = await score(recorded, { targetDigests: [{ path: digests[0]!.path, sha256: "f".repeat(64) }, ...digests.slice(1)] });
    expect(aged.problems).toEqual([expect.stringMatching(/^stale recording: targets\/vuln-seam-app\/app changed since the run was recorded on 2026-12-22/)]);
    const other = await score(recorded, { captureSha256: "e".repeat(64) });
    expect(other.problems).toEqual([expect.stringMatching(/^stale replay: /)]);
  });

  it("a recorded request that failed is stale, never a cleared twin", async () => {
    const capture = JSON.parse(recorded) as RecordedCapture;
    const x = capture.passes.find((p) => p.pass === "verify-controls")!.exchanges.find((e) => new URL(e.url).pathname === "/api/checkout")!;
    delete x.response;
    x.failure = "RequestTimeoutError: no response headers within 30000 ms";
    const o = await score(`${JSON.stringify(capture, null, 2)}\n`);
    expect(o.problems.some((p) => p.startsWith("stale recording: the verify-controls pass recorded 1 request(s) that failed"))).toBe(true);
  });

  it("the replay client answers the nth identical request with the nth recorded answer, and reports a request it holds no answer for", async () => {
    const capture = JSON.parse(recorded) as { passes: CapturedPass[] };
    const controls = capture.passes.find((p) => p.pass === "verify-controls")!;
    const client = createReplayClient(controls);
    await expect(client.send({ method: "GET", url: "http://127.0.0.1:3000/api/not-recorded", headers: {} })).rejects.toThrow(/holds no answer for GET http:\/\/127\.0\.0\.1:3000\/api\/not-recorded/);
    expect(client.misses()).toEqual([{ method: "GET", url: "http://127.0.0.1:3000/api/not-recorded" }]);
    expect(client.unconsumed()).toHaveLength(controls.exchanges.length);
  });
});

describe("M2 dynamic effectiveness — the cell in the effectiveness result", () => {
  const cellOf = (r: EffectivenessResult) => r.cells.find((c) => c.module === "M2" && c.tier === "dynamic")!;
  let bindings: ReturnType<typeof effectivenessProducerBindings>;
  let clean: EffectivenessResult;
  beforeAll(() => {
    bindings = effectivenessProducerBindings();
    clean = buildEffectivenessResult({ bindings, now: new Date("2026-12-22T12:00:00Z") });
  });

  it("says which producers the population covers and lists every other one as not assessed", () => {
    const cell = cellOf(clean);
    const mine = clean.observations.filter((o) => o.module === "M2" && o.tier === "dynamic");
    expect(mine.map((o) => o.id)).toEqual(["M2/dynamic/vuln-seam-app-recorded-probe-run", "M2/dynamic/producers-without-a-labelled-population"]);
    const rest = mine[1]!;
    if (rest.state !== "not-assessed") throw new Error("the producers with no population must be a not-assessed row");
    expect([...rest.producerIds, ...M2_DYNAMIC_SCORED_PRODUCERS].sort()).toEqual([...cell.producerIds].sort());
    expect(rest.producerIds.filter((id) => M2_DYNAMIC_SCORED_PRODUCERS.includes(id))).toEqual([]);
    expect(rest.substituteGates.length).toBeGreaterThan(0);
    expect(clean.problems.filter((p) => p.startsWith("M2/"))).toEqual([]);
  });

  it("is scored exactly when the live recording is committed, and otherwise says which command records it", () => {
    const committed = existsSync(join(ROOT, M2_DYNAMIC_CAPTURE)) && existsSync(join(ROOT, M2_DYNAMIC_REPLAY));
    const first = clean.observations.find((o) => o.id === "M2/dynamic/vuln-seam-app-recorded-probe-run")!;
    expect(first.state).toBe(committed ? "scored" : "not-assessed");
    expect(cellOf(clean).state).toBe(committed ? "partially-scored" : "not-assessed");
    if (first.state === "not-assessed") {
      expect(first.population).toEqual({ producers: M2_DYNAMIC_SCORED_PRODUCERS.length, positives: 6, negatives: 6 });
      expect(first.reason.falsifier).toBe(`test -f ${M2_DYNAMIC_CAPTURE} && test -f ${M2_DYNAMIC_REPLAY}`);
      expect(first.reason.claim).toContain("HARVEY_M2_HTTP_CAPTURE=");
    }
  });

  // The gate itself: the same validator the CLI exits on, given the cell as a scored row.
  const withScored = (o: EffectivenessObservation): EffectivenessResult => ({
    ...clean,
    observations: clean.observations.map((x) => (x.id === o.id ? o : x)),
    cells: clean.cells.map((c) => (c.module === "M2" && c.tier === "dynamic" ? { ...c, state: "partially-scored" as const } : c)),
  });

  it("passes the result's validator when every row holds, and fails it on a dark positive and on a new false positive", async () => {
    const m2Problems = (r: EffectivenessResult) => validateEffectivenessResult(r, { bindings }).filter((p) => p.startsWith("M2/"));
    expect(m2Problems(withScored(await score(recorded)))).toEqual([]);
    const dark = m2Problems(withScored(await score(answer(recorded, "verify", "/api/coupon/redeem", { status: 429, headers: {}, body: { error: "rate limited" } }))));
    expect(dark).toEqual([expect.stringMatching(/^M2\/dynamic\/vuln-seam-app-recorded-probe-run: dark positive\(s\): M2DYN-P-NO-RATE-LIMIT/)]);
    const noisy = m2Problems(withScored(await score(answer(recorded, "verify-controls", "/api/checkout", { status: 200, headers: { "content-type": "application/json" }, body: { ok: true, orderId: "o-1" } }))));
    expect(noisy).toEqual([expect.stringMatching(/^M2\/dynamic\/vuln-seam-app-recorded-probe-run: noisy benign twin\(s\): M2DYN-N-RATE-LIMITED/)]);
  });

  it("scores from the two committed files when both exist under the root it is given", () => {
    const observations = m2DynamicObservations({ root: ROOT, producerIds: cellOf(clean).producerIds, substituteGates: [], measuredAt: "2026-12-22", cadence: "test" });
    expect(observations).toHaveLength(2);
  });
});

describe.runIf(existsSync(join(ROOT, M2_DYNAMIC_CAPTURE)))("M2 dynamic effectiveness — the committed live recording", () => {
  it("replays, at this revision, to exactly the committed replay", async () => {
    const replay = await replayM2Capture(readFileSync(join(ROOT, M2_DYNAMIC_CAPTURE)), ROOT);
    expect(serializeM2Replay(replay)).toBe(readFileSync(join(ROOT, M2_DYNAMIC_REPLAY), "utf8"));
  });

  it("holds every pass and was recorded against the target as it is now", () => {
    const capture = JSON.parse(readFileSync(join(ROOT, M2_DYNAMIC_CAPTURE), "utf8")) as RecordedCapture;
    expect(capture.passes.map((p) => p.pass).sort()).toEqual(["upload-attack", "verify", "verify-controls"]);
    expect(capture.targetDigests).toEqual(m2TargetDigests());
  });
});
