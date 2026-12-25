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
import { existsSync, lstatSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import { familyCredits, findingAttributor } from "./effectiveness-coverage.js";
import { effectivenessProducerBindings } from "./effectiveness-registry.js";
import {
  M2_DYNAMIC_CAPTURE,
  M2_DYNAMIC_EXERCISED_IMPLEMENTATIONS,
  M2_DYNAMIC_KEY,
  M2_DYNAMIC_REPLAY,
  M2_DYNAMIC_SCORED_PRODUCERS,
  M2_DYNAMIC_TARGET,
  M2_UNSCORED_PARTS_ROW,
  M2_UPLOAD_TRANSPORTS,
  m2DynamicObservations,
  m2ProducerCoverage,
  m2ProducerRegistrations,
  m2TargetDigests,
  scoreM2Dynamic,
  type M2DynamicCapture,
  type M2DynamicReplay,
} from "./effectiveness-m2-dynamic.js";
import { buildEffectivenessResult, validateEffectivenessResult, type EffectivenessObservation, type EffectivenessResult } from "./effectiveness-result.js";
import { deriveUploadTargets, routeNames } from "./pentest/app-behavior-seeds.js";
import { discoverAppProfile } from "./pentest/app-profile.js";
import { runVerify, type HarnessConfig } from "./pentest/engine.js";
import { CaptureRefusedError, captureTokens, createHttpRecorder, createReplayClient, recordingProblems, writeCapturedPass, type CapturedPass, type CapturePass } from "./pentest/http-capture.js";
import { APP_ROUTE_REPLAY_IDS } from "./pentest/live-standup.js";
import { replayM2Capture, serializeM2Replay } from "./pentest/m2-dynamic-replay.js";
import type { HttpClient, ProbeRequest, ProbeResponse } from "./pentest/types.js";
import { UPLOAD_ATTACK_PROBE_IDS, runUploadAttackSuite, type UploadTarget } from "./pentest/upload-attack.js";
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
      const targets = deriveUploadTargets(profile, LIVE.appUrl, LIVE.apiUrl, [], { apikey: LIVE.anonKey, Authorization: `Bearer ${LIVE.jwtA}` }, routeNames([], () => false));
      recorder.note({ uploadTargets: targets });
      await runUploadAttackSuite({ client: recorder.wrap(handlerClient(profile)), safeScope: cfg.safeScope, targets, token: captureTokens() });
      passes.push(recorder.read());
    }
  }
  const capture: M2DynamicCapture = { schema: 1, target: M2_DYNAMIC_TARGET, recordedAt: "2026-12-22", recordedBy: "the target's route handlers in-process (test recording)", targetDigests: m2TargetDigests(), passes };
  return `${JSON.stringify(capture, null, 2)}\n`;
}

const sha = (text: string): string => createHash("sha256").update(text).digest("hex");
let covered: ReturnType<typeof m2ProducerRegistrations> | undefined;
const registrations = () => (covered ??= m2ProducerRegistrations(effectivenessProducerBindings()));

async function score(captureText: string, overrides: Partial<Parameters<typeof scoreM2Dynamic>[0]> = {}) {
  const replay = await replayM2Capture(captureText, ROOT);
  return scoreM2Dynamic({ capture: JSON.parse(captureText) as M2DynamicCapture, captureSha256: sha(captureText), replay, producers: registrations(), targetDigests: m2TargetDigests(), controlMap: controls(), inputs: [{ path: "test recording", sha256: sha(captureText) }], cadence: "test", ...overrides });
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

// GitLab #3439: a control upload is a byte body with a run token inside it, and a replay draws its tokens in its own order.
describe("M2 dynamic effectiveness — a recorded control upload", () => {
  it("is answered in a replay whose tokens differ from the recorded run's", async () => {
    const cfg = liveConfig(discoverAppProfile(TARGET, LIVE.appUrl, [], {}, TARGET));
    const refusing: HttpClient = { async send(req) { return Buffer.from(req.body as string | Uint8Array).includes('filename="harvey_ctl_') ? { status: 201, headers: {}, body: {} } : { status: 400, headers: {}, body: { error: "no" } }; } };
    const targets: UploadTarget[] = [{ id: "route", uploadUrl: `${LIVE.appUrl}/api/upload`, transport: "multipart" }];
    const recorder = createHttpRecorder({ pass: "upload-attack", cfg, privilegedRpcs: [] });
    const run = await runUploadAttackSuite({ client: recorder.wrap(refusing), safeScope: cfg.safeScope, targets, token: captureTokens() });
    expect(run.filter((r) => r.status === "not-vulnerable").map((r) => r.id)).toEqual(["UPLOAD-DISGUISED-TYPE:route", "UPLOAD-PATH-TRAVERSAL:route"]);

    const later = captureTokens();
    later();
    later();
    const replay = createReplayClient(recorder.read());
    const replayTargets = targets.map((t) => ({ ...t, uploadUrl: "http://127.0.0.1:3000/api/upload" }));
    const again = await runUploadAttackSuite({ client: replay, safeScope: cfg.safeScope, targets: replayTargets, token: later });
    expect([replay.misses(), replay.unconsumed()]).toEqual([[], []]);
    expect(again.map((r) => r.status)).toEqual(run.map((r) => r.status));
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
    // An answer that states what was wrong with the file, so no control upload follows it (the recording holds none for this route).
    const o = await score(answer(recorded, "upload-attack", "/api/upload", { status: 415, headers: { "content-type": "application/json" }, body: { error: "path traversal blocked; content does not match declared type" } }));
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
    const committed = existsSync(join(ROOT, M2_DYNAMIC_CAPTURE)) && existsSync(join(ROOT, M2_DYNAMIC_REPLAY));
    expect(mine.map((o) => o.id)).toEqual(["M2/dynamic/vuln-seam-app-recorded-probe-run", ...(committed ? [M2_UNSCORED_PARTS_ROW] : []), "M2/dynamic/producers-without-a-labelled-population"]);
    const rest = mine.at(-1)!;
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

  // The result builder says which detectors a scored row scores; a row scored on its own says it here.
  const credited = (o: EffectivenessObservation): EffectivenessObservation => {
    if (o.state !== "scored") return o;
    const { evidence, ...rest } = o;
    return { ...rest, credits: familyCredits(evidence ?? [], findingAttributor(ROOT, bindings)) };
  };

  // The gate itself: the same validator the CLI exits on, given the cell as a scored row.
  const withScored = (o: EffectivenessObservation): EffectivenessResult => ({
    ...clean,
    observations: clean.observations.map((x) => (x.id === o.id ? credited(o) : x)),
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
    const committed = existsSync(join(ROOT, M2_DYNAMIC_CAPTURE)) && existsSync(join(ROOT, M2_DYNAMIC_REPLAY));
    const observations = m2DynamicObservations({ root: ROOT, producerIds: cellOf(clean).producerIds, producers: registrations(), substituteGates: [], measuredAt: "2026-12-22", cadence: "test" });
    expect(observations).toHaveLength(committed ? 3 : 2);
  });
});

// PR 243 (243-R1-1). A row count over two producers is not a rate for everything those producers register: the
// external-target path, eight replay classes, two upload probe classes and raw storage uploads have no row. Each
// registered part must be named as scored in the scored row's own text, or as not scored in the not-assessed row.
describe("M2 dynamic effectiveness — accounting below the producer", () => {
  let capture: M2DynamicCapture;
  let replay: M2DynamicReplay;
  let scoredText: string;
  let unscoredText: string;
  beforeEach(async () => {
    capture = JSON.parse(recorded) as M2DynamicCapture;
    replay = await replayM2Capture(recorded, ROOT);
    const row = await score(recorded);
    // The scored row names what it does not score only by pointing at the other row, so cut its text there.
    scoredText = row.observation.split("Not scored, and listed")[0]!;
    const parts = unscored(m2ProducerCoverage({ producers: registrations(), capture, replay }));
    unscoredText = parts.map((p) => `${p.kind} ${p.name} (${p.why})`).join("; ");
  });
  const unscored = (coverage: ReturnType<typeof m2ProducerCoverage>) => coverage.flatMap((c) => c.notScored);
  const accounted = (name: string): "scored" | "not scored" | "neither" | "both" => {
    const [a, b] = [scoredText.includes(name), unscoredText.includes(name)];
    return a && b ? "both" : a ? "scored" : b ? "not scored" : "neither";
  };

  it("names every implementation and finding family the covered producers register as scored or as not scored, never neither and never both", () => {
    const registered = registrations().flatMap((p) => [...p.implementations, ...p.families]);
    expect(registered.length).toBeGreaterThan(M2_DYNAMIC_EXERCISED_IMPLEMENTATIONS.length);
    expect(registered.filter((name) => accounted(name) === "neither" || accounted(name) === "both")).toEqual([]);
    expect(registered.filter((name) => accounted(name) === "not scored").sort()).toEqual(["M2-EXT-*", "src/pentest/external-target.ts#externalFinding", "src/pentest/external-target.ts#runExternalTarget"]);
  });

  it("counts an implementation as scored only when the replay really calls it", () => {
    const source = readFileSync(join(ROOT, "src/pentest/m2-dynamic-replay.ts"), "utf8");
    const called = (name: string): boolean => new RegExp(`\\b${name.split("#")[1]!}\\(`).test(source);
    const registered = registrations().flatMap((p) => p.implementations);
    expect(registered.filter(called).sort()).toEqual([...M2_DYNAMIC_EXERCISED_IMPLEMENTATIONS].sort());
  });

  it("names every replay class the recorded pass runs, every upload probe class and every upload transport as scored or as not scored", () => {
    const transports: Record<NonNullable<UploadTarget["transport"]>, true> = { multipart: true, raw: true };
    expect(Object.keys(transports).sort()).toEqual([...M2_UPLOAD_TRANSPORTS].sort());
    const parts = [...APP_ROUTE_REPLAY_IDS.map((id) => `replay class ${id}`), ...UPLOAD_ATTACK_PROBE_IDS.map((id) => `probe class ${id}`), ...M2_UPLOAD_TRANSPORTS.map((t) => `upload transport ${t}`)];
    const where = (part: string) => {
      const [kind, name] = [part.slice(0, part.lastIndexOf(" ")), part.slice(part.lastIndexOf(" ") + 1)];
      const coverage = m2ProducerCoverage({ producers: registrations(), capture, replay });
      const hit = (list: readonly { kind: string; name: string }[]) => list.some((p) => p.kind === kind && p.name === name);
      return `${hit(coverage.flatMap((c) => c.scored)) ? "scored" : ""}${hit(unscored(coverage)) ? "not scored" : ""}`;
    };
    expect(parts.filter((p) => where(p) === "")).toEqual([]);
    expect(parts.filter((p) => where(p) === "not scored")).toEqual([
      "replay class SHADOW-API-VERSION", "replay class CACHE-CROSS-USER", "replay class IDOR-OBJECT", "replay class CSRF", "replay class MISSING-AUTH-SWEEP", "replay class MASS-ASSIGNMENT", "replay class BFLA-ADMIN", "replay class ANON-PRIVILEGED-RPC",
      "probe class UPLOAD-SIZE-LIMIT", "probe class UPLOAD-STORED-XSS", "upload transport raw",
    ]);
    // A class is scored exactly when a row names it.
    expect(parts.filter((p) => where(p) === "scored" && !p.startsWith("upload transport")).map((p) => p.slice(p.lastIndexOf(" ") + 1)).sort()).toEqual([...new Set(M2_DYNAMIC_KEY.map((r) => r.cls))].sort());
  });

  it("says in the scored row's own text that both producers are covered in part, and what is not scored", async () => {
    const row = await score(recorded);
    for (const id of M2_DYNAMIC_SCORED_PRODUCERS) expect(row.observation).toContain(`${id} is covered in part`);
    expect(row.observation).toContain(`listed with reasons in ${M2_UNSCORED_PARTS_ROW}`);
    for (const name of ["src/pentest/external-target.ts#runExternalTarget", "M2-EXT-*", "UPLOAD-STORED-XSS", "upload transport raw"]) expect(row.observation.split("Not scored, and listed")[1]).toContain(name);
  });

  it("a producer that registers a part with no row gets it disclosed, and one with every part scored is covered in full", async () => {
    const extra = registrations().map((p) => (p.id === "m2:upload-attack-suite" ? { ...p, implementations: [...p.implementations, "src/pentest/upload-attack.ts#aLaterProbe"], families: [...p.families, "M2-UPLOADED-*"] } : p));
    expect(unscored(m2ProducerCoverage({ producers: extra, capture, replay })).map((p) => p.name)).toEqual(expect.arrayContaining(["src/pentest/upload-attack.ts#aLaterProbe", "M2-UPLOADED-*"]));
    const narrow = [{ id: "m2:upload-attack-suite", implementations: ["src/pentest/upload-attack.ts#runUploadAttackSuite"], families: ["M2-UPLOAD-*"] }];
    const keptClasses = { ...replay, upload: replay.upload.filter((u) => M2_DYNAMIC_KEY.some((r) => u.id.startsWith(`${r.cls}:`))) };
    const rawToo = { ...capture, passes: capture.passes.map((p) => ((p as CapturedPass).pass === "upload-attack" ? { ...(p as CapturedPass), uploadTargets: [...((p as CapturedPass).uploadTargets ?? []), { id: "bucket", transport: "raw" }] } : p)) };
    expect(m2ProducerCoverage({ producers: narrow, capture: rawToo, replay: keptClasses })[0]!.notScored).toEqual([]);
    const row = scoreM2Dynamic({ capture: rawToo, captureSha256: replay.captureSha256, replay: keptClasses, producers: narrow, targetDigests: m2TargetDigests(), controlMap: controls(), inputs: [{ path: "test recording", sha256: "0" }], cadence: "test" });
    expect(row.observation).toContain("m2:upload-attack-suite is covered in full");
    expect(row.observation).toContain("No registered part of them is left unscored");
  });

  it.runIf(existsSync(join(ROOT, M2_DYNAMIC_CAPTURE)))("publishes the unscored parts as a not-assessed row with a reason, a MEASURED tag and a falsifier that reads the result", () => {
    const result = buildEffectivenessResult({ bindings: effectivenessProducerBindings(), now: new Date("2026-12-22T12:00:00Z") });
    const row = result.observations.find((o) => o.id === M2_UNSCORED_PARTS_ROW);
    if (row?.state !== "not-assessed") throw new Error("the unscored parts must be a not-assessed row");
    expect([...row.producerIds].sort()).toEqual([...M2_DYNAMIC_SCORED_PRODUCERS]);
    expect(row.reason.kind).toBe("structural");
    expect(row.reason.provenance).toMatch(/^MEASURED 2026-12-22 /);
    expect(row.reason.falsifier).toBe(`test -f ${M2_DYNAMIC_CAPTURE} && test -f ${M2_DYNAMIC_REPLAY} || exit 127; out=$(tools/harvey-tsx src/cli/effectiveness-result.ts --json 2>/dev/null </dev/null) || exit 127; case "$out" in *'"id": "${M2_UNSCORED_PARTS_ROW}"'*) exit 1;; *'No registered part of them is left unscored'*) exit 0;; esac; exit 127`);
    for (const name of ["src/pentest/external-target.ts#runExternalTarget", "src/pentest/external-target.ts#externalFinding", "M2-EXT-*", "UPLOAD-SIZE-LIMIT", "UPLOAD-STORED-XSS", "upload transport raw", "MISSING-AUTH-SWEEP"]) expect(row.reason.claim).toContain(name);
    expect(result.problems.filter((p) => p.startsWith("M2/"))).toEqual([]);
  });
});

// PR 243 (243-S1-1). The recorder swaps the credentials of the harness config; anything else that could be one must
// stop the recording, because the pass file is written outside the CLI's redaction seam and is meant to be committed.
describe("M2 recording — nothing but stand-ins in a credential's place", () => {
  const profile = () => discoverAppProfile(TARGET, LIVE.appUrl, [], {}, TARGET);
  const OPERATOR = { session: "operator-own-session-1f0c77", header: "operator-own-header-93ab10", signature: "operator-own-signature-5d2e41" };
  const ownTarget = (extra: Record<string, unknown>) => ({ id: "avatars", uploadUrl: `${LIVE.appUrl}/api/upload`, transport: "multipart", headers: { apikey: LIVE.anonKey, Authorization: `Bearer ${LIVE.jwtA}` }, ...extra });
  function note(targets: unknown[]): { refused: string; written: string } {
    let written = "";
    const recorder = createHttpRecorder({ pass: "upload-attack", cfg: liveConfig(profile()), privilegedRpcs: [], write: (pass) => { written = JSON.stringify(pass); } });
    try {
      recorder.note({ uploadTargets: targets });
      return { refused: "", written: `${written}${JSON.stringify(recorder.read())}` };
    } catch (e) {
      if (!(e instanceof CaptureRefusedError)) throw e;
      return { refused: e.message, written: `${written}${JSON.stringify(recorder.read())}` };
    }
  }

  it("records a target whose headers are the harness's own credentials, as stand-ins", () => {
    const r = note([ownTarget({})]);
    expect(r.refused).toBe("");
    expect(r.written).toContain("m2cap-session-tenant-a");
    expect(Object.values(LIVE).filter((v) => r.written.includes(v))).toEqual([]);
  });

  it.each([
    ["a session of its own in Authorization", { headers: { Authorization: `Bearer ${OPERATOR.session}` } }, /Authorization header/],
    ["a credential in a header the harness does not know", { headers: { apikey: LIVE.anonKey, "X-Auth-Token": OPERATOR.header } }, /X-Auth-Token header/],
    ["a cookie", { headers: { Cookie: `sid=${OPERATOR.session}` } }, /Cookie header/],
    ["a signed upload URL", { uploadUrl: `${LIVE.appUrl}/api/upload?token=${OPERATOR.signature}` }, /query parameter \(token\)/],
    ["a signed served-URL template", { servedUrlTemplate: `${LIVE.appUrl}/served/{name}?sig=${OPERATOR.signature}` }, /query parameter \(sig\)/],
    ["a URL that names a user", { uploadUrl: `http://uploader:${OPERATOR.session}@127.0.0.1:3111/api/upload` }, /a URL in it/],
    ["a URL on another host", { uploadUrl: `https://storage.example.test/upload/${OPERATOR.signature}` }, /not on the recorded stand-up's own address/],
  ])("refuses a target with %s before anything is kept, and names no value", (_label, extra, reason) => {
    const r = note([ownTarget({}), ownTarget(extra)]);
    expect(r.refused).toMatch(/^not recording \(HARVEY_M2_HTTP_CAPTURE\): upload target 2/);
    expect(r.refused).toMatch(reason);
    expect(Object.values(OPERATOR).filter((v) => r.written.includes(v) || r.refused.includes(v))).toEqual([]);
    // Refused whole: the clean first target is not kept either, so no half-recorded pass is written.
    expect(r.written).not.toContain("avatars");
  });

  it("keeps a placeholder query parameter of a served-URL template", () => {
    expect(note([ownTarget({ servedUrlTemplate: `${LIVE.appUrl}/served?path={name}` })]).refused).toBe("");
  });

  it("refuses to record a run against a host that is not this machine, and a credential too short to swap", () => {
    const remote = { ...liveConfig(profile()), appUrl: "https://app.client.example" };
    expect(() => createHttpRecorder({ pass: "verify", cfg: remote, privilegedRpcs: [] })).toThrow(/HARVEY_APP_URL is not an address of this machine/);
    const short = { ...liveConfig(profile()), tenants: { tenantA: "a", tenantB: "b", admin: "a" } };
    expect(() => createHttpRecorder({ pass: "verify", cfg: short, privilegedRpcs: [] })).toThrow(/too short to swap/);
  });

  it("passes the kept URL and a failure message through the artifact redaction", async () => {
    const cfg = liveConfig(profile());
    const recorder = createHttpRecorder({ pass: "verify", cfg, privilegedRpcs: [] });
    const failing: HttpClient = { send: () => Promise.reject(new Error(`connect failed for ${LIVE.appUrl}/api/x?access_token=${OPERATOR.signature}`)) };
    await expect(recorder.wrap(failing).send({ method: "GET", url: `${LIVE.appUrl}/api/x?access_token=${OPERATOR.signature}`, headers: {} })).rejects.toThrow(/connect failed/);
    const kept = recorder.read().exchanges[0]!;
    expect(kept.url).toBe("http://127.0.0.1:3000/api/x?access_token=<redacted>");
    expect(kept.failure).toBe("Error: connect failed for http://127.0.0.1:3000/api/x?access_token=<redacted>");
    expect(recordingProblems(recorder.read())).toEqual([]);
  });

  it("writes a pass file for its owner only, and refuses to write one that holds anything else in a credential's place", () => {
    const dir = mkdtempSync(join(tmpdir(), "m2cap-"));
    try {
      const pass = (JSON.parse(recorded) as RecordedCapture).passes.find((p) => p.pass === "upload-attack")!;
      expect(recordingProblems(pass, { responses: true })).toEqual([]);
      writeCapturedPass(join(dir, "ok.json"), pass);
      expect(lstatSync(join(dir, "ok.json")).mode & 0o777).toBe(0o600);
      const tampered: [string, CapturedPass, RegExp][] = [
        ["config", { ...pass, config: { ...pass.config, anonKey: OPERATOR.session } }, /anonKey is not a recording stand-in/],
        ["session", { ...pass, config: { ...pass.config, jwts: { ...pass.config.jwts, tenantB: OPERATOR.session } } }, /tenantB session is not a recording stand-in/],
        ["target header", { ...pass, uploadTargets: [{ ...(pass.uploadTargets![0] as object), headers: { Authorization: `Bearer ${OPERATOR.session}` } }] }, /upload target 1: its Authorization header/],
        ["request URL", { ...pass, exchanges: [{ ...pass.exchanges[0]!, url: `https://storage.example.test/${OPERATOR.signature}` }] }, /1 recorded request\(s\) are not to the recorded stand-up's own address/],
        ["unredacted URL", { ...pass, exchanges: [{ ...pass.exchanges[0]!, url: `http://127.0.0.1:3000/api/upload?access_token=${OPERATOR.signature}` }] }, /1 recorded request URL\(s\) or failure message\(s\) hold text the artifact redaction hides/],
      ];
      for (const [name, bad, reason] of tampered) {
        expect(() => writeCapturedPass(join(dir, `${name}.json`), bad), name).toThrow(reason);
        expect(existsSync(join(dir, `${name}.json`)), name).toBe(false);
      }
      const rawResponse = { ...pass, exchanges: [{ ...pass.exchanges[0]!, response: { status: 200, headers: { "set-cookie": `sid=${OPERATOR.session}` }, body: "" } }] };
      expect(recordingProblems(rawResponse, { responses: true })).toEqual([expect.stringMatching(/1 recorded response\(s\) hold text the retained-output redaction hides/)]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("M2 dynamic effectiveness — a recording made with another class list", () => {
  it("is stale, and says to record again, when its verify pass ran other replay classes than the stand-up runs today", async () => {
    const older = JSON.parse(recorded) as RecordedCapture;
    const verify = older.passes.find((p) => p.pass === "verify")!;
    verify.ids = verify.ids!.filter((id) => id !== "CSRF");
    const o = await score(JSON.stringify(older));
    expect(o.problems.filter((p) => /the verify pass was recorded with the replay classes .*and the stand-up now runs .*CSRF.*; record the run again/.test(p))).toHaveLength(1);
    expect((await score(recorded)).problems).toEqual([]);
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
    // The published class lists come from these ids, so they must be the classes the stand-up runs today (243-R2-1).
    expect(capture.passes.find((p) => p.pass === "verify")!.ids).toEqual([...APP_ROUTE_REPLAY_IDS]);
    expect(capture.targetDigests).toEqual(m2TargetDigests());
  });
});
