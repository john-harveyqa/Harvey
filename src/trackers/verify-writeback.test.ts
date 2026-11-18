// #883 ticket write-back: only a verified transition touches a ticket. Resolved ⇒ comment + close;
// regressed ⇒ comment + reopen; persistent/unverifiable/already-resolved ⇒ provably no tracker
// call; a missing ticket or a tracker failure is disclosed per finding, never silently dropped.

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { runGate, type GateReport, type GateResult } from "../fix/gate.js";
import type { Finding } from "../findings.js";
import { verifyResultToFinding } from "../pentest/live-standup.js";
import { GitHubTracker } from "./github.js";
import type { CreatedRef, TicketState, TicketWriteback, Tracker } from "./types.js";
import { writeBackVerification } from "./verify-writeback.js";

function result(o: Partial<GateResult>): GateResult {
  return {
    findingId: "F-07", identity: "m5 — unused parameter::app/api/route.ts", marker: "<!-- harvey-finding:abc -->",
    title: "Unused parameter", taxonomy: "M5 — Unused parameter", location: "app/api/route.ts:8",
    status: "resolved", detail: "clean at app/api/route.ts", ...o,
  };
}

function report(results: GateResult[]): GateReport {
  const counts = { resolved: 0, persistent: 0, regressed: 0, unverifiable: 0 };
  for (const r of results) counts[r.status]++;
  return { engagement: "harvey", targetDir: "/tmp/t", commit: "abc1234", generatedAt: "2026-07-24T00:00:00Z", results, counts };
}

interface Call { method: string; args: unknown[] }

function fakeTracker(ticket: CreatedRef | null = { id: "42", url: "https://tracker/42" }) {
  const calls: Call[] = [];
  const tracker: TicketWriteback = {
    findByMarker: async (marker: string) => {
      calls.push({ method: "findByMarker", args: [marker] });
      return ticket;
    },
    addComment: async (id: string, body: string) => {
      calls.push({ method: "addComment", args: [id, body] });
    },
    transitionState: async (id: string, to: TicketState) => {
      calls.push({ method: "transitionState", args: [id, to] });
    },
  };
  return { tracker, calls };
}

describe("writeBackVerification", () => {
  it("closes a newly-verified-resolved finding's ticket with a verification comment", async () => {
    const { tracker, calls } = fakeTracker();
    const res = await writeBackVerification(tracker, report([result({ status: "resolved" })]));

    expect(res.closed).toBe(1);
    expect(calls.map((c) => c.method)).toEqual(["findByMarker", "addComment", "transitionState"]);
    expect(calls[1]?.args[1]).toContain("resolved");
    expect(calls[1]?.args[1]).toContain("abc1234"); // the verified commit is in the note
    expect(calls[2]?.args).toEqual(["42", "closed"]);
    expect(res.records[0]).toMatchObject({ findingId: "F-07", action: "closed", ticket: { id: "42" } });
  });

  it("reopens a regressed finding's ticket with a reintroduction comment", async () => {
    const { tracker, calls } = fakeTracker();
    const res = await writeBackVerification(tracker, report([result({ status: "regressed", previousStatus: "resolved", detail: "still firing" })]));

    expect(res.reopened).toBe(1);
    expect(calls[1]?.args[1]).toContain("reintroduced");
    expect(calls[2]?.args).toEqual(["42", "reopened"]);
  });

  it("makes NO tracker call for persistent, unverifiable, or already-resolved findings", async () => {
    const { tracker, calls } = fakeTracker();
    const res = await writeBackVerification(
      tracker,
      report([
        result({ findingId: "F-01", status: "persistent", detail: "still firing" }),
        result({ findingId: "F-02", status: "unverifiable", detail: "no detector re-run resolver" }),
        result({ findingId: "F-03", status: "resolved", previousStatus: "resolved" }),
      ]),
    );

    expect(calls).toEqual([]); // an open ticket is untouched; an unverified one is NEVER closed
    expect(res.closed + res.reopened + res.failed).toBe(0);
    expect(res.records.map((r) => r.action)).toEqual(["none", "none", "none"]);
    expect(res.records[1]?.reason).toContain("never closed on faith");
  });

  it("discloses a resolved finding whose marker has no ticket, without failing the batch", async () => {
    const { tracker, calls } = fakeTracker(null);
    const res = await writeBackVerification(tracker, report([result({ status: "resolved" })]));

    expect(calls.map((c) => c.method)).toEqual(["findByMarker"]); // no comment, no close
    expect(res.closed).toBe(0);
    expect(res.records[0]?.action).toBe("none");
    expect(res.records[0]?.reason).toContain("no ticket found");
  });

  it("captures a tracker failure on one ticket and continues with the rest", async () => {
    const { tracker, calls } = fakeTracker();
    const failing: TicketWriteback = {
      ...tracker,
      transitionState: async (id: string, to: TicketState) => {
        if (id === "42" && calls.filter((c) => c.method === "addComment").length === 1) throw new Error("Jira: no workflow transition available");
        calls.push({ method: "transitionState", args: [id, to] });
      },
    };
    const res = await writeBackVerification(
      failing,
      report([result({ findingId: "F-01", status: "resolved" }), result({ findingId: "F-02", status: "resolved" })]),
    );

    expect(res.failed).toBe(1);
    expect(res.closed).toBe(1);
    expect(res.records[0]?.error).toContain("no workflow transition");
    expect(res.records[1]?.action).toBe("closed"); // the batch went on
  });

  it("persists a redacted tracker error when an upstream response echoes the configured token", async () => {
    const token = "WRITEBACK-SECRET-0xDEADBEEF";
    let authorization = "";
    const fetchImpl = (async (_url: string | URL, init?: RequestInit) => {
      authorization = (init?.headers as Record<string, string>)?.Authorization ?? "";
      return new Response(`proxy rejected ${token}; header ${authorization}`, { status: 502 });
    }) as typeof fetch;
    const tracker = new GitHubTracker({ token, owner: "acme", repo: "app", fetchImpl });

    const res = await writeBackVerification(tracker, report([result({ status: "resolved" })]));
    const saved = JSON.stringify(res);

    expect(res.failed).toBe(1);
    expect(saved).not.toContain(token);
    expect(saved).not.toContain(authorization);
    expect(res.records[0]?.error).toContain("proxy rejected");
    expect(res.records[0]?.error).toContain("502");
  });
});

// GitLab #1851. A per-class M2 finding (#1411) whose ticket was filed by an earlier Harvey version
// carries only the shared legacy marker. The literal below is the marker that code stamped for the
// `M2 — App-route / seam probe` rows at this URL, engagement "eng" (the same FROZEN value as
// src/trackers/findings-to-tickets.test.ts): a marker recomputed by current code would hide the drift.
describe("write-back to a ticket filed before the per-class M2 taxonomy (GitLab #1851)", () => {
  const FROZEN_LEGACY_MARKER = "<!-- harvey-finding:ac2e6459a8e2 -->";
  const url = "http://127.0.0.1:3000/api/coupon/redeem";
  const legacyRef = { id: "LEGACY-1", url: "https://tracker/legacy" };
  const legacyBody = (...classes: string[]) =>
    `**Location:** \`${url}\`\n\n${classes.map((cls) => `**Fix:** Remediate the ${cls} weakness.`).join("\n")}\n\n---\ntaxonomy: M2 — App-route / seam probe\n${FROZEN_LEGACY_MARKER}`;
  const proven = (findingId: string): Finding => verifyResultToFinding({
    findingId, verdict: "proven", severity: "High", evidence: "i",
    repro: { request: { method: "POST", url, headers: {} }, expected: "t", actual: "a" },
  });
  const dir = mkdtempSync(join(tmpdir(), "harvey-writeback-legacy-"));
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  // The real gate over stubbed detector runs: `fired` names the finding ids that still fire.
  const gate = (findings: Finding[], fired: string[] = []) => runGate(findings, dir, {
    engagement: "eng", sources: [],
    rerun: (f) => ({ detectorId: f.taxonomy, fired: fired.includes(f.id), output: fired.includes(f.id) ? "still firing" : "clean" }),
  });

  function legacyTracker(body: string | undefined, readable = true) {
    const calls: Call[] = [];
    const tracker: TicketWriteback & Pick<Tracker, "readBody"> = {
      findByMarker: async (marker: string) => {
        calls.push({ method: "findByMarker", args: [marker] });
        return marker === FROZEN_LEGACY_MARKER ? legacyRef : null;
      },
      addComment: async (id: string, text: string) => { calls.push({ method: "addComment", args: [id, text] }); },
      transitionState: async (id: string, to: TicketState) => { calls.push({ method: "transitionState", args: [id, to] }); },
      ...(readable ? { readBody: async (id: string) => { calls.push({ method: "readBody", args: [id] }); return body; } } : {}),
    };
    return { tracker, calls };
  }
  const writes = (calls: Call[]) => calls.filter((c) => c.method === "addComment" || c.method === "transitionState");

  it("the gate result carries the legacy marker, and a ticket naming the finding's class is closed through it", async () => {
    const report = await gate([proven("NO-RATE-LIMIT")]);
    expect(report.results[0]).toMatchObject({ status: "resolved", legacyMarker: FROZEN_LEGACY_MARKER });
    const { tracker, calls } = legacyTracker(legacyBody("NO-RATE-LIMIT"));

    const res = await writeBackVerification(tracker, report);

    expect(res.closed).toBe(1);
    expect(calls.map((c) => c.method)).toEqual(["findByMarker", "findByMarker", "readBody", "addComment", "transitionState"]);
    expect(calls[1]?.args).toEqual([FROZEN_LEGACY_MARKER]);
    expect(calls[4]?.args).toEqual(["LEGACY-1", "closed"]);
    expect(res.records[0]).toMatchObject({ action: "closed", ticket: legacyRef });
    expect(res.records[0]?.reason).toContain("its text names NO-RATE-LIMIT");
  });

  it("reopens a regressed finding's legacy ticket the same way", async () => {
    const prior = await gate([proven("NO-RATE-LIMIT")]);
    const report = await runGate([proven("NO-RATE-LIMIT")], dir, {
      engagement: "eng", sources: [], prior,
      rerun: (f) => ({ detectorId: f.taxonomy, fired: true, output: "fires again" }),
    });
    const { tracker, calls } = legacyTracker(legacyBody("NO-RATE-LIMIT"));
    const res = await writeBackVerification(tracker, report);
    expect(res.reopened).toBe(1);
    expect(calls.at(-1)?.args).toEqual(["LEGACY-1", "reopened"]);
  });

  it("leaves a legacy ticket for a different class at the same location alone", async () => {
    const { tracker, calls } = legacyTracker(legacyBody("MISSING-AUTH-SWEEP"));
    const res = await writeBackVerification(tracker, await gate([proven("NO-RATE-LIMIT")]));
    expect(writes(calls)).toEqual([]);
    expect(res.closed + res.reopened + res.failed).toBe(0);
    expect(res.records[0]?.action).toBe("none");
    expect(res.records[0]?.reason).toContain("no ticket found for its marker");
    expect(res.records[0]?.reason).toContain("does not name NO-RATE-LIMIT");
  });

  it("does not close a shared legacy ticket while another class it names is still open", async () => {
    const { tracker, calls } = legacyTracker(legacyBody("NO-RATE-LIMIT", "MISSING-AUTH-SWEEP"));
    const report = await gate([proven("NO-RATE-LIMIT"), proven("MISSING-AUTH-SWEEP")], ["M2-APP-MISSING-AUTH-SWEEP"]);
    expect(report.results.map((r) => r.status)).toEqual(["resolved", "persistent"]);
    const res = await writeBackVerification(tracker, report);
    expect(writes(calls)).toEqual([]);
    expect(res.records[0]?.reason).toContain("also tracks MISSING-AUTH-SWEEP (persistent)");
  });

  it("closes a shared legacy ticket once every class it names is resolved", async () => {
    const { tracker, calls } = legacyTracker(legacyBody("NO-RATE-LIMIT", "MISSING-AUTH-SWEEP"));
    const res = await writeBackVerification(tracker, await gate([proven("NO-RATE-LIMIT"), proven("MISSING-AUTH-SWEEP")]));
    expect(res.closed).toBe(2);
    expect(writes(calls).filter((c) => c.method === "transitionState")).toHaveLength(2);
  });

  it("leaves a legacy ticket alone when the tracker cannot read its text", async () => {
    const { tracker, calls } = legacyTracker(undefined, false);
    const res = await writeBackVerification(tracker, await gate([proven("NO-RATE-LIMIT")]));
    expect(writes(calls)).toEqual([]);
    expect(res.records[0]?.reason).toContain("could not be read");
  });
});
