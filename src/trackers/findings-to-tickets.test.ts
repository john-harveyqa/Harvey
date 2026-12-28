import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import type { Finding } from "../findings.js";
import { verifyResultToFinding } from "../pentest/live-standup.js";
import { AzureDevOpsTracker } from "./azure-devops.js";
import { JiraTracker } from "./jira.js";
import { LinearTracker } from "./linear.js";
import { TrackerError } from "./http.js";
import { makePacer } from "./rate-limit.js";
import type { AttachedRef, CreatedRef, ItemInput, Tracker, UpdateStoryPatch } from "./types.js";
import { fileFindings, filingEligibility, findingMarker, findingToTicket, planTickets, ticketLabels, ticketSummaryLine } from "./findings-to-tickets.js";

function finding(over: Partial<Finding> = {}): Finding {
  return {
    id: "F-01", title: "Missing RLS on orders", severity: "Critical", confidence: "Confirmed",
    category: "Multi-tenant isolation", taxonomy: "auth_rls_missing", location: "supabase/migrations/003.sql:42",
    status: "open", evidence: "orders table has no RLS policy", impact: "cross-tenant read",
    fix: "enable RLS and add a tenant policy", value: 5, ease: 4, safety: 5,
    ...over,
  };
}

// A Tracker double that records every call and lets a test pre-seed findByMarker hits.
function fakeTracker(existingMarkers: Record<string, CreatedRef> = {}, bodies?: Record<string, string>) {
  const calls: { op: string; arg?: unknown; epicId?: string }[] = [];
  let n = 0;
  const tracker: Tracker = {
    async createEpic(input: ItemInput): Promise<CreatedRef> {
      calls.push({ op: "createEpic", arg: input });
      return { id: `E-${++n}`, url: `https://tracker/${n}` };
    },
    async createStory(input: ItemInput, epicId: string): Promise<CreatedRef> {
      calls.push({ op: "createStory", arg: input, epicId });
      return { id: `S-${++n}`, url: `https://tracker/${n}` };
    },
    async setLabels(id: string, labels: string[]): Promise<void> {
      calls.push({ op: "setLabels", arg: { id, labels } });
    },
    async setEstimate(): Promise<void> {},
    async attachBrief(): Promise<AttachedRef> {
      return { url: "x" };
    },
    async findByMarker(marker: string): Promise<CreatedRef | null> {
      calls.push({ op: "findByMarker", arg: marker });
      return existingMarkers[marker] ?? null;
    },
    async updateStory(id: string, patch: UpdateStoryPatch): Promise<void> {
      calls.push({ op: "updateStory", arg: { id, patch } });
    },
  };
  if (bodies) tracker.readBody = async (id: string) => bodies[id];
  return { tracker, calls };
}

describe("findingToTicket mapping", () => {
  it("maps a finding to a stable title/body/labels shape", () => {
    const t = findingToTicket(finding());
    expect(t.title).toBe("[Critical] Missing RLS on orders");
    expect(t.labels).toEqual(["harvey", "harvey:severity:critical", "harvey:confidence:confirmed"]);
    // Body leads with severity/confidence framing (the coverage-honesty guardrail) and carries the
    // location, fix, and the dedup marker.
    expect(t.body).toContain("**Severity:** Critical · **Confidence:** Confirmed");
    expect(t.body).toContain("**Location:** `supabase/migrations/003.sql:42`");
    expect(t.body).toContain("enable RLS and add a tenant policy");
    expect(t.body).toContain(t.marker);
  });

  it("#825: embeds a verified suggested diff under the Fix prose on a paid run", () => {
    const f = finding({ suggestedFix: { diff: "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-old\n+new", verified: true, verification: "applies cleanly" } });
    const t = findingToTicket(f, { paid: true });
    expect(t.body).toContain("**Fix:** enable RLS and add a tenant policy");
    expect(t.body).toContain("```diff");
    expect(t.body).toContain("+new");
    expect(t.body).toContain("_Mechanically verified: applies cleanly_");
  });

  it("#825: never embeds a diff on the free tier, nor an UNVERIFIED diff on a paid run", () => {
    const verified = { diff: "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-old\n+new", verified: true };
    expect(findingToTicket(finding({ suggestedFix: verified }), { paid: false }).body).not.toContain("```diff");
    const unverified = { diff: "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-old\n+new", verified: false };
    expect(findingToTicket(finding({ suggestedFix: unverified }), { paid: true }).body).not.toContain("```diff");
  });

  it("adds a needs-triage label when confidence is not Confirmed", () => {
    expect(ticketLabels(finding({ confidence: "Review" }))).toContain("harvey:needs-triage");
    expect(ticketLabels(finding({ confidence: "Confirmed" }))).not.toContain("harvey:needs-triage");
  });

  it("derives the same marker for the same finding across runs regardless of line number", () => {
    // #457 identity ignores line/column churn, so a moved finding dedups to the same ticket.
    const a = findingMarker(finding({ location: "supabase/migrations/003.sql:42" }));
    const b = findingMarker(finding({ location: "supabase/migrations/003.sql:99" }));
    expect(a).toBe(b);
  });

  it("deduplicates root, separator, dot, and symlink aliases without conflating case-sensitive files", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-tracker-identity-"));
    try {
      mkdirSync(join(root, "src"), { recursive: true });
      writeFileSync(join(root, "src", "a.ts"), "export {}\n");
      symlinkSync("src/a.ts", join(root, "alias.ts"));
      const options = { root, caseSensitive: true };
      const equivalent = [
        "src/a.ts:7", "./src//a.ts:19",
        join(root, "src", "a.ts") + ":88", "alias.ts:3",
      ];
      expect(new Set(equivalent.map((location) => findingMarker(finding({ location }), "harvey", options))).size).toBe(1);
      // GitLab #1471: a backslash is part of a file name here, so this is another file's marker and gets its own ticket.
      expect(findingMarker(finding({ location: "src\\a.ts:7" }), "harvey", options)).not.toBe(findingMarker(finding({ location: "src/a.ts:7" }), "harvey", options));
      expect(findingMarker(finding({ location: "src\\a.ts:7" }), "harvey", { root: "C:\\repo" })).toBe(findingMarker(finding({ location: "src/a.ts:7" }), "harvey", { root: "C:\\repo" }));
      expect(findingMarker(finding({ location: "src/Foo.ts" }), "harvey", options)).not.toBe(
        findingMarker(finding({ location: "src/foo.ts" }), "harvey", options),
      );
      expect(findingMarker(finding({ location: "src/Foo.ts" }), "harvey", { ...options, caseSensitive: false })).toBe(
        findingMarker(finding({ location: "src/foo.ts" }), "harvey", { ...options, caseSensitive: false }),
      );
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("scopes the marker by engagement so two clients don't collide", () => {
    expect(findingMarker(finding(), "acme")).not.toBe(findingMarker(finding(), "globex"));
  });
});

describe("planTickets (dry-run / preview)", () => {
  it("is pure — computing a preview touches no tracker (no API calls possible)", () => {
    // The function takes no Tracker; a preview provably cannot write. This is the dry-run guarantee.
    const plan = planTickets([finding(), finding({ id: "F-02", category: "Performance" })], { paid: true });
    expect(plan.tickets).toHaveLength(2);
    expect(plan.epics.map((e) => e.category).sort()).toEqual(["Multi-tenant isolation", "Performance"]);
  });

  it("flat grouping yields no epics", () => {
    const plan = planTickets([finding()], { grouping: "flat", paid: true });
    expect(plan.epics).toEqual([]);
    expect(plan.grouping).toBe("flat");
  });
});

describe("#824 paid-tier / content gate", () => {
  it("files nothing on a free-tier engagement, disclosing each held-back finding with a reason", () => {
    const plan = planTickets([finding(), finding({ id: "F-02" })], { paid: false });
    expect(plan.tickets).toHaveLength(0);
    expect(plan.epics).toHaveLength(0);
    expect(plan.excluded).toHaveLength(2);
    expect(plan.excluded[0]?.reason).toContain("paid-tier add-on");
  });

  it("on a paid run, drops Info-severity and Review-confidence indicators but keeps actionable findings", () => {
    const { fileable, excluded } = filingEligibility(
      [
        finding({ id: "keep", severity: "Critical", confidence: "Confirmed" }),
        finding({ id: "info", severity: "Info", confidence: "Confirmed" }),
        finding({ id: "watch", severity: "Watch", confidence: "Confirmed" }),
        finding({ id: "review", severity: "High", confidence: "Review" }),
        finding({ id: "na", severity: "High", confidence: "N/A" }),
      ],
      true,
    );
    expect(fileable.map((f) => f.id)).toEqual(["keep"]);
    expect(excluded.map((e) => e.finding.id)).toEqual(["info", "watch", "review", "na"]);
    expect(excluded.every((e) => e.reason.includes("filing threshold"))).toBe(true);
  });

  it("an all-Info/Review free-tier findings set yields zero tickets", () => {
    const noisy = [finding({ severity: "Info", confidence: "Review" }), finding({ id: "F-02", severity: "Watch", confidence: "Review" })];
    const plan = planTickets(noisy, { paid: false });
    expect(plan.tickets).toHaveLength(0);
    expect(plan.excluded).toHaveLength(2);
  });

  // GitLab #1464. The literal below is the marker pre-#1411 code stamped on a ticket for the legacy
  // `M2 \u2014 App-route / seam probe` rows of reports/vuln-seam-app/M2.pass.json, engagement "eng"
  // (sha1 of "eng::m2 \u2014 app-route / seam probe::http:/127.0.0.1/api/coupon/redeem"). It is FROZEN:
  // a marker recomputed by current code would hide exactly the drift this guards.
  describe("tickets filed before the per-class M2 taxonomy (#1464)", () => {
    const FROZEN_LEGACY_MARKER = "<!-- harvey-finding:ac2e6459a8e2 -->";
    const url = "http://127.0.0.1:3000/api/coupon/redeem";
    const proven = (findingId: string, at = url) => verifyResultToFinding({
      findingId, verdict: "proven", severity: "High", evidence: "i",
      repro: { request: { method: "POST", url: at, headers: {} }, expected: "t", actual: "a" },
    });
    // What the pre-rename ticket body said about its class (see the `fix` text in M2.pass.json), plus the client's own edit.
    const legacyBody = (cls: string) => `**Severity:** High\n\n**Location:** \`${url}\`\n\n**Fix:** Remediate the ${cls} weakness; the attached repro is the exact request that succeeded.\n\n---\ntaxonomy: M2 \u2014 App-route / seam probe\n\nCLIENT EDIT: owner is Dana\n${FROZEN_LEGACY_MARKER}`;
    const legacyRef = { id: "LEGACY-1", url: "https://tracker/legacy" };
    const opts = { grouping: "flat" as const, paid: true, engagement: "eng" };
    const writes = (calls: { op: string }[]) => calls.filter((c) => ["createStory", "createEpic", "setLabels"].includes(c.op));

    it("default mode only appends a labelled note: no body or label rewrite, nothing created", async () => {
      const { tracker, calls } = fakeTracker({ [FROZEN_LEGACY_MARKER]: legacyRef }, { "LEGACY-1": legacyBody("NO-RATE-LIMIT") });
      const row = proven("NO-RATE-LIMIT");
      const res = await fileFindings(tracker, [row], opts);
      expect(res.created).toHaveLength(0);
      expect(res.failed).toHaveLength(0);
      expect(writes(calls)).toHaveLength(0);
      expect(res.legacyMatched).toMatchObject([{ legacyMarker: FROZEN_LEGACY_MARKER, action: "appended" }]);
      const updates = calls.filter((c) => c.op === "updateStory");
      expect(updates).toHaveLength(1);
      const patch = (updates[0]!.arg as { patch: Record<string, unknown> }).patch;
      expect(Object.keys(patch)).toEqual(["appendBody"]);
      expect(patch.appendBody).toContain("Re-audit note: NO-RATE-LIMIT");
      expect(patch.appendBody).toContain(findingMarker(row, "eng"));
    });

    it("a body naming both classes is claimed by both rows: one append, each class named", async () => {
      const both = `${legacyBody("NO-RATE-LIMIT")}\nRemediate the MISSING-AUTH-SWEEP weakness`;
      const { tracker, calls } = fakeTracker({ [FROZEN_LEGACY_MARKER]: legacyRef }, { "LEGACY-1": both });
      const rows = [proven("NO-RATE-LIMIT"), proven("MISSING-AUTH-SWEEP")];
      const res = await fileFindings(tracker, rows, opts);
      expect(res.created).toHaveLength(0);
      const updates = calls.filter((c) => c.op === "updateStory");
      expect(updates).toHaveLength(1);
      const text = (updates[0]!.arg as { patch: { appendBody: string } }).patch.appendBody;
      expect(text).toContain("Re-audit note: NO-RATE-LIMIT");
      expect(text).toContain("Re-audit note: MISSING-AUTH-SWEEP");
      for (const r of rows) expect(text).toContain(findingMarker(r, "eng"));
    });

    it("a tracker without readBody never claims a legacy ticket: the row files its own and nothing is appended", async () => {
      const { tracker, calls } = fakeTracker({ [FROZEN_LEGACY_MARKER]: legacyRef }); // takeover case, class never checked
      const res = await fileFindings(tracker, [proven("MISSING-AUTH-SWEEP")], opts);
      expect(res.created).toHaveLength(1);
      expect(res.legacyMatched).toHaveLength(0);
      expect(calls.filter((c) => c.op === "updateStory")).toHaveLength(0);
    });

    describe.each(["jira", "azure", "linear"] as const)("through the real %s readBody", (name) => {
      const withRealRead = (description: string) => {
        const fetchImpl: typeof fetch = async () => {
          if (name === "linear") return Response.json({ data: { issue: { description } } });
          if (name === "jira") return Response.json({ fields: { description: { type: "doc", version: 1, content: description.split("\n").map((line) => ({ type: "paragraph", content: [{ type: "text", text: line }] })) } } });
          return Response.json({ fields: { "System.Description": description } });
        };
        const real = name === "linear" ? new LinearTracker({ apiKey: "fixture-token", teamId: "T", fetchImpl })
          : name === "jira" ? new JiraTracker({ baseUrl: "https://fixture.test", email: "fixture@example.test", apiToken: "fixture-token", projectKey: "P", fetchImpl })
            : new AzureDevOpsTracker({ orgUrl: "https://dev.azure.com/fixture", project: "P", pat: "fixture-token", fetchImpl });
        const { tracker, calls } = fakeTracker({ [FROZEN_LEGACY_MARKER]: legacyRef });
        tracker.readBody = (id) => real.readBody!(id);
        return { tracker, calls };
      };

      it("the unnamed class files its own ticket; the named class is matched", async () => {
        const first = withRealRead(legacyBody("NO-RATE-LIMIT"));
        const other = await fileFindings(first.tracker, [proven("MISSING-AUTH-SWEEP")], opts);
        expect(other.created).toHaveLength(1);
        expect(first.calls.filter((c) => c.op === "updateStory")).toHaveLength(0);
        const second = withRealRead(legacyBody("NO-RATE-LIMIT"));
        const same = await fileFindings(second.tracker, [proven("NO-RATE-LIMIT")], opts);
        expect(same.created).toHaveLength(0);
        expect(same.legacyMatched).toHaveLength(1);
      });
    });

    // GitLab #1759, measured by the fourth verifier of MR !158. Each of these three guards was green
    // under its mutation: `body === undefined || mentionsClass(...)`, a Jira flatten joined with "" and
    // a fetch fixture that ignored URL and method.
    it("a legacy ticket whose body reads back undefined files its own ticket and appends nothing", async () => {
      const { tracker, calls } = fakeTracker({ [FROZEN_LEGACY_MARKER]: legacyRef });
      tracker.readBody = async () => undefined;
      const res = await fileFindings(tracker, [proven("NO-RATE-LIMIT")], opts);
      expect(res.created).toHaveLength(1);
      expect(res.legacyMatched).toHaveLength(0);
      expect(calls.filter((c) => c.op === "updateStory")).toHaveLength(0);
    });

    describe.each(["jira", "azure", "linear"] as const)("an empty %s description", (name) => {
      it("reads back undefined through the real adapter, so the row files its own ticket", async () => {
        const fetchImpl: typeof fetch = async () => {
          if (name === "linear") return Response.json({ data: { issue: null } });
          if (name === "jira") return Response.json({ fields: { description: null } });
          return Response.json({ fields: {} });
        };
        const real = name === "linear" ? new LinearTracker({ apiKey: "fixture-token", teamId: "T", fetchImpl })
          : name === "jira" ? new JiraTracker({ baseUrl: "https://fixture.test", email: "fixture@example.test", apiToken: "fixture-token", projectKey: "P", fetchImpl })
            : new AzureDevOpsTracker({ orgUrl: "https://dev.azure.com/fixture", project: "P", pat: "fixture-token", fetchImpl });
        expect(await real.readBody!("LEGACY-1")).toBeUndefined();
        const { tracker, calls } = fakeTracker({ [FROZEN_LEGACY_MARKER]: legacyRef });
        tracker.readBody = (id) => real.readBody!(id);
        const res = await fileFindings(tracker, [proven("NO-RATE-LIMIT")], opts);
        expect(res.created).toHaveLength(1);
        expect(res.legacyMatched).toHaveLength(0);
        expect(calls.filter((c) => c.op === "updateStory")).toHaveLength(0);
      });
    });

    it("a Jira description whose two classes sit in adjacent blocks with no whitespace between them matches both", async () => {
      const paragraph = (text: string) => ({ type: "paragraph", content: [{ type: "text", text }] });
      const fetchImpl: typeof fetch = async () => Response.json({ fields: { description: { type: "doc", version: 1, content: [paragraph("NO-RATE-LIMIT"), paragraph("MISSING-AUTH-SWEEP")] } } });
      const real = new JiraTracker({ baseUrl: "https://fixture.test", email: "fixture@example.test", apiToken: "fixture-token", projectKey: "P", fetchImpl });
      const { tracker, calls } = fakeTracker({ [FROZEN_LEGACY_MARKER]: legacyRef });
      tracker.readBody = (id) => real.readBody!(id);
      const res = await fileFindings(tracker, [proven("NO-RATE-LIMIT"), proven("MISSING-AUTH-SWEEP")], opts);
      expect(res.created).toHaveLength(0);
      expect(res.legacyMatched).toHaveLength(2);
      expect(calls.filter((c) => c.op === "updateStory")).toHaveLength(1);
    });

    describe.each(["jira", "azure", "linear"] as const)("the %s readBody request", (name) => {
      it("has the URL, method and query of the read appendBody makes before it writes", async () => {
        const requests: { url: string; method: string; body: string }[] = [];
        const fetchImpl: typeof fetch = async (input, init) => {
          const body = typeof init?.body === "string" ? init.body : "";
          requests.push({ url: String(input), method: init?.method ?? "GET", body: name === "linear" ? (JSON.parse(body) as { query: string }).query : "" });
          if (name === "linear") return Response.json({ data: { issue: { description: "existing" }, issueUpdate: { success: true } } });
          if (name === "jira") return Response.json({ fields: { description: { type: "doc", version: 1, content: [{ type: "paragraph", content: [{ type: "text", text: "existing" }] }] } } });
          return Response.json({ fields: { "System.Description": "existing" } });
        };
        const real = name === "linear" ? new LinearTracker({ apiKey: "fixture-token", teamId: "T", fetchImpl })
          : name === "jira" ? new JiraTracker({ baseUrl: "https://fixture.test", email: "fixture@example.test", apiToken: "fixture-token", projectKey: "P", fetchImpl })
            : new AzureDevOpsTracker({ orgUrl: "https://dev.azure.com/fixture", project: "P", pat: "fixture-token", fetchImpl });
        await real.readBody!("LEGACY-1");
        expect(requests).toHaveLength(1);
        await real.updateStory("LEGACY-1", { appendBody: "appended note" });
        expect(requests.length).toBeGreaterThan(1);
        expect(requests[1]).toEqual(requests[0]);
      });
    });

    it("a class the legacy ticket's own body does not name files its own ticket and leaves that ticket untouched", async () => {
      const { tracker, calls } = fakeTracker({ [FROZEN_LEGACY_MARKER]: legacyRef }, { "LEGACY-1": legacyBody("NO-RATE-LIMIT") });
      const res = await fileFindings(tracker, [proven("MISSING-AUTH-SWEEP")], opts);
      expect(res.created).toHaveLength(1);
      expect(res.legacyMatched).toHaveLength(0);
      expect(calls.filter((c) => c.op === "updateStory")).toHaveLength(0);
    });

    it("never takes a class token out of a longer one", async () => {
      const { tracker } = fakeTracker({ [FROZEN_LEGACY_MARKER]: legacyRef }, { "LEGACY-1": legacyBody("NO-RATE-LIMIT") });
      const res = await fileFindings(tracker, [proven("RATE-LIMIT")], opts);
      expect(res.created).toHaveLength(1);
    });

    it("a producer that never carried the shared label (M2-APP-XTENANT-BOLA) is not folded into it", async () => {
      const bola = finding({ id: "M2-APP-XTENANT-BOLA", taxonomy: "M2 \u2014 App-route / cross-tenant (BOLA)", location: url, category: "Dynamic pen-test (M2)" });
      const { tracker, calls } = fakeTracker({ [FROZEN_LEGACY_MARKER]: legacyRef }, { "LEGACY-1": legacyBody("XTENANT-BOLA") }); // the body even names the class: only the label history excludes it
      const res = await fileFindings(tracker, [bola], opts);
      expect(res.created).toHaveLength(1);
      expect(calls.filter((c) => c.op === "updateStory")).toHaveLength(0);
    });

    it("--update rewrites the legacy ticket like any other already-filed ticket", async () => {
      const { tracker, calls } = fakeTracker({ [FROZEN_LEGACY_MARKER]: legacyRef }, { "LEGACY-1": legacyBody("NO-RATE-LIMIT") });
      const res = await fileFindings(tracker, [proven("NO-RATE-LIMIT")], { ...opts, update: true });
      expect(res.created).toHaveLength(0);
      expect(res.legacyMatched).toMatchObject([{ action: "updated" }]);
      const patch = (calls.find((c) => c.op === "updateStory")!.arg as { patch: Record<string, unknown> }).patch;
      expect(patch).toHaveProperty("body");
      expect(patch).toHaveProperty("labels");
    });

    it("the CLI summary line names the legacy matches, so an appended note is visible without --out", async () => {
      const { tracker } = fakeTracker({ [FROZEN_LEGACY_MARKER]: legacyRef }, { "LEGACY-1": `${legacyBody("NO-RATE-LIMIT")}\nRemediate the MISSING-AUTH-SWEEP weakness` });
      const res = await fileFindings(tracker, [proven("NO-RATE-LIMIT"), proven("MISSING-AUTH-SWEEP")], opts);
      expect(ticketSummaryLine(res, false)).toContain("filed 0, matched-legacy 2 (a re-audit note was appended to 1 existing ticket(s)), skipped 0 already-present");
    });

    it("does not match a ticket filed for a different location", async () => {
      const { tracker } = fakeTracker({ [FROZEN_LEGACY_MARKER]: legacyRef });
      const res = await fileFindings(tracker, [proven("NO-RATE-LIMIT", "http://127.0.0.1:3000/api/other")], opts);
      expect(res.created).toHaveLength(1);
    });
  });

  it("fileFindings on a free-tier run writes nothing and surfaces the exclusions", async () => {
    const { tracker, calls } = fakeTracker();
    const res = await fileFindings(tracker, [finding()], { grouping: "flat", paid: false });
    expect(res.created).toHaveLength(0);
    expect(res.excluded).toHaveLength(1);
    expect(calls.some((c) => c.op === "createEpic" || c.op === "createStory")).toBe(false);
  });
});

describe("fileFindings dispatch + dedup", () => {
  it("grouped mode creates one epic per category and files findings as stories under it", async () => {
    const { tracker, calls } = fakeTracker();
    const res = await fileFindings(tracker, [finding(), finding({ id: "F-02", category: "Performance" })], { grouping: "grouped", paid: true });

    expect(res.epicsCreated).toBe(2);
    expect(res.created).toHaveLength(2);
    const stories = calls.filter((c) => c.op === "createStory");
    expect(stories).toHaveLength(2);
    expect(stories.every((s) => typeof s.epicId === "string" && s.epicId.startsWith("E-"))).toBe(true);
  });

  it("skips a finding whose marker already exists — a re-audit does not duplicate", async () => {
    const f = finding();
    const marker = findingMarker(f);
    const { tracker, calls } = fakeTracker({ [marker]: { id: "S-99", url: "https://tracker/99" } });

    const res = await fileFindings(tracker, [f], { grouping: "flat", paid: true });

    expect(res.created).toHaveLength(0);
    expect(res.skipped).toEqual([{ marker, ref: { id: "S-99", url: "https://tracker/99" } }]);
    expect(calls.some((c) => c.op === "createEpic" || c.op === "createStory")).toBe(false);
  });

  it("#747 --update patches an already-filed ticket instead of skipping it", async () => {
    const f = finding();
    const marker = findingMarker(f);
    const { tracker, calls } = fakeTracker({ [marker]: { id: "S-99", url: "https://tracker/99" } });

    const res = await fileFindings(tracker, [f], { grouping: "flat", paid: true, update: true });

    expect(res.skipped).toHaveLength(0);
    expect(res.updated).toEqual([{ marker, ref: { id: "S-99", url: "https://tracker/99" } }]);
    const upd = calls.find((c) => c.op === "updateStory");
    expect((upd?.arg as { id: string }).id).toBe("S-99");
  });

  it("#747 backs off on a 429 during filing without creating a duplicate", async () => {
    const clock = { t: 0 };
    const pacer = makePacer({ baseBackoffMs: 1, now: () => clock.t, sleep: async (ms: number) => void (clock.t += ms) });
    let attempts = 0;
    const created: string[] = [];
    const tracker: Tracker = {
      async createEpic(input: ItemInput): Promise<CreatedRef> {
        attempts++;
        if (attempts === 1) throw new TrackerError("POST", "u", 429, "secondary rate limit");
        created.push(input.title);
        return { id: "E-1", url: "u" };
      },
      async createStory(): Promise<CreatedRef> {
        return { id: "S-1", url: "u" };
      },
      async setLabels(): Promise<void> {},
      async setEstimate(): Promise<void> {},
      async attachBrief(): Promise<AttachedRef> {
        return { url: "x" };
      },
      async findByMarker(): Promise<CreatedRef | null> {
        return null;
      },
      async updateStory(): Promise<void> {},
    };

    const res = await fileFindings(tracker, [finding()], { grouping: "flat", paid: true, pacer });

    expect(attempts).toBe(2); // retried the 429 once
    expect(created).toEqual(["[Critical] Missing RLS on orders"]); // created exactly once — no duplicate
    expect(res.created).toHaveLength(1);
  });

  it("flat mode files each finding as a standalone issue with its labels", async () => {
    const { tracker, calls } = fakeTracker();
    const res = await fileFindings(tracker, [finding()], { grouping: "flat", paid: true });

    expect(res.epicsCreated).toBe(0);
    expect(res.created).toHaveLength(1);
    expect(calls.filter((c) => c.op === "createEpic")).toHaveLength(1);
    const labelCall = calls.find((c) => c.op === "setLabels");
    expect((labelCall?.arg as { labels: string[] }).labels).toContain("harvey:severity:critical");
  });
});
