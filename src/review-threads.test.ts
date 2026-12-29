import { chmodSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { classifyThread, collectRows, countAnswers, createGlabApi, findingIdOf, formatCounts, parseVerdict, planPosts, postFindings, resolveFinding, threadBody, type Discussion, type GlabApi } from "./review-threads.js";

const defectVerdict = {
  mr: 1920, pass: "defect", verdict: "block",
  findings: [
    { id: "1920-R1-1", class: "caller relies on old :id behaviour", severity: "important", why: "breaks the :id route", instances: [{ file: "src/x.ts", line: 42, introduced: true }], fix: "update caller", confirmation: "ran it" },
    { id: "1920-R1-2", class: "old defect", severity: "pre-existing", why: "was there", instances: [] },
  ],
};
const securityVerdict = { mr: 1920, pass: "security", findings: [{ id: "1920-S1-1", class: "token in argv", severity: "important", why: "leaks", instances: [] }] };
const verifierVerdict = { mr: 7, issues: [], blocking_concerns: ["criterion 2 evidence names a file that does not exist", { text: "object-shaped concern" }], non_blocking_notes: ["nit"] };

describe("parseVerdict", () => {
  it("reads defect findings by their stable id and drops pre-existing ones", () => {
    const f = parseVerdict(defectVerdict);
    expect(f.map((x) => x.id)).toEqual(["1920-R1-1"]);
    expect(f[0]!.body).toContain("src/x.ts:42");
  });
  it("reads security ids and acceptance-verifier concerns, giving the latter a content-hash id", () => {
    expect(parseVerdict(securityVerdict)[0]!.id).toBe("1920-S1-1");
    const v = parseVerdict(verifierVerdict);
    expect(v).toHaveLength(2);
    expect(v[0]!.id).toMatch(/^7-V-[0-9a-f]{8}$/);
    expect(parseVerdict(verifierVerdict).map((x) => x.id)).toEqual(v.map((x) => x.id));
    expect(v[0]!.id).not.toBe(v[1]!.id);
  });
  it("posts one thread per partial or unmet criterion even when blocking_concerns is empty (GitLab #1936)", () => {
    const verdict = (evidence: string) => ({ mr: 247, issues: [{ number: 1923, criteria: [{ index: 1, verdict: "met", evidence: "ok" }, { index: 2, verdict: "unmet", evidence }, { index: 3, verdict: "partial", evidence: "half" }] }], blocking_concerns: [] });
    const f = parseVerdict(verdict("no test"));
    expect(f.map((x) => x.title)).toEqual(["Criterion #1923.2 is unmet", "Criterion #1923.3 is partial"]);
    expect(f[0]!.id).toMatch(/^247-C-[0-9a-f]{8}$/);
    expect(f[0]!.body).toContain("no test");
    expect(parseVerdict(verdict("reworded evidence")).map((x) => x.id)).toEqual(f.map((x) => x.id));
  });
  it("does not duplicate a criterion that a blocking concern restates", () => {
    const issues = [{ number: 1923, criteria: [{ index: 2, verdict: "unmet", evidence: "e" }] }];
    expect(parseVerdict({ mr: 5, issues, blocking_concerns: ["#1923.2 has no failing test"] })).toHaveLength(1);
    expect(parseVerdict({ mr: 5, issues, blocking_concerns: ["#1923.3: another matter"] })).toHaveLength(2);
    const two = [...issues, { number: 1924, criteria: [{ index: 2, verdict: "unmet", evidence: "e" }] }];
    expect(parseVerdict({ mr: 5, issues: two, blocking_concerns: ["#1923.2 has no failing test"] })).toHaveLength(2);
  });
  // GitLab #1952: only the `#<issue>.<index>` form restates a criterion. The old single-issue fallback read
  // "criterion 1" in a concern about #77 as this issue's criterion 1, and #9.1 was never posted as its own thread.
  it("posts a criterion's own thread when a concern names another issue's criterion, or only says 'criterion N' (#1952)", () => {
    const issues = [{ number: 9, criteria: [{ index: 1, verdict: "unmet", evidence: "e" }] }];
    const probe = parseVerdict({ mr: 5, issues, blocking_concerns: ["MR body claims criterion 1 of #77 was measured; it was not"] });
    expect(probe.map((f) => f.source)).toEqual(["acceptance-verifier", "acceptance-verifier"]);
    expect(probe.map((f) => f.title)).toEqual(["MR body claims criterion 1 of #77 was measured; it was not", "Criterion #9.1 is unmet"]);
    expect(parseVerdict({ mr: 5, issues, blocking_concerns: ["criterion 1: no failing test"] })).toHaveLength(2);
    expect(parseVerdict({ mr: 5, issues, blocking_concerns: ["#9.1 has no failing test"] })).toHaveLength(1);
  });
  it("lets no verdict field act as a pattern: an index or issue number with a regex metacharacter neither throws nor over-matches (#1952)", () => {
    const crit = (index: unknown) => ({ index, verdict: "unmet", evidence: "e" });
    for (const index of ["(", "[", "1.", ".*", "\\", "a|b"]) {
      expect(() => parseVerdict({ mr: 5, issues: [{ number: 9, criteria: [crit(index)] }], blocking_concerns: ["an unrelated concern"] }), String(index)).not.toThrow();
    }
    // `1.` as a pattern would match "#9.12": it is text, so only the literal `#9.1.` restates it.
    expect(parseVerdict({ mr: 5, issues: [{ number: 9, criteria: [crit("1.")] }], blocking_concerns: ["#9.12 is unrelated"] })).toHaveLength(2);
    expect(parseVerdict({ mr: 5, issues: [{ number: 9, criteria: [crit("1.")] }], blocking_concerns: ["#9.1. restated"] })).toHaveLength(1);
    expect(parseVerdict({ mr: 5, issues: [{ number: "9.*", criteria: [crit(1)] }], blocking_concerns: ["#9.1 is a different issue's criterion"] })).toHaveLength(2);
  });
  it("matches a restating #issue.index as a whole token: #1923.12 does not restate criterion 1, #11923.2 does not restate #1923.2 (251-R1-1)", () => {
    const crit = (index: number) => ({ index, verdict: "unmet", evidence: "e" });
    const twelve = parseVerdict({ mr: 5, issues: [{ number: 1923, criteria: [crit(1), crit(12)] }], blocking_concerns: ["#1923.12 has no failing test"] });
    expect(twelve).toHaveLength(2);
    expect(twelve.map((f) => f.title)).toContain("Criterion #1923.1 is unmet");
    expect(parseVerdict({ mr: 5, issues: [{ number: 1923, criteria: [crit(2)] }], blocking_concerns: ["#11923.2 has no failing test"] })).toHaveLength(2);
  });
  it("refuses a finding with no stable id rather than posting an unkeyed thread", () => {
    expect(() => parseVerdict({ mr: 1, findings: [{ class: "x", why: "y", severity: "important" }] })).toThrow(/stable id/);
  });
});

const fakeApi = (existing: Discussion[]): { api: GlabApi; sent: { method: string; path: string; body: unknown }[] } => {
  const sent: { method: string; path: string; body: unknown }[] = [];
  return {
    sent,
    api: {
      get: () => existing.map((d) => ({ id: d.id, notes: d.notes.map((n) => ({ ...n, resolvable: true, resolved: false })) })),
      send: (method, path, body) => { sent.push({ method, path, body }); return {}; },
    },
  };
};

describe("posting", () => {
  it("posts one marker-carrying thread per finding and never posts the same id twice", () => {
    const findings = parseVerdict(defectVerdict);
    const first = fakeApi([]);
    expect(postFindings(first.api, 1920, findings, false).posted).toEqual(["1920-R1-1"]);
    const body = (first.sent[0]!.body as { body: string }).body;
    expect(body).toContain("<!-- harvey-review-finding: 1920-R1-1 -->");
    expect(body).toContain(":id"); // prose is carried verbatim
    const again = fakeApi([{ id: "abc", notes: [{ body }] }]);
    const r = postFindings(again.api, 1920, findings, false);
    expect(r).toEqual({ posted: [], skipped: ["1920-R1-1"] });
    expect(again.sent).toHaveLength(0);
  });
  it("a dry run posts nothing", () => {
    const f = fakeApi([]);
    expect(postFindings(f.api, 1920, parseVerdict(defectVerdict), true).posted).toEqual(["1920-R1-1"]);
    expect(f.sent).toHaveLength(0);
  });
  it("planPosts keys on the hidden marker only", () => {
    const fnd = parseVerdict(securityVerdict);
    expect(planPosts(fnd, [{ id: "d", notes: [{ body: "1920-S1-1 mentioned in prose" }] }]).post).toHaveLength(1);
    expect(findingIdOf({ id: "d", notes: [{ body: threadBody(fnd[0]!) }] })).toBe("1920-S1-1");
  });
});

describe("resolveFinding", () => {
  it("replies with the Resolution line, then resolves that discussion", () => {
    const f = parseVerdict(securityVerdict)[0]!;
    const { api, sent } = fakeApi([{ id: "abc123", notes: [{ body: threadBody(f) }] }]);
    resolveFinding(api, 1920, f.id, "wrong", "argv holds a path only");
    expect(sent.map((s) => `${s.method} ${s.path}`)).toEqual(["POST projects/:id/merge_requests/1920/discussions/abc123/notes", "PUT projects/:id/merge_requests/1920/discussions/abc123?resolved=true"]);
    expect((sent[0]!.body as { body: string }).body).toBe("Resolution: wrong argv holds a path only");
    expect(() => resolveFinding(api, 1920, "1920-R9-9", "fixed", "")).toThrow(/no thread/);
  });
});

// GitLab #3912: a run killed at the write deadline may have landed, and the way out is to run it again.
describe("resolveFinding run again", () => {
  const f = parseVerdict(securityVerdict)[0]!;
  const sentBy = (...replies: Discussion["notes"]): string[] => {
    const { api, sent } = fakeApi([{ id: "abc123", notes: [{ body: threadBody(f) }, ...replies] }]);
    resolveFinding(api, 1920, f.id, "wrong", "argv holds a path only");
    return sent.map((s) => s.method);
  };

  it("does not repeat a reply that is already the newest answer, and still resolves", () => {
    expect(sentBy({ body: "Resolution: wrong argv holds a path only" }, { body: "thanks" })).toEqual(["PUT"]);
  });

  it("replies when the newest answer says something else, or only a system note says it", () => {
    expect(sentBy({ body: "Resolution: wrong argv holds a path only" }, { body: "Resolution: fixed in abc" })).toEqual(["POST", "PUT"]);
    expect(sentBy({ body: "Resolution: wrong argv holds a path only", system: true })).toEqual(["POST", "PUT"]);
  });
});

describe("answers", () => {
  const head = (id: string): Discussion["notes"][number] => ({ body: `<!-- harvey-review-finding: ${id} -->`, created_at: "2026-11-10T00:00:00Z" });
  it("classifies by the last human Resolution reply, and separates resolved-without-reason from open", () => {
    expect(classifyThread({ id: "a", notes: [head("1-R1-1"), { body: "Resolution: intentional by design" }] }, true)).toBe("intentional");
    expect(classifyThread({ id: "a", notes: [head("1-R1-1"), { body: "Resolution: wrong" }, { body: "Resolution: Fixed in abc" }] }, true)).toBe("fixed");
    expect(classifyThread({ id: "a", notes: [head("1-R1-1"), { body: "Resolution: fixed", system: true }] }, true)).toBe("resolved-without-reason");
    expect(classifyThread({ id: "a", notes: [head("1-R1-1"), { body: "looks fine" }] }, true)).toBe("resolved-without-reason");
    expect(classifyThread({ id: "a", notes: [head("1-R1-1")] }, false)).toBe("open");
    expect(classifyThread({ id: "a", notes: [head("1-R1-1"), { body: "Resolution: nonsense" }] }, false)).toBe("open");
  });
  it("counts only threads opened inside the date range", () => {
    const rows = [
      { mrIid: 1, id: "1-R1-1", createdAt: "2026-11-01T00:00:00Z", answer: "fixed" as const },
      { mrIid: 1, id: "1-R1-2", createdAt: "2026-11-10T00:00:00Z", answer: "wrong" as const },
      { mrIid: 2, id: "2-R1-1", createdAt: "2026-11-12T00:00:00Z", answer: "open" as const },
      { mrIid: 2, id: "2-R1-2", createdAt: "2026-12-01T00:00:00Z", answer: "fixed" as const },
    ];
    const c = countAnswers(rows, new Date("2026-11-05T00:00:00Z"), new Date("2026-11-30T00:00:00Z"));
    expect(c.total).toBe(2);
    expect(c.byAnswer).toMatchObject({ wrong: 1, open: 1, fixed: 0 });
    expect(formatCounts(c, new Date("2026-11-05T00:00:00Z"), new Date("2026-11-30T00:00:00Z")).join("\n")).toContain("noise (wrong + not-material) of answered: 1/1");
  });
  it("collectRows ignores discussions that are not review findings", () => {
    const api: GlabApi = { get: () => [{ id: "x", notes: [{ body: "ordinary comment" }] }, { id: "y", notes: [{ body: "<!-- harvey-review-finding: 3-R1-1 -->", created_at: "2026-11-02T00:00:00Z", resolvable: true, resolved: true }, { body: "Resolution: not-material", resolvable: true, resolved: true }] }], send: () => null };
    expect(collectRows(api, [3])).toEqual([{ mrIid: 3, id: "3-R1-1", createdAt: "2026-11-02T00:00:00Z", answer: "not-material" }]);
  });
});

describe("recorded GitLab discussions (!245 throwaway round trip, 2026-11-16)", () => {
  const load = (name: string): unknown => JSON.parse(readFileSync(new URL(`./__fixtures__/review-threads/${name}`, import.meta.url), "utf8"));
  const apiOf = (name: string): GlabApi => ({ get: () => load(name), send: () => null });
  it("reads a posted thread as open, and the same thread after a Resolution reply and resolve as answered", () => {
    expect(collectRows(apiOf("discussions-open.json"), [245]).map((r) => r.answer)).toEqual(["open"]);
    expect(collectRows(apiOf("discussions-answered.json"), [245])).toEqual([{ mrIid: 245, id: "245-R1-1", createdAt: "2026-11-16T17:23:52.426Z", answer: "not-material" }]);
  });
  it("does not re-post a finding whose posted thread is in the recorded response", () => {
    const f = parseVerdict({ mr: 245, findings: [{ id: "245-R1-1", class: "c", severity: "important", why: "w" }] });
    expect(postFindings(apiOf("discussions-open.json"), 245, f, false)).toEqual({ posted: [], skipped: ["245-R1-1"] });
  });
});

describe("createGlabApi placeholder safety", () => {
  it("passes the body through a JSON --input file, never a -f/-F field that glab would expand", () => {
    const dir = mkdtempSync(join(tmpdir(), "fake-glab-"));
    const bin = join(dir, "glab");
    const log = join(dir, "log.json");
    // The fake records its argv and the contents of the --input file at call time (the real adapter deletes it after).
    writeFileSync(bin, `#!/bin/sh\nf=""\nprev=""\nfor a in "$@"; do if [ "$prev" = "--input" ]; then f="$a"; fi; prev="$a"; done\nnode -e 'const fs=require("fs");fs.writeFileSync(process.argv[1],JSON.stringify({argv:process.argv.slice(3),input:process.argv[2]?fs.readFileSync(process.argv[2],"utf8"):null}))' "${log}" "$f" "$@"\necho '{}'\n`);
    chmodSync(bin, 0o755);
    createGlabApi(bin).send("POST", "projects/:id/merge_requests/9/discussions", { body: "the :id route and :repo" });
    const rec = JSON.parse(readFileSync(log, "utf8")) as { argv: string[]; input: string };
    expect(JSON.parse(rec.input)).toEqual({ body: "the :id route and :repo" });
    expect(rec.argv).not.toContain("-f");
    expect(rec.argv).not.toContain("-F");
    expect(rec.argv).not.toContain("--field");
    expect(rec.argv).not.toContain("--raw-field");
    expect(rec.argv.join(" ")).not.toContain("the :id route");
  });
  it("waits out an HTTP 429 on a read and answers with the next response (GitLab #3507)", () => {
    const dir = mkdtempSync(join(tmpdir(), "fake-glab-"));
    const bin = join(dir, "glab");
    const mark = join(dir, "answered");
    writeFileSync(bin, `#!/bin/sh\nif [ ! -e "${mark}" ]; then touch "${mark}"; echo "glab: HTTP 429" >&2; exit 1; fi\necho '[]'\n`);
    chmodSync(bin, 0o755);
    expect(createGlabApi(bin).get("projects/:id/merge_requests/9/discussions")).toEqual([]);
  });
  it("refuses a path outside the discussions and merge-request listing endpoints", () => {
    expect(() => createGlabApi("true").get("projects/:id/issues/1")).toThrow(/refusing/);
    expect(() => createGlabApi("true").send("POST", "projects/:id/merge_requests/1/merge", {})).toThrow(/refusing/);
  });
});
