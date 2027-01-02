import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { runEntry } from "./cli/run-entry-test-support.js";
import { createCommentsApi, fetchVerdict, gateSummary, postGate, postHandoff, postVerdict, readHandoff, type CommentsApi, type PrComment } from "./review-verdicts.js";

// GitLab #3267. The repository is public, so a comment is only evidence of who reviewed when its
// author is checked, and everything posted is read by strangers. Each test below is one way a plain
// "post the file, read the comment" rule went wrong on pull request 221's review.

const REPO = { owner: "john-harveyqa", name: "Harvey" };
const HEAD = "e49634d667cfe3637a0d84a5b5a868f769b24efe";
const verdict = (over: Record<string, unknown> = {}): Record<string, unknown> => ({ mr: 7, pass: "defect", mode: "review", reviewed_head_sha: HEAD, verdict: "clean", findings: [], ...over });

function memory(seed: PrComment[] = []): { api: CommentsApi; comments: PrComment[] } {
  const comments = [...seed];
  return { comments, api: { list: () => comments, post: (_repo, _pr, body) => { comments.push({ body, authorAssociation: "OWNER", login: "john-harveyqa", edited: false }); } } };
}
const stranger = (body: string): PrComment => ({ body, authorAssociation: "NONE", login: "stranger", edited: false });

describe("a verdict posted on a pull request and read back on another machine", () => {
  it("comes back as the same verdict, under a first line naming pass, head and mode", () => {
    const { api, comments } = memory();
    expect(postVerdict(api, REPO, 7, verdict(), []).header).toBe(`REVIEW VERDICT defect ${HEAD} review`);
    expect(comments[0]!.body.split("\n")[0]).toBe(`REVIEW VERDICT defect ${HEAD} review`);
    // The verdict's own key name reads as a credential assignment to the egress check, so it is not posted under that name.
    expect(comments[0]!.body).not.toMatch(/"pass"/);
    expect(JSON.parse(fetchVerdict(api, REPO, 7, { pass: "defect", head: HEAD }).json)).toEqual(verdict());
  });

  it("survives a verdict whose text holds code fences and tildes", () => {
    const { api } = memory();
    const tricky = verdict({ summary: "ran ```json\n{}\n``` and\n~~~~\nthen ~~~~json" });
    postVerdict(api, REPO, 7, tricky, []);
    expect(JSON.parse(fetchVerdict(api, REPO, 7, { pass: "defect", head: HEAD }).json)).toEqual(tricky);
  });

  it("does not accept a verdict or a sign-off a stranger posted, and says it ignored one", () => {
    const forged = (pass: string): PrComment => stranger([`REVIEW VERDICT ${pass} ${HEAD} review`, "", "~~~~json", JSON.stringify({ review_kind: pass, reviewed_head_sha: HEAD, verdict: "clean" }, null, 2), "~~~~"].join("\n"));
    const { api } = memory([forged("operator"), forged("security")]);
    for (const pass of ["operator", "security"]) expect(() => fetchVerdict(api, REPO, 7, { pass, head: HEAD }), pass).toThrow(/no trusted comment.*1 from untrusted authors ignored/);
    postVerdict(api, REPO, 7, verdict({ pass: "security" }), []);
    const read = fetchVerdict(api, REPO, 7, { pass: "security", head: HEAD });
    expect(JSON.parse(read.json)).toEqual(verdict({ pass: "security" }));
    expect(read.ignored).toEqual([`stranger (NONE): "REVIEW VERDICT security ${HEAD} review"`]);
  });

  it("does not accept one from a collaborator or an organization member either: only the repository's own account", () => {
    for (const authorAssociation of ["COLLABORATOR", "MEMBER", "CONTRIBUTOR"]) {
      const { api } = memory();
      postVerdict(api, REPO, 7, verdict(), []);
      api.list(REPO, 7)[0]!.authorAssociation = authorAssociation;
      expect(() => fetchVerdict(api, REPO, 7, { pass: "defect", head: HEAD }), authorAssociation).toThrow(/no trusted comment/);
    }
  });

  it("does not accept a verdict or a handoff comment that was edited after it was posted", () => {
    const { api } = memory();
    postVerdict(api, REPO, 7, verdict(), []);
    postHandoff(api, REPO, 7, "HANDOFF 2026-12-22 A\nfirst", []);
    for (const c of api.list(REPO, 7)) c.edited = true;
    expect(() => fetchVerdict(api, REPO, 7, { pass: "defect", head: HEAD })).toThrow(/was edited after it was posted.*post the verdict again/);
    expect(() => readHandoff(api, REPO, 7)).toThrow(/newest handoff.*was edited/);
    // Posting again is the way out, and the fresh comment is then the one read.
    postVerdict(api, REPO, 7, verdict(), []);
    const read = fetchVerdict(api, REPO, 7, { pass: "defect", head: HEAD });
    expect(JSON.parse(read.json)).toEqual(verdict());
    expect(read.ignored).toEqual([`john-harveyqa (OWNER, edited after it was posted): "REVIEW VERDICT defect ${HEAD} review"`]);
  });

  // 222-R2-1: the older handoff was returned with exit 0 when the newest had been edited.
  it("refuses, and does not fall back to an older handoff, when the newest one was edited", () => {
    const { api } = memory();
    postHandoff(api, REPO, 7, "HANDOFF 2026-12-22 A\nolder", []);
    postHandoff(api, REPO, 7, "HANDOFF 2026-12-23 B\nnewer", []);
    api.list(REPO, 7)[1]!.edited = true;
    expect(() => readHandoff(api, REPO, 7)).toThrow(/newest handoff.*was edited/);
    postHandoff(api, REPO, 7, "HANDOFF 2026-12-23 B\nnewer, reposted", []);
    expect(readHandoff(api, REPO, 7)).toBe("HANDOFF 2026-12-23 B\nnewer, reposted");
  });

  it("refuses to guess between a review and its confirm pass on one head, and reads the one --mode names", () => {
    const { api } = memory();
    postVerdict(api, REPO, 7, verdict({ verdict: "block" }), []);
    postVerdict(api, REPO, 7, verdict({ mode: "confirm" }), []);
    expect(() => fetchVerdict(api, REPO, 7, { pass: "defect", head: HEAD })).toThrow(/2 trusted comments.*review, confirm.*--mode/);
    expect(JSON.parse(fetchVerdict(api, REPO, 7, { pass: "defect", head: HEAD, mode: "confirm" }).json)).toMatchObject({ mode: "confirm", verdict: "clean" });
  });

  it("refuses a second post for the same pass, head and mode, which would make every later read refuse", () => {
    const { api, comments } = memory();
    postVerdict(api, REPO, 7, verdict(), []);
    expect(() => postVerdict(api, REPO, 7, verdict({ verdict: "block" }), [])).toThrow(/already on pull request #7/);
    expect(comments).toHaveLength(1);
  });

  it("refuses a comment whose first line and verdict disagree, and a verdict without a pass or a full sha", () => {
    const mismatched: PrComment = { authorAssociation: "OWNER", login: "john-harveyqa", edited: false, body: [`REVIEW VERDICT security ${HEAD} review`, "", "~~~~json", JSON.stringify({ ...verdict(), pass: undefined, review_kind: "defect" }, null, 2), "~~~~"].join("\n") };
    expect(() => fetchVerdict(memory([mismatched]).api, REPO, 7, { pass: "security", head: HEAD })).toThrow(/first line says.*but its verdict says/);
    expect(() => postVerdict(memory().api, REPO, 7, verdict({ pass: "" }), [])).toThrow(/"pass"/);
    expect(() => postVerdict(memory().api, REPO, 7, verdict({ reviewed_head_sha: "e49634d6" }), [])).toThrow(/40-character/);
  });
});

describe("what reaches a public pull request", () => {
  it("replaces a machine path in a verdict and still posts valid JSON", () => {
    const { api, comments } = memory();
    const r = postVerdict(api, REPO, 7, verdict({ summary: "probe output in /Users/someone/work/probe.log" }), []);
    expect(r.rewritten).toHaveLength(1);
    expect(comments[0]!.body).not.toContain("/Users/someone");
    expect(JSON.parse(fetchVerdict(api, REPO, 7, { pass: "defect", head: HEAD }).json)).toMatchObject({ summary: "probe output in [local path]" });
  });

  it("refuses the whole post when a verdict quotes a value the environment holds as a credential", () => {
    const { api, comments } = memory();
    const held = ["a", "held", "value", "long", "enough", "to", "count"].join("-");
    expect(() => postVerdict(api, REPO, 7, verdict({ summary: `the probe printed ${held}` }), [held])).toThrow(/refusing to publish/);
    expect(comments).toHaveLength(0);
  });

  // 222-S1-1, 222-R1-1: the check ran on serialised JSON, where an escaped newline put the letter n in front of the path.
  it.each([["a newline", "output:\n/Users/someone/work/x.log"], ["a tab", "at\t/Users/someone/work/x.log"], ["double quotes", 'ran "/Users/someone/work/x.log" ok'], ["a path before a newline", "/Users/someone/work/x.log\nnext line"]])("replaces a machine path that follows %s, and the verdict still reads back", (_name, summary) => {
    const { api, comments } = memory();
    expect(postVerdict(api, REPO, 7, verdict({ summary }), []).rewritten).toHaveLength(1);
    expect(comments[0]!.body).not.toContain("someone");
    expect(JSON.parse(fetchVerdict(api, REPO, 7, { pass: "defect", head: HEAD }).json)).toMatchObject({ summary: summary.replace("/Users/someone/work/x.log", "[local path]") });
  });

  it.each([["a quote and a backslash", ["held", 'va"l\\ue', "long", "enough"].join("-")], ["a newline", ["held", "value\nsecond", "long", "enough"].join("-")]])("refuses a held credential value that contains %s", (_name, held) => {
    const { api, comments } = memory();
    expect(() => postVerdict(api, REPO, 7, verdict({ summary: `the probe printed ${held}` }), [held])).toThrow(/refusing to publish/);
    expect(comments).toHaveLength(0);
  });

  // 222-S2-1: the refusal went to stderr with the held value in it, escaped, when a second hit followed close behind.
  it.each([["a quote", 'va"lue'], ["a newline", "va\nlue"], ["a tab", "va\tlue"], ["a backslash", "va\\lue"]])("does not print a held value containing %s in the refusal, raw or escaped", (_name, odd) => {
    const held = ["held", odd, "long", "enough"].join("-");
    const second = ["pass", "word"].join("") + "=" + ["x", "1", "y", "2", "z", "3", "w", "4"].join("");
    let message = "";
    try { postVerdict(memory().api, REPO, 7, verdict({ summary: `printed ${held} ${second}` }), [held]); } catch (e) { message = (e as Error).message; }
    expect(message).toMatch(/refusing to publish/);
    expect(message).not.toContain(held);
    expect(message).not.toContain(JSON.stringify(held).slice(1, -1));
  });

  it("refuses quoted JSON with a credential-named key inside a verdict string, in a nested field, and in the gate's result", () => {
    const quoted = `the config was {"auth": "${["x", "y", "z"].join("")}-value-1234"}`;
    expect(() => postVerdict(memory().api, REPO, 7, verdict({ summary: quoted }), [])).toThrow(/refusing to publish/);
    expect(() => postVerdict(memory().api, REPO, 7, verdict({ findings: [{ why: quoted }] }), [])).toThrow(/refusing to publish/);
    const gate = { head_sha: HEAD, reviews: [{ pass: "defect", verdict: "block\n/Users/someone/x", reviewed_head_sha: HEAD, binding: "exact" }] };
    const { api, comments } = memory();
    postGate(api, REPO, 7, gate, []);
    expect(comments[0]!.body).not.toContain("someone");
    expect(() => postGate(memory().api, REPO, 7, { head_sha: HEAD, reviews: [{ pass: "not a name" }] }, [])).toThrow(/not a review name/);
  });

  // GitLab #3273: the check of the serialised block refused these three; the plain-text check sends each of them.
  it.each([["a commit sha right after a newline", `fixed in\n${HEAD}`], ["a commit sha right after a tab", `fixed in\t${HEAD}`], ["an empty quoted value on a credential-named variable", "the " + ["pass", "word"].join("") + ': "" case'], ["a sentence ending in a credential word, a colon and a newline", "the form asks for a " + ["pass", "word"].join("") + ":\n"]])("posts a verdict whose text holds %s", (_name, summary) => {
    const { api } = memory();
    postVerdict(api, REPO, 7, verdict({ summary }), []);
    expect(JSON.parse(fetchVerdict(api, REPO, 7, { pass: "defect", head: HEAD }).json)).toMatchObject({ summary });
  });

  it.each([["a string", "abcd1234"], ["a number", 12345678], ["a boolean", true], ["a list", ["abcd1234"]], ["an object", { value: "abcd1234" }]])("refuses a credential-named key whose value is %s, at the top and nested", (_name, value) => {
    const key = ["api", "token"].join("_");
    expect(() => postVerdict(memory().api, REPO, 7, verdict({ [key]: value }), []), "top").toThrow(/refusing to publish/);
    expect(() => postVerdict(memory().api, REPO, 7, verdict({ findings: [{ detail: { [key]: value } }] }), []), "nested").toThrow(/refusing to publish/);
    expect(() => postGate(memory().api, REPO, 7, { head_sha: HEAD, reviews: [], [key]: value, closes: { [key]: value } }, []), "gate").toThrow(/refusing to publish/);
  });

  // 226-S1-1, 226-R1-1: written without its quotes, the value under these keys got past rules that want a quoted value.
  it.each(["passphrase", "PASSPHRASE", "db_pass", "DB_PASS", "smtp_pass", "signingKey", "pass", "pwd", "bearer", "my " + ["pass", "word"].join("")])("refuses the key %s whatever its value is, at the top and nested", (key) => {
    for (const value of ["abcd1234", "correct horse battery", "\nabcd1234", '"abcd1234"', ",x", 7]) {
      expect(() => postVerdict(memory().api, REPO, 7, verdict({ extra: { [key]: value } }), []), `top ${String(value)}`).toThrow(/refusing to publish/);
      expect(() => postVerdict(memory().api, REPO, 7, verdict({ findings: [{ detail: { [key]: value } }] }), []), `nested ${String(value)}`).toThrow(/refusing to publish/);
    }
  });

  // 226-S3-2: main refused this only because the serialised quotes broke the outer key's match.
  it.each([`the probe printed {"line": "DB_AUTH=${"Zx98Yw76" + "Vu54"}"}`, `{"stdout":"stripe_key: ${"Zx98Yw76" + "Vu54"}"}`])("refuses a verdict quoting JSON whose value holds a credential-named assignment: %#", (summary) => {
    expect(() => postVerdict(memory().api, REPO, 7, verdict({ summary }), [])).toThrow(/refusing to publish/);
  });

  // 226-S1-2, 226-R1-2: nothing looked at a number in a list, or at two neighbouring strings together.
  it("refuses a held value written as a number in a list, and a flag next to its value in neighbouring strings", () => {
    const held = "4815162342";
    for (const extra of [[4815162342], [[1, 4815162342]], { b: [2, { c: [4815162342] }] }]) expect(() => postVerdict(memory().api, REPO, 7, verdict({ extra }), [held]), JSON.stringify(extra)).toThrow(/refusing to publish/);
    const flag = "--" + ["pass", "word"].join("") + "=";
    expect(() => postVerdict(memory().api, REPO, 7, verdict({ argv: [flag, "hunter2x"] }), [])).toThrow(/refusing to publish/);
  });

  it("posts the gate's result without the fields that name the checkout and the verdict files", () => {
    const gate = { head_sha: HEAD, closes: [1], tier: "high", reviews_required: ["defect"], operatorSignoff: "not-required", missing: [], ok: true, ruleData: { readFrom: ["the head (read from the repository at /Users/someone/Harvey)"] }, reviews: [{ pass: "defect", file: "/Users/someone/verdicts/defect.json", reviewed_head_sha: HEAD, binding: "exact", verdict: "clean" }] };
    const body = JSON.stringify(gateSummary(gate).summary);
    expect(body).not.toContain("/Users/someone");
    expect(body).not.toContain("ruleData");
    const { api, comments } = memory();
    expect(postGate(api, REPO, 7, gate, [])).toEqual({ header: `REVIEW GATE ${HEAD}`, rewritten: [] });
    expect(JSON.parse(comments[0]!.body.split("\n").slice(3, -1).join("\n"))).toEqual({ head_sha: HEAD, closes: [1], tier: "high", reviews_required: ["defect"], operatorSignoff: "not-required", missing: [], ok: true, reviews: [{ review_kind: "defect", reviewed_head_sha: HEAD, binding: "exact", verdict: "clean" }] });
  });
});

// GitLab #3912: a post killed at its deadline may have landed, and the way out is to run the command again.
describe("a gate summary or handoff run again", () => {
  const gate = { head_sha: HEAD, ok: true, reviews: [] };

  it("is not posted a second time when the newest one of its kind already holds that text", () => {
    const { api, comments } = memory();
    postGate(api, REPO, 7, gate, []);
    expect(postGate(api, REPO, 7, gate, [])).toEqual({ header: `REVIEW GATE ${HEAD}`, rewritten: [], alreadyPosted: true });
    postHandoff(api, REPO, 7, "HANDOFF 2026-12-22 A\nfirst", []);
    expect(postHandoff(api, REPO, 7, "HANDOFF 2026-12-22 A\nfirst\n", [])).toEqual({ rewritten: [], alreadyPosted: true });
    expect(comments).toHaveLength(2);
  });

  it("is posted when the text differs, an older one held it, the match was edited or a stranger wrote it", () => {
    const { api, comments } = memory();
    postGate(api, REPO, 7, gate, []);
    postGate(api, REPO, 7, { ...gate, ok: false }, []);
    postGate(api, REPO, 7, gate, []);
    expect(comments).toHaveLength(3);
    postHandoff(api, REPO, 7, "HANDOFF 2026-12-22 A\nfirst", []);
    comments.at(-1)!.edited = true;
    postHandoff(api, REPO, 7, "HANDOFF 2026-12-22 A\nfirst", []);
    comments.at(-1)!.authorAssociation = "NONE";
    postHandoff(api, REPO, 7, "HANDOFF 2026-12-22 A\nfirst", []);
    expect(comments).toHaveLength(6);
  });
});

describe("a handoff comment", () => {
  it("is read as the newest one a trusted author wrote, whatever a stranger posts after it", () => {
    const { api } = memory();
    postHandoff(api, REPO, 7, "HANDOFF 2026-12-22 A\nfirst", []);
    postHandoff(api, REPO, 7, "HANDOFF 2026-12-23 B\nsecond\n", []);
    api.list(REPO, 7).push(stranger("HANDOFF 2026-12-24 X\nforged"));
    expect(readHandoff(api, REPO, 7)).toBe("HANDOFF 2026-12-23 B\nsecond");
    expect(readHandoff(memory([stranger("HANDOFF 2026-12-24 X\nforged")]).api, REPO, 7)).toBeUndefined();
  });

  it("must open with the HANDOFF line, and has machine paths replaced like any other post", () => {
    const { api, comments } = memory();
    expect(() => postHandoff(api, REPO, 7, "notes for later", [])).toThrow(/first line/);
    expect(postHandoff(api, REPO, 7, "HANDOFF 2026-12-22 A\nlog is at /Users/someone/x.log", []).rewritten).toHaveLength(1);
    expect(comments[0]!.body).toBe("HANDOFF 2026-12-22 A\nlog is at [local path]");
  });
});

describe("the gh call", () => {
  const dirs: string[] = [];
  afterEach(() => { for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true }); });
  // A stand-in gh that appends one JSON line per call (argv and the --input file's text) and prints a reply chosen by page.
  const fake = (firstPage: string): { bin: string; calls: () => { argv: string[]; input: string | null }[] } => {
    const dir = mkdtempSync(join(tmpdir(), "review-verdicts-test-"));
    dirs.push(dir);
    const bin = join(dir, "gh");
    const log = join(dir, "calls.jsonl");
    writeFileSync(join(dir, "page1.json"), firstPage);
    writeFileSync(bin, `#!/bin/sh\nf=""\nprev=""\nfor a in "$@"; do if [ "$prev" = "--input" ]; then f="$a"; fi; prev="$a"; done\nnode -e 'const fs=require("fs");fs.appendFileSync(process.argv[1],JSON.stringify({argv:process.argv.slice(3),input:process.argv[2]?fs.readFileSync(process.argv[2],"utf8"):null})+"\\n")' "${log}" "$f" "$@"\ncase "$*" in *"&page=1"*) cat "${join(dir, "page1.json")}";; *) echo '[]';; esac\n`);
    chmodSync(bin, 0o755);
    return { bin, calls: () => readFileSync(log, "utf8").trim().split("\n").map((l) => JSON.parse(l) as { argv: string[]; input: string | null }) };
  };

  it("posts the body in a JSON --input file to github.com, never in argv", () => {
    const { bin, calls } = fake("[]");
    createCommentsApi(bin).post(REPO, 7, "the :id route and {owner}/{repo}");
    const [call] = calls();
    expect(call!.argv.slice(0, -1)).toEqual(["api", "--hostname", "github.com", "--method", "POST", "repos/john-harveyqa/Harvey/issues/7/comments", "--input"]);
    expect(JSON.parse(call!.input!)).toEqual({ body: "the :id route and {owner}/{repo}" });
    expect(call!.argv.join(" ")).not.toContain(":id route");
  });

  it("reads every page of comments and keeps each author's association", () => {
    const full = JSON.stringify(Array.from({ length: 100 }, (_, i) => ({ body: `c${i}`, author_association: i === 0 ? "OWNER" : "NONE", user: { login: "u" }, created_at: "2026-12-22T00:00:00Z", updated_at: i === 1 ? "2026-12-22T00:05:00Z" : "2026-12-22T00:00:00Z" })));
    const { bin, calls } = fake(full);
    const got = createCommentsApi(bin).list(REPO, 7);
    expect(got).toHaveLength(100);
    expect(got[0]).toEqual({ body: "c0", authorAssociation: "OWNER", login: "u", edited: false, createdAt: "2026-12-22T00:00:00Z" });
    expect(got[1]!.edited).toBe(true);
    expect(calls().map((c) => c.argv.at(-1))).toEqual(["repos/john-harveyqa/Harvey/issues/7/comments?per_page=100&page=1", "repos/john-harveyqa/Harvey/issues/7/comments?per_page=100&page=2"]);
  });

  it("refuses a pull request number that is not a positive integer before starting gh", () => {
    const { bin } = fake("[]");
    expect(() => createCommentsApi(bin).list(REPO, 0)).toThrow(/refusing pull request number/);
    expect(() => createCommentsApi(bin).post(REPO, 1.5, "x")).toThrow(/refusing pull request number/);
  });
});

describe("review-verdicts CLI entry", () => {
  const dirs: string[] = [];
  afterEach(() => {
    vi.doUnmock("./review-verdicts.js");
    for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
  });
  const session = () => {
    const { api, comments } = memory();
    vi.doMock("./review-verdicts.js", async (original) => ({ ...(await original<object>()), createCommentsApi: () => api }));
    const dir = mkdtempSync(join(tmpdir(), "review-verdicts-cli-"));
    dirs.push(dir);
    const file = (name: string, text: string): string => { writeFileSync(join(dir, name), text); return join(dir, name); };
    const run = (...args: string[]) => runEntry(() => import("./cli/review-verdicts.js"), args);
    return { run, file, dir, comments };
  };

  it("posts a verdict from a file and writes the same verdict back out, and refuses a missing handoff with exit 1", async () => {
    const { run, file, dir, comments } = session();
    expect((await run("post", "--pr", "7", "--verdict", file("v.json", JSON.stringify(verdict())))).code).toBe(0);
    expect(comments).toHaveLength(1);
    const out = join(dir, "back.json");
    expect((await run("fetch", "--pr", "7", "--pass", "defect", "--head", HEAD, "--out", out)).code).toBe(0);
    expect(JSON.parse(readFileSync(out, "utf8"))).toEqual(verdict());
    const none = await run("read-handoff", "--pr", "7");
    expect([none.code, none.err.split("\n")[0]]).toEqual([1, "review-verdicts: no handoff from a trusted author on pull request #7"]);
  });

  it("posts a handoff and a gate result, and exits 2 without posting on input it cannot act on", async () => {
    const { run, file, comments } = session();
    expect((await run("handoff", "--pr", "7", "--file", file("h.md", "HANDOFF 2026-12-24 A\nnext step"))).code).toBe(0);
    expect((await run("read-handoff", "--pr", "7")).out).toContain("next step");
    expect((await run("post-gate", "--pr", "7", "--gate", file("g.json", JSON.stringify({ head_sha: HEAD, ok: true })))).code).toBe(0);
    expect(comments).toHaveLength(2);
    expect((await run("post", "--pr", "0", "--verdict", "v.json")).code).toBe(2);
    expect((await run("post", "--pr", "7", "--verdict", file("bad.json", "{"))).code).toBe(2);
    expect((await run("post-gate", "--pr", "7", "--gate", "g.json", "--allow-phrase", "x", "--allowed-by", "A")).err).toBe("review-verdicts: --allow-phrase applies to post and handoff");
    expect(comments).toHaveLength(2);
  });
});
