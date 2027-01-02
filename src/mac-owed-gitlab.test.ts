import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { macOwedGitLab, MAX_PAGES } from "./mac-owed-gitlab.js";
import { readQueue } from "./mac-owed.js";

// An unread issue reads as "nothing owed", so every incomplete answer must throw.

beforeEach(() => { vi.spyOn(console, "error").mockImplementation(() => {}); });
afterEach(() => { vi.restoreAllMocks(); });

const ok = (data: unknown): string => `HTTP/2.0 200 OK\r\nContent-Type: application/json\r\n\r\n${JSON.stringify(data)}`;
const end: { hasNextPage: boolean; endCursor: string | null } = { hasNextPage: false, endCursor: null };
const owed = (id: number) => ({ id: `gid://gitlab/Note/${id}`, body: `MAC-OWED 2027-01-0${id}T00:00:00Z by Priya: $(rm -rf ~) \`id\`; why: cloud; for: issue`, createdAt: "2027-01-01T00:00:00Z" });
const issue = (iid: string, notes: unknown[], pageInfo = end) => ({ iid, state: "closed", notes: { pageInfo, nodes: notes } });
const page = (nodes: unknown[], pageInfo: { hasNextPage: boolean; endCursor: string | null } = end) => ok({ data: { project: { issues: { pageInfo, nodes } } } });
const refused = (stderr: string) => Object.assign(new Error("Command failed"), { status: 1, stdout: "", stderr });

function gitLab(answers: (string | Error)[]) {
  const calls: string[][] = [];
  const waits: number[] = [];
  const store = macOwedGitLab((args) => {
    calls.push(args);
    const next = answers.shift() ?? answers[0];
    if (next === undefined) throw new Error("no answer planned");
    if (next instanceof Error) throw next;
    return next;
  }, (seconds) => waits.push(seconds));
  return { store, calls, waits };
}
const variable = (args: string[], name: string) => args.find((a) => a.startsWith(`${name}=`))?.slice(name.length + 1);

describe("reading the queue", () => {
  it("makes one request for a queue of several issues, closed ones included, and only reads", () => {
    const gl = gitLab([page([issue("4", [owed(2)]), issue("5", [owed(1)])])]);
    const queue = readQueue(gl.store.queue());
    expect(queue.owed.map((s) => [s.issue, s.id])).toEqual([[5, 1], [4, 2]]);
    expect(gl.calls).toHaveLength(1);
    expect(gl.calls[0]!.slice(0, 2)).toEqual(["api", "graphql"]);
    expect(variable(gl.calls[0]!, "query")).toContain('labelName: ["mac-owed"]');
    expect(variable(gl.calls[0]!, "query")).not.toContain("state:");
    // The step text is printed and goes nowhere near a command line.
    expect(queue.owed[0]!.parsed!.step).toBe("$(rm -rf ~) `id`");
    expect(gl.calls.flat().join(" ")).not.toContain("rm -rf");
  });

  it("follows the issue pages, and reads an issue with more notes on its own", () => {
    const gl = gitLab([
      page([issue("4", [owed(1)], { hasNextPage: true, endCursor: "n1" })], { hasNextPage: true, endCursor: "i1" }),
      ok({ data: { project: { issue: issue("4", [owed(1)], { hasNextPage: true, endCursor: "n1" }) } } }),
      ok({ data: { project: { issue: issue("4", [owed(2)]) } } }),
      page([issue("9", [owed(3)])]),
    ]);
    expect(readQueue(gl.store.queue()).owed.map((s) => [s.issue, s.id])).toEqual([[4, 1], [4, 2], [9, 3]]);
    expect(gl.calls).toHaveLength(4);
    expect(variable(gl.calls[2]!, "notesAfter")).toBe("n1");
    expect(variable(gl.calls[3]!, "after")).toBe("i1");
  });

  it("stops at the page cap with an error, for issues and for notes", () => {
    const more = { hasNextPage: true, endCursor: "x" };
    const issues = gitLab(Array.from({ length: MAX_PAGES + 5 }, () => page([], more)));
    expect(() => issues.store.queue()).toThrow("the queue was not read");
    expect(issues.calls).toHaveLength(MAX_PAGES);
    const notes = gitLab(Array.from({ length: MAX_PAGES + 5 }, () => ok({ data: { project: { issue: issue("4", [], more) } } })));
    expect(() => notes.store.issue(4)).toThrow("were not read");
    expect(notes.calls).toHaveLength(MAX_PAGES);
  });

  it("waits out HTTP 429 for as long as GitLab asks", () => {
    const gl = gitLab([refused("glab: HTTP 429\nretry after 12s"), page([issue("4", [owed(1)])])]);
    gl.store.queue();
    expect(gl.calls).toHaveLength(2);
    expect(gl.waits).toEqual([1]);
    const asked = gitLab([Object.assign(refused("glab: HTTP 429"), { stdout: "HTTP/2.0 429 Too Many Requests\r\nRetry-After: 12\r\n\r\n" }), page([])]);
    asked.store.queue();
    expect(asked.waits).toEqual([12]);
  });

  it.each([
    ["a limit that never clears", refused("glab: HTTP 429"), "still answered HTTP 429"],
    ["a refusal", refused("glab: 401 Unauthorized (HTTP 401)"), "401"],
    ["a GraphQL error in a 200", ok({ data: null, errors: [{ message: "Query has complexity of 999" }] }), "complexity"],
    ["a project the token cannot see", ok({ data: { project: null } }), "showed no project"],
    ["a body that is not JSON", "HTTP/2.0 200 OK\r\n\r\n<html>", "JSON"],
  ])("throws, and answers no queue, on %s", (_name, answer, message) => {
    const gl = gitLab(Array.from({ length: 20 }, () => answer));
    expect(() => gl.store.queue()).toThrow(message);
    expect(gl.calls.length).toBeLessThanOrEqual(8);
  });

  it("names an issue that does not exist", () => {
    expect(() => gitLab([ok({ data: { project: { issue: null } } })]).store.issue(99)).toThrow("no issue #99");
  });
});

describe("writing", () => {
  it("passes the note as one argument and names only the mac-owed label", () => {
    const gl = gitLab([ok({}), ok({}), ok({})]);
    gl.store.postNote(7, "@/etc/passwd; x");
    gl.store.addLabel(7);
    gl.store.removeLabel(7);
    expect(gl.calls.map((c) => [c[2], c[3], c[5]])).toEqual([
      ["POST", "projects/harvieux-enterprises-group%2FHarvey/issues/7/notes", "body=@/etc/passwd; x"],
      ["PUT", "projects/harvieux-enterprises-group%2FHarvey/issues/7", "add_labels=mac-owed"],
      ["PUT", "projects/harvieux-enterprises-group%2FHarvey/issues/7", "remove_labels=mac-owed"],
    ]);
    expect(gl.calls.every((c) => c[4] === "--raw-field")).toBe(true);
  });

  it("sends a write again after 429, and once only after a failure that may have applied it", () => {
    const limited = gitLab([refused("glab: HTTP 429"), ok({})]);
    limited.store.postNote(7, "x");
    expect(limited.calls).toHaveLength(2);
    for (const failure of [refused("glab: HTTP 502"), Object.assign(new Error("spawnSync glab ETIMEDOUT"), { code: "ETIMEDOUT" })]) {
      const gl = gitLab([failure, ok({})]);
      expect(() => gl.store.postNote(7, "x")).toThrow();
      expect(gl.calls).toHaveLength(1);
    }
  });
});
