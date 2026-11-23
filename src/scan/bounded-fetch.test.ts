import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { boundedFetch, ProbeLimitError } from "./bounded-fetch.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");

// GitLab #1989: the connected-tier probe path. A new file in it that calls fetch directly is a new
// unbounded read, so the set is discovered from git, not listed by hand: every tracked non-test
// src/scan/supabase*.ts, plus the CLI that pulls the Management API's performance advisors.
const EXTRA_CONNECTED_FILES = ["src/cli/perf-scan.ts"];

/** Direct calls of `fetch` or of a parameter named like an injected fetch (`fetchImpl`). */
export function bareFetchCalls(path: string, text: string): string[] {
  const sf = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
  const found: string[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node) && /^(globalThis\.)?fetch$|^fetchImpl$/.test(node.expression.getText(sf))) {
      found.push(`${path}:${sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1}`);
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return found;
}

function connectedTierFiles(): string[] {
  const tracked = execFileSync("git", ["ls-files", "--", "src/scan/supabase*.ts", ...EXTRA_CONNECTED_FILES], { cwd: ROOT, encoding: "utf8" }).split("\n").filter(Boolean);
  return tracked.filter((f) => f.endsWith(".ts") && !f.endsWith(".test.ts"));
}

describe("connected-tier probes read a response only through boundedFetch (GitLab #1989)", () => {
  it("finds a bare fetch and an injected fetchImpl call", () => {
    expect(bareFetchCalls("a.ts", "await fetch(url);")).toEqual(["a.ts:1"]);
    expect(bareFetchCalls("a.ts", "const r = await fetchImpl(url, {});")).toEqual(["a.ts:1"]);
    expect(bareFetchCalls("a.ts", "await globalThis.fetch(url);")).toEqual(["a.ts:1"]);
    expect(bareFetchCalls("a.ts", "await boundedFetch(fetchImpl, url, {});")).toEqual([]);
  });

  it("covers the Supabase scan and the performance-advisor CLI", () => {
    const files = connectedTierFiles();
    expect(files).toContain("src/scan/supabase.ts");
    expect(files).toContain("src/cli/perf-scan.ts");
  });

  it("has no direct fetch call in any connected-tier file", () => {
    const calls = connectedTierFiles().flatMap((f) => bareFetchCalls(f, readFileSync(join(ROOT, f), "utf8")));
    expect(calls).toEqual([]);
  });
});

describe("boundedFetch", () => {
  const limits = { timeoutMs: 200, maxBytes: 1024 };

  it("reads a normal response whole", async () => {
    const fetchImpl = (async () => new Response("hello", { status: 201, headers: { "content-type": "text/plain" } })) as unknown as typeof fetch;
    await expect(boundedFetch(fetchImpl, "http://x", {}, limits)).resolves.toMatchObject({ ok: true, status: 201, contentType: "text/plain", text: "hello" });
  });

  it("drops a leading UTF-8 BOM, as res.text() does", async () => {
    const fetchImpl = (async () => new Response("\uFEFF{\"a\":1}")) as unknown as typeof fetch;
    const res = await boundedFetch(fetchImpl, "http://x", {}, limits);
    expect(JSON.parse(res.text)).toEqual({ a: 1 });
  });

  it("throws a deadline ProbeLimitError even when the injected fetch ignores the signal", async () => {
    const fetchImpl = (() => new Promise(() => undefined)) as unknown as typeof fetch;
    const err = await boundedFetch(fetchImpl, "http://x", {}, limits).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ProbeLimitError);
    expect((err as ProbeLimitError).limit).toBe("deadline");
  });

  it("throws a deadline ProbeLimitError when the body stalls after the headers", async () => {
    const stalled = new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode("{")); } });
    const fetchImpl = (async () => new Response(stalled)) as unknown as typeof fetch;
    const err = await boundedFetch(fetchImpl, "http://x", {}, limits).catch((e: unknown) => e);
    expect((err as ProbeLimitError).limit).toBe("deadline");
  });

  it("throws a size-cap ProbeLimitError and cancels the stream once the body passes the cap", async () => {
    let cancelled = false;
    const endless = new ReadableStream({
      pull(c) { c.enqueue(new Uint8Array(400)); },
      cancel() { cancelled = true; },
    });
    const fetchImpl = (async () => new Response(endless)) as unknown as typeof fetch;
    const err = await boundedFetch(fetchImpl, "http://x", {}, { timeoutMs: 5000, maxBytes: 1024 }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ProbeLimitError);
    expect((err as ProbeLimitError).limit).toBe("size cap");
    expect((err as ProbeLimitError).message).toContain("1024-byte");
    expect(cancelled).toBe(true);
  });

  it("passes a non-limit failure through unchanged", async () => {
    const fetchImpl = (async () => { throw new Error("connect ECONNREFUSED"); }) as unknown as typeof fetch;
    await expect(boundedFetch(fetchImpl, "http://x", {}, limits)).rejects.toThrow("connect ECONNREFUSED");
  });
});
