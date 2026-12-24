import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { runEntry } from "../cli/run-entry-test-support.js";
import { checkKnownDependencyCVEs, CURATED_CLAIMS, type CuratedClaim } from "./dependencies.js";

// GitLab #3262: a release published after a vendor's inclusive `lastAffected` and before the first `fixed`
// release is unpatched, and a range that stops at `lastAffected` tells a client on it nothing (axios 0.35.0
// and 1.21.1, GitLab #3261). Every such release in the recorded list must draw the finding, or be named here.

/** A gap release reviewed as not affected, so the matcher may leave it out. */
interface ReviewedException {
  id: string;
  pkg: string;
  version: string;
  reason: string;
}
const REVIEWED_EXCEPTIONS: ReviewedException[] = [];

const captured = JSON.parse(readFileSync(join(import.meta.dirname, "__fixtures__/curated-releases/published-versions.json"), "utf8")) as {
  measuredOn: string;
  command: string;
  packages: Record<string, string[]>;
};

// SemVer precedence, written here so the gap is not measured with the comparison it is checking.
function compare(a: string, b: string): number {
  const split = (v: string) => {
    const [, core, pre] = /^([^-+]+)(?:-([^+]+))?/.exec(v)!;
    return { core: core!.split(".").map(Number), pre: pre?.split(".") ?? [] };
  };
  const x = split(a), y = split(b);
  for (let i = 0; i < 3; i++) if (x.core[i] !== y.core[i]) return x.core[i]! - y.core[i]!;
  if (x.pre.length === 0 || y.pre.length === 0) return y.pre.length - x.pre.length;
  for (let i = 0; i < Math.min(x.pre.length, y.pre.length); i++) {
    const d = x.pre[i]!.localeCompare(y.pre[i]!, "en", { numeric: true });
    if (d !== 0) return d;
  }
  return x.pre.length - y.pre.length;
}

type GapClaim = Pick<CuratedClaim, "id" | "pkg" | "lastAffected" | "fixed">;
type Matches = (claim: GapClaim, version: string) => boolean;

function judgeGaps(claims: readonly GapClaim[], releases: Record<string, string[]>, matches: Matches, exceptions: readonly ReviewedException[]) {
  const examined: string[] = [];
  const problems: string[] = [];
  const excused = new Set<ReviewedException>();
  for (const claim of claims) {
    const { id, pkg, lastAffected, fixed } = claim;
    if (lastAffected === undefined) continue;
    // A list without the fix was recorded before the gap closed, so it may lack releases inside it.
    if (!releases[pkg]?.includes(fixed)) {
      problems.push(`${id}: the recorded releases of ${pkg} do not include its fix ${fixed}; run \`pnpm capture-curated-releases\``);
      continue;
    }
    for (const version of releases[pkg]!) {
      if (compare(version, lastAffected) <= 0 || compare(version, fixed) >= 0) continue;
      examined.push(`${id} ${pkg}@${version}`);
      if (matches(claim, version)) continue;
      const exception = exceptions.find((e) => e.id === id && e.pkg === pkg && e.version === version && e.reason.trim() !== "");
      if (exception) excused.add(exception);
      else problems.push(`${id}: ${pkg}@${version} is published after ${lastAffected} and before the fix ${fixed}, and the range does not match it`);
    }
  }
  for (const e of exceptions) {
    if (!excused.has(e)) problems.push(`${e.id}: the reviewed exception for ${e.pkg}@${e.version} excuses no unmatched gap release, or gives no reason`);
  }
  return { examined, problems };
}

const production: Matches = (claim, version) => checkKnownDependencyCVEs({ [claim.pkg]: version }).some((f) => f.id === `DEP-${claim.id}`);

describe("curated ranges: the releases between lastAffected and fixed", () => {
  it("matches every recorded one, or names it in a reviewed exception", () => {
    const { examined, problems } = judgeGaps(CURATED_CLAIMS, captured.packages, production, REVIEWED_EXCEPTIONS);
    expect(problems).toEqual([]);
    // The two releases that were missed: an empty or truncated list examines neither and fails here.
    expect(examined).toEqual(expect.arrayContaining(["CVE-2026-144328 axios@0.35.0", "CVE-2026-144328 axios@1.21.1"]));
  });

  it("records when the release list was measured and the command that regenerates it", () => {
    expect(captured.measuredOn).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    expect(captured.command).toBe("pnpm capture-curated-releases");
  });

  // The guard's own failing direction, on a range and releases made up for it.
  const range: GapClaim = { id: "CVE-0000-1", pkg: "pkg", lastAffected: "1.2.0", fixed: "2.0.0" };
  const releases = { pkg: ["1.2.0", "1.2.1", "2.0.0-rc.1", "2.0.0", "2.0.1"] };
  const stopsAtLastAffected: Matches = (claim, version) => compare(version, claim.lastAffected!) <= 0;
  const gap = ["CVE-0000-1 pkg@1.2.1", "CVE-0000-1 pkg@2.0.0-rc.1"];

  it("fails a range whose gap holds a recorded release its matcher excludes", () => {
    const { examined, problems } = judgeGaps([range], releases, stopsAtLastAffected, []);
    expect(examined).toEqual(gap);
    expect(problems).toEqual([expect.stringContaining("pkg@1.2.1 is published after 1.2.0"), expect.stringContaining("pkg@2.0.0-rc.1")]);
  });

  it("accepts an excluded release only where an exception names it and says why", () => {
    const except = (version: string, reason: string): ReviewedException => ({ id: "CVE-0000-1", pkg: "pkg", version, reason });
    expect(judgeGaps([range], releases, stopsAtLastAffected, [except("1.2.1", "read"), except("2.0.0-rc.1", "read")]).problems).toEqual([]);
    expect(judgeGaps([range], releases, stopsAtLastAffected, [except("1.2.1", "read"), except("2.0.0-rc.1", " ")]).problems).toHaveLength(2);
    expect(judgeGaps([range], releases, () => true, [except("1.2.1", "read")]).problems).toEqual([expect.stringContaining("excuses no unmatched gap release")]);
  });

  it("fails a range whose fix or package the recorded list does not reach", () => {
    for (const short of [{ pkg: ["1.2.0"] }, {}] as Record<string, string[]>[]) {
      expect(judgeGaps([range], short, () => true, []).problems).toEqual([expect.stringContaining("do not include its fix 2.0.0")]);
    }
  });
});

describe("capture-curated-releases CLI entry", () => {
  afterEach(() => {
    vi.doUnmock("node:fs");
    vi.unstubAllGlobals();
  });
  const run = async (status: number) => {
    const writes: string[] = [];
    const asked: string[] = [];
    vi.doMock("node:fs", async (original) => ({ ...(await original<object>()), mkdirSync: () => {}, writeFileSync: (_path: string, text: string) => { writes.push(text); } }));
    vi.stubGlobal("fetch", async (url: string | URL) => {
      asked.push(decodeURIComponent(String(url).split("/").at(-1)!));
      return new Response(JSON.stringify({ versions: { "1.0.0": {} } }), { status });
    });
    const result = await runEntry(() => import("../cli/capture-curated-releases.js"), [], () => writes.length > 0);
    return { ...result, writes, asked };
  };

  it("records the releases of exactly the packages with a vendor lastAffected bound", async () => {
    const bounded = [...new Set(CURATED_CLAIMS.filter((claim) => claim.lastAffected !== undefined).map((claim) => claim.pkg))].sort();
    const result = await run(200);
    expect(result.asked).toEqual(bounded);
    expect((JSON.parse(result.writes[0]!) as { packages: unknown }).packages).toEqual(Object.fromEntries(bounded.map((name) => [name, ["1.0.0"]])));
  });

  it("writes nothing and exits 1 when the registry refuses, so an old capture is not replaced by a partial one", async () => {
    const result = await run(500);
    expect([result.code, result.writes]).toEqual([1, []]);
    expect(result.err).toContain("HTTP 500");
  });
});
