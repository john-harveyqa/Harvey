import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import * as head from "./app-router.js";
import type { TargetFramework } from "../scan/framework-detect.js";

// MR !369 fix round 2 (GitLab #2281). The invariant this MR holds the Server Action authorization checks
// (the data-write check and the cache-purge check in src/detectors/app-router.ts) to: WHERE THE CODE
// DOES NOT CLASSIFY A CHECK OR A VALUE, IT KEEPS MAIN'S ANSWER. The only intended differences from main
// are the shapes the operator's ruling of 2026-11-27 moves (a recognised session read before a write that
// nothing in the action acts on, or whose only denial runs after the write or on some paths), the #2281
// issue note's unawaited check, and real checks this MR credits that main did not.
//
// THE SET: every probe both !369 reviewers wrote over three rounds (probes.json: the defect reviewer's
// files, each scanned with the files beside it; the security reviewer's cases), run through main's
// detector and the branch's. Each probe's verdict is whether it draws an authorization row (the write and
// purge checks share one taxonomy and hand an action to each other, one defect one finding). A probe
// whose verdict differs must be on allowlist.json with the direction and the reason, read at source;
// any other difference fails, and so does an allowlist row whose difference is gone.
//
// Main's detector is pinned verbatim (checked by git blob id, origin/main 8cd032e9d) and loaded from a
// temporary copy whose imports point back at this tree, as src/scan/mw-sole-authz-differential.test.ts
// does; the `.pinned` extension keeps it out of typecheck, lint, knip and the duplication check.
const MAIN_BLOB = "f7b52f052fe5b1a3d01258424b2fffc92fa17f6a";
const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURE = join(HERE, "__fixtures__", "app-router-differential");

interface Probe { name: string; framework?: TargetFramework; scope?: string; files: Record<string, string> }
interface Allowed { name: string; head: "reports" | "clears"; reason: string }
type Detect = typeof head.detectAppRouterFindings;
let main: Detect;
let mainDir: string;
const blobId = (bytes: Buffer): string => createHash("sha1").update(`blob ${bytes.length}\0`).update(bytes).digest("hex");
const probes = JSON.parse(readFileSync(join(FIXTURE, "probes.json"), "utf8")) as Probe[];
const allowed = new Map((JSON.parse(readFileSync(join(FIXTURE, "allowlist.json"), "utf8")) as Allowed[]).map((a) => [a.name, a]));

beforeAll(async () => {
  const bytes = readFileSync(join(FIXTURE, "app-router.ts.pinned"));
  expect(blobId(bytes), "app-router.ts.pinned is not main's file byte for byte").toBe(MAIN_BLOB);
  mainDir = mkdtempSync(join(tmpdir(), "harvey-app-router-main-"));
  const source = bytes
    .toString("utf8")
    .replace(/from "\.\.\//g, `from "${dirname(HERE)}/`)
    .replace(/from "\.\//g, `from "${HERE}/`)
    .replace('from "typescript"', `from "${createRequire(import.meta.url).resolve("typescript")}"`);
  writeFileSync(join(mainDir, "app-router.ts"), source);
  main = ((await import(join(mainDir, "app-router.ts"))) as typeof head).detectAppRouterFindings;
});
afterAll(() => {
  rmSync(mainDir, { recursive: true, force: true });
});

const reports = (detect: Detect, p: Probe): boolean =>
  detect(Object.entries(p.files).map(([path, text]) => ({ path, text })), p.framework, [], undefined).some(
    (f) => /missing authorization check/.test(f.taxonomy) && !f.title.includes("mutates data with no visible auth check") && (p.scope === undefined || f.location.startsWith(`${p.scope}:`)),
  );

describe("the authorization checks keep main's answer except where the #2281 ruling moves it (MR !369)", () => {
  it("runs every reviewer probe, and the allowlist names only probes in the set", () => {
    expect(probes.length).toBeGreaterThan(500);
    const names = new Set(probes.map((p) => p.name));
    expect([...allowed.keys()].filter((n) => !names.has(n))).toEqual([]);
    for (const a of allowed.values()) expect(a.reason, a.name).toMatch(/^(unacted|late|unsettled|real check): /);
  });

  it("differs from main only on an allowlisted probe, in the allowlisted direction, and on every allowlisted probe", () => {
    const unexpected: string[] = [];
    const stale: string[] = [];
    for (const p of probes) {
      const m = reports(main, p);
      const h = reports(head.detectAppRouterFindings, p);
      const a = allowed.get(p.name);
      if (m === h) {
        if (a) stale.push(`${p.name}: allowlisted to ${a.head} but matches main`);
      } else if (!a || a.head !== (h ? "reports" : "clears")) unexpected.push(`${p.name}: main ${m ? "reports" : "clears"}, head ${h ? "reports" : "clears"}`);
    }
    expect(unexpected, "a difference from main that no allowlisted reason covers").toEqual([]);
    expect(stale, "an allowlist row whose difference is gone").toEqual([]);
  });

  it("clears no probe main reports except real checks, and reports a new probe only for the ruling's shapes", () => {
    const counts = { unacted: 0, late: 0, unsettled: 0, "real check": 0 } as Record<string, number>;
    for (const a of allowed.values()) counts[a.reason.split(":")[0]!]! += 1;
    expect(counts).toEqual({ unacted: 70, late: 26, unsettled: 2, "real check": 24 });
    for (const a of allowed.values()) expect(a.head === "clears", a.name).toBe(a.reason.startsWith("real check:"));
  });
});
