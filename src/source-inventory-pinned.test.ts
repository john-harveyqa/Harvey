// GitLab #3908: what the real commands answer today on the linked trees the change to link handling must not move
// (#2611 and the PR 458 reviews). These rows pass before that change and have to pass after it. The commands run with no
// scanner binaries on PATH, so they answer the same, and as quickly, on a machine that has them and one that does not.

import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join } from "node:path";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { createQuickScanTestHarness } from "./cli/quick-scan-test-support.js";
import {
  linkIntoTests, lockedUnderLinks, nestedPnpmStore, paddedTestLink, publicAssets, sharedLibrary, versionedRoutes, writeShape, type TreeShape,
} from "./source-inventory-shapes.js";
import { productSourceInventory } from "./source-inventory.js";

// Each command is ended by a wall ceiling under the light suite's 30 s test timeout. The CPU budget is above it because
// jscpd and the compiler run on several cores.
const { run, cleanup } = createQuickScanTestHarness({ cpuBound: { budgetMs: 90_000, stallMs: 15_000, wallCeilingMs: 28_000 } });
// The harness's children inherit this process's environment.
const PATH_WITH_SCANNERS = process.env.PATH;
beforeAll(() => {
  process.env.PATH = [dirname(process.execPath), "/usr/bin", "/bin"].join(delimiter);
});
afterAll(() => {
  process.env.PATH = PATH_WITH_SCANNERS;
});
const cleanups: Array<() => void> = [];
afterEach(async () => {
  await cleanup();
  for (const undo of cleanups.splice(0).reverse()) undo();
});

function tree(shape: TreeShape): { root: string; out: string } {
  const base = mkdtempSync(join(tmpdir(), "harvey-inventory-pinned-"));
  cleanups.push(() => rmSync(base, { recursive: true, force: true }));
  const written = writeShape(base, shape);
  cleanups.push(written.unlock);
  return { root: written.root, out: join(base, "out.json") };
}

async function cli(name: string, args: readonly string[]): Promise<string> {
  const said = await run([join(import.meta.dirname, "cli", `${name}.ts`), ...args]);
  return `${said.stdout}\n${said.stderr}`;
}

/** The findings static-detect places in a file, and how many files it read as product source. */
async function staticDetect(shape: TreeShape): Promise<{ found: string[]; product: number }> {
  const { root, out } = tree(shape);
  const said = await cli("static-detect", [root, "--out", out]);
  const findings = JSON.parse(readFileSync(out, "utf8")) as Array<{ id: string; location: string }>;
  return {
    found: findings.filter((finding) => /\.ts:\d+$/.test(finding.location)).map((finding) => `${finding.id} ${finding.location}`).sort(),
    product: Number(/\((\d+) product source/.exec(said)?.[1]),
  };
}

describe("static-detect on linked trees (GitLab #3908)", () => {
  // 120 padding links write 12,000 exclusions, past the 10,000 PR 458 stopped at.
  it.each([20, 120])("reads product code linked into a test folder, beside %i other links", async (padding) => {
    expect(await staticDetect(paddedTestLink(padding))).toEqual({ found: ["M1EXC-01 app/api.ts:4"], product: 1 });
  });

  it.each(["v1", "v2"] as const)("finds both route paths when the folder that holds the route is %s", async (real) => {
    expect(await staticDetect(versionedRoutes(real))).toEqual({
      found: ["M1EXC-01 app/api/v1/users/route.ts:4", "M1EXC-02 app/api/v2/users/route.ts:4"],
      product: 2,
    });
  });

  it("keeps product code that only its link's name keeps out of the test paths", async () => {
    expect(await staticDetect(linkIntoTests)).toEqual({ found: ["M5EXC-01 src/app/pay.ts:4"], product: 1 });
  });

  // The two answers disagree today: the inventory leaves nothing out at the link's name, and the scan copy static-detect
  // reads does not hold it, with no row saying so (GitLab #3892). Fixing that changes the second expectation only.
  it("answers for a link into a nested pnpm store as it does today", async () => {
    const { root } = tree(nestedPnpmStore);

    expect(productSourceInventory(root).exclusionsFor("app/api.ts")).toEqual([]);
    expect(await staticDetect(nestedPnpmStore)).toEqual({ found: [], product: 0 });
  });
});

describe("the other commands on linked trees (GitLab #3908)", () => {
  // Root reads through mode 000, so there is no locked folder to disclose.
  it.skipIf(process.getuid?.() === 0)("finishes quick-scan over a locked folder met through links, and names each link", async () => {
    const { root, out } = tree(lockedUnderLinks(3));

    await cli("quick-scan", ["--dir", root, "--json", "--out", join(dirname(out), "report.json"), "--findings-out", out]);

    const unread = (JSON.parse(readFileSync(out, "utf8")) as Array<{ id: string; evidence: string }>).find((finding) => finding.id === "M1-UNREAD-00")!;
    for (const name of ["near/i0/locked/", "near/i1/locked/", "near/i2/locked/", "real/locked/"]) expect(unread.evidence).toContain(name);
  });

  // PR 458's tree is this one with 400 files in the library (12,810 exclusions; graded on this code, measured once by
  // hand). At 4 files the run fits this suite.
  it("grades M4 for seven apps that link one library", async () => {
    const { root, out } = tree(sharedLibrary(7, 4));

    await cli("quick-scan", ["--dir", root, "--json", "--out", out]);

    const report = JSON.parse(readFileSync(out, "utf8")) as { scorecard: { dimensions: Array<{ module: string; status: string; reason?: string }> } };
    const duplication = report.scorecard.dimensions.find((dimension) => dimension.module === "M4")!;
    expect(duplication.status, duplication.reason).toBe("graded");
  });

  it("leaves M8's source scope assessed when an asset folder is published through a link", async () => {
    const { root, out } = tree(publicAssets);

    const said = await cli("mutation-scan", [root, "--detect-only", "--out", out]);

    expect(said).toContain("test suite detected");
    expect(said).not.toContain("source scope is not assessed");
  });
});
