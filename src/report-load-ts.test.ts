import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { readEntriesSafe } from "./fs-walk.js";
// @ts-expect-error -- plain .mjs renderer helper, no type declarations
import { loadTs } from "../report-template/load-ts.mjs";

// GitLab #1408: every run-audit child imports the renderer, and the renderer used to load its src/
// contracts through tsImport(), which evaluates each graph again in a private loader. Under a host
// that already compiles TypeScript the renderer must reuse the host's module instances instead.
const RENDERER_DIR = new URL("../report-template/", import.meta.url);

describe("renderer TypeScript loading (GitLab #1408)", () => {
  it("reuses the host loader's module instance instead of evaluating a second copy", async () => {
    const viaRenderer = await loadTs("../src/cwe-map.ts", RENDERER_DIR.href);
    expect(viaRenderer).toBe(await import("./cwe-map.js"));
  });

  it("routes every renderer TypeScript import through the shared loader", () => {
    const direct = readEntriesSafe(fileURLToPath(RENDERER_DIR)).entries.map((entry) => entry.name)
      .filter((name) => name.endsWith(".mjs") && name !== "load-ts.mjs")
      .filter((name) => /\btsImport\b/.test(readFileSync(new URL(name, RENDERER_DIR), "utf8")));
    expect(direct).toEqual([]);
  });
});
