import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { CLI, createQuickScanTestHarness } from "./quick-scan-test-support.js";

// GitLab #1567: `quick-scan <path>` used to ignore the path and scan the cwd, exit 0, wrong tree.
describe("quick-scan CLI: a positional path is refused, never ignored (#1567)", () => {
  const { run, cleanup } = createQuickScanTestHarness();
  afterEach(cleanup);

  it("exits 2 naming --dir and the stray path", async () => {
    const empty = mkdtempSync(join(tmpdir(), "harvey-quick-positional-"));
    try {
      const failure = await run([CLI, empty, "--json"]).then(() => undefined, (e: unknown) => String(e));
      expect(failure).toContain("exit 2");
      expect(failure).toContain("--dir");
      expect(failure).toContain(empty);
    } finally {
      rmSync(empty, { recursive: true, force: true });
    }
  });
});
