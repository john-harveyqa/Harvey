import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { EXTERNAL_CORPUS } from "../scan/external-corpus.js";

// GitLab #1399 criterion 3, at the operator-facing seam: corpus-drift against a pin that does not
// fetch must end in readable text and exit 1, not an uncaught Node stack trace carrying git's stderr
// as a Buffer of decimal bytes. `git fetch` is answered with GitHub's suspended-account refusal; every
// other git call is the real one, so the run reaches the clone exactly as it does in production.
// The stub, not the target, makes the pin unfetchable: the two pins that really were (flori-web,
// effective) are retired (2026-11-10), so a live corpus target stands in and its pin is read from the manifest.
describe("corpus-drift against an unfetchable pin (#1399)", () => {
  const scratches: string[] = [];
  afterEach(() => scratches.splice(0).forEach((dir) => rmSync(dir, { recursive: true, force: true })));

  const subject = EXTERNAL_CORPUS.find((t) => t.slug === "multi-tenant-starter")!;

  it("prints the cause and that it is a setup failure, exits 1, and prints no stack trace or byte dump", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-drift-pin-failure-"));
    scratches.push(root);
    const bin = join(root, "bin");
    const script = join(bin, "git");
    mkdirSync(bin);
    const refusal = "remote: Your account is suspended. Please visit https://support.github.com for more information.\\nfatal: unable to access 'https://github.com/o/r/': The requested URL returned error: 403";
    writeFileSync(script, `#!/bin/sh\nfor a in "$@"; do if [ "$a" = fetch ]; then printf '${refusal}\\n' >&2; exit 128; fi; done\nexec /usr/bin/git "$@"\n`);
    chmodSync(script, 0o755);
    const result = spawnSync(process.execPath, ["--import", "tsx", "src/cli/corpus-drift.ts", "--target", subject.slug, "--detect-only"], {
      cwd: process.cwd(),
      env: { ...process.env, PATH: `${bin}:${process.env.PATH ?? ""}`, HARVEY_CORPUS_CACHE_DIR: "" },
      encoding: "utf8",
      timeout: 50_000,
    });
    expect(result.status).toBe(1);
    expect(result.stderr).toContain(`corpus-drift: corpus pin ${subject.repo}@${subject.commit.slice(0, 8)} is not fetchable`);
    expect(result.stderr).toContain("the account that owns this repository is suspended");
    expect(result.stderr).toContain("setup failure of the pin, not drift");
    expect(result.stderr).not.toMatch(/Buffer|\d+, +\d+, +\d+, +\d+/);
    expect(result.stderr).not.toMatch(/^\s+at /m);
  });
});
