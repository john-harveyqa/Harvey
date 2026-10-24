// The one invariant the GitHub #1799 hosted-preflight workflow test pinned that its GitLab
// replacement shares: the Seatbelt policy is exactly "(version 1)(allow default)(deny network*)",
// and the preflight fails when that policy does not deny the network. #1480 retired the GitHub
// test with its workflow; ci/gitlab/migration-map.json records the GitLab job as `partial` because
// the GitHub identity-envelope publisher and its embedded probe suite were not ported, so nothing
// here claims those.
//
// The script calls /usr/bin tools by absolute path on a macOS runner, so most of this file reads it.
// The behavioural block at the end executes it, and runs only on a macOS ARM64 host (skipped, and
// reported as skipped, anywhere else), because the denial it measures is Seatbelt's.

import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { parse } from "yaml";

const SCRIPT_PATH = "ci/gitlab/macos-arm64-preflight.sh";
const SCRIPT = readFileSync(join(process.cwd(), SCRIPT_PATH), "utf8");
/** The profile and digest the GitHub preflight bound three independent authorities to. */
const EXPECTED_PROFILE = "(version 1)\n(allow default)\n(deny network*)";
const EXPECTED_PROFILE_SHA256 = "9c5b74ccb7b1548dff667033de6f0b70fd71aa836247c164b64ba8bfdaeb4a3b";

/** The profile lines the script writes, from its `printf '%s\n' '…' … > "$profile"` line. */
function writtenProfile(script: string): string | undefined {
  const line = /^printf '%s\\n' (.+) > "\$profile"$/m.exec(script)?.[1];
  return line === undefined ? undefined : [...line.matchAll(/'([^']*)'/g)].map((m) => m[1]).join("\n");
}

function errors(script: string): string[] {
  const out: string[] = [];
  const profile = writtenProfile(script);
  if (profile !== EXPECTED_PROFILE) out.push("exact deny-network profile");
  if (createHash("sha256").update(profile ?? "").digest("hex") !== EXPECTED_PROFILE_SHA256) out.push("profile digest");
  // A probe that merely fails proves nothing (an offline runner, a dead host and a profile that
  // denies nothing all fail it): it must succeed outside Seatbelt, then fail with EPERM inside.
  if (!/^if control != 0:\n\s+sys\.exit\(/m.test(script)) out.push("positive control outside Seatbelt");
  if (!/^if denied != 3:\n\s+sys\.exit\(/m.test(script)) out.push("fails unless Seatbelt returns EPERM");
  if (!script.includes("except PermissionError: sys.exit(3)")) out.push("EPERM is the denial signal");
  if (!script.includes('python=$(/usr/bin/xcrun --find python3)')) out.push("real Python resolver");
  if (!script.includes('test "$(/usr/bin/uname -m)" = "arm64"')) out.push("ARM64 runner");
  if (!/^set -euo pipefail$/m.test(script)) out.push("fail-fast shell");
  return out;
}

describe("GitLab macOS ARM64 capability preflight (#1799 invariant, ported by #1480)", () => {
  it("writes the exact deny-network profile and fails when it does not deny the network", () => {
    expect(errors(SCRIPT)).toEqual([]);
  });

  it("is the script the macos:arm64-capability-preflight job runs", () => {
    const pipeline = parse(readFileSync(join(process.cwd(), ".gitlab-ci.yml"), "utf8")) as Record<string, { script?: string[] }>;
    expect(pipeline["macos:arm64-capability-preflight"]?.script).toEqual([SCRIPT_PATH]);
  });

  it.each([
    ["a widened profile", SCRIPT.replace("'(deny network*)'", "'(deny network-outbound)'"), "exact deny-network profile"],
    ["a denial probe that no longer fails the job", SCRIPT.replace("if denied != 3:", "if False:"), "fails unless Seatbelt returns EPERM"],
    ["a probe with no positive control", SCRIPT.replace("if control != 0:", "if False:"), "positive control outside Seatbelt"],
    ["a probe that treats any failure as denial", SCRIPT.replace("except PermissionError: sys.exit(3)", "except PermissionError: sys.exit(4)"), "EPERM is the denial signal"],
    ["the Apple Python shim", SCRIPT.replace("python=$(/usr/bin/xcrun --find python3)", "python=/usr/bin/python3"), "real Python resolver"],
  ])("fails for %s", (_name, mutated, expected) => {
    expect(errors(mutated)).toContain(expected);
  });
});

// Measured, not read: the 2026-10-23 defect was a preflight that printed "Seatbelt denial" and exited
// 0 with NO deny rule in the profile, because curl failed for an unrelated reason.
describe.skipIf(process.platform !== "darwin" || process.arch !== "arm64")("macOS preflight behaviour (macOS ARM64 only)", () => {
  function run(script: string): { status: number | null; stdout: string; stderr: string } {
    const dir = mkdtempSync(join(tmpdir(), "harvey-macos-preflight-"));
    try {
      const path = join(dir, "preflight.sh");
      writeFileSync(path, script, { mode: 0o755 });
      const env = { PATH: process.env.PATH ?? "/usr/bin:/bin", CI_PIPELINE_SOURCE: "web", CI_COMMIT_BRANCH: "main", CI_DEFAULT_BRANCH: "main" };
      const result = spawnSync("/bin/bash", [path], { env, encoding: "utf8", timeout: 30_000 });
      return { status: result.status, stdout: result.stdout, stderr: result.stderr };
    } finally { rmSync(dir, { recursive: true, force: true }); }
  }

  it("passes on a host where Seatbelt denies the network", () => {
    const result = run(SCRIPT);
    expect(result.stderr).toBe("");
    expect(result.status).toBe(0);
    expect(result.stdout).toContain("Seatbelt denial");
  });

  it("fails when the profile denies nothing", () => {
    const result = run(SCRIPT.replace(" '(deny network*)'", ""));
    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain("Seatbelt network denial did not fire");
  });

  it("fails when the probe cannot connect even without Seatbelt (an offline runner)", () => {
    const result = run(SCRIPT.replace("listener.listen(1)", "pass"));
    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain("would pass vacuously");
  });

  it("fails when sandbox-exec rejects the profile instead of denying", () => {
    const result = run(SCRIPT.replace("(deny network*)", "(deny bogusop*)"));
    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain("did not fire");
  });
});
