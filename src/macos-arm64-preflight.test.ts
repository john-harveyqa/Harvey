// The one invariant the GitHub #1799 hosted-preflight workflow test pinned that its GitLab
// replacement shares: the Seatbelt policy is exactly "(version 1)(allow default)(deny network*)",
// and the preflight fails when that policy does not deny the network. #1480 retired the GitHub
// test with its workflow; ci/gitlab/migration-map.json records the GitLab job as `partial` because
// the GitHub identity-envelope publisher and its embedded probe suite were not ported, so nothing
// here claims those.
//
// The script calls /usr/bin tools by absolute path on a macOS runner, so it is read, not executed.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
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
  if (!/^if \/usr\/bin\/sandbox-exec -f "\$profile" \/usr\/bin\/curl .*; then\n(?:.*\n)*?\s+exit 1\nfi$/m.test(script)) out.push("fails when the network is not denied");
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
    ["a denial probe that no longer fails the job", SCRIPT.replace("  exit 1\nfi", "  true\nfi"), "fails when the network is not denied"],
    ["the Apple Python shim", SCRIPT.replace("python=$(/usr/bin/xcrun --find python3)", "python=/usr/bin/python3"), "real Python resolver"],
  ])("fails for %s", (_name, mutated, expected) => {
    expect(errors(mutated)).toContain(expected);
  });
});
