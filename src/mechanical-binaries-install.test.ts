// The GitLab mechanical-binaries installer (ci/gitlab/install-mechanical-binaries.sh), held to the
// two properties the GitHub composite action it replaced was guarded for (#1480 ported these from
// src/mechanical-binaries-cache.test.ts, which read .github/actions/mechanical-binaries):
//
//   #1516 — every scanner must resolve from the tree the installer populated, not from whatever a
//   runner image happens to have on PATH. The 2026-07-29 outage was a semgrep that "existed" only
//   as a system install, so `command -v` passed while the tool the jobs used was missing.
//   #1978 — TruffleHog must be the exact release whose output the captured fixtures vouch for, from
//   a versioned release URL, and the installed binary must report that identity.
//
// The GitHub cache-save ordering guards were retired with the action. Since GitLab #1809 the installer
// does keep the release assets it downloads where a GitLab cache can carry them to the next job, and
// trusts a kept file only when its SHA-256 matches the pin (the "#1809" block below runs that code).
//
// The completeness check is EXECUTED, not paraphrased: the installer's tail (everything from the
// PATH export on) is run against fixture trees, so the assertion is about the shipped shell.

import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { GITLEAKS_PINNED_VERSION, SEMGREP_PINNED_VERSION, TRUFFLEHOG_PINNED_VERSION } from "./scan/fixture-drift-contracts.js";

const INSTALLER = readFileSync(join(process.cwd(), "ci", "gitlab", "install-mechanical-binaries.sh"), "utf8");
const TOOLS = ["semgrep", "trufflehog", "osv-scanner", "gitleaks"];

const pinned = (name: string): string | undefined => new RegExp(String.raw`^readonly ${name}_version=(\S+)$`, "m").exec(INSTALLER)?.[1];

/** The installer's verification tail, from the PATH export to the end. */
function verificationTail(text = INSTALLER): string {
  const start = text.indexOf('export PATH="$bin_dir:$PATH"');
  if (start === -1) throw new Error("install-mechanical-binaries.sh no longer exports its bin dir onto PATH — this guard is not reading the shipped check");
  return text.slice(start);
}

/** A bin dir holding `present`, each printing a version (TruffleHog prints `trufflehogOutput`). */
function tree(present: string[], options: { executable?: string[]; trufflehogOutput?: string } = {}): string {
  const dir = mkdtempSync(join(tmpdir(), "harvey-mech-install-"));
  for (const tool of present) {
    const output = tool === "trufflehog" ? (options.trufflehogOutput ?? `trufflehog ${pinned("trufflehog")}`) : `${tool} 1.0`;
    writeFileSync(join(dir, tool), `#!/bin/sh\nprintf '%s\\n' '${output}'\n`);
    if ((options.executable ?? present).includes(tool)) chmodSync(join(dir, tool), 0o755);
  }
  return dir;
}

/** Runs the shipped tail with `bin_dir` and the pinned TruffleHog version, `pathDir` fronting PATH. */
function verify(binDir: string, pathDir?: string, tail = verificationTail()): { status: number; out: string } {
  const script = `set -euo pipefail\nbin_dir=${JSON.stringify(binDir)}\ntrufflehog_version=${JSON.stringify(pinned("trufflehog"))}\n${tail}`;
  try {
    const out = execFileSync("bash", ["-c", script], {
      encoding: "utf8",
      stdio: "pipe",
      env: { ...process.env, PATH: `${pathDir ? `${pathDir}:` : ""}${process.env["PATH"]}` },
    });
    return { status: 0, out };
  } catch (error) {
    const err = error as { status?: number; stdout?: string; stderr?: string };
    return { status: err.status ?? 1, out: `${err.stdout ?? ""}${err.stderr ?? ""}` };
  } finally {
    rmSync(binDir, { recursive: true, force: true });
  }
}

describe("#1516 the GitLab installer proves every scanner resolves from its own tree", () => {
  it("passes a tree holding all four, executable, with the pinned TruffleHog identity", () => {
    const r = verify(tree(TOOLS));
    expect(r.status, r.out).toBe(0);
    expect(r.out).toContain("Mechanical binaries installed and executable");
  });

  it("fails when a tool resolves only from a system location, not from the installed tree", () => {
    const system = tree(["semgrep"]);
    try {
      const r = verify(tree(["trufflehog", "osv-scanner", "gitleaks"]), system);
      expect(r.status, r.out).not.toBe(0);
    } finally {
      rmSync(system, { recursive: true, force: true });
    }
  });

  it("fails on a present-but-not-executable entry, the dangling-shim case", () => {
    const r = verify(tree(TOOLS, { executable: ["semgrep", "trufflehog", "gitleaks"] }));
    expect(r.status, r.out).not.toBe(0);
  });

  it("checks every tool the installer installs, so a fifth binary cannot be added past the guard", () => {
    const loop = /^for binary in ([^;]+); do$/m.exec(verificationTail())?.[1]?.trim().split(/\s+/).sort();
    expect(loop).toEqual([...TOOLS].sort());
  });

  it("the completeness guard is load-bearing: without its tree check a system-only tool passes", () => {
    const weakened = verificationTail().replace('  test -x "$bin_dir/$binary"\n', "").replaceAll('"$bin_dir/$binary"', '"$binary"');
    const system = tree(["semgrep"]);
    try {
      expect(verify(tree(["trufflehog", "osv-scanner", "gitleaks"]), system, weakened).status).toBe(0);
    } finally {
      rmSync(system, { recursive: true, force: true });
    }
  });
});

describe("#1978 the GitLab installer installs the scanner versions the fixtures vouch for", () => {
  it("pins TruffleHog, Semgrep and Gitleaks to the captured fixture versions", () => {
    expect(pinned("trufflehog")).toBe(TRUFFLEHOG_PINNED_VERSION);
    expect(pinned("semgrep")).toBe(SEMGREP_PINNED_VERSION);
    expect(pinned("gitleaks")).toBe(GITLEAKS_PINNED_VERSION);
  });

  it("downloads an exact TruffleHog release instead of the mutable main-branch installer", () => {
    expect(INSTALLER).toContain("trufflehog/releases/download/v${trufflehog_version}/trufflehog_${trufflehog_version}_linux_${trufflehog_arch}.tar.gz");
    expect(INSTALLER).not.toContain("raw.githubusercontent.com/trufflesecurity/trufflehog/main");
  });

  it("rejects an installed TruffleHog that reports a different identity", () => {
    for (const output of ["trufflehog 0.0.0", "trufflehog", "not a trufflehog version"]) {
      const r = verify(tree(TOOLS, { trufflehogOutput: output }));
      expect(r.status, `${output}: ${r.out}`).not.toBe(0);
    }
  });
});

// M3's full tier needs the `vitals` plugin, which heavy:conservation installs through
// ci/gitlab/install-vitals.sh. MEASURED 2026-10-22 (#1480): that script pinned a 42-character
// "revision" against https://github.com/openai/vitals.git, which refuses anonymous git, so the
// job would have died before scoring; the GitHub workflow it replaced fetched chopratejas/vitals at
// 9c580c81…. A git object id is 40 hex characters, so the malformed pin is checkable offline.
describe("the GitLab vitals installer pins a fetchable commit", () => {
  const VITALS = readFileSync(join(process.cwd(), "ci", "gitlab", "install-vitals.sh"), "utf8");
  const revisionErrors = (text: string): string[] => {
    const errors: string[] = [];
    if (!/^readonly vitals_revision=[0-9a-f]{40}$/m.test(text)) errors.push("40-hex commit pin");
    if (!text.includes("https://github.com/chopratejas/vitals.git")) errors.push("public upstream");
    if (!/\bfetch --depth=1 origin "\$vitals_revision"/.test(text)) errors.push("fetches the pin itself");
    return errors;
  };

  it("pins a full commit id of the public upstream and fetches exactly it", () => {
    expect(revisionErrors(VITALS)).toEqual([]);
  });

  it("fails for the malformed pin and the unreadable upstream it shipped with", () => {
    const shipped = VITALS.replace(/^readonly vitals_revision=\S+$/m, "readonly vitals_revision=109c580c8160c7c58cbf2cef821a8d92cfcbb2fd62")
      .replace("chopratejas/vitals", "openai/vitals");
    expect(revisionErrors(shipped)).toEqual(["40-hex commit pin", "public upstream"]);
  });
});

// GitLab #1809: github.com answered 504 on two nights running and every heavy job died at the first
// download, with no retry and no cache. These cases EXECUTE the shipped fetch_asset
// (ci/gitlab/fetch-release-asset.sh) against a stand-in curl, so each says what the job would do.
describe("#1809 the installer retries a failed download, caches the asset, and trusts only a matching checksum", () => {
  const HELPER = join(process.cwd(), "ci", "gitlab", "fetch-release-asset.sh");
  const BODY = "pinned release asset bytes\n";
  const SHA = createHash("sha256").update(BODY).digest("hex");
  const URL = "https://example.invalid/releases/download/v1/asset.tar.gz";

  /** A curl that answers 504 for its first `fails` calls (leaving a half-written file, as a dropped
   *  connection does), then writes `body`; it counts its calls. */
  function fixture(): { dir: string; asset: string; calls: () => number } {
    const dir = mkdtempSync(join(tmpdir(), "harvey-fetch-asset-"));
    mkdirSync(join(dir, "bin"));
    writeFileSync(join(dir, "bin", "curl"), `#!/usr/bin/env bash
out=""; while [ "$#" -gt 0 ]; do case "$1" in --output) out="$2"; shift ;; esac; shift; done
n=$(( $(cat "${join(dir, "calls")}" 2>/dev/null || echo 0) + 1 )); echo "$n" > "${join(dir, "calls")}"
if [ "$n" -le "${"${FAKE_CURL_FAILS:-0}"}" ]; then
  printf 'half' > "$out"
  echo "curl: (22) The requested URL returned error: 504" >&2
  exit 22
fi
printf '%s' "${"${FAKE_CURL_BODY}"}" > "$out"
`, { mode: 0o755 });
    return { dir, asset: join(dir, "downloads", "asset.tar.gz"), calls: () => (existsSync(join(dir, "calls")) ? Number(readFileSync(join(dir, "calls"), "utf8")) : 0) };
  }

  function fetch(f: { dir: string; asset: string }, env: Record<string, string> = {}, sha = SHA): { status: number; out: string } {
    mkdirSync(join(f.dir, "downloads"), { recursive: true });
    const r = spawnSync("bash", ["-euo", "pipefail", "-c", `source ${JSON.stringify(HELPER)}; fetch_asset ${JSON.stringify(URL)} ${JSON.stringify(f.asset)} ${sha}`], {
      encoding: "utf8",
      env: { ...process.env, PATH: `${join(f.dir, "bin")}:${process.env["PATH"]}`, HARVEY_DOWNLOAD_RETRY_DELAY: "0", FAKE_CURL_BODY: BODY, ...env },
    });
    return { status: r.status ?? 1, out: `${r.stdout}${r.stderr}` };
  }

  const withFixture = (body: (f: ReturnType<typeof fixture>) => void): void => {
    const f = fixture();
    try { body(f); } finally { rmSync(f.dir, { recursive: true, force: true }); }
  };

  it("passes when the host answers 504 twice and then serves the asset", () => withFixture((f) => {
    const r = fetch(f, { FAKE_CURL_FAILS: "2" });
    expect(r.status, r.out).toBe(0);
    expect(f.calls()).toBe(3);
    expect(readFileSync(f.asset, "utf8")).toBe(BODY);
    expect(existsSync(`${f.asset}.partial`)).toBe(false);
    expect(r.out).toContain("retrying in");
  }));

  it("still fails, naming the URL, when every attempt fails, after exactly the bounded number of attempts", () => withFixture((f) => {
    const r = fetch(f, { FAKE_CURL_FAILS: "999", HARVEY_DOWNLOAD_ATTEMPTS: "4" });
    expect(r.status, r.out).not.toBe(0);
    expect(f.calls()).toBe(4);
    expect(r.out).toContain(`Download of asset.tar.gz failed after 4 attempt(s): ${URL}`);
    expect(existsSync(f.asset)).toBe(false);
    expect(existsSync(`${f.asset}.partial`)).toBe(false);
  }));

  it("stops retrying once the shared time budget is spent, even with attempts left", () => withFixture((f) => {
    const r = fetch(f, { FAKE_CURL_FAILS: "999", HARVEY_DOWNLOAD_BUDGET: "0" });
    expect(r.status, r.out).not.toBe(0);
    expect(f.calls()).toBe(1);
  }));

  it("fails at once, without a retry, when a complete download is not the pinned asset", () => withFixture((f) => {
    const r = fetch(f, { FAKE_CURL_BODY: "a different file" });
    expect(r.status, r.out).not.toBe(0);
    expect(f.calls()).toBe(1);
    expect(r.out).toContain("Checksum mismatch for asset.tar.gz");
    expect(existsSync(f.asset)).toBe(false);
  }));

  it("uses a cached asset whose checksum matches and never calls curl", () => withFixture((f) => {
    mkdirSync(join(f.dir, "downloads"), { recursive: true });
    writeFileSync(f.asset, BODY);
    const r = fetch(f, { FAKE_CURL_FAILS: "999" });
    expect(r.status, r.out).toBe(0);
    expect(f.calls()).toBe(0);
    expect(r.out).toContain("Using the cached asset.tar.gz");
  }));

  it("discards a truncated or corrupted cache entry and downloads the asset again instead of using it", () => {
    for (const damaged of ["pinned release", "", "tampered bytes of the same sort\n"]) withFixture((f) => {
      mkdirSync(join(f.dir, "downloads"), { recursive: true });
      writeFileSync(f.asset, damaged);
      const r = fetch(f);
      expect(r.status, `${JSON.stringify(damaged)}: ${r.out}`).toBe(0);
      expect(f.calls()).toBe(1);
      expect(readFileSync(f.asset, "utf8")).toBe(BODY);
      expect(r.out).toContain("fails its checksum; discarding it");
    });
  });

  it("a damaged cache entry whose replacement download also fails still fails the job", () => withFixture((f) => {
    mkdirSync(join(f.dir, "downloads"), { recursive: true });
    writeFileSync(f.asset, "truncated");
    const r = fetch(f, { FAKE_CURL_FAILS: "999", HARVEY_DOWNLOAD_ATTEMPTS: "2" });
    expect(r.status, r.out).not.toBe(0);
    expect(existsSync(f.asset)).toBe(false);
  }));

  it("routes every download of the installer through fetch_asset and pins both architectures of every asset", () => {
    const code = INSTALLER.split("\n").filter((line) => !line.trimStart().startsWith("#")).join("\n");
    expect(code).not.toMatch(/\bcurl\b/);
    expect(code.match(/^fetch_asset /gm)).toHaveLength(3);
    expect(code).toContain('source "${BASH_SOURCE[0]%/*}/fetch-release-asset.sh"');
    expect(INSTALLER.match(/_sha256=[0-9a-f]{64}\b/g)).toHaveLength(6);
    // The extraction reads the checked copy in the download directory, never a byte stream straight off the network.
    expect(code).not.toMatch(/\|\s*tar\b/);
  });
});
