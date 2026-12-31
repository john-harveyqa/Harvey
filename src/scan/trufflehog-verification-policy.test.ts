import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { TRUFFLEHOG_PINNED_VERSION } from "./fixture-drift-contracts.js";
import { truffleHogPasses } from "./secrets.js";
import { TRUFFLEHOG_DETECTOR_LIST } from "./trufflehog-detectors.js";
import {
  CANARY_CREDENTIALS,
  CONNECT_TO_HOST_DETECTORS,
  connectToHostDetectors,
  freeScanCredentialTesting,
  vendorVerifiedDetectors,
} from "./trufflehog-verification-policy.js";

// GitLab #2909 (operator ruling 2026-12-13): the free scan must not test a credential by connecting to a host named
// in the client's code. These rows read the argv the scanner hands TruffleHog, and pin the classification to the
// detector list of the TruffleHog release Harvey installs.

const includeList = (args: readonly string[]): string[] | undefined => {
  const flag = args.find((a) => a.startsWith("--include-detectors="));
  return flag === undefined ? undefined : flag.slice("--include-detectors=".length).split(",");
};
const verifies = (args: readonly string[]): boolean => !args.includes("--no-verification");

// SHA-256 of src/scan/trufflehog-detectors.ts's detector types joined by newlines: the list CONNECT_TO_HOST_DETECTORS
// was reviewed against (TruffleHog 3.97.0, 861 types). Re-pin only after classifying every type the new list adds.
const CLASSIFIED_DETECTOR_LIST_SHA256 = "4ea936337dd82e3f3aad516cc1056f466721c228d94462ecd568db65d9dcaa1b";

describe("the detector list the policy classifies (GitLab #2909)", () => {
  it("is the list of the TruffleHog release Harvey pins and installs", () => {
    expect(TRUFFLEHOG_DETECTOR_LIST.trufflehogVersion).toBe(TRUFFLEHOG_PINNED_VERSION);
  });

  it("is the list the classification was reviewed against: a detector a new release adds fails here until it is classified", () => {
    const digest = createHash("sha256").update(TRUFFLEHOG_DETECTOR_LIST.detectorTypes.join("\n")).digest("hex");
    expect(digest, "src/scan/trufflehog-detectors.ts changed: read each added detector's verification code, list the ones that connect to a host named in the scanned text in CONNECT_TO_HOST_DETECTORS, then re-pin CLASSIFIED_DETECTOR_LIST_SHA256").toBe(CLASSIFIED_DETECTOR_LIST_SHA256);
  });

  it("names every connect-to-host detector, so none of them is a typo TruffleHog would refuse or skip", () => {
    const listed = new Set<string>(TRUFFLEHOG_DETECTOR_LIST.detectorTypes);
    expect(connectToHostDetectors().filter((name) => !listed.has(name))).toEqual([]);
  });

  it("splits every listed detector into exactly one of vendor-verified and connect-to-host", () => {
    const vendor = vendorVerifiedDetectors();
    const connect = connectToHostDetectors();
    expect(vendor.filter((name) => connect.includes(name))).toEqual([]);
    expect([...vendor, ...connect].sort()).toEqual([...TRUFFLEHOG_DETECTOR_LIST.detectorTypes].sort());
  });

  it("gives every connect-to-host entry a reason that names the detector source it was read from", () => {
    for (const [name, entry] of Object.entries(CONNECT_TO_HOST_DETECTORS)) expect(entry.reason, name).toMatch(/^pkg\/detectors\/\S+ /);
  });

  it("holds the database detectors the ruling names back from free verification", () => {
    for (const name of ["Postgres", "MongoDB", "SQLServer", "JDBC", "Redis", "FTP", "URI", "LDAP", "RabbitMQ"]) expect(Object.hasOwn(CONNECT_TO_HOST_DETECTORS, name), name).toBe(true);
  });
});

describe("TruffleHog argv per engagement tier (GitLab #2909)", () => {
  const dir = "/scan/target";

  it("paid: the source, history and bundle argv every scan ran before GitLab #2909, unchanged", () => {
    expect(truffleHogPasses(dir, "filesystem", "paid")).toEqual([{ untested: false, args: ["--no-update", "filesystem", "--only-verified", "--json", dir] }]);
    expect(truffleHogPasses(dir, "git", "paid")).toEqual([{ untested: false, args: ["--no-update", "git", "--only-verified", "--json", `file://${dir}`] }]);
  });

  it.each(["filesystem", "git"] as const)("free %s: no run that may verify includes a connect-to-host detector", (source) => {
    const passes = truffleHogPasses(dir, source, "free");
    const connect = new Set(connectToHostDetectors());
    for (const pass of passes.filter((p) => verifies(p.args))) {
      const included = includeList(pass.args);
      // A verifying run with no include list runs TruffleHog's whole default set, the connect-to-host detectors too.
      expect(included, pass.args.slice(0, 4).join(" ")).toBeDefined();
      expect(included!.filter((name) => connect.has(name))).toEqual([]);
      expect(pass.args.some((a) => a.startsWith("--exclude-detectors"))).toBe(false);
    }
  });

  it.each(["filesystem", "git"] as const)("free %s: the connect-to-host detectors still run, without verification, and are reported untested", (source) => {
    const passes = truffleHogPasses(dir, source, "free");
    const untested = passes.filter((p) => p.untested);
    expect(untested).toHaveLength(1);
    expect(untested[0]!.args).toEqual(expect.arrayContaining(["--no-update", source, "--no-verification", "--results=unverified", "--json"]));
    expect(untested[0]!.args).not.toContain("--only-verified");
    expect(includeList(untested[0]!.args)).toEqual(connectToHostDetectors());
    const verified = passes.filter((p) => !p.untested);
    expect(verified.map((p) => includeList(p.args))).toEqual([vendorVerifiedDetectors()]);
    expect(verified[0]!.args).toContain("--only-verified");
    expect(passes.every((p) => p.args[0] === "--no-update" && p.args.at(-1) === (source === "git" ? `file://${dir}` : dir))).toBe(true);
  });
});

describe("freeScanCredentialTesting(), the fact the site's production-contact wording is tested against (GitLab #2909)", () => {
  const FREE_SCAN_CREDENTIAL_TESTING = freeScanCredentialTesting();
  it("lists every connect-to-host detector under exactly one untested kind, with a label", () => {
    const listed = FREE_SCAN_CREDENTIAL_TESTING.reportedFoundNotTested.flatMap((group) => [...group.detectors]);
    expect(listed.sort()).toEqual(connectToHostDetectors());
    for (const group of FREE_SCAN_CREDENTIAL_TESTING.reportedFoundNotTested) {
      expect(group.label.length, group.kind).toBeGreaterThan(0);
      expect(group.detectors.length, group.kind).toBeGreaterThan(0);
    }
    expect(FREE_SCAN_CREDENTIAL_TESTING.reportedFoundNotTested.find((group) => group.kind === "database")?.detectors).toContain("Postgres");
  });

  it("counts the vendor-verified detectors the free scan's argv names", () => {
    expect(FREE_SCAN_CREDENTIAL_TESTING.testedDetectorCount).toBe(includeList(truffleHogPasses("/d", "filesystem", "free").find((p) => !p.untested)!.args)!.length);
    expect(FREE_SCAN_CREDENTIAL_TESTING.trufflehogVersion).toBe(TRUFFLEHOG_PINNED_VERSION);
  });
});

// Security review 108-S1-1: the generated list once missed TruffleHog's AWS detectors, so the free scan, which runs only
// the detectors it names, ran no AWS detector at all. This guard does not read the generated list: it holds the two
// free runs' --include-detectors lists to what the pinned binary itself reports on a probe corpus.
//
// The corpus is made-up values assembled from fragments when the test runs, so no credential-shaped literal is
// committed. One line set per detector: AWS (key id and secret), AWSSessionKey (an ASIA id, a secret and a session
// token carrying the marker its detector checks for), Github (a classic token) and Postgres (a URL on a .invalid host).
function probeCorpus(): string {
  const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  const upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const chars = (set: string, n: number, seed: number): string => {
    let s = seed >>> 0;
    let out = "";
    for (let i = 0; i < n; i++) {
      s = (Math.imul(s, 1103515245) + 12345) >>> 0;
      out += set[(s >>> 16) % set.length];
    }
    return out;
  };
  const dir = mkdtempSync(join(tmpdir(), "harvey-trufflehog-defaults-"));
  writeFileSync(join(dir, "config.txt"), [
    `aws_access_key_id = ${"AK" + "IA" + chars(upper, 16, 1)}`,
    `aws_secret_access_key = ${chars(alnum, 40, 2)}`,
    `aws_session_id = ${"AS" + "IA" + chars(upper, 16, 3)}`,
    `aws_session_secret = ${chars(alnum, 40, 4)}`,
    `aws_session_token = ${chars(alnum, 60, 5) + "YX" + "dz" + chars(alnum, 60, 8)}`,
    `github = ${"gh" + "p_" + chars(alnum, 36, 6)}`,
    `db = ${"postgres" + "://app" + ":" + chars(alnum, 16, 7) + "@" + "db.example.invalid:5432/app"}`,
    "",
  ].join("\n"));
  return dir;
}

// MEASURED 2026-12-14 with the pinned TruffleHog 3.97.0, offline (--no-update --no-verification, every proxy variable
// pointed at a closed local port): the detector names the default run (no --include-detectors) reports on probeCorpus().
// The live row below re-measures it wherever that release is installed.
const DEFAULT_RUN_ON_PROBE_CORPUS = ["AWS", "AWSSessionKey", "Github", "Postgres"];

const freeIncludeLists = (): string[][] => truffleHogPasses("/d", "filesystem", "free").map((p) => includeList(p.args)!);

describe("the free runs cover every detector the pinned TruffleHog runs by default (security review 108-S1-1)", () => {
  it("names, between its two runs, every detector the pinned binary's default run reports on the probe corpus", () => {
    const named = new Set(freeIncludeLists().flat());
    expect(DEFAULT_RUN_ON_PROBE_CORPUS.filter((name) => !named.has(name))).toEqual([]);
  });

  /** The detector names the installed release reports for `dir`, with every request pointed at a closed port. */
  const names = (dir: string, extra: string[]): string[] => {
    const offline = { PATH: process.env.PATH, HOME: dir, HTTPS_PROXY: "http://127.0.0.1:9", HTTP_PROXY: "http://127.0.0.1:9", ALL_PROXY: "http://127.0.0.1:9", NO_PROXY: "" };
    const run = spawnSync("trufflehog", ["filesystem", dir, "--no-update", "--no-verification", "--results=unverified", "--json", ...extra], { encoding: "utf8", env: offline });
    expect(run.status, run.stderr).toBe(0);
    return [...new Set(run.stdout.split("\n").filter(Boolean).map((line) => (JSON.parse(line) as { DetectorName: string }).DetectorName))].sort();
  };

  const installed = spawnSync("trufflehog", ["--version"], { encoding: "utf8" });
  const pinnedInstalled = installed.status === 0 && `${installed.stdout}${installed.stderr}`.includes(`trufflehog ${TRUFFLEHOG_PINNED_VERSION}`);
  it.skipIf(!pinnedInstalled)("the installed pinned release reports the measured names, and the two free runs together report the same", () => {
    const dir = probeCorpus();
    try {
      const all = names(dir, []);
      expect(all).toEqual(DEFAULT_RUN_ON_PROBE_CORPUS);
      const free = freeIncludeLists().flatMap((list) => names(dir, [`--include-detectors=${list.join(",")}`]));
      expect([...new Set(free)].sort()).toEqual(all);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  // GitLab#3519: a made-up credential the tool does not recognise tests nothing, so every hit of that detector would be
  // discarded on every machine.
  it.skipIf(!pinnedInstalled)("the installed pinned release recognises each made-up credential's shape", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-trufflehog-canary-"));
    try {
      for (const [detector, { prefix, length }] of Object.entries(CANARY_CREDENTIALS)) {
        writeFileSync(join(dir, `${detector}.txt`), `${detector.toLowerCase()}_token = ${prefix}${"x7Kq2Vb9Lm4Rt6Wz8Yc3".repeat(2).slice(0, length)}\n`);
      }
      expect(names(dir, [])).toEqual(Object.keys(CANARY_CREDENTIALS).sort());
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
