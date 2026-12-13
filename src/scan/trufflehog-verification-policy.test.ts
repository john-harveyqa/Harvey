import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { TRUFFLEHOG_PINNED_VERSION } from "./fixture-drift-contracts.js";
import { truffleHogPasses } from "./secrets.js";
import { TRUFFLEHOG_DETECTOR_LIST } from "./trufflehog-detectors.js";
import {
  CONNECT_TO_HOST_DETECTORS,
  connectToHostDetectors,
  FREE_SCAN_CREDENTIAL_TESTING,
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
// was reviewed against (TruffleHog 3.97.0, 859 types). Re-pin only after classifying every type the new list adds.
const CLASSIFIED_DETECTOR_LIST_SHA256 = "7b8c05f8fe9012d32f62653838bce3254dd3ee30fc9475f64cab1fa9f97ff54d";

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
    expect(truffleHogPasses("filesystem", dir, "paid")).toEqual([{ untested: false, args: ["--no-update", "filesystem", "--only-verified", "--json", dir] }]);
    expect(truffleHogPasses("git", dir, "paid")).toEqual([{ untested: false, args: ["--no-update", "git", "--only-verified", "--json", `file://${dir}`] }]);
  });

  it.each(["filesystem", "git"] as const)("free %s: no run that may verify includes a connect-to-host detector", (source) => {
    const passes = truffleHogPasses(source, dir, "free");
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
    const passes = truffleHogPasses(source, dir, "free");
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

describe("FREE_SCAN_CREDENTIAL_TESTING, the fact the site's production-contact wording is tested against (GitLab #2909)", () => {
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
    expect(FREE_SCAN_CREDENTIAL_TESTING.testedDetectorCount).toBe(includeList(truffleHogPasses("filesystem", "/d", "free").find((p) => !p.untested)!.args)!.length);
    expect(FREE_SCAN_CREDENTIAL_TESTING.trufflehogVersion).toBe(TRUFFLEHOG_PINNED_VERSION);
  });
});
