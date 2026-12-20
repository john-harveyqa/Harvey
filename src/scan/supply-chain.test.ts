import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { readNamesSafe } from "../fs-walk.js";
import type { DependencyMetadataEvidence } from "../findings.js";
import { licenseCandidateIdentity, parsePackageLock, parsePnpmLock, parseYarnLock, type LicenseCandidate, type LicenseScope } from "../sbom.js";
import { checkDependencyInstallScripts, checkInstallScripts, checkKnownIoc, checkLicenseCompliance, checkLockfilePresence, checkNonRegistryDependencies, checkSlopsquat, checkTyposquat, checkUnpinnedDependencies, classifyLicense, licenseCoverageFinding, NETWORK_SKIPPED_REASON, slopsquatCoverageFinding, supplyChainScopeFinding } from "./supply-chain.js";

const metadataCacheRead = vi.hoisted(() => ({ pause: undefined as Promise<void> | undefined }));
vi.mock("node:fs/promises", async (importOriginal) => {
  const original = await importOriginal<typeof import("node:fs/promises")>();
  const readFile: typeof original.readFile = (...args: unknown[]) => {
    const pause = metadataCacheRead.pause;
    metadataCacheRead.pause = undefined;
    const read = () => Reflect.apply(original.readFile, original, args);
    return pause ? pause.then(read) : read();
  };
  return { ...original, readFile };
});

describe("checkTyposquat", () => {
  it("flags a name one edit from a popular package", () => {
    const findings = checkTyposquat(["expres", "react"]);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.title).toContain("expres");
    expect(findings[0]?.precisionTier).toBe("review");
  });

  it("does not flag an exact popular-package match", () => {
    expect(checkTyposquat(["express", "react"])).toEqual([]);
  });

  it("does not flag unrelated names with no close popular match", () => {
    expect(checkTyposquat(["my-internal-utils"])).toEqual([]);
  });
});

const declaredIn = (manifest: string, deps: Record<string, string>) => Object.entries(deps).map(([name, range]) => ({ manifest, name, range }));

describe("checkUnpinnedDependencies", () => {
  it("flags caret/tilde/wildcard ranges as high precision", () => {
    const findings = checkUnpinnedDependencies(declaredIn("package.json", { react: "^18.2.0", zod: "3.22.0", lodash: "*" }));
    expect(findings).toHaveLength(1);
    expect(findings[0]?.evidence).toContain("react@^18.2.0");
    expect(findings[0]?.evidence).toContain("lodash@*");
    expect(findings[0]?.evidence).not.toContain("zod@");
    expect(findings[0]?.precisionTier).toBe("high");
  });

  it("returns no finding when every dependency is exactly pinned", () => {
    expect(checkUnpinnedDependencies(declaredIn("package.json", { react: "18.2.0", zod: "3.22.0" }))).toEqual([]);
  });

  it("rolls repeated owners up without truncating the sorted matching-edge JSON artifact", () => {
    const packages = Object.fromEntries(Array.from({ length: 25 }, (_, i) => [`node_modules/parent-${i}`, {
      version: "1.0.0", dependencies: { "aa-shared": "^1.0.0", [`child-${i}`]: "^2.0.0" },
    }]));
    const { edges } = parsePackageLock(JSON.stringify({ lockfileVersion: 3, packages })).ranges;
    const [finding] = checkUnpinnedDependencies(edges.map((edge) => ({ manifest: edge.source, name: edge.name, range: edge.range, edge })));
    expect(finding?.dependencyRangeEvidence).toMatchObject({ examined: 50, matched: 50, distinctSpecifications: 26, displayedSpecifications: 20 });
    expect(finding?.dependencyRangeEvidence?.edges).toHaveLength(50);
    expect(finding?.evidence).toContain("25 declarations across 25 owners");
    expect(finding?.evidence).toContain("22 more owners");
    expect(finding?.evidence).toContain("6 declarations omitted from prose");
    expect(finding?.evidence.length).toBeLessThan(6000);
    expect(JSON.parse(JSON.stringify(finding)).dependencyRangeEvidence.edges).toEqual(finding?.dependencyRangeEvidence?.edges);
  });

  it.each([
    ["unpinned", checkUnpinnedDependencies, "^2.0.0", "SUP-UNPINNED"],
    ["non-registry", checkNonRegistryDependencies, "git+https://example.invalid/child.git", "SUP-NON-REGISTRY"],
  ] as const)("keeps direct and third-party %s findings distinct for remediation and calibration", (_label, check, range, id) => {
    const edges = parsePackageLock(JSON.stringify({ lockfileVersion: 3, packages: {
      "node_modules/parent": { version: "1.0.0", dependencies: { lodash: range } },
    } })).ranges.edges;
    const findings = check([
      ...declaredIn("package.json", { lodash: "4.17.11", direct: range }),
      ...edges.map((edge) => ({ manifest: edge.source, name: edge.name, range: edge.range, edge })),
    ]);
    expect(findings.map((finding) => finding.id)).toEqual([id, `${id}-TREE`]);
    expect(findings[0]?.location).toBe("package.json");
    expect(findings[0]?.evidence).not.toContain("lodash");
    expect(findings[0]?.dependencyRangeEvidence).toMatchObject({ examined: 2, matched: 1 });
    expect(findings[1]?.location).toBe("package-lock.json (third-party declaration ranges)");
    expect(findings[1]?.evidence).toContain("lodash");
    expect(findings[1]?.dependencyRangeEvidence).toMatchObject({ examined: 1, matched: 1, edges: [{ ownerPath: "node_modules/parent", direct: false }] });
    expect(findings[1]?.fix).toContain("owning dependency");
  });
});

describe("checkNonRegistryDependencies", () => {
  it("flags git/url/file dependency sources at review tier", () => {
    const findings = checkNonRegistryDependencies(
      declaredIn("package.json", {
        "left-pad": "git+https://github.com/left-pad/left-pad.git",
        local: "file:../local-pkg",
        react: "^18.2.0",
        zod: "3.22.0",
      }),
    );
    expect(findings).toHaveLength(1);
    expect(findings[0]?.evidence).toContain("left-pad@git+https://github.com/left-pad/left-pad.git");
    expect(findings[0]?.evidence).toContain("local@file:../local-pkg");
    expect(findings[0]?.evidence).not.toContain("react@");
    expect(findings[0]?.precisionTier).toBe("review");
  });

  it("does not flag registry semver ranges", () => {
    expect(checkNonRegistryDependencies(declaredIn("package.json", { react: "^18.2.0", zod: "3.22.0", next: "~14.2.5" }))).toEqual([]);
  });

  it.each(["\u0000https://fixture-user:fixture-password@example.invalid/repo\u001f", "ht\ttps://fixture-user:fixture-password@example.invalid/repo"])("selects and safely projects URL control characters in %j", (range) => {
    const findings = checkNonRegistryDependencies(declaredIn("package.json", { remote: range }));
    expect(findings).toHaveLength(1);
    expect(findings[0]?.dependencyRangeEvidence).toMatchObject({ matched: 1, edges: [{ range: "https://[redacted]@example.invalid/repo", redacted: true }] });
    expect(JSON.stringify(findings)).not.toMatch(/fixture-(?:user|password)/);
  });
});

describe("checkInstallScripts", () => {
  it("flags a postinstall lifecycle script at review tier", () => {
    const findings = checkInstallScripts([{ label: "package.json", scripts: { build: "next build", postinstall: "node ./setup.js" } }]);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.evidence).toContain("postinstall");
    expect(findings[0]?.precisionTier).toBe("review");
  });

  it("does not flag when no install lifecycle hooks are present", () => {
    expect(checkInstallScripts([{ label: "package.json", scripts: { build: "next build", test: "vitest" } }])).toEqual([]);
  });
});

describe("checkDependencyInstallScripts", () => {
  it("flags a resolved transitive install script with its pinned version", () => {
    const findings = checkDependencyInstallScripts([
      { name: "native-helper", version: "2.1.0", license: "MIT", direct: false, hasInstallScript: true },
      { name: "plain-helper", version: "1.0.0", license: "MIT", direct: false, hasInstallScript: false },
    ]);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.id).toBe("SUP-INSTALL-SCRIPT-DEP");
    expect(findings[0]?.evidence).toBe("native-helper@2.1.0");
  });

  it("does not flag a resolved tree with no lifecycle scripts", () => {
    expect(checkDependencyInstallScripts([
      { name: "plain-helper", version: "1.0.0", license: "MIT", direct: false, hasInstallScript: false },
    ])).toEqual([]);
  });
});

describe("checkKnownIoc", () => {
  it("flags a known-malicious package name at high precision", () => {
    const findings = checkKnownIoc(["react", "flatmap-stream"]);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.id).toBe("SUP-IOC-flatmap-stream");
    expect(findings[0]?.severity).toBe("Critical");
    expect(findings[0]?.precisionTier).toBe("high");
  });

  it("does not flag a legitimate package that merely has a postinstall (esbuild)", () => {
    expect(checkKnownIoc(["esbuild", "next", "react-dom"])).toEqual([]);
  });

  it("encodes the manifest path and package name into the location", () => {
    const finding = checkKnownIoc(["flatmap-stream"], "fixtures/legacy-app/package.json")[0];
    expect(finding?.location).toBe("fixtures/legacy-app/package.json (flatmap-stream)");
  });
});

describe("checkLockfilePresence", () => {
  let dir: string;
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it("flags a project directory with no lockfile", () => {
    dir = mkdtempSync(join(tmpdir(), "harvey-lockfile-"));
    writeFileSync(join(dir, "package.json"), JSON.stringify({ dependencies: { react: "^18.2.0" } }));
    expect(checkLockfilePresence(dir)).toHaveLength(1);
  });

  it("reports the caller's label as the location instead of the scratch path", () => {
    dir = mkdtempSync(join(tmpdir(), "harvey-lockfile-"));
    writeFileSync(join(dir, "package.json"), JSON.stringify({ dependencies: { react: "^18.2.0" } }));
    expect(checkLockfilePresence(dir, "fixtures/legacy-app")[0]?.location).toBe("fixtures/legacy-app");
  });

  it("does not flag a directory with pnpm-lock.yaml present", () => {
    dir = mkdtempSync(join(tmpdir(), "harvey-lockfile-"));
    writeFileSync(join(dir, "pnpm-lock.yaml"), "lockfileVersion: '9.0'\n");
    expect(checkLockfilePresence(dir)).toEqual([]);
  });
});

describe("checkSlopsquat", () => {
  it("does not flag a package the registry confirms exists (200)", async () => {
    const fetchImpl = vi.fn(async () => new Response(null, { status: 200 })) as unknown as typeof fetch;
    const findings = await checkSlopsquat(["react"], fetchImpl);
    expect(findings).toEqual([]);
  });

  it("flags a package the registry confirms does not exist (404) at high precision", async () => {
    const fetchImpl = vi.fn(async () => new Response(null, { status: 404 })) as unknown as typeof fetch;
    const findings = await checkSlopsquat(["react-supabase-helpers"], fetchImpl);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.title).toContain("react-supabase-helpers");
    expect(findings[0]?.precisionTier).toBe("high");
  });

  it("checks scoped package names against the registry with the name URL-encoded", async () => {
    const calls: string[] = [];
    const fetchImpl = vi.fn(async (url: string | URL) => {
      calls.push(url.toString());
      return new Response(null, { status: 200 });
    }) as unknown as typeof fetch;
    await checkSlopsquat(["@supabase/supabase-js"], fetchImpl);
    expect(calls[0]).toBe("https://registry.npmjs.org/%40supabase%2Fsupabase-js");
  });

  // #1067: a network error used to console.warn and return [] — a message on the operator's
  // terminal, and a deliverable in which the check is indistinguishable from "checked, clean".
  it("discloses SUP-SLOPSQUAT-00 naming the indeterminate packages on a network error", async () => {
    const fetchImpl = vi.fn(async () => {
      throw new Error("getaddrinfo ENOTFOUND registry.npmjs.org");
    }) as unknown as typeof fetch;
    const findings = await checkSlopsquat(["react", "left-pad"], fetchImpl);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.id).toBe("SUP-SLOPSQUAT-00");
    expect(findings[0]?.confidence).toBe("N/A");
    expect(findings[0]?.title).toContain("2 dependencies");
    expect(findings[0]?.evidence).toContain("react, left-pad");
    expect(findings[0]?.evidence).toContain("ENOTFOUND");
  });

  it("does not flag on a non-404 error status (e.g. rate-limiting) but counts it as unassessed", async () => {
    const fetchImpl = vi.fn(async () => new Response(null, { status: 503 })) as unknown as typeof fetch;
    const findings = await checkSlopsquat(["react"], fetchImpl);
    expect(findings.map((f) => f.id)).toEqual(["SUP-SLOPSQUAT-00"]);
    expect(findings[0]?.evidence).toContain("HTTP 503");
  });
});

describe("classifyLicense", () => {
  it("classifies a plain permissive SPDX id as permissive", () => {
    expect(classifyLicense("MIT")).toBe("permissive");
    expect(classifyLicense("Apache-2.0")).toBe("permissive");
  });

  it("classifies a strong-copyleft SPDX id as copyleft", () => {
    expect(classifyLicense("GPL-3.0")).toBe("copyleft");
    expect(classifyLicense("AGPL-3.0-only")).toBe("copyleft");
    expect(classifyLicense("LGPL-2.1")).toBe("copyleft");
  });

  it("treats missing/UNLICENSED/unrecognized as unknown, never a permissive default", () => {
    expect(classifyLicense(undefined)).toBe("unknown");
    expect(classifyLicense("")).toBe("unknown");
    expect(classifyLicense("UNLICENSED")).toBe("unknown");
    expect(classifyLicense("Some-Made-Up-License")).toBe("unknown");
  });

  it("an OR expression is permissive if any alternative is (the chooser picks the permissive one)", () => {
    expect(classifyLicense("(MIT OR GPL-2.0)")).toBe("permissive");
    expect(classifyLicense("GPL-3.0 OR MIT")).toBe("permissive");
  });

  it("an OR expression of only copyleft alternatives stays copyleft", () => {
    expect(classifyLicense("GPL-2.0 OR AGPL-3.0")).toBe("copyleft");
  });
});

describe("checkLicenseCompliance", () => {
  const packument = (body: unknown, status = 200) =>
    vi.fn(async () => new Response(JSON.stringify(body), { status })) as unknown as typeof fetch;

  // A fully-resolved tree, so the coverage row only fires on a real gap. `direct: false` is the
  // #1213 case: a package reached only through the lockfile, which the pre-#1213 manifest-scoped
  // candidate list could never submit to the check.
  const scope = (candidates: LicenseCandidate[], over: Partial<LicenseScope> = {}): LicenseScope => ({
    rangeScopes: [],
    candidates,
    source: "package-lock.json",
    completeness: "complete",
    note: "Resolved dependency tree parsed from package-lock.json.",
    direct: candidates.filter((c) => c.direct).length,
    transitive: candidates.filter((c) => !c.direct).length,
    declaredFrom: { manifests: 1, source: "no workspace globs declared", unresolvedGlobs: [], unreadable: [] },
    ...over,
  });

  it("does not flag a dependency under a permissive license", async () => {
    const fetchImpl = packument({ license: "MIT" });
    const findings = await checkLicenseCompliance(scope([{ name: "react", version: "18.2.0", direct: true }]), { fetchImpl });
    expect(findings).toEqual([]);
  });

  it("flags a copyleft-licensed dependency at high precision with the SPDX id in evidence", async () => {
    const fetchImpl = packument({ license: "GPL-3.0" });
    const findings = await checkLicenseCompliance(scope([{ name: "gpl-lib", version: "1.0.0", direct: true }]), { fetchImpl });
    expect(findings).toHaveLength(1);
    expect(findings[0]?.id).toBe("SUP-LICENSE-COPYLEFT-gpl-lib@1.0.0");
    expect(findings[0]?.category).toBe("License compliance");
    expect(findings[0]?.evidence).toContain("GPL-3.0");
    expect(findings[0]?.precisionTier).toBe("high");
  });

  // #1213 — the defect this issue is about. Measured on ATC 2026-07-27: no manifest in the
  // workspace declares `sharp`, yet `@img/sharp-*` appears 82 times in pnpm-lock.yaml, three of
  // them LGPL-3.0-or-later. Against the manifest-scoped candidate list those packages were never
  // submitted to the check, so an external scanner reported copyleft that Harvey did not.
  it("flags a copyleft package reached ONLY through the resolved tree, and says so", async () => {
    const findings = await checkLicenseCompliance(
      scope([{ name: "@img/sharp-libvips-linux-riscv64", version: "1.2.4", license: "LGPL-3.0-or-later", direct: false }]),
      { fetchImpl: packument({}) },
    );
    expect(findings.map((f) => f.id)).toEqual(["SUP-LICENSE-COPYLEFT-@img/sharp-libvips-linux-riscv64@1.2.4"]);
    expect(findings[0]?.evidence).toContain("reached only through the resolved dependency tree");
  });

  it("flags a missing license field as review-tier, never a silent skip", async () => {
    const fetchImpl = packument({});
    const findings = await checkLicenseCompliance(scope([{ name: "no-license-lib", version: "1.0.0", direct: true }]), { fetchImpl });
    expect(findings).toHaveLength(1);
    expect(findings[0]?.id).toBe("SUP-LICENSE-UNKNOWN-no-license-lib@1.0.0");
    expect(findings[0]?.precisionTier).toBe("review");
  });

  it("flags npm's UNLICENSED marker the same as a missing license — never a permissive default", async () => {
    const fetchImpl = packument({ license: "UNLICENSED" });
    const findings = await checkLicenseCompliance(scope([{ name: "private-lib", version: "1.0.0", direct: true }]), { fetchImpl });
    expect(findings).toHaveLength(1);
    expect(findings[0]?.id).toBe("SUP-LICENSE-UNKNOWN-private-lib@1.0.0");
  });

  // #1079: the license data was already sitting in the lockfile Harvey had just parsed for the
  // SBOM (MEASURED 2026-07-27: 390 of 396 components in targets/calibration/package-lock.json carry
  // one), and this check was making one live registry request per dependency to fetch it again.
  it("answers from the lockfile without touching the registry, and says where the answer came from", async () => {
    const fetchImpl = packument({ license: "MIT" });
    const findings = await checkLicenseCompliance(scope([{ name: "gpl-lib", version: "1.0.0", license: "GPL-3.0", direct: true }]), { fetchImpl });
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(findings[0]?.id).toBe("SUP-LICENSE-COPYLEFT-gpl-lib@1.0.0");
    expect(findings[0]?.evidence).toContain("the lockfile");
  });

  it("still queries the registry for a package the lockfile does not answer", async () => {
    const fetchImpl = packument({ license: "GPL-3.0" });
    const findings = await checkLicenseCompliance(scope([{ name: "gpl-lib", version: "1.0.0", direct: true }]), { fetchImpl });
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    expect(findings[0]?.evidence).toContain("the npm registry");
  });

  // #1213: `/<name>/<version>` is that release's own manifest — the license of the version actually
  // installed, in a few KB rather than a whole packument (which for a popular package is megabytes,
  // and the candidate set is now the entire tree).
  it("asks the registry for the INSTALLED version's manifest when the tree resolved one", async () => {
    const fetchImpl = packument({ license: "GPL-3.0" });
    await checkLicenseCompliance(scope([{ name: "gpl-lib", version: "1.0.0", direct: true }]), { fetchImpl });
    expect(fetchImpl).toHaveBeenCalledWith("https://registry.npmjs.org/gpl-lib/1.0.0");
  });

  // #1099: the top-level `license` field on a packument is a denormalized snapshot of the LATEST
  // publish, not necessarily the installed version's — a package that relicensed between releases
  // (permissive -> copyleft here) must be read from `versions[<v>]` for the version actually
  // installed, not the latest. Still reachable when a mirror does not serve the version route.
  it("reads the INSTALLED version's license from versions[<v>], not the top-level (latest) snapshot", async () => {
    const fetchImpl = vi.fn(async (url: string) =>
      url.endsWith("/1.0.0")
        ? new Response("", { status: 404 }) // this mirror serves only the packument
        : new Response(JSON.stringify({ license: "GPL-3.0", versions: { "1.0.0": { license: "MIT" } } }), { status: 200 }),
    ) as unknown as typeof fetch;
    const findings = await checkLicenseCompliance(scope([{ name: "relicensed-lib", version: "1.0.0", direct: true }]), { fetchImpl });
    expect(findings).toEqual([]); // MIT (the installed version) never flags, unlike the latest GPL-3.0
  });

  it("records a truthful gap when the packument does not contain the installed version", async () => {
    const fetchImpl = vi.fn(async (url: string) => url.endsWith("/1.0.0")
      ? new Response("", { status: 404 })
      : new Response(JSON.stringify({ license: "GPL-3.0", scripts: { postinstall: "latest.js" }, versions: { "2.0.0": { license: "MIT", scripts: { postinstall: "latest.js" } } } }))) as unknown as typeof fetch;
    const findings = await checkLicenseCompliance(scope([{ name: "old", version: "1.0.0", direct: true }]), { fetchImpl, emitAssessment: true });
    expect(findings.map((f) => f.id)).not.toContain("SUP-LICENSE-COPYLEFT-old@1.0.0");
    expect(findings.map((f) => f.id)).not.toContain("SUP-INSTALL-SCRIPT-METADATA-old@1.0.0");
    expect(findings.find((f) => f.id === "SUP-METADATA-00")?.dependencyMetadataEvidence).toMatchObject({
      complete: false,
      outcomes: [expect.objectContaining({ coordinate: "old@1.0.0", status: "registry-not-found", installScriptAssessment: "unsupported" })],
    });
    // GitLab#3043: the receipt is a method note; the package with no verdict is named by SUP-LICENSE-00, which is core-not-run.
    expect(findings.find((f) => f.id === "SUP-METADATA-00")?.coverageClass).toBe("method-limit");
    expect(findings.find((f) => f.id === "SUP-LICENSE-00")?.coverageClass).toBe("core-not-run");
  });

  // GitLab#3043, #3054: SUP-LICENSE-00 reads its class from the cause. A denied or skipped lookup and an incomplete tree are a step
  // not run; the client's own private packages are not counted; third-party registry misses are proportionate (5% and 10 packages).
  describe("SUP-LICENSE-00 classes from the measured cause", () => {
    const mk = (n: number): LicenseCandidate[] => Array.from({ length: n }, (_, i) => ({ name: `pkg${i}`, version: "1.0.0", direct: true }));
    const missing = (count: number) => vi.fn(async (url: string) => new Response(JSON.stringify({ license: "MIT" }), { status: Number(/pkg(\d+)/.exec(url)?.[1] ?? 0) < count ? 404 : 200 })) as unknown as typeof fetch;
    const classOf = async (candidates: LicenseCandidate[], options: Parameters<typeof checkLicenseCompliance>[1], over: Partial<LicenseScope> = {}) => {
      const row = (await checkLicenseCompliance(scope(candidates, over), options)).find((f) => f.id === "SUP-LICENSE-00");
      return row === undefined ? undefined : [row.coverageClass, row.evidence] as const;
    };
    // One package's failed request: the status, a thrown fetch, or a truncated body (recorded as a network fault for that package).
    const failing = (count: number, kind: "503" | "429" | "throw" | "truncated" | "403") => vi.fn(async (url: string) => {
      const failed = Number(/pkg(\d+)/.exec(url)?.[1] ?? 0) < count;
      if (!failed) return new Response(JSON.stringify({ license: "MIT" }), { status: 200 });
      if (kind === "throw") throw new Error("socket hang up");
      if (kind === "truncated") return new Response("{\"license\": \"M", { status: 200 });
      return new Response("", { status: Number(kind) });
    }) as unknown as typeof fetch;
    it("reads a per-package failed lookup as a miss, like a 404, and says what happened", async () => {
      const cases: [string, () => Promise<readonly [string | undefined, string] | undefined>, string][] = [
        ["one 503 among 400", () => classOf(mk(400), { fetchImpl: failing(1, "503") }), "method-limit"],
        ["one 429 among 400", () => classOf(mk(400), { fetchImpl: failing(1, "429") }), "method-limit"],
        ["one thrown fetch among 400", () => classOf(mk(400), { fetchImpl: failing(1, "throw") }), "method-limit"],
        ["one truncated record among 400", () => classOf(mk(400), { fetchImpl: failing(1, "truncated") }), "method-limit"],
        ["21 failures among 400", () => classOf(mk(400), { fetchImpl: failing(21, "503") }), "core-not-run"],
        ["11 failures among 1000", () => classOf(mk(1000), { fetchImpl: failing(11, "throw") }), "core-not-run"],
        ["a single package the registry refuses (403), which is a step not run for it", () => classOf(mk(400), { fetchImpl: failing(1, "403") }), "core-not-run"],
      ];
      for (const order of [cases, [...cases].reverse()]) {
        const got = await Promise.all(order.map(async ([label, run]) => [label, (await run())?.[0]]));
        expect(got).toEqual(order.map(([label, , expected]) => [label, expected]));
      }
      const oneFetch = failing(1, "503");
      const [, one] = (await classOf(mk(400), { fetchImpl: oneFetch }))!;
      expect(one).toContain(`1 of the 400 third-party packages the license check covered have no usable license record (0.3%; ${(oneFetch as unknown as { mock: { calls: unknown[] } }).mock.calls.length} registry requests made)`);
      expect(one).not.toContain("denied or skipped");
      const [, skipped] = (await classOf(mk(3), { skipRegistry: true }))!;
      expect(skipped).toContain("skipped by this run's registry policy or refused by the registry");
    });
    it("counts packages and registry requests as they are: an npm-lockfile-shaped input of 400 packages, 3 unlicensed, one of them a 404", async () => {
      const candidates: LicenseCandidate[] = Array.from({ length: 400 }, (_, i) => ({ name: `pkg${i}`, version: "1.0.0", direct: true, ...(i >= 3 ? { license: "MIT" } : {}) }));
      const fetchImpl = vi.fn(async (url: string) => new Response("", { status: url.includes("pkg0") ? 404 : 200 })) as unknown as typeof fetch;
      // pkg1 and pkg2 answer 200 with an empty body: no usable record either, so 3 packages end without a license.
      const row = (await checkLicenseCompliance(scope(candidates), { fetchImpl })).find((f) => f.id === "SUP-LICENSE-00")!;
      // 3 packages need the registry and make 4 requests: the 404 takes two (the version record, then the package record) and each empty
      // body one. The sentence prints the requests the code made, not the packages it covered.
      const requests = (fetchImpl as unknown as { mock: { calls: unknown[] } }).mock.calls.length;
      expect(requests).toBe(4);
      expect(row.evidence).toContain(`3 of the 400 third-party packages the license check covered have no usable license record (0.8%; ${requests} registry requests made)`);
      expect(row.evidence).not.toContain("lookups");
    });
    it("words an unresolvable version as not resolved, with no request made for it", async () => {
      const candidates: LicenseCandidate[] = [{ name: "git-dep", version: "github:owner/repo", direct: true }, ...Array.from({ length: 99 }, (_, i) => ({ name: `ok${i}`, version: "1.0.0", direct: true, license: "MIT" }))];
      const fetchImpl = vi.fn(async () => new Response("", { status: 200 })) as unknown as typeof fetch;
      const row = (await checkLicenseCompliance(scope(candidates), { fetchImpl })).find((f) => f.id === "SUP-LICENSE-00")!;
      expect(fetchImpl).not.toHaveBeenCalled();
      expect(row.evidence).toContain("1 of the 100 third-party packages the license check covered have no usable license record (1%; 1 not resolved to a published version, so no request was made for it; 0 registry requests made)");
    });
    it("a scope of only private packages has nothing to look up and no gap", async () => {
      const [klass, evidence] = (await classOf([{ name: "@local/p", direct: true, localMetadata: { manifest: "p/package.json", private: true, hasInstallScript: false } }], { fetchImpl: missing(0) }))!;
      expect(klass).toBe("method-limit");
      expect(evidence).toContain("nothing to look up and no gap");
      expect(evidence).not.toContain("not known");
    });
    // GitLab#3165, review 181-R1-1: the title counted every package without a verdict against the third-party population, so a private
    // workspace package with no license read as a third-party miss the evidence denied. Title and evidence now count the same population.
    it("titles a private workspace package with no license apart from the third-party misses, in agreement with the evidence, in either order", async () => {
      const privatePackage: LicenseCandidate = { name: "@local/p", direct: true, localMetadata: { manifest: "p/package.json", private: true, hasInstallScript: false } };
      const licensed = (n: number): LicenseCandidate[] => Array.from({ length: n }, (_, i) => ({ name: `lic${i}`, version: "1.0.0", direct: true, license: "MIT" }));
      const unlicensed: LicenseCandidate = { name: "nolic", version: "1.0.0", direct: true };
      const rowOf = async (candidates: LicenseCandidate[]) => (await checkLicenseCompliance(scope(candidates), { fetchImpl: vi.fn(async () => new Response("", { status: 200 })) as unknown as typeof fetch })).find((f) => f.id === "SUP-LICENSE-00")!;
      for (const order of [[privatePackage, ...licensed(200)], [...licensed(200), privatePackage]]) {
        const row = await rowOf(order);
        expect(row.coverageClass).toBe("method-limit");
        expect(row.title).toBe("Dependency license-compliance check ran over 200 third-party packages; 0 without a usable license record; 1 private workspace package declares no license");
        expect(row.evidence).toContain("0 of the 200 third-party packages the license check covered have no usable license record (0%; 0 registry requests made)");
        expect(row.evidence).toContain("1 of the packages without a verdict is a private workspace package of the client's own that declares no license; it is not among the 200 third-party packages the license check covers.");
      }
      for (const order of [[privatePackage, unlicensed, ...licensed(99)], [...licensed(99), unlicensed, privatePackage]]) {
        const row = await rowOf(order);
        expect(row.title).toBe("Dependency license-compliance check ran over 100 third-party packages; 1 without a usable license record; 1 private workspace package declares no license");
        expect(row.evidence).toContain("1 of the 100 third-party packages the license check covered have no usable license record (1%; 1 registry request made)");
      }
    });
    it("reads each cause in either order", async () => {
      const cases: [string, () => Promise<readonly [string | undefined, string] | undefined>, string][] = [
        ["private first-party packages only", () => classOf([{ name: "@local/p", direct: true, localMetadata: { manifest: "p/package.json", private: true, hasInstallScript: false } }, ...mk(3)], { fetchImpl: missing(0) }), "method-limit"],
        ["1 miss of 100 packages", () => classOf(mk(100), { fetchImpl: missing(1) }), "method-limit"],
        ["5 misses of 100 packages (the boundary)", () => classOf(mk(100), { fetchImpl: missing(5) }), "method-limit"],
        ["6 misses of 100 packages (share bound)", () => classOf(mk(100), { fetchImpl: missing(6) }), "core-not-run"],
        ["10 misses of 1000 packages (count bound, at it)", () => classOf(mk(1000), { fetchImpl: missing(10) }), "method-limit"],
        ["11 misses of 1000 packages (count bound)", () => classOf(mk(1000), { fetchImpl: missing(11) }), "core-not-run"],
        ["lookups skipped", () => classOf(mk(3), { skipRegistry: true }), "core-not-run"],
        ["an incomplete dependency tree", () => classOf(mk(3), { fetchImpl: missing(0) }, { completeness: "incomplete", note: "no lockfile" }), "core-not-run"],
      ];
      for (const order of [cases, [...cases].reverse()]) {
        const got = await Promise.all(order.map(async ([label, run]) => [label, (await run())?.[0]]));
        expect(got).toEqual(order.map(([label, , expected]) => [label, expected]));
      }
    });
    it("states the two bounds and the packages in the row", async () => {
      const sixFetch = missing(6);
      const [klass, evidence] = (await classOf(mk(100), { fetchImpl: sixFetch }))!;
      expect(klass).toBe("core-not-run");
      expect(evidence).toContain(`6 of the 100 third-party packages the license check covered have no usable license record (6%; ${(sixFetch as unknown as { mock: { calls: unknown[] } }).mock.calls.length} registry requests made) against the share bound of 5% and the count bound of 10: the share bound is exceeded`);
      expect(evidence).toContain("pkg0");
    });
  });

  it("prefers local workspace metadata and classifies a private package with no license without a registry call", async () => {
    const fetchImpl = packument({ license: "GPL-3.0" });
    const findings = await checkLicenseCompliance(scope([
      { name: "@local/licensed", direct: true, localMetadata: { manifest: "packages/licensed/package.json", private: true, license: "MIT", hasInstallScript: false } },
      { name: "@local/private", direct: true, localMetadata: { manifest: "packages/private/package.json", private: true, hasInstallScript: true } },
    ]), { fetchImpl, emitAssessment: true });
    expect(fetchImpl).not.toHaveBeenCalled();
    const receipt = findings.find((finding) => finding.id === "SUP-METADATA-00")!;
    expect(receipt.dependencyMetadataEvidence?.outcomes).toEqual(expect.arrayContaining([
      expect.objectContaining({ coordinate: "@local/licensed", status: "local-manifest", license: "MIT", installScriptAssessment: "absent" }),
      expect.objectContaining({ coordinate: "@local/private", status: "private-unpublished", installScriptAssessment: "present" }),
    ]));
    expect(findings.find((finding) => finding.id === "SUP-LICENSE-00")?.fix).toContain("private workspace package's license");
  });

  it.each([[404, "registry-not-found"], [403, "registry-access-denied"]] as const)("records HTTP %s with its distinct metadata outcome", async (status, outcome) => {
    const findings = await checkLicenseCompliance(scope([{ name: "private-lib", version: "1.0.0", direct: true }]), { fetchImpl: packument({}, status), emitAssessment: true });
    expect(findings.find((finding) => finding.id === "SUP-METADATA-00")?.dependencyMetadataEvidence?.outcomes[0]).toMatchObject({ status: outcome, installScriptAssessment: "unsupported" });
    expect(findings.find((finding) => finding.id === "SUP-LICENSE-00")?.fix).toMatch(status === 404 ? /coordinate|unpublished/ : /fixed public npm registry endpoint/);
  });

  it("does not recommend unsupported private-registry credentials for the fixed public-registry endpoint", async () => {
    const findings = await checkLicenseCompliance(scope([{ name: "private-lib", version: "1.0.0", direct: true }]), {
      fetchImpl: packument({}, 403), emitAssessment: true,
    });
    const coverage = findings.find((finding) => finding.id === "SUP-LICENSE-00")!;
    expect(coverage.fix).toContain("fixed public npm registry endpoint");
    expect(coverage.fix).toContain("local manifest metadata");
    expect(coverage.fix).not.toContain("Configure read-only credentials");
  });

  it("turns malformed registry JSON into one package outcome without discarding completed siblings", async () => {
    const fetchImpl = vi.fn(async (url: string) => url.includes("malformed")
      ? new Response("not-json", { status: 200 })
      : new Response(JSON.stringify({ license: "MIT", scripts: {} }), { status: 200 })) as unknown as typeof fetch;
    const findings = await checkLicenseCompliance(scope([
      { name: "good", version: "1.0.0", direct: true },
      { name: "malformed", version: "1.0.0", direct: true },
    ]), { fetchImpl, emitAssessment: true });
    expect(findings.find((finding) => finding.id === "SUP-METADATA-00")?.dependencyMetadataEvidence).toMatchObject({
      population: 2,
      processed: 2,
      complete: false,
      outcomes: expect.arrayContaining([
        expect.objectContaining({ coordinate: "good@1.0.0", status: "registry" }),
        expect.objectContaining({ coordinate: "malformed@1.0.0", status: "network-denied", detail: expect.stringContaining("malformed JSON") }),
      ]),
    });
  });

  it.each([
    ["a contradictory package name", { name: "other-package", version: "1.0.0", license: "GPL-3.0", scripts: { install: "wrong.js" } }, "name"],
    ["a contradictory package version", { version: "2.0.0", license: "GPL-3.0", scripts: { install: "wrong.js" } }, "version"],
    ["a null scripts block", { license: "MIT", scripts: null }, "scripts"],
    ["an array scripts block", { license: "MIT", scripts: [] }, "scripts"],
    ["a non-string install script", { license: "MIT", scripts: { install: 123 } }, "scripts.install"],
    ["a null legacy license entry", { licenses: [null], scripts: {} }, "licenses[0]"],
  ] as const)("keeps valid siblings when registry metadata contains %s", async (_label, malformed, detail) => {
    const fetchImpl = vi.fn(async (url: string) => new Response(JSON.stringify(url.includes("good")
      ? { name: "good", version: "1.0.0", license: "MIT", scripts: {} }
      : malformed), { status: 200 })) as unknown as typeof fetch;
    const findings = await checkLicenseCompliance(scope([
      { name: "good", version: "1.0.0", direct: true },
      { name: "subject", version: "1.0.0", direct: true },
    ]), { fetchImpl, emitAssessment: true });
    const evidence = findings.find((finding) => finding.id === "SUP-METADATA-00")?.dependencyMetadataEvidence;
    expect(evidence).toMatchObject({ population: 2, processed: 2, complete: false });
    expect(evidence?.outcomes).toEqual(expect.arrayContaining([
      expect.objectContaining({ coordinate: "good@1.0.0", status: "registry", license: "MIT", installScriptAssessment: "absent" }),
      expect.objectContaining({ coordinate: "subject@1.0.0", status: "malformed-metadata", installScriptAssessment: "unsupported", detail: expect.stringContaining(detail) }),
    ]));
    expect(findings.map((finding) => finding.id)).not.toContain("SUP-INSTALL-SCRIPT-METADATA-subject@1.0.0");
    expect(findings.map((finding) => finding.id)).not.toContain("SUP-LICENSE-COPYLEFT-subject@1.0.0");
  });

  it("accepts matching explicit registry identity fields", async () => {
    const findings = await checkLicenseCompliance(scope([{ name: "subject", version: "1.0.0", direct: true }]), {
      fetchImpl: packument({ name: "subject", version: "1.0.0", license: "MIT", scripts: {} }), emitAssessment: true,
    });
    expect(findings.find((finding) => finding.id === "SUP-METADATA-00")?.dependencyMetadataEvidence).toMatchObject({
      complete: true,
      outcomes: [expect.objectContaining({ coordinate: "subject@1.0.0", status: "registry", license: "MIT", installScriptAssessment: "absent" })],
    });
  });

  it("rejects a contradictory exact-version identity in the packument fallback", async () => {
    const fetchImpl = vi.fn(async (url: string) => url.endsWith("/1.0.0")
      ? new Response("", { status: 404 })
      : new Response(JSON.stringify({ versions: { "1.0.0": { version: "2.0.0", license: "GPL-3.0", scripts: { install: "wrong.js" } } } }), { status: 200 })) as unknown as typeof fetch;
    const findings = await checkLicenseCompliance(scope([{ name: "subject", version: "1.0.0", direct: true }]), { fetchImpl, emitAssessment: true });
    expect(findings.find((finding) => finding.id === "SUP-METADATA-00")?.dependencyMetadataEvidence).toMatchObject({
      complete: false,
      outcomes: [expect.objectContaining({ coordinate: "subject@1.0.0", status: "malformed-metadata", installScriptAssessment: "unsupported", detail: expect.stringContaining("version") })],
    });
    expect(findings.map((finding) => finding.id)).not.toContain("SUP-INSTALL-SCRIPT-METADATA-subject@1.0.0");
    expect(findings.map((finding) => finding.id)).not.toContain("SUP-LICENSE-COPYLEFT-subject@1.0.0");
  });

  it("normalizes repeated local identities while keeping distinct local paths addressable", async () => {
    const shared = { name: "@local/shared", direct: true, localMetadata: { manifest: "packages/first/package.json", private: true, license: "MIT", hasInstallScript: false } } satisfies LicenseCandidate;
    const findings = await checkLicenseCompliance(scope([
      shared,
      { ...shared },
      { name: "@local/shared", direct: true, localMetadata: { manifest: "packages/second/package.json", private: true, license: "GPL-3.0", hasInstallScript: true } },
    ]), { emitAssessment: true });
    const evidence = findings.find((finding) => finding.id === "SUP-METADATA-00")?.dependencyMetadataEvidence;
    expect(evidence).toMatchObject({ population: 2, processed: 2, complete: true });
    expect(evidence?.outcomes.map((outcome) => outcome.coordinate).sort()).toEqual([
      "@local/shared@local:packages/first/package.json",
      "@local/shared@local:packages/second/package.json",
    ]);
  });

  it("keeps distinct unresolved origins and alias targets addressable in client metadata", async () => {
    const candidates: LicenseCandidate[] = [
      { name: "@local/shared", direct: true, unresolvedAlias: { declared: "file:packages/first", ownerPath: "package.json" } },
      { name: "@local/shared", direct: true, unresolvedAlias: { declared: "file:../second", ownerPath: "packages/consumer/package.json" } },
      { name: "alias", direct: true, unresolvedAlias: { declared: "npm:react@^18", targetName: "react", range: "^18" } },
      { name: "alias", direct: true, unresolvedAlias: { declared: "npm:preact@^10", targetName: "preact", range: "^10" } },
    ];
    const findings = await checkLicenseCompliance(scope(candidates), { skipRegistry: true, emitAssessment: true });
    const outcomes = findings.find((finding) => finding.id === "SUP-METADATA-00")?.dependencyMetadataEvidence?.outcomes ?? [];
    expect(outcomes.map((outcome) => outcome.coordinate).sort()).toEqual(candidates.map(licenseCandidateIdentity).sort());
    expect(new Set(outcomes.map((outcome) => outcome.coordinate)).size).toBe(candidates.length);
    expect(outcomes.every((outcome) => outcome.status === "unresolved-identity" && outcome.provenance.length > 0)).toBe(true);
  });

  it("uses registry script metadata when present and says unsupported when that source omits scripts", async () => {
    const present = await checkLicenseCompliance(scope([{ name: "builder", version: "1.0.0", direct: true }]), { fetchImpl: packument({ license: "MIT", scripts: { postinstall: "node build.js" } }), emitAssessment: true });
    expect(present.map((finding) => finding.id)).toContain("SUP-INSTALL-SCRIPT-METADATA-builder@1.0.0");
    expect(present.find((finding) => finding.id === "SUP-METADATA-00")?.dependencyMetadataEvidence?.outcomes[0]?.installScriptAssessment).toBe("present");
    const unsupported = await checkLicenseCompliance(scope([{ name: "plain", version: "1.0.0", direct: true }]), { fetchImpl: packument({ license: "MIT" }), emitAssessment: true });
    expect(unsupported.find((finding) => finding.id === "SUP-METADATA-00")?.dependencyMetadataEvidence?.outcomes[0]?.installScriptAssessment).toBe("unsupported");
  });

  it("discloses SUP-LICENSE-00 naming the indeterminate packages on a network error (#1067)", async () => {
    const fetchImpl = vi.fn(async () => {
      throw new Error("getaddrinfo ENOTFOUND registry.npmjs.org");
    }) as unknown as typeof fetch;
    const findings = await checkLicenseCompliance(scope([{ name: "react", version: "18.2.0", direct: true }]), { fetchImpl });
    expect(findings.map((f) => f.id)).toEqual(["SUP-LICENSE-00"]);
    expect(findings[0]?.confidence).toBe("N/A");
    expect(findings[0]?.evidence).toContain("react@18.2.0");
  });

  // #1213 — the coverage-guard half. A manifest-only inventory means the transitive tier was never
  // a candidate at all; before, that produced silence, which reads as a clean license bill.
  it("discloses SUP-LICENSE-00 for an incomplete inventory even when every candidate resolved", async () => {
    const findings = await checkLicenseCompliance(
      scope([{ name: "react", version: "^18.2.0", license: "MIT", direct: true }], {
        source: "package.json",
        completeness: "incomplete",
        note: "No lockfile was found.",
      }),
      { fetchImpl: packument({}) },
    );
    expect(findings.map((f) => f.id)).toEqual(["SUP-LICENSE-00"]);
    expect(findings[0]?.evidence).toContain("The dependency inventory itself is incomplete");
    expect(findings[0]?.fix).toContain("Commit a lockfile Harvey can parse");
  });

  it("finishes a population larger than 300 in bounded batches and resumes entirely from cache", async () => {
    const cacheDir = mkdtempSync(join(tmpdir(), "harvey-metadata-cache-"));
    let releaseFirstCacheRead!: () => void;
    const firstCacheRead = new Promise<void>((resolve) => { releaseFirstCacheRead = resolve; });
    metadataCacheRead.pause = firstCacheRead;
    let active = 0, peak = 0;
    const fetchImpl = vi.fn(async (url: string) => {
      if (url.includes("/transitive-")) releaseFirstCacheRead();
      peak = Math.max(peak, ++active);
      try {
        await new Promise<void>((resolve) => setImmediate(resolve));
        return new Response(JSON.stringify({ license: "MIT" }));
      } finally { active--; }
    });
    const candidates: LicenseCandidate[] = [
      ...Array.from({ length: 400 }, (_, i) => ({ name: `transitive-${i}`, version: "1.0.0", direct: false })),
      { name: "declared-lib", version: "1.0.0", direct: true },
    ];
    try {
      const findings = await checkLicenseCompliance(scope(candidates), { fetchImpl: fetchImpl as unknown as typeof fetch, cacheDir, batchSize: 17, emitAssessment: true });
      expect(fetchImpl).toHaveBeenCalledTimes(401);
      const requests = fetchImpl.mock.calls.map(([url]) => url);
      expect([...requests].sort()).toEqual(candidates.map(({ name }) => `https://registry.npmjs.org/${name}/1.0.0`).sort());
      expect(requests[0]).not.toBe("https://registry.npmjs.org/declared-lib/1.0.0");
      expect(requests.slice(0, 17)).toContain("https://registry.npmjs.org/declared-lib/1.0.0");
      expect(peak).toBeLessThanOrEqual(17);
      const receipt = findings.find((finding) => finding.id === "SUP-METADATA-00")!;
      expect(receipt.dependencyMetadataEvidence).toMatchObject({ population: 401, processed: 401, cacheHits: 0, registryRequests: 401, complete: true });
      expect(receipt.dependencyMetadataEvidence?.outcomes).toHaveLength(401);
      const resumedFetch = vi.fn(async () => { throw new Error("cache miss"); }) as unknown as typeof fetch;
      const resumed = await checkLicenseCompliance(scope(candidates), { fetchImpl: resumedFetch, cacheDir, emitAssessment: true });
      expect(resumedFetch).not.toHaveBeenCalled();
      expect(resumed.find((finding) => finding.id === "SUP-METADATA-00")?.dependencyMetadataEvidence).toMatchObject({ population: 401, processed: 401, cacheHits: 401, registryRequests: 0, complete: true });
    } finally { releaseFirstCacheRead(); metadataCacheRead.pause = undefined; rmSync(cacheDir, { recursive: true, force: true }); }
  });

  it("refreshes stale metadata cache receipts and retains the registry source and observation time", async () => {
    const cacheDir = mkdtempSync(join(tmpdir(), "harvey-metadata-stale-cache-"));
    try {
      const firstFetch = packument({ license: "MIT", scripts: {} });
      await checkLicenseCompliance(scope([{ name: "cached", version: "1.0.0", direct: true }]), { fetchImpl: firstFetch, cacheDir, emitAssessment: true });
      const cachePath = join(cacheDir, readNamesSafe(cacheDir)[0]!);
      const cached = JSON.parse(readFileSync(cachePath, "utf8")) as Record<string, unknown>;
      writeFileSync(cachePath, JSON.stringify({ ...cached, observedAt: "1970-01-01T00:00:00.000Z" }));
      const refreshedFetch = packument({ license: "GPL-3.0", scripts: {} });
      const refreshed = await checkLicenseCompliance(scope([{ name: "cached", version: "1.0.0", direct: true }]), { fetchImpl: refreshedFetch, cacheDir, emitAssessment: true });
      expect(refreshedFetch).toHaveBeenCalledTimes(1);
      expect(refreshed.map((finding) => finding.id)).toContain("SUP-LICENSE-COPYLEFT-cached@1.0.0");
      const receipt = JSON.parse(readFileSync(cachePath, "utf8")) as Record<string, unknown>;
      expect(receipt).toMatchObject({ schemaVersion: 2, coordinate: "cached@1.0.0", sourceUrl: "https://registry.npmjs.org/cached/1.0.0" });
      expect(Number.isNaN(Date.parse(String(receipt.observedAt)))).toBe(false);

      const resumedFetch = vi.fn(async () => { throw new Error("fresh cache should be used"); }) as unknown as typeof fetch;
      const resumed = await checkLicenseCompliance(scope([{ name: "cached", version: "1.0.0", direct: true }]), { fetchImpl: resumedFetch, cacheDir, emitAssessment: true });
      expect(resumedFetch).not.toHaveBeenCalled();
      expect(resumed.find((finding) => finding.id === "SUP-METADATA-00")?.dependencyMetadataEvidence?.outcomes[0]?.provenance).toContain("https://registry.npmjs.org/cached/1.0.0");
    } finally { rmSync(cacheDir, { recursive: true, force: true }); }
  });

  it("refetches a fresh cache receipt whose nested metadata is malformed", async () => {
    const cacheDir = mkdtempSync(join(tmpdir(), "harvey-metadata-malformed-cache-"));
    try {
      await checkLicenseCompliance(scope([{ name: "cached", version: "1.0.0", direct: true }]), { fetchImpl: packument({ license: "MIT", scripts: {} }), cacheDir, emitAssessment: true });
      const cachePath = join(cacheDir, readNamesSafe(cacheDir)[0]!);
      const cached = JSON.parse(readFileSync(cachePath, "utf8")) as Record<string, unknown>;
      writeFileSync(cachePath, JSON.stringify({ ...cached, body: { license: "MIT", scripts: null } }));
      const refetch = packument({ name: "cached", version: "1.0.0", license: "GPL-3.0", scripts: {} });
      const findings = await checkLicenseCompliance(scope([{ name: "cached", version: "1.0.0", direct: true }]), { fetchImpl: refetch, cacheDir, emitAssessment: true });
      expect(refetch).toHaveBeenCalledTimes(1);
      expect(findings.map((finding) => finding.id)).toContain("SUP-LICENSE-COPYLEFT-cached@1.0.0");
    } finally { rmSync(cacheDir, { recursive: true, force: true }); }
  });

  // #1213: license classification off a lockfile needs no network, so unlike checkSlopsquat this
  // tier still runs under skipNetworkChecks — pinning off only the fallback keeps the dry-run
  // artifact deterministic while the copyleft detection stays exercised by the committed gate.
  it("classifies from the lockfile with skipRegistry, and discloses only what the lockfile could not answer", async () => {
    const fetchImpl = packument({ license: "MIT" });
    const findings = await checkLicenseCompliance(
      scope([
        { name: "gpl-lib", version: "1.0.0", license: "GPL-3.0", direct: false },
        { name: "silent-lib", version: "2.0.0", direct: true },
      ]),
      { fetchImpl, skipRegistry: true },
    );
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(findings.map((f) => f.id)).toEqual(["SUP-LICENSE-COPYLEFT-gpl-lib@1.0.0", "SUP-LICENSE-00"]);
    expect(findings[1]?.evidence).toContain("silent-lib@2.0.0");
    expect(findings[1]?.evidence).not.toContain("gpl-lib");
  });
});

// #1067: `skipNetworkChecks` (the deterministic dry-run harness) omitted both tiers with nothing
// said about it, so the committed artifact's silence read as two clean verdicts.
describe("deliberately skipped registry tier (#1067)", () => {
  it("states which packages went unassessed and that the skip was deliberate", () => {
    for (const finding of [slopsquatCoverageFinding(["react", "next"], NETWORK_SKIPPED_REASON), licenseCoverageFinding(["react", "next"], NETWORK_SKIPPED_REASON)]) {
      expect(finding.severity).toBe("Info");
      expect(finding.confidence).toBe("N/A");
      expect(finding.evidence).toContain("deliberately skipped");
      expect(finding.evidence).toContain("react, next");
      expect(finding.impact).toMatch(/NOT a (finding that every dependency exists|clean license bill)/);
    }
  });

  it("samples rather than dumps the name list once it is long", () => {
    const names = Array.from({ length: 30 }, (_, i) => `pkg-${i}`);
    const evidence = slopsquatCoverageFinding(names, NETWORK_SKIPPED_REASON).evidence;
    expect(evidence).toContain("pkg-0");
    expect(evidence).toContain("and 10 more");
    expect(evidence).not.toContain("pkg-29");
  });
});

// #1231 — the six checks #1213 left manifest-scoped, each with its own widening decision. These
// tests are about WHICH SET each one reads and what it says about the set it did not read; the
// detection logic itself is covered by the describes above.
describe("resolved-tree widening (#1231)", () => {
  const tree = { declared: new Set(["react"]), source: "pnpm-lock.yaml" };

  it("flags a typosquat that only the resolved tree reaches, and says it is not the client's to edit", () => {
    const [finding] = checkTyposquat(["react", "expres"], tree);
    expect(finding?.id).toBe("SUP-TYPO-expres");
    expect(finding?.location).toBe("pnpm-lock.yaml (expres)");
    expect(finding?.evidence).toContain("reached only through the resolved dependency tree");
    expect(finding?.fix).toContain("npm ls expres");
  });

  it("flags a known-malicious package reached transitively — the event-stream delivery shape", () => {
    const [finding] = checkKnownIoc(["react", "flatmap-stream"], "package.json", tree);
    expect(finding?.severity).toBe("Critical");
    expect(finding?.location).toBe("pnpm-lock.yaml (flatmap-stream)");
    expect(finding?.evidence).toContain("event-stream delivery shape");
  });

  // A caller with only a manifest passes no tree, and must get byte-identical wording to before —
  // the declared/transitive clause is additive, not a rewrite of every existing row.
  it("says nothing about the tree when the caller had no tree to give it", () => {
    const [typo] = checkTyposquat(["expres"]);
    expect(typo?.location).toBe("package.json");
    expect(typo?.evidence).not.toContain("resolved dependency tree");
    const [ioc] = checkKnownIoc(["flatmap-stream"]);
    expect(ioc?.location).toBe("package.json (flatmap-stream)");
    expect(ioc?.evidence).not.toContain("event-stream delivery shape");
  });

  it("attributes a range finding to the workspace member that declared it, not to the root", () => {
    const [finding] = checkUnpinnedDependencies([
      { manifest: "package.json", name: "zod", range: "3.22.0" },
      { manifest: "apps/web/package.json", name: "react", range: "^18.2.0" },
    ]);
    expect(finding?.evidence).toContain("react@^18.2.0 (apps/web/package.json)");
    expect(finding?.location).toBe("apps/web/package.json");
  });

  it("names the manifest count rather than one file when several members are flagged", () => {
    const [finding] = checkNonRegistryDependencies([
      { manifest: "apps/web/package.json", name: "left-pad", range: "git+https://example.com/left-pad.git" },
      { manifest: "apps/api/package.json", name: "local", range: "file:../local-pkg" },
    ]);
    expect(finding?.location).toBe("2 workspace manifests");
  });

  it("sees a workspace member's postinstall, which the root-only read never did", () => {
    const [finding] = checkInstallScripts([
      { label: "package.json", scripts: { build: "next build" } },
      { label: "apps/web/package.json", scripts: { postinstall: "node ./setup.js" } },
    ]);
    expect(finding?.evidence).toBe("apps/web/package.json → postinstall: node ./setup.js");
    expect(finding?.location).toBe("apps/web/package.json (scripts)");
  });
});

// #1231 — the registry existence check widened from the root manifest to every workspace member's,
// which is unbounded in principle. A silent truncation is the one outcome the cap must not have.
describe("checkSlopsquat registry-lookup cap (#1231)", () => {
  it("stops at the cap and names it, rather than truncating silently", async () => {
    const fetchImpl = vi.fn(async () => new Response("", { status: 200 })) as unknown as typeof fetch;
    const findings = await checkSlopsquat(Array.from({ length: 320 }, (_, i) => `pkg-${i}`), fetchImpl);
    expect(fetchImpl).toHaveBeenCalledTimes(300);
    const coverage = findings.find((f) => f.id === "SUP-SLOPSQUAT-00");
    expect(coverage?.title).toContain("did not run for 20 dependencies");
    expect(coverage?.evidence).toContain("cap of 300 packages was reached");
    expect(coverage?.evidence).toContain("pkg-300");
  });
});

// #1231/#1232 — the row that makes each check's scope legible in the deliverable. #1213's lesson is
// that a defensible scope decision recorded only in a comment is, from the client's side,
// indistinguishable from an oversight.
describe("supplyChainScopeFinding (SUP-SCOPE-00)", () => {
  const scope = (over: Partial<LicenseScope> = {}): LicenseScope => ({
    rangeScopes: [],
    candidates: [],
    source: "pnpm-lock.yaml",
    completeness: "complete",
    note: "",
    direct: 4,
    transitive: 391,
    declaredFrom: { manifests: 3, source: "pnpm-workspace.yaml", unresolvedGlobs: [], unreadable: [] },
    ...over,
  });
  const args = { license: scope(), treeNames: 395, declaredNames: 40, workspaceInternalNames: [], osvRan: true };

  it("names manifest bounds and the independently measured declared-range population", () => {
    const finding = supplyChainScopeFinding(args);
    expect(finding.severity).toBe("Info");
    expect(finding.confidence).toBe("N/A");
    expect(finding.evidence).toContain("3 manifests (pnpm-workspace.yaml)");
    expect(finding.evidence).toContain("395 package names from pnpm-lock.yaml");
    expect(finding.evidence).toContain("SUP-UNPINNED and SUP-NON-REGISTRY");
    expect(finding.evidence).toContain("integrity hash");
    expect(finding.impact).toContain("NOT a verdict that the tree is clean");
  });

  it("keeps format-specific range facts in evidence and fix text and rejects the old blanket source claim", () => {
    const npm = parsePackageLock(JSON.stringify({ lockfileVersion: 3, packages: { "node_modules/parent": { version: "1.0.0", dependencies: { child: "^1.0.0" }, peerDependencies: { react: "^18.0.0" } } } })).ranges;
    const pnpm = parsePnpmLock("lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      child:\n        specifier: ^1.0.0\n        version: 1.0.0\npackages:\n  child@1.0.0:\n").ranges;
    const yarn = parseYarnLock('child@^1.0.0:\n  version "1.0.0"\n').ranges;
    const forbidden = /tree cannot answer|never the range that was declared|range, which only a manifest carries|RANGE STRING, which only a manifest has|declared range, which no lockfile records/i;
    for (const range of [npm, pnpm, yarn]) {
      const finding = supplyChainScopeFinding({ ...args, license: scope({ source: range.source, rangeScopes: [range] }) });
      expect(finding.evidence).toContain(`${range.source} (${range.format} version ${range.sourceVersion}`);
      expect(finding.evidence).toContain(`${range.edges.length} admitted third-party range edges`);
      expect(`${finding.evidence} ${finding.fix}`).not.toMatch(forbidden);
      expect(finding.fix).toContain("npm v2/v3 transitive declaration ranges and validated pnpm importer declarations are assessed");
    }
    expect(pnpm.detail).toContain("present but unread");
    expect(yarn.detail).toContain("selector range(s)");
    expect(readFileSync(new URL("./supply-chain.ts", import.meta.url), "utf8")).not.toMatch(forbidden);
  });

  it("moves the curated CVE table into the tree-wide set exactly when osv-scanner did not run", () => {
    expect(supplyChainScopeFinding(args).evidence).toContain("selected inputs named in its independent receipt");
    expect(supplyChainScopeFinding({ ...args, osvRan: false }).evidence).toContain("widened for this pass because no successfully assessed OSV input was recorded");
  });

  it("reports pnpm install-script coverage from fetched metadata without claiming the whole population is uncomputable", () => {
    const metadata: DependencyMetadataEvidence = {
      schemaVersion: 1, population: 2, processed: 2, cacheHits: 0, registryRequests: 2, complete: true,
      outcomes: [
        { coordinate: "builder@1.0.0", status: "registry", provenance: "https://registry.npmjs.org/builder/1.0.0", hasInstallScript: true, installScriptAssessment: "present" },
        { coordinate: "unknown@1.0.0", status: "registry", provenance: "https://registry.npmjs.org/unknown/1.0.0", installScriptAssessment: "unsupported" },
      ],
    };
    const finding = supplyChainScopeFinding({ ...args, dependencyMetadataEvidence: metadata });
    expect(finding.evidence).toContain("registry/local metadata separately assessed 2 of 2 packages");
    expect(finding.evidence).toContain("present 1, absent 0, unsupported 1");
    expect(finding.evidence).toContain("SUP-METADATA-00");
    expect(finding.evidence).not.toContain("SUP-INSTALL-SCRIPT-DEP, not computable against pnpm-lock.yaml");
  });

  it("#1344: names the workspace-internal packages excluded from the registry-backed checks, and says nothing when there are none", () => {
    expect(supplyChainScopeFinding(args).evidence).not.toContain("workspace-internal");
    const finding = supplyChainScopeFinding({ ...args, workspaceInternalNames: ["@kit/ui", "@kit/supabase"] });
    expect(finding.evidence).toContain("2 workspace-internal package name(s) — @kit/ui, @kit/supabase");
    expect(finding.evidence).toContain("SUP-SLOPSQUAT-*");
  });

  it("discloses a workspace glob that resolved to nothing instead of a plausible-looking count", () => {
    const finding = supplyChainScopeFinding({
      ...args,
      license: scope({ declaredFrom: { manifests: 1, source: "pnpm-workspace.yaml", unresolvedGlobs: ["packages/*"], unreadable: ["apps/web/package.json"] } }),
    });
    expect(finding.evidence).toContain("matched no package.json");
    expect(finding.evidence).toContain("packages/*");
    expect(finding.evidence).toContain("could not be parsed");
  });
});
