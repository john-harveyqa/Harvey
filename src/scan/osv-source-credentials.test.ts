import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { inventoryOsvInputs } from "./dependencies.js";
import { buildSbom, licenseScope, reportVersions } from "../sbom.js";

// GitLab #2688: a package-lock v1 entry records its source in the version slot. The OSV preflight listed each such
// entry as `npm:<name>@<version slot>`, and DEP-OSV-00 and SUP-SCOPE-00 printed that list, credentials included, into
// the findings, the rendered page and the SARIF export. The scan below runs the real registry; only Semgrep and the
// secret pass are replaced. Every lockfile here has an unresolved version, so osv-scanner is never started, and one
// that was would fail the test rather than answer. The scan runs with its network checks on and `fetch` replaced by a
// recorder that answers every request with a network error, so a version sent to the registry is an output too.
vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return { ...actual, execFileSync: vi.fn((bin: string, args: string[], opts: unknown) => {
    if (bin === "osv-scanner") throw new Error("osv-scanner must not run for a lockfile with an unresolved version");
    return actual.execFileSync(bin as never, args as never, opts as never);
  }) };
});
vi.mock("./secrets.js", async (importOriginal) => ({ ...await importOriginal<typeof import("./secrets.js")>(), scanSecrets: vi.fn(() => []), resolveBundleScan: vi.fn(() => ({})) }));
vi.mock("./semgrep.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./semgrep.js")>();
  return { ...actual, runSemgrep: vi.fn(() => ({ result: { results: [], errors: [], paths: { scanned: [], skipped: [] }, time: { rules: [], fixpoint_timeouts: [] } } })) };
});

const { assembleEngagementDocument } = await import("../audit-report.js");
const { conservationLedger } = await import("../conservation-ledger.js");
const { renderFidelityBreaches } = await import("../render-fidelity.js");
const { toSarif } = await import("../sarif.js");
const { buildHtml } = await import("../../report-template/render.mjs");
const { runMechanicalScanDetailed } = await import("./mechanical.js");

// Each shape is a source a v1 lockfile can hold in the version slot, the canary a credential in it, and what the report
// prints for it instead: the package and the part of the source that locates it.
const SHAPES = [
  { name: "pw-pkg", shape: "password userinfo", source: "https://deploy:hunter2pw@host.example.com/pw-pkg/-/pw-pkg-1.0.0.tgz", canary: "hunter2pw", printed: "npm:pw-pkg@https://host.example.com/…/pw-pkg-1.0.0.tgz" },
  { name: "user-token-pkg", shape: "username-only token", source: "git+https://lettersonlytokenvalue@github.com/acme/user-token-pkg.git#abc1234", canary: "lettersonlytokenvalue", printed: "npm:user-token-pkg@https://github.com/acme/user-token-pkg.git#abc1234" },
  { name: "query-pkg", shape: "query token", source: "https://host.example.com/query-pkg.tgz?token=querytokencanaryvalue", canary: "querytokencanaryvalue", printed: "npm:query-pkg@https://host.example.com/…/query-pkg.tgz" },
  { name: "path-pkg", shape: "token in a path segment", source: "https://npm-proxy.fury.io/pathsegmenttokenvalue/acme/path-pkg/-/path-pkg-1.0.0.tgz", canary: "pathsegmenttokenvalue", printed: "npm:path-pkg@https://npm-proxy.fury.io/…/path-pkg-1.0.0.tgz" },
  { name: "ssh-pkg", shape: "ssh user", source: "git+ssh://sshusercanaryvalue@github.com/acme/ssh-pkg.git#0123456789abcdef", canary: "sshusercanaryvalue", printed: "npm:ssh-pkg@ssh://github.com/acme/ssh-pkg.git#0123456789abcdef" },
  { name: "scp-pkg", shape: "scp-like address that does not parse", source: "scpusercanaryvalue@github.com:acme/scp-pkg.git", canary: "scpusercanaryvalue", printed: "npm:scp-pkg@a git source" },
  // A curated package, so the curated disclosure (DEP-CURATED-00) reads the same entry in the same run.
  { name: "undici", shape: "password userinfo on a curated package", source: "https://deploy:curatedpasswordvalue@host.example.com/undici/-/undici-5.0.0.tgz", canary: "curatedpasswordvalue", printed: "npm:undici@https://host.example.com/…/undici-5.0.0.tgz" },
] as const;

type Shape = (typeof SHAPES)[number];

const v1Lock = (shapes: readonly Shape[]): string => JSON.stringify({ name: "t", lockfileVersion: 1, dependencies: {
  ...Object.fromEntries(shapes.map((shape) => [shape.name, { version: shape.source }])),
  // A release copy beside the sources: it is a resolved package, and the run judges it as before.
  jsonwebtoken: { version: "8.5.1", resolved: "https://registry.npmjs.org/jsonwebtoken/-/jsonwebtoken-8.5.1.tgz", integrity: "sha512-AAAA" },
} });

// The same slot in a v3 `packages` entry takes the same path through the preflight.
const v3Lock = (shapes: readonly Shape[]): string => JSON.stringify({ name: "t", lockfileVersion: 3, packages: {
  "": { name: "t" },
  ...Object.fromEntries(shapes.map((shape) => [`node_modules/${shape.name}`, { version: shape.source }])),
  "node_modules/jsonwebtoken": { version: "8.5.1" },
} });

const manifest = (shapes: readonly Shape[]): string => JSON.stringify({ name: "t", dependencies: { ...Object.fromEntries(shapes.map((shape) => [shape.name, "*"])), jsonwebtoken: "8.5.1" } });

describe("a credential in a lockfile source reaches no delivered output (#2688)", () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "harvey-osv-source-"));
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  async function scanAndRender(): Promise<{ findings: Awaited<ReturnType<typeof runMechanicalScanDetailed>>["findings"]; surfaces: Record<string, string>; requests: string[] }> {
    const requests: string[] = [];
    vi.stubGlobal("fetch", vi.fn(async (input: string | URL | Request) => {
      requests.push(input instanceof Request ? input.url : String(input));
      throw new TypeError("fetch failed: this test makes no network request");
    }));
    let scan: Awaited<ReturnType<typeof runMechanicalScanDetailed>>;
    try {
      scan = await runMechanicalScanDetailed({ dir });
    } finally {
      vi.unstubAllGlobals();
    }
    const document = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, scan.findings, {
      client: "Fixture", subtitle: "Audit", date: "2026-12-08", commit: "fixture", auditor: "Harvey", confidential: true,
      overallHealth: 5, tenantIsolation: "Unmeasured", authModel: "Unmeasured", headline: "Lockfile source credentials", scope: "Fixture", methodology: "Mechanical", outOfScope: "Live application",
    });
    const html = buildHtml(document);
    expect(conservationLedger(scan.findings, document.findings).ok).toBe(true);
    expect(renderFidelityBreaches(document, html)).toEqual([]);
    return { findings: scan.findings, surfaces: {
      // Read first: a request can be printed back as a row's provenance, and this says it left the machine.
      // A request path is percent-encoded, so it is read decoded as well as written.
      requests: requests.map((url) => `${url} ${decodeURIComponent(url)}`).join("\n"),
      findings: JSON.stringify(scan.findings),
      document: JSON.stringify(document),
      html,
      sarif: JSON.stringify(toSarif(document.findings, { coverage: document.coverage! })),
      sbom: JSON.stringify(buildSbom(dir, { timestamp: "2026-12-08T00:00:00.000Z" })),
    }, requests };
  }

  // Several lockfiles in one run, each holding several shapes, in both orders: a strip remembered per lockfile or per
  // package would leave one of them unstripped.
  const LAYOUTS: { label: string; files: [string, string][] }[] = [
    { label: "one v1 lockfile holding every shape", files: [["package-lock.json", v1Lock(SHAPES)]] },
    { label: "a v1 root lockfile and a nested v1 lockfile with the shapes in the other order", files: [["package-lock.json", v1Lock(SHAPES.slice(0, 4))], ["svc/package-lock.json", v1Lock([...SHAPES].reverse())]] },
    { label: "a nested v3 lockfile beside a root v1 lockfile", files: [["package-lock.json", v1Lock(SHAPES.slice(4))], ["svc/package-lock.json", v3Lock(SHAPES)]] },
  ];

  for (const layout of LAYOUTS) {
    it(`${layout.label}: no canary is in the findings, the document, the page, the SARIF export or the SBOM, and the row names each package and where it came from`, async () => {
      for (const [file, text] of layout.files) {
        mkdirSync(join(dir, file, ".."), { recursive: true });
        writeFileSync(join(dir, file, "..", "package.json"), manifest(SHAPES));
        writeFileSync(join(dir, file), text);
      }
      const { findings, surfaces, requests } = await scanAndRender();
      // Per-version registry lookups of the source copies ran, so a regression that sends the raw slot would be seen here.
      expect(requests.filter((url) => /registry\.npmjs\.org\/[^/]+\/https?%3A/.test(url)).length, requests.join("\n")).toBeGreaterThan(0);
      for (const shape of SHAPES) {
        for (const [surface, text] of Object.entries(surfaces)) {
          const rows = findings.filter((f) => JSON.stringify(f).includes(shape.canary)).map((f) => f.id);
          expect(text.includes(shape.canary), `${shape.shape} canary in ${surface} (rows ${rows.join(", ") || "none"})`).toBe(false);
        }
      }
      const osv = findings.find((f) => f.id === "DEP-OSV-00");
      const scope = findings.find((f) => f.id === "SUP-SCOPE-00");
      expect(osv, "DEP-OSV-00").toBeDefined();
      expect(scope, "SUP-SCOPE-00").toBeDefined();
      const listed = new Set(layout.files.flatMap(([file, text]) => SHAPES.filter((shape) => text.includes(shape.source)).map((shape) => [file, shape] as const)));
      for (const [file, shape] of listed) {
        expect(osv!.evidence, `${shape.shape} in ${file}`).toContain(shape.printed);
        expect(scope!.evidence, `${shape.shape} in ${file}`).toContain(shape.printed);
      }
      // The release copy is still a resolved package of the run, not swept into the stripped list.
      expect(osv!.evidence).not.toContain("npm:jsonwebtoken@a ");
    });
  }

  it("the preflight inventory itself holds no canary and lists each source copy by its stripped source, beside the release copy", () => {
    writeFileSync(join(dir, "package.json"), manifest(SHAPES));
    writeFileSync(join(dir, "package-lock.json"), v1Lock(SHAPES));
    const inventory = JSON.stringify(inventoryOsvInputs(dir));
    for (const shape of SHAPES) expect(inventory, shape.shape).not.toContain(shape.canary);
    for (const shape of SHAPES) expect(inventory, shape.shape).toContain(shape.printed);
    expect(inventory).toContain("npm:jsonwebtoken@8.5.1");
  });

  it("the SBOM lists each source copy with its stripped source as the version, in bom-ref and purl too", () => {
    writeFileSync(join(dir, "package.json"), manifest(SHAPES));
    writeFileSync(join(dir, "package-lock.json"), v1Lock(SHAPES));
    const bom = buildSbom(dir, { timestamp: "2026-12-08T00:00:00.000Z" }).bom as { components: { name: string; version: string; purl: string; "bom-ref": string }[] };
    for (const shape of SHAPES) {
      const component = bom.components.find((c) => c.name === shape.name);
      expect(component, shape.shape).toBeDefined();
      expect(`npm:${component!.name}@${component!.version}`, shape.shape).toBe(shape.printed);
      expect(component!.purl, shape.shape).toBe(`pkg:npm/${shape.name}@${encodeURIComponent(component!.version)}`);
      expect(component!["bom-ref"], shape.shape).toBe(`${shape.name}@${component!.version}`);
      expect(JSON.stringify(component), shape.shape).not.toContain(shape.canary);
    }
    expect(bom.components.find((c) => c.name === "jsonwebtoken")).toMatchObject({ version: "8.5.1", purl: "pkg:npm/jsonwebtoken@8.5.1" });
  });

  // Criterion 5 of #2688: a release entry whose `resolved` URL carries a credential (a private registry). The SBOM
  // prints no `resolved`, and no row may print it either; one source entry keeps osv-scanner from being started.
  it("a credentialed resolved URL on a release entry, v1 and v3, is in no output and the SBOM keeps the release version", async () => {
    const resolved = (name: string, canary: string): string => `https://deploy:${canary}@npm.example.com/${name}/-/${name}-1.0.0.tgz?token=${canary}q`;
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t", dependencies: { "v1-pkg": "1.0.0", "pw-pkg": "*" } }));
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ name: "t", lockfileVersion: 1, dependencies: {
      "v1-pkg": { version: "1.0.0", resolved: resolved("v1-pkg", "resolvedvonecanary"), integrity: "sha512-AAAA" },
      "pw-pkg": { version: SHAPES[0].source },
    } }));
    mkdirSync(join(dir, "svc"));
    writeFileSync(join(dir, "svc/package.json"), JSON.stringify({ name: "svc", dependencies: { "v3-pkg": "1.0.0", "pw-pkg": "*" } }));
    writeFileSync(join(dir, "svc/package-lock.json"), JSON.stringify({ name: "svc", lockfileVersion: 3, packages: { "": { name: "svc" },
      "node_modules/v3-pkg": { version: "1.0.0", resolved: resolved("v3-pkg", "resolvedvthreecanary"), integrity: "sha512-AAAA" },
      "node_modules/pw-pkg": { version: SHAPES[0].source } } }));
    const { surfaces } = await scanAndRender();
    for (const canary of ["resolvedvonecanary", "resolvedvthreecanary", SHAPES[0].canary]) {
      for (const [surface, text] of Object.entries(surfaces)) expect(text.includes(canary), `${canary} in ${surface}`).toBe(false);
    }
    const bom = buildSbom(dir, { timestamp: "2026-12-08T00:00:00.000Z" }).bom as { components: { name: string; version: string }[] };
    expect(bom.components.find((c) => c.name === "v1-pkg")).toMatchObject({ version: "1.0.0" });
  });

  // Yarn writes the package's own version on the `version` line, so a source there comes from a hand-made or generated
  // lockfile; the parser takes it through the same strip, and keeps Berry's local-package placeholder as it is.
  it("a yarn lockfile's version line is stripped the same way in the inventory, the rows and the SBOM, and Berry's placeholder and a single word are kept", async () => {
    writeFileSync(join(dir, "package.json"), manifest(SHAPES));
    writeFileSync(join(dir, "yarn.lock"), ["# yarn lockfile v1", "", ...SHAPES.flatMap((shape) => [`"${shape.name}@*":`, `  version "${shape.source}"`, ""]),
      "\"jsonwebtoken@8.5.1\":", "  version \"8.5.1\"", ""].join("\n"));
    const inventory = JSON.stringify(inventoryOsvInputs(dir));
    const { findings, surfaces } = await scanAndRender();
    const osv = findings.find((f) => f.id === "DEP-OSV-00")!;
    for (const shape of SHAPES) {
      expect(inventory, shape.shape).not.toContain(shape.canary);
      expect(osv.evidence, shape.shape).toContain(shape.printed);
      for (const [surface, text] of Object.entries(surfaces)) expect(text.includes(shape.canary), `${shape.shape} canary in ${surface}`).toBe(false);
    }
  });

  // 509-S1-3: what the version strip keeps. A release version and Yarn's placeholder whole; a value that starts like a
  // release and goes on past it only its leading numbers; a short word through redactSecrets; a word of 20 characters
  // or more (the length of a bare token) as its kind.
  it("keeps a release version, a short word and Yarn's placeholder, and cuts what goes past them", () => {
    const printed = (raw: string): string => reportVersions([{ name: "x", raw, where: "node_modules/x" }])("x", raw);
    for (const kept of ["8.5.1", "v1.2.3", "1", "1.0.0-beta.1", "1.0.0+build.5", "0.0.0-use.local", "not-a-version", "latest"]) expect(printed(kept), kept).toBe(kept);
    expect(printed("1.0.0+https://u:buildmetacanary@host.example.com/x.tgz")).toBe("1.0.0…");
    expect(printed("9.0.0-beta.1+https://u:buildmetacanary@host.example.com/x.tgz")).toBe("9.0.0-beta.1…");
    expect(printed("v1:vprefixcanary@host.example.com")).toBe("v1…");
    expect(printed("1234567890abcdef1234567890abcdef12345678")).toBe("1234567890…");
    expect(printed("deadbeefcafe1223344556677889900aabbccdd")).toBe("a source that is not a URL");
    expect(printed("npm_abcdefghijklmnopqrstuvwxyz0123456789")).toBe("a source that is not a URL");
    expect(printed("QUJDREVGR0hJSktMTU5PUFFSU1RVVg")).toBe("a source that is not a URL");
  });

  // 509-S1-3 and 509-R1-2 at the seam: the cut release, the long word and an `npm:` alias whose target is a credentialed
  // URL reach no output, and the alias still names its target package and host.
  it("a version slot that starts like a release, a long word and a credentialed npm: alias reach no output", async () => {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t", dependencies: { "build-pkg": "*", "vprefix-pkg": "*", "hex-pkg": "*", "aliased": "*", "pw-pkg": "*" } }));
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ name: "t", lockfileVersion: 1, dependencies: {
      "build-pkg": { version: "1.0.0+https://u:buildmetacanary@host.example.com/build-pkg.tgz" },
      "vprefix-pkg": { version: "v1:vprefixcanary@host.example.com" },
      "hex-pkg": { version: "deadbeefcafe1223344556677889900aabbccdd" },
      aliased: { version: "npm:real@https://deploy:aliaspasswordcanary@host.example.com/real/-/real-1.0.0.tgz" },
      "pw-pkg": { version: SHAPES[0].source },
    } }));
    const { surfaces } = await scanAndRender();
    for (const canary of ["buildmetacanary", "vprefixcanary", "deadbeefcafe1223344556677889900aabbccdd", "aliaspasswordcanary", SHAPES[0].canary]) {
      for (const [surface, text] of Object.entries(surfaces)) expect(text.includes(canary), `${canary} in ${surface}`).toBe(false);
    }
    expect(surfaces.sbom).toContain("npm:real@https://host.example.com/…/real-1.0.0.tgz");
  });

  // 509-R1-1: two different sources of one package that print alike (an upstream and a fork tarball with one file name,
  // two private-registry projects, two tags, two that differ only in a credential) stay two copies everywhere: the SBOM,
  // the license population and the OSV not-assessed list, each told apart by its install path.
  const ALIKE: { label: string; first: string; second: string; canaries: string[] }[] = [
    { label: "an upstream and a fork tarball with one file name", first: "https://github.com/acme/lib/archive/v1.0.0.tar.gz", second: "https://github.com/forkowner/lib/archive/v1.0.0.tar.gz", canaries: [] },
    { label: "two private-registry projects", first: "https://gitlab.example.com/api/v4/projects/12/packages/npm/lib/-/lib-1.0.0.tgz", second: "https://gitlab.example.com/api/v4/projects/34/packages/npm/lib/-/lib-1.0.0.tgz", canaries: [] },
    { label: "two tags of one repository", first: "git+https://github.com/acme/lib.git#v1.0.0", second: "git+https://github.com/acme/lib.git#v2.0.0", canaries: [] },
    { label: "two copies that differ only in a credential", first: "https://deploy:alikeonecanary@host.example.com/lib/-/lib-1.0.0.tgz", second: "https://deploy:aliketwocanary@host.example.com/lib/-/lib-1.0.0.tgz", canaries: ["alikeonecanary", "aliketwocanary"] },
  ];
  for (const { label, first, second, canaries } of ALIKE) {
    for (const layout of ["v1", "v3"] as const) {
      it(`${layout}, ${label}: two copies in the SBOM, the license population and DEP-OSV-00, told apart by install path`, async () => {
        writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t", dependencies: { lib: "*", a: "*" } }));
        writeFileSync(join(dir, "package-lock.json"), JSON.stringify(layout === "v1"
          ? { name: "t", lockfileVersion: 1, dependencies: { lib: { version: first, integrity: "sha512-UPSTREAM" }, a: { version: "1.0.0", dependencies: { lib: { version: second, integrity: "sha512-FORK" } } } } }
          : { name: "t", lockfileVersion: 3, packages: { "": { name: "t" }, "node_modules/lib": { version: first }, "node_modules/a": { version: "1.0.0" }, "node_modules/a/node_modules/lib": { version: second } } }));
        const bom = buildSbom(dir, { timestamp: "2026-12-08T00:00:00.000Z" }).bom as { components: { name: string; version: string; "bom-ref": string }[] };
        const libs = bom.components.filter((c) => c.name === "lib");
        expect(libs.map((c) => c.version), "SBOM").toHaveLength(2);
        expect(new Set(libs.map((c) => c["bom-ref"])).size, "distinct bom-refs").toBe(2);
        expect(libs.map((c) => c.version).sort().map((v) => v.replace(/^.* \((.*)\)$/, "$1"))).toEqual(["node_modules/a/node_modules/lib", "node_modules/lib"]);
        expect(licenseScope(dir).candidates.filter((c) => c.name === "lib"), "license candidates").toHaveLength(2);
        const unresolved = inventoryOsvInputs(dir).inputs.flatMap((input) => input.unresolvedPackages ?? []).filter((id) => id.startsWith("npm:lib@"));
        expect(unresolved, "OSV not-assessed identities").toHaveLength(2);
        const { findings, surfaces } = await scanAndRender();
        const osv = findings.find((f) => f.id === "DEP-OSV-00")!;
        for (const id of unresolved) expect(osv.evidence, id).toContain(id);
        for (const canary of canaries) for (const [surface, text] of Object.entries(surfaces)) expect(text.includes(canary), `${canary} in ${surface}`).toBe(false);
      });
    }
  }

  it("one source at two install paths is one copy, as before, and prints no install path", () => {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t", dependencies: { lib: "*", a: "*" } }));
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ name: "t", lockfileVersion: 1, dependencies: {
      lib: { version: "https://github.com/acme/lib/archive/v1.0.0.tar.gz" }, a: { version: "1.0.0", dependencies: { lib: { version: "https://github.com/acme/lib/archive/v1.0.0.tar.gz" } } } } }));
    const bom = buildSbom(dir, { timestamp: "2026-12-08T00:00:00.000Z" }).bom as { components: { name: string; version: string }[] };
    expect(bom.components.filter((c) => c.name === "lib").map((c) => c.version)).toEqual(["https://github.com/…/v1.0.0.tar.gz"]);
  });

  // 509-R2-1: the alias declaration is matched raw and stripped only where it is printed. A Yarn alias whose registry
  // range is long or carries a build part resolves exactly as on main (measured against main e754642e2 with the same
  // lockfiles): the copy is renamed to its target and assessed, and no second candidate appears.
  const YARN_ALIASES: { range: string; main: string[] }[] = [
    { range: ">=1.0.0 <2.0.0 || >=3.0.0 <4.0.0 || >=5.0.0 <6.0.0 || >=7.0.0 <8.0.0", main: ["real@1.2.3 direct"] },
    { range: "1.2.3+build.5", main: ["real@1.2.3 direct"] },
    { range: "1.2.3-rc.1+build.5", main: ["unresolved npm:real@1.2.3-rc.1+build.5 at package.json"] },
    { range: "^1.2.0", main: ["real@1.2.3 direct"] },
  ];
  const candidateText = (candidate: ReturnType<typeof licenseScope>["candidates"][number]): string => candidate.unresolvedAlias
    ? `unresolved ${candidate.unresolvedAlias.declared} at ${candidate.unresolvedAlias.ownerPath ?? ""}`
    : `${candidate.name}@${candidate.version}${candidate.direct ? " direct" : ""}`;
  for (const { range, main } of YARN_ALIASES) {
    it(`a yarn alias npm:real@${range} resolves as on main`, () => {
      const spec = `npm:real@${range}`;
      writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t", dependencies: { foo: spec } }));
      writeFileSync(join(dir, "yarn.lock"), ["# yarn lockfile v1", "", `"foo@${spec}":`, "  version \"1.2.3\"", "  resolved \"https://registry.npmjs.org/real/-/real-1.2.3.tgz#abc\"", "  integrity sha512-AAAA", ""].join("\n"));
      expect(licenseScope(dir).candidates.map(candidateText)).toEqual(main);
    });
  }

  // 509-R2-1: a manifest alias and the lockfile entries that record the same declaration are one candidate, because both
  // are compared raw; the credentialed target is printed stripped in the license rows and the SBOM.
  it("a credentialed npm: alias declared in the manifest and recorded in the lockfile is one candidate and is printed stripped", async () => {
    const spec = "npm:real@https://deploy:coexistcanaryvalue@host.example.com/real/-/real-1.0.0.tgz";
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t", dependencies: { foo: spec, a: "1.0.0" } }));
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ name: "t", lockfileVersion: 1, dependencies: {
      foo: { version: spec }, a: { version: "1.0.0", dependencies: { foo: { version: spec } } } } }));
    expect(licenseScope(dir).candidates.filter((candidate) => candidate.unresolvedAlias).map((candidate) => candidate.name)).toEqual(["foo"]);
    const { findings, surfaces } = await scanAndRender();
    // The manifest's own declaration is also a lockfile-sync unit, and SUP-LOCKFILE-DRIFT prints it raw: that row is
    // GitLab #2707 and is left out here; every other row, the SBOM and the requests are checked.
    const rows = JSON.stringify(findings.filter((f) => !f.id.startsWith("SUP-LOCKFILE-DRIFT-")));
    for (const [surface, text] of Object.entries({ rows, sbom: surfaces.sbom!, requests: surfaces.requests! })) expect(text.includes("coexistcanaryvalue"), `canary in ${surface}`).toBe(false);
    expect(JSON.stringify(findings.find((f) => f.id === "SUP-METADATA-00") ?? {}), "the license population names the alias").toContain("npm:real@https://host.example.com/…/real-1.0.0.tgz");
    expect(surfaces.sbom).toContain("npm:real@https://host.example.com/…/real-1.0.0.tgz");
  });

  // 509-R2-2: a slot that starts with a release and a prerelease keeps the prerelease, so the curated check still judges
  // 9.0.0-beta.1 (affected by CVE-2022-23540, fixed in 9.0.0) as main judged the raw slot, and prints no credential.
  it("jsonwebtoken at 9.0.0-beta.1 plus a credentialed URL still draws DEP-CVE-2022-23540, with no canary in any output", async () => {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t", dependencies: { jsonwebtoken: "*", "pw-pkg": "*" } }));
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ name: "t", lockfileVersion: 1, dependencies: {
      jsonwebtoken: { version: "9.0.0-beta.1+https://u:prereleasecanaryvalue@host.example.com/jsonwebtoken-9.0.0.tgz" },
      "pw-pkg": { version: SHAPES[0].source } } }));
    const { findings, surfaces } = await scanAndRender();
    expect(findings.map((f) => f.id)).toContain("DEP-CVE-2022-23540");
    for (const [surface, text] of Object.entries(surfaces)) expect(text.includes("prereleasecanaryvalue"), `canary in ${surface}`).toBe(false);
  });
});
