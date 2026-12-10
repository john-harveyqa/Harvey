import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Finding } from "../findings.js";
import { reportVersions } from "../sbom.js";
import { detectMiddlewareSoleAuthzFindings } from "./mw-sole-authz.js";

// GitLab #2701: M1-MWSOLE-01 says why a confirmed middleware gate is not proven, and that reason names the next
// version a lockfile installs and the range a package.json declares. Either slot can hold an install source with a
// credential in it. The scan below runs the real registry; only Semgrep and the secret pass are replaced, and the
// lockfile has no resolved version osv-scanner could be asked about. Each body is its own value: a `hidden` one carries a
// credential that must reach no delivered output, a `readable` one is a plain version or range that must still print,
// so a strip that blanks everything fails the second kind.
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
const { toSarif } = await import("../sarif.js");
const { buildHtml } = await import("../../report-template/render.mjs");
const { runMechanicalScanDetailed } = await import("./mechanical.js");

const GATE = `import { NextResponse } from "next/server";\nimport { getToken } from "next-auth/jwt";\nexport async function middleware(req) {\n  const token = await getToken({ req });\n  if (!token) return NextResponse.redirect(new URL("/login", req.url));\n  return NextResponse.next();\n}\nexport const config = { matcher: ["/((?!_next/static|favicon.ico).*)"] };\n`;
const ADMIN = `import { createClient } from "@supabase/supabase-js";\nexport const admin = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_ROLE_KEY);\n`;
const PAGE = `import { admin } from "../../../lib/admin";\nexport default async function Page() {\n  const { data } = await admin.from("audit").select("id");\n  return <pre>{JSON.stringify(data)}</pre>;\n}\n`;
const META = {
  client: "Fixture", subtitle: "Audit", date: "2026-12-10", commit: "fixture", auditor: "Harvey", confidential: true,
  overallHealth: 5, tenantIsolation: "Unmeasured", authModel: "Unmeasured", headline: "Middleware version credentials", scope: "Fixture", methodology: "Mechanical", outOfScope: "Live application",
};

const app = (prefix: string, manifest: Record<string, unknown>, lock?: Record<string, unknown>): Record<string, string> => ({
  [`${prefix}middleware.ts`]: GATE,
  [`${prefix}lib/admin.ts`]: ADMIN,
  [`${prefix}app/admin/open/page.tsx`]: PAGE,
  [`${prefix}package.json`]: JSON.stringify({ name: "fixture", dependencies: { "next-auth": "^4.24.11", ...manifest } }),
  ...(lock ? { [`${prefix}package-lock.json`]: JSON.stringify(lock) } : {}),
});
const v1Lock = (version: string) => ({ lockfileVersion: 1, dependencies: { next: { version } } });
const v3Lock = (version: string) => ({ lockfileVersion: 3, packages: { "": {}, "node_modules/next": { version } } });

// A source a package-lock version slot or a package.json range can hold, with the credential it carries.
const HIDDEN_VERSIONS = [
  { shape: "git source with a password", source: "git+https://deploy:hiddenlockpw01@example.com/acme/next.git#abc1234", canary: "hiddenlockpw01" },
  { shape: "tarball with a user name only", source: "https://hiddenlockuser02@example.com/next/-/next-16.0.0.tgz", canary: "hiddenlockuser02" },
  { shape: "tarball with a query token", source: "https://example.com/next/-/next-16.0.0.tgz?token=hiddenlockquery03", canary: "hiddenlockquery03" },
  { shape: "tarball with a token in a path segment", source: "https://npm.example.com/hiddenlockpath04/next/-/next-16.0.0.tgz", canary: "hiddenlockpath04" },
  { shape: "ssh source", source: "git+ssh://hiddenlockssh05@example.com/acme/next.git#0123456789abcdef", canary: "hiddenlockssh05" },
  { shape: "a version followed by a source", source: "16.2.10+https://u:hiddenlockbuild06@example.com/x.tgz", canary: "hiddenlockbuild06" },
] as const;
const HIDDEN_RANGES = [
  { shape: "git range with a password", spec: "git+https://deploy:hiddenrangepw11@example.com/acme/next.git#abc1234", canary: "hiddenrangepw11" },
  { shape: "tarball range with a query token", spec: "https://example.com/next/-/next-16.0.0.tgz?token=hiddenrangequery12", canary: "hiddenrangequery12" },
  { shape: "range with a user name only", spec: "git+https://hiddenrangeuser13@example.com/acme/next.git", canary: "hiddenrangeuser13" },
  { shape: "token in a path segment", spec: "https://npm.example.com/hiddenrangepath14/next/-/next-16.0.0.tgz", canary: "hiddenrangepath14" },
] as const;
// Versions the report printed before and must keep printing: a lockfile install below the fix, declared exactly.
const READABLE = ["14.2.5", "15.1.0", "13.4.0-beta.2"] as const;

function surfacesOf(findings: Finding[]): Record<string, string> {
  const document = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, findings, META);
  return {
    findings: JSON.stringify(findings),
    document: JSON.stringify(document),
    html: buildHtml(document),
    sarif: JSON.stringify(toSarif(document.findings, { coverage: document.coverage! })),
  };
}
const evidenceOf = (findings: Finding[]): string => findings.filter((f) => f.id === "M1-MWSOLE-01").map((f) => f.evidence).join("\n");

describe("a credential in a next version or range reaches no M1-MWSOLE-01 output (#2701)", () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "harvey-mwsole-cred-"));
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  async function scan(files: Record<string, string>): Promise<Finding[]> {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(dir, rel)), { recursive: true });
      writeFileSync(join(dir, rel), text);
    }
    const stubbed = vi.fn(async () => { throw new TypeError("fetch failed: this test makes no network request"); });
    vi.stubGlobal("fetch", stubbed);
    try {
      return (await runMechanicalScanDetailed({ dir })).findings;
    } finally {
      vi.unstubAllGlobals();
    }
  }

  const expectHidden = (findings: Finding[], canary: string, label: string): void => {
    for (const [surface, text] of Object.entries(surfacesOf(findings))) expect(text.includes(canary), `${label}: canary in ${surface}`).toBe(false);
  };

  for (const hidden of HIDDEN_RANGES) {
    it(`a package.json next range that is a ${hidden.shape} is stripped in the row, the document, the page and the SARIF export`, async () => {
      const findings = await scan(app("", { next: hidden.spec }));
      expect(findings.some((f) => f.id === "M1-MWSOLE-01"), "the row exists").toBe(true);
      // A token in a path segment is still printed by SUP-NON-REGISTRY (GitLab#2709, another producer); this test
      // holds M1-MWSOLE-01's own text for that shape and every surface for the others.
      if (hidden.shape === "token in a path segment") expect(evidenceOf(findings).includes(hidden.canary), "canary in the M1-MWSOLE-01 row").toBe(false);
      else expectHidden(findings, hidden.canary, hidden.shape);
    });
  }

  for (const hidden of HIDDEN_VERSIONS) {
    for (const [format, lock] of [["v1", v1Lock], ["v3", v3Lock]] as const) {
      it(`a ${format} lockfile whose next version is a ${hidden.shape} is stripped through the scan`, async () => {
        const findings = await scan(app("", { next: "^16.2.10" }, lock(hidden.source)));
        expect(findings.some((f) => f.id === "M1-MWSOLE-01" || f.id.startsWith("AUTH-mw-sole-authz")), "a finding exists").toBe(true);
        expectHidden(findings, hidden.canary, hidden.shape);
      });
    }
  }

  for (const version of READABLE) {
    it(`a plain lockfile version ${version} is still printed as written`, async () => {
      const findings = await scan(app("", { next: version }, v3Lock(version)));
      expect(evidenceOf(findings)).toContain(`installs next ${version}`);
    });
  }

  // 18-S2-1: the scan context's tree is the production source of the version, and the pnpm reader does not strip what it
  // reads (GitLab#2712), so each lockfile format below is read by the real tree. A pnpm lockfile also reaches other rows
  // (GitLab#2712 owns those); for it this holds the M1-MWSOLE rows on every surface, and for npm every surface.
  const LOCKFILES: { shape: string; file: string; canary: string; text: string; everySurface: boolean }[] = [
    { shape: "pnpm v6 digit-led key", file: "pnpm-lock.yaml", canary: "hiddenpnpmsix31", everySurface: false, text: "lockfileVersion: '6.0'\n\ndependencies:\n  next:\n    specifier: ^16.2.10\n    version: /next/2024/next.tgz?token=hiddenpnpmsix31\n\npackages:\n\n  /next/2024/next.tgz?token=hiddenpnpmsix31:\n    resolution: {integrity: sha512-AAAA}\n    dev: false\n" },
    { shape: "pnpm v5 digit-led key", file: "pnpm-lock.yaml", canary: "hiddenpnpmfive32", everySurface: false, text: "lockfileVersion: 5.4\n\nspecifiers:\n  next: ^16.2.10\n\ndependencies:\n  next: /next/2024/next.tgz?token=hiddenpnpmfive32\n\npackages:\n\n  /next/2024/next.tgz?token=hiddenpnpmfive32:\n    resolution: {integrity: sha512-AAAA}\n    dev: false\n" },
    { shape: "pnpm v9 source entry", file: "pnpm-lock.yaml", canary: "hiddenpnpmnine33", everySurface: false, text: "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      next:\n        specifier: https://h.example.com/next.tgz\n        version: https://h.example.com/next.tgz\n\npackages:\n\n  next@https://h.example.com/next.tgz:\n    resolution: {tarball: https://h.example.com/next.tgz}\n    version: 16.0.0+https://u:hiddenpnpmnine33@h.example.com/x.tgz\n" },
    { shape: "npm v1", file: "package-lock.json", canary: "hiddennpmone34", everySurface: true, text: JSON.stringify(v1Lock("git+https://u:hiddennpmone34@h.example.com/next.git#abc1234")) },
    { shape: "npm v3", file: "package-lock.json", canary: "hiddennpmthree35", everySurface: true, text: JSON.stringify(v3Lock("https://h.example.com/hiddennpmthree35/next/-/next-16.0.0.tgz")) },
    { shape: "yarn classic", file: "yarn.lock", canary: "hiddenyarn36", everySurface: false, text: `# yarn lockfile v1\n\n\nnext@https://u:hiddenyarn36@h.example.com/next.tgz:\n  version "16.0.0"\n  resolved "https://u:hiddenyarn36@h.example.com/next.tgz"\n` },
  ];
  for (const lockfile of LOCKFILES) {
    it(`a ${lockfile.shape} lockfile with a credential in its next version is hidden through a real scan`, async () => {
      const files = app("", { next: "^16.2.10" });
      files[lockfile.file] = lockfile.text;
      const findings = await scan(files);
      const rows = findings.filter((f) => f.id.startsWith("M1-MWSOLE") || f.id.startsWith("AUTH-mw-sole-authz"));
      expect(rows.length, "the middleware rows exist").toBeGreaterThan(0);
      expectHidden(lockfile.everySurface ? findings : rows, lockfile.canary, lockfile.shape);
    });
  }

  it("the declared range of a readable manifest is still printed as written beside a hidden one in another app, in either order", () => {
    const readable = app("apps/ok/", { next: "^14.2.5" });
    const hidden = app("apps/bad/", { next: HIDDEN_RANGES[0].spec });
    for (const files of [{ ...readable, ...hidden }, { ...hidden, ...readable }]) {
      const text = surfacesOf(detectMiddlewareSoleAuthzFindings(Object.entries(files).map(([path, text]) => ({ path, text })))).document;
      expect(text).not.toContain(HIDDEN_RANGES[0].canary);
      expect(text).toContain("^14.2.5");
    }
  });
});

// detectMiddlewareSoleAuthzFindings reads a package-lock.json it is handed when no scan-context tree names the app's
// own next (a lockfile beside a nested app, which the context's root tree does not hold). The registry does not hand
// it one, so this call is how that fallback is reached, and the version it reads is the raw slot.
describe("the lockfile fallback and a list of unattributed versions strip what they print (#2701)", () => {
  const run = (files: Record<string, string>, locked?: Parameters<typeof detectMiddlewareSoleAuthzFindings>[3]): Finding[] =>
    detectMiddlewareSoleAuthzFindings(Object.entries(files).map(([path, text]) => ({ path, text })), undefined, undefined, locked);

  for (const hidden of HIDDEN_VERSIONS) {
    for (const [format, lock] of [["v1", v1Lock], ["v3", v3Lock]] as const) {
      it(`a ${format} package-lock.json handed beside the app whose next is a ${hidden.shape}: the row prints the stripped source`, () => {
        const findings = run(app("", { next: "^16.2.10" }, lock(hidden.source)));
        const evidence = evidenceOf(findings);
        expect(evidence, "the row names the lockfile").toMatch(/the lockfile at the repository root/);
        for (const [surface, text] of Object.entries(surfacesOf(findings))) expect(text.includes(hidden.canary), `canary in ${surface}`).toBe(false);
      });
    }
  }

  it("two apps in one run, each with its own hidden lockfile version, in both orders, print neither canary and keep a readable one", () => {
    const a = app("apps/a/", { next: "^16.2.10" }, v1Lock(HIDDEN_VERSIONS[0].source));
    const b = app("apps/b/", { next: "14.2.5" }, v3Lock("14.2.5"));
    const c = app("apps/c/", { next: "^16.2.10" }, v3Lock(HIDDEN_VERSIONS[2].source));
    for (const files of [{ ...a, ...b, ...c }, { ...c, ...b, ...a }, { ...b, ...c, ...a }]) {
      const findings = run(files);
      for (const [surface, text] of Object.entries(surfacesOf(findings))) {
        expect(text.includes(HIDDEN_VERSIONS[0].canary), `first canary in ${surface}`).toBe(false);
        expect(text.includes(HIDDEN_VERSIONS[2].canary), `third canary in ${surface}`).toBe(false);
      }
      expect(findings.map((f) => f.evidence).join("\n")).toContain("installs next 14.2.5");
    }
  });

  // 18-R1-1: a version the scan context hands over was stripped when the lockfile was parsed (GitLab#2688); this pass
  // prints it as it is and strips only what it reads raw itself. The wordings are discovered from the shared step, by
  // running it over raw slots, never listed by hand, so a wording it gains later is covered.
  const RAW_SLOTS = [
    ...HIDDEN_VERSIONS.map((hidden) => hidden.source),
    "ftp://example.com/next.tgz", "git@github.com:acme/next.git", "file:/abs/next", "file:../next", "workspace:*", "github:acme/next#abc1234",
    "16.2.10+https://u:p@example.com/x.tgz", "", "a-word-that-is-twenty-chars-long",
  ];
  const printedByTheStep = (raw: string): string => reportVersions([{ name: "next", raw, where: "package-lock.json" }])("next", raw);
  const WORDINGS = [...new Set(RAW_SLOTS.map(printedByTheStep))];

  it("the wordings the shared step can emit are found, and include the kind phrases that read as a source", () => {
    expect(WORDINGS.length).toBeGreaterThan(5);
    expect(WORDINGS).toEqual(expect.arrayContaining(["a URL source", "a git source", "an absolute path outside the project"]));
  });

  it("each already-stripped wording handed over by the scan context prints unchanged, alone and in a list, in both orders", () => {
    for (const wording of WORDINGS) {
      expect(evidenceOf(run(app("", { next: "^16.2.10" }), new Map([["", new Map([["next", wording]])]]))), wording).toContain(` ${wording}`);
    }
    for (const order of [WORDINGS, [...WORDINGS].reverse()]) {
      expect(evidenceOf(run(app("", { next: "^16.2.10" }), new Map([["", new Map([["next", order]])]]))).includes(`records next at ${order.join(", ")} without`)).toBe(true);
    }
  });

  it("a raw slot read from the fallback lockfile prints exactly what the shared step makes of it, once, and no canary", () => {
    for (const raw of RAW_SLOTS.filter((slot) => slot !== "")) {
      const findings = run(app("", { next: "^16.2.10" }, v3Lock(raw)));
      expect(evidenceOf(findings), raw).toContain(` ${printedByTheStep(raw)}`);
    }
  });

  it("dist-tags, partial versions and ranges that are not sources print as written, as main printed them", () => {
    for (const value of ["latest", "canary", "next", "15", "15.1", "15.1.0.1", "15.1.0-beta_1", "v15.1.0", "15.1.0+build.5"]) {
      const evidence = evidenceOf(run(app("", { next: "^16.2.10" }, v3Lock(value))));
      expect(evidence, value).toContain(` ${value}`);
      expect(evidence, value).not.toContain("a source that is not a URL");
    }
  });

  it("a plain version in the fallback lockfile is printed as written, so the strip hides nothing main printed readable", () => {
    for (const version of READABLE) {
      expect(evidenceOf(run(app("", { next: version }, v1Lock(version))))).toContain(`installs next ${version}`);
    }
  });

  // 18-S2-1 and 18-S2-2: every version this pass prints passes through one function, whichever route it came by.
  const ORDINARY = ["15.1.0", "v15.1.0", "15.0.0-canary.123", "14.3.0-canary.87", "15.1.0+build.5", "14.2.5", "13.5.8", "16.2.10", "16.0.0-beta.1", "12.3.4", "latest", "canary", "next", "15", "15.1", "15.1.0.1", "15.1.0-beta_1", "workspace:*", "file:../next", "github:acme/next#abc1234"];
  const SHAPED = [
    ...HIDDEN_VERSIONS.map((hidden) => hidden.source), "2024/next.tgz?token=hiddenkey41", "16.0.0+https://u:hiddenline42@h.example.com/x.tgz",
    "ftp://example.com/next.tgz", "git@github.com:acme/next.git", "file:/abs/next", "", "16.x",
  ];
  const TOKENS = ["hiddenword43", "16.2.10+ghp_hiddenbuild44abcdef0123456789", "hiddenword45_x"];
  // What a list prints for one value: the list route reaches the same function as the single-version routes.
  const listed = (values: readonly string[]): string => /records next at (.*?) without an entry/s.exec(evidenceOf(run(app("", { next: "^16.2.10" }), new Map([["", new Map([["next", values]])]]))))?.[1] ?? "<not printed>";

  it("the print function is idempotent: printing what it printed gives the same text, for every body in the table", () => {
    for (const value of [...ORDINARY, ...SHAPED, ...TOKENS]) {
      const once = listed([printedByTheStep(value)]);
      expect(listed([once]), `${JSON.stringify(value)} printed ${JSON.stringify(once)}`).toBe(once);
      const raw = listed([value]);
      expect(listed([raw]), `raw ${JSON.stringify(value)} printed ${JSON.stringify(raw)}`).toBe(raw);
    }
  });

  it("an ordinary value prints as main printed it on the path real scans use: as the tree hands it over", () => {
    for (const value of [...ORDINARY, ...SHAPED]) expect(listed([printedByTheStep(value)]), JSON.stringify(value)).toBe(printedByTheStep(value));
  });

  it("a value from the tree that the pnpm reader did not strip is hidden on every route, single and listed, in both orders", () => {
    const rawFromTree = ["2024/next.tgz?token=hiddenkey41", "16.0.0+https://u:hiddenline42@h.example.com/x.tgz", ...TOKENS];
    for (const order of [rawFromTree, [...rawFromTree].reverse()]) {
      const text = listed(order);
      for (const canary of ["hiddenkey41", "hiddenline42", "hiddenword43", "hiddenbuild44", "hiddenword45"]) expect(text.includes(canary), `${canary} in ${text}`).toBe(false);
      for (const value of order) {
        const findings = run(app("", { next: "^16.2.10" }), new Map([["", new Map([["next", value]])]]));
        for (const text of Object.values(surfacesOf(findings))) for (const canary of ["hiddenkey41", "hiddenline42", "hiddenword43", "hiddenbuild44", "hiddenword45"]) expect(text.includes(canary), `${canary} for ${value}`).toBe(false);
      }
    }
  });

  it("a short word and a token after `+` are hidden from the fallback lockfile, and a plain release beside them is kept", () => {
    for (const token of TOKENS) {
      for (const lock of [v1Lock, v3Lock]) {
        const findings = run(app("", { next: "^16.2.10" }, lock(token)));
        for (const text of Object.values(surfacesOf(findings))) expect(text).not.toMatch(/hidden(?:word|build)4[45]/);
      }
    }
    expect(listed(["15.1.0", TOKENS[0]!])).toBe("15.1.0, a source that is not a URL");
  });

  // 18-S3-1 and GitLab#2759: each pre-release or build identifier is held under 20 characters, so a whole token written
  // there is stripped; the placeholders are fake and carry no real token prefix.
  const placeholder = (stem: string, length: number): string => stem + "Z".repeat(length - stem.length);
  const LONG_PARTS = [
    { shape: "36-character pre-release", value: `15.0.0-${placeholder("hiddenpre36", 36)}`, canary: "hiddenpre36" },
    { shape: "40-character pre-release", value: `15.0.0-${placeholder("hiddenpre40", 40)}`, canary: "hiddenpre40" },
    { shape: "40-character pre-release with an underscore", value: `15.0.0-${placeholder("hidden_pre40u", 40)}`, canary: "hidden_pre40u" },
    { shape: "36-character build part", value: `15.0.0+${placeholder("hiddenbuild36", 36)}`, canary: "hiddenbuild36" },
    { shape: "40-character build part", value: `15.0.0+${placeholder("hiddenbuild40", 40)}`, canary: "hiddenbuild40" },
    { shape: "four-part version with a 40-character pre-release", value: `1.2.3.4-${placeholder("hiddenfour40", 40)}`, canary: "hiddenfour40" },
    { shape: "token as the second pre-release identifier", value: `15.0.0-rc.${placeholder("hiddensecond36", 36)}`, canary: "hiddensecond36" },
    // 18-S4-1: the cut form (a value that ends in the ellipsis) and what the strip helpers return follow the same rule.
    { shape: "36-character pre-release in a cut form", value: `15.0.0-${placeholder("hiddencut36", 36)}…`, canary: "hiddencut36" },
    { shape: "40-character pre-release in a cut form", value: `15.0.0-${placeholder("hiddencut40", 40)}…`, canary: "hiddencut40" },
    { shape: "a pre-release token followed by a colon, which the strip helper cuts to a release", value: `15.0.0-${placeholder("hiddencolon", 50)}:x`, canary: "hiddencolon" },
    { shape: "a pre-release token followed by a build source, which the strip helper cuts to a release", value: `15.0.0-${placeholder("hiddenplus", 50)}+https://u:p@example.com/x.tgz`, canary: "hiddenplus" },
  ];
  const READABLE_PARTS = ["15.0.0-canary.123", "15.0.0-rc.1", "15.0.0-beta_1", "15.0.0+build.5", "1.2.3.4-rc.1", "15.0.0-canary.123+build.5", "16.2.10…", "15.0.0-rc.1…"];

  // One property for every body in every table: nothing 20 or more characters long that the input carries is printed.
  it("no run of 20 or more word characters that is in the input is in the printed text, for every body", () => {
    const bodies = [...ORDINARY, ...SHAPED, ...TOKENS, ...RAW_SLOTS, ...LONG_PARTS.map((part) => part.value), ...READABLE_PARTS];
    for (const body of bodies) {
      for (const text of [listed([body]), listed([printedByTheStep(body)])]) {
        for (const run of text.match(/[A-Za-z0-9_-]{20,}/g) ?? []) expect(body.includes(run), `${JSON.stringify(run)} from ${JSON.stringify(body)}`).toBe(false);
      }
    }
  });

  for (const part of LONG_PARTS) {
    it(`a ${part.shape} is hidden on the fallback lockfile (v1 and v3), the tree's list and every surface`, () => {
      for (const lock of [v1Lock, v3Lock]) {
        const findings = run(app("", { next: "^16.2.10" }, lock(part.value)));
        for (const [surface, text] of Object.entries(surfacesOf(findings))) expect(text.includes(part.canary), `${part.shape} in ${surface}`).toBe(false);
      }
      const once = listed([part.value]);
      expect(once.includes(part.canary), once).toBe(false);
      expect(listed([once])).toBe(once);
      const findings = run(app("", { next: "^16.2.10" }), new Map([["", new Map([["next", part.value]])]]));
      for (const [surface, text] of Object.entries(surfacesOf(findings))) expect(text.includes(part.canary), `${part.shape} from the tree in ${surface}`).toBe(false);
    });
  }

  it("an ordinary pre-release, canary and build part print as written, alone and beside a hidden one in both orders", () => {
    for (const value of READABLE_PARTS) expect(listed([value]), value).toBe(value);
    for (const order of [[...READABLE_PARTS, LONG_PARTS[0]!.value], [LONG_PARTS[0]!.value, ...READABLE_PARTS]]) {
      const text = listed(order);
      expect(text.includes(LONG_PARTS[0]!.canary)).toBe(false);
      for (const value of READABLE_PARTS) expect(text.includes(value), `${value} in ${text}`).toBe(true);
    }
  });

  it("a decision is made on the raw lockfile value: a version padded with spaces is judged as it was before the strip", () => {
    const padded = run(app("", { next: "^16.0.0" }, v3Lock(" 16.2.10 ")));
    const plain = run(app("", { next: "^16.0.0" }, v3Lock("16.2.10")));
    expect(padded.map((f) => f.id)).toEqual(plain.map((f) => f.id));
    expect(plain.some((f) => f.id.startsWith("AUTH-mw-sole-authz"))).toBe(true);
  });

  it("a lockfile next version that is not a string is treated as no entry, not printed", () => {
    const findings = run(app("", { next: "^16.2.10" }, { lockfileVersion: 3, packages: { "node_modules/next": { version: { token: "hiddennonstring21" } } } }));
    for (const text of Object.values(surfacesOf(findings))) expect(text).not.toContain("hiddennonstring21");
  });
});
