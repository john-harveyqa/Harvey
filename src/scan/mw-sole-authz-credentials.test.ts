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

  it("a lockfile next version that is not a string is treated as no entry, not printed", () => {
    const findings = run(app("", { next: "^16.2.10" }, { lockfileVersion: 3, packages: { "node_modules/next": { version: { token: "hiddennonstring21" } } } }));
    for (const text of Object.values(surfacesOf(findings))) expect(text).not.toContain("hiddennonstring21");
  });
});
