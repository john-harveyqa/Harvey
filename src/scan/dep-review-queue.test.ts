import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { buildHtml } from "../../report-template/render.mjs";
import { readRecursiveSafe } from "../fs-walk.js";
import { assembleEngagementDocument } from "../audit-report.js";
import { validateFindings, type DependencyReviewQueueEvidence, type Finding, type ReportMeta } from "../findings.js";
import { toSarif } from "../sarif.js";
import { buildDependencyReviewQueue, devOnlyIdentities, sourceScope, type AdvisoryGroup } from "./dep-review-queue.js";
import type { SourceFile } from "./dep-reachability.js";
import { MechanicalScanContext } from "./mechanical-context.js";
import { checkKnownDependencyCVEs, parseOsvFindings, type OsvVulnerability } from "./dependencies.js";
import { runRegisteredNormalizationEngines } from "./mechanical-normalization-registry.js";
import { mechanicalFinding } from "./common.js";

/** The scan passes the shared context's admitted-file read here; a test reads the lockfile under its own fixture root. */
function lockfileUnder(root: string): (path: string) => string | undefined {
  return (path) => {
    try {
      return readFileSync(join(root, path), "utf8");
    } catch {
      return undefined;
    }
  };
}

// #1301: paired fixtures for the dependency review queue. Every CVE row is produced by the real
// producers (parseOsvFindings / checkKnownDependencyCVEs), so the queue is tested against the row
// text it actually has to read back, not a hand-shaped imitation.

const osv = (name: string, id: string, fixed: string, aliases: string[] = []): OsvVulnerability => ({
  id, aliases, summary: `${id} summary`, database_specific: { severity: "HIGH" },
  affected: [{ package: { name, ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed }] }] }] as OsvVulnerability["affected"],
  references: [{ type: "ADVISORY", url: `https://github.com/advisories/${id}` }],
});

const LOCK = {
  name: "fixture", lockfileVersion: 3,
  packages: {
    "": { name: "fixture", dependencies: { axios: "1.7.0", jsonwebtoken: "8.5.1" }, devDependencies: { micromatch: "4.0.0" } },
    "node_modules/axios": { version: "1.7.0" },
    "node_modules/jsonwebtoken": { version: "8.5.1" },
    "node_modules/fast-uri": { version: "3.1.3" },
    "node_modules/braces": { version: "3.0.3", dev: true },
    "node_modules/micromatch/node_modules/braces": { version: "2.3.2", dev: true },
  },
};

// Parsed once (the producer is async since GitLab #1544); each caller gets its own copy, as before.
// LOCK records no integrity hashes, so every row is review whatever the registry says.
const OSV_ROWS = await parseOsvFindings({
  results: [{
    source: { path: "package-lock.json" },
    packages: [
      // Production import/sink: request input reaches axios.get in the same function.
      { package: { name: "axios", version: "1.7.0", ecosystem: "npm" }, vulnerabilities: [osv("axios", "GHSA-jr5f-v2jv-69x6", "1.8.2", ["CVE-2025-27152"])] },
      // One advisory against two installed versions — must stay two instances in ONE group.
      { package: { name: "braces", version: "2.3.2", ecosystem: "npm" }, vulnerabilities: [osv("braces", "GHSA-vfj7-8cjw-p6xm", "3.0.4")] },
      { package: { name: "braces", version: "3.0.3", ecosystem: "npm" }, vulnerabilities: [osv("braces", "GHSA-vfj7-8cjw-p6xm", "3.0.4")] },
      // Transitive, production graph, no first-party importer.
      { package: { name: "fast-uri", version: "3.1.3", ecosystem: "npm" }, vulnerabilities: [osv("fast-uri", "GHSA-5jgf-p345-68v8", "3.1.4")] },
    ],
  }],
}, () => JSON.stringify(LOCK), { unavailable: "this test supplies no npm registry" });
const osvRows = (): Finding[] => structuredClone(OSV_ROWS);


const FILES: Record<string, string> = {
  "app/api/proxy/route.ts": `import axios from "axios";
export async function GET(request: Request) {
  const target = new URL(request.url).searchParams.get("u");
  return axios.get(target!);
}
`,
  // Ambiguous wrapper: jwt.verify is reached through a parameter; no caller is traced.
  "lib/jwt.ts": `import jwt from "jsonwebtoken";
export function check(token: string, key: string) {
  return jwt.verify(token, key);
}
`,
  "app/api/me/route.ts": `import { check } from "../../../lib/jwt";
export async function GET(request: Request) {
  return Response.json(check(request.headers.get("authorization") ?? "", "k"));
}
`,
  // Dev-only braces, imported only from build tooling and a test.
  "scripts/build-assets.ts": `import braces from "braces";\nbraces("{a,b}");\n`,
  "src/glob.test.ts": `import braces from "braces";\nbraces("{x,y}");\n`,
};

// GitLab #2906: every directory a test makes, so a test that calls target() more than once leaves none behind.
const dirs: string[] = [];
afterEach(() => { for (const made of dirs.splice(0)) rmSync(made, { recursive: true, force: true }); });

function target(lock: unknown = LOCK, files: Record<string, string> = FILES): string {
  const dir = mkdtempSync(join(tmpdir(), "harvey-dep-queue-"));
  dirs.push(dir);
  writeFileSync(join(dir, "package-lock.json"), JSON.stringify(lock));
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), text);
  }
  return dir;
}

// What the production caller hands the normalization phase: the shared context's product sources (GitLab #1799).
function contextSources(root: string): readonly SourceFile[] {
  const context = new MechanicalScanContext(root);
  try {
    return context.sourceFiles;
  } finally {
    context.dispose();
  }
}

function rows(): Finding[] {
  const resolved = { versions: new Map([["jsonwebtoken", "8.5.1"]]), candidates: new Map([["jsonwebtoken", ["8.5.1"]]]), source: "package-lock.json" };
  return [...osvRows(), ...checkKnownDependencyCVEs({ jsonwebtoken: "8.5.1" }, "package.json", resolved)];
}

function queue(root: string, findings = rows()): AdvisoryGroup[] {
  const sources = readRecursiveSafe(root)
    .filter((p) => /\.(ts|tsx|js)$/.test(p)).map((path) => ({ path, text: readFileSync(join(root, path), "utf8") }));
  return buildDependencyReviewQueue(findings, sources, (path) => { try { return readFileSync(join(root, path), "utf8"); } catch { return undefined; } });
}

const group = (groups: AdvisoryGroup[], key: string) => groups.find((g) => g.advisories.includes(key))!;

describe("#1301: dependency review queue", () => {
  it("keeps every advisory/package instance and groups duplicates with their provenance", () => {
    const input = rows();
    const groups = queue(target(), input);
    expect(groups.flatMap((g) => g.instances.map((i) => i.findingId)).sort()).toEqual(input.map((f) => f.id).sort());
    const braces = group(groups, "GHSA-vfj7-8cjw-p6xm");
    expect(braces.instances.map((i) => `${i.package}@${i.version}`).sort()).toEqual(["braces@2.3.2", "braces@3.0.3"]);
    for (const i of braces.instances) {
      expect(i.source).toBe("package-lock.json");
      expect(i.advisoryDatabase).toContain("OSV via osv-scanner (https://github.com/advisories/GHSA-vfj7-8cjw-p6xm)");
      expect(i.fixedBoundaries).toEqual(["3.0.4"]);
    }
    expect(braces.instances.find((i) => i.version === "3.0.3")!.fixCompatibility).toContain("stays on the installed 3.x line");
    expect(braces.instances.find((i) => i.version === "2.3.2")!.fixCompatibility).toContain("different major line");
    // The OSV row (GHSA id, CVE alias) and nothing else: aliases join the group, ids stay listed.
    expect(group(groups, "CVE-2025-27152").advisories).toEqual(["CVE-2025-27152", "GHSA-jr5f-v2jv-69x6"]);
    const jwt = group(groups, "CVE-2022-23540");
    expect(jwt.instances[0]!.advisoryDatabase).toContain("Harvey curated advisory table");
    expect(jwt.instances[0]!.version).toBe("8.5.1");
  });

  // GitLab #1503: a declared-range OSV row joins its advisory's group under its own ids and names
  // the query, not osv-scanner or the curated table, as its advisory source.
  it("groups a declared-range OSV row by its advisory ids and names the declared-range query as its source", () => {
    const declared = mechanicalFinding({ id: "DEP-OSVQ-GHSA-jr5f-v2jv-69x6-axios#apps/web/package.json", title: "axios@^1.7.2 (declared range, no lockfile) allows GHSA-jr5f-v2jv-69x6: SSRF (advisory fix boundaries: 0.30.0 / 1.8.2)", severity: "High", category: "Dependency CVE", taxonomy: "Known-vulnerable dependency", location: "apps/web/package.json (axios)", dependency: "axios", fixedBoundaries: [{ package: "axios", version: "0.30.0" }, { package: "axios", version: "1.8.2" }], evidence: "OSV query matched GHSA-jr5f-v2jv-69x6 (aliases: CVE-2025-27152) against the declared axios@^1.7.2. Advisory: https://github.com/advisories/GHSA-jr5f-v2jv-69x6.", impact: "SSRF", fix: "Declare axios at a version outside every affected range.", precisionTier: "review" });
    const axios = group(queue(target(), [...rows(), declared]), "GHSA-jr5f-v2jv-69x6");
    const instance = axios.instances.find((i) => i.findingId === declared.id)!;
    expect(axios.advisories).toEqual(["CVE-2025-27152", "GHSA-jr5f-v2jv-69x6"]);
    expect(instance.advisoryDatabase).toBe("OSV via a query of the declared range (api.osv.dev) (https://github.com/advisories/GHSA-jr5f-v2jv-69x6)");
    expect(instance.source).toBe("apps/web/package.json");
    expect(instance.fixedBoundaries).toEqual(["0.30.0", "1.8.2"]);
  });

  // GitLab #1504: the queue used to take every `>= x.y.z` in the free-text fix as this finding's own
  // boundary, so a workaround naming another package's version (CVE-2026-96889's naming `sharp`)
  // corrupted the "Every fixed boundary (...)" line. It reads the structured field, own package only.
  it("reads fixed boundaries from the structured field, never from fix prose naming another package", () => {
    const next = mechanicalFinding({ id: "DEP-OSV-GHSA-2464-fhr4-w9xw-next@15.2.2", title: "next@15.2.2: RCE in Image Optimization", severity: "Critical", category: "Dependency CVE", taxonomy: "Known-vulnerable dependency", location: "package-lock.json (next@15.2.2)", dependency: "next",
      fixedBoundaries: [{ package: "next", version: "15.5.28" }, { package: "next", version: "16.4.1" }, { package: "sharp", version: "0.34.5" }],
      evidence: "OSV-Scanner matched GHSA-2464-fhr4-w9xw against next@15.2.2.", impact: "RCE", precisionTier: "high",
      fix: "Upgrade next to >= 15.5.28. Until then, upgrade sharp to >= 0.34.5 and disable SVG in images.dangerouslyAllowSVG." });
    const instance = group(queue(target(), [...rows(), next]), "GHSA-2464-fhr4-w9xw").instances.find((i) => i.findingId === next.id)!;
    expect(instance.fixedBoundaries).toEqual(["15.5.28", "16.4.1"]);
    expect(instance.fixCompatibility).toBe("Fixed boundary 15.5.28 stays on the installed 15.x line; semver-compatible by the package's own versioning, not tested here.");
  });

  // GitLab #1542: a nested root's curated row (id suffixed with its manifest) and another root's OSV
  // row for the same advisory are one group, keyed by the GHSA, each instance kept.
  it("groups a curated row with the OSV rows of its advisory, whatever root it came from", async () => {
    const nested = checkKnownDependencyCVEs({}, "services/api/package.json", { versions: new Map([["jsonwebtoken", "8.5.1"]]), candidates: new Map([["jsonwebtoken", ["8.5.1"]]]), source: "services/api/package-lock.json" });
    const report = { results: [{ source: { path: "package-lock.json" }, packages: [{ package: { name: "jsonwebtoken", version: "8.5.1", ecosystem: "npm" }, vulnerabilities: [osv("jsonwebtoken", "GHSA-qwph-4952-7xr6", "9.0.0", ["CVE-2022-23540"])] }] }] };
    const osvRow = await parseOsvFindings(report, () => JSON.stringify(LOCK), { unavailable: "this test supplies no npm registry" });
    const jwt = group(queue(target(), [...nested, ...osvRow]), "GHSA-qwph-4952-7xr6");
    expect(jwt.key).toBe("GHSA-qwph-4952-7xr6");
    expect(jwt.instances.map((i) => i.findingId).sort()).toEqual(["DEP-CVE-2022-23540#services/api/package.json", "DEP-OSV-GHSA-qwph-4952-7xr6-jsonwebtoken@8.5.1"]);
  });

  it("production import/sink with request input is proven reachable; build and test are traced separately", () => {
    const axios = group(queue(target()), "GHSA-jr5f-v2jv-69x6");
    expect(axios.scopes.production).toMatchObject({ state: "proven-reachable", importers: ["app/api/proxy/route.ts"] });
    expect(axios.scopes.production.reason).toContain("app/api/proxy/route.ts:4 calls `axios.get(target!)` with request-derived input in the trigger position (argument 1 or its url field)");
    expect(axios.scopes.build.state).toBe("unresolved");
    expect(axios.scopes.test.state).toBe("unresolved");
  });

  it("dev-only package is proven out of production scope while build/test importers stay unresolved", () => {
    const braces = group(queue(target()), "GHSA-vfj7-8cjw-p6xm");
    expect(braces.instances.every((i) => i.devOnly === true)).toBe(true);
    expect(braces.scopes.production.state).toBe("proven-out-of-scope");
    expect(braces.scopes.build).toMatchObject({ state: "unresolved", importers: ["scripts/build-assets.ts"] });
    expect(braces.scopes.test).toMatchObject({ state: "unresolved", importers: ["src/glob.test.ts"] });
  });

  it("the ambiguous wrapper stays unresolved and names the callers as the missing evidence", () => {
    const jwt = group(queue(target()), "CVE-2022-23540");
    expect(jwt.scopes.production.state).toBe("unresolved");
    expect(jwt.scopes.production.reason).toContain("lib/jwt.ts:3 calls `jwt.verify(token, key)` with a value taken from `check`'s parameter");
    expect(jwt.scopes.production.missingEvidence).toBe("the callers of `check` in lib/jwt.ts and whether any passes request-derived input");
    expect(jwt.scopes.production.test).toMatch(/caller of check/);
  });

  it("transitive presence is unresolved, never reachable, with the dependent chain as the missing evidence", () => {
    const fastUri = group(queue(target()), "GHSA-5jgf-p345-68v8");
    expect(fastUri.instances[0]!.devOnly).toBe(false);
    expect(fastUri.scopes.production.state).toBe("unresolved");
    expect(fastUri.scopes.production.reason).toContain("Transitive presence is not exploitation");
    expect(fastUri.scopes.production.test).toContain("`npm ls fast-uri`");
  });

  // Inverses: each verdict flips when, and only when, its proof changes.
  it("inverses: wrapper inlined with request input becomes reachable; dev flag removed makes braces unresolved", () => {
    const inlined = { ...FILES, "lib/jwt.ts": `import jwt from "jsonwebtoken";\nexport async function GET(request: Request) {\n  return jwt.verify(request.headers.get("authorization")!, "k");\n}\n` };
    expect(group(queue(target(LOCK, inlined)), "CVE-2022-23540").scopes.production.state).toBe("proven-reachable");
    const notDev = { ...LOCK, packages: { ...LOCK.packages, "node_modules/braces": { version: "3.0.3" } } };
    expect(group(queue(target(notDev)), "GHSA-vfj7-8cjw-p6xm").scopes.production.state).toBe("unresolved");
    const constantInput = { ...FILES, "app/api/proxy/route.ts": `import axios from "axios";\nexport async function GET() {\n  return axios.get("https://example.com/status");\n}\n` };
    expect(group(queue(target(LOCK, constantInput)), "GHSA-jr5f-v2jv-69x6").scopes.production.state).toBe("unresolved");
  });
});

// Negatives: request input in the same call is not enough. It must reach the advisory's trigger
// argument, and the advisory's mitigating option must be absent.
describe("#1301: proven reachable needs the trigger argument and no mitigation", () => {
  const withRoute = (path: string, text: string) => ({ ...FILES, "app/api/proxy/route.ts": `export {};\n`, [path]: text });
  const prod = (files: Record<string, string>, key: string) => group(queue(target(LOCK, files)), key).scopes.production;

  it("(a) axios with a constant URL and request input only in a header is unresolved", () => {
    const verdict = prod(withRoute("app/api/a/route.ts", `import axios from "axios";\nexport async function GET(req: Request) {\n  return axios.get("https://api.example.com/x", { headers: { auth: req.headers.get("x") } });\n}\n`), "GHSA-jr5f-v2jv-69x6");
    expect(verdict.state).toBe("unresolved");
    expect(verdict.reason).toContain("app/api/a/route.ts:3 — the trigger argument starts with the constant \"https://api.example.com/x\"");
    expect(verdict.missingEvidence).toContain("argument 1 or its url field");
  });

  it("(b) axios.post to a fixed path with request input only in the body is unresolved", () => {
    const verdict = prod(withRoute("app/api/c/route.ts", `import axios from "axios";\nexport async function POST(req: Request) {\n  const body = await req.json();\n  return axios.post("/fixed", body);\n}\n`), "GHSA-jr5f-v2jv-69x6");
    expect(verdict.state).toBe("unresolved");
    expect(verdict.reason).toContain("starts with the constant \"/fixed\"");
  });

  it("a constant path prefix with request input after it is unresolved", () => {
    const verdict = prod(withRoute("app/api/d/route.ts", `import axios from "axios";\nexport async function GET(req: Request) {\n  const id = new URL(req.url).searchParams.get("id");\n  return axios.get(\`/users/\${id}\`);\n}\n`), "GHSA-jr5f-v2jv-69x6");
    expect(verdict.state).toBe("unresolved");
  });

  it("request input passed through an unmodelled function call is unresolved", () => {
    const verdict = prod(withRoute("app/api/e/route.ts", `import axios from "axios";\nexport async function GET(req: Request) {\n  return axios.get(allowlisted(req.headers.get("x-target")));\n}\n`), "GHSA-jr5f-v2jv-69x6");
    expect(verdict.state).toBe("unresolved");
  });

  it("(c) jwt.verify with request input and an `algorithms` option is unresolved, naming the mitigation", () => {
    const files = { ...FILES, "lib/jwt.ts": `import jwt from "jsonwebtoken";\nexport async function GET(req: Request) {\n  return jwt.verify(req.headers.get("authorization")!, "k", { algorithms: ["HS256"] });\n}\n` };
    const verdict = prod(files, "CVE-2022-23540");
    expect(verdict.state).toBe("unresolved");
    expect(verdict.reason).toContain("passes the `algorithms` option, which is the advisory's mitigation");
    expect(verdict.missingEvidence).toContain("excludes `none`");
  });

  it("jwt.verify with options the call site does not spell out is unresolved", () => {
    const files = { ...FILES, "lib/jwt.ts": `import jwt from "jsonwebtoken";\nimport { OPTS } from "./opts";\nexport async function GET(req: Request) {\n  return jwt.verify(req.headers.get("authorization")!, "k", OPTS);\n}\n` };
    const verdict = prod(files, "CVE-2022-23540");
    expect(verdict.state).toBe("unresolved");
    expect(verdict.missingEvidence).toBe("the contents of the options object passed at lib/jwt.ts:4 and whether it sets `algorithms`");
  });

  it("a request handler under src/config/ is production code, traced as production", () => {
    const files = withRoute("src/config/client.ts", `import axios from "axios";\nexport async function handler(req: any) {\n  return axios.get(req.query.u);\n}\n`);
    const axios = group(queue(target(LOCK, files)), "GHSA-jr5f-v2jv-69x6");
    expect(axios.scopes.production).toMatchObject({ state: "proven-reachable", importers: ["src/config/client.ts"] });
    expect(axios.scopes.build.importers).toEqual([]);
  });

  // Positives the narrowing keeps: the trigger field of a config object, and a callback in the
  // options position (no options at all).
  it("positives: axios.request url field and jwt.verify with only a callback stay proven reachable", () => {
    const viaConfig = prod(withRoute("app/api/f/route.ts", `import axios from "axios";\nexport async function POST(req: Request) {\n  const { url } = await req.json();\n  return axios.request({ method: "GET", url });\n}\n`), "GHSA-jr5f-v2jv-69x6");
    expect(viaConfig.state).toBe("proven-reachable");
    const callback = { ...FILES, "lib/jwt.ts": `import jwt from "jsonwebtoken";\nexport async function GET(req: Request) {\n  jwt.verify(req.headers.get("authorization")!, "k", (err, decoded) => decoded);\n}\n` };
    expect(prod(callback, "CVE-2022-23540").state).toBe("proven-reachable");
  });
});

// GitLab #1450: a method on request input is only proof when it hands the same value back; and an
// options object bound in the same function is read, not reported as "not visible".
describe("#1450: transformed request input and a same-function options object", () => {
  const withRoute = (path: string, text: string) => ({ ...FILES, "app/api/proxy/route.ts": `export {};\n`, [path]: text });
  const prod = (files: Record<string, string>, key: string) => group(queue(target(LOCK, files)), key).scopes.production;
  const AXIOS = "GHSA-jr5f-v2jv-69x6";
  const JWT = "CVE-2022-23540";
  const axiosRoute = (arg: string) => withRoute("app/api/t/route.ts", `import axios from "axios";\nexport async function GET(req: any) {\n  return axios.get(${arg});\n}\n`);
  const jwtRoute = (body: string) => ({ ...FILES, "lib/jwt.ts": `import jwt from "jsonwebtoken";\nexport async function GET(req: Request) {\n${body}\n}\n` });

  it("request input through .replace(...) is not proven reachable and the reason names the transformation", () => {
    const verdict = prod(axiosRoute(`req.query.p.replace(/^\\w+:\\/\\//, "")`), AXIOS);
    expect(verdict.state).toBe("unresolved");
    expect(verdict.reason).toContain("first passes through `.replace(...)`");
    expect(verdict.reason).not.toContain("none with request-derived input");
    expect(verdict.missingEvidence).toContain("`.replace(...)`");
  });

  it("a transformation reached through a same-function binding is still named", () => {
    const verdict = prod(withRoute("app/api/t/route.ts", `import axios from "axios";\nexport async function GET(req: any) {\n  const stripped = req.query.p.split("//").pop();\n  return axios.get(stripped);\n}\n`), AXIOS);
    expect(verdict.state).toBe("unresolved");
    expect(verdict.reason).toContain("`.split(...)`");
  });

  it("paired: the untransformed value and identity reads stay proven reachable", () => {
    expect(prod(axiosRoute("req.query.p"), AXIOS).state).toBe("proven-reachable");
    expect(prod(axiosRoute("req.query.p.trim().toLowerCase()"), AXIOS).state).toBe("proven-reachable");
    expect(prod(axiosRoute(`new URL(req.url).searchParams.get("u")!`), AXIOS).state).toBe("proven-reachable");
    expect(prod(axiosRoute(`req.nextUrl.searchParams.get("u")`), AXIOS).state).toBe("proven-reachable");
  });

  // GitLab #1860 (operator ruling 2026-11-10): for a CONTENT trigger (a forged token) only a literal-prefix
  // strip keeps the request value proven reachable. The calibration fixture
  // app/api/admin/users-jwt/route.ts is exactly that shape.
  const tokenIn = (expr: string) => prod(jwtRoute(`  const raw = req.headers.get("authorization");\n  const token = ${expr};\n  return jwt.verify(token, "k");`), JWT);

  it.each([
    ["the calibration shape: ?.replace('Bearer ', '') ?? ''", `req.headers.get("authorization")?.replace("Bearer ", "") ?? ""`],
    ["a literal-prefix strip with single quotes", `req.headers.get("authorization")!.replace('Bearer ', '')`],
    ["a no-substitution template literal prefix", "raw!.replace(`Bearer `, \"\")"],
    ["the bare header", `raw!`],
    ["an identity read (toString)", `raw!.toString()`],
  ])("content trigger stays proven reachable: %s", (_label, expr) => {
    expect(tokenIn(expr).state).toBe("proven-reachable");
  });

  it.each([
    ["slice", `raw!.slice(7)`, "`.slice(...)`"],
    ["substring", `raw!.substring(7)`, "`.substring(...)`"],
    ["split", `raw!.split(" ")[1]`, "`.split(...)`"],
    ["a regular-expression replace", `raw!.replace(/^Bearer /, "")`, "`.replace(...)` with a regular expression"],
    ["a replace that substitutes text", `raw!.replace("Bearer ", "x")`, "`.replace(...)` that substitutes text rather than stripping it"],
    ["a replace whose pattern is not a literal", `raw!.replace(prefix, "")`, "`.replace(...)` with a pattern that is not a string literal"],
    ["replaceAll", `raw!.replaceAll("Bearer ", "")`, "`.replaceAll(...)`"],
    ["trim after the literal strip", `raw!.replace("Bearer ", "").trim()`, "`.trim(...)`"],
    ["trim before the literal strip", `raw!.trim().replace("Bearer ", "")`, "`.trim(...)`"],
    ["toLowerCase", `raw!.toLowerCase()`, "`.toLowerCase(...)`"],
    ["a template literal re-assembly", "`${raw}`", "a template literal"],
    ["a + concatenation", `"" + raw`, "a `+` concatenation"],
  ])("content trigger ends unresolved and names the method: %s", (_label, expr, named) => {
    const verdict = tokenIn(expr);
    expect(verdict.state).toBe("unresolved");
    expect(verdict.reason).toContain(`first passes through ${named}, which ends the proof`);
    expect(verdict.reason).toContain('only a literal-prefix strip such as `.replace("Bearer ", "")`');
    expect(verdict.missingEvidence).toContain(named);
  });

  it("the content-trigger ending reaches DEP-REVIEW-00 and the rendered report", () => {
    const root = target(LOCK, jwtRoute(`  const token = req.headers.get("authorization")!.split(" ")[1];\n  return jwt.verify(token, "k");`));
    const { findings } = runRegisteredNormalizationEngines({ findings: rows(), readLockfile: lockfileUnder(root), sources: contextSources(root), directDeps: new Set(["axios", "jsonwebtoken"]) });
    const row = findings.find((f) => f.id === "DEP-REVIEW-00")!;
    expect(row.evidence).toContain("first passes through `.split(...)`, which ends the proof");
    const document = assembleEngagementDocument([{ module: "M1", status: "partial", detail: "fixture", reason: "fixture" }], { connected: false, dynamic: false, llm: false }, findings, meta);
    expect(buildHtml(document)).toContain("first passes through `.split(...)`, which ends the proof");
    // eslint-disable-next-line @typescript-eslint/no-explicit-any -- SARIF is read as plain JSON, the way a consumer would.
    const sarif = toSarif(findings, { coverage: [{ module: "M1", name: "Multi-tenant security", status: "ran" }] }) as any;
    expect(JSON.stringify(sarif)).toContain("first passes through `.split(...)`, which ends the proof");
  });

  // The calibration fixture itself, read from disk, and a twin that differs from it only in the method.
  it("the calibration fixture users-jwt stays proven; the same file with .slice(7) is unresolved and named", () => {
    const fixture = readFileSync(join(__dirname, "../../targets/calibration/app/api/admin/users-jwt/route.ts"), "utf8").replace(/\.\.\/\.\.\/\.\.\/\.\.\/lib\//g, "./lib/");
    expect(fixture).toContain('?.replace("Bearer ", "")');
    const files = { ...FILES, "app/api/admin/users-jwt/route.ts": fixture };
    expect(prod(files, JWT).state).toBe("proven-reachable");
    const twin = prod({ ...files, "app/api/admin/users-jwt/route.ts": fixture.replace('?.replace("Bearer ", "")', "?.slice(7)") }, JWT);
    expect(twin.state).toBe("unresolved");
    expect(twin.reason).toContain("`.slice(...)`");
  });

  it("a request branch that is not transformed still proves reachability", () => {
    expect(prod(axiosRoute(`req.query.a ? req.query.a.replace("x", "") : req.query.b`), AXIOS).state).toBe("proven-reachable");
  });

  it("the transformation reason reaches DEP-REVIEW-00 and the rendered report", () => {
    const root = target(LOCK, axiosRoute(`req.query.p.replace(/^\\w+:\\/\\//, "")`));
    const { findings } = runRegisteredNormalizationEngines({ findings: rows(), readLockfile: lockfileUnder(root), sources: contextSources(root), directDeps: new Set(["axios", "jsonwebtoken"]) });
    const row = findings.find((f) => f.id === "DEP-REVIEW-00")!;
    expect(row.evidence).toContain("first passes through `.replace(...)`");
    const document = assembleEngagementDocument([{ module: "M1", status: "partial", detail: "fixture", reason: "fixture" }], { connected: false, dynamic: false, llm: false }, findings, meta);
    expect(buildHtml(document)).toContain("first passes through `.replace(...)`");
  });

  it("jwt.verify with a same-function const options object lacking `algorithms` is mitigation-absent, so reachable", () => {
    const verdict = prod(jwtRoute(`  const opts = { complete: true };\n  return jwt.verify(req.headers.get("authorization")!, "k", opts);`), JWT);
    expect(verdict.state).toBe("proven-reachable");
    expect(verdict.reason).toContain("without the mitigating `algorithms` option");
  });

  it("with `algorithms` on the same-function options object it is mitigation-present", () => {
    const verdict = prod(jwtRoute(`  const opts = { algorithms: ["HS256"] as const };\n  return jwt.verify(req.headers.get("authorization")!, "k", opts);`), JWT);
    expect(verdict.state).toBe("unresolved");
    expect(verdict.reason).toContain("passes the `algorithms` option");
  });

  it.each([
    ["a spread", `  const opts = { ...base };\n  return jwt.verify(req.headers.get("authorization")!, "k", opts);`],
    ["a later property write", `  const opts: any = { complete: true };\n  opts.algorithms = pick();\n  return jwt.verify(req.headers.get("authorization")!, "k", opts);`],
    ["a pass to another function", `  const opts: any = { complete: true };\n  widen(opts);\n  return jwt.verify(req.headers.get("authorization")!, "k", opts);`],
    ["a let binding", `  let opts: any = { complete: true };\n  opts = other;\n  return jwt.verify(req.headers.get("authorization")!, "k", opts);`],
    ["a computed key", `  const opts = { [name]: ["HS256"] };\n  return jwt.verify(req.headers.get("authorization")!, "k", opts);`],
  ])("an options object with %s stays unknown, not proven", (_label, body) => {
    const verdict = prod(jwtRoute(body), JWT);
    expect(verdict.state).toBe("unresolved");
    expect(verdict.reason).toContain("is not visible at the call");
  });
});

// GitLab #1896: a group has one reason, and a call that passes the mitigating option used to be the only
// site it named, which hid the unmitigated sites that decide the advisory. MEASURED on a calibration copy
// with users-jwt changed to ?.slice(7) and users-jwt-guarded to .split(' ')[1].
describe("#1896: the group reason names every unresolved, unmitigated site", () => {
  const JWT = "CVE-2022-23540";
  const MITIGATED = `export async function guarded(req: Request) {\n  return jwt.verify(req.headers.get("authorization")!, "k", { algorithms: ["HS256"] });\n}\n`;
  const sliced = (name: string, method: string) => `export async function ${name}(req: Request) {\n  const token = req.headers.get("authorization")!${method};\n  return jwt.verify(token, "k");\n}\n`;
  const jwtFiles = (...bodies: string[]) => ({ ...FILES, "lib/jwt.ts": `import jwt from "jsonwebtoken";\n${bodies.join("")}` });
  const production = (files: Record<string, string>) => group(queue(target(LOCK, files)), JWT).scopes.production;

  it("a mitigated site and two unmitigated transformed sites: the reason names both transformed sites and their ending methods", () => {
    const verdict = production(jwtFiles(MITIGATED, sliced("a", ".slice(7)"), sliced("b", `.split(" ")[1]`)));
    expect(verdict.state).toBe("unresolved");
    expect(verdict.reason).toContain("passes the `algorithms` option, which is the advisory's mitigation");
    expect(verdict.reason).toContain("2 other call(s) to the vulnerable entry point are also unresolved and not mitigated");
    expect(verdict.reason).toContain("lib/jwt.ts:7 `jwt.verify(token, \"k\")` (request-derived input that first passes through `.slice(...)`");
    expect(verdict.reason).toContain("(request-derived input that first passes through `.split(...)`");
    expect(verdict.missingEvidence).toContain("the same for the 2 other call(s) named in the reason");
  });

  it("bounds the list: three sites are named and the rest are counted", () => {
    const verdict = production(jwtFiles(MITIGATED, ...["a", "b", "c", "d", "e"].map((name) => sliced(name, ".slice(7)"))));
    expect(verdict.reason).toContain("5 other call(s)");
    expect(verdict.reason).toContain("; and 2 more.");
    expect(verdict.reason.match(/first passes through `\.slice\(\.\.\.\)`/g)).toHaveLength(3);
  });

  it("a lone mitigated site, or mitigated sites only, gain no extra sentence", () => {
    expect(production(jwtFiles(MITIGATED)).reason).not.toContain("other call(s)");
    expect(production(jwtFiles(MITIGATED, MITIGATED.replace("guarded", "again"))).reason).not.toContain("other call(s)");
  });

  it("a site that is not the chosen one but is itself mitigated is not listed as unresolved", () => {
    const verdict = production(jwtFiles(sliced("a", ".slice(7)"), `export async function m(req: Request) {\n  const t = req.headers.get("authorization")!.slice(7);\n  return jwt.verify(t, "k", { algorithms: ["HS256"] });\n}\n`));
    expect(verdict.reason).not.toContain("other call(s)");
  });

  it("the unmitigated sites reach findings-report.json, the rendered HTML and SARIF through DEP-REVIEW-00", () => {
    const root = target(LOCK, jwtFiles(MITIGATED, sliced("a", ".slice(7)"), sliced("b", `.split(" ")[1]`)));
    const { findings } = runRegisteredNormalizationEngines({ findings: rows(), readLockfile: lockfileUnder(root), sources: contextSources(root), directDeps: new Set(["axios", "jsonwebtoken"]) });
    const needle = "2 other call(s) to the vulnerable entry point are also unresolved and not mitigated";
    const document = assembleEngagementDocument([{ module: "M1", status: "partial", detail: "fixture", reason: "fixture" }], { connected: false, dynamic: false, llm: false }, findings, meta);
    const written = JSON.parse(JSON.stringify(document));
    expect(validateFindings(written).errors ?? []).toEqual([]);
    const queued = written.findings.find((f: Finding) => f.id === "DEP-REVIEW-00") as Finding;
    expect(queued.evidence).toContain(needle);
    expect(queued.dependencyReviewQueue!.groups.find((g) => g.id === "GHSA-qwph-4952-7xr6")!.scopes.production.reason).toContain(needle);
    expect(buildHtml(document)).toContain(needle);
    // eslint-disable-next-line @typescript-eslint/no-explicit-any -- SARIF is read as plain JSON, the way a consumer would.
    const sarif = toSarif(findings, { coverage: [{ module: "M1", name: "Multi-tenant security", status: "ran" }] }) as any;
    expect(JSON.stringify(sarif)).toContain(needle);
  });
});

// MR !252 review, 252-S1-1: the "other call(s)" sentence prints a call's own text, and a call can hold a credential literal.
describe("#1896: call text in a DEP-REVIEW-00 reason is redacted", () => {
  const JWT = "CVE-2022-23540";
  // Obviously fake, but shaped like a GitHub personal access token (ghp_ plus 36 characters), which redactSecrets masks.
  const FAKE = "ghp_0123456789abcdefghijABCDEFGHIJ012345";
  const files = {
    ...FILES,
    "lib/jwt.ts": `import jwt from "jsonwebtoken";
export async function guarded(req: Request) {
  return jwt.verify(req.headers.get("authorization")!, "k", { algorithms: ["HS256"] });
}
export async function leaky(req: Request) {
  const token = req.headers.get("authorization")!.slice(7);
  return jwt.verify(token, "${FAKE}");
}
`,
  };

  it("masks a credential literal at a non-chosen site in the reason, findings-report.json, the HTML and SARIF", () => {
    const root = target(LOCK, files);
    const { findings } = runRegisteredNormalizationEngines({ findings: rows(), readLockfile: lockfileUnder(root), sources: contextSources(root), directDeps: new Set(["axios", "jsonwebtoken"]) });
    const document = assembleEngagementDocument([{ module: "M1", status: "partial", detail: "fixture", reason: "fixture" }], { connected: false, dynamic: false, llm: false }, findings, meta);
    const written = JSON.stringify(document);
    // eslint-disable-next-line @typescript-eslint/no-explicit-any -- SARIF is read as plain JSON, the way a consumer would.
    const sarif = JSON.stringify(toSarif(findings, { coverage: [{ module: "M1", name: "Multi-tenant security", status: "ran" }] }) as any);
    for (const [name, text] of [["findings-report.json", written], ["HTML", buildHtml(document)], ["SARIF", sarif]] as const) {
      expect(text, name).toContain("1 other call(s) to the vulnerable entry point are also unresolved and not mitigated");
      expect(text, name).toContain("[REDACTED]");
      expect(text, name).not.toContain(FAKE);
    }
    const reason = (JSON.parse(written).findings.find((f: Finding) => f.id === "DEP-REVIEW-00") as Finding).dependencyReviewQueue!.groups.find((g) => g.aliases.includes(JWT))!.scopes.production.reason;
    expect(reason).toContain('jwt.verify(token, "[REDACTED]")');
  });

  it("masks the literal at the chosen site too", () => {
    const only = { ...FILES, "lib/jwt.ts": `import jwt from "jsonwebtoken";\nexport async function guarded(req: Request) {\n  return jwt.verify(req.headers.get("authorization")!, "${FAKE}", { algorithms: ["HS256"] });\n}\n` };
    const reason = group(queue(target(LOCK, only)), JWT).scopes.production.reason;
    expect(reason).not.toContain(FAKE);
    expect(reason).toContain("[REDACTED]");
  });
});

// MR !252 review, 252-R1-1: normalization took the context's sources, which do not skip `out/`, the directory the
// walker it replaced skipped. Compiled output must not decide reachability or be cited in a reason.
describe("#1799: compiled out/ output is not normalization's source population", () => {
  const withOut = { ...FILES, "out/server.js": `const jwt = require("jsonwebtoken");\nexports.verify = (req) => jwt.verify(req.headers.authorization, "k");\n` };

  it("a package imported only by out/server.js stays not imported, and no reason cites out/", () => {
    const root = target(LOCK, withOut);
    expect(contextSources(root).map((source) => source.path)).toContain("out/server.js");
    const { findings } = runRegisteredNormalizationEngines({ findings: rows(), readLockfile: lockfileUnder(root), sources: contextSources(root), directDeps: new Set(["axios", "jsonwebtoken"]) });
    const jwtRow = findings.find((f) => f.id === "DEP-CVE-2022-23540")!;
    expect(jwtRow.reachability?.files ?? []).not.toContain("out/server.js");
    expect(JSON.stringify(findings.filter((f) => f.id === "DEP-REVIEW-00"))).not.toContain("out/server.js");
  });

  it("control: the same code under src/ is read, so the exclusion is the directory and not the file", () => {
    const moved = { ...FILES, "src/server.js": withOut["out/server.js"] };
    const root = target(LOCK, moved);
    const { findings } = runRegisteredNormalizationEngines({ findings: rows(), readLockfile: lockfileUnder(root), sources: contextSources(root), directDeps: new Set(["axios", "jsonwebtoken"]) });
    expect(findings.find((f) => f.id === "DEP-CVE-2022-23540")!.reachability?.files).toContain("src/server.js");
  });
});

describe("#1301: lockfile dev-only proof", () => {
  it("pnpm v9: walks the snapshot graph from importers' non-dev dependencies", () => {
    const lock = `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      next:
        specifier: ^14.0.0
        version: 14.2.5(react@18.3.1)
    devDependencies:
      vitest:
        specifier: ^2.0.0
        version: 2.1.0
packages:
  next@14.2.5: {}
  react@18.3.1: {}
  vitest@2.1.0: {}
  tinyglobby@0.2.0: {}
snapshots:
  next@14.2.5(react@18.3.1):
    dependencies:
      react: 18.3.1
  react@18.3.1: {}
  vitest@2.1.0:
    dependencies:
      tinyglobby: 0.2.0
  tinyglobby@0.2.0: {}
`;
    expect([...devOnlyIdentities("pnpm-lock.yaml", lock)!].sort()).toEqual(["tinyglobby@0.2.0", "vitest@2.1.0"]);
    // An edge the graph does not resolve makes the proof unavailable, not a guess.
    expect(devOnlyIdentities("pnpm-lock.yaml", lock.replace("      react: 18.3.1", "      react: 99.0.0"))).toBeUndefined();
  });

  it("classifies source scope by path", () => {
    expect(["app/page.tsx", "scripts/x.ts", "next.config.mjs", "src/a.test.ts", "e2e/login.ts", "packages/web/vite.config.ts", "src/config/client.ts", "src/tools/route.ts", "lib/build/run.ts", "test-quality/vitest.config.ts"].map(sourceScope))
      .toEqual(["production", "build", "build", "test", "test", "build", "production", "production", "production", "build"]);
  });
});

const meta: ReportMeta = {
  client: "Owned dependency fixture", subtitle: "Review queue", date: "2026-10-16", commit: "fixture",
  auditor: "Harvey", confidential: false, overallHealth: 7, tenantIsolation: "Not assessed", authModel: "Fixture",
  headline: "Dependency review", scope: "Owned fixture", methodology: "Offline", outOfScope: "Live",
};

describe("#1301: the queue reaches every export", () => {

  it("DEP-REVIEW-00 carries the unresolved count into findings, SARIF and the rendered report", () => {
    const root = target();
    const input = rows();
    const { findings } = runRegisteredNormalizationEngines({ findings: input, readLockfile: lockfileUnder(root), sources: contextSources(root), directDeps: new Set(["axios", "jsonwebtoken"]) });
    expect(findings.filter((f) => f.id !== "DEP-REVIEW-00")).toHaveLength(input.length);
    const row = findings.find((f) => f.id === "DEP-REVIEW-00")!;
    expect(row.title).toBe("Dependency advisory review queue: 2 of 4 advisory group(s) unresolved in production");
    expect(row.evidence).toContain("5 advisory/package instance(s) in 4 advisory group(s)");
    expect(row.evidence).toContain("production: 1 proven reachable, 1 proven out of scope, 2 unresolved");
    expect(row.cwe).toBeUndefined();
    // eslint-disable-next-line @typescript-eslint/no-explicit-any -- SARIF is read as plain JSON, the way a consumer would.
    const sarif = toSarif(findings, { coverage: [{ module: "M1", name: "Multi-tenant security", status: "ran" }] }) as any;
    expect(JSON.stringify(sarif)).toContain("2 of 4 advisory group(s) unresolved in production");
    const document = assembleEngagementDocument([{ module: "M1", status: "partial", detail: "fixture", reason: "fixture" }], { connected: false, dynamic: false, llm: false }, findings, meta);
    expect(document.findings.map((f) => f.id)).toContain("DEP-REVIEW-00");
    expect(buildHtml(document)).toContain("2 of 4 advisory group(s) unresolved in production");
  });

  // #1412: the queue as data, not only as a 36 KB sentence.
  const exported = () => {
    const root = target();
    const { findings } = runRegisteredNormalizationEngines({ findings: rows(), readLockfile: lockfileUnder(root), sources: contextSources(root), directDeps: new Set(["axios", "jsonwebtoken"]) });
    return { findings, row: findings.find((f) => f.id === "DEP-REVIEW-00")! };
  };

  it("DEP-REVIEW-00 carries a structured per-advisory queue with ids, aliases, packages, verdicts, missing evidence and tests (#1412)", () => {
    const { row } = exported();
    const queueData = row.dependencyReviewQueue!;
    expect(queueData.schemaVersion).toBe(1);
    expect(queueData.groups.map((g) => g.id).sort()).toEqual(["GHSA-5jgf-p345-68v8", "GHSA-jr5f-v2jv-69x6", "GHSA-qwph-4952-7xr6", "GHSA-vfj7-8cjw-p6xm"]);
    const axios = queueData.groups.find((g) => g.aliases.includes("CVE-2025-27152"))!;
    expect(axios).toMatchObject({ id: "GHSA-jr5f-v2jv-69x6", aliases: ["CVE-2025-27152", "GHSA-jr5f-v2jv-69x6"], packages: ["axios"], functionData: { source: "harvey-curated-trigger-specs" } });
    expect(axios.scopes.production).toMatchObject({ state: "proven-reachable", importers: ["app/api/proxy/route.ts"] });
    expect(axios.scopes.build).toMatchObject({ state: "unresolved", missingEvidence: expect.any(String), test: expect.any(String) });
    const braces = queueData.groups.find((g) => g.id === "GHSA-vfj7-8cjw-p6xm")!;
    expect(braces.functionData).toEqual({ source: "none" });
    expect(braces.instances.map((i) => `${i.package}@${i.version}`).sort()).toEqual(["braces@2.3.2", "braces@3.0.3"]);
    // Every unresolved verdict names what is missing and the test that would decide it.
    for (const g of queueData.groups) for (const v of Object.values(g.scopes)) if (v.state === "unresolved") expect(v.missingEvidence && v.test).toBeTruthy();
    // The reachability limit is measured and disclosed in the row's own words.
    expect(queueData.functionDataCoverage).toEqual({ advisoryGroupsWithFunctionData: queueData.groups.filter((g) => g.functionData.source !== "none").length, advisoryGroups: 4, bySource: { "harvey-curated-trigger-specs": 2, "harvey-curated-advisory-functions": 0, "osv-ecosystem-specific": 0 } });
    expect(row.evidence).toContain(`Vulnerable-function data recorded for ${queueData.functionDataCoverage.advisoryGroupsWithFunctionData} of 4 advisory group(s)`);
  });

  it("the structured queue survives the findings JSON round trip and validation, and reaches SARIF properties (#1412)", () => {
    const { findings, row } = exported();
    const document = assembleEngagementDocument([{ module: "M1", status: "partial", detail: "fixture", reason: "fixture" }], { connected: false, dynamic: false, llm: false }, findings, meta);
    const written = JSON.parse(JSON.stringify(document));
    expect(validateFindings(written).errors ?? []).toEqual([]);
    expect(written.findings.find((f: Finding) => f.id === "DEP-REVIEW-00").dependencyReviewQueue).toEqual(row.dependencyReviewQueue);
    // eslint-disable-next-line @typescript-eslint/no-explicit-any -- SARIF is read as plain JSON, the way a consumer would.
    const sarif = toSarif(findings, { coverage: [{ module: "M1", name: "Multi-tenant security", status: "ran" }] }) as any;
    const result = sarif.runs[0].results.find((r: { properties: { harveyId: string } }) => r.properties.harveyId === "DEP-REVIEW-00");
    expect(result.properties.dependencyReviewQueue).toEqual(JSON.parse(JSON.stringify(row.dependencyReviewQueue)));
  });

  it("the schema rejects a queue that drops a deciding test, miscounts coverage, or proves reachability without function data (#1412)", () => {
    const { row } = exported();
    const broken = (mutate: (q: DependencyReviewQueueEvidence) => void): string[] => {
      const q = structuredClone(row.dependencyReviewQueue!);
      mutate(q);
      return validateFindings({ meta, findings: [{ ...row, dependencyReviewQueue: q }] }).errors ?? [];
    };
    expect(validateFindings({ meta, findings: [row] }).errors ?? []).toEqual([]);
    expect(broken((q) => { const v = q.groups.find((g) => g.scopes.build.state === "unresolved")!.scopes.build; delete v.test; })).toEqual([expect.stringMatching(/unresolved verdict requires missingEvidence and test/)]);
    expect(broken((q) => { q.functionDataCoverage.advisoryGroupsWithFunctionData += 1; })).toEqual([expect.stringMatching(/functionDataCoverage: must count/)]);
    expect(broken((q) => { const g = q.groups.find((x) => x.functionData.source === "none")!; g.scopes.production = { state: "proven-reachable", reason: "an import", importers: ["a.ts"] }; })).toEqual([expect.stringMatching(/proven-reachable requires recorded vulnerable-function data/)]);
    expect(broken((q) => { q.groups[0]!.scopes.test = { state: "proven-out-of-scope", reason: "dev", importers: [] }; })).toEqual([expect.stringMatching(/production-only verdict/)]);
    // GitLab #1449: per-source counts must match the groups, and the old single-source shape is refused.
    expect(broken((q) => { q.functionDataCoverage.bySource["harvey-curated-advisory-functions"] += 1; })).toEqual([expect.stringMatching(/functionDataCoverage: must count .* per source/)]);
    expect(broken((q) => { (q.functionDataCoverage as unknown as Record<string, unknown>).source = "harvey-curated-trigger-specs"; })).toEqual([expect.stringMatching(/functionDataCoverage: must count/)]);
    // A named function without a modelled trigger argument can never prove reachability.
    expect(broken((q) => {
      const g = q.groups.find((x) => x.functionData.source === "none")!;
      g.functionData = { source: "harvey-curated-advisory-functions", symbols: ["braces.braces"], citation: "https://osv.dev/vulnerability/GHSA-vfj7-8cjw-p6xm" };
      q.functionDataCoverage.bySource["harvey-curated-advisory-functions"] = 1;
      q.functionDataCoverage.advisoryGroupsWithFunctionData += 1;
      g.scopes.production = { state: "proven-reachable", reason: "a call", importers: ["a.ts"] };
    })).toEqual([expect.stringMatching(/proven-reachable requires a modelled trigger argument \(harvey-curated-trigger-specs\), not harvey-curated-advisory-functions/)]);
  });
});

// GitLab #1449: function data beyond the three curated trigger specs. Two new sources, each tagged on
// the group: the functions an advisory's own text names (curated, cited), and the functions an OSV
// record carries. Neither models the trigger argument, so neither can prove a group reachable; both
// turn "imports the package" into "calls the function the advisory names", with the call site.
describe("vulnerable-function data sources (#1449)", () => {
  const LODASH_LOCK = { ...LOCK, packages: { ...LOCK.packages, "": { name: "fixture", dependencies: { lodash: "4.17.20", "go-shim": "1.0.0" } }, "node_modules/lodash": { version: "4.17.20" }, "node_modules/go-shim": { version: "1.0.0" } } };
  const lodashRows = async (): Promise<Finding[]> => parseOsvFindings({
    results: [{ source: { path: "package-lock.json" }, packages: [
      // CVE-2020-8203: the advisory text names pick/set/setWith/update/updateWith/zipObjectDeep.
      { package: { name: "lodash", version: "4.17.20", ecosystem: "npm" }, vulnerabilities: [osv("lodash", "GHSA-p6mc-m468-83gw", "4.17.19", ["CVE-2020-8203"]), osv("lodash", "GHSA-x5rq-j2xg-h7qm", "4.17.21", ["CVE-2019-1010266"])] },
      // An OSV record that carries function data itself (the Go vulndb shape).
      { package: { name: "go-shim", version: "1.0.0", ecosystem: "npm" }, vulnerabilities: [{ ...osv("go-shim", "GHSA-gosh-0000-0000", "1.0.1"), affected: [{ package: { name: "go-shim", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.0.1" }] }], ecosystem_specific: { imports: [{ path: "go-shim", symbols: ["parseUnsafe"] }] } }] as OsvVulnerability["affected"] }] },
    ] }],
  }, () => JSON.stringify(LODASH_LOCK), { unavailable: "this test supplies no npm registry" });
  const FILES_1449 = {
    "app/api/settings/route.ts": `import _ from "lodash";
export async function POST(request: Request) {
  const body = await request.json();
  return Response.json(_.set({}, body.path, body.value));
}
`,
    "lib/defaults.ts": `import pick from "lodash/pick";
export const only = (o: object) => pick(o, ["a"]);
`,
    "lib/go.ts": `import { parseUnsafe } from "go-shim";
export const p = (s: string) => parseUnsafe(s);
`,
    "lib/dates.ts": `import _ from "lodash";
export const d = (s: string) => _.toNumber(s);
`,
  };

  it("names the call sites of an advisory's own functions, cites the advisory, and stays unresolved", async () => {
    const groups = queue(target(LODASH_LOCK, FILES_1449), await lodashRows());
    const pollution = group(groups, "GHSA-p6mc-m468-83gw");
    expect(pollution.functions).toEqual({ source: "harvey-curated-advisory-functions", package: "lodash", symbols: ["pick", "set", "setWith", "update", "updateWith", "zipObjectDeep"], citation: "https://osv.dev/vulnerability/GHSA-p6mc-m468-83gw" });
    expect(pollution.scopes.production.state).toBe("unresolved");
    expect(pollution.scopes.production.reason).toContain("2 call(s) to lodash.pick/set/setWith/update/updateWith/zipObjectDeep");
    expect(pollution.scopes.production.reason).toContain("app/api/settings/route.ts:4 `_.set({}, body.path, body.value)`");
    // A per-method entry point binds the function itself (lodash/pick).
    expect(pollution.scopes.production.reason).toContain("lib/defaults.ts:2 `pick(o, [\"a\"])`");
    expect(pollution.scopes.production.missingEvidence).toContain("whether untrusted input reaches the argument");
    // The advisory whose text names no callable function ("Date handler") gets none.
    expect(group(groups, "GHSA-x5rq-j2xg-h7qm").functions).toBeUndefined();
  });

  it("uses the function data an OSV record carries, tagged as the OSV source", async () => {
    const shim = group(queue(target(LODASH_LOCK, FILES_1449), await lodashRows()), "GHSA-gosh-0000-0000");
    expect(shim.functions).toEqual({ source: "osv-ecosystem-specific", package: "go-shim", symbols: ["parseUnsafe"], citation: "GHSA-gosh-0000-0000" });
    expect(shim.scopes.production.reason).toContain("1 call(s) to go-shim.parseUnsafe");
    expect(shim.scopes.production.state).toBe("unresolved");
  });

  it("counts each source on DEP-REVIEW-00 and its structured queue", async () => {
    const root = target(LODASH_LOCK, { ...FILES, ...FILES_1449 });
    const { findings } = runRegisteredNormalizationEngines({ findings: [...rows(), ...await lodashRows()], readLockfile: lockfileUnder(root), sources: contextSources(root), directDeps: new Set(["axios", "jsonwebtoken", "lodash", "go-shim"]) });
    const row = findings.find((f) => f.id === "DEP-REVIEW-00")!;
    expect(row.dependencyReviewQueue!.functionDataCoverage).toEqual({ advisoryGroupsWithFunctionData: 4, advisoryGroups: 7, bySource: { "harvey-curated-trigger-specs": 2, "harvey-curated-advisory-functions": 1, "osv-ecosystem-specific": 1 } });
    expect(row.evidence).toContain("Vulnerable-function data recorded for 4 of 7 advisory group(s) (Harvey's curated trigger specs: 2; functions named by the advisory's own text: 1; OSV record function data: 1)");
    expect(validateFindings({ meta, findings: [row] }).errors ?? []).toEqual([]);
    expect(row.dependencyReviewQueue!.groups.find((g) => g.id === "GHSA-p6mc-m468-83gw")!.functionData).toEqual({ source: "harvey-curated-advisory-functions", symbols: ["lodash.pick", "lodash.set", "lodash.setWith", "lodash.update", "lodash.updateWith", "lodash.zipObjectDeep"], citation: "https://osv.dev/vulnerability/GHSA-p6mc-m468-83gw" });
  });
});

// GitLab #2870: a package the project's own manifest declares is not "present transitively".
describe("#2870: declared-directly versus lockfile-only packages in the review queue", () => {
  const DIRECT_LOCK = {
    name: "fixture", lockfileVersion: 3,
    packages: {
      "": { name: "fixture", dependencies: { ws: "7.4.5", cookie: "0.5.0" } },
      "node_modules/ws": { version: "7.4.5" },
      "node_modules/cookie": { version: "0.5.0" },
      "node_modules/fast-uri": { version: "3.1.3" },
      "node_modules/dep/node_modules/qs": { version: "6.0.0" },
      "node_modules/qs": { version: "6.9.0" },
    },
  };
  const advisoryRows = (entries: Array<[string, string, string] | [string, string, string, string]>): Promise<Finding[]> => parseOsvFindings({
    results: [...new Set(entries.map((entry) => entry[3] ?? "package-lock.json"))].map((path) => ({
      source: { path },
      packages: entries.filter((entry) => (entry[3] ?? "package-lock.json") === path).map(([name, version, id]) => ({ package: { name, version, ecosystem: "npm" }, vulnerabilities: [osv(name, id, "99.0.0")] })),
    })),
  }, () => JSON.stringify(DIRECT_LOCK), { unavailable: "this test supplies no npm registry" });
  const NO_IMPORTS = { "src/index.ts": "export const x = 1;\n" };
  const withManifest = (manifest: unknown) => target(DIRECT_LOCK, { ...NO_IMPORTS, "package.json": JSON.stringify(manifest) });
  const verdictOf = (groups: AdvisoryGroup[], id: string) => group(groups, id).scopes.production;

  it("reads a root importer brought in by a merge key as declaring the package directly (GitLab#3986)", async () => {
    const lock = "lockfileVersion: '9.0'\nimporters:\n  .:\n    <<: {dependencies: {ws: {specifier: 7.4.5, version: 7.4.5}}}\nsnapshots:\n  ws@7.4.5: {}\n";
    const root = target(DIRECT_LOCK, { ...NO_IMPORTS, "package.json": JSON.stringify({ name: "fixture", dependencies: { ws: "7.4.5" } }), "pnpm-lock.yaml": lock });
    const verdict = verdictOf(queue(root, await advisoryRows([["ws", "7.4.5", "GHSA-ws00-0000-0000", "pnpm-lock.yaml"]])), "GHSA-ws00-0000-0000");
    expect(verdict.reason).toContain("ws is declared directly in the project's own manifest");
    expect(verdict.reason).not.toContain("present transitively");
  });

  it("says a manifest-declared, unimported package is declared directly, and keeps the transitive wording for a lockfile-only one", async () => {
    const root = withManifest({ name: "fixture", dependencies: { ws: "7.4.5" } });
    const groups = queue(root, await advisoryRows([["ws", "7.4.5", "GHSA-ws00-0000-0000"], ["fast-uri", "3.1.3", "GHSA-fu00-0000-0000"]]));
    const direct = verdictOf(groups, "GHSA-ws00-0000-0000");
    expect(direct.reason).toContain("ws is declared directly in the project's own manifest, but no first-party production file imports it.");
    expect(direct.reason).not.toContain("present transitively");
    expect(direct.missingEvidence).not.toContain("depends on");
    expect(direct.test).not.toContain("pnpm why");
    const lockOnly = verdictOf(groups, "GHSA-fu00-0000-0000");
    expect(lockOnly.reason).toContain("No first-party production file imports fast-uri; it is present transitively.");
    expect(lockOnly.missingEvidence).toContain("which installed package depends on fast-uri");
    expect(lockOnly.test).toContain("pnpm why fast-uri");
  });

  it("covers devDependencies and optionalDependencies, in either row order, and mixes both kinds in one group", async () => {
    for (const section of ["devDependencies", "optionalDependencies"]) {
      const root = withManifest({ name: "fixture", [section]: { ws: "7.4.5" } });
      const groups = queue(root, await advisoryRows([["ws", "7.4.5", "GHSA-ws00-0000-0000"]]));
      expect(verdictOf(groups, "GHSA-ws00-0000-0000").reason).toContain("ws is declared directly");
    }
    for (const order of [[["ws", "7.4.5"], ["fast-uri", "3.1.3"]], [["fast-uri", "3.1.3"], ["ws", "7.4.5"]]] as const) {
      const root = withManifest({ name: "fixture", dependencies: { ws: "7.4.5" } });
      const groups = queue(root, await advisoryRows(order.map(([name, version]) => [name, version, "GHSA-mix0-0000-0000"] as [string, string, string])));
      const verdict = verdictOf(groups, "GHSA-mix0-0000-0000");
      expect(verdict.reason).toContain("ws@7.4.5 [package-lock.json] is declared directly");
      expect(verdict.reason).toContain("No first-party production file imports fast-uri@3.1.3 [package-lock.json] either; it is present transitively.");
      expect(verdict.test).toContain("pnpm why fast-uri");
    }
  });

  it("keeps the transitive wording when directness is not provable", async () => {
    // Declared directly, but the instance is another version of the name than the root resolves.
    const nested = withManifest({ name: "fixture", dependencies: { qs: "6.9.0" } });
    expect(verdictOf(queue(nested, await advisoryRows([["qs", "6.0.0", "GHSA-qs00-0000-0000"]])), "GHSA-qs00-0000-0000").reason).toContain("present transitively");
    // No manifest beside the lockfile, and a manifest that does not list the name.
    const none = target(DIRECT_LOCK, NO_IMPORTS);
    expect(verdictOf(queue(none, await advisoryRows([["ws", "7.4.5", "GHSA-ws00-0000-0000"]])), "GHSA-ws00-0000-0000").reason).toContain("present transitively");
    const other = withManifest({ name: "fixture", dependencies: { cookie: "0.5.0" } });
    expect(verdictOf(queue(other, await advisoryRows([["ws", "7.4.5", "GHSA-ws00-0000-0000"]])), "GHSA-ws00-0000-0000").reason).toContain("present transitively");
  });

  const lockWith = (packages: Record<string, unknown>) => ({ name: "fixture", lockfileVersion: 3, packages: { "": { name: "fixture" }, ...packages } });
  const id = "GHSA-same-0000-0000";
  const bothOrders = <T,>(rows: T[]): T[][] => [rows, [...rows].reverse()];

  it("decides directness per copy: a declared copy and a nested copy of one name in one lockfile read differently", async () => {
    const lock = lockWith({ "node_modules/ws": { version: "7.4.5" }, "node_modules/dep/node_modules/ws": { version: "6.2.1" } });
    for (const order of bothOrders([["ws", "7.4.5", id], ["ws", "6.2.1", id]] as Array<[string, string, string]>)) {
      const root = target(lock, { ...NO_IMPORTS, "package.json": JSON.stringify({ dependencies: { ws: "7.4.5" } }) });
      const verdict = verdictOf(queue(root, await advisoryRows(order)), id);
      expect(verdict.reason).toContain("ws@7.4.5 [package-lock.json] is declared directly");
      expect(verdict.reason).toContain("imports ws@6.2.1 [package-lock.json] either; it is present transitively.");
      expect(verdict.missingEvidence).toContain("which installed package depends on it");
      expect(verdict.test).toContain("pnpm why ws");
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("decides directness per copy across projects: declared in one lockfile's manifest, transitive in another", async () => {
    const lock = lockWith({ "node_modules/ws": { version: "7.4.5" } });
    for (const order of bothOrders([["ws", "7.4.5", id, "package-lock.json"], ["ws", "7.4.5", id, "sub/package-lock.json"]] as Array<[string, string, string, string]>)) {
      const root = target(lock, { ...NO_IMPORTS, "package.json": JSON.stringify({ dependencies: { ws: "7.4.5" } }), "sub/package-lock.json": JSON.stringify(lock), "sub/package.json": JSON.stringify({ dependencies: { other: "1.0.0" } }) });
      const verdict = verdictOf(queue(root, await advisoryRows(order)), id);
      expect(verdict.reason).toContain("ws@7.4.5 [package-lock.json] is declared directly");
      expect(verdict.reason).toContain("imports ws@7.4.5 [sub/package-lock.json] either; it is present transitively.");
      expect(verdict.test).toContain("pnpm why ws");
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("keeps main's wording unless the copy is provably the plain declared package: aliases, git, file and link specifiers", async () => {
    const cases: Array<[string, unknown, Record<string, unknown>]> = [
      ["an npm: alias whose real package nests elsewhere", "npm:ws-fork@7.4.5", { "node_modules/ws": { name: "ws-fork", version: "7.4.5" }, "node_modules/dep/node_modules/ws": { version: "7.4.5" } }],
      ["a lockfile entry named for another package", "7.4.5", { "node_modules/ws": { name: "ws-fork", version: "7.4.5" } }],
      ["a git specifier", "git+https://example.com/ws.git#v7.4.5", { "node_modules/ws": { version: "7.4.5" } }],
      ["a file specifier", "file:../ws", { "node_modules/ws": { version: "7.4.5" } }],
      ["a workspace specifier", "workspace:*", { "node_modules/ws": { version: "7.4.5" } }],
      ["a linked entry", "7.4.5", { "node_modules/ws": { version: "7.4.5", link: true } }],
    ];
    for (const [what, specifier, packages] of cases) {
      for (const order of bothOrders([["ws", "7.4.5", id], ["fast-uri", "3.1.3", id]] as Array<[string, string, string]>)) {
        const root = target(lockWith(packages), { ...NO_IMPORTS, "package.json": JSON.stringify({ dependencies: { ws: specifier } }) });
        const verdict = verdictOf(queue(root, await advisoryRows(order)), id);
        expect(verdict.reason, what).not.toContain("declared directly");
        expect(verdict.reason, what).toContain("present transitively");
        expect(verdict.test, what).toContain("pnpm why");
        rmSync(root, { recursive: true, force: true });
      }
    }
  });

  // The OSV declared-range query locates the project's own declaration `<manifest> (<name>)`; its transitive query
  // locates a copy beneath a declared package `<manifest> (<declared> > <child>)`.
  const manifestRow = (rowId: string, location: string, dependency: string, version: string): Finding => mechanicalFinding({
    id: `DEP-OSVQ-${rowId}-${location}`, title: `${dependency}@${version} (pinned, no lockfile) allows ${rowId}: summary`, severity: "High", category: "Dependency CVE", taxonomy: "Known-vulnerable dependency",
    location, dependency, fixedBoundaries: [{ package: dependency, version: "99.0.0" }],
    evidence: `OSV query matched ${rowId} against the declared ${dependency}@${version}. Advisory: https://github.com/advisories/${rowId}.`,
    impact: "impact", fix: "Declare a fixed version.", precisionTier: "review",
  });

  it("treats a manifest row as direct only when it is the project's own declaration, never a chain beneath a declared package", () => {
    const manifest = { name: "app", dependencies: { next: "15.1.0", sharp: "0.34.5" } };
    const chain = manifestRow("GHSA-chain-0000-0000", "package.json (next > sharp)", "sharp", "0.34.5");
    const own = manifestRow("GHSA-chain-0000-0000", "package.json (sharp)", "sharp", "0.34.5");
    for (const order of bothOrders([chain, own])) {
      const root = target(lockWith({}), { ...NO_IMPORTS, "package.json": JSON.stringify(manifest) });
      const verdict = verdictOf(queue(root, order), "GHSA-chain-0000-0000");
      expect(verdict.reason).toContain("sharp@0.34.5 [package.json] is declared directly");
      expect(verdict.reason).toContain("either; it is present transitively.");
      expect(verdict.test).toContain("pnpm why sharp");
      rmSync(root, { recursive: true, force: true });
    }
    const alone = target(lockWith({}), { ...NO_IMPORTS, "package.json": JSON.stringify(manifest) });
    const aloneVerdict = verdictOf(queue(alone, [chain]), "GHSA-chain-0000-0000");
    expect(aloneVerdict.reason).not.toContain("declared directly");
    expect(aloneVerdict.reason).toContain("present transitively");
    expect(aloneVerdict.test).toContain("pnpm why sharp");
    // An alias key's row names the real package, not the declared key; a row at another version is not the manifest's own.
    const aliased = manifestRow("GHSA-alias-0000-0000", "package.json (sharp)", "sharp-fork", "0.34.5");
    expect(verdictOf(queue(alone, [aliased]), "GHSA-alias-0000-0000").reason).not.toContain("declared directly");
    const otherVersion = manifestRow("GHSA-other-0000-0000", "package.json (sharp)", "sharp", "0.30.0");
    expect(verdictOf(queue(alone, [otherVersion]), "GHSA-other-0000-0000").reason).not.toContain("declared directly");
  });

  it("uses the plural wording for several declared packages in one group and for several transitive copies", async () => {
    const both = target(DIRECT_LOCK, { ...NO_IMPORTS, "package.json": JSON.stringify({ dependencies: { ws: "7.4.5", cookie: "0.5.0" } }) });
    const declaredOnly = verdictOf(queue(both, await advisoryRows([["ws", "7.4.5", id], ["cookie", "0.5.0", id]])), id);
    expect(declaredOnly.reason).toContain("are declared directly in the project's own manifest, but no first-party production file imports them.");
    expect(declaredOnly.reason).not.toContain("present transitively");
    const lock = lockWith({ "node_modules/ws": { version: "7.4.5" }, "node_modules/dep/node_modules/ws": { version: "6.2.1" }, "node_modules/other/node_modules/ws": { version: "6.2.2" } });
    for (const order of bothOrders([["ws", "7.4.5", id], ["ws", "6.2.1", id], ["ws", "6.2.2", id]] as Array<[string, string, string]>)) {
      const root = target(lock, { ...NO_IMPORTS, "package.json": JSON.stringify({ dependencies: { ws: "7.4.5" } }) });
      const verdict = verdictOf(queue(root, await advisoryRows(order)), id);
      expect(verdict.reason).toContain("ws@7.4.5 [package-lock.json] is declared directly");
      expect(verdict.reason).toContain("either; they are present transitively.");
      expect(verdict.missingEvidence).toContain("which installed package depends on them");
      rmSync(root, { recursive: true, force: true });
    }
  });

  describe("manifest and pnpm lockfile shapes", () => {
    const pnpmRow = async (): Promise<Finding[]> => advisoryRows([["ws", "7.4.5", id, "pnpm-lock.yaml"]]);
    const pnpmRoot = (pnpmLock: string | undefined, manifest: string = JSON.stringify({ dependencies: { ws: "7.4.5" } })) =>
      target(DIRECT_LOCK, { ...NO_IMPORTS, "package.json": manifest, ...(pnpmLock === undefined ? {} : { "pnpm-lock.yaml": pnpmLock }) });

    it("reads a pnpm importer that records the version as a plain string", async () => {
      const root = pnpmRoot("lockfileVersion: 5.4\nimporters:\n  .:\n    specifiers:\n      ws: 7.4.5\n    dependencies:\n      ws: 7.4.5\n");
      expect(verdictOf(queue(root, await pnpmRow()), id).reason).toContain("ws is declared directly");
      const other = pnpmRoot("lockfileVersion: 5.4\nimporters:\n  .:\n    dependencies:\n      ws: 7.4.4\n");
      expect(verdictOf(queue(other, await pnpmRow()), id).reason).not.toContain("declared directly");
    });

    it("keeps main's wording, without throwing, for a manifest that is not JSON", async () => {
      const root = target(DIRECT_LOCK, { ...NO_IMPORTS, "package.json": "{ not json" });
      const verdict = verdictOf(queue(root, await advisoryRows([["ws", "7.4.5", id]])), id);
      expect(verdict.reason).not.toContain("declared directly");
      expect(verdict.reason).toContain("present transitively");
    });

    it("keeps main's wording, without throwing, for a pnpm lockfile that does not parse or is not on disk", async () => {
      const broken = pnpmRoot("importers: [unclosed\n  .: {");
      expect(verdictOf(queue(broken, await pnpmRow()), id).reason).not.toContain("declared directly");
      const missing = pnpmRoot(undefined);
      const verdict = verdictOf(queue(missing, await pnpmRow()), id);
      expect(verdict.reason).not.toContain("declared directly");
      expect(verdict.reason).toContain("present transitively");
    });
  });

  it("does not call an imported direct dependency unimported", async () => {
    const root = target(DIRECT_LOCK, { "src/index.ts": 'import WebSocket from "ws";\nnew WebSocket("x");\n', "package.json": JSON.stringify({ dependencies: { ws: "7.4.5" } }) });
    const verdict = verdictOf(queue(root, await advisoryRows([["ws", "7.4.5", "GHSA-ws00-0000-0000"]])), "GHSA-ws00-0000-0000");
    expect(verdict.reason).not.toContain("declared directly");
    expect(verdict.importers).toEqual(["src/index.ts"]);
  });

  // GitLab #2892: yarn lockfiles and tarball URLs. One row per distinct shape, each run in both row orders beside a
  // lockfile-only copy of the same advisory (fast-uri), so a verdict that leaked across copies would show. A shape that
  // is not proven must read EXACTLY as main did: the three template strings below are main's text, frozen.
  describe("#2892: yarn lockfiles and URL specifiers", () => {
    const yarnV1 = (...blocks: string[]): string => `# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.\n# yarn lockfile v1\n\n\n${blocks.join("\n")}`;
    const v1Entry = (keys: string, version: string): string => `${keys}:\n  version "${version}"\n  resolved "https://registry.yarnpkg.com/ws/-/ws-${version}.tgz#abc"\n  dependencies:\n    version "9.9.9"\n`;
    const berry = (...blocks: string[]): string => `__metadata:\n  version: 8\n  cacheKey: 10c0\n\n${blocks.join("\n")}`;
    const berryEntry = (keys: string, version: string): string => `"${keys}":\n  version: ${version}\n  resolution: "ws@npm:${version}"\n  languageName: node\n  linkType: hard\n`;
    const URL_SPEC = "https://example.com/forks/ws-7.4.5-patched.tgz";
    const npmWith = (entry: Record<string, unknown>, rootDeps: Record<string, unknown> = { ws: URL_SPEC }) => lockWith({ "": { name: "fixture", dependencies: rootDeps }, "node_modules/ws": entry });

    interface Shape { what: string; spec: string; lockFile: "yarn.lock" | "package-lock.json"; lock?: string; npm?: unknown; version?: string; direct: boolean }
    const shapes: Shape[] = [
      // Proven: the lockfile resolves the manifest's own descriptor to this copy.
      { what: "yarn v1, exact version", spec: "7.4.5", lockFile: "yarn.lock", lock: yarnV1(v1Entry("ws@7.4.5", "7.4.5")), direct: true },
      { what: "yarn v1, range shared by two descriptors on one entry", spec: "^7.4.0", lockFile: "yarn.lock", lock: yarnV1(v1Entry('"ws@^6.0.0"', "6.2.1"), v1Entry('ws@^7.0.0, "ws@^7.4.0"', "7.4.5")), direct: true },
      { what: "yarn berry, exact version", spec: "7.4.5", lockFile: "yarn.lock", lock: berry(berryEntry("ws@npm:7.4.5", "7.4.5")), direct: true },
      { what: "yarn berry, range shared by two descriptors on one entry", spec: "^7.4.0", lockFile: "yarn.lock", lock: berry(berryEntry("ws@npm:^6.0.0", "6.2.1"), berryEntry("ws@npm:^7.0.0, ws@npm:^7.4.0", "7.4.5")), direct: true },
      { what: "npm lockfile, tarball URL recorded as the root declaration and the copy's source", spec: URL_SPEC, lockFile: "package-lock.json", npm: npmWith({ version: "7.4.5", resolved: URL_SPEC }), direct: true },
      // Not proven: main's wording.
      { what: "yarn v1, manifest and lockfile disagree on the range", spec: "^7.4.0", lockFile: "yarn.lock", lock: yarnV1(v1Entry("ws@^7.0.0", "7.4.5")), direct: false },
      { what: "yarn v1, the declared descriptor resolves to another version than this copy", spec: "^7.4.0", lockFile: "yarn.lock", lock: yarnV1(v1Entry("ws@^7.4.0", "7.4.6")), direct: false },
      { what: "yarn v1, this copy is a nested one the manifest does not declare", spec: "^7.4.0", lockFile: "yarn.lock", lock: yarnV1(v1Entry("ws@^7.4.0", "7.5.0"), v1Entry("ws@^6.0.0", "7.4.5")), direct: false },
      { what: "yarn v1, a version line that is not an entry's own", spec: "7.4.5", lockFile: "yarn.lock", lock: yarnV1('"ws@7.4.5":\n  resolved "x"\n  dependencies:\n    version "7.4.5"\n'), direct: false },
      { what: "yarn v1, the descriptor is repeated", spec: "7.4.5", lockFile: "yarn.lock", lock: yarnV1(v1Entry("ws@7.4.5", "7.4.5"), v1Entry("ws@7.4.5", "7.4.5")), direct: false },
      { what: "yarn v1, an npm: alias specifier", spec: "npm:ws-fork@7.4.5", lockFile: "yarn.lock", lock: yarnV1(v1Entry('"ws@npm:ws-fork@7.4.5"', "7.4.5")), direct: false },
      { what: "yarn v1, a git specifier", spec: "git+https://example.com/ws.git#v7.4.5", lockFile: "yarn.lock", lock: yarnV1(v1Entry('"ws@git+https://example.com/ws.git#v7.4.5"', "7.4.5")), direct: false },
      { what: "yarn v1, a URL specifier", spec: URL_SPEC, lockFile: "yarn.lock", lock: yarnV1(v1Entry(`"ws@${URL_SPEC}"`, "7.4.5")), direct: false },
      { what: "yarn v1, a file specifier", spec: "file:../ws", lockFile: "yarn.lock", lock: yarnV1(v1Entry('"ws@file:../ws"', "7.4.5")), direct: false },
      { what: "yarn v1, a workspace specifier", spec: "workspace:*", lockFile: "yarn.lock", lock: yarnV1(v1Entry('"ws@workspace:*"', "7.4.5")), direct: false },
      { what: "yarn lockfile with no revision header", spec: "7.4.5", lockFile: "yarn.lock", lock: v1Entry("ws@7.4.5", "7.4.5"), direct: false },
      { what: "yarn lockfile that is empty", spec: "7.4.5", lockFile: "yarn.lock", lock: "", direct: false },
      { what: "yarn berry, manifest and lockfile disagree on the version", spec: "7.4.4", lockFile: "yarn.lock", lock: berry(berryEntry("ws@npm:7.4.5", "7.4.5")), direct: false },
      { what: "yarn berry, an npm: alias specifier", spec: "npm:ws-fork@7.4.5", lockFile: "yarn.lock", lock: berry(berryEntry("ws@npm:ws-fork@npm:7.4.5", "7.4.5")), direct: false },
      { what: "yarn berry, a patch: entry only", spec: "7.4.5", lockFile: "yarn.lock", lock: berry(berryEntry("ws@patch:ws@npm%3A7.4.5#./p.patch::version=7.4.5&hash=abc", "7.4.5")), direct: false },
      { what: "yarn berry, a workspace specifier", spec: "workspace:^", lockFile: "yarn.lock", lock: berry(berryEntry("ws@workspace:^", "0.0.0-use.local")), direct: false },
      { what: "yarn berry, a lockfile that does not parse", spec: "7.4.5", lockFile: "yarn.lock", lock: "__metadata:\n  version: [unclosed\n\"ws@npm:7.4.5\": {", direct: false },
      { what: "npm lockfile, tarball URL but the copy records another source", spec: URL_SPEC, lockFile: "package-lock.json", npm: npmWith({ version: "7.4.5", resolved: "https://registry.npmjs.org/ws/-/ws-7.4.5.tgz" }), direct: false },
      { what: "npm lockfile, tarball URL but the lockfile's root declares another", spec: URL_SPEC, lockFile: "package-lock.json", npm: npmWith({ version: "7.4.5", resolved: URL_SPEC }, { ws: "https://example.com/other.tgz" }), direct: false },
      { what: "npm lockfile, tarball URL but the root declaration is absent", spec: URL_SPEC, lockFile: "package-lock.json", npm: npmWith({ version: "7.4.5", resolved: URL_SPEC }, {}), direct: false },
      { what: "npm lockfile, tarball URL but the copy is another version", spec: URL_SPEC, lockFile: "package-lock.json", npm: npmWith({ version: "7.4.6", resolved: URL_SPEC }), direct: false },
      { what: "npm lockfile, tarball URL on a linked entry", spec: URL_SPEC, lockFile: "package-lock.json", npm: npmWith({ version: "7.4.5", resolved: URL_SPEC, link: true }), direct: false },
      { what: "npm lockfile, a git specifier recorded the same way", spec: "git+https://example.com/ws.git#v7.4.5", lockFile: "package-lock.json", npm: npmWith({ version: "7.4.5", resolved: "git+https://example.com/ws.git#v7.4.5" }, { ws: "git+https://example.com/ws.git#v7.4.5" }), direct: false },
      { what: "npm lockfile, a non-http URL specifier", spec: "ftp://example.com/ws.tgz", lockFile: "package-lock.json", npm: npmWith({ version: "7.4.5", resolved: "ftp://example.com/ws.tgz" }, { ws: "ftp://example.com/ws.tgz" }), direct: false },
    ];

    // Defect review 107-R2-1: a version line Yarn would not read as the entry's own must not prove a copy direct. Each
    // body below declares ws@^7.4.0, has a sibling entry "ws@npm:7.4.5" (the copy another package pulls in, which is the
    // row's ws@7.4.5), and must read exactly as main did. The file is accepted by whitelist: one line outside the plain
    // forms Yarn writes gives no proof for any package, since Yarn could refuse the file or read the lines after it otherwise.
    const SIBLING = berryEntry("ws@npm:7.4.5", "7.4.5");
    const berryBody = (extra: string, own = "  version: 7.4.5\n"): string => berry(`"ws@npm:^7.4.0":\n${own}${extra}\n`, SIBLING);
    const hardened: Shape[] = [
      // The reviewer's 12 reproducing bodies.
      { what: "berry: duplicate version key with extra spaces, last wins", spec: "^7.4.0", lockFile: "yarn.lock", lock: berryBody("  version:  7.4.6"), direct: false },
      { what: "berry: duplicate version key with a quoted key", spec: "^7.4.0", lockFile: "yarn.lock", lock: berryBody('  "version": 7.4.6'), direct: false },
      { what: "berry: duplicate version key with a space before the colon", spec: "^7.4.0", lockFile: "yarn.lock", lock: berryBody("  version : 7.4.6"), direct: false },
      { what: "berry: a multi-line quoted value whose continuation looks like a version", spec: "^7.4.0", lockFile: "yarn.lock", lock: berry(`"ws@npm:^7.4.0":\n  resolution: "ws@npm:7.4.6\n  version: 7.4.5"\n`, SIBLING), direct: false },
      { what: "berry: the same with a preceding non-canonical version line", spec: "^7.4.0", lockFile: "yarn.lock", lock: berry(`"ws@npm:^7.4.0":\n  version:  7.4.6\n  resolution: "ws@npm:7.4.6\n  version: 7.4.5"\n`, SIBLING), direct: false },
      { what: "berry: the descriptor in two entries, the later one's version spelled with a comment", spec: "^7.4.0", lockFile: "yarn.lock", lock: berry('"ws@npm:^7.4.0, ws@npm:7.4.5":\n  version: 7.4.5\n', '"ws@npm:^7.0.0, ws@npm:^7.4.0":\n  version: 7.4.6 # c\n'), direct: false },
      { what: "berry: a repeated identical key whose second copy is non-canonical", spec: "^7.4.0", lockFile: "yarn.lock", lock: berry(`"ws@npm:^7.4.0":\n  version: 7.4.5\n`, `"ws@npm:^7.4.0":\n  version: 7.4.6 # c\n`, SIBLING), direct: false },
      { what: "berry: an unterminated quote on the version line", spec: "^7.4.0", lockFile: "yarn.lock", lock: berry(`"ws@npm:^7.4.0":\n  version: "7.4.5\n`, SIBLING), direct: false },
      { what: "berry: an unclosed flow map in another entry", spec: "^7.4.0", lockFile: "yarn.lock", lock: berry(berryEntry("ws@npm:^7.4.0", "7.4.5"), SIBLING, '"other@npm:1.0.0":\n  version: 1.0.0\n  dependencies: {a: 1\n'), direct: false },
      { what: "classic: a quoted second version key", spec: "^7.4.0", lockFile: "yarn.lock", lock: yarnV1('"ws@^7.4.0":\n  version "7.4.5"\n  "version" "7.4.6"\n', v1Entry("ws@7.4.5", "7.4.5")), direct: false },
      { what: "classic: a second version line with two spaces", spec: "^7.4.0", lockFile: "yarn.lock", lock: yarnV1('"ws@^7.4.0":\n  version "7.4.5"\n  version  "7.4.6"\n', v1Entry("ws@7.4.5", "7.4.5")), direct: false },
      { what: "classic: a second unquoted version line", spec: "^7.4.0", lockFile: "yarn.lock", lock: yarnV1('"ws@^7.4.0":\n  version "7.4.5"\n  version 7.4.6\n', v1Entry("ws@7.4.5", "7.4.5")), direct: false },
      // One row per whitelist rule.
      { what: "berry whitelist: tab indentation", spec: "^7.4.0", lockFile: "yarn.lock", lock: berryBody("\tlinkType: hard"), direct: false },
      { what: "berry whitelist: a quote that does not close on its line", spec: "^7.4.0", lockFile: "yarn.lock", lock: berryBody('  resolution: "ws@npm:7.4.5'), direct: false },
      { what: "berry whitelist: a block scalar", spec: "^7.4.0", lockFile: "yarn.lock", lock: berryBody("  checksum: |\n    abc"), direct: false },
      { what: "berry whitelist: a folded block scalar", spec: "^7.4.0", lockFile: "yarn.lock", lock: berryBody("  checksum: >\n    abc"), direct: false },
      { what: "berry whitelist: an anchor", spec: "^7.4.0", lockFile: "yarn.lock", lock: berryBody("  languageName: &a node"), direct: false },
      { what: "berry whitelist: an alias", spec: "^7.4.0", lockFile: "yarn.lock", lock: berryBody("  linkType: *a"), direct: false },
      { what: "berry whitelist: a flow mapping", spec: "^7.4.0", lockFile: "yarn.lock", lock: berryBody("  dependencies: {a: 1}"), direct: false },
      { what: "berry whitelist: a flow sequence", spec: "^7.4.0", lockFile: "yarn.lock", lock: berryBody("  checksum: [a]"), direct: false },
      { what: "berry whitelist: a complex key", spec: "^7.4.0", lockFile: "yarn.lock", lock: berryBody("  ? linkType"), direct: false },
      { what: "berry whitelist: a duplicated field", spec: "^7.4.0", lockFile: "yarn.lock", lock: berryBody("  linkType: hard\n  linkType: hard"), direct: false },
      { what: "berry whitelist: a line at an unexpected indent", spec: "^7.4.0", lockFile: "yarn.lock", lock: berryBody("   linkType: hard"), direct: false },
      { what: "berry whitelist: a trailing comment", spec: "^7.4.0", lockFile: "yarn.lock", lock: berryBody("  linkType: hard # c"), direct: false },
      { what: "berry whitelist: a BOM inside the file", spec: "^7.4.0", lockFile: "yarn.lock", lock: berryBody("  linkType: \ufeffhard"), direct: false },
      { what: "berry whitelist: a field Yarn does not write", spec: "^7.4.0", lockFile: "yarn.lock", lock: berryBody("  mystery: x"), direct: false },
      { what: "berry whitelist: a scalar's continuation line at a deeper indent", spec: "^7.4.0", lockFile: "yarn.lock", lock: berryBody("  languageName: node\n    more"), direct: false },
      { what: "berry whitelist: trailing whitespace", spec: "^7.4.0", lockFile: "yarn.lock", lock: berryBody("  linkType: hard "), direct: false },
      { what: "berry whitelist: a top-level line that is not a key line", spec: "^7.4.0", lockFile: "yarn.lock", lock: berryBody("").replace("\n\n", "\nstray: 1\n\n"), direct: false },
      { what: "berry whitelist: a version line only at a deeper indent", spec: "^7.4.0", lockFile: "yarn.lock", lock: berryBody("  languageName: node", "  dependencies:\n    version: 7.4.5\n"), direct: false },
      { what: "berry whitelist: a bad line in the metadata block", spec: "^7.4.0", lockFile: "yarn.lock", lock: berryBody("").replace("cacheKey: 10c0", 'cacheKey: "10c0'), direct: false },
      { what: "berry: the descriptor on two clean entries is ambiguous", spec: "^7.4.0", lockFile: "yarn.lock", lock: berry(`"ws@npm:^7.4.0":\n  version: 7.4.5\n`, `"ws@npm:^7.4.0, ws@npm:^7.0.0":\n  version: 7.4.5\n`, SIBLING), direct: false },
      { what: "berry: the descriptor listed twice on one entry is ambiguous", spec: "^7.4.0", lockFile: "yarn.lock", lock: berry(`"ws@npm:^7.4.0, ws@npm:^7.4.0":\n  version: 7.4.5\n`, SIBLING), direct: false },
      { what: "classic whitelist: tab indentation", spec: "^7.4.0", lockFile: "yarn.lock", lock: yarnV1('"ws@^7.4.0":\n  version "7.4.5"\n\tuid x\n', v1Entry("ws@7.4.5", "7.4.5")), direct: false },
      { what: "classic whitelist: a trailing comment", spec: "^7.4.0", lockFile: "yarn.lock", lock: yarnV1('"ws@^7.4.0":\n  version "7.4.5"\n  integrity sha512-abc # c\n', v1Entry("ws@7.4.5", "7.4.5")), direct: false },
      { what: "classic whitelist: a quote that does not close on its line", spec: "^7.4.0", lockFile: "yarn.lock", lock: yarnV1('"ws@^7.4.0":\n  version "7.4.5"\n  resolved "https://x\n', v1Entry("ws@7.4.5", "7.4.5")), direct: false },
      { what: "classic whitelist: a duplicated field", spec: "^7.4.0", lockFile: "yarn.lock", lock: yarnV1('"ws@^7.4.0":\n  version "7.4.5"\n  uid a\n  uid b\n', v1Entry("ws@7.4.5", "7.4.5")), direct: false },
      { what: "classic whitelist: a line at an unexpected indent", spec: "^7.4.0", lockFile: "yarn.lock", lock: yarnV1('"ws@^7.4.0":\n  version "7.4.5"\n   uid a\n', v1Entry("ws@7.4.5", "7.4.5")), direct: false },
      { what: "classic whitelist: a field Yarn does not write", spec: "^7.4.0", lockFile: "yarn.lock", lock: yarnV1('"ws@^7.4.0":\n  version "7.4.5"\n  mystery x\n', v1Entry("ws@7.4.5", "7.4.5")), direct: false },
      { what: "classic whitelist: a top-level line that is not a key line", spec: "^7.4.0", lockFile: "yarn.lock", lock: yarnV1('"ws@^7.4.0":\n  version "7.4.5"\nstray\n', v1Entry("ws@7.4.5", "7.4.5")), direct: false },
      { what: "classic: the descriptor on two clean entries is ambiguous", spec: "^7.4.0", lockFile: "yarn.lock", lock: yarnV1('"ws@^7.4.0":\n  version "7.4.5"\n', '"ws@^7.4.0", "ws@^7.0.0":\n  version "7.4.5"\n', v1Entry("ws@7.4.5", "7.4.5")), direct: false },
      // Every whitelisted form together stays proven (Yarn writes each of these).
      { what: "berry: every whitelisted line form (comments, blanks, CRLF-free maps, meta maps, a BOM at the start)", spec: "^7.4.0", lockFile: "yarn.lock", lock: `\ufeff${berry(`# note\n"ws@npm:^7.4.0, ws@npm:^7.0.0":\n  version: "7.4.5"\n  resolution: "ws@npm:7.4.5"\n  dependencies:\n    "@a/b": "npm:^1.0.0"\n    c: ^2.0.0\n  peerDependencies:\n    d: "*"\n  peerDependenciesMeta:\n    d:\n      optional: true\n  bin:\n    ws: bin/ws.js\n  checksum: 10c0/abc==\n  conditions: os=linux\n  languageName: node\n  linkType: hard\n\n`, SIBLING)}`, direct: true },
      { what: "classic: every whitelisted line form (comments, uid, integrity, both maps)", spec: "^7.4.0", lockFile: "yarn.lock", lock: yarnV1('# note\n"@a/b@^1.0.0", ws@^7.4.0:\n  version "7.4.5"\n  uid abc\n  resolved "https://r/ws-7.4.5.tgz#abc"\n  integrity sha512-abc==\n  dependencies:\n    "@a/b" "^1.0.0"\n    c ^2.0.0\n  optionalDependencies:\n    d "^1.0.0"\n', v1Entry("ws@7.4.5", "7.4.5")), direct: true },
    ];
    shapes.push(...hardened);

    for (const shape of shapes) {
      it(`${shape.what}: ${shape.direct ? "declared directly" : "main's wording"}, in both row orders beside a lockfile-only copy`, async () => {
        for (const order of bothOrders(["ws", "fast-uri"])) {
          const files: Record<string, string> = { ...NO_IMPORTS, "package.json": JSON.stringify({ name: "fixture", dependencies: { ws: shape.spec } }) };
          if (shape.lock !== undefined) files[shape.lockFile] = shape.lock;
          const root = target(shape.npm ?? DIRECT_LOCK, files);
          const entries = order.map((name) => (name === "ws" ? ["ws", shape.version ?? "7.4.5", id, shape.lockFile] : ["fast-uri", "3.1.3", id]) as [string, string, string, string]);
          const verdict = verdictOf(queue(root, await advisoryRows(entries)), id);
          if (shape.direct) {
            expect(verdict.reason).toContain(`ws@7.4.5 [${shape.lockFile}] is declared directly in the project's own manifest`);
            expect(verdict.reason).toContain("No first-party production file imports fast-uri@3.1.3 [package-lock.json] either; it is present transitively.");
            expect(verdict.test).toContain("pnpm why fast-uri");
            expect(verdict.test).not.toContain("pnpm why ws");
          } else {
            const named = order.join(", ");
            const dev = shape.lockFile === "yarn.lock" ? " The lockfile does not let Harvey prove dev-only status." : " It is in the production dependency graph.";
            expect(verdict.reason).toBe(`No first-party production file imports ${named}; it is present transitively.${dev} Transitive presence is not exploitation.`);
            expect(verdict.missingEvidence).toBe(`which installed package depends on ${named} in the production path, and whether that dependent invokes the code ${id} affects`);
            expect(verdict.test).toBe(`Run \`pnpm why ${order[0]}\` (or \`npm ls ${order[0]}\`) to name the dependent, then add a request-level test that drives the dependent's entry point your code calls with the advisory's trigger input, and re-run it after upgrading to the fixed boundary.`);
          }
        }
      });
    }

    // Security review 107-S1-1: the lockfile is read and parsed once per run, however many declared packages are flagged.
    it("reads a yarn lockfile a fixed number of times however many declared packages are flagged", async () => {
      const names = ["ws", "cookie", "qs", "tar"];
      const lock = yarnV1(...names.map((name) => v1Entry(`${name}@1.0.0`, "1.0.0")));
      const root = target(DIRECT_LOCK, { ...NO_IMPORTS, "package.json": JSON.stringify({ dependencies: Object.fromEntries(names.map((name) => [name, "1.0.0"])) }), "yarn.lock": lock });
      const reads = async (flagged: string[]): Promise<{ reads: number; verdict: string }> => {
        const read = lockfileUnder(root);
        let count = 0;
        const rowsFor = await advisoryRows(flagged.map((name) => [name, "1.0.0", id, "yarn.lock"] as [string, string, string, string]));
        const groups = buildDependencyReviewQueue(rowsFor, [], (path) => { if (path === "yarn.lock") count += 1; return read(path); });
        return { reads: count, verdict: verdictOf(groups, id).reason };
      };
      const one = await reads(["ws"]);
      const four = await reads(names);
      expect(four.verdict).toContain("ws, cookie, qs, tar are declared directly");
      expect(four.reads).toBe(one.reads);
      expect(four.reads).toBeLessThanOrEqual(2);
    });

    // A classic entry with very many descriptors followed by very many version lines: the old scan compared every
    // version line against every descriptor. The row asserts main's wording (a second version line makes the entry
    // ambiguous) and completes inside the default 30 s test timeout, which the old per-descriptor scan did not
    // (MEASURED 1023 s at 100000 descriptors and 50000 version lines, before the lockfile was parsed once); it is a work bound by timeout, not a timing assertion.
    it("keeps main's wording, in linear work, for a classic entry with 80000 descriptors and 40000 version lines", async () => {
      const descriptors = Array.from({ length: 80_000 }, (_, at) => `ws@^1.${at}.0`).join(", ");
      const crafted = `${descriptors}:\n${'  version "1.0.0"\n'.repeat(40_000)}`;
      expect(crafted.length).toBeGreaterThan(1_500_000);
      for (const order of bothOrders(["ws", "fast-uri"])) {
        const root = target(DIRECT_LOCK, { ...NO_IMPORTS, "package.json": JSON.stringify({ dependencies: { ws: "^1.79999.0" } }), "yarn.lock": yarnV1(crafted) });
        const entries = order.map((name) => (name === "ws" ? ["ws", "1.0.0", id, "yarn.lock"] : ["fast-uri", "3.1.3", id]) as [string, string, string, string]);
        const verdict = verdictOf(queue(root, await advisoryRows(entries)), id);
        expect(verdict.reason).toContain(`No first-party production file imports ${order.join(", ")}; it is present transitively.`);
        expect(verdict.reason).not.toContain("declared directly");
      }
    });

    it("keeps main's wording for a yarn lockfile over the size bound, and proves the same lockfile under it", async () => {
      const entry = v1Entry("ws@7.4.5", "7.4.5");
      const small = yarnV1(entry);
      const big = yarnV1(entry, `# ${"x".repeat(8 * 1024 * 1024)}`);
      for (const [text, direct] of [[small, true], [big, false]] as const) {
        const root = target(DIRECT_LOCK, { ...NO_IMPORTS, "package.json": JSON.stringify({ dependencies: { ws: "7.4.5" } }), "yarn.lock": text });
        const verdict = verdictOf(queue(root, await advisoryRows([["ws", "7.4.5", id, "yarn.lock"]])), id);
        expect(verdict.reason.includes("declared directly")).toBe(direct);
        expect(verdict.reason.includes("present transitively")).toBe(!direct);
      }
    });

    it("reads the committed minimist shapes: a yarn classic mirror and a yarn berry lockfile are declared directly", async () => {
      const fixtures = join(__dirname, "../../targets/calibration/fixtures");
      for (const name of ["b30-lock-mirror-yarn", "b30-lock-yarn-berry"]) {
        const row = await advisoryRows([["minimist", "1.2.5", "GHSA-xvch-5gv4-984h", `${name}/yarn.lock`]]);
        const groups = buildDependencyReviewQueue(row, [], (path) => { try { return readFileSync(join(fixtures, path), "utf8"); } catch { return undefined; } });
        const reason = group(groups, "GHSA-xvch-5gv4-984h").scopes.production.reason;
        expect(reason, name).toContain(`minimist is declared directly`);
        expect(reason, name).not.toContain("present transitively");
      }
    });
  });
});
