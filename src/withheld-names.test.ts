// GitLab #3515, #3532: a client's own file or folder name that reads as a credential is not printed in client text:
// the whole path is withheld when any of it does, and two withheld paths still count as two.
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, describe, expect, it, vi } from "vitest";
import { readRepoLayout, runMultiProjectDynamicValidation, splitLayoutByProject } from "./dynamic-validate.js";
import { clientSurfaceFindings, clientSurfaceRunFindings, surveyClientSurface } from "./pentest/client-surface.js";
import { buildHealthScorecard } from "./health-scorecard.js";
import { detectCustomAuth } from "./pentest/custom-auth.js";
import { discoverRoutes } from "./pentest/discovery.js";
import { artifactMask, checkedTargetName, operatorFileName } from "./pentest/target-links.js";
import { CREDENTIAL_SHAPED_NAME, listedName, withheldName } from "./withheld-names.js";

const VALUE = "Zq9fakeValue1234";
const SECRET = ["password", VALUE].join("=");
const OTHER = `${SECRET}9`;

const roots: string[] = [];
const folder = (): string => { const d = realpathSync(mkdtempSync(join(tmpdir(), "harvey-withheld-"))); roots.push(d); return d; };
afterAll(() => { for (const d of roots) rmSync(d, { recursive: true, force: true }); });
const put = (path: string, text: string): void => { mkdirSync(join(path, ".."), { recursive: true }); writeFileSync(path, text); };

describe("withheldName", () => {
  it("leaves ordinary migration, schema, route and source names as written", () => {
    const names = [
      "supabase/migrations/20240101000000_create_users.sql", "supabase/migrations/0002_add_password_reset_tokens.sql",
      "supabase/migrations/0003_api_keys.sql", "prisma/schema.prisma", "db/schema.sql", "app/api/auth/reset-password/route.ts",
      "app/api/token/route.ts", "app/api/secrets/[id]/route.ts", "pages/api/oauth/callback.ts", "app/api/coupon/redeem/route.ts",
      "src/lib/session-token.ts", "apps/web/.env.example", "tsconfig.base.json", "src/(marketing)/@modal/page.tsx", "../shared/lib",
    ];
    for (const name of names) expect(withheldName(name)).toBe(name);
  });

  it("withholds the whole path when any part of it reads as a credential", () => {
    for (const path of [`src/${SECRET}/a.ts`, `${SECRET}.sql`, `supabase/migrations/${SECRET}.sql`]) expect(withheldName(path)).toBe(CREDENTIAL_SHAPED_NAME);
    expect(withheldName(`src/${SECRET}/`)).toBe(`${CREDENTIAL_SHAPED_NAME}/`);
  });

  it("reads each name alone too, for a signed link the rest of the path would hide", () => {
    expect(withheldName(`x?X-Amz-Signature=${VALUE}${VALUE}/a.ts`, { partMasks: artifactMask })).toBe(CREDENTIAL_SHAPED_NAME);
  });
});

// 334-S1-2: a slash splits a credential over two names of the path, so withholding only the one that matches prints the rest.
describe("a credential split by a slash prints no part of itself", () => {
  const HELD = "Hv7qLmPz/9KtWx3Rb";
  const split = [
    ["a value the run holds", HELD, HELD],
    ["a value the run holds, in a folder", `docs/${HELD}`, HELD],
    ["an assignment", `password=Zq9fake/${VALUE}`, `Zq9fake/${VALUE}`],
    ["a bearer header", `Authorization: Bearer Zq9fake/${VALUE}`, `Zq9fake/${VALUE}`],
    ["a basic header", `Authorization: Basic Zq9fake/${VALUE}`, `Zq9fake/${VALUE}`],
    ["a cookie header", `Cookie: sid=Zq9fake/${VALUE}`, `Zq9fake/${VALUE}`],
    ["a signed link", `x?X-Amz-Signature=Zq9fakeZq9fakeZq9fake/${VALUE}`, `Zq9fakeZq9fakeZq9fake/${VALUE}`],
  ] as const;
  afterEach(() => { vi.unstubAllEnvs(); });

  it.each(split)("%s", (_, name, value) => {
    vi.stubEnv("ACME_API_TOKEN", HELD);
    const tree = folder();
    for (const shown of [operatorFileName(tree, join(tree, name)), checkedTargetName(tree, join(tree, name)), checkedTargetName(tree, join(tree, "src", name, "a.ts"))]) {
      expect(shown).toBe(CREDENTIAL_SHAPED_NAME);
      for (const part of value.split("/")) expect(shown).not.toContain(part);
    }
  });

  it("a route file in a private folder, whose reason would quote the folder", () => {
    vi.stubEnv("ACME_API_TOKEN", "_Hv7qLmPz/9KtWx3Rb");
    const tree = folder();
    put(join(tree, "app", "api", "_Hv7qLmPz", "9KtWx3Rb", "route.ts"), "export async function GET() {}\n");
    const notRouted: string[] = [];
    discoverRoutes([join(tree, "app", "api")], [], notRouted, tree);
    expect(notRouted).toEqual([`${CREDENTIAL_SHAPED_NAME} (not a route: a private folder opts itself and its subfolders out of Next.js routing)`]);
  });
});

describe("the M2 walkers name a credential-shaped link without it (GitLab #3515)", () => {
  // Two outside links in `at`, each named like a credential.
  const linked = (at: string): { tree: string; outside: string } => {
    const tree = folder();
    const outside = folder();
    put(join(outside, "route.ts"), "export async function GET() {}\n");
    mkdirSync(join(tree, at), { recursive: true });
    symlinkSync(outside, join(tree, at, SECRET));
    symlinkSync(outside, join(tree, at, OTHER));
    return { tree, outside };
  };

  it("route discovery", () => {
    const { tree } = linked("app/api");
    put(join(tree, "app", "api", `_${SECRET}`, "route.ts"), "export async function GET() {}\n");
    const unreadable: string[] = [];
    const notRouted: string[] = [];
    discoverRoutes([join(tree, "app", "api")], unreadable, notRouted, tree);
    expect([...unreadable, ...notRouted].join("\n")).not.toContain(VALUE);
    expect(unreadable.filter((name) => name.startsWith(`${CREDENTIAL_SHAPED_NAME}/ (`))).toHaveLength(2);
    expect(notRouted).toHaveLength(1);
  });

  it("the client-surface survey, its row and its app label", () => {
    const { tree } = linked(`apps/${SECRET}`);
    const report = surveyClientSurface({ name: `apps/${SECRET}`, path: join(tree, "apps", SECRET), kind: "client", routeRoots: [] }, tree);
    const findings = clientSurfaceFindings(report);
    expect(JSON.stringify([report.outsideLinks, findings])).not.toContain(VALUE);
    expect(report.outsideLinks).toHaveLength(2);
    expect(findings[0]!.location).toBe(CREDENTIAL_SHAPED_NAME);
    expect(clientSurfaceRunFindings([report, report]).map((f) => f.id)).toEqual([...findings.map((f) => f.id), ...findings.map((f) => `${f.id}#2`)]);
  });

  it("custom-auth detection", () => {
    const { tree } = linked("lib");
    const detection = detectCustomAuth(tree);
    expect(JSON.stringify(detection)).not.toContain(VALUE);
    expect(detection.outsideLinks).toEqual([`${CREDENTIAL_SHAPED_NAME}/`, `${CREDENTIAL_SHAPED_NAME}/`]);
    expect(detection.reason).toContain("2 link(s) in the target");
  });
});

describe("the stand-up's findings name a credential-shaped project folder without it (GitLab #3515)", () => {
  it("in the migration, pruned-dependency and per-project rows, with distinct ids", () => {
    const tree = folder();
    for (const project of [SECRET, OTHER]) {
      put(join(tree, project, "supabase", "migrations", "0001.sql"), "create table tenants(id uuid primary key);\n");
      put(join(tree, project, "package.json"), JSON.stringify({ scripts: { start: "next start" } }));
    }
    put(join(tree, "package.json"), JSON.stringify({ scripts: { start: "next start" } }));
    const layout = readRepoLayout(tree);
    expect(splitLayoutByProject(tree, layout).map((p) => p.label)).toEqual([CREDENTIAL_SHAPED_NAME, CREDENTIAL_SHAPED_NAME]);
    let projects = 0;
    const result = runMultiProjectDynamicValidation({
      targetDir: tree,
      layout,
      tree,
      artifactsDir: folder(),
      now: () => "2026-12-25T00:00:00.000Z",
      makeProject: () => {
        const migrates = projects++ === 1;
        return {
          runner: {
            standUpDb: () => (migrates ? { ok: true, output: "" } : { ok: false, output: "syntax error", migrationApplyFailed: true }),
            runApp: () => ({ ok: true, output: "", prunedDeps: [{ name: "x", spec: "1", reason: "fixture" }] }),
            pentest: () => ({ ok: true, findings: [], output: "" }),
          },
          stop: () => {},
        };
      },
    });
    expect(JSON.stringify([result.findings, result.limitations, result.notes])).not.toContain(VALUE);
    const rows = result.findings.filter((f) => /^M2-(DEPPRUNE|PROVISION)/.test(f.id));
    expect(new Set(result.findings.map((f) => f.id)).size).toBe(result.findings.length);
    expect(rows.map((f) => f.location).sort()).toEqual([`${CREDENTIAL_SHAPED_NAME}: ${CREDENTIAL_SHAPED_NAME}`, `${CREDENTIAL_SHAPED_NAME}: ${CREDENTIAL_SHAPED_NAME}`]);
    expect(rows.filter((f) => f.id.endsWith("#2"))).toHaveLength(1);
  });
});

describe("the free scorecard's note on unread paths (GitLab #3532)", () => {
  it("counts two credential-shaped links, without the value", () => {
    const text = JSON.stringify(buildHealthScorecard({
      m1: { grade: "A", score: 100, gradedCount: 0, indicatorCount: 0, findings: [], coverageRows: [] },
      sources: [], kloc: 0, framework: { kind: "unknown" } as never, nonNextWorkspaces: [], orm: { kind: "none" } as never,
      duplicationGap: "not measured here", handrolledClasses: 0, handrolledTotal: 0, testRunnerDeclared: false, piiGap: "none",
      unfollowedPaths: [SECRET, OTHER],
    }));
    expect(text).not.toContain(VALUE);
    expect(text).toContain(`${listedName(SECRET)}, ${listedName(OTHER)}`);
  });
});
