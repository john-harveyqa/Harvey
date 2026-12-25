// GitLab #3515, #3532: a client's own file or folder name that reads as a credential is not printed in client text. The
// folder it sits in is kept, and two such names in one folder are numbered, so two files never read as one.
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { readRepoLayout, runMultiProjectDynamicValidation, splitLayoutByProject } from "./dynamic-validate.js";
import { clientSurfaceFindings, surveyClientSurface } from "./pentest/client-surface.js";
import { buildHealthScorecard } from "./health-scorecard.js";
import { detectCustomAuth } from "./pentest/custom-auth.js";
import { discoverRoutes } from "./pentest/discovery.js";
import { CREDENTIAL_SHAPED_NAME, withheldName } from "./withheld-names.js";

const VALUE = "Zq9fakeValue1234";
const SECRET = ["password", VALUE].join("=");
const OTHER = `${SECRET}9`;
const numbered = (n: number, of: number): string => `${CREDENTIAL_SHAPED_NAME.slice(0, -1)}, number ${n} of ${of} such names in its folder, in name order)`;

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
    for (const name of names) expect(withheldName(folder(), name)).toBe(name);
  });

  it("withholds the one part that reads as a credential and keeps the folders around it", () => {
    expect(withheldName(folder(), `src/${SECRET}/a.ts`)).toBe(`src/${CREDENTIAL_SHAPED_NAME}/a.ts`);
    expect(withheldName(folder(), `${SECRET}/`)).toBe(`${CREDENTIAL_SHAPED_NAME}/`);
  });

  it("numbers two such names in one folder, so they stay two names", () => {
    const root = folder();
    put(join(root, "src", `${SECRET}.ts`), "");
    put(join(root, "src", `${OTHER}.ts`), "");
    expect([withheldName(root, `src/${SECRET}.ts`), withheldName(root, `src/${OTHER}.ts`)]).toEqual([`src/${numbered(1, 2)}`, `src/${numbered(2, 2)}`]);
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
    expect(unreadable.filter((name) => name.startsWith("app/api/(a file"))).toHaveLength(2);
    expect(new Set(unreadable).size).toBe(2);
    expect(notRouted).toHaveLength(1);
  });

  it("the client-surface survey, its row and its app label", () => {
    const { tree } = linked(`apps/${SECRET}`);
    const report = surveyClientSurface({ name: `apps/${SECRET}`, path: join(tree, "apps", SECRET), kind: "client", routeRoots: [] }, tree);
    const findings = clientSurfaceFindings(report);
    expect(JSON.stringify([report.outsideLinks, findings])).not.toContain(VALUE);
    expect(report.outsideLinks).toHaveLength(2);
    expect(findings[0]!.location).toBe(`apps/${CREDENTIAL_SHAPED_NAME}`);
  });

  it("custom-auth detection", () => {
    const { tree } = linked("lib");
    const detection = detectCustomAuth(tree);
    expect(JSON.stringify(detection)).not.toContain(VALUE);
    expect(detection.outsideLinks).toEqual([`lib/${numbered(1, 2)}/`, `lib/${numbered(2, 2)}/`]);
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
    expect(splitLayoutByProject(tree, layout).map((p) => p.label)).toEqual([numbered(1, 2), numbered(2, 2)]);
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
    expect(rows.map((f) => f.location).sort()).toEqual([`${numbered(1, 2)}: ${numbered(1, 2)}`, `${numbered(2, 2)}: ${numbered(2, 2)}/package.json`]);
  });
});

describe("the free scorecard's note on unread paths (GitLab #3532)", () => {
  it("names two credential-shaped links apart, without the value", () => {
    const root = folder();
    for (const name of [SECRET, OTHER]) symlinkSync(folder(), join(root, name));
    const text = JSON.stringify(buildHealthScorecard({
      m1: { grade: "A", score: 100, gradedCount: 0, indicatorCount: 0, findings: [], coverageRows: [] },
      sources: [], kloc: 0, framework: { kind: "unknown" } as never, nonNextWorkspaces: [], orm: { kind: "none" } as never,
      duplicationGap: "not measured here", handrolledClasses: 0, handrolledTotal: 0, testRunnerDeclared: false, piiGap: "none",
      unfollowedPaths: [SECRET, OTHER], root,
    }));
    expect(text).not.toContain(VALUE);
    expect(text).toContain(`${numbered(1, 2)}, ${numbered(2, 2)}`);
  });
});
