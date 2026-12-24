// GitLab #3334: a check that reports only under a framework, a project setting or a manifest fact goes silent when
// that changes. The silence is not a fix, so the gate says `unverifiable`.

import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { detectAppRouterFindings } from "../detectors/app-router.js";
import { detectHandrolledFindings } from "../detectors/handrolled.js";
import type { SourceInput } from "../detectors/common.js";
import { detectPerfCodeFindings, nextVersionSettled } from "../detectors/perf-code.js";
import type { Finding } from "../findings.js";
import { detectEnvSchemaFindings } from "../scan/env-schema.js";
import type { TargetFramework } from "../scan/framework-detect.js";
import { MECHANICAL_DETECTORS } from "../scan/mechanical-detector-registry.js";
import { ProducerReplay, rerunDetector } from "./detector-rerun.js";
import { runGate, type GateStatus } from "./gate.js";
import { AST_ENGINES, PRODUCER_GATES, rerunOwner } from "./rerun-engines.js";

const created: string[] = [];
afterEach(() => {
  for (const dir of created.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), "harvey-gated-"));
  created.push(dir);
  return dir;
}

type Files = Record<string, string>;

function tree(files: Files): string {
  const dir = scratch();
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), text);
  }
  return dir;
}

const sources = (files: Files): SourceInput[] => Object.entries(files).map(([path, text]) => ({ path, text }));
const pkg = (dependencies: Record<string, string>, extra: object = {}): string => JSON.stringify({ dependencies, ...extra });
const vite = pkg({ vite: "5.0.0", react: "18.2.0" });
const next = pkg({ next: "14.2.0", react: "18.2.0" });
const supabase = (dependencies: Record<string, string>): string => pkg({ ...dependencies, "@supabase/supabase-js": "2.0.0" });

async function statuses(found: Finding, trees: Files[]): Promise<GateStatus[]> {
  const out: GateStatus[] = [];
  for (const files of trees) out.push((await runGate([found], tree(files))).results[0]!.status);
  return out;
}

const judged = async (found: Finding, files: Files) => (await runGate([found], tree(files))).results[0]!;

const NOT_THIS_FRAMEWORK = "the detected framework is not one this check reports under";
const NOT_THIS_FILE = "this file is not among those this check reads on this run";

interface Case {
  name: string;
  taxonomy: string;
  detect: (files: SourceInput[]) => Finding[];
  /** The tree the finding is raised on. */
  raised: Files;
  /** The same code with only the gate off. */
  gateOff: Files;
  /** The code fixed with the gate unchanged. */
  fixed: Files;
}

const perf = (framework: TargetFramework) => (files: SourceInput[]) => detectPerfCodeFindings(files, framework);
const app = (framework: TargetFramework) => (files: SourceInput[]) => detectAppRouterFindings(files, framework, [], "supabase");

/** `code` under one manifest, the same code under another, and `repaired` code under the first. */
function moved(name: string, taxonomy: string, detect: Case["detect"], from: string, to: string, code: Files, repaired: Files): Case {
  return { name, taxonomy, detect, raised: { "package.json": from, ...code }, gateOff: { "package.json": to, ...code }, fixed: { "package.json": from, ...code, ...repaired } };
}

const nothing = "export default function P() { return null }\n";
const fetching = 'import { useEffect, useState } from "react";\nexport function C() { const [d, set] = useState(); useEffect(() => { fetch("/api/x").then((r) => r.json()).then(set); }, []); return <div>{d}</div> }\n';
const image = 'export const C = () => <img src="/a.png" />;\n';
const sized = 'export const C = () => <img src="/a.png" width={1} height={1} />;\nexport const n = 1;\n';
const loop = "export async function load(ids: string[], db: any) { const out = []; for (const id of ids) { out.push(await db.get(id)); } return out; }\n";
const action = (body: string) => `"use server";\nimport { createClient } from "./db";\nexport async function save(data: FormData) { const s = createClient(); ${body} }\n`;
const insert = 'await s.from("n").insert({ t: data.get("t") });';
const leaking = '"use server";\nexport async function getUser(id: string) { const user = await db.user.findUnique({ where: { id } }); return user; }\n';
const barrel = 'import { Camera } from "lucide-react";\nexport default function P() { return <Camera /> }\n';
const clientPage = '"use client";\nimport { k } from "../lib/secret";\nexport default function P() { return <p>{k}</p> }\n';
const secret = "export const k = process.env.SECRET_KEY;\n";

const cases: Case[] = [
  moved("eager glob, Vite to Next", "M7 — Eager import.meta.glob", perf("vite"), vite, next,
    { "src/a.ts": 'export const m = import.meta.glob("./x/*.ts", { eager: true });\n' }, { "src/a.ts": 'export const m = import.meta.glob("./x/*.ts");\n' }),
  moved("route splitting, Vite to Next", "M7 — Route not code-split", perf("vite"), vite, next,
    { "src/App.tsx": 'import { Route, Routes } from "react-router-dom";\nimport Home from "./Home";\nexport default function App() { return <Routes><Route path="/" element={<Home />} /></Routes> }\n' },
    { "src/App.tsx": nothing }),
  moved("heavy import, Vite to Next", "M7 — Heavy import in client bundle", perf("vite"), vite, next,
    { "src/c.tsx": 'import * as THREE from "three";\nexport const C = () => <div>{THREE.REVISION}</div>;\n' }, { "src/c.tsx": 'export const C = () => import("three");\n' }),
  moved("fetch in an effect, Vite to Next", "M7 — Client fetch in useEffect", perf("vite"), vite, next, { "src/c.tsx": fetching }, { "src/c.tsx": nothing }),
  moved("raw img, Vite to Next", "M7 — Raw <img> without dimensions or lazy-loading", perf("vite"), vite, next, { "src/c.tsx": image }, { "src/c.tsx": nothing }),
  moved("raw img, Next to Vite", "M7 — Raw <img> instead of next/image", perf("next"), next, vite, { "src/c.tsx": image }, { "src/c.tsx": nothing }),
  moved("await in a loop, the file named by a new script", "M7 — Await in loop (N+1)", perf("next"), next,
    pkg({ next: "14.2.0" }, { scripts: { backfill: "tsx app/data.ts" } }), { "app/data.ts": loop }, { "app/data.ts": "export const load = 1;\n" }),
  moved("barrel import, next no longer declared", "M7 — Unoptimized barrel import", perf("next"), pkg({ next: "13.4.0" }), pkg({ vite: "5.0.0" }),
    { "app/page.tsx": barrel }, { "app/page.tsx": nothing }),
  moved("barrel import, a package.json that does not parse", "M7 — Unoptimized barrel import", perf("next"), pkg({ next: "13.4.0" }), '{"dependencies":{"next":"13.4.0",}}',
    { "app/page.tsx": barrel }, { "app/page.tsx": nothing }),
  moved("root error boundary, Vite to Next", "M9 — SPA missing root error boundary", app("vite"), vite, next,
    { "src/main.tsx": 'import { createRoot } from "react-dom/client";\nimport App from "./App";\ncreateRoot(document.body).render(<App />);\n' }, { "src/main.tsx": nothing }),
  moved("action validation, Next to Remix", "M9 — Server Action missing input validation", app("next"), supabase({ next: "14.2.0" }), supabase({ "@remix-run/react": "2.0.0" }),
    { "app/actions.ts": action(insert) }, { "app/actions.ts": action("return schema.parse(data);") }),
  moved("returned row, Next to Remix", "M9 — Server→client data leak", app("next"), supabase({ next: "14.2.0" }), supabase({ "@remix-run/react": "2.0.0" }),
    { "app/actions.ts": leaking }, { "app/actions.ts": leaking.replace("return user;", "return { id: user.id };") }),
  moved("hand-rolled class merge, the library dropped", "M6 — Indicator: class-string merge", detectHandrolledFindings, pkg({ clsx: "2.0.0" }), pkg({}),
    { "src/c.tsx": 'export const C = ({ a }: { a: boolean }) => <div className={["x", a && "y"].filter(Boolean).join(" ")} />;\n' },
    { "src/c.tsx": 'export const C = () => <div className="x" />;\n' }),
  {
    name: "server-only guard, the app directory gone",
    taxonomy: "M9 — Missing server-only guard",
    detect: app("next"),
    raised: { "package.json": next, "app/page.tsx": clientPage, "lib/secret.ts": secret },
    gateOff: { "package.json": next, "pages/index.tsx": clientPage, "lib/secret.ts": secret },
    fixed: { "package.json": next, "app/page.tsx": clientPage, "lib/secret.ts": `import "server-only";\n${secret}` },
  },
];

describe("a gated check through rerunDetector to the gate status (#3334)", () => {
  it.each(cases)("$name: withheld with the gate off, closed by a real fix", async ({ taxonomy, detect, raised, gateOff, fixed }) => {
    const found = detect(sources(raised)).find((f) => f.taxonomy === taxonomy)!;
    expect(await statuses(found, [raised, gateOff, fixed])).toEqual(["persistent", "unverifiable", "resolved"]);
  });

  it("keeps a Next fetch open when only the 'use client' line goes, and closes it when the fetch goes", async () => {
    const at = (code: string) => ({ "package.json": next, "src/c.tsx": code });
    const found = perf("next")(sources(at(`"use client";\n${fetching}`))).find((f) => f.taxonomy === "M7 — Client fetch in useEffect")!;
    expect(await statuses(found, [at(fetching), at(nothing)])).toEqual(["unverifiable", "resolved"]);
  });

  it("closes a sized image on Vite", async () => {
    const at = (code: string) => ({ "package.json": vite, "src/c.tsx": code });
    const found = perf("vite")(sources(at(image))).find((f) => f.taxonomy === "M7 — Raw <img> without dimensions or lazy-loading")!;
    expect((await statuses(found, [at(sized)]))[0]).toBe("persistent");
  });

  it.each([
    ["an App Router page", "app/admin/page.tsx", "../../lib/admin", (body: string) => `export default async function Page() {\n${body}\n  return <pre>{JSON.stringify(data)}</pre>;\n}\n`],
    ["a getServerSideProps page", "pages/admin/index.tsx", "../../lib/admin", (body: string) => `export async function getServerSideProps() {\n${body}\n  return { props: { data } };\n}\nexport default function Page({ data }) { return <pre>{JSON.stringify(data)}</pre>; }\n`],
    ["a pages/api handler", "pages/api/admin/x.ts", "../../../lib/admin", (body: string) => `export default async function handler(req, res) {\n${body}\n  res.json(data);\n}\n`],
  ])("withholds a sole-middleware finding on %s once the middleware is no longer a confirmed gate", async (_name, file, lib, shell) => {
    const middleware = `import { NextResponse } from "next/server";
import { getToken } from "next-auth/jwt";
export async function middleware(req) {
  const token = await getToken({ req });
  if (!token) return NextResponse.redirect(new URL("/login", req.url));
  return NextResponse.next();
}
export const config = { matcher: ["/admin/:path*", "/api/admin/:path*"] };
`;
    const client = 'import { createClient } from "@supabase/supabase-js";\nexport const admin = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_ROLE_KEY);\n';
    const page = (guard: string) => `import { admin } from "${lib}";
import { getServerSession } from "next-auth";
${shell(`  ${guard}
  const { data } = await admin.from("admin_metrics").select("metric");`)}`;
    const manifest = (extra: object = {}) => pkg({ next: "^16.2.10", "next-auth": "^4.24.11", "@supabase/supabase-js": "^2.0.0" }, extra);
    const at = (guard: string, json = manifest()) => ({ "package.json": json, "middleware.ts": middleware, "lib/admin.ts": client, [file]: page(guard) });
    const producer = MECHANICAL_DETECTORS.find((p) => p.id === "mw-sole-authz")!;
    const replay = new ProducerReplay(tree(at("")));
    const found = replay.run(producer).findings.find((f) => f.id.startsWith("AUTH-mw-sole-authz-"))!;
    replay.dispose();
    const guarded = 'if (!(await getServerSession())) throw new Error("no");';
    expect(await statuses(found, [at(""), at("", manifest({ overrides: { "next-auth": "file:./stub" } })), at(guarded)])).toEqual(["persistent", "unverifiable", "resolved"]);
  });
});

describe("a barrel import is judged by the package.json that owns the file (#3334)", () => {
  const at = (a: string, code = barrel, root = pkg({})): Files => ({
    "package.json": root,
    "apps/a/package.json": a,
    "apps/b/package.json": pkg({ next: "15.0.0" }),
    "apps/a/app/page.tsx": code,
    "apps/b/app/page.tsx": nothing,
  });
  const raised = () => perf("next")(sources(at(pkg({ next: "13.4.0" })))).find((f) => f.taxonomy === "M7 — Unoptimized barrel import")!;

  it("withholds when that app no longer declares next, while another app still does", async () => {
    expect(await statuses(raised(), [at(pkg({ next: "13.4.0" })), at(vite), at(pkg({ react: "18.2.0" }))])).toEqual(["persistent", "unverifiable", "unverifiable"]);
  });

  it("closes on an upgrade in that app, and on a code fix", async () => {
    expect(await statuses(raised(), [at(pkg({ next: "14.0.0" })), at(pkg({ next: "13.4.0" }), nothing)])).toEqual(["resolved", "resolved"]);
  });

  it("reads the root declaration for an app that declares none of its own", async () => {
    expect(await statuses(raised(), [at(pkg({ react: "18.2.0" }), nothing, next)])).toEqual(["resolved"]);
  });
});

describe("another package's next does not cover an app that dropped its own (#3334)", () => {
  const other = pkg({ next: "15.0.0" });
  it.each<[string, string, Files]>([
    ["an examples folder", "apps/a/", { "examples/demo/package.json": other }],
    ["a sibling app", "apps/a/", { "apps/b/package.json": other }],
    ["a sibling app, the owner having no manifest of its own", "", { "apps/b/package.json": other }],
    ["a folder whose name starts the same", "apps/a/", { "apps/a-docs/package.json": other }],
  ])("withholds beside %s", async (_name, dir, decoy) => {
    const at = (manifest: string): Files => ({ "package.json": pkg({}), [`${dir}package.json`]: manifest, [`${dir || "apps/a/"}app/page.tsx`]: barrel, ...decoy });
    const found = perf("next")(sources(at(pkg({ next: "13.4.0" })))).find((f) => f.taxonomy === "M7 — Unoptimized barrel import")!;
    expect(await statuses(found, [at(pkg({ next: "13.4.0" })), at(vite)])).toEqual(["persistent", "unverifiable"]);
  });
});

describe("a barrel import in a shared package or beside a manifest that does not parse (#3334)", () => {
  const root = pkg({}, { workspaces: ["apps/*", "packages/*"] });
  const uses = (dependencies: Record<string, string>): string => pkg({ ...dependencies, "@x/ui": "workspace:*" });
  const at = (app: string, code = barrel): Files => ({
    "package.json": root,
    "apps/web/package.json": app,
    "apps/web/app/page.tsx": nothing,
    "packages/ui/package.json": pkg({ react: "18.2.0" }, { name: "@x/ui" }),
    "packages/ui/src/icon.tsx": code,
  });
  const subpath = 'import Camera from "lucide-react/dist/esm/icons/camera";\nexport default function P() { return <Camera /> }\n';

  it("closes every real fix in a shared package that declares no next", async () => {
    const app = uses({ next: "13.4.0" });
    const found = perf("next")(sources(at(uses({ next: "13.4.0" })))).find((f) => f.taxonomy === "M7 — Unoptimized barrel import")!;
    expect(await statuses(found, [at(app), at(app, nothing), at(app, subpath), at(uses({ next: "14.2.0" }))])).toEqual(["persistent", "resolved", "resolved", "resolved"]);
  });

  it("withholds while an override may change the installed next, even once the import is gone", async () => {
    const app = uses({ next: "13.4.0" });
    const overridden = (code = barrel): Files => ({ ...at(app, code), "package.json": pkg({}, { workspaces: ["apps/*", "packages/*"], overrides: { next: "15.0.0" } }) });
    const found = perf("next")(sources(at(app))).find((f) => f.taxonomy === "M7 — Unoptimized barrel import")!;
    const row = await judged(found, overridden());
    expect(row.status).toBe("unverifiable");
    expect(row.detail).toContain("the Next version this check depends on could not be settled from the package.json files");
    expect(await statuses(found, [overridden(nothing)])).toEqual(["unverifiable"]);
  });

  it("closes a code fix beside a package.json that does not parse", async () => {
    const found = perf("next")(sources(at(uses({ next: "13.4.0" })))).find((f) => f.taxonomy === "M7 — Unoptimized barrel import")!;
    expect(await statuses(found, [at('{"dependencies":{"next":"13.4.0",}}', nothing)])).toEqual(["resolved"]);
  });
});

describe("a next.config is not a code fix while the version is unsettled (#3334)", () => {
  const names = 'experimental: { optimizePackageImports: ["lucide-react"] }';
  const comment = { "examples/demo/next.config.js": `// ${names}\nmodule.exports = {};\n` };
  const sibling = { "apps/b/next.config.js": `module.exports = { ${names} };\n` };
  const overridden = pkg({}, { overrides: { next: "13.4.0" } });
  const at = (version: string, extra: Files = {}, root = pkg({}), code = barrel): Files => ({
    "package.json": root,
    "apps/a/package.json": pkg({ next: version }),
    "apps/a/app/page.tsx": code,
    "apps/b/package.json": pkg({ next: "15.0.0" }),
    ...extra,
  });
  const raised = () => perf("next")(sources(at("13.4.0"))).find((f) => f.taxonomy === "M7 — Unoptimized barrel import")!;

  it.each<[string, string, string, Files]>([
    ["an overridden version and a config that only mentions it in a comment", "13.4.0", overridden, comment],
    ["an overridden version and a sibling app's config", "13.4.0", overridden, sibling],
    ["a `latest` version and a config that only mentions it in a comment", "latest", pkg({}), comment],
    ["a `latest` version and a sibling app's config", "latest", pkg({}), sibling],
  ])("withholds under %s, with the import unchanged or removed", async (_name, version, root, config) => {
    expect(await statuses(raised(), [at(version, config, root), at(version, config, root, nothing)])).toEqual(["unverifiable", "unverifiable"]);
  });

  it("closes a config fix under a version it can read", async () => {
    const own = { "apps/a/next.config.js": `module.exports = { ${names} };\n` };
    expect(await statuses(raised(), [at("13.4.0", own)])).toEqual(["resolved"]);
  });
});

it("follows a long chain of dependent packages without overflowing the stack (#3334)", () => {
  const chain = (last: Record<string, string>): SourceInput[] =>
    Array.from({ length: 5000 }, (_, i) => ({
      path: `p${i}/package.json`,
      text: JSON.stringify({ name: `p${i}`, dependencies: { ...(i ? { [`p${i - 1}`]: "1" } : {}), ...(i === 4999 ? last : {}) } }),
    }));
  expect(nextVersionSettled(chain({ next: "15.0.0" }), "p0/x.tsx")).toBe(true);
  expect(nextVersionSettled(chain({}), "p0/x.tsx")).toBe(false);
});

describe("a removed import closes where the check ran, whatever else still imports a barrel (#3334)", () => {
  const second = 'import { LineChart } from "recharts";\nexport default function C() { return <LineChart /> }\n';
  const at = (extra: Files, code = barrel): Files => ({ "package.json": pkg({ next: "13.4.0" }), "app/page.tsx": code, "app/chart.tsx": second, ...extra });
  const found = (taxonomyFile: string) => perf("next")(sources(at({}))).find((f) => f.taxonomy === "M7 — Unoptimized barrel import" && f.location.startsWith(taxonomyFile))!;

  it.each<[string, Files]>([
    ["a template package.json that does not parse", { "templates/app/package.json": "{{ name }}" }],
    ["an unrelated project overriding its own next", { "docs/package.json": pkg({ next: "15.0.0" }, { overrides: { next: "15.0.0" } }) }],
    ["a sibling with an unreadable optional next", { "apps/b/package.json": JSON.stringify({ optionalDependencies: { next: "latest" } }) }],
  ])("beside %s", async (_name, unrelated) => {
    const fixed = at(unrelated, nothing);
    expect((await runGate([found("app/page.tsx")], tree(fixed))).results[0]!.status).toBe("resolved");
    expect((await runGate([found("app/page.tsx"), found("app/chart.tsx")], tree(fixed))).results.map((r) => r.status)).toEqual(["resolved", "persistent"]);
    // Called as src/fix/interactive.ts calls it: no delivered report.
    expect(await rerunDetector(found("app/page.tsx"), tree(fixed))).toMatchObject({ fired: false, output: "clean at app/page.tsx" });
    // The config fix (GitLab #3406).
    const configured = at({ ...unrelated, "next.config.js": 'module.exports = { experimental: { optimizePackageImports: ["lucide-react"] } };\n' });
    expect((await runGate([found("app/page.tsx")], tree(configured))).results[0]!.status).toBe("resolved");
  });

  it("withholds a lone re-run beside any other barrel import where the check was silent everywhere", async () => {
    const dropped = { ...at({}, nothing), "package.json": vite };
    expect(await rerunDetector(found("app/page.tsx"), tree(dropped))).toMatchObject({ fired: false, notRun: expect.stringContaining("the Next version this check depends on could not be settled") });
  });
});

// The import leaves the finding's file for a new one. Silence at the old file is not a fix in any of these states.
describe("a barrel import moved to another file does not read as fixed (#3334)", () => {
  const old = pkg({ next: "13.4.0" });
  const single = (manifest: string, root?: string): Files => ({ "package.json": root ?? manifest });
  const two = (manifest: string): Files => ({ "package.json": pkg({}), "apps/a/package.json": manifest, "apps/b/package.json": old, "apps/b/app/page.tsx": nothing });
  const shared = (app: string, listed: boolean): Files => ({
    "package.json": pkg({}, { workspaces: ["apps/*", "packages/*"] }),
    "apps/web/package.json": listed ? pkg({ next: app, "@x/ui": "workspace:*" }) : pkg({ next: app }),
    "apps/web/app/page.tsx": nothing,
    "packages/ui/package.json": pkg({ react: "18.2.0" }, { name: "@x/ui" }),
  });
  const override = { overrides: { next: "13.4.0" } };
  const states: [string, string, Files, Files][] = [
    ["an overridden version", "", single(old), single(pkg({ next: "13.4.0" }, override))],
    ["a `latest` version", "", single(old), single(pkg({ next: "latest" }))],
    ["an override beside an app old enough to be read", "apps/a/", two(old), { ...two(old), "apps/a/package.json": pkg({ next: "13.4.0" }, override) }],
    ["a manifest that does not parse", "", single(old), single('{"dependencies":{"next":"13.4.0",}}')],
    ["a dropped next declaration", "", single(old), single(vite)],
    ["a shared package its app lists", "packages/ui/", shared("13.4.0", true), shared("13.4.0", true)],
    ["a shared package no manifest lists", "packages/ui/", shared("13.4.0", false), shared("13.4.0", false)],
    ["a shared package no manifest lists, its app upgraded", "packages/ui/", shared("13.4.0", false), shared("14.2.0", false)],
  ];
  const moves: [string, string][] = [["a split-out component", "app/Split.tsx"], ["an icons module", "lib/icons.tsx"]];

  it.each(states.flatMap((state) => moves.map((move) => [...state, ...move] as const)))("under %s: to %s", async (_state, dir, raised, after, _move, to) => {
    const page = `${dir}app/page.tsx`;
    const found = perf("next")(sources({ ...raised, [page]: barrel })).find((f) => f.taxonomy === "M7 — Unoptimized barrel import")!;
    expect(await statuses(found, [{ ...after, [page]: nothing, [`${dir}${to}`]: barrel }])).toEqual(["unverifiable"]);
  });
});

// The open gap the registry records for env-schema: no approved sentence is true for it, so it reads as it did before.
describe("the env-schema read on a Vite to Next move (#3334)", () => {
  it("is recorded as an open gap and left ungated", async () => {
    const at = (manifest: string) => ({ "package.json": manifest, "src/env.ts": "export const env = { a: process.env.API_URL };\n", "src/use.ts": "export const u = import.meta.env.VITE_MISSING;\n" });
    const found = detectEnvSchemaFindings(sources(at(vite)), "vite").find((f) => f.taxonomy === "Env var read but not declared in env schema")!;
    expect(await statuses(found, [at(vite), at(next)])).toEqual(["persistent", "resolved"]);
    expect(PRODUCER_GATES["env-schema"]).toContain("GitLab #3389");
  });
});

describe("the reason names the framework only when the framework is why (#3334)", () => {
  const twice = 'export default async function P() {\n  const { data: teams } = await supabase.from("teams").select("id");\n  const { data: projects } = await supabase.from("projects").select("id");\n  return <p>{teams?.length} {projects?.length}</p>;\n}\n';

  it("names the file for a Next page that gains 'use client'", async () => {
    const at = (code: string) => ({ "package.json": next, "app/dashboard/page.tsx": code });
    const found = detectAppRouterFindings(sources(at(twice)), "next").find((f) => f.taxonomy === "M9 — Data-fetching waterfall")!;
    expect((await judged(found, at(twice))).status).toBe("persistent");
    const row = await judged(found, at(`"use client";\n${twice}`));
    expect(row.status).toBe("unverifiable");
    expect(row.detail).toContain(NOT_THIS_FILE);
    expect(row.detail).not.toContain(NOT_THIS_FRAMEWORK);
  });

  it.each([
    ["a Next app in a workspace under a plain root", { "package.json": pkg({ turbo: "2.0.0" }, { workspaces: ["apps/*"] }), "apps/web/package.json": next }, "apps/web/"],
  ])("names the file for %s that gains 'use client'", async (_name, manifests, dir) => {
    const at = (code: string): Files => ({ ...manifests, [`${dir}app/dashboard/page.tsx`]: code });
    const found = detectAppRouterFindings(sources(at(twice)), "next").find((f) => f.taxonomy === "M9 — Data-fetching waterfall")!;
    expect((await judged(found, at(twice))).status).toBe("persistent");
    const row = await judged(found, at(`"use client";\n${twice}`));
    expect(row.detail).toContain(NOT_THIS_FILE);
    expect(row.detail).not.toContain(NOT_THIS_FRAMEWORK);
  });

  it("names the file for a Server Action check after a move to React Router, which the engine reads with an adapter", async () => {
    const code = { "app/actions.ts": action(insert) };
    const found = app("next")(sources(code)).find((f) => f.taxonomy === "M9 — Server Action missing input validation")!;
    const row = await judged(found, { "package.json": supabase({ "react-router": "7.0.0", "@react-router/dev": "7.0.0" }), ...code });
    expect(row.detail).toContain(NOT_THIS_FILE);
    expect(row.detail).not.toContain(NOT_THIS_FRAMEWORK);
  });

  it("names the file for a client check moved from Vite to Next, which reports it on 'use client' files", async () => {
    const found = perf("vite")(sources({ "package.json": vite, "src/c.tsx": fetching })).find((f) => f.taxonomy === "M7 — Client fetch in useEffect")!;
    const row = await judged(found, { "package.json": next, "src/c.tsx": fetching });
    expect(row.detail).toContain(NOT_THIS_FILE);
    expect(row.detail).not.toContain(NOT_THIS_FRAMEWORK);
  });

  it("names the framework for a Vite-only check under Next", async () => {
    const found = perf("vite")(sources({ "package.json": vite, "src/c.tsx": image })).find((f) => f.taxonomy === "M7 — Raw <img> without dimensions or lazy-loading")!;
    expect((await judged(found, { "package.json": next, "src/c.tsx": image })).detail).toContain(NOT_THIS_FRAMEWORK);
  });
});

describe("every engine check carries a gate decision (#3334)", () => {
  it.each(AST_ENGINES.map((engine) => [engine.id, engine] as const))("%s decides each taxonomy that is not a disclosure, and nothing else", (_id, engine) => {
    const decidable = engine.taxonomies.filter((t) => !engine.disclosures.includes(t));
    // Each taxonomy by its own spelling: a pattern key would decide a check that does not exist yet.
    expect(Object.keys(engine.checks).sort()).toEqual([...decidable].sort());
  });
});

// A producer that starts reading a framework or a manifest has to be decided before its silence can close a ticket.
describe("every replayed producer that reads a framework, a manifest or import aliases carries a gate decision (#3334)", () => {
  const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
  const GATE_INPUT = /package\\?\.json|TargetFramework|next\\?\.config|depGatePresent|dependencyTree|resolveImport|collectPathAliases|buildImportGraph|pathAliases|tsconfig|jsconfig/;

  const reading = MECHANICAL_DETECTORS.filter((p) => p.taxonomies.some((t) => rerunOwner({ taxonomy: t.replaceAll("*", "x"), category: "Performance" }).kind === "producer"))
    .filter((p) => GATE_INPUT.test(readFileSync(join(ROOT, p.implementation.file), "utf8").replace(/^\s*(\/\/|\*|\/\*).*$/gm, "")))
    .map((p) => p.id);

  it("decides each one, and names no producer that reads none", () => {
    expect(reading).toContain("handrolled-indicators");
    expect(Object.keys(PRODUCER_GATES).sort()).toEqual([...reading].sort());
  });
});
