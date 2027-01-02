// GitLab #3334: a check that reports only under a framework, a project setting or a manifest fact goes silent when
// that changes. The silence is not a fix, so the gate says `unverifiable`.

import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, posix, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { detectAppRouterFindings } from "../detectors/app-router.js";
import { detectHandrolledFindings } from "../detectors/handrolled.js";
import { loadSources, NON_PRODUCT } from "../detectors/load-sources.js";
import type { SourceInput } from "../detectors/common.js";
import { detectPerfCodeFindings, nextVersionSettled } from "../detectors/perf-code.js";
import type { Finding } from "../findings.js";
import { environmentCredentialValues, redactSecrets } from "../secret-redact.js";
import { nonNextWorkspaces, type TargetFramework } from "../scan/framework-detect.js";
import { MECHANICAL_DETECTORS } from "../scan/mechanical-detector-registry.js";
import { ProducerReplay, rerunDetector } from "./detector-rerun.js";
import { runGate, type GateStatus } from "./gate.js";
import { importReader } from "./rerun-imports.js";
import { AST_ENGINES, PRODUCER_GATES, rerunOwner } from "./rerun-engines.js";

vi.mock("../detectors/common.js", async (original) => (await import("../cli/shared-tree-test-support.js")).onSharedTree(await original()));

// Passed through, to count the disk reads one gate makes.
vi.mock("../scan/framework-detect.js", async (original) => {
  const real = await original<typeof import("../scan/framework-detect.js")>();
  return { ...real, nonNextWorkspaces: vi.fn(real.nonNextWorkspaces) };
});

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
    const at = (guard: string, json = manifest()) => ({ "package.json": json, "package-lock.json": locked(manifest()), "middleware.ts": middleware, "lib/admin.ts": client, [file]: page(guard) });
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

const IMPORT_LOST = "an import this check follows does not resolve on this run";
const ENV_UNCOUNTED = "this check does not count import.meta.env reads under the detected framework";

/** The first finding of `taxonomy` the owning engine or producer raises on `files`. */
function raisedOn(files: Files, taxonomy: string): Finding {
  const owner = rerunOwner({ taxonomy, category: "Security" });
  const dir = tree(files);
  let rows: readonly Finding[] = [];
  if (owner.kind === "engine") rows = owner.engine.run(loadSources(dir).filter((f) => !NON_PRODUCT.test(f.path)), dir);
  if (owner.kind === "producer") {
    const replay = new ProducerReplay(dir);
    rows = replay.run(owner.producer).findings;
    replay.dispose();
  }
  return rows.find((f) => f.taxonomy === taxonomy)!;
}

const paths = (map: Record<string, string[]>): string => JSON.stringify({ compilerOptions: { baseUrl: ".", paths: map } });
const noPaths = JSON.stringify({ compilerOptions: {} });
const tilde = paths({ "~/*": ["src/*"] });
const atSrc = paths({ "@/*": ["src/*"] });
const app16 = pkg({ next: "^16.2.10", "next-auth": "^4.24.11", "@supabase/supabase-js": "2.0.0", "@prisma/client": "5.0.0", "@trpc/server": "11.0.0", zod: "3.0.0" });
/** A lockfile recording a registry release for each dependency the manifest declares. */
const locked = (manifest: string): string =>
  JSON.stringify({ lockfileVersion: 3, packages: Object.fromEntries(Object.entries((JSON.parse(manifest) as { dependencies: Record<string, string> }).dependencies).map(([n, range]) => [`node_modules/${n}`, { version: range.replace("^", ""), resolved: `https://registry.npmjs.org/${n}/-/p.tgz` }])) });
const under = (config: string, code: Files, manifest = app16): Files => ({ "package.json": manifest, "package-lock.json": locked(manifest), "tsconfig.json": config, ...code });

interface LostCase {
  name: string;
  taxonomy: string;
  raised: Files;
  /** The same code with one import no longer resolving. */
  lost: Files;
  /** The code fixed, every import resolving. */
  fixed: Files;
}

/** `code` under one tsconfig, the same code under one that drops its alias, and `repair` under the first. */
function aliasGone(name: string, taxonomy: string, code: Files, repair: Files, config = tilde, gone = noPaths, manifest = app16): LostCase {
  return { name, taxonomy, raised: under(config, code, manifest), lost: under(gone, code, manifest), fixed: under(config, { ...code, ...repair }, manifest) };
}

const helper = 'import { fmt } from "~/fmt";\nfunction label(x: string) {\n  return fmt(x);\n}\nexport async function run(x: string) {\n  return label(x);\n}\n';
const fmt = "export function fmt(x: string) {\n  return { x };\n}\n";
const inlined = 'import { fmt } from "~/fmt";\nexport async function run(x: string) {\n  return fmt(x);\n}\n';
const secretPage = '"use client";\nimport { k } from "~/secret";\nexport default function P() { return <p>{k}</p> }\n';
const guardedSecret = `import "server-only";\n${secret}`;
const view = '"use client";\nexport function View(p: any) { return <p>{p.user.name}</p> }\n';
const leakPage = 'import { View } from "~/view";\nexport default async function P() { const user = await db.user.findUnique({ where: { id: 1 } }); return <View user={user} /> }\n';
const projected = leakPage.replace("user={user}", "user={{ name: user.name }}");
const width = "export function readW() { return window.innerWidth; }\n";
const ssr: Files = {
  "app/u/util.tsx": width,
  "app/page.tsx": 'import { readW } from "~/u/util";\nexport default function P() { return <p>{readW()}</p> }\n',
  "app/o/page.tsx": 'import { readW } from "../u/util";\nimport { useEffect } from "react";\nexport default function O() { useEffect(() => { readW(); }, []); return null }\n',
};
const serviceKey = ["eyJhbGciOiJIUzI1NiJ9", Buffer.from(JSON.stringify({ role: "service_role" })).toString("base64url"), "c2ln"].join(".");
const keyed: Files = {
  "src/c.ts": 'import { createClient } from "@supabase/supabase-js";\nimport { KEY } from "~/key";\nexport const admin = createClient(process.env.URL!, KEY);\n',
  "src/key.ts": `export const KEY = "${serviceKey}";\n`,
};
const fetcher = "export async function get(u: string) { return fetch(u); }\n";
const ssrf: Files = { "pages/api/x.ts": 'import { get } from "@/lib/get";\nexport default async function handler(req: any, res: any) { res.json(await get(req.query.url)); }\n', "lib/get.ts": fetcher };
const repo = 'import { createClient } from "@supabase/supabase-js";\nconst admin = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_ROLE_KEY);\nexport async function listOrders(tenantId) { return admin.from("orders").select("*").eq("tenant_id", tenantId); }\n';
const orders: Files = {
  "pages/api/o.js": 'import { listOrders } from "@/lib/repo";\nimport { getServerSession } from "next-auth";\nexport default async function handler(req, res) { const session = await getServerSession(req, res); if (!session) return res.status(401).end(); res.json(await listOrders(req.body.tenantId)); }\n',
  "lib/repo.js": repo,
};
const adminRoute = 'import { createClient } from "@supabase/supabase-js";\nimport { authz } from "~/auth/stub";\nconst admin = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);\nexport async function GET(request: Request) { await authz.requireAdmin(request); const { data } = await admin.from("users").select("*"); return Response.json(data); }\n';
const sessionRoute = adminRoute.replace('import { authz } from "~/auth/stub";', 'import { getServerSession } from "next-auth";')
  .replace("await authz.requireAdmin(request);", "if (!(await getServerSession())) return new Response(null, { status: 401 });");
const middleware = `import { NextResponse } from "next/server";
import { getToken } from "next-auth/jwt";
export async function middleware(req) {
  const token = await getToken({ req });
  if (!token) return NextResponse.redirect(new URL("/login", req.url));
  return NextResponse.next();
}
export const config = { matcher: ["/admin/:path*"] };
`;
const metricsPage = (guard: string): string => `import { getMetrics } from "~/lib/admin";\nimport { getServerSession } from "next-auth";\nexport default async function Page() {\n  ${guard}\n  return <pre>{JSON.stringify(await getMetrics())}</pre>;\n}\n`;
const metrics: Files = {
  "middleware.ts": middleware,
  "src/lib/admin.ts": 'import { createClient } from "@supabase/supabase-js";\nconst admin = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_ROLE_KEY);\nexport async function getMetrics() { const { data } = await admin.from("admin_metrics").select("metric"); return data; }\n',
  "app/admin/page.tsx": metricsPage(""),
};
const workspace = (member: string, code: string): Files => ({
  // The consumer keeps its old registry-style entry across the rename, as a stale manifest does.
  "package.json": pkg({ "@a/u": "^1.0.0" }, { workspaces: ["packages/*"] }),
  "packages/u/package.json": pkg({}, { name: member }),
  "packages/u/index.ts": fmt,
  "src/a.ts": code,
});
const HELPER = "M5 — Single-use helper";
const SERVER_ONLY = "M9 — Missing server-only guard";
const LEAK = "M9 — Server→client data leak";

const lostCases: LostCase[] = [
  aliasGone("single-use helper", HELPER, { "src/a.ts": helper, "src/fmt.ts": fmt }, { "src/a.ts": inlined }),
  { name: "single-use helper, its workspace package renamed", taxonomy: HELPER, raised: workspace("@a/u", helper.replace("~/fmt", "@a/u")), lost: workspace("@a/util", helper.replace("~/fmt", "@a/u")), fixed: workspace("@a/u", "export const run = 1;\n") },
  aliasGone("single-use helper, a wildcard alias turned into an exact key", HELPER, { "src/a.ts": helper, "src/fmt.ts": fmt }, { "src/a.ts": inlined }, tilde, paths({ "~/fmt": ["src/fmt"] })),
  {
    name: "single-use helper, its relative import left pointing where the file was",
    taxonomy: HELPER,
    raised: under(tilde, { "src/a.ts": helper.replace("~/fmt", "./fmt"), "src/fmt.ts": fmt }),
    lost: under(tilde, { "src/a.ts": helper.replace("~/fmt", "./fmt"), "src/lib/fmt.ts": fmt }),
    fixed: under(tilde, { "src/a.ts": inlined.replace("~/fmt", "./fmt"), "src/fmt.ts": fmt }),
  },
  aliasGone("server-only guard", SERVER_ONLY, { "app/page.tsx": secretPage, "src/secret.ts": secret }, { "src/secret.ts": guardedSecret }),
  aliasGone("leak into a Client Component", LEAK, { "app/page.tsx": leakPage, "src/view.tsx": view }, { "app/page.tsx": projected }),
  aliasGone("SSR helper", "M9 — SSR-only API misuse", ssr, { "app/u/util.tsx": "export function readW() { return 1; }\n" }, paths({ "~/*": ["app/*"] })),
  aliasGone("service-role literal", "Supabase service_role key hardcoded as a JWT literal (service-role-literal)", keyed, { "src/key.ts": "export const KEY = process.env.SERVICE_ROLE!;\n" }),
  aliasGone("SSRF wrapper", "M1 — SSRF via an uncurated cross-file fetch wrapper", ssrf, { "lib/get.ts": "export async function get(u: string) { if (!allowed(u)) throw new Error(); return fetch(u); }\n" }, noPaths, atSrc),
  {
    name: "BOLA across a module, the repository moved behind a tsconfig path",
    taxonomy: "Object-level authorization gap across a module boundary",
    raised: under(noPaths, orders),
    lost: under(atSrc, { "pages/api/o.js": orders["pages/api/o.js"]!, "src/lib/repo.js": repo, "lib/repo.js": "export const gone = 1;\n" }),
    fixed: under(noPaths, { ...orders, "lib/repo.js": "export async function listOrders() { return []; }\n" }),
  },
  aliasGone("leftover-auth guard judged by its name", "Unauthenticated debug/admin route", { "app/api/admin/users/route.ts": adminRoute, "src/noop/stub.ts": "export const authz = { requireAdmin(_r: Request) {} };\n" }, { "app/api/admin/users/route.ts": sessionRoute }, paths({ "~/auth/*": ["src/noop/*"] })),
  aliasGone("sole middleware", "Middleware is the sole authorization layer for a privileged route", metrics, { "app/admin/page.tsx": metricsPage('if (!(await getServerSession())) throw new Error("no");') }),
];

describe("a check that follows an import is withheld when the import stops resolving (#3389)", () => {
  it.each(lostCases)("$name: withheld once the import is lost, closed by a real fix", async ({ taxonomy, raised, lost, fixed }) => {
    const found = raisedOn(raised, taxonomy);
    expect(await statuses(found, [raised, lost, fixed])).toEqual(["persistent", "unverifiable", "resolved"]);
    expect((await judged(found, lost)).detail).toContain(IMPORT_LOST);
    // Called as src/fix/interactive.ts and src/fix/acceptance.ts call it: no delivered report.
    expect(await rerunDetector(found, tree(lost))).toMatchObject({ fired: false, notRun: expect.stringContaining(IMPORT_LOST) });
    expect((await rerunDetector(found, tree(fixed))).notRun).toBeUndefined();
  });

  const stray = { "app/stray.tsx": 'import { gone } from "~/gone/away";\nexport const s = gone;\n' };
  it.each<[string, string, Files, Files]>([
    ["a helper inlined", HELPER, { "src/a.ts": helper, "src/fmt.ts": fmt }, { "src/a.ts": `import { gone } from "~/gone";\n${inlined}`, "src/fmt.ts": fmt }],
    ["a server-only guard added", SERVER_ONLY, { "app/page.tsx": secretPage, "src/secret.ts": secret }, { "app/page.tsx": secretPage, "src/secret.ts": guardedSecret, ...stray }],
    ["a row projected", LEAK, { "app/page.tsx": leakPage, "src/view.tsx": view }, { "app/page.tsx": `import { gone } from "~/gone";\n${projected}`, "src/view.tsx": view }],
  ])("closes %s beside an unrelated import that does not resolve", async (_name, taxonomy, before, after) => {
    const found = raisedOn(under(tilde, before), taxonomy);
    expect(await statuses(found, [under(tilde, after)])).toEqual(["resolved"]);
  });

  it.each(['import "server-only";', 'import s from "./page.module.css";', 'import "~/styles/globals.css";', 'import type { T } from "~/types";', 'import fs from "node:fs";', 'import m from "virtual:meta";'])(
    "does not count %s as a lost import",
    async (line) => {
      const code = (body: string): Files => under(tilde, { "src/a.ts": `${line}\n${body}`, "src/page.module.css": "a{}\n", "src/fmt.ts": fmt });
      const found = raisedOn(under(tilde, { "src/a.ts": helper, "src/fmt.ts": fmt }), HELPER);
      // The helper keeps one call site and now does its own work, so only the imports could withhold it.
      expect(await statuses(found, [code("function label(x: string) {\n  return fetch(x);\n}\nexport async function run(x: string) {\n  return label(x);\n}\n")])).toEqual(["resolved"]);
    },
  );

  // These follow imports only to find what clears a finding, so a lost import leaves it reported.
  it.each<[string, string, Files]>([
    ["input validation", "M9 — Server Action missing input validation", { "app/actions.ts": '"use server";\nimport { check } from "~/check";\nexport async function save(data: FormData) { check(data); await db.note.create({ data: { t: data.get("t") } }); }\n', "src/check.ts": "export function check(x: any) { return x; }\n" }],
    ["a data-fetching waterfall", "M9 — Data-fetching waterfall", { "app/p/page.tsx": 'import { need } from "~/need";\nexport default async function P() {\n  const { data: first } = await supabase.from("teams").select("id");\n  need(first);\n  const { data: other } = await supabase.from("projects").select("id");\n  return <p>{first?.length} {other?.length}</p>;\n}\n', "src/need.ts": "export function need(x: any) { return x; }\n" }],
    ["a Prisma tenant scope", "Object-level authorization gap: Prisma query filtered by primary key with no tenant scope", { "src/router.ts": 'import { publicProcedure } from "~/trpc";\nimport { db } from "~/db";\nimport { z } from "zod";\nexport const r = { get: publicProcedure.input(z.object({ id: z.string() })).query(async ({ input }) => db.order.findUnique({ where: { id: input.id } })) };\n', "src/db.ts": 'import { PrismaClient } from "@prisma/client";\nexport const db = new PrismaClient();\n', "src/trpc.ts": 'import { initTRPC } from "@trpc/server";\nconst t = initTRPC.create();\nexport const publicProcedure = t.procedure;\n' }],
  ])("%s still reports with its import lost", async (_name, taxonomy, code) => {
    const found = raisedOn(under(tilde, code), taxonomy);
    expect(await statuses(found, [under(noPaths, code)])).toEqual(["persistent"]);
  });
});

const IMPORT_UNREAD = "an import this check follows points to a file this check does not read";
const KEYED = "Supabase service_role key hardcoded as a JWT literal (service-role-literal)";
const cleanKey = "export const KEY = process.env.SERVICE_ROLE!;\n";

describe("the lost-import filter withholds on doubt (#3389)", () => {
  /** src/a.ts importing `specifier` beside a helper the check reports while it can follow the import. */
  const usingHelper = (specifier: string, extra: Files = {}): Files => ({ "src/a.ts": helper.replace('"~/fmt"', JSON.stringify(specifier)), "src/fmt.ts": fmt, ...extra });
  const baseline = (): Finding => raisedOn(under(tilde, usingHelper("~/fmt")), HELPER);

  const secretKey = ["sk", "live", "x".repeat(24)].join("_");
  const hostile: [string, string][] = [
    ["a name too long for the file system", `./${"a".repeat(300)}`],
    ["a NUL", "./a\u0000b"],
    ["markup and a credential-shaped string", `./<img src=x onerror=alert(1) data-k=${secretKey} data-n=${"a".repeat(300)}>`],
  ];
  it.each(hostile)("an import holding %s withholds with a fixed reason, in an engine check and a producer check", async (_name, specifier) => {
    const line = `import { z } from ${JSON.stringify(specifier)};\n`;
    const engine = under(tilde, { "app/page.tsx": `${line}${leakPage}`, "src/view.tsx": view });
    const leak = await judged(raisedOn(under(tilde, { "app/page.tsx": leakPage, "src/view.tsx": view }), LEAK), { ...engine, "app/page.tsx": `${line}${projected.replace("user={{ name: user.name }}", "user={user}").replace('"~/view"', '"~/gone/view"')}` });
    const literal = await judged(raisedOn(under(tilde, keyed), KEYED), under(tilde, { ...keyed, "src/key.ts": cleanKey, "src/c.ts": `${line}${keyed["src/c.ts"]}` }));
    for (const row of [leak, literal]) {
      expect(row.status).toBe("unverifiable");
      expect(row.detail).toContain(IMPORT_LOST);
      expect(row.detail).not.toContain("<img");
      expect(row.detail).not.toContain(secretKey);
      expect(row.detail).not.toContain("aaaaaaaa");
    }
  });

  it("redacts, strips and caps an error's message when a re-run throws, for a producer and for an engine", async () => {
    const thrown = new Error(`parser exploded <img> password=${secretKey} ${"z".repeat(400)}`);
    const replay = { run: () => { throw thrown; }, dispose: () => {} } as unknown as ProducerReplay;
    const producer = await rerunDetector(raisedOn(under(tilde, keyed), KEYED), tree({}), undefined, { replay });
    const engine = await rerunDetector(baseline(), tree({}), [{ path: "src/a.ts", get text(): string { throw thrown; } }]);
    for (const run of [producer, engine]) {
      expect(run.notRun).toContain("could not be re-run over the checkout: parser exploded");
      expect(run.notRun).not.toContain("<img");
      expect(run.notRun).not.toContain(secretKey);
      expect(run.notRun).not.toContain("z".repeat(200));
    }
  });

  it("reads an error's message through redactTerminalText (GitLab #3614)", async () => {
    const body = "Zk4nBy6cQx7vLm2pRt9wAbCd";
    const planted = ["glpat", body].join("-");
    for (const message of [`parser exploded word\u001b[31m${planted} there`, `parser exploded ${planted.slice(0, 12)}\u0007${planted.slice(12)} there`]) {
      const run = await rerunDetector(baseline(), tree({}), [{ path: "src/a.ts", get text(): string { throw new Error(message); } }]);
      expect(run.notRun).toContain("could not be re-run over the checkout: parser exploded");
      for (const part of [body.slice(0, 6), body.slice(6)]) expect(run.notRun).not.toContain(part);
    }
  });

  it("cuts a message that holds controls at the character it was always cut at (GitLab #3614)", async () => {
    const message = `parser exploded word\u001b[31m${["glpat", "Zk4nBy6cQx7vLm2pRt9wAbCd"].join("-")} ${"\u0007".repeat(60)}${"x".repeat(100)} the late words`;
    const run = await rerunDetector(baseline(), tree({}), [{ path: "src/a.ts", get text(): string { throw new Error(message); } }]);
    expect(run.notRun).toContain("xxx");
    expect(run.notRun).not.toContain("late");
  });

  it("gives the fix handoff a reason its own redaction reads as the error wrote it (GitLab #3614)", async () => {
    // src/fix/interactive.ts redacts the reason again before it is written to the handoff.
    const handoff = (reason: string | undefined): string => redactSecrets(reason ?? "", environmentCredentialValues(process.env));
    for (const control of ["\u001b[31m", "\u0007"]) {
      const run = await rerunDetector(baseline(), tree({}), [{ path: "src/a.ts", get text(): string { throw new Error(`parser exploded password${control} password: "Dk4n By6c\nQx7v Lm2p" done`); } }]);
      const shown = handoff(run.notRun);
      expect(shown).toContain("could not be re-run over the checkout: parser exploded");
      expect(shown).toContain(" done");
      for (const part of ["Dk4n", "By6c", "Qx7v", "Lm2p"]) expect(shown).not.toContain(part);
    }
  });

  it("passes the held values to redactTerminalText (GitLab #3614)", async () => {
    const held = "Mn7plainHeldValue42";
    vi.stubEnv("FIXTURE_API_TOKEN", held);
    try {
      for (const message of [`parser exploded ${held} there`, `parser exploded ${held.slice(0, 9)}\u0007${held.slice(9)} there`]) {
        const run = await rerunDetector(baseline(), tree({}), [{ path: "src/a.ts", get text(): string { throw new Error(message); } }]);
        expect(run.notRun).toContain("could not be re-run over the checkout: parser exploded");
        for (const part of [held.slice(0, 9), held.slice(9)]) expect(run.notRun).not.toContain(part);
      }
    } finally {
      vi.unstubAllEnvs();
    }
  });

  it("does not let a folder link out of the checkout answer an import", async () => {
    const found = raisedOn(under(tilde, keyed), KEYED);
    for (const outside of [{ "there.ts": "export const x = 1;\n" }, {}]) {
      const root = tree({ ...Object.fromEntries(Object.entries(under(tilde, { ...keyed, "src/key.ts": cleanKey, "src/c.ts": `import { x } from "./linked/there.ts";\n${keyed["src/c.ts"]}` })).map(([k, v]) => [`repo/${k}`, v])), "outside/keep.ts": "", ...Object.fromEntries(Object.entries(outside).map(([k, v]) => [`outside/${k}`, v])) });
      symlinkSync(join(root, "outside"), join(root, "repo/src/linked"));
      const row = (await runGate([found], join(root, "repo"))).results[0]!;
      expect(row.status).toBe("unverifiable");
      expect(row.detail).toContain(IMPORT_LOST);
    }
  });

  const member = { "packages/u/package.json": pkg({}, { name: "helpers" }) };
  const stale = (dependency: string, extra: Files = {}): Files => under(tilde, usingHelper(dependency, extra), pkg({ [dependency]: "1.0.0" }));
  const unlocked = (files: Files): Files => Object.fromEntries(Object.entries(files).filter(([path]) => path !== "package-lock.json"));
  /** src/a.ts with the helper doing its own work, so only an import could keep the finding open. */
  const reworked = (specifier: string): string => `import { fmt } from ${JSON.stringify(specifier)};\nfunction label(x: string) {\n  return fetch(x);\n}\nexport async function run(x: string) {\n  return label(x);\n}\n`;

  it.each<[string, Files]>([
    ["an unscoped workspace package renamed", unlocked(stale("utils", member))],
    ["a whole workspace scope renamed", unlocked(stale("@old/utils", { "packages/u/package.json": pkg({}, { name: "@new/utils" }) }))],
    ["a lockfile that records the name only as a workspace link", { ...stale("utils", member), "package-lock.json": JSON.stringify({ packages: { "node_modules/utils": { link: true, resolved: "packages/u" }, "packages/u": { name: "utils", version: "1.0.0" } } }) }],
    ["a pnpm lockfile that links the name", { ...unlocked(stale("utils", member)), "pnpm-lock.yaml": "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      utils:\n        specifier: 1.0.0\n        version: link:packages/u\npackages:\n  utils@1.0.0:\n    resolution: {integrity: sha512-a}\n" }],
    ["a bun.lock that records the name as a workspace member", { ...unlocked(stale("utils", member)), "bun.lock": '{\n  "packages": {\n    "utils": ["utils@workspace:packages/u"],\n  }\n}\n' }],
    ["a Berry yarn.lock that records the name as a workspace member", { ...unlocked(stale("utils", member)), "yarn.lock": '__metadata:\n  version: 8\n\n"utils@workspace:packages/u":\n  version: 0.0.0-use.local\n  resolution: "utils@workspace:packages/u"\n' }],
    ["a classic yarn.lock that records the name from a folder", { ...unlocked(stale("utils", member)), "yarn.lock": 'utils@1.0.0:\n  version "1.0.0"\n  resolved "file:packages/u"\n' }],
  ])("%s is lost", async (_name, files) => {
    expect(await statuses(baseline(), [files])).toEqual(["unverifiable"]);
  });

  it.each<[string, string, string]>([
    ["package-lock.json with a URL", "package-lock.json", JSON.stringify({ packages: { "node_modules/utils": { resolved: "https://registry.npmjs.org/utils/-/utils-1.0.0.tgz" } } })],
    ["package-lock.json with a version and no URL", "package-lock.json", JSON.stringify({ packages: { "node_modules/utils": { version: "1.0.0" } } })],
    ["a version 1 npm lock", "package-lock.json", JSON.stringify({ dependencies: { utils: { version: "1.0.0" } } })],
    ["an npm alias entry", "package-lock.json", JSON.stringify({ packages: { "node_modules/utils": { name: "other", version: "2.0.0" } } })],
    ["an npm git entry", "package-lock.json", JSON.stringify({ packages: { "node_modules/utils": { resolved: "git+ssh://git@github.com/o/utils.git#abc" } } })],
    ["npm-shrinkwrap.json", "npm-shrinkwrap.json", JSON.stringify({ packages: { "node_modules/utils": { version: "1.0.0" } } })],
    ["a pnpm package key", "pnpm-lock.yaml", "lockfileVersion: '9.0'\npackages:\n  utils@1.0.0:\n    resolution: {integrity: sha512-a}\n"],
    ["a pnpm package key brought in by a merge key (GitLab#3986)", "pnpm-lock.yaml", "lockfileVersion: '9.0'\npackages:\n  <<:\n    utils@1.0.0:\n      resolution: {integrity: sha512-a}\n"],
    ["a pnpm version 5 package key", "pnpm-lock.yaml", "lockfileVersion: 5.4\npackages:\n  /utils/1.0.0:\n    resolution: {integrity: sha512-a}\n"],
    ["a pnpm alias", "pnpm-lock.yaml", "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      utils:\n        specifier: npm:other@^1\n        version: other@1.0.0\n"],
    ["a pnpm git dependency", "pnpm-lock.yaml", "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      utils:\n        specifier: github:o/utils\n        version: https://codeload.github.com/o/utils/tar.gz/abc\n"],
    ["a classic yarn.lock", "yarn.lock", '# yarn lockfile v1\r\n\r\nutils@^1.0.0, utils@1.x:\r\n  version "1.0.0"\r\n  resolved "https://registry.yarnpkg.com/utils/-/utils-1.0.0.tgz"\r\n'],
    ["a classic yarn alias", "yarn.lock", '"utils@npm:other@^1":\n  version "1.0.0"\n  resolved "https://registry.yarnpkg.com/other/-/other-1.0.0.tgz"\n'],
    ["a Berry yarn.lock", "yarn.lock", '"utils@npm:1.0.0":\n  version: 1.0.0\n  resolution: "utils@npm:1.0.0"\n'],
    ["a Berry alias", "yarn.lock", '"utils@npm:other@^1":\n  version: 1.0.0\n  resolution: "other@npm:1.0.0"\n'],
    ["a Berry git dependency", "yarn.lock", '"utils@https://github.com/o/utils.git":\n  version: 1.0.0\n  resolution: "utils@https://github.com/o/utils.git#commit=abc"\n'],
    ["bun.lock", "bun.lock", '{\n  "packages": {\n    "utils": ["utils@1.0.0", "", {}, "sha512-a"],\n  }\n}\n'],
    ["node_modules", "node_modules/utils/package.json", pkg({}, { name: "utils" })],
  ])("in a workspace, a package recorded by %s is not lost, so a real fix closes", async (_name, path, text) => {
    const fixed = { ...unlocked(stale("utils", member)), "src/a.ts": reworked("utils"), [path]: text };
    expect(await statuses(baseline(), [fixed])).toEqual(["resolved"]);
  });

  it.each<[string, string, string]>([
    ["with no lockfile", "utils", "1.0.0"],
    ["under the project's own scope", "@app/published", "1.0.0"],
    ["declared as *", "utils", "*"],
  ])("in a tree with one package.json, a dependency %s closes a real fix", async (_name, name, version) => {
    const fixed = { "package.json": pkg({ [name]: version }, { name: "@app/web" }), "tsconfig.json": tilde, "src/a.ts": reworked(name), "src/fmt.ts": fmt };
    expect(await statuses(baseline(), [fixed])).toEqual(["resolved"]);
  });

  it("in a tree with one package.json, still counts a folder dependency as lost", async () => {
    expect(await statuses(baseline(), [{ "package.json": pkg({ utils: "file:../u" }), "src/a.ts": reworked("utils"), "src/fmt.ts": fmt }])).toEqual(["unverifiable"]);
  });

  // A lockfile is the audited project's text, so a reader that runs a pattern over it can backtrack without bound.
  it.each<[string, string]>([
    ["one long line", `${"utils@ ".repeat(20_000)}\n`],
    ["blank lines", "\n".repeat(100_000)],
  ])("reads a yarn.lock of %s without running a pattern over it", (_name, text) => {
    const dir = tree({ ...unlocked(stale("utils", member)), "yarn.lock": text });
    const reader = importReader(loadSources(dir), dir);
    const exec = RegExp.prototype.exec;
    let longest = 0;
    RegExp.prototype.exec = function (this: RegExp, input: string) {
      longest = Math.max(longest, input.length);
      return exec.call(this, input);
    };
    try {
      expect([...reader.lost(["src/a.ts"], false).gaps]).toEqual(["absent"]);
    } finally {
      RegExp.prototype.exec = exec;
    }
    expect(longest).toBeLessThan(10_000);
  });

  it.each<[string, string]>([
    ["resolved", '  resolved "https://registry.yarnpkg.com/x/-/x-1.0.0.tgz"'],
    ["resolution", '  resolution: "rec-0@npm:1.0.0"'],
  ])("records a yarn entry's header names once, however many %s lines follow", (_name, record) => {
    const names = Array.from({ length: 50 }, (_, i) => `rec-${i}`);
    const lock = `${[...names, "utils"].map((name) => `${name}@1.0.0`).join(", ")}:\n${`${record}\n`.repeat(100)}`;
    const dir = tree({ ...unlocked(stale("utils", member)), "yarn.lock": lock });
    const reader = importReader(loadSources(dir), dir);
    const add = Set.prototype.add;
    let recorded = 0;
    Set.prototype.add = function (this: Set<unknown>, value: unknown) {
      if (typeof value === "string" && value.startsWith("rec-")) recorded++;
      return add.call(this, value);
    };
    try {
      expect(reader.lost(["src/a.ts"], false).gaps.size).toBe(0);
    } finally {
      Set.prototype.add = add;
    }
    expect(recorded).toBeLessThan(300);
  });

  it("still counts a name as a folder's when a later line of its yarn entry says so", async () => {
    const lock = 'utils@1.0.0:\n  resolved "https://registry.yarnpkg.com/utils/-/utils-1.0.0.tgz"\n  resolved "file:packages/u"\n';
    expect(await statuses(baseline(), [{ ...unlocked(stale("utils", member)), "src/a.ts": reworked("utils"), "yarn.lock": lock }])).toEqual(["unverifiable"]);
  });

  it("parses a lockfile once, however many findings and imports ask", () => {
    const lock = JSON.stringify({ packages: { "node_modules/utils": { version: "1.0.0" }, "node_modules/other": { version: "1.0.0" } } });
    const dir = tree({ ...stale("utils", member), "package.json": pkg({ utils: "1.0.0", other: "1.0.0" }), "package-lock.json": lock, "src/a.ts": 'import { a } from "utils";\nimport { b } from "other";\n' });
    const parse = vi.spyOn(JSON, "parse");
    for (let finding = 0; finding < 3; finding++) expect(importReader(loadSources(dir), dir).lost(["src/a.ts"], false).gaps.size).toBe(0);
    expect(parse.mock.calls.filter(([text]) => text === lock)).toHaveLength(1);
    parse.mockRestore();
  });

  const admin = (specifier: string): Files => ({ "src/c.ts": keyed["src/c.ts"]!.replace('"~/key"', JSON.stringify(specifier)) });
  const apps = (config: string, specifier: string): Files => ({
    "package.json": app16,
    "package-lock.json": locked(app16),
    "apps/a/tsconfig.json": config,
    "apps/b/tsconfig.json": paths({ "~/*": ["src/*"] }),
    "apps/b/src/key.ts": cleanKey,
    "apps/a/src/c.ts": admin(specifier)["src/c.ts"]!,
    "apps/a/src/key.ts": keyed["src/key.ts"]!,
  });
  it.each<[string, Files, Files]>([
    ["another workspace declares the same alias", apps(tilde, "~/key"), apps(noPaths, "~/key")],
    ["the path names a generated folder the tree holds", under(tilde, { ...admin("~/generated/key"), "src/generated/key.ts": keyed["src/key.ts"]! }), under(noPaths, { ...admin("~/generated/key"), "src/generated/key.ts": keyed["src/key.ts"]! })],
    ["a baseUrl import shares a built-in's name", under(paths({}), { ...admin("constants"), "constants.ts": keyed["src/key.ts"]! }), under(noPaths, { ...admin("constants"), "constants.ts": keyed["src/key.ts"]! })],
    ["a baseUrl under src is gone and the name is a built-in's", under(JSON.stringify({ compilerOptions: { baseUrl: "src" } }), { ...admin("constants"), "src/constants.ts": keyed["src/key.ts"]! }), under(noPaths, { ...admin("constants"), "src/constants.ts": keyed["src/key.ts"]! })],
  ])("is lost when %s", async (_name, raised, lost) => {
    expect(await statuses(raisedOn(raised, KEYED), [raised, lost])).toEqual(["persistent", "unverifiable"]);
  });

  it.each([["a generated folder the tree does not hold", "./generated/client"], ["a node: built-in", "node:constants"], ["a built-in no file is named for", "constants"]])("closes a real fix beside an import of %s", async (_name, specifier) => {
    const fixed = under(noPaths, { "src/c.ts": `import x from ${JSON.stringify(specifier)};\n${keyed["src/c.ts"]!.replace('"~/key"', '"./key"')}`, "src/key.ts": cleanKey });
    expect(await statuses(raisedOn(under(tilde, keyed), KEYED), [fixed])).toEqual(["resolved"]);
  });

  it.each<[string, string, Files]>([
    ["with a baseUrl", tilde, {}],
    ["beside lib/crypto.ts", noPaths, { "src/lib/crypto.ts": "export const x = 1;\n" }],
  ])("closes a real fix beside an import of crypto %s", async (_name, config, extra) => {
    const fixed = under(config, { "src/c.ts": `import x from "crypto";\n${keyed["src/c.ts"]!.replace('"~/key"', '"./key"')}`, "src/key.ts": cleanKey, ...extra });
    expect(await statuses(raisedOn(under(tilde, keyed), KEYED), [fixed])).toEqual(["resolved"]);
  });

  it.each(["./icons", "~/icons", "./icons.tsx"])("names a file present but not read, for %s, and still withholds", async (specifier) => {
    const icons = `export const icon = "${"M0 0 ".repeat(400)}";\n`;
    const fixed = under(tilde, { ...keyed, "src/key.ts": cleanKey, "src/icons.tsx": icons, "src/c.ts": `import { icon } from ${JSON.stringify(specifier)};\n${keyed["src/c.ts"]}` });
    const row = await judged(raisedOn(under(tilde, keyed), KEYED), fixed);
    expect(row.status).toBe("unverifiable");
    expect(row.detail).toContain(IMPORT_UNREAD);
    expect(row.detail).not.toContain(IMPORT_LOST);
  });
});

describe("an import.meta.env read off the Vite family is not a fix (#3334)", () => {
  const schema = "export const env = { a: process.env.API_URL };\n";
  const READ = "Env var read but not declared in env schema";
  const at = (manifest: string, use: string): Files => ({ "package.json": manifest, "src/env.ts": schema, "src/use.ts": use });
  const meta = "export const u = import.meta.env.VITE_MISSING;\n";

  it("withholds an undeclared read on a move to Next, and closes it once the read is gone", async () => {
    const found = raisedOn(at(vite, meta), READ);
    expect(await statuses(found, [at(vite, meta), at(next, meta), at(next, "export const u = 1;\n"), at(vite, "export const u = 1;\n")])).toEqual(["persistent", "unverifiable", "resolved", "resolved"]);
    expect((await judged(found, at(next, meta))).detail).toContain(ENV_UNCOUNTED);
    expect(await rerunDetector(found, tree(at(next, meta)))).toMatchObject({ fired: false, notRun: expect.stringContaining(ENV_UNCOUNTED) });
  });

  it("closes a process.env read declared on Next", async () => {
    const found = raisedOn(at(next, "export const u = process.env.MISSING;\n"), READ);
    const declared = { ...at(next, "export const u = process.env.MISSING;\n"), "src/env.ts": "export const env = { a: process.env.API_URL, m: process.env.MISSING };\n" };
    expect(await statuses(found, [declared])).toEqual(["resolved"]);
  });

  it("withholds a declaration never read once the schema's import.meta.env wiring stops counting", async () => {
    const files = (manifest: string, env: string): Files => ({ "package.json": manifest, "src/env.ts": env, "src/u.ts": "export const u = process.env.B;\n" });
    const wired = "export const env = { a: import.meta.env.VITE_A, b: process.env.B };\n";
    const found = raisedOn(files(vite, wired), "Env var declared in env schema but never read");
    expect(await statuses(found, [files(vite, wired), files(next, wired), files(next, "export const env = { b: process.env.B };\n")])).toEqual(["persistent", "unverifiable", "resolved"]);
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

// GitLab #3434: the defect is still there, and its module sits where the check does not read it.
describe("a module moved where the check does not read it is not a fix (#3434)", () => {
  interface Follower {
    check: string;
    taxonomy: string;
    importer: string;
    /** The importer, importing the module by `from`. */
    code: (from: string) => string;
    module: string;
    body: string;
    extra?: Files;
    /** These two resolve from their own input, which holds no tsconfig: only the `@/` fallback or a relative path. */
    ownResolver?: boolean;
  }
  const followers: Follower[] = [
    { check: "service-role literal", taxonomy: KEYED, importer: "src/c.ts", code: (from) => keyed["src/c.ts"]!.replace("~/key", from), module: "src/key.ts", body: keyed["src/key.ts"]! },
    { check: "SSRF wrapper", taxonomy: "M1 — SSRF via an uncurated cross-file fetch wrapper", importer: "pages/api/x.ts", code: (from) => ssrf["pages/api/x.ts"]!.replace("@/lib/get", from), module: "lib/get.ts", body: fetcher, ownResolver: true },
    { check: "BOLA across a module", taxonomy: "Object-level authorization gap across a module boundary", importer: "pages/api/o.js", code: (from) => orders["pages/api/o.js"]!.replace("@/lib/repo", from), module: "lib/repo.js", body: repo, ownResolver: true },
    { check: "sole middleware", taxonomy: "Middleware is the sole authorization layer for a privileged route", importer: "app/admin/page.tsx", code: (from) => metricsPage("").replace("~/lib/admin", from), module: "src/lib/admin.ts", body: metrics["src/lib/admin.ts"]!, extra: { "middleware.ts": middleware } },
    { check: "admin route", taxonomy: "Unauthenticated debug/admin route", importer: "app/api/admin/users/route.ts", code: (from) => adminRoute.replace("~/auth/stub", from), module: "src/noop/stub.ts", body: "export const authz = { requireAdmin(_r: Request) {} };\n" },
    { check: "server-to-client leak", taxonomy: LEAK, importer: "app/page.tsx", code: (from) => leakPage.replace("~/view", from), module: "src/view.tsx", body: view },
  ];

  const folderOf = (f: Follower): string => posix.dirname(f.module);
  const nameOf = (f: Follower): string => posix.basename(f.module).replace(/\.\w+$/, "");
  const extOf = (f: Follower): string => posix.extname(f.module);
  const working = (f: Follower): string => (f.ownResolver ? `@/lib/${nameOf(f)}` : f.check === "admin route" ? "~/auth/stub" : `~/${nameOf(f)}`);
  const aliasing = (f: Follower, key: string): string => paths({ [`${key}/*`]: [`${folderOf(f)}/*`] });
  const workingConfig = (f: Follower): string => (f.ownResolver ? noPaths : aliasing(f, f.check === "admin route" ? "~/auth" : "~"));
  const relativeTo = (f: Follower, target: string): string => {
    const path = posix.relative(posix.dirname(f.importer), target);
    return path.startsWith(".") ? path : `./${path}`;
  };
  const at = (f: Follower, config: string, from: string, module: string): Files => under(config, { [f.importer]: f.code(from), [module]: f.body, ...f.extra });

  type Shape = [string, (f: Follower) => { raised: Files; moved: Files }, string, Follower[]];
  const renamed = (ext: string): Shape[1] => (f) => ({ raised: at(f, workingConfig(f), working(f), f.module), moved: at(f, workingConfig(f), working(f), f.module.replace(/\.\w+$/, ext)) });
  const relocated = (folder: string, suffix: (f: Follower) => string): Shape[1] => (f) => {
    // The folders the guard is judged by stay in the path, so the moved module is the same one.
    const target = `${folder}/${working(f).replace(/^(?:~|@)\//, "")}`;
    return { raised: at(f, workingConfig(f), working(f), f.module), moved: at(f, workingConfig(f), `${relativeTo(f, target)}${suffix(f)}`, `${target}${extOf(f)}`) };
  };
  /** An alias `key` the finding is raised under, then gone from the configuration with the code unchanged. */
  const lostAlias = (key: (f: Follower) => string): Shape[1] => (f) => {
    const from = `${key(f)}/${nameOf(f)}`;
    return { raised: at(f, aliasing(f, key(f)), from, f.module), moved: at(f, noPaths, from, f.module) };
  };
  const auth = (f: Follower): string => (f.check === "admin route" ? "/auth" : "");

  const configured = followers.filter((f) => !f.ownResolver);

  const shapes: Shape[] = [
    ["renamed to .mts", renamed(".mts"), IMPORT_UNREAD, followers],
    ["renamed to .cts", renamed(".cts"), IMPORT_UNREAD, followers],
    ["moved to dist", relocated("dist", () => ""), IMPORT_UNREAD, followers],
    ["under node_modules by a relative path with its extension", relocated("node_modules/moved", extOf), IMPORT_UNREAD, followers],
    ["imported with a query suffix", (f) => ({ raised: at(f, workingConfig(f), working(f), f.module), moved: at(f, workingConfig(f), `${working(f)}?v=2`, f.module) }), IMPORT_LOST, followers],
    ["behind a lost alias that looks like a URL scheme", lostAlias((f) => `lib:${auth(f)}`), IMPORT_LOST, configured],
    ["behind a lost alias path holding a generated folder", lostAlias((f) => `~${auth(f)}/generated`), IMPORT_LOST, configured],
    ["behind a lost alias whose first segment is a declared dependency", lostAlias((f) => `zod${auth(f)}`), IMPORT_LOST, configured],
  ];

  it.each(shapes)("%s: withheld by every check that follows the import", async (_name, shape, reason, checks) => {
    const got: Record<string, string> = {};
    const want: Record<string, string> = {};
    for (const follower of checks) {
      const { raised, moved: after } = shape(follower);
      const found = raisedOn(raised, follower.taxonomy);
      expect(found, `${follower.check} is not raised before the move`).toBeDefined();
      const [before] = await statuses(found, [raised]);
      const row = await judged(found, after);
      got[follower.check] = `${before}, ${row.status}${row.status === "unverifiable" && ![IMPORT_LOST, IMPORT_UNREAD].some((r) => row.detail.includes(r)) ? ` (${row.detail})` : ""}`;
      // An engine that reads the moved file itself still reports the defect.
      want[follower.check] = row.status === "persistent" ? "persistent, persistent" : "persistent, unverifiable";
      if (row.status === "unverifiable") expect.soft(row.detail, follower.check).toContain(reason);
    }
    expect(got).toEqual(want);
  });

  // The other direction: these name nothing the check fails to read, so a real fix still closes.
  it.each<[string, string, Files]>([
    ["a generated client a configured alias places", 'import { db } from "~/generated/client";', {}],
    ["a generated client at a relative path", 'import { db } from "./generated/client";', {}],
    ["a package subpath beside a file of that name with other exports", 'import { NextResponse } from "next/server";', { "src/utils/server.ts": "export const createClient = 1;\n" }],
    ["a package subpath beside a default export it does not take", 'import { NextResponse } from "next/server";', { "src/server.ts": "export default function start() {}\n" }],
    ["an asset with a query suffix", 'import Logo from "./logo.svg?react";', {}],
    ["a runtime's own scheme", 'import { z } from "npm:zod@3";', {}],
    ["the project's package.json", 'import pkg from "../package.json";', {}],
  ])("closes a real fix beside %s", async (_name, line, extra) => {
    const fixed = under(tilde, { "src/c.ts": `${line}\n${keyed["src/c.ts"]!.replace("~/key", "./key")}`, "src/key.ts": cleanKey, ...extra });
    expect(await statuses(raisedOn(under(tilde, keyed), KEYED), [fixed])).toEqual(["resolved"]);
  });

  // A tree file at a declared package's subpath only raises the question: the check decides.
  const fixedRoute = (line: string): string => `${line}\n${keyed["src/c.ts"]!.replace("~/key", "./key")}`;
  const nextIntl = 'import { createNavigation } from "next-intl/navigation";\nimport { routing } from "./routing";\nexport const { Link, redirect, usePathname } = createNavigation(routing);\n';
  it.each<[string, string, Files]>([
    ["next/navigation beside a destructured i18n/navigation.ts", 'import { notFound, redirect } from "next/navigation";', { "src/i18n/navigation.ts": nextIntl }],
    ["next/link beside a default-exporting link.tsx", 'import Link from "next/link";', { "src/components/link.tsx": 'export default function Link() { return <a /> }\n' }],
    ["a package subpath beside a file exporting the same name", 'import { NextResponse } from "next/server";', { "src/utils/server.ts": "export const NextResponse = 1;\n" }],
  ])("closes a real fix beside %s", async (_name, line, extra) => {
    const fixed = under(tilde, { "src/c.ts": fixedRoute(line), "src/key.ts": cleanKey, ...extra });
    expect(await statuses(raisedOn(under(tilde, keyed), KEYED), [fixed])).toEqual(["resolved"]);
  });

  it("closes a sole-middleware repair that redirects through next/navigation beside an i18n/navigation.ts", async () => {
    const repaired = metricsPage('if (!(await getServerSession())) redirect("/login");').replace("\n", '\nimport { redirect } from "next/navigation";\n');
    const taxonomy = "Middleware is the sole authorization layer for a privileged route";
    const found = raisedOn(under(tilde, metrics), taxonomy);
    expect(await statuses(found, [under(tilde, metrics), under(tilde, { ...metrics, "app/admin/page.tsx": repaired, "src/i18n/navigation.ts": nextIntl })])).toEqual(["persistent", "resolved"]);
  });

  it("withholds when a later file at the subpath is the one holding the defect", async () => {
    const raised = under(paths({ "zod/*": ["src/*"] }), { ...keyed, "src/c.ts": keyed["src/c.ts"]!.replace("~/key", "zod/key") });
    const found = raisedOn(raised, KEYED);
    const lost = under(noPaths, { "a/key.ts": cleanKey, "src/c.ts": raised["src/c.ts"]!, "src/key.ts": keyed["src/key.ts"]! });
    expect((await judged(found, lost)).detail).toContain(IMPORT_LOST);
  });

  it("finds the files at a subpath once, not by reading every path for every import", () => {
    const dir = tree({
      "package.json": pkg({ next: "14.2.0" }),
      ...Object.fromEntries(Array.from({ length: 200 }, (_, i) => [`src/f${i}.ts`, 'import Link from "next/link";\nimport { redirect } from "next/navigation";\n'])),
    });
    const loaded = loadSources(dir);
    const reader = importReader(loaded, dir);
    const compared = vi.spyOn(String.prototype, "endsWith");
    expect(reader.lookalikes(loaded)).toEqual([]);
    expect(compared.mock.calls.length).toBeLessThan(loaded.length * 5);
    compared.mockRestore();
  });

  it("reads each file at a subpath once, however many imports ask", () => {
    const files = (dir: string, count: number, text: string): Files => Object.fromEntries(Array.from({ length: count }, (_, i) => [`src/${dir}${i}/link.tsx`, text]));
    const dir = tree({
      "package.json": pkg({ next: "14.2.0" }),
      ...files("at", 10, "export default function Link() { return null }\n"),
      ...Object.fromEntries(Array.from({ length: 20 }, (_, i) => [`src/use${i}.ts`, 'import Link from "next/link";\n'])),
    });
    const loaded = loadSources(dir);
    const reader = importReader(loaded, dir);
    const read = vi.spyOn(String.prototype, "includes");
    expect(reader.lookalikes(loaded)).toHaveLength(8);
    expect(read.mock.calls.filter(([text]) => text === "module.exports").length).toBeLessThanOrEqual(10);
    read.mockRestore();
  });

  it("asks the disk for the workspaces no more often with four files at a subpath than with one", async () => {
    const found = raisedOn(under(tilde, { "app/page.tsx": leakPage, "src/view.tsx": view }), LEAK);
    const reads = async (count: number): Promise<number> => {
      const links = Object.fromEntries(Array.from({ length: count }, (_, i) => [`src/at${i}/link.tsx`, "export default function Link() { return null }\n"]));
      const fixed = tree(under(tilde, { "app/page.tsx": `import Link from "next/link";\n${projected}`, "src/view.tsx": view, ...links }));
      vi.mocked(nonNextWorkspaces).mockClear();
      expect((await runGate([found], fixed)).results[0]!.status).toBe("resolved");
      return vi.mocked(nonNextWorkspaces).mock.calls.length;
    };
    expect(await reads(4)).toBe(await reads(1));
  });
});
