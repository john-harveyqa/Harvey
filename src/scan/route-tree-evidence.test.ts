import { performance } from "node:perf_hooks";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, expect, it } from "vitest";
import { MechanicalScanContext } from "./mechanical-context.js";
import { CONFIG_READ_MAX_BYTES, SOURCE_SCAN_MAX_CHARS, routeTreeFramework, type RouteTreeEvidenceSource } from "./route-tree-evidence.js";
import { downgradesAsNonShipping, frameworkNotEstablished, routeTreeSites, shippingDespitePath } from "./shipping-path.js";

// GitLab #1993: framework configuration decides the six route-tree shapes the path alone does not.
// A tree is an in-memory map of target-relative path to text, read the way the scan context reads it.
interface Tree {
  files: Record<string, string>;
  imports?: Record<string, string[]>;
  sizes?: Record<string, number>;
}

function source(tree: Tree): RouteTreeEvidenceSource & { reads: string[]; graphBuilt: () => boolean } {
  const reads: string[] = [];
  let built = false;
  const graph = new Map(Object.entries(tree.imports ?? {}));
  return {
    reads,
    graphBuilt: () => built,
    readAdmittedText: (path: string) => {
      reads.push(path);
      return tree.files[path];
    },
    admittedFileSize: (path: string) => tree.sizes?.[path] ?? (tree.files[path] === undefined ? undefined : tree.files[path].length),
    get importGraph() {
      built = true;
      return graph;
    },
    envSourceFiles: Object.entries(tree.files).filter(([path]) => /\.[cm]?[jt]sx?$/.test(path)).map(([path, text]) => ({ path, text })),
  };
}

function answer(tree: Tree, path: string): "FULL" | "LOW" {
  return downgradesAsNonShipping(path, false, routeTreeFramework(source(tree))) ? "LOW" : "FULL";
}

const CRED = "export const url = 'postgresql://u:p@db.internal:5432/app';\n";
const PAGES_FN = `${CRED}export async function onRequest() { return new Response(url); }\n`;
const HANDLER = (from: string): string => `import { url } from "${from}";\nexport async function GET() { return new Response(url); }\n`;

// One served file per shape, under a test- or tooling-named folder, with its framework configuration
// (FULL) and the same tree without it (LOW). Each `evidence` string must appear in the raised reason.
const SHAPES: { shape: string; path: string; config: Tree; twin: Tree; evidence: string }[] = [
  {
    shape: "1 Vercel api/**",
    path: "api/scripts/cron.ts",
    config: { files: { "vercel.json": "{\"crons\":[]}", "api/scripts/cron.ts": CRED } },
    twin: { files: { "api/scripts/cron.ts": CRED } },
    evidence: "vercel.json configures the scan root as a Vercel project",
  },
  {
    shape: "2 Cloudflare Pages functions/**",
    path: "functions/test/x.ts",
    config: { files: { "wrangler.toml": "name = \"site\"\npages_build_output_dir = \"./dist\"\n", "functions/test/x.ts": PAGES_FN } },
    twin: { files: { "functions/test/x.ts": PAGES_FN } },
    evidence: "wrangler.toml configures the scan root as a Pages project",
  },
  {
    shape: "3 SvelteKit routes/",
    path: "src/routes/scripts/foo.ts",
    config: {
      files: { "svelte.config.js": "import adapter from '@sveltejs/adapter-auto';\nexport default { kit: { adapter: adapter() } };\n", "src/routes/scripts/foo.ts": CRED, "src/routes/scripts/+server.ts": HANDLER("./foo") },
      imports: { "src/routes/scripts/+server.ts": ["src/routes/scripts/foo.ts"] },
    },
    twin: { files: { "src/routes/scripts/foo.ts": CRED, "src/routes/scripts/+server.ts": HANDLER("./foo") }, imports: { "src/routes/scripts/+server.ts": ["src/routes/scripts/foo.ts"] } },
    evidence: "the served file src/routes/scripts/+server.ts imports it (directly or through other modules), and svelte.config.js configures the framework",
  },
  {
    shape: "4 Nuxt server/",
    path: "server/api/test/x.ts",
    config: { files: { "nuxt.config.ts": "export default defineNuxtConfig({});\n", "server/api/test/x.ts": CRED } },
    twin: { files: { "server/api/test/x.ts": CRED } },
    evidence: "Nitro serves every file under server/api/, and nuxt.config.ts configures the scan root as a Nuxt project",
  },
  {
    shape: "5 App Router app/ non-convention module",
    path: "app/scripts/helper.ts",
    config: {
      files: { "next.config.js": "module.exports = {};\n", "app/scripts/helper.ts": CRED, "app/scripts/route.ts": HANDLER("./helper") },
      imports: { "app/scripts/route.ts": ["app/scripts/helper.ts"] },
    },
    twin: { files: { "app/scripts/helper.ts": CRED, "app/scripts/route.ts": HANDLER("./helper") }, imports: { "app/scripts/route.ts": ["app/scripts/helper.ts"] } },
    evidence: "the served file app/scripts/route.ts imports it (directly or through other modules), and next.config.js configures the framework",
  },
  {
    shape: "6 pages/ below the project root",
    path: "packages/web/lib/pages/scripts/x.ts",
    config: { files: { "packages/web/lib/next.config.mjs": "export default {};\n", "packages/web/lib/pages/scripts/x.ts": CRED } },
    twin: { files: { "packages/web/lib/pages/scripts/x.ts": CRED } },
    evidence: "is a page of the Next.js router rooted at packages/web/lib/pages, which packages/web/lib/next.config.mjs configures",
  },
];

describe("route-tree framework evidence (GitLab #1993)", () => {
  it.each(SHAPES)("shape $shape: full severity with the configuration, main's Low without it, each with its reason", ({ path, config, twin, evidence }) => {
    expect(downgradesAsNonShipping(path), `${path} reads Low on the path alone`).toBe(true);
    const framework = routeTreeFramework(source(config));
    expect(downgradesAsNonShipping(path, false, framework)).toBe(false);
    expect(shippingDespitePath(path, false, framework)).toContain(evidence);
    expect(shippingDespitePath(path, false, framework)).toMatch(/^Kept at full severity \(GitLab #1993\)/);

    const without = routeTreeFramework(source(twin));
    expect(downgradesAsNonShipping(path, false, without)).toBe(true);
    expect(shippingDespitePath(path, false, without)).toBeUndefined();
    expect(frameworkNotEstablished(path, false, without)).toMatch(/could not be established: .+ \(GitLab #1993\)\.$/);
  });

  it("names what is missing on each benign twin", () => {
    const why = (tree: Tree, path: string): string | undefined => frameworkNotEstablished(path, false, routeTreeFramework(source(tree)));
    expect(why(SHAPES[0]!.twin, "api/scripts/cron.ts")).toContain("no vercel.json or .vercel/project.json in the scan root");
    expect(why(SHAPES[1]!.twin, "functions/test/x.ts")).toContain("no Cloudflare Pages configuration");
    expect(why(SHAPES[2]!.twin, "src/routes/scripts/foo.ts")).toContain("no svelte.config file and no @sveltejs/kit dependency in the scan root");
    expect(why(SHAPES[3]!.twin, "server/api/test/x.ts")).toContain("no nuxt.config file, no nuxt dependency, and no server framework runtime dependency (express, koa, fastify, hono, @hapi/hapi, restify, polka in dependencies or optionalDependencies) in any package.json at or above it");
    expect(why(SHAPES[4]!.twin, "app/scripts/helper.ts")).toContain("no next.config file and no next runtime dependency (dependencies or optionalDependencies) in the scan root");
    expect(why(SHAPES[5]!.twin, "packages/web/lib/pages/scripts/x.ts")).toContain("no next.config file and no next runtime dependency (dependencies or optionalDependencies) in packages/web/lib");
  });

  it("shape 5: Next.js present but no convention file imports the module keeps Low and says so; a Rails app/ keeps Low", () => {
    const unimported = { files: { "next.config.js": "module.exports = {};\n", "app/scripts/helper.ts": CRED, "app/scripts/route.ts": "export async function GET() { return new Response('ok'); }\n" } };
    expect(answer(unimported, "app/scripts/helper.ts")).toBe("LOW");
    expect(frameworkNotEstablished("app/scripts/helper.ts", false, routeTreeFramework(source(unimported)))).toContain("next.config.js establishes Next.js, but this is not an App Router route, page or layout file");
    const rails = { files: { Gemfile: "gem 'rails'\n", "config/routes.rb": "Rails.application.routes.draw do\nend\n", "app/scripts/helper.ts": CRED } };
    expect(answer(rails, "app/scripts/helper.ts")).toBe("LOW");
    // A Next.js repository whose app/ folder is not at its project root: the deeper app/ is not its router.
    const deeper = { files: { "package.json": "{\"dependencies\":{\"next\":\"14.2.0\"}}", "vendor/rails-app/app/scripts/helper.ts": CRED, "vendor/rails-app/app/scripts/route.ts": HANDLER("./helper") }, imports: { "vendor/rails-app/app/scripts/route.ts": ["vendor/rails-app/app/scripts/helper.ts"] } };
    expect(answer(deeper, "vendor/rails-app/app/scripts/helper.ts")).toBe("LOW");
    // The next dependency in the owning package is evidence too.
    expect(answer({ ...SHAPES[4]!.twin, files: { ...SHAPES[4]!.twin.files, "package.json": "{\"dependencies\":{\"next\":\"14.2.0\"}}" } }, "app/scripts/helper.ts")).toBe("FULL");
  });

  it("shape 6: evidence for the package whose router the folder is; a component pages/ folder elsewhere keeps Low", () => {
    expect(answer({ files: { "packages/web/next.config.js": "", "packages/web/lib/pages/scripts/x.ts": CRED } }, "packages/web/lib/pages/scripts/x.ts")).toBe("LOW");
    const astro = { files: { "sites/marketing/web/astro.config.mjs": "export default {};\n", "sites/marketing/web/src/pages/scripts/x.ts": CRED, "sites/marketing/web/src/pages/scripts/_draft.ts": CRED } };
    expect(answer(astro, "sites/marketing/web/src/pages/scripts/x.ts")).toBe("FULL");
    expect(answer(astro, "sites/marketing/web/src/pages/scripts/_draft.ts")).toBe("LOW");
    // Astro routes only src/pages/.
    expect(answer({ files: { "sites/marketing/web/astro.config.mjs": "", "sites/marketing/web/pages/scripts/x.ts": CRED } }, "sites/marketing/web/pages/scripts/x.ts")).toBe("LOW");
  });

  it("decides the server/ shape for Express only through a server entry that imports the file", () => {
    const files = { "package.json": "{\"dependencies\":{\"express\":\"4.19.2\"}}", "server/scripts/keys.ts": CRED, "server/index.ts": "import { url } from './scripts/keys';\napp.listen(3000);\n" };
    expect(answer({ files, imports: { "server/index.ts": ["server/scripts/keys.ts"] } }, "server/scripts/keys.ts")).toBe("FULL");
    expect(shippingDespitePath("server/scripts/keys.ts", false, routeTreeFramework(source({ files, imports: { "server/index.ts": ["server/scripts/keys.ts"] } })))).toContain("server/index.ts starts the server and imports this file");
    expect(answer({ files, imports: {} }, "server/scripts/keys.ts")).toBe("LOW");
    // A test harness that starts a server is not a root.
    expect(answer({ files: { ...files, "server/index.ts": "", "test/harness.ts": "app.listen(0);\n" }, imports: { "test/harness.ts": ["server/scripts/keys.ts"] } }, "server/scripts/keys.ts")).toBe("LOW");
    // The nearest package.json at or above server/ decides: an Express package whose server/ sits under src/.
    const nested = { "apps/api/package.json": "{\"dependencies\":{\"koa\":\"2.15.0\"}}", "apps/api/src/server/test/token.ts": CRED, "apps/api/src/main.ts": "server.listen(8080);\n" };
    expect(answer({ files: nested, imports: { "apps/api/src/main.ts": ["apps/api/src/server/test/token.ts"] } }, "apps/api/src/server/test/token.ts")).toBe("FULL");
    expect(frameworkNotEstablished("apps/api/src/server/test/token.ts", false, routeTreeFramework(source({ files: { ...nested, "apps/api/package.json": "{}" } })))).toContain("no server framework runtime dependency (express, koa, fastify, hono, @hapi/hapi, restify, polka in dependencies or optionalDependencies) in apps/api/package.json");
    // Nuxt serves api/routes/middleware/plugins only, and its configuration may sit beside a src/ that holds server/.
    expect(answer({ files: { "nuxt.config.ts": "", "server/scripts/seed.ts": CRED } }, "server/scripts/seed.ts")).toBe("LOW");
    expect(answer({ files: { "nuxt.config.ts": "", "src/server/api/test/x.ts": CRED } }, "src/server/api/test/x.ts")).toBe("FULL");
  });

  it("keeps the Vercel rules: no underscore-prefixed function, no root api/ in a Next.js project", () => {
    expect(answer({ files: { "vercel.json": "{}", "api/_lib/scripts/helper.ts": CRED } }, "api/_lib/scripts/helper.ts")).toBe("LOW");
    expect(answer({ files: { "vercel.json": "{}", "api/_lib/scripts/helper.ts": CRED, "api/cron.ts": HANDLER("./_lib/scripts/helper") }, imports: { "api/cron.ts": ["api/_lib/scripts/helper.ts"] } }, "api/_lib/scripts/helper.ts")).toBe("FULL");
    const next = { files: { "vercel.json": "{}", "next.config.js": "", "api/scripts/cron.ts": CRED } };
    expect(answer(next, "api/scripts/cron.ts")).toBe("LOW");
    expect(frameworkNotEstablished("api/scripts/cron.ts", false, routeTreeFramework(source(next)))).toContain("a Next.js project");
  });

  it("refuses a Worker-only wrangler file, a svelte.config that does not name SvelteKit, and a plain routes/ folder", () => {
    expect(answer({ files: { "wrangler.toml": "name = \"w\"\nmain = \"src/index.ts\"\n", "functions/test/x.ts": PAGES_FN } }, "functions/test/x.ts")).toBe("LOW");
    expect(frameworkNotEstablished("functions/test/x.ts", false, routeTreeFramework(source({ files: { "wrangler.toml": "main = \"x\"\n" } })))).toContain("wrangler.toml declares no pages_build_output_dir");
    expect(answer({ files: { "package.json": "{\"scripts\":{\"deploy\":\"wrangler pages deploy dist\"}}", "functions/test/x.ts": PAGES_FN } }, "functions/test/x.ts")).toBe("FULL");
    // A functions/ file that exports no onRequest handler is a helper (a jest mock, a test utility): raised only when a handler imports it.
    const pages = { "wrangler.toml": "pages_build_output_dir = \"d\"\n", "functions/__mocks__/kv.ts": CRED, "functions/test/helpers.ts": CRED, "functions/test/hook.ts": `import { url } from "./helpers";\n${PAGES_FN}` };
    expect(answer({ files: pages }, "functions/__mocks__/kv.ts")).toBe("LOW");
    expect(frameworkNotEstablished("functions/__mocks__/kv.ts", false, routeTreeFramework(source({ files: pages })))).toContain("does not serve this file by its name, and no served file in functions/ imports it");
    expect(answer({ files: pages, imports: { "functions/test/hook.ts": ["functions/test/helpers.ts"] } }, "functions/test/helpers.ts")).toBe("FULL");
    expect(answer({ files: { "svelte.config.js": "export default {};\n", "src/routes/scripts/foo.ts": CRED, "src/routes/scripts/+server.ts": "" }, imports: { "src/routes/scripts/+server.ts": ["src/routes/scripts/foo.ts"] } }, "src/routes/scripts/foo.ts")).toBe("LOW");
    expect(frameworkNotEstablished("routes/scripts/foo.ts", false, routeTreeFramework(source({ files: {} })))).toContain("is neither a SvelteKit src/routes/ folder nor a Remix app/routes/ folder");
    const remix = { files: { "package.json": "{\"dependencies\":{\"@remix-run/react\":\"2.0.0\"}}", "app/routes/scripts/sign.ts": CRED, "app/routes/scripts/route.tsx": "" }, imports: { "app/routes/scripts/route.tsx": ["app/routes/scripts/sign.ts"] } };
    expect(answer(remix, "app/routes/scripts/sign.ts")).toBe("FULL");
  });

  it("never raises a test-named file, a tree inside a test folder, or a configuration folder that is tooling code", () => {
    const full = { files: { "vercel.json": "{}", "wrangler.toml": "pages_build_output_dir = \"d\"\n", "scripts/site/vercel.json": "{}" } };
    for (const path of ["api/cron.test.ts", "functions/test/hook.spec.ts", "test/fixtures/api/scripts/cron.ts", "scripts/site/api/scripts/cron.ts", "api/vendor/fix.patch"]) {
      expect(answer(full, path), path).toBe("LOW");
    }
    expect(routeTreeSites("test/fixtures/api/scripts/cron.ts")).toEqual([]);
    expect(frameworkNotEstablished("scripts/site/api/scripts/cron.ts", false, routeTreeFramework(source(full)))).toContain("scripts/site, is itself test or tooling code");
  });

  it("keeps the Low with a reason for a malformed, oversized or unreadable configuration, and never reads an oversized one", () => {
    const malformed = { files: { "package.json": "{ not json", "app/scripts/helper.ts": CRED, "app/scripts/route.ts": HANDLER("./helper") }, imports: { "app/scripts/route.ts": ["app/scripts/helper.ts"] } };
    expect(answer(malformed, "app/scripts/helper.ts")).toBe("LOW");
    expect(frameworkNotEstablished("app/scripts/helper.ts", false, routeTreeFramework(source(malformed)))).toContain("package.json did not parse as a JSON object");
    expect(frameworkNotEstablished("api/scripts/cron.ts", false, routeTreeFramework(source({ files: { "vercel.json": "[1," } })))).toContain("vercel.json did not parse as a JSON object");

    const big = source({ files: { "nuxt.config.ts": "x" }, sizes: { "nuxt.config.ts": CONFIG_READ_MAX_BYTES + 1 } });
    const framework = routeTreeFramework(big);
    expect(downgradesAsNonShipping("server/api/test/x.ts", false, framework)).toBe(true);
    expect(frameworkNotEstablished("server/api/test/x.ts", false, framework)).toContain("nuxt.config.ts is larger than the 256 KiB bound and was not read");
    expect(big.reads).not.toContain("nuxt.config.ts");
    expect(answer({ files: { "nuxt.config.ts": "x" }, sizes: { "nuxt.config.ts": CONFIG_READ_MAX_BYTES } }, "server/api/test/x.ts")).toBe("FULL");

    const unreadable: RouteTreeEvidenceSource = { ...source({ files: {} }), admittedFileSize: (path) => (path === "vercel.json" ? 10 : undefined), readAdmittedText: () => undefined };
    expect(frameworkNotEstablished("api/scripts/cron.ts", false, routeTreeFramework(unreadable))).toContain("vercel.json could not be read");
  });

  it("reads each configuration file at most once per scan, and builds the import graph only when a module needs it", () => {
    const tree = source({ files: { "vercel.json": "{}", "package.json": "{}", "api/scripts/a.ts": CRED, "api/scripts/b.ts": CRED, "api/test/c.ts": CRED } });
    const framework = routeTreeFramework(tree);
    for (const path of ["api/scripts/a.ts", "api/scripts/b.ts", "api/test/c.ts", "api/scripts/a.ts"]) {
      expect(downgradesAsNonShipping(path, false, framework), path).toBe(false);
      shippingDespitePath(path, false, framework);
    }
    expect(tree.reads.length).toBe(new Set(tree.reads).size);
    expect(tree.graphBuilt()).toBe(false);
    for (const path of tree.reads) expect(path.startsWith("/") || path.includes(".."), path).toBe(false);
  });

  it("reads only what the scan context admitted: a configuration linked from outside the scan root is not evidence", () => {
    const base = mkdtempSync(join(tmpdir(), "harvey-route-tree-"));
    try {
      const root = join(base, "target");
      const write = (rel: string, text: string): void => {
        mkdirSync(dirname(join(root, rel)), { recursive: true });
        writeFileSync(join(root, rel), text);
      };
      write("api/scripts/cron.ts", CRED);
      writeFileSync(join(base, "vercel.json"), "{}");
      symlinkSync(join(base, "vercel.json"), join(root, "vercel.json"));
      const outside = new MechanicalScanContext(root);
      expect(downgradesAsNonShipping("api/scripts/cron.ts", false, routeTreeFramework(outside))).toBe(true);
      outside.dispose();

      rmSync(join(root, "vercel.json"));
      write("vercel.json", "{}");
      const inside = new MechanicalScanContext(root);
      expect(downgradesAsNonShipping("api/scripts/cron.ts", false, routeTreeFramework(inside))).toBe(false);
      inside.dispose();
    } finally {
      rmSync(base, { recursive: true, force: true });
    }
  });
});

// GitLab !339 fix round 1. 339-R1-1: a dev, mock, playground or benchmark server is not the deployed
// application, so a fixture it imports keeps main's Low. Each case is the reviewer's probe shape
// (scratchpad mr339/probe1.mts); E is the real entry, which still raises.
describe("Express server/ evidence comes from the deployed application only (GitLab !339 339-R1-1)", () => {
  const EXPRESS = "{\"dependencies\":{\"express\":\"4.19.2\"}}";
  it("keeps a fixture Low when only a scripts/ mock server imports it", () => {
    const files = { "package.json": EXPRESS, "server/fixtures/creds.ts": CRED, "scripts/mock-server.ts": "import { url } from '../server/fixtures/creds';\nexpress().listen(4000);\n" };
    const tree = { files, imports: { "scripts/mock-server.ts": ["server/fixtures/creds.ts"] } };
    expect(answer(tree, "server/fixtures/creds.ts")).toBe("LOW");
    expect(frameworkNotEstablished("server/fixtures/creds.ts", false, routeTreeFramework(source(tree)))).toContain("no other file that starts the server imports this one");
  });
  it("keeps a playground/ server Low although playground/ has no package.json of its own", () => {
    const files = { "package.json": EXPRESS, "playground/server/db.ts": CRED, "playground/index.ts": "import { url } from './server/db';\napp.listen(3000);\n" };
    const tree = { files, imports: { "playground/index.ts": ["playground/server/db.ts"] } };
    expect(answer(tree, "playground/server/db.ts")).toBe("LOW");
    expect(frameworkNotEstablished("playground/server/db.ts", false, routeTreeFramework(source(tree)))).toContain("the folder that holds server/, playground, is itself test or tooling code");
  });
  it("keeps a seed Low when only a benchmarks/ harness imports it, and raises it when the real entry does", () => {
    const files = { "package.json": "{\"dependencies\":{\"fastify\":\"4.28.0\"}}", "src/server/seeds/data.ts": CRED, "benchmarks/bench-server.ts": "import { url } from '../src/server/seeds/data';\nserver.listen({ port: 0 });\n", "src/index.ts": "fastify.listen({ port: 8080 });\n" };
    expect(answer({ files, imports: { "benchmarks/bench-server.ts": ["src/server/seeds/data.ts"] } }, "src/server/seeds/data.ts")).toBe("LOW");
    expect(answer({ files, imports: { "src/index.ts": ["src/server/seeds/data.ts"] } }, "src/server/seeds/data.ts")).toBe("FULL");
  });
  it("needs the server framework as a runtime dependency: a devDependency-only express keeps Low", () => {
    const files = { "package.json": "{\"devDependencies\":{\"express\":\"4.19.2\"}}", "src/server/scripts/db.ts": CRED, "src/index.ts": "app.listen(3000);\n" };
    const tree = { files, imports: { "src/index.ts": ["src/server/scripts/db.ts"] } };
    expect(answer(tree, "src/server/scripts/db.ts")).toBe("LOW");
    expect(answer({ ...tree, files: { ...files, "package.json": EXPRESS } }, "src/server/scripts/db.ts")).toBe("FULL");
  });
});

// Round-1 defect advisory: a library that lists next only as a peer or devDependency is not a Next.js
// application, so a deep pages/ folder in it is not that application's router.
describe("Next.js and Astro evidence from package.json counts runtime dependencies only (GitLab !339 advisory)", () => {
  it("keeps a deep pages/ folder Low when next is only a peer or devDependency, and raises it on a runtime dependency", () => {
    for (const block of ["peerDependencies", "devDependencies"]) {
      expect(answer({ files: { "packages/kit/ui/package.json": `{"${block}":{"next":"14.2.0"}}`, "packages/kit/ui/pages/test/data.ts": CRED } }, "packages/kit/ui/pages/test/data.ts"), block).toBe("LOW");
    }
    expect(answer({ files: { "packages/kit/ui/package.json": "{\"dependencies\":{\"next\":\"14.2.0\"}}", "packages/kit/ui/pages/test/data.ts": CRED } }, "packages/kit/ui/pages/test/data.ts")).toBe("FULL");
  });
});

// 339-S1-1: the evidence is decided once per site per scan, and no pattern does more than linear work on
// scanned text. The degenerate inputs are the security reviewer's (scratchpad sec339/redos2.mts): at the
// round-0 patterns each took tens of seconds; the ceiling below is three orders of magnitude above the
// linear cost measured on this host and two below the quadratic one, so it measures the pattern, not the load.
describe("route-tree evidence does bounded, linear work (GitLab !339 339-S1-1)", () => {
  it("decides a site's evidence once, however many credentials sit in it", () => {
    const files: Record<string, string> = { "wrangler.toml": "pages_build_output_dir = \"d\"\n", "vercel.json": "{}" };
    const paths: string[] = [];
    for (let i = 0; i < 50; i += 1) {
      paths.push(`functions/test/f${i}.ts`, `api/scripts/a${i}.ts`);
      files[`functions/test/f${i}.ts`] = PAGES_FN;
      files[`api/scripts/a${i}.ts`] = CRED;
    }
    const decided: string[] = [];
    const framework = routeTreeFramework(source({ files }), (site) => decided.push(`${site.shape} ${site.tree}`));
    for (const path of paths) expect(downgradesAsNonShipping(path, false, framework), path).toBe(false);
    expect(decided.sort()).toEqual(["pages-functions functions/", "vercel-api api/"]);
  });

  const elapsed = (run: () => void): number => {
    const started = performance.now();
    run();
    return performance.now() - started;
  };

  it("reads a blank-line wrangler file at the size bound in linear time", () => {
    const wrangler = "\n".repeat(CONFIG_READ_MAX_BYTES - 1);
    const ms = elapsed(() => {
      expect(answer({ files: { "wrangler.toml": wrangler, "functions/test/x.ts": PAGES_FN } }, "functions/test/x.ts")).toBe("LOW");
    });
    expect(ms).toBeLessThan(1000);
  });

  it("finds a handler export list in linear time in a source of unclosed `export {` lines", () => {
    const bomb = "// export {\n".repeat(Math.floor((SOURCE_SCAN_MAX_CHARS - 100) / 12));
    const ms = elapsed(() => {
      expect(answer({ files: { "wrangler.toml": "pages_build_output_dir = \"d\"\n", "functions/test/x.ts": `${CRED}${bomb}` } }, "functions/test/x.ts")).toBe("LOW");
    });
    expect(ms).toBeLessThan(1000);
  });

  it("reads the export list forms, and no source over the bound", () => {
    const pages = (body: string): Tree => ({ files: { "wrangler.toml": "pages_build_output_dir = \"d\"\n", "functions/test/x.ts": `${CRED}${body}` } });
    expect(answer(pages("const h = () => new Response(url);\nexport { h as onRequest };\n"), "functions/test/x.ts")).toBe("FULL");
    expect(answer(pages("const onRequestGet = () => new Response(url);\nexport {\n  onRequestGet,\n};\n"), "functions/test/x.ts")).toBe("FULL");
    expect(answer(pages("export { url as xonRequest };\nexport { other };\nconst onRequest = 1;\n"), "functions/test/x.ts")).toBe("LOW");
    expect(answer(pages(`${" ".repeat(SOURCE_SCAN_MAX_CHARS)}\nexport async function onRequest() { return new Response(url); }\n`), "functions/test/x.ts")).toBe("LOW");
  });
});
