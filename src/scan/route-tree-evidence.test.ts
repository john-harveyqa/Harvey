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

  it("decides the server/ shape for Express only through the declared production entry that imports the file", () => {
    const files = { "package.json": "{\"main\":\"server/index.ts\",\"dependencies\":{\"express\":\"4.19.2\"}}", "server/scripts/keys.ts": CRED, "server/index.ts": "import { url } from './scripts/keys';\napp.listen(3000);\n" };
    expect(answer({ files, imports: { "server/index.ts": ["server/scripts/keys.ts"] } }, "server/scripts/keys.ts")).toBe("FULL");
    expect(shippingDespitePath("server/scripts/keys.ts", false, routeTreeFramework(source({ files, imports: { "server/index.ts": ["server/scripts/keys.ts"] } })))).toContain("ships with the deployed server: server/index.ts, the package's production entry (package.json main), imports it");
    expect(answer({ files, imports: {} }, "server/scripts/keys.ts")).toBe("LOW");
    // A test harness that starts a server is not an entry.
    expect(answer({ files: { ...files, "server/index.ts": "", "test/harness.ts": "app.listen(0);\n" }, imports: { "test/harness.ts": ["server/scripts/keys.ts"] } }, "server/scripts/keys.ts")).toBe("LOW");
    // The nearest package.json at or above server/ decides: an Express package whose server/ sits under src/.
    const nested = { "apps/api/package.json": "{\"scripts\":{\"start\":\"ts-node src/main.ts\"},\"dependencies\":{\"koa\":\"2.15.0\"}}", "apps/api/src/server/test/token.ts": CRED, "apps/api/src/main.ts": "server.listen(8080);\n" };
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
    expect(frameworkNotEstablished("server/fixtures/creds.ts", false, routeTreeFramework(source(tree)))).toContain("the package's production entry could not be established: package.json has no main or bin field; package.json has no start script and there is no server.js for npm's default start; there is no Dockerfile in the scan root; there is no Procfile in the scan root");
  });
  it("keeps a playground/ server Low although playground/ has no package.json of its own", () => {
    const files = { "package.json": EXPRESS, "playground/server/db.ts": CRED, "playground/index.ts": "import { url } from './server/db';\napp.listen(3000);\n" };
    const tree = { files, imports: { "playground/index.ts": ["playground/server/db.ts"] } };
    expect(answer(tree, "playground/server/db.ts")).toBe("LOW");
    expect(frameworkNotEstablished("playground/server/db.ts", false, routeTreeFramework(source(tree)))).toContain("the folder that holds server/, playground, is itself test or tooling code");
  });
  it("keeps a seed Low when only a benchmarks/ harness imports it, and raises it when the real entry does", () => {
    const files = { "package.json": "{\"dependencies\":{\"fastify\":\"4.28.0\"}}", "src/server/seeds/data.ts": CRED, "benchmarks/bench-server.ts": "import { url } from '../src/server/seeds/data';\nserver.listen({ port: 0 });\n", "src/index.ts": "fastify.listen({ port: 8080 });\n" };
    // The real entry raises only through what the package declares; here its start script runs the build output.
    files["package.json"] = "{\"scripts\":{\"start\":\"node dist/index.js\"},\"dependencies\":{\"fastify\":\"4.28.0\"}}";
    expect(answer({ files, imports: { "benchmarks/bench-server.ts": ["src/server/seeds/data.ts"] } }, "src/server/seeds/data.ts")).toBe("LOW");
    expect(answer({ files, imports: { "src/index.ts": ["src/server/seeds/data.ts"] } }, "src/server/seeds/data.ts")).toBe("FULL");
  });
  it("needs the server framework as a runtime dependency: a devDependency-only express keeps Low", () => {
    const files = { "package.json": "{\"main\":\"src/index.ts\",\"devDependencies\":{\"express\":\"4.19.2\"}}", "src/server/scripts/db.ts": CRED, "src/index.ts": "app.listen(3000);\n" };
    const tree = { files, imports: { "src/index.ts": ["src/server/scripts/db.ts"] } };
    expect(answer(tree, "src/server/scripts/db.ts")).toBe("LOW");
    expect(answer({ ...tree, files: { ...files, "package.json": "{\"main\":\"src/index.ts\",\"dependencies\":{\"express\":\"4.19.2\"}}" } }, "src/server/scripts/db.ts")).toBe("FULL");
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
    const framework = routeTreeFramework(source({ files }), { site: (site) => decided.push(`${site.shape} ${site.tree}`) });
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

// GitLab !339 fix round 2, 339-R1-1: an Express-style server/ folder is served only through what the package
// declares it runs in production. A file that merely calls listen() (an msw test server, a jest global setup,
// a dev or mock server) is not an entry, wherever it sits. The two benign twins are the reviewer's real-context
// reproductions (scratchpad mr339-r2-defect/probe-real.mts).
describe("Express server/ evidence comes from the package's declared production entry (GitLab !339 339-R1-1, round 2)", () => {
  const EXPRESS = "{\"dependencies\":{\"express\":\"4.19.2\"}}";
  it("keeps a fixture Low when only an msw setup file's server.listen() reaches it", () => {
    const files = { "package.json": EXPRESS, "src/server/__fixtures__/users.ts": CRED, "src/mocks/handlers.ts": "import { users } from '../server/__fixtures__/users';\n", "vitest.setup.ts": "import { setupServer } from 'msw/node';\nimport { handlers } from './src/mocks/handlers';\nconst server = setupServer(...handlers);\nbeforeAll(() => server.listen());\n" };
    const tree = { files, imports: { "vitest.setup.ts": ["src/mocks/handlers.ts"], "src/mocks/handlers.ts": ["src/server/__fixtures__/users.ts"] } };
    expect(answer(tree, "src/server/__fixtures__/users.ts")).toBe("LOW");
    expect(frameworkNotEstablished("src/server/__fixtures__/users.ts", false, routeTreeFramework(source(tree)))).toContain("the package's production entry could not be established");
  });
  it("keeps a seed Low when only a jest global setup starts the app and imports it, also beside a declared entry", () => {
    const files = { "package.json": EXPRESS, "src/server/seeds/seed.ts": CRED, "src/app.ts": "export const app = express();\n", "global-setup.ts": "import { app } from './src/app';\nimport { seed } from './src/server/seeds/seed';\nexport default async () => { await seed(); app.listen(4001); };\n" };
    const imports = { "global-setup.ts": ["src/app.ts", "src/server/seeds/seed.ts"] };
    expect(answer({ files, imports }, "src/server/seeds/seed.ts")).toBe("LOW");
    const declared = { ...files, "package.json": "{\"main\":\"src/app.ts\",\"dependencies\":{\"express\":\"4.19.2\"}}" };
    expect(answer({ files: declared, imports }, "src/server/seeds/seed.ts")).toBe("LOW");
    expect(frameworkNotEstablished("src/server/seeds/seed.ts", false, routeTreeFramework(source({ files: declared, imports })))).toContain("no declared production entry (src/app.ts, package.json main) imports this file");
  });

  it("reads each declared entry form: main, bin, start and serve scripts, npm's default server.js, Dockerfile and Procfile", () => {
    const base = { "src/server/test/key.ts": CRED };
    const reach = (entry: string): Record<string, string[]> => ({ [entry]: ["src/server/test/key.ts"] });
    const pkg = (fields: string): string => `{${fields}${fields === "" ? "" : ","}"dependencies":{"express":"4.19.2"}}`;
    const cases: [string, Record<string, string>, string, string][] = [
      ["main", { "package.json": pkg("\"main\":\"./src/main.ts\""), "src/main.ts": "" }, "src/main.ts", "package.json main"],
      ["bin", { "package.json": pkg("\"bin\":{\"api\":\"src/cli.ts\"}"), "src/cli.ts": "" }, "src/cli.ts", "package.json bin"],
      ["start", { "package.json": pkg("\"scripts\":{\"start\":\"NODE_ENV=production node dist/server.js\"}"), "src/server.ts": "" }, "src/server.ts", "package.json start script"],
      ["serve", { "package.json": pkg("\"scripts\":{\"start\":\"next start\",\"serve\":\"tsx src/serve.ts\"}"), "src/serve.ts": "" }, "src/serve.ts", "package.json serve script"],
      ["npm default", { "package.json": pkg(""), "server.js": "" }, "server.js", "npm's default start, server.js"],
      ["Dockerfile exec form", { "package.json": pkg("\"scripts\":{\"start\":\"vite\"}"), Dockerfile: "FROM node:20\nCMD [\"node\", \"dist/main.js\"]\n", "src/main.ts": "" }, "src/main.ts", "Dockerfile CMD"],
      ["Dockerfile entrypoint", { "package.json": pkg("\"scripts\":{\"start\":\"vite\"}"), Dockerfile: "FROM node:20\n  entrypoint node build/app.js\n", "src/app.ts": "" }, "src/app.ts", "Dockerfile ENTRYPOINT"],
      ["Procfile", { "package.json": pkg("\"scripts\":{\"start\":\"vite\"}"), Procfile: "release: node migrate.js\nweb: node lib/web.js\n", "src/web.ts": "" }, "src/web.ts", "Procfile web process"],
    ];
    for (const [label, files, entry, how] of cases) {
      const tree = { files: { ...base, ...files }, imports: reach(entry) };
      expect(answer(tree, "src/server/test/key.ts"), label).toBe("FULL");
      expect(shippingDespitePath("src/server/test/key.ts", false, routeTreeFramework(source(tree))), label).toContain(`ships with the deployed server: ${entry}, the package's production entry (${how}), imports it`);
    }
    // npm's default is server.js itself, never server.ts.
    expect(answer({ files: { ...base, "package.json": pkg(""), "server.ts": "" }, imports: reach("server.ts") }, "src/server/test/key.ts")).toBe("LOW");
  });

  it("says why a declared entry was not followed, and never quotes the command", () => {
    const tooling = { "package.json": "{\"scripts\":{\"start\":\"node --api-key=Zq9sk3cr3t scripts/start.js\"},\"dependencies\":{\"express\":\"4.19.2\"}}", "scripts/start.js": "", "src/server/test/key.ts": CRED };
    const why = frameworkNotEstablished("src/server/test/key.ts", false, routeTreeFramework(source({ files: tooling, imports: { "scripts/start.js": ["src/server/test/key.ts"] } })));
    expect(why).toContain("scripts/start.js, named by package.json as its start script, is under a test or tooling folder and was not followed");
    expect(why).not.toContain("Zq9sk3cr3t");
    expect(why).not.toContain("--api-key");
    const missing = { "package.json": "{\"main\":\"dist/index.js\",\"dependencies\":{\"express\":\"4.19.2\"}}", "src/server/test/key.ts": CRED };
    expect(frameworkNotEstablished("src/server/test/key.ts", false, routeTreeFramework(source({ files: missing })))).toContain("the file package.json runs or names as its main is not a source file in the scan");
  });
});

// Round-2 defect advisory: an over-size Pages file is named in the Low row's reason.
describe("an over-size Pages handler is named in the reason (GitLab !339 round-2 advisory)", () => {
  it("says the file was not read for an onRequest export, for the asked file and for a skipped candidate root", () => {
    const big = `${" ".repeat(SOURCE_SCAN_MAX_CHARS)}\nexport async function onRequest() { return new Response(url); }\n`;
    const files = { "wrangler.toml": "pages_build_output_dir = \"d\"\n", "functions/test/x.ts": `${CRED}${big}`, "functions/test/helper.ts": CRED, "functions/test/big.ts": big };
    const framework = routeTreeFramework(source({ files, imports: { "functions/test/big.ts": ["functions/test/helper.ts"] } }));
    expect(frameworkNotEstablished("functions/test/x.ts", false, framework)).toContain("functions/test/x.ts was not read for an onRequest export because it is larger than the 512 Ki-character bound");
    expect(frameworkNotEstablished("functions/test/helper.ts", false, framework)).toContain("2 file(s) in functions/ were not read for an onRequest export");
  });
});

// GitLab !339 339-S2-1: total work is bounded. An Express-style package is walked once, whichever server/
// folders ask, and the whole pass stops at its budget with the reason disclosed.
describe("route-tree evidence total work does not grow with the folder count (GitLab !339 339-S2-1)", () => {
  const serverPackage = (folders: number): { tree: Tree; paths: string[] } => {
    const files: Record<string, string> = { "package.json": "{\"main\":\"src/index.ts\",\"dependencies\":{\"express\":\"4.19.2\"}}", "src/index.ts": "", "lib/hub.ts": "" };
    const hub: string[] = [];
    for (let i = 0; i < 200; i += 1) {
      files[`lib/m${i}.ts`] = "";
      hub.push(`lib/m${i}.ts`);
    }
    const paths: string[] = [];
    for (let i = 0; i < folders; i += 1) {
      const path = `p${i}/server/test/x.ts`;
      files[path] = CRED;
      hub.push(path);
      paths.push(path);
    }
    return { tree: { files, imports: { "src/index.ts": ["lib/hub.ts"], "lib/hub.ts": hub } }, paths };
  };
  const work = (folders: number): { visited: number; served: number } => {
    const { tree, paths } = serverPackage(folders);
    let visited = 0;
    const framework = routeTreeFramework(source(tree), { visit: () => (visited += 1) });
    const served = paths.filter((path) => !downgradesAsNonShipping(path, false, framework)).length;
    return { visited, served };
  };

  it("walks an Express package once, however many server/ folders ask", () => {
    const ten = work(10);
    const hundred = work(100);
    expect([ten.served, hundred.served]).toEqual([10, 100]);
    // The one walk visits every file of the graph once: the entry, the hub, 200 modules and the asked folders.
    expect(ten.visited).toBe(1 + 1 + 200 + 10);
    expect(hundred.visited).toBe(1 + 1 + 200 + 100);
  });

  it("stops at its budget, keeps the rest at main's Low and says so", () => {
    const files: Record<string, string> = {};
    const imports: Record<string, string[]> = {};
    const paths: string[] = [];
    for (let i = 0; i < 40; i += 1) {
      files[`p${i}/next.config.js`] = "";
      files[`p${i}/app/page.tsx`] = "";
      files[`p${i}/app/scripts/x.ts`] = CRED;
      imports[`p${i}/app/page.tsx`] = [`p${i}/app/scripts/x.ts`];
      paths.push(`p${i}/app/scripts/x.ts`);
    }
    let visited = 0;
    const framework = routeTreeFramework(source({ files, imports }), { visit: () => (visited += 1) }, 50);
    const answers = paths.map((path) => downgradesAsNonShipping(path, false, framework));
    expect(answers.slice(0, 5)).toEqual([false, false, false, false, false]);
    expect(answers.at(-1)).toBe(true);
    expect(frameworkNotEstablished(paths.at(-1)!, false, framework)).toContain("the scan's budget for this evidence (50 steps: files examined, imports followed and declarations read) was spent before this folder was decided");
    expect(visited).toBeLessThanOrEqual(50 + 1);
  });
});

// GitLab !339 fix round 3. 339-R3-1: only the final Docker stage's effective CMD/ENTRYPOINT is a production
// entry; never another stage's, never a HEALTHCHECK's, never a final stage named like tests. 339-R3-2: a command
// names an entry only when one runtime runs one script. The twins are the reviewer's shapes
// (scratchpad mr339-r3-defect/probe-r3.mts); each must read Low, and the real entries must still raise.
describe("declared production entries are what production runs (GitLab !339 339-R3-1, 339-R3-2)", () => {
  const pkg = (extra: Record<string, unknown> = {}): string => JSON.stringify({ name: "app", dependencies: { express: "4.19.2" }, ...extra });
  const FIXTURE = "server/fixtures/users.js";
  const importsFixture = (from: string): Record<string, string[]> => ({ [from]: [FIXTURE] });
  const low = (files: Record<string, string>, importer: string): string | undefined => {
    const tree = { files: { ...files, [FIXTURE]: CRED }, imports: importsFixture(importer) };
    expect(answer(tree, FIXTURE), importer).toBe("LOW");
    return frameworkNotEstablished(FIXTURE, false, routeTreeFramework(source(tree)));
  };
  const full = (files: Record<string, string>, importer: string): string | undefined => {
    const tree = { files: { ...files, [FIXTURE]: CRED }, imports: importsFixture(importer) };
    expect(answer(tree, FIXTURE), importer).toBe("FULL");
    return shippingDespitePath(FIXTURE, false, routeTreeFramework(source(tree)));
  };

  it("D1: a dev stage's CMD is not an entry when the final stage runs the built app", () => {
    low({ "package.json": pkg({ scripts: { build: "tsc" } }), Dockerfile: "FROM node:20 AS dev\nCOPY . .\nCMD [\"node\", \"dev-server.js\"]\n\nFROM node:20 AS prod\nCOPY . .\nCMD [\"node\", \"dist/index.js\"]\n", "src/index.ts": "", "dev-server.js": "" }, "dev-server.js");
  });
  it("D2: a final stage named like tests is not production, and the reason says so", () => {
    const why = low({ "package.json": pkg(), Dockerfile: "FROM node:20 AS base\nCOPY . .\nCMD [\"node\", \"dist/index.js\"]\nFROM base AS e2e\nCMD [\"node\", \"run-e2e.js\"]\n", "src/index.ts": "", "run-e2e.js": "" }, "run-e2e.js");
    expect(why).toContain("the final stage of Dockerfile is named like a test or development stage");
  });
  it("D3: a HEALTHCHECK continued onto a CMD line is not an entry", () => {
    low({ "package.json": pkg({ scripts: { start: "node dist/index.js" } }), Dockerfile: "FROM node:20\nHEALTHCHECK --interval=30s \\\n  CMD node probe.js\nCMD [\"node\", \"dist/index.js\"]\n", "src/index.ts": "", "probe.js": "" }, "probe.js");
  });
  it("still raises through the final stage's command, CMD alone or appended to an exec-form ENTRYPOINT", () => {
    expect(full({ "package.json": pkg(), Dockerfile: "FROM node:20\nCOPY . .\nCMD [\"node\", \"server/index.js\"]\n", "server/index.js": "" }, "server/index.js")).toContain("the package's production entry (Dockerfile CMD)");
    expect(full({ "package.json": pkg(), Dockerfile: "FROM node:20 AS build\nRUN npm ci\nFROM node:20-slim AS runtime\nENTRYPOINT [\"node\"]\nCMD [\"server/index.js\"]\n", "server/index.js": "" }, "server/index.js")).toContain("the package's production entry (Dockerfile ENTRYPOINT)");
  });

  it("W1, V1, C1: a dev server's config file, or a dev server beside a node server, is not an entry", () => {
    const w1 = low({ "package.json": pkg({ scripts: { start: "webpack serve --config webpack.dev.mjs", build: "webpack" } }), "webpack.dev.mjs": "" }, "webpack.dev.mjs");
    expect(w1).toContain("its start script is not a single command that runs a source file with node, tsx, ts-node, bun, deno run, pm2 start or pm2-runtime");
    low({ "package.json": pkg({ scripts: { start: "vite --config vite.config.dev.ts" } }), "vite.config.dev.ts": "" }, "vite.config.dev.ts");
    low({ "package.json": pkg({ scripts: { start: "concurrently \"vite\" \"node server/index.js\"" } }), "server/index.js": "" }, "server/index.js");
    // A node server started beside a dev server in one script (`&`, `&&`, `;`, `|`) is not taken as production.
    for (const start of ["node server/index.js & vite", "node server/index.js && vite", "node server/index.js; vite"]) low({ "package.json": pkg({ scripts: { start } }), "server/index.js": "" }, "server/index.js");
  });
  it("counts only the script a runtime runs: never an option's value, a watcher, an indirection or a glob", () => {
    // --require's value is skipped; server.js is the script.
    expect(full({ "package.json": pkg({ scripts: { start: "node --require ./server/test/setup.js server.js" } }), "server.js": "", "server/test/setup.js": "" }, "server.js")).toContain("server.js, the package's production entry (package.json start script)");
    low({ "package.json": pkg({ scripts: { start: "node --require ./server/test/setup.js server.js" } }), "server.js": "", "server/test/setup.js": "" }, "server/test/setup.js");
    for (const start of ["tsx watch server/main.ts", "node --watch server/main.ts", "nodemon --watch 'server/**/*.ts' --exec tsx server/main.ts", "npm run serve:prod", "node --test server/main.ts", "pm2-runtime ecosystem.config.js", "node -e \"require('./server/main.ts')\""]) {
      const why = low({ "package.json": pkg({ scripts: { start } }), "server/main.ts": "" }, "server/main.ts");
      expect(why, start).toContain("its start script is not a single command that runs a source file");
      expect(why, start).not.toContain("not a source file in the scan");
    }
    expect(full({ "package.json": pkg({ scripts: { start: "cross-env NODE_ENV=production node \"./dist/index.js\"" } }), "src/index.ts": "" }, "src/index.ts")).toContain("src/index.ts, the package's production entry (package.json start script)");
    expect(full({ "package.json": pkg({ scripts: { start: "deno run --allow-net --config deno.json server/main.ts" } }), "server/main.ts": "" }, "server/main.ts")).toBeDefined();
    expect(full({ "package.json": pkg({ scripts: { start: "pm2 start server/main.ts" } }), "server/main.ts": "" }, "server/main.ts")).toBeDefined();
  });
  it("states only what is true of each declaration in the Low reason", () => {
    const withStart = low({ "package.json": pkg({ scripts: { start: "vite" } }), "server.js": "" }, "elsewhere.js");
    expect(withStart).not.toContain("has no start script");
    expect(withStart).not.toContain("there is no server.js");
    expect(withStart).toContain("its start script is not a single command");
    const noStart = low({ "package.json": pkg() }, "elsewhere.js");
    expect(noStart).toContain("package.json has no start script and there is no server.js for npm's default start");
  });
});

// GitLab !339 339-S3-1: imports are read once per file and every followed import is charged, so a file of
// thousands of identical imports costs the same however many trees walk through it, and the budget counts it.
describe("route-tree evidence charges imports followed and declarations read (GitLab !339 339-S3-1)", () => {
  const hubTrees = (trees: number, duplicates: number): { tree: Tree; paths: string[]; reads: () => number } => {
    const files: Record<string, string> = { "lib/hub.ts": "", "lib/leaf.ts": "" };
    let reads = 0;
    const hubEdges = new Proxy(Array.from({ length: duplicates }, () => "lib/leaf.ts"), {
      get(target, key, receiver) {
        if (typeof key === "string" && /^\d+$/.test(key)) reads += 1;
        return Reflect.get(target, key, receiver) as unknown;
      },
    });
    const imports: Record<string, string[]> = { "lib/hub.ts": hubEdges };
    const paths: string[] = [];
    for (let i = 0; i < trees; i += 1) {
      files[`p${i}/next.config.js`] = "";
      files[`p${i}/app/page.tsx`] = "";
      files[`p${i}/app/scripts/x.ts`] = CRED;
      imports[`p${i}/app/page.tsx`] = ["lib/hub.ts", `p${i}/app/scripts/x.ts`];
      paths.push(`p${i}/app/scripts/x.ts`);
    }
    return { tree: { files, imports }, paths, reads: () => reads };
  };

  it("reads a file's repeated imports once, however many trees walk through it", () => {
    const work = (trees: number): number => {
      const { tree, paths, reads } = hubTrees(trees, 2000);
      const framework = routeTreeFramework(source(tree));
      for (const path of paths) expect(downgradesAsNonShipping(path, false, framework), path).toBe(false);
      return reads();
    };
    expect(work(5)).toBe(2000);
    expect(work(50)).toBe(2000);
  });

  it("charges the imports a walk follows, so a hub of repeated imports spends the budget", () => {
    const { tree, paths } = hubTrees(3, 1000);
    const framework = routeTreeFramework(source(tree), undefined, 500);
    expect(downgradesAsNonShipping(paths[0]!, false, framework)).toBe(true);
    expect(frameworkNotEstablished(paths[0]!, false, framework)).toContain("the scan's budget for this evidence (500 steps");
  });

  it("charges declared entries and keeps each once", () => {
    const bin: Record<string, string> = {};
    for (let i = 0; i < 2000; i += 1) bin[`cmd${i}`] = "src/cli.ts";
    const tree = { files: { "package.json": JSON.stringify({ bin, dependencies: { express: "4.19.2" } }), "src/cli.ts": "", "src/server/test/key.ts": CRED }, imports: { "src/cli.ts": ["src/server/test/key.ts"] } };
    expect(answer(tree, "src/server/test/key.ts")).toBe("FULL");
    expect(shippingDespitePath("src/server/test/key.ts", false, routeTreeFramework(source(tree)))).toContain("src/cli.ts, the package's production entry (package.json bin)");
    const capped = routeTreeFramework(source(tree), undefined, 100);
    expect(downgradesAsNonShipping("src/server/test/key.ts", false, capped)).toBe(true);
    expect(frameworkNotEstablished("src/server/test/key.ts", false, capped)).toContain("the scan's budget for this evidence (100 steps");
  });
});

// GitLab !339 fix round 4. 339-R4-1: an operand is a script file only when its shape proves it: a path with a
// `/` or a name with a source extension, and not a package.json script name. Runners (`node --run`), task names
// (`bun run server`, `bun server`) and process-manager arguments (`pm2-runtime start …`, `pm2 -i max`) name no
// entry. The twins are the reviewer's (scratchpad mr339-r4-defect/probe-r4-real.mts): each keeps main's Low.
describe("a runner, task name or process-manager argument is not a script file (GitLab !339 339-R4-1)", () => {
  const FIXTURE = "server/fixtures/users.ts";
  const tree = (scripts: Record<string, string>, extra: Record<string, string>, importer: string): Tree => ({
    files: { "package.json": JSON.stringify({ name: "app", scripts, dependencies: { express: "4.19.2" } }), [FIXTURE]: CRED, ...extra },
    imports: { [importer]: [FIXTURE] },
  });
  it("keeps Low for node --run, bun run, a bare bun task and pm2-runtime start with an ecosystem file", () => {
    const cases: [string, Tree][] = [
      ["node --run server", tree({ start: "node --run server", server: "vite" }, { "server/index.ts": "" }, "server/index.ts")],
      ["node --run=server", tree({ start: "node --run=server", server: "vite" }, { "server/index.ts": "" }, "server/index.ts")],
      // --run always names a package.json script, even when the name looks like a file.
      ["node --run src/serve.ts", tree({ start: "node --run src/serve.ts" }, { "src/serve.ts": "" }, "src/serve.ts")],
      ["bun run server", tree({ start: "bun run server", server: "bun --watch server/index.ts" }, { "server/index.ts": "" }, "server/index.ts")],
      ["bun server", tree({ start: "bun server" }, { "server/index.ts": "" }, "server/index.ts")],
      ["node server", tree({ start: "node server" }, { "server/index.ts": "" }, "server/index.ts")],
      ["pm2-runtime start ecosystem.config.js", tree({ start: "pm2-runtime start ecosystem.config.js" }, { "start.ts": "", "ecosystem.config.js": "" }, "start.ts")],
      ["pm2 start npm -- start", tree({ start: "pm2 start npm -- start" }, { "npm.ts": "", "start.ts": "" }, "start.ts")],
      // bun runs a package.json script of that name before a file, even a file-shaped name.
      ["bun run server.ts (a script name)", tree({ start: "bun run server.ts", "server.ts": "vite" }, { "server.ts": "" }, "server.ts")],
    ];
    for (const [label, t] of cases) {
      expect(answer(t, FIXTURE), label).toBe("LOW");
      expect(frameworkNotEstablished(FIXTURE, false, routeTreeFramework(source(t))), label).toContain("its start script is not a single command that runs a source file");
    }
  });
  it("still raises on a file-shaped operand, and reads pm2's -i value as a value", () => {
    expect(answer(tree({ start: "bun run ./server/index.ts" }, { "server/index.ts": "" }, "server/index.ts"), FIXTURE)).toBe("FULL");
    expect(answer(tree({ start: "node dist/index.js" }, { "src/index.ts": "" }, "src/index.ts"), FIXTURE)).toBe("FULL");
    const pm2 = tree({ start: "pm2 start -i max server/index.js" }, { "server/index.js": "", "max.ts": "" }, "server/index.js");
    expect(answer(pm2, FIXTURE)).toBe("FULL");
    expect(shippingDespitePath(FIXTURE, false, routeTreeFramework(source(pm2)))).toContain("server/index.js, the package's production entry (package.json start script)");
    expect(answer({ ...pm2, imports: { "max.ts": [FIXTURE] } }, FIXTURE)).toBe("LOW");
  });
});

// 339-S4-1: the Low reason quotes no target-chosen text at unbounded length and no Docker stage name at all.
describe("the Low reason has a fixed length and quotes no target-chosen names (GitLab !339 339-S4-1)", () => {
  const base = { "package.json": JSON.stringify({ name: "app", dependencies: { express: "4.19.2" } }), "server/test/key.ts": CRED };
  const why = (files: Record<string, string>): string => frameworkNotEstablished("server/test/key.ts", false, routeTreeFramework(source({ files: { ...base, ...files } }))) ?? "";
  it("states one fact for any number of unrecognised Procfile web lines", () => {
    const reason = why({ Procfile: "web: x\n".repeat(Math.floor((CONFIG_READ_MAX_BYTES - 64) / 7)) });
    expect(reason.length).toBeLessThan(1500);
    expect(reason.split("its web process is not a single command").length - 1).toBe(1);
  });
  it("never prints a Docker stage name, however long or token-shaped", () => {
    for (const name of ["ghp_fakestagetoken0123456789abcdefghijkl-dev", `${"a".repeat(250_000)}-dev`, "x\u001b[31m\u0007<script>alert(1)</script>/users/someone/.ssh/id_rsa-dev"]) {
      const reason = why({ Dockerfile: `FROM node:20 AS ${name}\nCMD ["node", "dev.js"]\n` });
      expect(reason).toContain("the final stage of Dockerfile is named like a test or development stage");
      expect(reason.length).toBeLessThan(1500);
      for (const piece of ["ghp_", "aaaaaaaaaa", "\u001b", "\u0007", "<script>", "/users/someone"]) expect(reason, JSON.stringify(name.slice(0, 40))).not.toContain(piece);
    }
  });
});

// GitLab !339 fix round 5, 339-R5-1: an option the parser does not know may take the next word as its value,
// so after one the operand is read only as written with a source extension (no added extension, no
// `<dir>/index`), and bun's --filter runs a workspace's package script, never a file. The workspace case is the
// reviewer's B2 (scratchpad mr339-r5-defect/probe-r5b.mts).
describe("a folder after an unrecognised option is not a script, and bun --filter names none (GitLab !339 339-R5-1)", () => {
  const FIXTURE = "server/fixtures/users.ts";
  const app = (start: string, extra: Record<string, string>, importer: string): Tree => ({
    files: { "package.json": JSON.stringify({ name: "app", scripts: { start }, dependencies: { express: "4.19.2" } }), [FIXTURE]: CRED, ...extra },
    imports: { [importer]: [FIXTURE] },
  });
  it("B2: bun --filter ./packages/api start in a workspace keeps Low, and so does bun --filter=api with a file-shaped word", () => {
    const workspace = (start: string): Tree => ({
      files: {
        "package.json": JSON.stringify({ name: "root", workspaces: ["packages/*"], scripts: { start }, dependencies: { express: "4.19.2" } }),
        "packages/api/package.json": JSON.stringify({ name: "api", scripts: { start: "vite" } }),
        "packages/api/index.ts": "",
        "server/index.ts": "",
        [FIXTURE]: CRED,
      },
      imports: { "packages/api/index.ts": [FIXTURE], "server/index.ts": [FIXTURE] },
    });
    for (const start of ["bun --filter ./packages/api start", "bun run --filter ./packages/api start", "bun --filter=api server/index.ts", "bun -F api server/index.ts"]) {
      expect(answer(workspace(start), FIXTURE), start).toBe("LOW");
    }
  });
  it("keeps Low for a folder after an unrecognised option, in each runtime family", () => {
    const withServer = { "server/index.ts": "", "dist/app.js": "" };
    for (const start of ["node --diagnostic-dir ./server dist/app.js", "node --env-file-if-exists ./server dist/app.js", "tsx --inspect-wait ./server", "ts-node --scope-dir ./server dist/app.js", "bun --smol ./server", "deno run --unstable-x ./server", "pm2 start --log ./server dist/app.js", "pm2-runtime --raw ./server"]) {
      expect(answer(app(start, withServer, "server/index.ts"), FIXTURE), start).toBe("LOW");
      expect(frameworkNotEstablished(FIXTURE, false, routeTreeFramework(source(app(start, withServer, "server/index.ts")))), start).toContain("its start script is not a single command that runs a source file");
    }
  });
  it("still raises for a folder the runtime runs directly, and for a source file after an unrecognised valueless option", () => {
    for (const start of ["node ./server", "node -- ./server", "node './server'"]) {
      expect(answer(app(start, { "server/index.ts": "" }, "server/index.ts"), FIXTURE), start).toBe("FULL");
    }
    expect(answer(app("node --enable-source-maps dist/index.js", { "src/index.ts": "" }, "src/index.ts"), FIXTURE)).toBe("FULL");
  });
});

// GitLab !339 final round (operator-approved wording): the Nuxt reason names the folder that holds the
// configuration it cites, not the folder that holds server/ (the acceptance verifier's [nuxt-src] probe).
describe("the Nuxt reason names the folder of the configuration it cites (GitLab !339)", () => {
  it("says the scan root for a root nuxt.config.ts with the code under src/, and keeps the text where the two folders agree", () => {
    const srcLayout = shippingDespitePath("src/server/api/test/x.ts", false, routeTreeFramework(source({ files: { "nuxt.config.ts": "", "src/server/api/test/x.ts": CRED } })));
    expect(srcLayout).toContain("Nitro serves every file under src/server/api/, and nuxt.config.ts configures the scan root as a Nuxt project.");
    expect(srcLayout).not.toContain("configures src as");
    const srcConfig = shippingDespitePath("src/server/api/test/x.ts", false, routeTreeFramework(source({ files: { "src/nuxt.config.ts": "", "src/server/api/test/x.ts": CRED } })));
    expect(srcConfig).toContain("and src/nuxt.config.ts configures src as a Nuxt project.");
    const rootLayout = shippingDespitePath("server/api/test/x.ts", false, routeTreeFramework(source({ files: { "nuxt.config.ts": "", "server/api/test/x.ts": CRED } })));
    expect(rootLayout).toBe("Kept at full severity (GitLab #1993): although a folder name reads as test or tooling code, server/api/test/x.ts is a Nuxt server handler: Nitro serves every file under server/api/, and nuxt.config.ts configures the scan root as a Nuxt project.");
  });

  // GitLab !339 339-R7-1: the folder comes from where the evidence was found, not from cutting the evidence
  // text at its first space, which split a folder named with a space.
  it("names a folder whose name holds a space whole", () => {
    const spaced = shippingDespitePath("my app/server/api/test/x.ts", false, routeTreeFramework(source({ files: { "my app/nuxt.config.ts": "", "my app/server/api/test/x.ts": CRED } })));
    expect(spaced).toContain("Nitro serves every file under my app/server/api/, and my app/nuxt.config.ts configures my app as a Nuxt project.");
  });

  it("names a nested folder whose name holds a space whole", () => {
    const nested = shippingDespitePath("apps/my site/server/api/test/x.ts", false, routeTreeFramework(source({ files: { "apps/my site/nuxt.config.ts": "", "apps/my site/server/api/test/x.ts": CRED } })));
    expect(nested).toContain("and apps/my site/nuxt.config.ts configures apps/my site as a Nuxt project.");
  });

  it("names a spaced folder whole when a nuxt dependency is the evidence", () => {
    const dependency = shippingDespitePath("my app/server/api/test/x.ts", false, routeTreeFramework(source({ files: { "my app/package.json": JSON.stringify({ dependencies: { nuxt: "3.0.0" } }), "my app/server/api/test/x.ts": CRED } })));
    expect(dependency).toContain("and my app/package.json (dependency nuxt) configures my app as a Nuxt project.");
  });
});
