import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterAll, describe, expect, it, vi } from "vitest";
import { detectAppRouterFindings } from "./detectors/app-router.js";
import { SOURCE_FILE, SOURCE_LANGUAGES, sourceLanguage, type SourceLanguage } from "./detectors/load-sources.js";
import { isUnsupportedJourneyConfig, JOURNEY_ADAPTER_REGISTRY, matchJourneyConfigs } from "./journey-adapter-registry.js";
import { detectTestRunner } from "./mutation-scan.js";
import { filePathToRoute, type DiscoveredRoute } from "./pentest/discovery.js";
import { openApiToRoutes } from "./pentest/openapi-routes.js";
import { prismaPathRows } from "./pentest/scope-ledger.js";
import { inventoryOsvInputs } from "./scan/dependencies.js";
import { FRAMEWORK_LABELS, ORM_LABELS, type TargetFramework, type TargetOrm } from "./scan/framework-detect.js";
import { checkInfrastructureScope } from "./scan/infra-scope.js";
import { UNANALYSED_LANGUAGES } from "./scan/language-coverage.js";
import { architectureFindings } from "./scan/mechanical-architecture.js";
import { sourcePopulationReceipt } from "./scan/polyglot-quality.js";
import { SFC_LANGUAGES } from "./scan/sfc-coverage.js";
import { SUPPORTED_STACKS, type StackCategory, type StackStatus } from "./supported-stacks.js";

vi.mock("./detectors/common.js", async (original) => (await import("./cli/shared-tree-test-support.js")).onSharedTree(await original()));

// GitLab #2895: the public site states which stacks Harvey tests from src/supported-stacks.ts. Each block below
// reads the scanner code a category describes and fails when a code set gains or loses a member, or a row's status
// stops matching what the code does with it, until the registry says so.

const roots: string[] = [];
afterAll(() => { for (const root of roots) rmSync(root, { recursive: true, force: true }); });

function tempTree(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), "harvey-stacks-"));
  roots.push(root);
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  }
  return root;
}

function category(id: string): StackCategory {
  const found = SUPPORTED_STACKS.categories.find((entry) => entry.id === id);
  if (!found) throw new Error(`no registry category ${id}`);
  return found;
}

const sorted = (values: Iterable<string>): string[] => [...new Set(values)].sort();
const keysOf = (entry: StackCategory, status?: StackStatus): string[] =>
  sorted(entry.items.filter((item) => !status || item.status === status).flatMap((item) => item.keys));
/** The status of the one row that names `key`; two rows naming one key is itself a failure. */
function statusOf(entry: StackCategory, key: string): StackStatus {
  const rows = entry.items.filter((item) => item.keys.includes(key));
  expect(rows.map((row) => row.name), `${entry.id}: rows naming ${key}`).toHaveLength(1);
  return rows[0]!.status;
}

describe("supported-stacks registry shape", () => {
  it("names every category once and gives every row a name, a status and a note", () => {
    expect(SUPPORTED_STACKS.categories.map((entry) => entry.id)).toEqual([
      "languages", "data-layers", "boundary-frameworks", "live-pen-test", "mutation-runners", "end-to-end", "lockfiles", "infrastructure",
    ]);
    for (const entry of SUPPORTED_STACKS.categories) {
      expect(entry.items.length, entry.id).toBeGreaterThan(0);
      for (const item of entry.items) {
        expect(item.keys.length, `${entry.id}: ${item.name}`).toBeGreaterThan(0);
        expect(item.note.trim(), `${entry.id}: ${item.name}`).not.toBe("");
      }
    }
  });

  it("names each paid clause exactly once in the text whose mark it places", () => {
    const once = (text: string, clause: string): number => text.split(clause).length - 1;
    for (const entry of SUPPORTED_STACKS.categories) {
      for (const clause of entry.paidTitle ?? []) expect(once(entry.title, clause), `${entry.id}: ${clause}`).toBe(1);
      for (const clause of entry.paidSummary ?? []) expect(once(entry.summary, clause), `${entry.id}: ${clause}`).toBe(1);
      for (const item of entry.items) for (const clause of item.paidNote ?? []) expect(once(item.note, clause), `${item.name}: ${clause}`).toBe(1);
    }
  });
});

describe("languages: the loader, the M5 population receipt, M1-LANG-00 and M1-SFC-00", () => {
  const languages = category("languages");
  // One sample path per identified language; a language added to SOURCE_LANGUAGES fails here until it has one.
  const SAMPLE: Record<SourceLanguage, string> = {
    "javascript/typescript": "a.ts", python: "a.py", go: "a.go", rust: "a.rs", csharp: "a.cs", c: "a.c", cpp: "a.cpp",
  };
  const loaderExtensions = sorted(/^\\\.\((.*)\)\$$/.exec(SOURCE_FILE.source)![1]!.split("|"));

  it("lists exactly the code's languages, extensions and component formats", () => {
    expect(sorted(Object.keys(SAMPLE))).toEqual(sorted(SOURCE_LANGUAGES));
    expect(keysOf(languages)).toEqual(sorted([
      ...SOURCE_LANGUAGES, ...loaderExtensions, ...Object.values(UNANALYSED_LANGUAGES), ...Object.values(SFC_LANGUAGES),
    ]));
    const jsRow = languages.items.find((item) => item.keys.includes("javascript/typescript"))!;
    expect(sorted(jsRow.keys.filter((key) => key !== "javascript/typescript"))).toEqual(loaderExtensions);
  });

  it("gives each identified language the status the M5 population receipt gives it", () => {
    const receipt = sourcePopulationReceipt("M5", SOURCE_LANGUAGES.map((language) => {
      expect(sourceLanguage(SAMPLE[language])).toBe(language);
      return { path: SAMPLE[language], text: "x\n" };
    }));
    const expected: Record<string, StackStatus> = { examined: "full", partial: "partial", "not-assessed": "named-not-assessed" };
    for (const row of receipt.populations) expect(statusOf(languages, row.language), row.language).toBe(expected[row.status]);
  });

  it("calls only languages the loader never reads named-not-assessed, and never parses a component file", () => {
    for (const [extension, name] of [...Object.entries(UNANALYSED_LANGUAGES), ...Object.entries(SFC_LANGUAGES)]) {
      expect(SOURCE_FILE.test(`a${extension}`), extension).toBe(false);
      const row = languages.items.find((item) => item.keys.includes(name));
      expect(row, `no languages row names ${name}`).toBeDefined();
      if (row && !row.keys.some((key) => (SOURCE_LANGUAGES as readonly string[]).includes(key))) expect(row.status, name).toBe("named-not-assessed");
    }
  });
});

describe("data layers: ORM_LABELS and the M1-ARCH rows", () => {
  const layers = category("data-layers");
  const orms = Object.keys(ORM_LABELS) as Exclude<TargetOrm, "unknown">[];

  it("lists exactly the recognised data layers", () => {
    expect(keysOf(layers)).toEqual(sorted(orms));
  });

  it("gives each data layer the status its architecture row states", () => {
    for (const orm of orms) {
      const rows = architectureFindings(orm);
      const status: StackStatus = rows.some((row) => /\bDID run\b/.test(row.evidence))
        ? "partial"
        : rows.some((row) => /not assessed/i.test(row.title)) ? "named-not-assessed" : "full";
      expect(statusOf(layers, orm), orm).toBe(status);
    }
  });

  it("says database-level checks run only where the architecture rows leave the RLS tier in place", () => {
    // Each recognised data layer but Supabase is routed to the app-layer tier, with a row saying it has no DB-level RLS.
    const databaseLevel = orms.filter((orm) => !architectureFindings(orm).some((row) => /no DB-level RLS/.test(row.taxonomy)));
    expect(layers.summary).toContain(`run only on ${databaseLevel.map((orm) => ORM_LABELS[orm]).join(" and ")} projects`);
    expect(layers.summary).toContain("PostgreSQL included, gets no database-level checks");
  });
});

describe("app frameworks: FRAMEWORK_LABELS and the M9 boundary pass", () => {
  const frameworks = category("boundary-frameworks");
  const recognised = (Object.keys(FRAMEWORK_LABELS) as TargetFramework[]).filter((framework) => framework !== "other");

  // Every data layer the pass can be handed: each recognised ORM, `unknown`, and none at all (tests, legacy callers).
  const dataLayers = [...Object.keys(ORM_LABELS), "unknown"] as TargetOrm[];
  const passStatus = (framework: TargetFramework, orm: TargetOrm | undefined): StackStatus => {
    const taxonomies = detectAppRouterFindings([], framework, [], orm).map((row) => row.taxonomy);
    if (taxonomies.includes("M9 — Not assessed (framework unsupported)")) return "named-not-assessed";
    return taxonomies.some((taxonomy) => / — not assessed(?: \(|$)|Not applicable/.test(taxonomy)) ? "partial" : "full";
  };
  const RANK: StackStatus[] = ["named-not-assessed", "partial", "full"];
  const weakest = (statuses: StackStatus[]): StackStatus => RANK[Math.min(...statuses.map((status) => RANK.indexOf(status)))]!;

  it("lists exactly the recognised frameworks", () => {
    expect(keysOf(frameworks)).toEqual(sorted(recognised));
  });

  it("splits a framework's rows by data layer so that every data layer falls in exactly one of them", () => {
    for (const framework of recognised) {
      const covered = frameworks.items.filter((item) => item.keys.includes(framework)).flatMap((item) => item.dataLayers ?? dataLayers);
      expect([...covered].sort(), framework).toEqual([...dataLayers].sort());
    }
  });

  it("gives each row the weakest status the M9 pass reports over every data layer it covers", () => {
    for (const item of frameworks.items) {
      for (const framework of item.keys as TargetFramework[]) {
        const orms = (item.dataLayers ?? dataLayers) as TargetOrm[];
        const statuses = [...orms, ...(orms.includes("unknown") ? [undefined] : [])].map((orm) => passStatus(framework, orm));
        expect(item.status, `${item.name} (${framework})`).toBe(weakest(statuses));
      }
    }
  });
});

describe("live pen-test: stand-up shapes and route discovery", () => {
  const pentest = category("live-pen-test");
  const standUp = pentest.items.filter((item) => item.keys.every((key) => key in ORM_LABELS));
  // Every router a discovered route can carry; a router added to DiscoveredRoute fails the typecheck here.
  const ROUTER_SAMPLE = { app: "/x/app/api/items/route.ts", pages: "/x/pages/api/items.ts", openapi: "" } satisfies Record<DiscoveredRoute["router"], string>;

  it("partitions the data layers between the stand-up rows, and lists every route source", () => {
    expect(sorted(standUp.flatMap((item) => item.keys))).toEqual(sorted(Object.keys(ORM_LABELS)));
    expect(sorted(pentest.items.filter((item) => !standUp.includes(item)).flatMap((item) => item.keys))).toEqual(sorted(Object.keys(ROUTER_SAMPLE)));
  });

  it("calls the Prisma stand-up partial while its scope ledger lists surfaces it does not probe", () => {
    expect(statusOf(pentest, "supabase")).toBe("full");
    expect(statusOf(pentest, "prisma")).toBe(prismaPathRows().some((row) => row.status === "not probed") ? "partial" : "full");
    for (const key of Object.keys(ORM_LABELS).filter((orm) => orm !== "supabase" && orm !== "prisma")) expect(statusOf(pentest, key), key).toBe("named-not-assessed");
  });

  it("finds Next.js routes from source and other frameworks' routes only through OpenAPI", () => {
    expect(filePathToRoute(ROUTER_SAMPLE.app)).toMatchObject({ router: "app" });
    expect(filePathToRoute(ROUTER_SAMPLE.pages)).toMatchObject({ router: "pages" });
    expect(filePathToRoute("/x/app/routes/items.tsx")).toBeNull();
    const ingest = openApiToRoutes({ openapi: "3.0.0", paths: { "/items/{id}": { get: {} } } });
    expect(ingest.routes.map((route) => route.router)).toEqual(["openapi"]);
  });
});

describe("mutation runners: the Stryker scaffold's runner detection", () => {
  const runners = category("mutation-runners");
  const candidates = sorted([...keysOf(runners), "vitest", "jest", "mocha", "ava", "jasmine", "karma", "playwright", "cypress", "node:test"]);

  it("marks full exactly the runners Harvey scaffolds a mutation run for", () => {
    const scaffolded = candidates.filter((name) => detectTestRunner({ devDependencies: { [name]: "1.0.0" } })?.runner === name);
    expect(scaffolded).toEqual(keysOf(runners, "full"));
    // GitLab #3312: node:test is no dependency; its test script selects it, and its run has no per-test coverage.
    expect(keysOf(runners, "partial")).toEqual(["node:test"]);
    expect(detectTestRunner({ scripts: { test: "node --test" } })?.runner).toBe("node:test");
    for (const name of keysOf(runners, "named-not-assessed")) expect(detectTestRunner({ devDependencies: { [name]: "1.0.0" } }), name).toBeUndefined();
  });
});

describe("end-to-end suites: the journey adapter registry", () => {
  const e2e = category("end-to-end");

  it("marks full exactly the registered adapters, under their own names", () => {
    expect(keysOf(e2e, "full")).toEqual(sorted(JOURNEY_ADAPTER_REGISTRY.map((adapter) => adapter.id)));
    for (const adapter of JOURNEY_ADAPTER_REGISTRY) {
      expect(e2e.items.find((item) => item.keys.includes(adapter.id))?.name).toBe(adapter.framework);
    }
  });

  it("names only configs discovery records as an unsupported framework", () => {
    for (const config of keysOf(e2e, "named-not-assessed")) {
      expect(isUnsupportedJourneyConfig(config), config).toBe(true);
      expect(matchJourneyConfigs(config, ""), config).toEqual([]);
    }
  });
});

describe("lockfiles: the OSV input inventory", () => {
  const lockfiles = category("lockfiles");
  const candidates = sorted([...keysOf(lockfiles), "deno.lock", "packages.lock.json", "Pipfile.lock", "go.sum", "mix.lock"]);

  it("selects exactly the full rows' lockfiles and reports every named one as unsupported", () => {
    const root = tempTree(Object.fromEntries(candidates.map((name, index) => [`p${index}/${name}`, ""])));
    const inventory = inventoryOsvInputs(root, candidates.map((name, index) => `p${index}/${name}`));
    const disposition = new Map(inventory.inputs.map((input) => [input.path.replace(/^p\d+\//, ""), input.disposition]));
    expect(sorted([...disposition].filter(([, value]) => value === "selected").map(([name]) => name))).toEqual(keysOf(lockfiles, "full"));
    for (const name of keysOf(lockfiles, "named-not-assessed")) expect(disposition.get(name), name).toBe("unsupported");
  });
});

describe("infrastructure code: INFRA-SCOPE-00", () => {
  const infra = category("infrastructure");

  it("names Compose as checked and exactly the other infrastructure kinds as not assessed (GitLab #3102)", () => {
    const root = tempTree({
      "Dockerfile": "FROM node:24\n",
      "compose.yaml": "services: {}\n",
      "infra/main.tf": "terraform {}\n",
      "chart/Chart.yaml": "name: app\n",
      "k8s/deploy.yaml": "apiVersion: apps/v1\nkind: Deployment\n",
    });
    const [row] = checkInfrastructureScope(root);
    const [checked, unread] = row!.evidence.split("Found and NOT assessed: ");
    const kinds = (text: string | undefined) => sorted([...(text ?? "").matchAll(/(?:^|: |; )([^:;]+): \d+ files?/g)].map((match) => match[1]!));
    expect(kinds(unread)).toEqual(keysOf(infra, "named-not-assessed"));
    expect(kinds(checked)).toEqual(keysOf(infra, "full"));
    expect(keysOf(infra, "full")).toEqual(["Container orchestration (Compose)"]);
  });
});
