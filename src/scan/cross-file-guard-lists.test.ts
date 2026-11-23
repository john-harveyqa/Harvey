import { describe, expect, it } from "vitest";
import { crossFileMutatedGuardLists, crossFilePathBuilders, type GuardListSource } from "./cross-file-guard-lists.js";

const LIST = { path: "src/types.ts", text: 'export const FIELD_TYPES = new Set(["text", "email"]);\n' };
const importer = (text: string, path = "src/plugin.ts"): GuardListSource => ({ path, text });
const affected = (files: GuardListSource[]): [string, string[]][] => [...crossFileMutatedGuardLists(files)];

describe("crossFileMutatedGuardLists (GitLab #1678)", () => {
  it("names an exported list that an importing file widens, once per exporter", () => {
    expect(affected([LIST, importer('import { FIELD_TYPES } from "./types";\nFIELD_TYPES.add("image");\n')])).toEqual([["src/types.ts", ["FIELD_TYPES"]]]);
  });

  it.each([
    ["push on an array export", 'export const KINDS = ["a"];\n', 'import { KINDS } from "./types";\nKINDS.push("image");\n', "KINDS"],
    ["unshift", 'export const KINDS = ["a"];\n', 'import { KINDS } from "./types";\nKINDS.unshift("image");\n', "KINDS"],
    ["splice", 'export const KINDS = ["a"];\n', 'import { KINDS } from "./types";\nKINDS.splice(0, 0, "image");\n', "KINDS"],
    ["fill", 'export const KINDS = ["a"];\n', 'import { KINDS } from "./types";\nKINDS.fill("image");\n', "KINDS"],
    ["index assignment", 'export const KINDS = ["a"];\n', 'import { KINDS } from "./types";\nKINDS[1] = "image";\n', "KINDS"],
    ["Object.assign", 'export const KINDS = ["a"];\n', 'import { KINDS } from "./types";\nObject.assign(KINDS, ["image"]);\n', "KINDS"],
    ["optional chaining", 'export const KINDS = new Set(["a"]);\n', 'import { KINDS } from "./types";\nKINDS?.add("image");\n', "KINDS"],
    ["non-null assertion", 'export const KINDS = new Set(["a"]);\n', 'import { KINDS } from "./types";\nKINDS!.add("image");\n', "KINDS"],
    ["import alias", 'export const KINDS = new Set(["a"]);\n', 'import { KINDS as K } from "./types";\nK.add("image");\n', "KINDS"],
    ["namespace import", 'export const KINDS = new Set(["a"]);\n', 'import * as t from "./types";\nt.KINDS.add("image");\n', "KINDS"],
    ["typed export", 'export const KINDS: Set<string> = new Set(["a"]);\n', 'import { KINDS } from "./types";\nKINDS.add("image");\n', "KINDS"],
    ["extension in the specifier", 'export const KINDS = ["a"];\n', 'import { KINDS } from "./types.js";\nKINDS.push("image");\n', "KINDS"],
    ["path alias naming the exporter", 'export const KINDS = ["a"];\n', 'import { KINDS } from "@/types";\nKINDS.push("image");\n', "KINDS"],
  ])("reads %s", (_label, exporterText, importerText, name) => {
    expect(affected([{ path: "src/types.ts", text: exporterText }, importer(importerText)])).toEqual([["src/types.ts", [name]]]);
  });

  it.each([
    ["an importer that only reads the list", 'import { FIELD_TYPES } from "./types";\nexport const ok = (t: string) => FIELD_TYPES.has(t);\n'],
    ["a mutation inside a comment", 'import { FIELD_TYPES } from "./types";\n// FIELD_TYPES.add("image");\n/* FIELD_TYPES.push("x") */\n'],
    ["a same-named list from another module", 'import { FIELD_TYPES } from "./other";\nFIELD_TYPES.add("image");\n'],
    ["a local list with the same name", 'const FIELD_TYPES = new Set();\nFIELD_TYPES.add("image");\n'],
    ["a mutation of a different imported name", 'import { OTHER } from "./types";\nOTHER.add("image");\n'],
    ["a narrowing call", 'import { FIELD_TYPES } from "./types";\nFIELD_TYPES.delete("text");\nFIELD_TYPES.clear();\n'],
    ["a comparison that is not an index assignment", 'import { FIELD_TYPES } from "./types";\nif (FIELD_TYPES[0] == "x") {}\n'],
  ])("stays silent for %s", (_label, importerText) => {
    expect(affected([LIST, importer(importerText)])).toEqual([]);
  });

  it("does not count a file mutating its own export, and ignores exports that are not literal lists", () => {
    expect(affected([{ path: "src/types.ts", text: `${LIST.text}FIELD_TYPES.add("image");\n` }])).toEqual([]);
    expect(affected([
      { path: "src/types.ts", text: "export const FIELD_TYPES = buildTypes();\nexport const FROZEN = Object.freeze([\"a\"]);\n" },
      importer('import { FIELD_TYPES, FROZEN } from "./types";\nFIELD_TYPES.add("image");\nFROZEN.push("x");\n'),
    ])).toEqual([]);
  });

  it("resolves a relative specifier against the importer's directory", () => {
    const deep = { path: "src/a/types.ts", text: LIST.text };
    expect(affected([deep, importer('import { FIELD_TYPES } from "../a/types";\nFIELD_TYPES.add("image");\n', "src/b/plugin.ts")])).toEqual([["src/a/types.ts", ["FIELD_TYPES"]]]);
    expect(affected([deep, importer('import { FIELD_TYPES } from "./types";\nFIELD_TYPES.add("image");\n', "src/b/plugin.ts")])).toEqual([]);
  });

  it("resolves an index module", () => {
    const barrel = { path: "src/types/index.ts", text: LIST.text };
    expect(affected([barrel, importer('import { FIELD_TYPES } from "./types";\nFIELD_TYPES.add("image");\n')])).toEqual([["src/types/index.ts", ["FIELD_TYPES"]]]);
  });
});

describe("crossFilePathBuilders (GitLab #1746)", () => {
  const OTHER = { path: "app/utils/other.ts", text: "export function other(id: string) { return `/y/${id}`; }\n" };
  const verdict = (builders: string, use: string, chain: string, extra: GuardListSource[] = []): boolean | undefined => {
    const files = [{ path: "app/utils/path.ts", text: builders }, { path: "app/routes/new.ts", text: use }, ...extra];
    return crossFilePathBuilders(files, ["app/routes/new.ts"]).get("app/routes/new.ts")?.get(chain);
  };
  const callA = (builders: string): boolean | undefined =>
    verdict(builders, 'import { path } from "../utils/path";\nexport const go = (v: string) => path.to.a(v);\n', "call:path.to.a", [OTHER]);

  it.each([
    ["a template with a literal path head", "export const path = { to: { a: (id: string) => `/x/a/${id}` } };"],
    ["a concatenation onto a literal path head", 'export const path = { to: { a: (id: string) => "/x/a/" + id } };'],
    ["a head through a module const", 'const x = "/x";\nexport const path = { to: { a: (id: string) => `${x}/a/${id}` } };'],
    ["generatePath from react-router over a path head", 'import { generatePath } from "react-router";\nconst x = "/x";\nexport const path = { to: { a: (id: string) => generatePath(`${x}/a/${id}`) } };'],
    ["an object method", 'export const path = { to: { a(id: string) { return "/x/a/" + id; } } };'],
    ["a block body whose every return is same-origin, one a fragment", 'export const path = { to: { a: (id: string) => { if (!id) return "#"; return `/x/${id}`; } } };'],
    ["a shorthand member naming a module function", "function a(id: string) { return `/x/${id}`; }\nexport const path = { to: { a } };"],
    ["a member naming a builder of a third module", 'import { other } from "./other";\nexport const path = { to: { a: other } };'],
    ["a template headed by a builder of a third module", 'import { other } from "./other";\nexport const path = { to: { a: (id: string) => `${other(id)}?tab=1` } };'],
    ["a query-only head", "export const path = { to: { a: (q: string) => `?q=${q}` } };"],
    ["an `as const` object", "export const path = { to: { a: (id: string) => `/x/${id}` } } as const;"],
  ])("reads %s as same-origin", (_label, builders) => {
    expect(callA(builders)).toBe(true);
  });

  it.each([
    ["an argument-first head", "export const path = { to: { a: (t: string) => `${t}?from=x` } };"],
    ["a lone `/` before the argument", "export const path = { to: { a: (id: string) => `/${id}` } };"],
    ["a module const `/` before the argument", 'const root = "/";\nexport const path = { to: { a: (id: string) => `${root}${id}` } };'],
    ["a `/` before another same-origin builder (`//y`)", 'import { other } from "./other";\nexport const path = { to: { a: (id: string) => "/" + other(id) } };'],
    ["a double slash", "export const path = { to: { a: (id: string) => `//cdn/${id}` } };"],
    ["an absolute URL", 'export const path = { to: { a: (id: string) => "https://x.example/" + id } };'],
    ["generatePath from another module", 'import { generatePath } from "./mine";\nexport const path = { to: { a: (id: string) => generatePath(`/x/${id}`) } };'],
    ["generatePath over an argument head", 'import { generatePath } from "react-router";\nexport const path = { to: { a: (t: string) => generatePath(`${t}/x`) } };'],
    ["generatePath over a query head", 'import { generatePath } from "react-router";\nexport const path = { to: { a: (t: string) => generatePath(`?${t}`) } };'],
    ["one return that is not same-origin", "export const path = { to: { a: (id: string) => { if (id) return `/x/${id}`; return id; } } };"],
    ["a block with no return", "export const path = { to: { a: (id: string) => { console.log(id); } } };"],
    ["a parameter that shadows a module const", 'const x = "/x";\nexport const path = { to: { a: (x: string) => `${x}/a` } };'],
    ["an object holding a spread", "const more = { b: 1 };\nexport const path = { to: { a: (id: string) => `/x/${id}`, ...more } };"],
    ["a duplicate key", "export const path = { to: { a: (id: string) => `/x/${id}`, a: (t: string) => t } };"],
    ["a getter", "export const path = { to: { get a() { return (t: string) => t; } } };"],
    ["a builder that is not exported", "const path = { to: { a: (id: string) => `/x/${id}` } };\nexport const unrelated = 1;"],
    ["a builder exported through an export list", "const path = { to: { a: (id: string) => `/x/${id}` } };\nexport { path };"],
    ["a let binding", "export let path = { to: { a: (id: string) => `/x/${id}` } };"],
    ["two builders that call each other", "function b(id: string): string { return a(id); }\nfunction a(id: string): string { return b(id); }\nexport const path = { to: { a } };"],
  ])("leaves %s unresolved", (_label, builders) => {
    expect(callA(builders)).toBe(false);
  });

  // GitLab #1875: carbon's apps/erp/app/utils/path.ts `operationLabelsPdf`, the shape of the six rows the issue names.
  const CARBON_LABELS = [
    'const file = "/file";',
    "export const path = { to: { a: (id: string, { labelSize }: { labelSize?: string } = {}) => {",
    "  let url = `${file}/operation/${id}/labels.pdf`;",
    "  const params = new URLSearchParams();",
    '  if (labelSize) params.append("labelSize", labelSize);',
    "  const queryString = params.toString();",
    "  return queryString ? `${url}?${queryString}` : url;",
    "} } };",
  ].join("\n");

  it.each([
    ["a local `let` headed by a module const, returned through a conditional (carbon's label builders)", CARBON_LABELS],
    ["a local `const` with a literal head", "export const path = { to: { a: (id: string) => { const base = `/x/${id}`; return `${base}?v=1`; } } };"],
    ["a local `let` every assignment of which is same-origin", 'export const path = { to: { a(id: string) { let u = "/x"; if (id) u = `/y/${id}`; return u; } } };'],
    ["a local `let` extended with `+=`", 'export const path = { to: { a: (id: string) => { let u = "/x/"; u += id; return u; } } };'],
    ["a conditional whose two branches are same-origin", "export const path = { to: { a: (id: string) => (id ? `/x/${id}` : \"#\") } };"],
  ])("reads %s as same-origin (GitLab #1875)", (_label, builders) => {
    expect(callA(builders)).toBe(true);
  });

  it.each([
    ["a local assigned a parameter", 'export const path = { to: { a: (t: string) => { let url = "/x"; if (t) url = t; return url; } } };'],
    ["a local reassigned in a nested function", 'export const path = { to: { a: (t: string) => { let url = "/x"; const set = () => { url = t; }; set(); return url; } } };'],
    // The issue's boundary: a closure write is not followed, whatever it assigns.
    ["a local a nested function reassigns, even to a fixed path", 'export const path = { to: { a: (t: string) => { let url = `/x/${t}`; const reset = () => { url = "/x"; }; reset(); return url; } } };'],
    // `+=` leaves the text open: `"/" + t + "x"` is `//evil.examplex` for t = "/evil.example".
    ["a one-character head extended with `+=` and then a literal", 'export const path = { to: { a: (t: string) => { let u = "/"; u += t; return `${u}x`; } } };'],
    ["a local written by destructuring", 'export const path = { to: { a: (t: string) => { let url = "/x"; [url] = [t]; return url; } } };'],
    ["a local declared again in an inner block", 'export const path = { to: { a: (t: string) => { let url = "/x"; { let url = t; console.log(url); } return url; } } };'],
    ["a local in a body that calls eval", 'export const path = { to: { a: (t: string) => { let url = "/x"; eval(t); return url; } } };'],
    ["a local with no initializer", 'export const path = { to: { a: (t: string) => { let url: string; url = "/x"; return url; } } };'],
    ["a one-character head extended with `+=` (`//evil`)", 'export const path = { to: { a: (t: string) => { let u = "/"; u += t; return u; } } };'],
    ["a local written with another compound operator", 'export const path = { to: { a: (t: string) => { let u: any = "/x"; u -= 1; return u; } } };'],
    ["a conditional with one branch that is the argument", "export const path = { to: { a: (t: string) => (t.length > 1 ? `/x/${t}` : t) } };"],
  ])("leaves %s unresolved (GitLab #1875)", (_label, builders) => {
    expect(callA(builders)).toBe(false);
  });

  it("reads a builder value for a concatenation head, and never an absolute constant", () => {
    const builders = 'const x = "/x";\nexport const path = { to: { list: `${x}/list`, partner: "https://partner.example" } };';
    const use = 'import { path } from "../utils/path";\nexport const a = (q: string) => path.to.list + q;\nexport const b = (q: string) => path.to.partner + q;\n';
    expect(verdict(builders, use, "value:path.to.list")).toBe(true);
    expect(verdict(builders, use, "value:path.to.partner")).toBe(false);
  });

  it("follows a namespace import and an import alias, not a barrel re-export or a default export", () => {
    const builders = "export const path = { to: { a: (id: string) => `/x/${id}` } };\nexport default path;";
    expect(verdict(builders, 'import * as paths from "../utils/path";\nexport const go = (v: string) => paths.path.to.a(v);\n', "call:paths.path.to.a")).toBe(true);
    expect(verdict(builders, 'import { path as p } from "../utils/path";\nexport const go = (v: string) => p.to.a(v);\n', "call:p.to.a")).toBe(true);
    const barrel = { path: "app/utils/index.ts", text: 'export { path } from "./path";\n' };
    expect(verdict(builders, 'import { path } from "../utils";\nexport const go = (v: string) => path.to.a(v);\n', "call:path.to.a", [barrel])).toBe(false);
    expect(verdict(builders, 'import path from "../utils/path";\nexport const go = (v: string) => path.to.a(v);\n', "call:path.to.a")).toBe(false);
  });

  it("does not read a computed key", () => {
    const verdicts = crossFilePathBuilders([
      { path: "app/utils/path.ts", text: "export const path = { to: { a: (id: string) => `/x/${id}` } };" },
      { path: "app/routes/new.ts", text: 'import { path } from "../utils/path";\nexport const go = (k: "a", v: string) => path.to[k](v);\n' },
    ], ["app/routes/new.ts"]).get("app/routes/new.ts");
    expect([...(verdicts ?? new Map<string, boolean>())].filter(([, same]) => same)).toEqual([]);
  });

  it("reads an exported function builder whose returns are headed by another module's builder or are `#`", () => {
    const method = { path: "app/utils/method.ts", text: 'import { path } from "./path";\nexport function methodPath(kind: string, id: string) {\n  switch (kind) {\n    case "p": return `${path.to.a(id)}?m=1`;\n    default: return "#";\n  }\n}\n' };
    const use = 'import { methodPath } from "../utils/method";\nexport const go = (v: string) => methodPath("p", v);\n';
    expect(verdict("export const path = { to: { a: (id: string) => `/x/${id}` } };", use, "call:methodPath", [method])).toBe(true);
    expect(verdict("export const path = { to: { a: (t: string) => t } };", use, "call:methodPath", [method])).toBe(false);
  });

  // GitLab #2086: an alias is placed by the shared resolver from the importer's own tsconfig, so the module it
  // names is one file, and same-named files of other projects (carbon's four apps each export a `path`) do not
  // take part.
  it("reads the one module the importer's own alias names, and never reads a chain the file rebinds", () => {
    const tsconfig = { path: "tsconfig.json", text: JSON.stringify({ compilerOptions: { paths: { "~/*": ["./app/*"] } } }) };
    const erp = "export const path = { to: { a: (id: string) => `/x/${id}` } };";
    const use = 'import { path } from "~/utils/path";\nexport const go = (v: string) => path.to.a(v);\n';
    expect(verdict(erp, use, "call:path.to.a", [tsconfig, { path: "mes/app/utils/path.ts", text: "export const path = { to: { a: (t: string) => t } };" }])).toBe(true);
    expect(verdict(erp, use, "call:path.to.a", [{ path: "mes/app/utils/path.ts", text: "export const path = { to: { a: (id: string) => `/y/${id}` } };" }])).toBe(false);
    expect(verdict("export const path = { to: {} };", use, "call:path.to.a", [tsconfig])).toBe(false);
    expect(verdict("export const path = { to: { a: `/m/a` } };", use, "call:path.to.a", [tsconfig])).toBe(false);
    const nested = 'const o = "/onboarding";\nexport const path = { to: { onboarding: { company: `${o}/company` } } };';
    const useNested = 'import { path } from "~/utils/path";\nexport const go = (v: string) => path.to.onboarding.company + v;\n';
    expect(verdict(nested, useNested, "value:path.to.onboarding.company", [tsconfig])).toBe(true);
    const useLength = 'import { path } from "~/utils/path";\nexport const go = (v: string) => path.to.onboarding.length + v;\n';
    expect(verdict('export const path = { to: { onboarding: { length: "/x" } } };', useLength, "value:path.to.onboarding.length", [tsconfig])).toBe(true);
    expect(verdict('export const path = { to: { onboarding: "/x" } };', useLength, "value:path.to.onboarding.length", [tsconfig])).toBe(false);
    const rebound = 'import { path } from "../utils/path";\nexport function go(v: string) { const path = { to: { a: (t: string) => t } }; return path.to.a(v); }\n';
    expect(verdict(erp, rebound, "call:path.to.a")).toBe(false);
  });

  // GitLab #1891: a wrong module match clears a finding here, so every case below must stay unresolved.
  describe("modules the scan may not have read (GitLab #1891)", () => {
    const ERP = "export const path = { to: { a: (id: string) => `/x/${id}` } };\n";
    const at = (files: GuardListSource[], importer: string, chain = "call:path.to.a", skipped: string[] = []): boolean | undefined =>
      crossFilePathBuilders(files, [importer], skipped).get(importer)?.get(chain);
    const use = (specifier: string): string => `import { path } from "${specifier}";\nexport const go = (v: string) => path.to.a(v);\n`;

    const config = (path: string, compilerOptions: Record<string, unknown>): GuardListSource => ({ path, text: JSON.stringify({ compilerOptions }) });

    it("does not read a bare module name whose tail matches a file of the scan", () => {
      const files = [{ path: "vendor/redirect-links.ts", text: ERP }, { path: "app/go.ts", text: use("redirect-links") }];
      expect(at(files, "app/go.ts")).toBe(false);
      expect(at([files[0]!, { path: "app/go.ts", text: use("@acme/redirect-links") }], "app/go.ts")).toBe(false);
      // The same module named through an alias the project declares, or a relative path, is read.
      expect(at([files[0]!, config("tsconfig.json", { paths: { "~/*": ["./*"] } }), { path: "app/go.ts", text: use("~/vendor/redirect-links") }], "app/go.ts")).toBe(true);
      expect(at([files[0]!, { path: "app/go.ts", text: use("../vendor/redirect-links") }], "app/go.ts")).toBe(true);
    });

    // GitLab #2086's acceptance: a `baseUrl` path and a `paths` alias other than `~/` or `@/` are read.
    it("reads a builder imported through a tsconfig baseUrl path or a `#`, `$` or `@app/` alias, and not through an alias no configuration declares", () => {
      const builders = { path: "web/app/utils/path.ts", text: ERP };
      const importer = "web/app/routes/go.ts";
      expect(at([builders, config("web/tsconfig.json", { baseUrl: "app" }), { path: importer, text: use("utils/path") }], importer)).toBe(true);
      for (const [key, specifier] of [["#utils/*", "#utils/path"], ["$lib/*", "$lib/path"], ["@app/*", "@app/path"]] as const) {
        expect(at([builders, config("web/tsconfig.json", { paths: { [key]: ["./app/utils/*"] } }), { path: importer, text: use(specifier) }], importer), specifier).toBe(true);
        expect(at([builders, { path: importer, text: use(specifier) }], importer), `${specifier} undeclared`).toBe(false);
      }
      // Next.js's built-in `@/` guess is not read: only an alias the project declares is.
      expect(at([{ path: "lib/path.ts", text: ERP }, { path: "middleware.ts", text: use("@/lib/path") }], "middleware.ts")).toBe(false);
      expect(at([{ path: "src/lib/path.ts", text: ERP }, config("tsconfig.json", { paths: { "@/*": ["./src/*"] } }), { path: "middleware.ts", text: use("@/lib/path") }], "middleware.ts")).toBe(true);
    });

    it("does not read an alias whose module in the importer's project is missing or re-exports the builder (GitLab #2094's shapes)", () => {
      const erp = { path: "apps/erp/app/utils/path.ts", text: ERP };
      const appsTsconfigs = ["erp", "academy"].map((app) => config(`apps/${app}/tsconfig.json`, { paths: { "~/*": ["./app/*"] } }));
      expect(at([erp, ...appsTsconfigs, { path: "apps/academy/app/routes/go.ts", text: use("~/utils/path") }], "apps/academy/app/routes/go.ts")).toBe(false);
      expect(at([erp, ...appsTsconfigs, { path: "apps/erp/app/routes/go.ts", text: use("~/utils/path") }], "apps/erp/app/routes/go.ts")).toBe(true);
      // An alias mapped to the app root itself (`@/*` to `./*`): a sibling app's builder is not web's module.
      const rootMapped = ["web", "admin"].map((app) => config(`apps/${app}/tsconfig.json`, { paths: { "@/*": ["./*"] } }));
      const admin = { path: "apps/admin/lib/path.ts", text: ERP };
      const web = { path: "apps/web/app/go/route.ts", text: use("@/lib/path") };
      expect(at([admin, ...rootMapped, web], web.path)).toBe(false);
      // web's own module re-exports a builder that returns its argument.
      const barrel = [{ path: "apps/web/lib/path.ts", text: 'export { path } from "./path-impl";\n' }, { path: "apps/web/lib/path-impl.ts", text: "export const path = { to: { a: (t: string) => t } };\n" }];
      expect(at([admin, ...rootMapped, ...barrel, web], web.path)).toBe(false);
      expect(at([{ path: "apps/web/lib/path.ts", text: ERP }, admin, ...rootMapped, web], web.path)).toBe(true);
    });

    it("does not read an import whose file was skipped for its size", () => {
      const tsconfig = config("apps/erp/tsconfig.json", { paths: { "~/*": ["./app/*"] } });
      const files = [tsconfig, { path: "apps/erp/app/lib/utils/path.ts", text: ERP }, { path: "apps/erp/app/routes/go.ts", text: use("~/utils/path") }];
      expect(at(files, "apps/erp/app/routes/go.ts", "call:path.to.a", ["apps/erp/app/utils/path.ts"])).toBe(false);
      expect(at([...files, { path: "apps/erp/app/utils/path.ts", text: ERP }], "apps/erp/app/routes/go.ts", "call:path.to.a", ["apps/erp/app/utils/other.ts"])).toBe(true);
    });

    it("does not read a relative import that climbs above the scan root", () => {
      const files = [{ path: "utils/path.ts", text: ERP }, { path: "app/go.ts", text: use("../../utils/path") }];
      expect(at(files, "app/go.ts")).toBe(false);
      expect(at([files[0]!, { path: "app/go.ts", text: use("../utils/path") }], "app/go.ts")).toBe(true);
    });

    it.each([
      ["a head object member reassigned in its module", 'export const cfg = { base: "/x" };\nexport const path = { to: { a: (id: string) => `${cfg.base}/${id}` } };\nexport function setBase(b: string) { cfg.base = b; }\n'],
      ["a builder member reassigned in its module", "export const path = { to: { a: (id: string) => `/x/${id}` } };\npath.to.a = (t: string) => t;\n"],
      ["a builder written through an alias of its object", "export const path = { to: { a: (id: string) => `/x/${id}` } };\nconst to = path.to;\nto[\"a\"] = (t: string) => t;\n"],
      ["a builder object handed to Object.assign", "export const path = { to: { a: (id: string) => `/x/${id}` } };\nObject.assign(path.to, { a: (t: string) => t });\n"],
      ["a builder member deleted", "export const path = { to: { a: (id: string) => `/x/${id}` } };\ndelete (path.to as { a?: unknown }).a;\n"],
    ])("does not read %s", (_label, builders) => {
      expect(at([{ path: "app/utils/path.ts", text: builders }, { path: "app/routes/new.ts", text: use("../utils/path") }], "app/routes/new.ts")).toBe(false);
    });

    it("does not read a builder the importing file, or a third file, writes through", () => {
      const builders = { path: "app/utils/path.ts", text: ERP };
      const own = 'import { path } from "../utils/path";\npath.to.a = (t: string) => t;\nexport const go = (v: string) => path.to.a(v);\n';
      expect(at([builders, { path: "app/routes/new.ts", text: own }], "app/routes/new.ts")).toBe(false);
      const third = { path: "app/boot.ts", text: 'import * as paths from "./utils/path";\nexport function boot(t: string) { paths.path.to.a = () => t; }\n' };
      expect(at([builders, third, { path: "app/routes/new.ts", text: use("../utils/path") }], "app/routes/new.ts")).toBe(false);
      // A third file that only reads the builder, or writes through an unrelated object, changes nothing.
      const reader = { path: "app/boot.ts", text: 'import { path } from "./utils/path";\nconst state = { last: "" };\nexport function boot(v: string) { state.last = path.to.a(v); }\n' };
      expect(at([builders, reader, { path: "app/routes/new.ts", text: use("../utils/path") }], "app/routes/new.ts")).toBe(true);
      // GitLab #2086: a write through an alias the resolver places at the builder, or through an import it does not
      // place at all, counts; one through an import it places at another file does not.
      const aliased = { path: "app/boot.ts", text: 'import { path } from "#paths/path";\nexport function boot(t: string) { path.to.a = () => t; }\n' };
      const tsconfig = config("tsconfig.json", { paths: { "#paths/*": ["./app/utils/*"] } });
      expect(at([builders, tsconfig, aliased, { path: "app/routes/new.ts", text: use("../utils/path") }], "app/routes/new.ts")).toBe(false);
      expect(at([builders, aliased, { path: "app/routes/new.ts", text: use("../utils/path") }], "app/routes/new.ts")).toBe(false);
      const elsewhere = { path: "app/boot.ts", text: 'import { path } from "./other/path";\nexport function boot(t: string) { path.to.a = () => t; }\n' };
      expect(at([builders, { path: "app/other/path.ts", text: ERP }, elsewhere, { path: "app/routes/new.ts", text: use("../utils/path") }], "app/routes/new.ts")).toBe(true);
    });
  });

  // MR !287 fix round 2 (287-S1-1): hostile client source must not make the reader's work grow faster than the
  // file. Each case runs three sizes. The assertion is on growth between sizes (the largest may take at most 8x
  // the smallest plus a 250 ms floor, where the unfixed code grows 16x or exponentially), and on the budget
  // tripping, not on a tight absolute time, so host load scales every size alike.
  describe("hostile input (287-S1-1)", () => {
    const timed = <T>(run: () => T): { value: T; ms: number } => {
      const started = performance.now();
      const value = run();
      return { value, ms: performance.now() - started };
    };
    const linearEnough = (small: number, large: number): boolean => large <= 8 * small + 250;

    // (a) Locals that read locals: `let a1 = a0; a1 = a0; ...`, k writes per level, L levels. Unbounded, the
    // reader walked writes^levels prefixes. The returned value is same-origin by construction (`/x/` heads it),
    // so a reader that ran out of budget and still cleared it would be the unsafe direction.
    const localsChain = (k: number, levels: number): string => {
      const lines = ["let a0 = String(id);"];
      for (let i = 1; i <= levels; i++) {
        lines.push(`let a${i} = a${i - 1};`);
        for (let j = 1; j < k; j++) lines.push(`a${i} = a${i - 1};`);
      }
      return `export const path = { to: { a: (id: string) => { ${lines.join(" ")} return \`/x/\${a${levels}}\`; } } };\n`;
    };
    it("(a) bounds the work of reading locals that read locals, and keeps the redirect when the budget trips", () => {
      const runs = [4, 6, 7].map((levels) => {
        const exhausted: string[] = [];
        const files = [{ path: "app/utils/path.ts", text: localsChain(8, levels) }, { path: "app/routes/new.ts", text: 'import { path } from "../utils/path";\nexport const go = (v: string) => path.to.a(v);\n' }];
        const { value, ms } = timed(() => crossFilePathBuilders(files, ["app/routes/new.ts"], [], (_importer, chain) => exhausted.push(chain)));
        return { verdict: value.get("app/routes/new.ts")?.get("call:path.to.a"), exhausted, ms };
      });
      // 8^4 prefix steps fit the budget and the builder reads as same-origin; 8^6 and 8^7 do not, and stay unresolved.
      // (Small enough that the unbounded reader still finishes, in seconds, so the reverted fix fails here rather than hangs.)
      expect(runs.map((run) => run.verdict)).toEqual([true, false, false]);
      expect(runs.map((run) => run.exhausted)).toEqual([[], ["call:path.to.a"], ["call:path.to.a"]]);
      expect(linearEnough(runs[0]!.ms, runs[2]!.ms), runs.map((run) => `${run.ms.toFixed(0)} ms`).join(", ")).toBe(true);
    });

    // (c) A file of `import` words with no `;` and no mention of the imported name. The round-1 prefilter regex
    // `\bimport\b[^;]*?` was quadratic on it; the substring test skips it.
    it("(c) does not slow down on a file of imports with no semicolon", () => {
      const runs = [10_000, 20_000, 40_000].map((lines) => {
        const files = [
          { path: "app/utils/path.ts", text: "export const path = { to: { a: (id: string) => `/x/${id}` } };\n" },
          { path: "app/routes/new.ts", text: 'import { path } from "../utils/path";\nexport const go = (v: string) => path.to.a(v);\n' },
          { path: "app/hostile.ts", text: "import {a} from 'q'\n".repeat(lines) },
        ];
        return timed(() => crossFilePathBuilders(files, ["app/routes/new.ts"]).get("app/routes/new.ts")?.get("call:path.to.a"));
      });
      expect(runs.map((run) => run.value)).toEqual([true, true, true]);
      expect(linearEnough(runs[0]!.ms, runs[2]!.ms), runs.map((run) => `${run.ms.toFixed(0)} ms`).join(", ")).toBe(true);
    });
  });

  it("records every chain, so a caller pooling files can see one that is not a builder", () => {
    const verdicts = crossFilePathBuilders([
      { path: "app/utils/path.ts", text: "export const path = { to: { a: (id: string) => `/x/${id}` } };" },
      { path: "app/routes/new.ts", text: 'import { path } from "../utils/path";\nimport { json } from "@remix-run/node";\nexport const go = (v: string, local: { b(): string }) => [path.to.a(v), json(v), local.b()];\n' },
    ], ["app/routes/new.ts"]).get("app/routes/new.ts");
    expect(Object.fromEntries(verdicts ?? [])).toEqual({ "call:path.to.a": true, "call:json": false, "call:local.b": false });
  });
});
