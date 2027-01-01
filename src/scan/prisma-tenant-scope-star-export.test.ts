import { describe, expect, it, vi } from "vitest";
import { resolveImport } from "../detectors/app-router.js";
import { detectPrismaTenantScopeFindings } from "./prisma-tenant-scope.js";

vi.mock("../detectors/common.js", async (original) => (await import("../cli/shared-tree-test-support.js")).onSharedTree(await original()));

// GitLab #2168: the `export *` walk behind a procedure's import now answers the part of the graph
// that meets no module exporting the name from a table shared by every name, and walks the rest
// only where it may still meet one. The operator's ruling (2026-12-11) is that it gives the answer
// the walk gave before on every graph and no finding changes, with no step cap. This file proves
// that against ReferenceResolver below, the resolver as it stood before the change (main at
// d8d4892), fed the summaries the generator writes the source from. MEASURED 2026-12-11 by a probe
// outside this suite: on 6,000 of these graphs ReferenceResolver gave each router the verdict
// main's detector gave, and the changed detector's findings equalled main's byte for byte.

// Random `export *` graphs as source files, plus the summary the detector reads from each file.

type Use = { name: string } | { keys: string[] };
type ConstDef = { kind: "alias"; target: string } | { kind: "procedure"; base: string } | { kind: "trpc-init" } | { kind: "chain"; base: string | undefined; uses: Use[] } | { kind: "middleware"; keys: string[] } | { kind: "other" };
interface Summary { consts: Map<string, ConstDef>; imports: Map<string, { specifier: string; name: string }>; exported: Set<string>; localExports: Map<string, string>; reExports: Map<string, { specifier: string; name: string }>; starExports: string[]; otherDecls: Set<string> }
type Stmt =
  | { k: "import"; local: string; name: string; from: string }
  | { k: "const"; name: string; exported: boolean; text: string; def: ConstDef }
  | { k: "let"; name: string; exported: boolean }
  | { k: "star"; from: string }
  | { k: "re"; name: string; as: string; from: string }
  | { k: "localExport"; local: string; as: string };
interface Router { path: string; uses: string[] }
interface Graph { files: { path: string; text: string }[]; summaries: Map<string, Summary>; routers: Router[] }

function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const TRPC_PATH = "src/server/trpc.ts";
const TRPC_TEXT = `import { initTRPC } from "@trpc/server";
export const t = initTRPC.context<any>().create();
export const publicProcedure = t.procedure;
export const isMember = t.middleware(async ({ ctx, input, next }) => { if (!ctx.session.user.projectIds.includes(input.projectId)) throw new Error("x"); return next(); });
export const noCheck = t.middleware(async ({ ctx, next }) => { if (!ctx.session) throw new Error("x"); return next(); });
export const guarded = t.procedure.use(isMember);
`;
const VERIFY_FN = `async ({ ctx, input, next }) => { if (!ctx.session.user.projectIds.includes(input.projectId)) throw new Error("x"); return next(); }`;
const NOCHECK_FN = `async ({ ctx, next }) => { if (!ctx.session) throw new Error("x"); return next(); }`;

function trpcSummary(): Summary {
  return {
    consts: new Map<string, ConstDef>([["t", { kind: "trpc-init" }], ["publicProcedure", { kind: "procedure", base: "t" }], ["isMember", { kind: "middleware", keys: ["projectId"] }], ["noCheck", { kind: "middleware", keys: [] }], ["guarded", { kind: "chain", base: undefined, uses: [{ name: "isMember" }] }]]),
    imports: new Map([["initTRPC", { specifier: "@trpc/server", name: "initTRPC" }]]),
    exported: new Set(["t", "publicProcedure", "isMember", "noCheck", "guarded"]),
    localExports: new Map(), reExports: new Map(), starExports: [], otherDecls: new Set(),
  };
}

// The summary summarise() makes of these statements: imports first, then the rest in order.
function summaryOf(stmts: Stmt[]): Summary {
  const s: Summary = { consts: new Map(), imports: new Map(), exported: new Set(), localExports: new Map(), reExports: new Map(), starExports: [], otherDecls: new Set() };
  for (const st of stmts) if (st.k === "import") s.imports.set(st.local, { specifier: st.from, name: st.name });
  for (const st of stmts) {
    if (st.k === "const") { s.consts.set(st.name, st.def); if (st.exported) s.exported.add(st.name); }
    else if (st.k === "let") { s.otherDecls.add(st.name); if (st.exported) s.exported.add(st.name); }
    else if (st.k === "star") s.starExports.push(st.from);
    else if (st.k === "re") s.reExports.set(st.as, { specifier: st.from, name: st.name });
    else if (st.k === "localExport") s.localExports.set(st.as, st.local);
  }
  return s;
}

function textOf(stmts: Stmt[]): string {
  return stmts.map((st) => {
    switch (st.k) {
      case "import": return st.local === st.name ? `import { ${st.name} } from "${st.from}";` : `import { ${st.name} as ${st.local} } from "${st.from}";`;
      case "const": return `${st.exported ? "export " : ""}const ${st.name} = ${st.text};`;
      case "let": return `${st.exported ? "export " : ""}let ${st.name} = 1;`;
      case "star": return `export * from "${st.from}";`;
      case "re": return st.name === st.as ? `export { ${st.name} } from "${st.from}";` : `export { ${st.name} as ${st.as} } from "${st.from}";`;
      case "localExport": return st.local === st.as ? `export { ${st.local} };` : `export { ${st.local} as ${st.as} };`;
    }
  }).join("\n") + "\n";
}

// shape: "small" draws from every statement kind; "clique" makes each barrel `export *` from every
// other, with a few definers on top.
function randomGraph(seed: number, shape: "small" | "clique" | "stars" | "effects" = "small"): Graph {
  const r = rng(seed);
  const pick = <T,>(xs: readonly T[]): T => xs[Math.floor(r() * xs.length)]!;
  const n = shape === "small" ? 1 + Math.floor(r() * 6) : 2 + Math.floor(r() * 7);
  const names = ["p0", "p1", "p2", "m0", "m1"].slice(0, shape === "stars" ? 2 + Math.floor(r() * 2) : 2 + Math.floor(r() * 4));
  const density = 0.3 + 0.7 * r();
  const barrel = (i: number) => `./b${i}`;
  const fromBarrel = () => (r() < 0.1 ? "./trpc" : r() < 0.12 ? pick(["./missing", "some-package"]) : barrel(Math.floor(r() * n)));
  const files: { path: string; text: string }[] = [{ path: TRPC_PATH, text: TRPC_TEXT }];
  const summaries = new Map<string, Summary>([[TRPC_PATH, trpcSummary()]]);
  const add = (path: string, stmts: Stmt[]) => {
    files.push({ path, text: textOf(stmts) });
    summaries.set(path, summaryOf(stmts));
  };
  if (shape === "effects") return effects(r, pick, files, summaries, add);
  for (let i = 0; i < n; i++) {
    const stmts: Stmt[] = [];
    const locals: string[] = [];
    const lines = shape === "small" ? 1 + Math.floor(r() * 6) : Math.floor(r() * 3);
    if (shape === "stars") {
      for (let l = 1 + Math.floor(r() * 4); l > 0; l--) stmts.push({ k: "star", from: r() < 0.1 ? pick(["./missing", "some-package"]) : r() < 0.05 ? "./trpc" : barrel(Math.floor(r() * n)) });
      for (let l = 0; l < lines; l++) {
        const name = pick(names);
        const roll = r();
        if (roll < 0.35) stmts.push({ k: "re", name: pick(["publicProcedure", "guarded", "publicProcedure", "noCheck", "isMember"]), as: name, from: "./trpc" });
        else if (roll < 0.5) stmts.push({ k: "re", name: pick(names), as: name, from: barrel(Math.floor(r() * n)) });
        else if (roll < 0.65) {
          stmts.push({ k: "import", local: `i${l}`, name: pick(["publicProcedure", "guarded", "isMember"]), from: "./trpc" });
          stmts.push({ k: "const", name, exported: true, text: `i${l}`, def: { kind: "alias", target: `i${l}` } });
        } else {
          // A chain whose two middleware names are found through the `export *` graph: what the
          // first one's walk enters is what the second one's walk meets.
          stmts.push({ k: "import", local: `i${l}`, name: "publicProcedure", from: "./trpc" });
          stmts.push({ k: "import", local: `u${l}`, name: pick(names), from: barrel(Math.floor(r() * n)) });
          stmts.push({ k: "import", local: `v${l}`, name: pick(names), from: barrel(Math.floor(r() * n)) });
          stmts.push({ k: "const", name, exported: true, text: `i${l}.use(u${l}).use(v${l})`, def: { kind: "chain", base: `i${l}`, uses: [{ name: `u${l}` }, { name: `v${l}` }] } });
        }
      }
      const path = `src/server/b${i}.ts`;
      files.push({ path, text: textOf(stmts) });
      summaries.set(path, summaryOf(stmts));
      continue;
    }
    if (shape === "clique") for (let j = 0; j < n; j++) if (j === i ? r() < 0.1 : r() < density) stmts.push({ k: "star", from: r() < 0.03 ? "./missing" : barrel(j) });
    for (let l = 0; l < lines; l++) {
      const roll = r();
      const name = pick(names);
      if (roll < 0.25 && shape === "small") stmts.push({ k: "star", from: fromBarrel() });
      else if (roll < 0.4) stmts.push({ k: "re", name: r() < 0.5 ? pick(names) : pick(["publicProcedure", "guarded", "isMember", "noCheck"]), as: name, from: r() < 0.5 ? "./trpc" : fromBarrel() });
      else if (roll < 0.55) {
        const local = `i${l}`;
        const from = r() < 0.4 ? "./trpc" : fromBarrel();
        stmts.push({ k: "import", local, name: from === "./trpc" ? pick(["t", "publicProcedure", "guarded", "isMember", "noCheck"]) : pick(names), from });
        locals.push(local);
      } else if (roll < 0.85) {
        const target = locals.length > 0 && r() < 0.7 ? pick(locals) : pick([...names, "undeclaredThing"]);
        const form = Math.floor(r() * 7);
        let text: string, def: ConstDef;
        if (form === 0) { text = target; def = { kind: "alias", target }; }
        else if (form === 1) { const mw = locals.length > 0 ? pick(locals) : pick(names); text = `${target}.use(${mw})`; def = { kind: "chain", base: target, uses: [{ name: mw }] }; }
        else if (form === 2) { text = `${target}.input(schema)`; def = { kind: "alias", target }; }
        else if (form === 3) { text = `t.middleware(${VERIFY_FN})`; def = { kind: "middleware", keys: ["projectId"] }; }
        else if (form === 4) { text = `t.middleware(${NOCHECK_FN})`; def = { kind: "middleware", keys: [] }; }
        else if (form === 5) { text = "makeThing()"; def = { kind: "other" }; }
        else { text = `${target}.use(${VERIFY_FN})`; def = { kind: "chain", base: target, uses: [{ keys: ["projectId"] }] }; }
        const exported = r() < 0.7;
        const cname = exported ? name : `c${l}`;
        stmts.push({ k: "const", name: cname, exported, text, def });
        if (!exported) locals.push(cname);
      } else if (roll < 0.93 && locals.length > 0) stmts.push({ k: "localExport", local: pick(locals), as: name });
      else if (roll < 0.97) stmts.push({ k: "let", name, exported: true });
      else stmts.push({ k: "localExport", local: "nowhere", as: name });
    }
    const path = `src/server/b${i}.ts`;
    files.push({ path, text: textOf(stmts) });
    summaries.set(path, summaryOf(stmts));
  }
  const routers: Router[] = [];
  const m = 1 + Math.floor(r() * 4);
  for (let k = 0; k < m; k++) {
    const from = r() < 0.1 ? "../trpc" : `../b${Math.floor(r() * n)}`;
    const name = from === "../trpc" ? pick(["publicProcedure", "guarded"]) : pick(names);
    const stmts: Stmt[] = [];
    const form = Math.floor(r() * 5);
    if (form === 0) stmts.push({ k: "import", local: "protectedProjectProcedure", name, from });
    else if (form === 1) stmts.push({ k: "import", local: "p0", name, from }, { k: "const", name: "p1", exported: false, text: "p0", def: { kind: "alias", target: "p0" } }, { k: "const", name: "protectedProjectProcedure", exported: false, text: "p1", def: { kind: "alias", target: "p1" } });
    else if (form === 2) stmts.push({ k: "import", local: "p0", name, from }, { k: "import", local: "mw", name: pick(names), from: `../b${Math.floor(r() * n)}` }, { k: "const", name: "protectedProjectProcedure", exported: false, text: "p0.use(mw)", def: { kind: "chain", base: "p0", uses: [{ name: "mw" }] } });
    else if (form === 3) stmts.push({ k: "import", local: "protectedProjectProcedure", name, from }, { k: "import", local: "mw", name: pick(names), from: `../b${Math.floor(r() * n)}` });
    else stmts.push({ k: "import", local: "p0", name, from }, { k: "import", local: "mwA", name: pick(names), from: `../b${Math.floor(r() * n)}` }, { k: "import", local: "mwB", name: pick(names), from: `../b${Math.floor(r() * n)}` }, { k: "const", name: "protectedProjectProcedure", exported: false, text: "p0.use(mwA).use(mwB)", def: { kind: "chain", base: "p0", uses: [{ name: "mwA" }, { name: "mwB" }] } });
    const uses = form === 3 ? ["mw"] : [];
    const path = `src/server/routers/r${k}.ts`;
    const call = uses.length > 0 ? "protectedProjectProcedure.use(mw)" : "protectedProjectProcedure";
    files.push({ path, text: `${textOf(stmts)}export const r = ${call}.input(schema).mutation(({ input }) => prisma.project.delete({ where: { id: input.projectId } }));\n` });
    summaries.set(path, summaryOf([...stmts, { k: "const", name: "r", exported: true, text: "", def: { kind: "other" } }]));
    routers.push({ path, uses });
  }
  return { files, summaries, routers };
}

// GitLab #2168's reference: ProcedureResolver as it stood before the change, over the summaries
// above, with nothing else altered.
type Resolution = "bare" | "trpc-init" | "unknown" | "not-found" | "verified" | "mw-verifies" | "mw-other";
interface Walk { key: string; locals: Set<string>; exported: Set<string>; modules: Set<string> }
const MAX_ALIAS_HOPS = 8;
const checksKey = (keys: readonly string[], key: string): boolean => keys.includes(key) || keys.includes("*");
const freshWalk = (key: string): Walk => ({ key, locals: new Set(), exported: new Set(), modules: new Set() });
class ReferenceResolver {
  readonly #procedures = new Map<string, Resolution>();
  readonly #revisits = new Map<string, Resolution>();
  readonly #shared = new Map<string, { answer: Resolution; modules: ReadonlySet<string> }>();
  readonly #paths: Set<string>;
  constructor(readonly summaries: Map<string, Summary>) { this.#paths = new Set(summaries.keys()); }
  #summary(path: string): Summary | undefined { return this.summaries.get(path); }
  #resolveImport(from: string, specifier: string): string | undefined { return resolveImport(from, specifier, this.#paths, []); }
  procedure(path: string, name: string, key: string): Resolution {
    const memo = `${path}\u0000${name}\u0000${key}`;
    let r = this.#procedures.get(memo);
    if (r === undefined) {
      const answer = this.#local(path, name, 0, freshWalk(key));
      r = answer === "bare" || answer === "verified" ? answer : "unknown";
      this.#procedures.set(memo, r);
    }
    return r;
  }
  middleware(path: string, name: string, key: string): boolean { return this.#local(path, name, 0, freshWalk(key)) === "mw-verifies"; }
  #local(path: string, name: string, hops: number, walk: Walk): Resolution {
    const key = `${path}\u0000${name}`;
    walk.modules.add(path);
    if (hops > MAX_ALIAS_HOPS || walk.locals.has(key)) return "unknown";
    walk.locals.add(key);
    const s = this.#summary(path);
    if (!s) return "unknown";
    if (s.otherDecls.has(name)) return "unknown";
    const def = s.consts.get(name);
    if (def) {
      if (def.kind === "alias") return this.#local(path, def.target, hops + 1, walk);
      if (def.kind === "trpc-init") return "trpc-init";
      if (def.kind === "procedure") return this.#local(path, def.base, hops + 1, walk) === "trpc-init" ? "bare" : "unknown";
      if (def.kind === "middleware") return checksKey(def.keys, walk.key) ? "mw-verifies" : "mw-other";
      if (def.kind === "chain") {
        for (const use of def.uses) {
          if ("keys" in use ? checksKey(use.keys, walk.key) : this.#local(path, use.name, hops + 1, walk) === "mw-verifies") return "verified";
        }
        return def.base !== undefined && this.#local(path, def.base, hops + 1, walk) === "verified" ? "verified" : "unknown";
      }
      return "unknown";
    }
    const imp = s.imports.get(name);
    if (imp) {
      if (imp.name === "*" || imp.name === "default") return "unknown";
      const target = this.#resolveImport(path, imp.specifier);
      if (!target) return "unknown";
      return walk.exported.size === 0 ? this.#sharedImport(path, target, imp.name, hops + 1, walk) : this.#exported(target, imp.name, hops + 1, walk);
    }
    return "not-found";
  }
  #sharedImport(from: string, target: string, name: string, hops: number, walk: Walk): Resolution {
    const key = `${target}\u0000${name}\u0000${hops}\u0000${walk.key}`;
    let shared = this.#shared.get(key);
    if (shared === undefined) {
      const own = freshWalk(walk.key);
      shared = { answer: this.#exported(target, name, hops, own), modules: own.modules };
      this.#shared.set(key, shared);
    }
    return shared.modules.has(from) ? this.#exported(target, name, hops, walk) : shared.answer;
  }
  #exported(path: string, name: string, hops: number, walk: Walk | undefined): Resolution {
    if (hops > MAX_ALIAS_HOPS) return "unknown";
    const key = `${path}\u0000${name}\u0000${hops}`;
    if (walk !== undefined && !walk.exported.has(key)) {
      walk.exported.add(key);
      return this.#exportedFrom(path, name, hops, walk);
    }
    let again = this.#revisits.get(key);
    if (again === undefined) {
      again = this.#exportedFrom(path, name, hops, undefined);
      this.#revisits.set(key, again);
    }
    return again;
  }
  #exportedFrom(path: string, name: string, hops: number, walk: Walk | undefined): Resolution {
    const s = this.#summary(path);
    if (!s) return "unknown";
    const local = (n: string, h: number): Resolution => (walk ? this.#local(path, n, h, walk) : "unknown");
    if (s.exported.has(name)) return local(name, hops);
    const named = s.localExports.get(name);
    if (named !== undefined) return local(named, hops + 1);
    const re = s.reExports.get(name);
    if (re) {
      const target = this.#resolveImport(path, re.specifier);
      return target ? this.#exported(target, re.name, hops + 1, walk) : "unknown";
    }
    const found: Resolution[] = [];
    for (const specifier of s.starExports) {
      const target = this.#resolveImport(path, specifier);
      const r = target ? this.#exported(target, name, hops + 1, walk) : "unknown";
      if (r !== "not-found") found.push(r);
    }
    if (found.length === 0) return "not-found";
    return found.length === 1 ? found[0]! : "unknown";
  }
}

// Each router's verdict, in the three words detectorVerdicts reads off the detector's evidence.
function referenceVerdicts(g: Graph): string[] {
  const resolver = new ReferenceResolver(g.summaries);
  return g.routers.map((rt) => {
    if (rt.uses.some((u) => resolver.middleware(rt.path, u, "projectId"))) return "cleared";
    const r = resolver.procedure(rt.path, "protectedProjectProcedure", "projectId");
    return r === "verified" ? "cleared" : r === "bare" && rt.uses.length === 0 ? "bare" : "unverified";
  });
}

function detectorVerdicts(g: Graph, findings: { location: string; evidence: string }[]): string[] {
  return g.routers.map((rt) => {
    const f = findings.filter((x) => x.location.startsWith(`${rt.path}:`));
    if (f.length === 0) return "cleared";
    if (f.length > 1) return "several";
    return f[0]!.evidence.includes("is an alias of one with no middleware") ? "bare" : f[0]!.evidence.includes("membership check not verified") ? "unverified" : "other";
  });
}

// Barrels whose `export *` lines reach a few middleware modules, and procedures whose chains use two
// middleware names found through them: whether the second name's walk meets a module the first
// one's walk entered decides whether the chain verifies.
function effects(r: () => number, pick: <T>(xs: readonly T[]) => T, files: { path: string; text: string }[], summaries: Map<string, Summary>, add: (path: string, stmts: Stmt[]) => void): Graph {
  const nb = 2 + Math.floor(r() * 5);
  const nd = 1 + Math.floor(r() * 3);
  const nc = 1 + Math.floor(r() * 2);
  const mws = ["m0", "m1"];
  const procs = ["p0", "p1"];
  const anyModule = () => (r() < 0.5 ? `b${Math.floor(r() * nb)}` : r() < 0.7 ? `d${Math.floor(r() * nd)}` : `c${Math.floor(r() * nc)}`);
  for (let i = 0; i < nd; i++) {
    const stmts: Stmt[] = [];
    for (const m of mws) {
      if (r() < 0.3) continue;
      if (r() < 0.6) stmts.push({ k: "import", local: `x${m}`, name: pick(["isMember", "isMember", "noCheck"]), from: "./trpc" }, { k: "const", name: m, exported: true, text: `x${m}`, def: { kind: "alias", target: `x${m}` } });
      else stmts.push({ k: "re", name: pick(["isMember", "noCheck"]), as: m, from: "./trpc" });
    }
    if (r() < 0.3) stmts.push({ k: "star", from: `./${anyModule()}` });
    add(`src/server/d${i}.ts`, stmts);
  }
  for (let i = 0; i < nb; i++) {
    const stmts: Stmt[] = [];
    for (let l = 1 + Math.floor(r() * 4); l > 0; l--) stmts.push({ k: "star", from: r() < 0.15 ? "./missing" : `./${anyModule()}` });
    add(`src/server/b${i}.ts`, stmts);
  }
  for (let i = 0; i < nc; i++) {
    const stmts: Stmt[] = [{ k: "import", local: "base", name: pick(["publicProcedure", "publicProcedure", "guarded"]), from: "./trpc" }];
    for (const p of procs) {
      if (r() < 0.3) continue;
      stmts.push({ k: "import", local: `u${p}`, name: pick(mws), from: `./${anyModule()}` }, { k: "import", local: `v${p}`, name: pick(mws), from: `./${anyModule()}` });
      stmts.push({ k: "const", name: p, exported: true, text: `base.use(u${p}).use(v${p})`, def: { kind: "chain", base: "base", uses: [{ name: `u${p}` }, { name: `v${p}` }] } });
    }
    if (r() < 0.3) stmts.push({ k: "star", from: `./${anyModule()}` });
    add(`src/server/c${i}.ts`, stmts);
  }
  const routers: Router[] = [];
  for (let k = 1 + Math.floor(r() * 3); k > 0; k--) {
    const path = `src/server/routers/r${k}.ts`;
    const stmts: Stmt[] = [{ k: "import", local: "protectedProjectProcedure", name: pick(procs), from: `../${anyModule()}` }];
    files.push({ path, text: `${textOf(stmts)}export const r = protectedProjectProcedure.input(schema).mutation(({ input }) => prisma.project.delete({ where: { id: input.projectId } }));\n` });
    summaries.set(path, summaryOf([...stmts, { k: "const", name: "r", exported: true, text: "", def: { kind: "other" } }]));
    routers.push({ path, uses: [] });
  }
  return { files, summaries, routers };
}

// The same graph with its router files in the reverse order, so they share the run the other way.
function reversed(g: Graph): Graph {
  const routerPaths = new Set(g.routers.map((rt) => rt.path));
  return { files: [...g.files.filter((f) => !routerPaths.has(f.path)), ...g.files.filter((f) => routerPaths.has(f.path)).reverse()], summaries: g.summaries, routers: [...g.routers].reverse() };
}

const run = (g: Graph) => detectorVerdicts(g, detectPrismaTenantScopeFindings(g.files));

describe("prisma-tenant-scope — the `export *` walk gives the answer it gave before (GitLab #2168)", () => {
  // Several routers share each run, in both orders, so a table or a walk state kept across routers
  // is exercised by the routers that come after the first. "effects" makes one middleware name's
  // walk enter what a later name's walk meets.
  it("gives every router the verdict the resolver before the change gives, on random graphs in both router orders", () => {
    const differing: string[] = [];
    const seen: Record<string, number> = {};
    for (const shape of ["small", "clique", "stars", "effects"] as const) {
      for (let seed = 1; seed <= 150; seed++) {
        const g = randomGraph(seed, shape);
        for (const [order, graph] of [["forward", g], ["reversed", reversed(g)]] as const) {
          const want = referenceVerdicts(graph);
          const got = run(graph);
          if (JSON.stringify(got) !== JSON.stringify(want)) differing.push(`${shape} seed ${seed} ${order}: got ${got.join(",")}, want ${want.join(",")}`);
          for (const v of want) seen[`${shape}:${v}`] = (seen[`${shape}:${v}`] ?? 0) + 1;
        }
      }
    }
    expect(differing).toEqual([]);
    // The generator still reaches every verdict, so a generator that drifted to one answer fails here.
    for (const shape of ["small", "clique", "stars"]) for (const v of ["bare", "cleared", "unverified"]) expect(seen[`${shape}:${v}`] ?? 0, `${shape}:${v}`).toBeGreaterThanOrEqual(10);
    for (const v of ["cleared", "unverified"]) expect(seen[`effects:${v}`] ?? 0, `effects:${v}`).toBeGreaterThanOrEqual(10);
  });

  // b.ts finds two answers ("./missing" twice), so its own answer is settled; its last two targets
  // still reach d.ts, through e1 at hops 5 and through e2 at hops 7. The first of them to reach d.ts
  // follows `m0` to `k1` only at hops 5 (at hops 7 the alias chain passes MAX_ALIAS_HOPS first), and
  // `v`'s walk then meets `k1` as already entered, or not. So the order the walk takes those targets
  // in decides whether the chain verifies: e1 first reports (as before the change), e2 first clears.
  it("walks the targets left after two answers in their order, as before", () => {
    const files = (late: string) => ({
      "src/server/trpc.ts": TRPC_TEXT,
      "src/server/d.ts": `import { isMember as k1 } from "./trpc";\nconst k2 = k1;\nexport const m0 = k2;\nexport { k1 as m1 };\n`,
      "src/server/b.ts": `export * from "./missing";\nexport * from "./missing";\n${late}`,
      "src/server/e1.ts": `export * from "./d";\n`,
      "src/server/e2.ts": `export * from "./f1";\n`,
      "src/server/f1.ts": `export * from "./f2";\n`,
      "src/server/f2.ts": `export * from "./d";\n`,
      "src/server/c.ts": `import { publicProcedure as base } from "./trpc";\nimport { m0 as u } from "./b";\nimport { m1 as v } from "./d";\nexport const p = base.use(u).use(v);\n`,
      "src/server/routers/r.ts": `import { p as protectedProjectProcedure } from "../c";\nexport const r = protectedProjectProcedure.input(schema).mutation(({ input }) => prisma.project.delete({ where: { id: input.projectId } }));\n`,
    });
    const verdict = (late: string) => {
      const out = detectPrismaTenantScopeFindings(Object.entries(files(late)).map(([path, text]) => ({ path, text })));
      return out.length === 0 ? "cleared" : out.every((f) => f.evidence.includes("membership check not verified")) ? "unverified" : "other";
    };
    expect(verdict(`export * from "./e1";\nexport * from "./e2";\n`)).toBe("unverified");
    expect(verdict(`export * from "./e2";\nexport * from "./e1";\n`)).toBe("cleared");
  });

  // The cost the issue measured: 100 routers, each importing a different name, over 80 barrels that
  // each `export *` from every other (6,320 lines). MEASURED 2026-12-11, before the change: 8,220,700
  // steps with no barrel defining the names, 7,957,010 with each defined by one barrel, 8,057,656
  // with each defined again by a module reached only through that barrel, each name adding about
  // 80,000. After: 50,627, 77,086 and 83,430, each name past the tenth adding 63, 331 and 389.
  it("resolves 100 routers importing 100 different names over an 80-barrel `export *` clique in a fixed number of steps", () => {
    const steps = (routers: number, define: "none" | "one" | "behind") => {
      const files: Record<string, string> = { "src/server/trpc.ts": TRPC_TEXT };
      for (let i = 0; i < 80; i++) {
        const own = Array.from({ length: routers }, (_, r) => r).filter((r) => r % 80 === i);
        const defines = own.map((r) => `export { publicProcedure as a${r} } from "./trpc";`).join("\n");
        const stars = Array.from({ length: 80 }, (_, j) => j).filter((j) => j !== i).map((j) => `export * from "./b${j}";`).join("\n");
        files[`src/server/b${i}.ts`] = `${stars}\n${define === "none" ? "" : defines}\n${define === "behind" ? `export * from "./x${i}";\n` : ""}`;
        if (define === "behind") files[`src/server/x${i}.ts`] = `${defines}\n`;
      }
      for (let r = 0; r < routers; r++) files[`src/server/routers/r${r}.ts`] = `import { a${r} as protectedProjectProcedure } from "../b0";\nexport const r = protectedProjectProcedure.input(schema).mutation(({ input }) => prisma.project.delete({ where: { id: input.projectId } }));\n`;
      const counters = { steps: 0, parses: {} as Record<string, number> };
      expect(detectPrismaTenantScopeFindings(Object.entries(files).map(([path, text]) => ({ path, text })), { counters })).toHaveLength(routers);
      return counters.steps;
    };
    for (const define of ["none", "one", "behind"] as const) {
      const [ten, hundred] = [steps(10, define), steps(100, define)];
      expect(hundred, define).toBeLessThanOrEqual(150_000);
      expect((hundred - ten) / 90, define).toBeLessThanOrEqual(1_000);
    }
  });
});
