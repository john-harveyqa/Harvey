import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it, vi } from "vitest";
import { parseFresh, withSourceParseCache } from "../detectors/common.js";
import { MechanicalScanContext } from "./mechanical-context.js";
import { detectSsrSanitizerFindings } from "./ssr-sanitizer.js";

vi.mock("../detectors/common.js", async (original) => (await import("../cli/shared-tree-test-support.js")).onSharedTree(await original()));

// Counts every `ts.forEachChild` call (one per tree node a walk expands) and every `ts.isImportDeclaration`
// test (one per statement a statement scan looks at) so the cost tests below can compare work done
// rather than time taken. The namespace's own property refuses a spy.
const walked = vi.hoisted(() => ({ calls: 0, statementChecks: 0 }));
vi.mock("typescript", async (importOriginal) => {
  const real = await importOriginal<{ default: Record<string, unknown> }>();
  const forEachChild = real.default.forEachChild as (...args: unknown[]) => unknown;
  const isImportDeclaration = real.default.isImportDeclaration as (...args: unknown[]) => unknown;
  return {
    ...real,
    default: {
      ...real.default,
      forEachChild: (...args: unknown[]) => { walked.calls++; return forEachChild(...args); },
      isImportDeclaration: (...args: unknown[]) => { walked.statementChecks++; return isImportDeclaration(...args); },
    },
  };
});

// #1239 — OWASP React Security CS (draft), SSR Security: "Use a Server-Compatible Sanitization
// Library for SSR HTML". The intent under test is the ASYMMETRY: `dompurify` is correct in the
// browser and inert on the server, so every test below pins which side of that line it is on.

const IMPORTS = `import DOMPurify from "dompurify";\n`;

describe("ssr-sanitizer (#1239 — browser-only sanitizer in a server-rendered module)", () => {
  it("flags DOMPurify.sanitize inside an async Server Component", () => {
    const text = `${IMPORTS}export async function ArticleBody({ slug }) {
  const article = await cms.getArticle(slug);
  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(article.body) }} />;
}
`;
    const findings = detectSsrSanitizerFindings([{ path: "src/article.tsx", text }]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "High", precisionTier: "high" });
    expect(findings[0]?.taxonomy).toBe("Browser-only sanitizer in a server-rendered component");
    expect(findings[0]?.evidence).toContain("async component");
  });

  it("flags the named `sanitize` export in a 'use server' module", () => {
    const text = `"use server";
import { sanitize } from "dompurify";
export async function renderComment(html) {
  return sanitize(html);
}
`;
    const findings = detectSsrSanitizerFindings([{ path: "src/actions.ts", text }]);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.evidence).toContain("'use server'");
  });

  it("flags an App Router page module even when the component is synchronous", () => {
    const text = `${IMPORTS}export default function Page({ html }) {
  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;
}
`;
    expect(detectSsrSanitizerFindings([{ path: "app/blog/page.tsx", text }])).toHaveLength(1);
  });

  it("stays silent in a 'use client' module — DOMPurify's home", () => {
    const text = `'use client';
${IMPORTS}export default function Page({ html }) {
  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;
}
`;
    expect(detectSsrSanitizerFindings([{ path: "app/blog/page.tsx", text }])).toHaveLength(0);
  });

  it("stays silent for isomorphic-dompurify and sanitize-html — the correct server forms", () => {
    const iso = `import DOMPurify from "isomorphic-dompurify";
export async function Body({ html }) { return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />; }
`;
    const shtml = `import sanitizeHtml from "sanitize-html";
export async function Body({ html }) { return <div dangerouslySetInnerHTML={{ __html: sanitizeHtml(html) }} />; }
`;
    expect(detectSsrSanitizerFindings([{ path: "a.tsx", text: iso }, { path: "b.tsx", text: shtml }])).toHaveLength(0);
  });

  it("stays silent when the module supplies its own DOM — the documented server recipe", () => {
    const text = `import createDOMPurify from "dompurify";
import { JSDOM } from "jsdom";
const DOMPurify = createDOMPurify(new JSDOM("").window);
export async function Body({ html }) { return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />; }
`;
    expect(detectSsrSanitizerFindings([{ path: "src/body.tsx", text }])).toHaveLength(0);
  });

  it("stays silent in an ordinary (non-async, non-route) component — a Vite SPA emits no directive at all", () => {
    const text = `${IMPORTS}export function Bio({ html }) {
  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;
}
`;
    expect(detectSsrSanitizerFindings([{ path: "src/components/Bio.tsx", text }])).toHaveLength(0);
  });

  it("flags only the dompurify call when a server-safe sibling sits in the same file", () => {
    const text = `${IMPORTS}import sanitizeHtml from "sanitize-html";
export async function Unsafe({ html }) { return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />; }
export async function Safe({ html }) { return <div dangerouslySetInnerHTML={{ __html: sanitizeHtml(html) }} />; }
`;
    const findings = detectSsrSanitizerFindings([{ path: "src/both.tsx", text }]);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.evidence).toContain("Unsafe");
  });
});

// GitLab #1766 — DOMPurify's own setup builds an INSTANCE by calling the default export, and the
// detector's fix text recommends exactly that (`createDOMPurify(new JSDOM('').window)`). Written
// without a server DOM it is the same defect as `DOMPurify.sanitize`, so the instance's `.sanitize`
// is followed under the same server-context rules and the same jsdom/happy-dom/linkedom carve-out.
describe("ssr-sanitizer instance form (GitLab #1766)", () => {
  const CREATE = `import createDOMPurify from "dompurify";\n`;
  const render = (expr: string) => `export async function ArticleBody({ slug }) {
  const article = await cms.getArticle(slug);
  return <div dangerouslySetInnerHTML={{ __html: ${expr} }} />;
}
`;

  it("flags a const instance built from the default import, in an async Server Component", () => {
    const text = `${CREATE}const purify = createDOMPurify(globalThis.window);\n${render("purify.sanitize(article.body)")}`;
    const findings = detectSsrSanitizerFindings([{ path: "src/article.tsx", text }]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "High", precisionTier: "high" });
    expect(findings[0]?.evidence).toContain("`purify.sanitize(…)`");
  });

  it("flags the inline createDOMPurify(window).sanitize(...) call", () => {
    const text = `${CREATE}${render("createDOMPurify(globalThis.window).sanitize(article.body)")}`;
    const findings = detectSsrSanitizerFindings([{ path: "src/article.tsx", text }]);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.evidence).toContain("`createDOMPurify(…).sanitize(…)`");
  });

  it("flags an instance built from a namespace import's default export, and one built inside the component", () => {
    const ns = `import * as DP from "dompurify";\nconst purify = DP.default(window);\n${render("purify.sanitize(article.body)")}`;
    const inner = `${CREATE}export async function Body({ html }) {\n  const p = createDOMPurify(window);\n  return <div dangerouslySetInnerHTML={{ __html: p.sanitize(html) }} />;\n}\n`;
    expect(detectSsrSanitizerFindings([{ path: "src/a.tsx", text: ns }])).toHaveLength(1);
    expect(detectSsrSanitizerFindings([{ path: "src/b.tsx", text: inner }])).toHaveLength(1);
  });

  it("flags the instance form in a 'use server' module and an App Router page", () => {
    const use = `"use server";\n${CREATE}const purify = createDOMPurify(window);\nexport async function clean(html) { return purify.sanitize(html); }\n`;
    const page = `${CREATE}const purify = createDOMPurify(window);\nexport default function Page({ html }) { return <div dangerouslySetInnerHTML={{ __html: purify.sanitize(html) }} />; }\n`;
    expect(detectSsrSanitizerFindings([{ path: "src/actions.ts", text: use }])).toHaveLength(1);
    expect(detectSsrSanitizerFindings([{ path: "app/blog/page.tsx", text: page }])).toHaveLength(1);
  });

  it("stays silent when the instance is built over a server DOM imported from jsdom, happy-dom or linkedom", () => {
    const jsdom = `${CREATE}import { JSDOM } from "jsdom";\nconst purify = createDOMPurify(new JSDOM("").window);\n${render("purify.sanitize(article.body)")}`;
    const happy = `${CREATE}import { Window } from "happy-dom";\nconst purify = createDOMPurify(new Window());\n${render("purify.sanitize(article.body)")}`;
    const linkedom = `${CREATE}import { parseHTML } from "linkedom";\nconst purify = createDOMPurify(parseHTML("<html></html>").window);\n${render("purify.sanitize(article.body)")}`;
    const required = `${CREATE}const { JSDOM } = require("jsdom");\nconst purify = createDOMPurify(new JSDOM("").window);\n${render("purify.sanitize(article.body)")}`;
    for (const text of [jsdom, happy, linkedom, required]) expect(detectSsrSanitizerFindings([{ path: "src/article.tsx", text }])).toHaveLength(0);
  });

  it("stays silent for the instance form in a 'use client' module and in a plain synchronous component", () => {
    const client = `'use client';\n${CREATE}const purify = createDOMPurify(window);\nexport default function Page({ html }) { return <div dangerouslySetInnerHTML={{ __html: purify.sanitize(html) }} />; }\n`;
    const spa = `${CREATE}const purify = createDOMPurify(window);\nexport function Bio({ html }) { return <div dangerouslySetInnerHTML={{ __html: purify.sanitize(html) }} />; }\n`;
    expect(detectSsrSanitizerFindings([{ path: "app/blog/page.tsx", text: client }])).toHaveLength(0);
    expect(detectSsrSanitizerFindings([{ path: "src/components/Bio.tsx", text: spa }])).toHaveLength(0);
  });

  it("does not follow a sanitize method on an object that is not built from the dompurify import", () => {
    const fake = `${CREATE}const purify = { sanitize: (s) => s };\nconst other = makeSanitizer(window);\n${render("purify.sanitize(article.body) + other.sanitize(article.body)")}`;
    const reassigned = `${CREATE}let purify = createDOMPurify(window);\npurify = { sanitize: (s) => s };\n${render("purify.sanitize(article.body)")}`;
    expect(detectSsrSanitizerFindings([{ path: "src/a.tsx", text: fake }])).toHaveLength(0);
    expect(detectSsrSanitizerFindings([{ path: "src/b.tsx", text: reassigned }])).toHaveLength(0);
  });

  // Inline with GitLab #1766: carbon's packages/react/src/HTML.tsx destructures sanitize off the default
  // import, a third binding form of the same call.
  it("follows `const { sanitize } = DOMPurify` under the same server rules, and leaves a non-server module alone", () => {
    const server = `import pkg from "dompurify";\nconst { sanitize } = pkg;\n${render("sanitize(article.body)")}`;
    const renamed = `import DOMPurify from "dompurify";\nconst { sanitize: clean } = DOMPurify;\n${render("clean(article.body)")}`;
    const spa = `import pkg from "dompurify";\nconst { sanitize } = pkg;\nexport function Html({ raw }) { return <div dangerouslySetInnerHTML={{ __html: sanitize(raw) }} />; }\n`;
    const jsdom = `import pkg from "dompurify";\nimport { JSDOM } from "jsdom";\nconst { sanitize } = pkg(new JSDOM("").window);\n${render("sanitize(article.body)")}`;
    const other = `import pkg from "dompurify";\nconst { sanitize } = otherLib;\n${render("sanitize(article.body)")}`;
    expect(detectSsrSanitizerFindings([{ path: "src/a.tsx", text: server }])[0]?.evidence).toContain("`sanitize(…)`");
    expect(detectSsrSanitizerFindings([{ path: "src/b.tsx", text: renamed }])).toHaveLength(1);
    for (const text of [spa, jsdom, other]) expect(detectSsrSanitizerFindings([{ path: "src/c.tsx", text }])).toHaveLength(0);
  });

  // MR !260 260-R1-5: the instance's DOM is the factory's argument.
  it("stays silent for an instance built over a DOM from another module, or after a global DOM registrator", () => {
    const crossModule = `import "server-only";\n${CREATE}import { serverWindow } from "./server-dom";\nconst purify = createDOMPurify(serverWindow);\nexport const clean = (h) => purify.sanitize(h);\n`;
    const inline = `import "server-only";\n${CREATE}import { serverWindow } from "./server-dom";\nexport const clean = (h) => createDOMPurify(serverWindow).sanitize(h);\n`;
    const destructured = `import "server-only";\n${CREATE}import { serverWindow } from "./server-dom";\nconst { sanitize } = createDOMPurify(serverWindow);\nexport const clean = (h) => sanitize(h);\n`;
    const registrator = `import "server-only";\nimport { GlobalRegistrator } from "@happy-dom/global-registrator";\n${CREATE}GlobalRegistrator.register();\nconst purify = createDOMPurify(window);\nexport const clean = (h) => purify.sanitize(h);\n`;
    const globalJsdom = `import "server-only";\nimport "global-jsdom/register";\nimport DOMPurify from "dompurify";\nexport const clean = (h) => DOMPurify.sanitize(h);\n`;
    for (const text of [crossModule, inline, destructured, registrator, globalJsdom]) expect(detectSsrSanitizerFindings([{ path: "lib/sanitize.server.ts", text }]), text).toHaveLength(0);
  });

  it("still reports an instance built over the global window, globalThis.window or self, whatever a comment or string says about jsdom", () => {
    for (const arg of ["window", "globalThis.window", "self", ""]) {
      const text = `import "server-only";\n// we used to require("jsdom") here\nconst note = 'import "jsdom"';\n${CREATE}const purify = createDOMPurify(${arg});\nexport const clean = (h) => purify.sanitize(h);\n`;
      expect(detectSsrSanitizerFindings([{ path: "lib/sanitize.server.ts", text }])[0]?.precisionTier, arg).toBe("high");
    }
  });

  // MR !260 260-R2-5 and 260-R1-5: which window, not how it is spelled.
  it("still reports the global window behind a TypeScript cast, a non-null assertion or parentheses", () => {
    for (const arg of ["window as any", "window as unknown as WindowLike", "<any>window", "window!", "(window)", "(self as any)", "globalThis.window as any"]) {
      const text = `import "server-only";\n${CREATE}const purify = createDOMPurify(${arg});\nexport const clean = (h) => purify.sanitize(h);\n`;
      expect(detectSsrSanitizerFindings([{ path: "lib/sanitize.server.ts", text }])[0]?.precisionTier, arg).toBe("high");
    }
  });

  it("stays silent when `window` is a binding the module imports or declares itself", () => {
    const imported = `import "server-only";\n${CREATE}import { window } from "./server-dom";\nconst purify = createDOMPurify(window);\nexport const clean = (h) => purify.sanitize(h);\n`;
    const destructured = `import "server-only";\n${CREATE}import { dom } from "./server-dom";\nconst { window } = dom;\nconst purify = createDOMPurify(window as any);\nexport const clean = (h) => purify.sanitize(h);\n`;
    const declared = `import "server-only";\n${CREATE}const self = makeServerWindow();\nconst purify = createDOMPurify(self);\nexport const clean = (h) => purify.sanitize(h);\n`;
    for (const text of [imported, destructured, declared]) expect(detectSsrSanitizerFindings([{ path: "lib/sanitize.server.ts", text }]), text).toHaveLength(0);
  });

  // MR !260 260-R3-1: only a binding in scope AT THE CALL replaces the global. Each of these is a server
  // module with no DOM (GitLab #1766's shape) whose `window` or `self` binding lives somewhere else.
  const SERVER = `import "server-only";\n${CREATE}`;
  const TOP_LEVEL = `const purify = createDOMPurify(window);\nexport const clean = (h) => purify.sanitize(h);\n`;
  // Every case's answer at once, so a failure names each case that moved rather than the first.
  const tiers = (cases: Record<string, string>) =>
    Object.fromEntries(Object.entries(cases).map(([name, text]) => [name, detectSsrSanitizerFindings([{ path: "lib/sanitize.server.ts", text }]).map((f) => f.precisionTier)]));
  const all = (cases: Record<string, string>, answer: string[]) => Object.fromEntries(Object.keys(cases).map((name) => [name, answer]));

  it("still reports when the only `window` or `self` binding is in a scope that does not enclose the call", () => {
    const cases = {
      otherFunctionParam: `${SERVER}${TOP_LEVEL}export function size(window: { innerWidth: number }) { return window.innerWidth; }\n`,
      arrowParam: `${SERVER}${TOP_LEVEL}export const all = (ws: any[]) => ws.map((window) => window.id);\n`,
      arrowParamSelf: `${SERVER}const purify = createDOMPurify(self);\nexport const clean = (h) => purify.sanitize(h);\nexport const pick = (self) => self.id;\n`,
      otherFunctionLocal: `${SERVER}${TOP_LEVEL}export function boot(dom) { const window = dom.window; return window.document; }\n`,
      methodLocalSelf: `${SERVER}const purify = createDOMPurify(self);\nexport const clean = (h) => purify.sanitize(h);\nexport class Q { run() { const self = this; return () => self; } }\n`,
      inFunctionWithOtherParam: `${SERVER}export function clean(h) { const purify = createDOMPurify(window); return purify.sanitize(h); }\nexport function onResize(window: { innerWidth: number }) { return window.innerWidth; }\n`,
      siblingBlock: `${SERVER}export function clean(h, dom) {\n  if (dom) { const window = dom.window; use(window); }\n  const purify = createDOMPurify(window);\n  return purify.sanitize(h);\n}\n`,
      otherCatch: `${SERVER}try { boot(); } catch (window) { log(window); }\n${TOP_LEVEL}`,
    };
    expect(tiers(cases)).toEqual(all(cases, ["high"]));
  });

  it("still reports over an ambient declaration, which describes the global rather than replacing it", () => {
    const cases = {
      declareConst: `${SERVER}declare const window: any;\n${TOP_LEVEL}`,
      declareVarSelf: `${SERVER}declare var self: any;\nconst purify = createDOMPurify(self);\nexport const clean = (h) => purify.sanitize(h);\n`,
      declareGlobal: `${SERVER}declare global {\n  var window: any;\n  const self: any;\n}\n${TOP_LEVEL}`,
      declareModule: `${SERVER}declare module "server-window" {\n  export const window: any;\n}\n${TOP_LEVEL}`,
    };
    expect(tiers(cases)).toEqual(all(cases, ["high"]));
  });

  it("stays silent when the `window` binding is in scope at the call: an enclosing parameter, block local, hoisted var or catch binding", () => {
    const cases = {
      enclosingParam: `${SERVER}export function clean(window: any, h: string) { const purify = createDOMPurify(window); return purify.sanitize(h); }\n`,
      enclosingArrowParam: `${SERVER}export const clean = (window: any, h: string) => createDOMPurify(window).sanitize(h);\n`,
      enclosingBlockConst: `${SERVER}export function clean(h, dom) {\n  if (dom) {\n    const window = dom.window;\n    const purify = createDOMPurify(window);\n    return purify.sanitize(h);\n  }\n  return "";\n}\n`,
      hoistedVar: `${SERVER}export function clean(h, dom) {\n  if (dom) { var window = dom.window; }\n  const purify = createDOMPurify(window);\n  return purify.sanitize(h);\n}\n`,
      enclosingCatch: `${SERVER}export function clean(h) {\n  try { return h; } catch (self) { return createDOMPurify(self).sanitize(h); }\n}\n`,
    };
    expect(tiers(cases)).toEqual(all(cases, []));
  });

  it("names the call by its identifiers only, never by the scanned argument text", () => {
    const text = `${CREATE}const purify = createDOMPurify(window);\n${render('purify.sanitize("<img src=x onerror=SECRET_TOKEN_VALUE>")')}`;
    const [finding] = detectSsrSanitizerFindings([{ path: "src/article.tsx", text }]);
    expect(finding?.evidence).not.toContain("SECRET_TOKEN_VALUE");
    expect(finding?.evidence).not.toContain("onerror");
  });
});

const run = (text: string, path = "lib/sanitize.server.ts") => detectSsrSanitizerFindings([{ path, text }]);

describe("ssr-sanitizer cost and depth (GitLab #2003)", () => {
  // Work, not seconds: an elapsed-time assertion measures the machine. The number of tree-node visits
  // must grow in step with the file, so the same shape at four times the size costs about four times
  // as much; per-call rescanning makes it about sixteen times.
  // Tree-node expansions plus statement checks: the second is what the module-level scans (imports,
  // `server-only`) spend, which a per-call re-scan of the statement list multiplies and `forEachChild`
  // never sees.
  const visits = (text: string) => {
    walked.calls = 0;
    walked.statementChecks = 0;
    run(text, "src/component.tsx");
    return walked.calls + walked.statementChecks;
  };
  const grows = (make: (n: number) => string) => visits(make(400)) / visits(make(100));

  it("computes the enclosing async component's JSX fact once, not per sanitizer call", () => {
    const component = (n: number) => `import DOMPurify from "dompurify";\nexport async function C() {\n${Array.from({ length: n }, (_, i) => `  const x${i} = DOMPurify.sanitize(a${i});`).join("\n")}\n  return <div>{x0}</div>;\n}\n`;
    expect(run(component(3), "src/component.tsx")).toHaveLength(3);
    expect(grows(component)).toBeLessThan(6);
  });

  it("decides once per file that the module is server-only, not once per sanitizer call (269-S1-1)", () => {
    const top = (n: number) => `import "server-only";\nimport DOMPurify from "dompurify";\n${Array.from({ length: n }, (_, i) => `export const x${i} = DOMPurify.sanitize(a${i});`).join("\n")}\n`;
    expect(run(top(3))).toHaveLength(3);
    expect(grows(top)).toBeLessThan(6);
  });

  it("computes what the module binds once for top-level factory calls over window", () => {
    const top = (n: number) => `import "server-only";\nimport createDOMPurify from "dompurify";\n${Array.from({ length: n }, (_, i) => `const p${i} = createDOMPurify(window);`).join("\n")}\nexport const clean = (h) => p0.sanitize(h);\n`;
    expect(run(top(3))).toHaveLength(1);
    expect(grows(top)).toBeLessThan(6);
  });

  it("computes what a function binds once for factory calls inside it", () => {
    const inFn = (n: number) => `import "server-only";\nimport createDOMPurify from "dompurify";\nexport function f(h) {\n${Array.from({ length: n }, (_, i) => `  const p${i} = createDOMPurify(window);`).join("\n")}\n  return p0.sanitize(h);\n}\n`;
    expect(run(inFn(3))).toHaveLength(1);
    expect(grows(inFn)).toBeLessThan(6);
  });

  it("keeps the memo per scope: a binding in one function does not clear a call in its sibling", () => {
    const text = `import "server-only";\nimport createDOMPurify from "dompurify";\nexport function a(window, h) { return createDOMPurify(window).sanitize(h); }\nexport function b(h) { return createDOMPurify(window).sanitize(h); }\nexport function c(h) { return createDOMPurify(window).sanitize(h); }\n`;
    expect(run(text).map((f) => f.location)).toHaveLength(2);
  });

  // The parser recurses per nesting level; its limit is a property of the host stack, so the test plants
  // a file far past it (an exact bound would be a guess about this machine's stack).
  const DEEP = 20000;
  const deepFile = `import DOMPurify from "dompurify";\nexport async function f(h) {\n${"{".repeat(DEEP)}\nreturn <div>{DOMPurify.sanitize(h)}</div>;\n${"}".repeat(DEEP)}\n}\n`;
  const okFile = `import DOMPurify from "dompurify";\nexport async function g(h) { return <div>{DOMPurify.sanitize(h)}</div>; }\n`;

  // The two "(no parse cache)" rows ask for the ordinary tree by name: every other row gets the read-only one.
  const ordinary = <T>(row: () => T): T => withSourceParseCache({ parse: parseFresh }, row);

  it("(no parse cache) discloses a file nested past the parser's limit and still delivers another file's finding", () => {
    const rows = ordinary(() => detectSsrSanitizerFindings([{ path: "src/deep.tsx", text: deepFile }, { path: "src/ok.tsx", text: okFile }]));
    const finding = rows.filter((f) => f.id.startsWith("XSS-ssr-browser-sanitizer-"));
    expect(finding.map((f) => f.location.split(":")[0])).toEqual(["src/ok.tsx"]);
    const disclosure = rows.filter((f) => f.id === "M1-SSR-SANITIZER-00");
    expect(disclosure).toHaveLength(1);
    expect(disclosure[0]).toMatchObject({ severity: "Info", confidence: "N/A", category: "Coverage", location: "src/deep.tsx", mechanical: true });
    expect(disclosure[0]?.taxonomy).toMatch(/^Coverage — browser-only sanitizer check not assessed \(/);
    expect(disclosure[0]?.evidence).toContain("src/deep.tsx");
    expect(disclosure[0]?.evidence).toContain("Provenance:");
    expect(disclosure[0]?.evidence).toContain("Falsifier:");
    expect(rows).toHaveLength(2);
  });

  it("does not name a deep file that never mentions the package, and parses normally afterwards", () => {
    const noPackage = `export function f(h) {\n${"{".repeat(DEEP)}\nreturn h;\n${"}".repeat(DEEP)}\n}\n`;
    expect(run(noPackage, "src/gen.ts")).toEqual([]);
    expect(run(okFile, "src/ok.tsx")).toHaveLength(1);
  });

  it("(no parse cache) walks a tree thousands deep without a bracket in it, reporting instead of throwing", () => {
    const concat = `import DOMPurify from "dompurify";\nexport async function C() {\n  const s = ${"1 + ".repeat(50000)}1;\n  return <div>{DOMPurify.sanitize(s)}</div>;\n}\n`;
    const rows = ordinary(() => run(concat, "src/concat.tsx"));
    expect(rows.map((f) => f.id.startsWith("XSS-ssr-browser-sanitizer-"))).toEqual([true]);
    const chain = `import DOMPurify from "dompurify";\nexport async function C() {\n  const s = a${".b()".repeat(50000)};\n  return <div>{DOMPurify.sanitize(s)}</div>;\n}\n`;
    expect(ordinary(() => run(chain, "src/chain.tsx")).map((f) => f.id.startsWith("XSS-ssr-browser-sanitizer-"))).toEqual([true]);
  });
});

// The production parse: a real MechanicalScanContext hands detectors trees through its shared parse cache,
// which wraps each one in a read-only membrane after a recursive warm-up walk (`readonlySourceFile`).
// That walk overflows on trees TypeScript parsed cleanly, so the no-cache cases above do not stand in
// for it (269-R1-1).
describe("ssr-sanitizer under the shared parse cache (GitLab #2003, 269-R1-1)", () => {
  const roots: string[] = [];
  afterAll(() => {
    for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
  });
  const underCache = (files: Record<string, string>) => {
    const root = mkdtempSync(join(tmpdir(), "harvey-ssr-cache-"));
    roots.push(root);
    mkdirSync(join(root, "src"));
    writeFileSync(join(root, "package.json"), JSON.stringify({ name: "ssr-cache" }));
    for (const [name, text] of Object.entries(files)) writeFileSync(join(root, "src", name), text);
    const context = new MechanicalScanContext(root);
    try {
      // GitLab #2020: the scan inventory now leaves such a file out of every source view before any
      // detector runs (src/scan/walk-depth.ts), so the files go to the detector directly, under the
      // context's parse cache, to keep the detector's own guard for direct callers under test.
      return context.withAstCache(() => detectSsrSanitizerFindings(Object.entries(files).map(([name, text]) => ({ path: `src/${name}`, text }))));
    } finally {
      context.dispose();
    }
  };
  const concat = (terms: number) => `import DOMPurify from "dompurify";\nexport async function C() {\n  const s = ${"1 + ".repeat(terms)}1;\n  return <div>{DOMPurify.sanitize(s)}</div>;\n}\n`;
  const okFile = `import DOMPurify from "dompurify";\nexport async function g(h) { return <div>{DOMPurify.sanitize(h)}</div>; }\n`;
  const isFinding = (f: { id: string }) => f.id.startsWith("XSS-ssr-browser-sanitizer-");

  it("discloses a long concatenation TypeScript parses but the cache's own tree walk overflows on, and still delivers the other file's finding", () => {
    const rows = underCache({ "big.tsx": concat(40000), "ok.tsx": okFile });
    expect(rows.filter(isFinding).map((f) => f.location.split(":")[0])).toEqual(["src/ok.tsx"]);
    const disclosure = rows.filter((f) => f.id === "M1-SSR-SANITIZER-00");
    expect(disclosure).toHaveLength(1);
    expect(disclosure[0]).toMatchObject({ severity: "Info", confidence: "N/A", category: "Coverage", location: "src/big.tsx" });
    expect(disclosure[0]?.taxonomy).toBe("Coverage — browser-only sanitizer check not assessed (file too deeply nested for the shared parse)");
    expect(disclosure[0]?.evidence).toContain("shared parse cache's own tree walk");
    expect(disclosure[0]?.evidence).not.toMatch(/parser overflowed|only recursion/);
  });

  it("discloses a file nested past TypeScript's own parser limit under the cache", () => {
    const deep = `import DOMPurify from "dompurify";\nexport async function f(h) {\n${"{".repeat(20000)}\nreturn <div>{DOMPurify.sanitize(h)}</div>;\n${"}".repeat(20000)}\n}\n`;
    const rows = underCache({ "deep.tsx": deep, "ok.tsx": okFile });
    expect(rows.filter(isFinding).map((f) => f.location.split(":")[0])).toEqual(["src/ok.tsx"]);
    expect(rows.filter((f) => f.id === "M1-SSR-SANITIZER-00").map((f) => f.location)).toEqual(["src/deep.tsx"]);
  });

  it("reports a concatenation of a size the production parse still holds", () => {
    const rows = underCache({ "mid.tsx": concat(500) });
    expect(rows.map((f) => f.id.startsWith("XSS-ssr-browser-sanitizer-"))).toEqual([true]);
  });
});

describe("ssr-sanitizer import-equals server-DOM imports (GitLab #2034)", () => {
  const body = (imp: string) => `import "server-only";\n${imp}\nimport DOMPurify from "dompurify";\nexport const clean = (h: string) => DOMPurify.sanitize(h);\n`;

  // GitLab #2038: an import-equals binding nothing uses is dropped by the build and loads no DOM (pinned
  // in the #2038 block below), so each binding here is used as a value.
  it("stays silent when the module loads a server DOM through import x = require(...) and uses it", () => {
    expect(run(body(`import jsdom = require("jsdom");\nexport const dom = new jsdom.JSDOM("");`))).toHaveLength(0);
    expect(run(body(`import dom = require("happy-dom");\nexport const win = new dom.Window();`))).toHaveLength(0);
    expect(run(body(`import reg = require("global-jsdom/register");\nreg();`))).toHaveLength(0);
  });

  it("still reports a type-only import-equals, which loads nothing at run time", () => {
    expect(run(body(`import type jsdom = require("jsdom");`))).toHaveLength(1);
  });

  it("leaves an import-equals alias, and a require of another package, unchanged", () => {
    expect(run(body(`import x = Some.Namespace;`))).toHaveLength(1);
    expect(run(body(`import jsdom = Server.jsdom;`))).toHaveLength(1);
    expect(run(body(`import fs = require("node:fs");`))).toHaveLength(1);
  });
});

describe("ssr-sanitizer type-only server-DOM imports (GitLab #2001)", () => {
  const body = `import "server-only";\nimport DOMPurify from "dompurify";\nexport const clean = (h: string) => DOMPurify.sanitize(h);\n`;
  const instance = (imp: string) => `import "server-only";\n${imp}\nimport createDOMPurify from "dompurify";\nconst purify = createDOMPurify(window);\nexport const clean = (h: string) => purify.sanitize(h);\n`;
  const control = run(body);

  it("reports a type-only import at the control's severity and tier", () => {
    expect(control).toHaveLength(1);
    const cases = {
      importType: body.replace(`import "server-only";`, `import "server-only";\nimport type { JSDOM } from "jsdom";`),
      everySpecifierType: body.replace(`import "server-only";`, `import "server-only";\nimport { type JSDOM } from "jsdom";`),
      importTypeDefault: body.replace(`import "server-only";`, `import "server-only";\nimport type JSDOM from "jsdom";`),
      importTypeNamespace: body.replace(`import "server-only";`, `import "server-only";\nimport type * as dom from "jsdom";`),
      typeRegistrator: instance(`import type { GlobalRegistrator } from "@happy-dom/global-registrator";`),
    };
    for (const [name, text] of Object.entries(cases)) {
      const rows = run(text);
      expect(rows.map((f) => [f.severity, f.precisionTier]), name).toEqual([[control[0]!.severity, control[0]!.precisionTier]]);
    }
  });

  // GitLab #2038: a value binding counts once the module uses it; an unused one is dropped by the build.
  it("stays silent for a used value, mixed, default or namespace import, an empty-named or a bare side-effect import", () => {
    const cases = {
      value: body.replace(`import "server-only";`, `import "server-only";\nimport { JSDOM } from "jsdom";\nconst dom = new JSDOM("");`),
      mixed: body.replace(`import "server-only";`, `import "server-only";\nimport { JSDOM, type DOMWindow } from "jsdom";\nconst dom = new JSDOM("");`),
      defaultImport: body.replace(`import "server-only";`, `import "server-only";\nimport jsdom from "jsdom";\nconst dom = new jsdom.JSDOM("");`),
      namespace: body.replace(`import "server-only";`, `import "server-only";\nimport * as dom from "jsdom";\nconst page = new dom.JSDOM("");`),
      emptyNamed: body.replace(`import "server-only";`, `import "server-only";\nimport {} from "jsdom";`),
      registrator: body.replace(`import "server-only";`, `import "server-only";\nimport "global-jsdom/register";`),
      happyDomRegistrator: instance(`import { GlobalRegistrator } from "@happy-dom/global-registrator";\nGlobalRegistrator.register();`),
    };
    for (const [name, text] of Object.entries(cases)) expect(run(text), name).toHaveLength(0);
  });

  it("a type-only import beside a value import of the same package still counts the value one", () => {
    expect(run(body.replace(`import "server-only";`, `import "server-only";\nimport type { DOMWindow } from "jsdom";\nimport { JSDOM } from "jsdom";\nconst dom = new JSDOM("");`))).toHaveLength(0);
  });
});

describe("ssr-sanitizer receiver spellings of the global window (GitLab #1995)", () => {
  const instance = (arg: string, pre = "") => `import "server-only";\n${pre}import createDOMPurify from "dompurify";\nconst purify = createDOMPurify(${arg});\nexport const clean = (h: string) => purify.sanitize(h);\n`;
  const control = run(instance("window"));

  it("follows a cast, assertion or element access on the receiver like the bare window", () => {
    expect(control).toHaveLength(1);
    const args = {
      asAny: "(globalThis as any).window",
      typeAssertion: "(<any>globalThis).window",
      nonNull: "globalThis!.window",
      elementAccess: `globalThis["window"]`,
      elementAccessSingleQuote: `globalThis['window']`,
      castOnElementAccess: `(globalThis as any)["window"]`,
      intersectionCast: "(globalThis as typeof globalThis & { window: Window }).window",
      satisfies: "(globalThis satisfies object).window",
      wholeArgumentCast: "(globalThis as any).window as any",
    };
    for (const [name, arg] of Object.entries(args)) {
      expect(run(instance(arg)).map((f) => [f.severity, f.precisionTier]), name).toEqual([[control[0]!.severity, control[0]!.precisionTier]]);
    }
  });

  it("stays silent when globalThis is bound in scope at the call or a DOM package is imported", () => {
    const cases = {
      param: `import "server-only";\nimport createDOMPurify from "dompurify";\nexport function clean(globalThis: any, h: string) { return createDOMPurify((globalThis as any).window).sanitize(h); }\n`,
      localConst: `import "server-only";\nimport createDOMPurify from "dompurify";\nexport function clean(h: string) { const globalThis = makeGlobal(); return createDOMPurify(globalThis["window"]).sanitize(h); }\n`,
      moduleConst: instance("(globalThis as any).window", "const globalThis = makeGlobal();\n"),
      jsdom: instance("(globalThis as any).window", `import { JSDOM } from "jsdom";\nnew JSDOM("");\n`),
      happyDom: instance("globalThis!.window", `import { Window } from "happy-dom";\nnew Window();\n`),
      linkedom: instance(`globalThis["window"]`, `import { parseHTML } from "linkedom";\nparseHTML("");\n`),
    };
    for (const [name, text] of Object.entries(cases)) expect(run(text), name).toHaveLength(0);
  });

  it("does not follow a window read from some other object", () => {
    for (const arg of ["(other as any).window", `other["window"]`, "(globalThis as any).document", `globalThis["document"]`, "(globalThis as any)[key]"]) {
      expect(run(instance(arg)), arg).toHaveLength(0);
    }
  });
});

describe("ssr-sanitizer server-DOM imports the build drops (GitLab #2038)", () => {
  const body = (imp: string, path = "lib/sanitize.server.ts") => run(`import "server-only";\n${imp}\nimport DOMPurify from "dompurify";\nexport const clean = (h: string) => DOMPurify.sanitize(h);\n`, path);

  it("reports a server-DOM import whose binding is never used, at review tier, and says why", () => {
    const rows = body(`import reg from "global-jsdom/register";`);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ severity: "High", precisionTier: "review" });
    expect(rows[0]!.evidence).toContain("`reg`");
    expect(rows[0]!.evidence).toContain("verbatimModuleSyntax");
  });

  it("reports an unused import-equals, namespace, named or type-only-used binding", () => {
    const cases = {
      importEquals: `import reg = require("global-jsdom/register");`,
      namespace: `import * as dom from "jsdom";`,
      named: `import { JSDOM } from "jsdom";`,
      typeUseOnly: `import { JSDOM } from "jsdom";\nlet page: JSDOM | undefined;\ntype W = typeof JSDOM;`,
      propertyNamesOnly: `import { JSDOM } from "jsdom";\nconst o = { JSDOM: 1 };\nexport const p = o.JSDOM;`,
      shadowedByParameter: `import { JSDOM } from "jsdom";\nexport function make(JSDOM: any) { return new JSDOM(""); }`,
      shadowedByLocal: `import reg from "global-jsdom/register";\nexport function f() { const reg = () => 0; return reg(); }`,
      implementsOnly: `import { JSDOM } from "jsdom";\nexport class Page implements JSDOM {}`,
    };
    for (const [name, imp] of Object.entries(cases)) expect(body(imp).map((f) => f.precisionTier), name).toEqual(["review"]);
  });

  it("stays silent once the binding is used as a value, re-exported or extended", () => {
    const cases = {
      constructed: `import { JSDOM } from "jsdom";\nconst dom = new JSDOM("");`,
      memberOfDefault: `import jsdom from "jsdom";\nexport const make = () => new jsdom.JSDOM("");`,
      called: `import reg from "global-jsdom/register";\nreg();`,
      reExported: `import reg from "global-jsdom/register";\nexport { reg };`,
      shorthand: `import { JSDOM } from "jsdom";\nexport const deps = { JSDOM };`,
      extended: `import { JSDOM } from "jsdom";\nexport class Page extends JSDOM {}`,
      importEqualsUsed: `import jsdom = require("jsdom");\nexport const page = new jsdom.JSDOM("");`,
    };
    for (const [name, imp] of Object.entries(cases)) expect(body(imp), name).toHaveLength(0);
  });

  it("still counts a bare import, and an unused binding in a JavaScript file, which keeps every import", () => {
    expect(body(`import "global-jsdom/register";`)).toHaveLength(0);
    const js = `import "server-only";\nimport reg from "global-jsdom/register";\nimport DOMPurify from "dompurify";\nexport const clean = (h) => DOMPurify.sanitize(h);\n`;
    expect(run(js, "lib/sanitize.server.js")).toHaveLength(0);
    expect(run(js, "lib/sanitize.server.ts")).toHaveLength(1);
  });
});

describe("ssr-sanitizer dompurify through import-equals (GitLab #2040)", () => {
  const body = (imp: string) => run(`import "server-only";\n${imp}\nexport const clean = (h: string) => DOMPurify.sanitize(h);\n`);

  it("binds `import DOMPurify = require(\"dompurify\")` as the default import does", () => {
    const control = body(`import DOMPurify from "dompurify";`);
    expect(control).toHaveLength(1);
    expect(body(`import DOMPurify = require("dompurify");`).map((f) => [f.severity, f.precisionTier, f.evidence])).toEqual([[control[0]!.severity, control[0]!.precisionTier, control[0]!.evidence]]);
  });

  it("binds nothing through a type-only import-equals or a namespace alias", () => {
    expect(body(`import type DOMPurify = require("dompurify");`)).toHaveLength(0);
    expect(body(`import DOMPurify = Some.Namespace;`)).toHaveLength(0);
  });
});
