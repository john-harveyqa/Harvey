import { describe, expect, it } from "vitest";
import { detectSsrSanitizerFindings } from "./ssr-sanitizer.js";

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
