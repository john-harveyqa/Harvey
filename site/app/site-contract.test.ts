import { readFileSync, readdirSync, statSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import sitemap from "./sitemap";

// The offline half of the #1308 guard. src/cli/site-smoke.ts asks whether a DEPLOYMENT still
// serves what the repo declares; this asks whether the repo is self-consistent in the first place,
// and it runs in `pnpm verify` with no network and no build.
//
// It exists because /intake 404ed in production for days with nothing to notice it, and because
// the pages built by #723-#727 could be added, declared and linked in three separate places with
// no check that the three agreed. sitemap.ts is treated as the route contract throughout: it is
// what search engines are handed and what the smoke check compares the deployment against.
//
// No import from `next` anywhere in this file, deliberately — CI installs the repo root's deps but
// never site/node_modules, so a test that needed the Next runtime would be skipped in CI, which is
// the silent-omission shape this whole guard is against.

const APP_DIR = dirname(fileURLToPath(import.meta.url));
const SITE_DIR = join(APP_DIR, "..");

const declared = sitemap().map((entry) => {
  const path = entry.url.replace(/^https?:\/\/[^/]+/, "");
  return path === "" ? "/" : path;
});

function walk(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const full = join(dir, name);
    if (name === "node_modules" || name === ".next") return [];
    return statSync(full).isDirectory() ? walk(full) : [full];
  });
}

const appFiles = walk(APP_DIR);
const pageFiles = appFiles.filter((f) => /\/page\.tsx$/.test(f));

/** "app/pricing/page.tsx" -> "/pricing"; "app/page.tsx" -> "/". */
function routeOf(pageFile: string): string {
  const dir = relative(APP_DIR, dirname(pageFile));
  return dir === "" ? "/" : `/${dir}`;
}

// Redirect sources are live paths too — /intake resolves via next.config.mjs, not a page file.
const redirectSources = [...readFileSync(join(SITE_DIR, "next.config.mjs"), "utf8").matchAll(/source:\s*"([^"]+)"/g)].map(
  (m) => m[1],
);

describe("site route contract", () => {
  it("declares every page that exists, and every declared page exists", () => {
    expect(new Set(pageFiles.map(routeOf))).toEqual(new Set(declared));
  });

  it("resolves every internal link to a declared route, a redirect, or an in-page anchor", () => {
    const dead: string[] = [];
    for (const file of appFiles.filter((f) => f.endsWith(".tsx"))) {
      for (const [, href] of readFileSync(file, "utf8").matchAll(/href="([^"]+)"/g)) {
        if (!href.startsWith("/") || href.startsWith("//")) continue;
        const path = href.split("#")[0] || "/";
        if (declared.includes(path) || redirectSources.includes(path)) continue;
        dead.push(`${relative(SITE_DIR, file)} → ${href}`);
      }
    }
    // A dead internal link is what a prospect meets after a page is renamed or a deploy goes out
    // without one, and nothing else in the toolchain looks at hrefs.
    expect(dead).toEqual([]);
  });

  it("reads the result of every Resend send, so no email can fail unobserved", () => {
    // A Resend rejection is an HTTP 4xx, not a thrown error. Both requester confirmations used to
    // sit in a bare `try { await sendEmail(...) } catch`, which cannot see one — so a confirmation
    // bouncing for every single lead (what the resend.dev sandbox sender does for anyone but the
    // account owner) left no trace anywhere. Discarding the response is the whole failure.
    // sample-pdf.ts (GitLab #410) sends through an injected `deps.send`; the same rule holds there.
    const discarded = ["api/scan/route.ts", "api/scan/sample-pdf.ts"].flatMap((file) =>
      [...readFileSync(join(APP_DIR, file), "utf8").matchAll(/^[ \t]*await (?:sendEmail|deps\.send|postResendEmail)\(/gm)].map((m) => `${file}: ${m[0].trim()}`));
    expect(discarded).toEqual([]);
    expect(readFileSync(join(APP_DIR, "api/scan/sample-pdf.ts"), "utf8").match(/await deps\.send\(/g)).toHaveLength(2);
  });

  it("documents every environment variable the site reads, so none can go unprovisioned", () => {
    // The whole of #721: /api/scan reads RESEND_API_KEY and SCAN_NOTIFY_TO, they were never set on
    // the Vercel project, and the site shipped anyway. .env.example is the provisioning checklist —
    // a var that never reaches it is a var nobody knows to set.
    const example = readFileSync(join(SITE_DIR, ".env.example"), "utf8");
    // sample-data.ts is the sample report's generated data: it quotes the audited app's source, which reads its own variables.
    const read = new Set(
      appFiles.filter((f) => !f.endsWith("/sample-report/sample-data.ts")).flatMap((f) => [...readFileSync(f, "utf8").matchAll(/process\.env\.([A-Z0-9_]+)/g)].map((m) => m[1])),
    );
    expect([...read].filter((name) => !example.includes(name))).toEqual([]);
  });
});

// GitLab #410 — what the sample-report page tells a visitor about their email address must be what
// happens to it. The request is transactional: one email, a disclosed operational record, no
// marketing. site/app/api/scan/route.test.ts holds the route to the same contract by running it.
describe("sample-report PDF request: what the page says is what the route does", () => {
  /** A component's text as a reader sees it: tags dropped, entities decoded, whitespace collapsed. */
  const visible = (source: string) => source.replace(/\{" "\}/g, " ").replace(/<[^>]+>/g, " ").replace(/&apos;/g, "'").replace(/\s+/g, " ");
  const page = readFileSync(join(APP_DIR, "sample-report/SampleReportClient.tsx"), "utf8");
  const note = page.match(/<p className="form-note">([\s\S]*?)<\/p>/)?.[1] ?? "";

  it("says who sends the PDF, what Harvey keeps, and that it is not marketing consent", () => {
    const text = visible(note);
    expect(text).toContain("We use your email once, to send this PDF.");
    expect(text).toContain("Resend, our email provider, delivers it");
    expect(text).toContain("Harvey keeps a record of the request (your address and when you asked)");
    expect(text).toContain("No mailing list and no follow-up.");
    expect(note).toContain('<Link href="/data-handling">');
    // The claim this replaced: the route also records the request, so "nothing else" was false.
    expect(page).not.toMatch(/nothing else/i);
  });

  it("calls an accepted request accepted, not sent or received", () => {
    const success = visible(page.match(/status === "ok" \? \(([\s\S]*?)\) : \(/)?.[1] ?? "");
    expect(success).toContain("Request accepted.");
    expect(success).not.toMatch(/\b(?:sent|received|delivered)\b/i);
  });

  it("words every coverage note through the shared sampleNoteText, never as a fixed label (GitLab #3064)", () => {
    expect(page).toContain('import { sampleNoteText } from "../../../src/sample-note-labels.mjs";');
    expect(page).toMatch(/\{sampleNoteText\(note\)\}/);
    expect(page).not.toMatch(/Method note/);
  });

  it("labels the page synthetic and names the source of the code", () => {
    const text = visible(page);
    expect(text).toContain("Sample: synthetic code and findings generated by Harvey. Not a client engagement, and not evidence about any live system.");
    expect(text).toContain("an app Harvey wrote to test its own scanners, with defects planted on purpose");
    // The page shows one finding per kind of the run, so its findings heading counts the kinds and does not claim all of the run's findings.
    // The words come from src/sample-page-counts.mjs, which the page and the report's method sentence share (GitLab#3100); src/sample-report.test.ts holds their text.
    expect(page).toContain('import { sampleHeadline, sampleShownSentence } from "../../../src/sample-page-counts.mjs";');
    expect(page).toContain("{sampleHeadline(sampleSource)}");
    expect(page).toContain("{sampleShownSentence(sampleSource)}");
    expect(page).not.toContain("Every finding, with the fix");
  });

  it("makes the same commitment on the data-handling page the form links to", () => {
    const text = visible(readFileSync(join(APP_DIR, "data-handling/page.tsx"), "utf8"));
    expect(text).toContain("Your email address when you ask for the sample report PDF — used once, to email you that PDF.");
    expect(text).toContain("We keep a record of the request (your address and when you asked)");
    expect(text).toContain("Asking for the PDF does not add you to a mailing list");
  });

  it("keeps the unattended smoke check unable to request the PDF", () => {
    // src/cli/site-smoke.ts runs against production. Its one POST must stay the body the handler
    // rejects before it sends anything, or a schedule would start emailing.
    const smoke = readFileSync(join(SITE_DIR, "../src/cli/site-smoke.ts"), "utf8") + readFileSync(join(SITE_DIR, "../src/site-smoke.ts"), "utf8");
    expect(smoke).not.toContain("sample-report-pdf");
    const posts = [...smoke.matchAll(/method:\s*"POST"[\s\S]{0,200}?body:\s*JSON\.stringify\((\{[^)]*\})\)/g)].map((m) => m[1]);
    expect(posts).toEqual(['{ email: "not-an-email" }']);
  });
});

// #1597 — the workspace-conversion hazard, caught in the act. Under the old separate-npm-project
// layout site/node_modules was FLAT, so eslint-config-next's own eslint-plugin-react-hooks@5.2.0
// sat there and was what `next lint` loaded. As a pnpm workspace member site/node_modules holds
// only site's DIRECT deps, so an unlisted one resolves by walking UP to the repo root — where the
// root's own eslint-plugin-react-hooks@7.1.1 lives. MEASURED 2026-07-30: that swap happened, and
// `next build` then failed on a v7-only rule (react-hooks/set-state-in-effect) against app/page.tsx
// code that v5 accepts. It failed loudly here; the same mechanism could just as easily have
// substituted a LOOSER ruleset and gone unnoticed. So: anything eslint-config-next declares that is
// also resolvable from site/ must be at the major it declares, which is only true if site declares
// it itself.
describe("site toolchain isolation under pnpm", () => {
  const configNextDir = dirname(createRequire(join(SITE_DIR, "package.json")).resolve("eslint-config-next/package.json"));
  const declaredDeps: Record<string, string> = JSON.parse(readFileSync(join(configNextDir, "package.json"), "utf8")).dependencies;
  const siteRequire = createRequire(join(SITE_DIR, "package.json"));

  it("never lets a repo-root package shadow a version eslint-config-next pins", () => {
    const shadowed: string[] = [];
    for (const [name, range] of Object.entries(declaredDeps)) {
      let resolved: string;
      try {
        // Not resolvable from site/ is the healthy pnpm case: eslint loads it from
        // eslint-config-next's own tree, at the declared version, and nothing can shadow it.
        resolved = JSON.parse(readFileSync(siteRequire.resolve(`${name}/package.json`), "utf8")).version;
      } catch {
        continue;
      }
      const allowedMajors = range.split("||").map((r) => r.trim().replace(/^[\^~>=<\s]*/, "").split(".")[0]);
      if (!allowedMajors.includes(resolved.split(".")[0])) shadowed.push(`${name}: site resolves ${resolved}, eslint-config-next declares ${range}`);
    }
    expect(shadowed).toEqual([]);
  });
});

// GitLab #1070 — the free RLS checker runs in the visitor's browser against their LIVE Supabase
// project, so the set of HTTP methods it can send is a safety property, not a style choice. It sends
// no DELETE (and no UPDATE): the reasoning, the measurement and the falsifier are the SAFETY block of
// src/supabase-write-probe.ts. These two guards keep the shipped page and the code honest about it.
const CHECKER = join(APP_DIR, "supabase-security-checker/page.tsx");
const REPO_ROOT = join(SITE_DIR, "..");
const SAFE_METHODS = new Set(["GET", "HEAD", "POST"]);

type ReadSource = (absolutePath: string) => string | undefined;
const readFromDisk: ReadSource = (p) => {
  try {
    return statSync(p).isFile() ? readFileSync(p, "utf8") : undefined;
  } catch {
    return undefined;
  }
};

/** Every file the checker page reaches through relative imports, including src/ helpers. */
function importGraph(entry: string, read: ReadSource): Map<string, string> {
  const files = new Map<string, string>();
  const queue = [entry];
  while (queue.length > 0) {
    const file = queue.shift() as string;
    if (files.has(file)) continue;
    const text = read(file);
    if (text === undefined) throw new Error(`checker import graph: cannot read ${relative(REPO_ROOT, file)}`);
    files.set(file, text);
    const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
    const specifiers: string[] = [];
    sf.forEachChild(function visit(node): void {
      if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) && node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)) {
        specifiers.push(node.moduleSpecifier.text);
      } else if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword && node.arguments[0] && ts.isStringLiteral(node.arguments[0])) {
        specifiers.push(node.arguments[0].text);
      }
      node.forEachChild(visit);
    });
    for (const spec of specifiers.filter((s) => s.startsWith("."))) {
      const base = join(dirname(file), spec.replace(/\.js$/, ""));
      const hit = ["", ".ts", ".tsx", "/index.ts", "/index.tsx"].map((ext) => base + ext).find((c) => read(c) !== undefined);
      if (!hit) throw new Error(`checker import graph: ${relative(REPO_ROOT, file)} imports ${spec}, which resolves to no file`);
      queue.push(hit);
    }
  }
  return files;
}

/**
 * Names every place a reachable file could send a method other than GET/HEAD/POST. Fails closed:
 * a request init or method the AST cannot read as a literal is a violation too, because a helper
 * that computes `method` is exactly how a DELETE would get past a text search.
 */
function requestMethodCensus(files: Map<string, string>): string[] {
  const out: string[] = [];
  for (const [file, text] of files) {
    const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
    const at = (node: ts.Node, what: string) =>
      out.push(`${relative(REPO_ROOT, file)}:${sf.getLineAndCharacterOfPosition(node.getStart()).line + 1} ${what}`);
    const literal = (node: ts.Node): string | undefined =>
      ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node) ? node.text : undefined;
    sf.forEachChild(function visit(node): void {
      const text = literal(node);
      if (text !== undefined && text.trim().toUpperCase() === "DELETE") at(node, `the string "${text}"`);
      const callee = ts.isCallExpression(node) || ts.isNewExpression(node) ? node.expression : undefined;
      const calleeName = callee && (ts.isIdentifier(callee) ? callee.text : ts.isPropertyAccessExpression(callee) ? callee.name.text : undefined);
      if ((ts.isCallExpression(node) && calleeName === "fetch") || (ts.isNewExpression(node) && calleeName === "Request")) {
        const init = node.arguments?.[1];
        if (init && (!ts.isObjectLiteralExpression(init) || init.properties.some((p) => ts.isSpreadAssignment(p)))) {
          at(init, `${calleeName}() with a request init that is not a plain object literal`);
        }
      }
      if (ts.isNewExpression(node) && calleeName === "XMLHttpRequest") at(node, "XMLHttpRequest (its method is not readable here)");
      if (ts.isCallExpression(node) && calleeName === "delete" && callee && ts.isPropertyAccessExpression(callee) && /\.from\(/.test(callee.expression.getText(sf))) {
        at(node, "a supabase-js .from(...).delete() call");
      }
      if ((ts.isPropertyAssignment(node) || ts.isShorthandPropertyAssignment(node)) && node.name.getText(sf).replace(/["']/g, "") === "method") {
        const value = ts.isPropertyAssignment(node) ? literal(node.initializer) : undefined;
        if (value === undefined) at(node, "a `method` that is not a string literal");
        else if (!SAFE_METHODS.has(value.toUpperCase())) at(node, `method "${value}"`);
      }
      node.forEachChild(visit);
    });
  }
  return out;
}

describe("free RLS checker — no DELETE (GitLab #1070)", () => {
  // The notice as a reader sees it: JSX text collapsed, entities decoded, tags dropped.
  const page = readFileSync(CHECKER, "utf8");
  const notice = (page.match(/<b>Still a thin slice, not an audit\.<\/b>([\s\S]*?)<\/div>/)?.[1] ?? "")
    .replace(/<[^>]+>/g, "")
    .replace(/&apos;/g, "'")
    .replace(/\s+/g, " ")
    .trim();

  it("tells the client the real limit, not that a DELETE probe would risk a change", () => {
    expect(notice).toContain("it deliberately sends no UPDATE or DELETE");
    expect(notice).toContain("Row-level security silently filters out a row it would refuse to delete");
    expect(notice).toContain("a refused delete gets the same empty success as one that matched nothing");
    expect(notice).toContain("triggers that write elsewhere even when a delete matches no row");
    expect(notice).toContain("UPDATE and DELETE authorization are tested only in a full audit, against an isolated copy of your stack");
    expect(page).not.toMatch(/can(?:'|&apos;|no)t be probed without risking a change|cannot be made non-destructive/i);
  });

  it("sends no DELETE from anything the checker page imports", () => {
    const graph = importGraph(CHECKER, readFromDisk);
    // The walk must actually reach the shared helper module, or a DELETE added there would be unseen.
    expect([...graph.keys()].map((f) => relative(REPO_ROOT, f))).toContain("src/supabase-write-probe.ts");
    expect(requestMethodCensus(graph)).toEqual([]);
  });

  it("names a DELETE however it is spelled, including one computed in an imported helper", () => {
    const census = (pageSource: string, helper = "export const ok = 1;\n") => {
      const virtual = new Map([
        ["/v/app/page.tsx", `import { ok } from "../lib/helper";\n${pageSource}`],
        ["/v/lib/helper.ts", helper],
      ]);
      return requestMethodCensus(importGraph("/v/app/page.tsx", (p) => virtual.get(p)));
    };
    expect(census(`fetch(u, { method: "POST", headers });\n`)).toEqual([]);
    expect(census(`fetch(u, { method: "DELETE" });\n`)).toEqual([
      expect.stringContaining('method "DELETE"'),
      expect.stringContaining('the string "DELETE"'),
    ]);
    expect(census(`fetch(u, { method: \`delete\` });\n`)).toHaveLength(2);
    expect(census(`fetch(u, { method: "PATCH" });\n`)).toEqual([expect.stringContaining('method "PATCH"')]);
    expect(census(`fetch(u, { ...base, headers });\n`)).toEqual([expect.stringContaining("not a plain object literal")]);
    const helperPath = census(
      `import { deleteInit } from "../lib/helper";\nfetch(u, deleteInit());\n`,
      `export const deleteInit = () => ({ method: ["DEL", "ETE"].join("") });\n`,
    );
    expect(helperPath).toEqual([
      expect.stringMatching(/app\/page\.tsx:3 fetch\(\) with a request init that is not a plain object literal/),
      expect.stringMatching(/lib\/helper\.ts:1 a `method` that is not a string literal/),
    ]);
    expect(census(`client.from("t").delete().eq("id", x);\n`)).toEqual([expect.stringContaining(".from(...).delete()")]);
    expect(census(`const x = new XMLHttpRequest();\n`)).toEqual([expect.stringContaining("XMLHttpRequest")]);
  });
});
