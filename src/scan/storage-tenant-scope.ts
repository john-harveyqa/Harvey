// #1198 STORAGE-TENANT-SCOPE — a Supabase storage object path built from the caller-supplied
// filename alone, with no tenant prefix or ownership check. OWASP Multi-Tenant Application
// Security Cheat Sheet section 6 ("Use tenant-prefixed paths for file storage", "Validate tenant
// ownership before serving files"). Found as a measured gap by that sheet's independent corpus
// (owasp-multitenant.entries.ts, P-OWASP-MT-STORAGE-PATH).
//
//   supabase.storage.from("attachments").upload(filename, file);    // no tenant prefix
//   supabase.storage.from("attachments").download(filename);       // no ownership check
//
// One tenant overwrites and reads another's objects in a shared bucket.
//
// DISTINCT FROM AUTH-upload-no-limit (leftover-auth.ts): that heuristic flags a storage .upload()
// with no size/MIME guard — an unrelated defect that also fires on this same fixture. Both can be
// true of the same call; this one is its own taxonomy so a reviewer does not mistake the adjacent
// High for coverage of the tenant-path class (the #1062 masking shape, in miniature — see the
// corpus entry note).
//
// The rule that clears a path (GitLab #2009; it replaced a regex over the path's printed source,
// which a comment such as `/* auth */` or a request key named "org" satisfied):
//
//   A path is tenant-scoped when some part of it is a NAME REFERENCE (an identifier or a
//   property-access chain) whose identifier or property names carry a tenant/org or session word,
//   and that reference is not request data. Only names are read: string literals, template text,
//   element-access keys and comments never count. A part that is request data (the shared
//   same-function tracer in ./request-taint.ts) never counts, whatever it is called. A bare
//   identifier bound in the same function is judged by what it was bound to, not by its own name,
//   so `const org = q.get("org")` is the request value it holds, not an org.
//
// So `${tenantId}/${filename}` (a parameter named for a tenant) and `${session.user.tenantId}/...`
// clear; `q.get("org") + "/" + q.get("p")` and `req.query.orgId + "/" + name` do not. A plain
// string literal path (a fixed, non-caller-supplied name) is not this bug and is excluded.
// GitLab #2002's identity-source rule, once it lands, is the stronger provenance test for the
// session half; this narrower rule only stops spelling from clearing a request value.

import ts from "typescript";
import type { Finding } from "../findings.js";
import { callChainNames, loc, parse, type SourceInput } from "../detectors/common.js";
import { mechanicalFinding } from "./common.js";
import { EVIDENCE_PLACEHOLDER, accessChainLabel } from "./evidence-label.js";
import { requestTaintIn, taintOf } from "./request-taint.js";

const SOURCE_EXT = /\.(ts|tsx|js|jsx|mjs|cjs)$/;
const NON_SHIPPING_PATH = /(^|\/)(tests?|__tests__|__mocks__|__fixtures__|spec|specs|e2e|fixtures?|examples?|playground|docs?|samples?|benchmarks?)\//i;
const NON_SHIPPING_FILE = /\.(test|spec)([.-]|$)|\.stories\./i;

// A name that denotes a tenant/org discriminator or a verified-session accessor (the sheet's own
// remedy, "validate tenant ownership before serving files", via the session). Tested against one
// identifier or property name at a time, never against source text. `org` counts only as the whole
// name (`user.org`), as the former `\borg\b` text test did: `orgId` matched neither then nor now.
const TENANT_OR_SESSION_NAME = /(tenant|organi[sz]ation|^org$|workspace|session|auth|claims|jwt|principal|viewer|membership)/i;

const STORAGE_METHOD = /^(upload|download)$/;

// `<client>.storage.from("<bucket>").upload(...)` / `.download(...)` — the receiver one level down
// must be a `.from(...)` call whose OWN receiver mentions `.storage`.
function isStorageFromChain(expr: ts.Expression): boolean {
  if (!ts.isCallExpression(expr) || !ts.isPropertyAccessExpression(expr.expression)) return false;
  if (expr.expression.name.text !== "from") return false;
  return /\.storage\b/.test(expr.expression.expression.getText());
}

function isFunctionLike(n: ts.Node): boolean {
  return (
    ts.isFunctionDeclaration(n) ||
    ts.isFunctionExpression(n) ||
    ts.isArrowFunction(n) ||
    ts.isMethodDeclaration(n) ||
    ts.isConstructorDeclaration(n)
  );
}

function enclosingFunction(n: ts.Node): ts.Node | undefined {
  for (let cur: ts.Node | undefined = n.parent; cur; cur = cur.parent) if (isFunctionLike(cur)) return cur;
  return undefined;
}

// `const <name> = <initializer>` declared in the same function — so a path built once
// (`const path = \`${tenantId}/${filename}\`;`) and passed by name still reads its tenant wording.
function localBinding(fn: ts.Node, name: string): ts.Expression | undefined {
  let found: ts.Expression | undefined;
  const visit = (node: ts.Node) => {
    if (found) return;
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.name.text === name && node.initializer) {
      found = node.initializer;
      return;
    }
    if (!isFunctionLike(node) || node === fn) ts.forEachChild(node, visit);
  };
  ts.forEachChild(fn, visit);
  return found;
}

// Does a name reference inside `expr` carry a tenant or session name (the rule in the header)?
// Walks the AST, so comments and literal text are never seen. `seen` stops a binding cycle
// (`let p = …; p = p + x`) from recursing forever.
function mentionsTenantOrSession(
  expr: ts.Expression,
  fn: ts.Node | undefined,
  tainted: ReadonlyMap<string, string>,
  seen: Set<string> = new Set(),
): boolean {
  if (taintOf(expr, tainted) !== undefined) return false;
  if (ts.isIdentifier(expr)) {
    const bound = fn && !seen.has(expr.text) ? localBinding(fn, expr.text) : undefined;
    if (bound) return mentionsTenantOrSession(bound, fn, tainted, new Set([...seen, expr.text]));
    return TENANT_OR_SESSION_NAME.test(expr.text);
  }
  if (ts.isPropertyAccessExpression(expr)) {
    if (TENANT_OR_SESSION_NAME.test(expr.name.text)) return true;
    return mentionsTenantOrSession(expr.expression, fn, tainted, seen);
  }
  if (ts.isElementAccessExpression(expr)) {
    if (mentionsTenantOrSession(expr.expression, fn, tainted, seen)) return true;
    const key = expr.argumentExpression;
    return !ts.isStringLiteralLike(key) && mentionsTenantOrSession(key, fn, tainted, seen);
  }
  let found = false;
  ts.forEachChild(expr, (child) => {
    if (!found && ts.isExpression(child) && !ts.isStringLiteralLike(child)) {
      found = mentionsTenantOrSession(child, fn, tainted, seen);
    } else if (!found && ts.isTemplateSpan(child)) {
      found = mentionsTenantOrSession(child.expression, fn, tainted, seen);
    }
  });
  return found;
}

// #1198/#1344: the path came OUT OF A ROW the caller already had to be entitled to fetch.
// `const { data: job } = await supabase.from("export_jobs").select("*").eq("id", id).single();
// storage.from("exports").download(job.storage_path)` is the SAFEST real-world spelling of this
// download, and the name test above scored it identically to the unguarded one — `job.storage_path`
// contains none of the tenant/session words, because a DB-derived path never does. Two detectors
// then disagreed about one route: harvey-path-traversal was deliberately taught to stay silent on
// exactly this shape (#1220), while this one reported High.
//
// Same reasoning #1220 encoded as its `$Q.eq(...)` sanitizer, expressed for an AST detector: the
// entitlement lives in the QUERY that produced the row, not in the path string. Scoped to the
// enclosing function, and to a binding whose initializer is a real `.from(...).select(...)` chain —
// a bare property access on an unresolved name still reports.
function rootIdentifier(expr: ts.Expression): string | undefined {
  let cur: ts.Expression = expr;
  while (ts.isPropertyAccessExpression(cur) || ts.isElementAccessExpression(cur)) cur = cur.expression;
  return ts.isIdentifier(cur) ? cur.text : undefined;
}

function isDbReadChain(expr: ts.Expression): boolean {
  const call = ts.isAwaitExpression(expr) ? expr.expression : expr;
  if (!ts.isCallExpression(call)) return false;
  const names = callChainNames(call);
  return names.includes("from") && (names.includes("select") || names.includes("single"));
}

// Does `name` bind, in this function, to the result of a DB read? Handles both the plain
// `const row = await …` form and the destructured `const { data: row } = await …` Supabase idiom,
// which is the one that actually appears and which localBinding above cannot see.
function bindsToDbRead(fn: ts.Node, name: string): boolean {
  let found = false;
  const visit = (node: ts.Node) => {
    if (found) return;
    if (ts.isVariableDeclaration(node) && node.initializer && isDbReadChain(node.initializer)) {
      if (ts.isIdentifier(node.name) && node.name.text === name) found = true;
      else if (ts.isObjectBindingPattern(node.name) && node.name.elements.some((el) => ts.isIdentifier(el.name) && el.name.text === name)) found = true;
      if (found) return;
    }
    if (!isFunctionLike(node) || node === fn) ts.forEachChild(node, visit);
  };
  ts.forEachChild(fn, visit);
  return found;
}

function pathIsDbDerived(objectPath: ts.Expression, call: ts.CallExpression): boolean {
  const root = rootIdentifier(objectPath);
  const fn = root === undefined ? undefined : enclosingFunction(call);
  return fn !== undefined && root !== undefined && bindsToDbRead(fn, root);
}

// The path argument as the evidence prints it: an identifier or access chain by its names, anything
// else as the placeholder, so no literal from the target's source reaches the report (GitLab #2009,
// the treatment GitLab #2006 gave client-supplied-tenant).
function pathLabel(objectPath: ts.Expression): string {
  return accessChainLabel(objectPath)?.join(".") ?? EVIDENCE_PLACEHOLDER;
}

function detectFile(path: string, sf: ts.SourceFile): Finding[] {
  const findings: Finding[] = [];
  const taintAt = requestTaintIn(sf);
  const visit = (n: ts.Node) => {
    if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) && STORAGE_METHOD.test(n.expression.name.text)) {
      const method = n.expression.name.text;
      if (isStorageFromChain(n.expression.expression)) {
        const objectPath = n.arguments[0];
        if (
          objectPath &&
          !ts.isStringLiteralLike(objectPath) &&
          !mentionsTenantOrSession(objectPath, enclosingFunction(n), taintAt(n)) &&
          !pathIsDbDerived(objectPath, n)
        ) {
          findings.push(
            mechanicalFinding({
              id: `STORAGE-path-no-tenant-${method}-${path.replace(/[^a-zA-Z0-9]+/g, "-")}-${n.getStart(sf)}`,
              title: `${path} — storage ${method}() path has no tenant prefix or ownership check`,
              severity: "High",
              category: "Broken access control",
              taxonomy: "Storage object path without a tenant prefix (cross-tenant object read/overwrite)",
              location: loc(path, sf, n),
              evidence: `Heuristic "storage-tenant-scope" matched \`storage.from(...).${method}(${pathLabel(objectPath)}, …)\`, whose path does not mention a tenant/org discriminator or a session accessor.`,
              impact:
                "In a shared bucket, one tenant can overwrite or read another tenant's object by supplying the same filename — the path is the only isolation gate and it carries no tenant scope.",
              fix: "Prefix the object path with the tenant/org id from the verified session (e.g. `${session.user.tenantId}/${filename}`), and validate the caller owns that prefix before serving a download.",
              precisionTier: "review",
            }),
          );
        }
      }
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
  return findings;
}

export function detectStorageTenantScopeFindings(files: SourceInput[]): Finding[] {
  return files
    .filter((f) => SOURCE_EXT.test(f.path) && !NON_SHIPPING_PATH.test(f.path) && !NON_SHIPPING_FILE.test(f.path))
    .flatMap((f) => detectFile(f.path, parse(f.path, f.text)));
}
