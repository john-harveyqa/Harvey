// #274: provenance for a saved Lighthouse run. A raw LHR carries only `requestedUrl`
// (http://localhost:3000/…), never WHICH project was built and served behind that port — so a
// measurement whose scratch directory is later removed no longer names its target. This reads the
// target's identity (git remote + commit, package name, resolved next version) with plain file
// reads — no git spawn, so it adds no entry to the audited secret-spawn policy — and
// lighthouse-scan writes it beside the raw LHRs as lighthouse-run.json.

import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { isDirectorySafe, readRegularFileText } from "./fs-walk.js";
import { lineRest } from "./line-rest.js";
import { parseUrl, whatwgNormalForm } from "./secret-redact.js";

export interface SavedLhr {
  route: string;
  attempt: number;
  file: string;
  runtimeError?: string;
  sha256: string;
  lighthouseVersion?: string;
  hostUserAgent?: string;
  // GitLab #1622: the audit host's load when this page was measured; observed timings are its own.
  hostLoad?: { load1: number; cpus: number };
}

interface TargetIdentity {
  dir: string;
  gitRoot?: string;
  subdir?: string;
  gitRemote?: string;
  gitCommit?: string;
  gitNote?: string;
  packageName?: string;
  dependencyVersions?: Record<string, string>;
}

interface LhrProvenance {
  recordedAt: string;
  baseUrl: string;
  failure?: string;
  target?: TargetIdentity;
  lhrs: SavedLhr[];
}

// Readable slug plus a hash of the exact route: slugging alone collapses `/a/b` and `/a_b`.
export function lhrFileName(route: string, attempt: number): string {
  const slug = route.replace(/^\/+|\/+$/g, "").replace(/[^A-Za-z0-9._-]+/g, "_");
  return `lhr.${slug || "root"}.${createHash("sha256").update(route).digest("hex").slice(0, 8)}.try${attempt}.json`;
}

function findGitRoot(start: string): string | undefined {
  let dir = start;
  for (;;) {
    if (existsSync(join(dir, ".git"))) return dir;
    const parent = dirname(dir);
    if (parent === dir) return undefined;
    dir = parent;
  }
}

function readText(path: string): string | undefined {
  try {
    return readRegularFileText(path);
  } catch {
    return undefined;
  }
}

// Resolves HEAD to a commit sha through .git/HEAD → loose ref → packed-refs. A detached HEAD holds
// the sha directly. Returns undefined rather than guessing when any link is missing.
function readGitCommit(gitDir: string): string | undefined {
  const head = readText(join(gitDir, "HEAD"))?.trim();
  if (!head) return undefined;
  if (!head.startsWith("ref: ")) return /^[0-9a-f]{40,64}$/.test(head) ? head : undefined;
  const ref = head.slice(5).trim();
  const loose = readText(join(gitDir, ref))?.trim();
  if (loose && /^[0-9a-f]{40,64}$/.test(loose)) return loose;
  for (const line of (readText(join(gitDir, "packed-refs")) ?? "").split("\n")) {
    const m = /^([0-9a-f]{40,64}) (.+)$/.exec(line.trim());
    if (m && m[2] === ref) return m[1];
  }
  return undefined;
}

// A provenance file is meant to be shared, so nothing secret may survive in a URL it records — the
// git remote AND the --url base. Handles any scheme in any case, userinfo found only inside the
// authority (so a path like /o/r@v2.git keeps its host), IPv6 hosts, and a token in the query or
// fragment (both dropped). scp-style "git@host:org/repo" has no secret in a bare user and is kept;
// "user:secret@host:path" is not.
//
// GitLab #1571/#1643: the input is first brought to WHATWG's normal form (whatwgNormalForm: C0
// controls and spaces stripped at the ends, every tab, LF and CR removed, a special scheme's run of
// / and \ read as `//`), so `http://u:\t/S#@h` and `http:u:/S#@h` are read as Chrome reads them.
// Where the WHATWG URL parser (what Chrome navigates with) accepts the URL, the
// host kept is the parser's own `host`, and the path, query and fragment are the parser's: no
// hand-split decides the host. Userinfo is never written. Where the authority (the text before the
// first / ? # (or \ for a special scheme) after preprocessing, exactly where WHATWG ends it) holds
// an @ or ends in an empty port, a password may have spilled past it: `http://u:/S@h` is host `u`
// with the password as path. On a --url base any colon counts too (see redactUrl). Then everything
// after the authority up to the LAST @ is redacted, and only then are the query and fragment
// dropped, so a password holding # or ? is not cut at its own # and kept.
// `http://localhost:/@scope/pkg` has nothing before that @ and keeps its path; a bare host
// (`https://github.com/o/r@v2.git`) is never touched. Where WHATWG rejects the URL there is no
// resolved host, and the cut is conservative: everything up to the last @ goes.
// No inline-comment strip here: that is git-config syntax (redactGitRemote), and on a --url it cut
// `http://u:pa ;ss@host` to `http://u:pa`, leaking the password's prefix.
const SPECIAL_SCHEMES = new Set(["http", "https", "ws", "wss", "ftp", "file"]);

// `route` marks `raw` as the operator's --url BASE, with the audited route to append. Only a base
// can carry userinfo, so only there is a port also read as a sign that a password spilled past
// the authority (`http://u:12/S@h`: port 12 with the rest of it as path), and the route is appended
// as given, path only, never re-read for a spill: `http://localhost:3000` + `/users/@alice` is kept
// whole. Free text and git remotes (no `route`) read only an @ or an empty port as that sign, so a
// credential-free `http://localhost:3000/users/@alice` quoted in a failure reason is kept too.
export function redactUrl(raw: string, route?: string): string {
  const out = redactOne(raw, route !== undefined);
  if (!route) return out;
  return `${out.replace(/\/$/, "")}${(route.startsWith("/") ? route : `/${route}`).replace(/[?#].*$/s, "")}`;
}

function redactOne(raw: string, isBase: boolean): string {
  const v = whatwgNormalForm(raw);
  const scheme = /^([a-z][a-z0-9+.-]*):\/\/(.*)$/is.exec(v);
  if (scheme) {
    let rest = scheme[2]!;
    const parsed = parseUrl(v);
    if (parsed) {
      const end = rest.search(SPECIAL_SCHEMES.has(scheme[1]!.toLowerCase()) ? /[/?#\\]/ : /[/?#]/);
      const authority = end >= 0 ? rest.slice(0, end) : rest;
      // A bare `http://h:1` keeps its form instead of gaining the parser's "/" path.
      let after = end >= 0 ? `${parsed.pathname}${parsed.search}${parsed.hash}` : "";
      const spill = isBase ? /[@:]/.test(authority) : authority.includes("@") || authority.endsWith(":");
      const at = spill ? after.lastIndexOf("@") : -1;
      // The last @ in the query or fragment (`http://u:/S#@h`): both are dropped below, and the
      // path before them may hold the password's start, so it is redacted whole.
      if (at >= parsed.pathname.length) after = parsed.pathname.length > 1 ? `${parsed.pathname[0]!}[REDACTED]` : parsed.pathname;
      else if (at > 1) after = `${after[0]!}[REDACTED]${after.slice(at)}`;
      rest = `${parsed.host}${after}`;
    } else if (rest.includes("@")) rest = rest.slice(rest.lastIndexOf("@") + 1);
    return `${scheme[1]!}://${rest.replace(/[?#].*$/s, "")}`;
  }
  // An opaque path that holds a URL (`blob:http://u:pa#S@h`) is that URL, redacted.
  const inner = /^([a-z][a-z0-9+.-]*):([a-z][a-z0-9+.-]*:.*)$/is.exec(v);
  if (inner) return `${inner[1]!}:${redactOne(inner[2]!, isBase)}`;
  // Userinfo runs to the LAST @ and is cut before the query and fragment are, so a password holding
  // # or ? leaves no prefix behind (GitLab #1643).
  const at = v.lastIndexOf("@");
  return (at >= 0 && v.slice(0, at).includes(":") ? v.slice(at + 1) : v).replace(/[?#].*$/s, "");
}

// A git-config `url =` value: quoted (userinfo is read BEFORE any "#"/"?" cut, so a password
// containing one leaves no prefix), or followed by an inline ` ; comment` / ` # comment`.
function gitRemoteValue(raw: string): string {
  let v = raw.trim();
  const quote = /^["']/.exec(v)?.[0];
  if (quote) {
    const close = v.indexOf(quote, 1);
    v = close > 0 ? v.slice(1, close) : v.slice(1);
  } else {
    v = beforeInlineComment(v);
  }
  return v;
}

// What `v.replace(/\s+[;#].*$/, "")` kept, found in one pass (GitLab !348 348-S1-2): that pattern retried a blank run in
// the target's url value from each of its starts (MEASURED: 770 ms at 40,000 blanks). The value is one config line,
// so `.*$` always reached its end; the cut is at the start of the first blank run followed by `;` or `#`.
function beforeInlineComment(v: string): string {
  for (let index = 1; index < v.length; index++) {
    if ((v[index] === ";" || v[index] === "#") && /\s/.test(v[index - 1]!)) {
      let start = index - 1;
      while (start > 0 && /\s/.test(v[start - 1]!)) start--;
      return v.slice(0, start);
    }
  }
  return v;
}

// URLs quoted inside free text (a failure reason can embed the base it failed on). A URL normally
// ends at whitespace, a quote, < > or ")". GitLab #1571: a password may hold any of those and WHATWG
// still reads it as userinfo, so when an "@" follows on the same line before the authority could
// end (a / or \), the URL runs through that "@". GitLab #1630: WHATWG also reads a password past the
// authority, as path, query or fragment, when the port is empty or not a number (`http://u:/pa SS@h`
// is host `u`, empty port), so then the URL runs through the last "@" whatever lies between, line
// breaks included (WHATWG deletes tab, LF and CR). The over-reach never passes 256 characters or
// the next URL the text quotes, and costs prose, never a secret.
// GitLab #1643: a special scheme starts a URL without `//` too (`http:u:/S#@h`), as WHATWG skips any
// run of / and \ after it, and it may hold the tab, LF or CR WHATWG deletes (`ht\ttp:`).
// GitLab #1778 (operator ruling 2026-12-10): this text layer does NOT join a URL across a line break
// when the first line already looks complete (`foo://u:1\n ZQXTOKEN@h`: a password holding LF after a
// digit-looking port survives), because joining would redact prose such as a URL followed by a line
// that quotes an e-mail address. Callers MUST therefore apply the value layer as well
// (credentialSecretsFromUrl plus spilledBaseSecrets, src/secret-redact.ts), as src/cli/lighthouse-scan.ts
// does through its stream wrapper and scrubJson. The production files allowed to call it are pinned in
// src/lighthouse-provenance.test.ts.
const DELETED = String.raw`[\t\n\r]*`;
const SPECIAL_START = ["https", "http", "wss", "ws", "ftp"].map((s) => [...s].join(DELETED)).join("|");
const URL_START = new RegExp(String.raw`[a-z][a-z0-9+.-]*:\/\/|(?<![a-z0-9+.-])(?:${SPECIAL_START})${DELETED}:[/\\\t\n\r]*(?=[^\s'"<>)/\\])`, "gi");
const URL_BODY = /^[^\s'"<>)]*/;

export function redactUrlsInText(text: string): string {
  let out = "";
  let from = 0;
  const starts = [...text.matchAll(URL_START)];
  for (const [k, m] of starts.entries()) {
    if (m.index < from) continue;
    const body = m.index + m[0].length;
    // The next URL the text quotes starts a word: `u://` inside `http://u://S@h` is password.
    // eslint-disable-next-line no-control-regex
    const next = starts.slice(k + 1).find((s) => /[\s'"(<\u0000-\u001f]/.test(text[s.index - 1] ?? " "))?.index ?? text.length;
    const window = text.slice(body, Math.min(body + 256, next));
    let end = body + URL_BODY.exec(text.slice(body))![0].length;
    // Only a special scheme's authority also ends at a \ (WHATWG).
    const special = SPECIAL_SCHEMES.has(m[0].replace(/[\t\n\r]/g, "").replace(/:[/\\]*$/, "").toLowerCase());
    let at = (special ? /^[^/\\\n\r]*/ : /^[^/\n\r]*/).exec(window)![0].lastIndexOf("@");
    const hostPort = (special ? /^[^/\\?#@\n\r]*/ : /^[^/?#@\n\r]*/).exec(window.replaceAll("\t", ""))![0];
    const port = /^(?:\[[^\]]*\]|[^:[])*:(.*)$/s.exec(hostPort)?.[1];
    if (port !== undefined && !/^\d+$/.test(port)) at = window.lastIndexOf("@");
    if (at >= 0 && body + at >= end) end = body + at + 1 + URL_BODY.exec(text.slice(body + at + 1))![0].length;
    const url = text.slice(m.index, end);
    // Sentence punctuation stuck to the URL ("…/p#frag: NO_FCP") is text, not part of it, and must
    // survive the fragment cut.
    const trail = /[:.,;]+$/.exec(url)?.[0] ?? "";
    out += text.slice(from, m.index) + redactUrl(trail ? url.slice(0, -trail.length) : url) + trail;
    from = end;
  }
  return out + text.slice(from);
}

// The "origin" remote's url, read line by line: a regex that stops at the next "[" truncates an IPv6
// host's brackets and loses the identity.
// ASSUMED bound, not a git limit: browsers and hosting services cap a URL near 2,000 characters, so a remote longer than
// this is not one a client clones from. MEASURED 2026-11-26: redactUrl on a 2,048-character value that is all blanks
// inside the url took at most 3.3 ms over 20 runs.
const GIT_REMOTE_URL_MAX = 2048;

function readOriginUrl(gitDir: string): string | undefined {
  const config = readText(join(gitDir, "config"));
  if (!config) return undefined;
  let inOrigin = false;
  for (const line of config.split("\n")) {
    if (/^\s*\[/.test(line)) inOrigin = /^\s*\[remote "origin"\]/.test(line);
    else if (inOrigin) {
      // GitLab #2220: `^\s*url\s*=\s*(.+)$` retried every split of a blank run before a carriage return (MEASURED:
      // 1.1 s at 40,000 blanks); lineRest reads the value linearly, as its twin in git-checkout-identity.ts does.
      const url = lineRest(line, /^\s*url\s*=/, true)?.value;
      // GitLab !348 348-S1-2: redactUrl, shared with the Lighthouse CLI's client text, is quadratic in a blank run inside
      // the value (MEASURED: 598 ms at 40,000 blanks). It is bounded here rather than changed: no remote a host serves
      // is anywhere near this long, and a longer one is named as not read, never cut, so no password prefix is kept.
      // GitLab #2266: the bound is on the url itself, after the quote and the inline comment are taken off, so a short
      // remote followed by a long `; comment` is read and redacted, not reported as too long.
      if (url) {
        const value = gitRemoteValue(url);
        if (value.length > GIT_REMOTE_URL_MAX) return `[remote url not read: longer than ${GIT_REMOTE_URL_MAX} characters]`;
        return redactUrl(value);
      }
    }
  }
  return undefined;
}

// Resolved (installed) versions, not the manifest range: a `latest` range names nothing.
function installedVersion(targetDir: string, dep: string): string | undefined {
  const raw = readText(join(targetDir, "node_modules", dep, "package.json"));
  if (!raw) return undefined;
  try {
    return (JSON.parse(raw) as { version?: string }).version;
  } catch {
    return undefined;
  }
}

export function readTargetIdentity(targetDir: string): TargetIdentity {
  const dir = resolve(targetDir);
  const identity: TargetIdentity = { dir };
  const root = isDirectorySafe(dir) ? findGitRoot(dir) : undefined;
  if (!root) {
    identity.gitNote = "no .git found at or above the target — remote and commit unknown";
  } else if (isDirectorySafe(join(root, ".git"))) {
    identity.gitRoot = root;
    identity.subdir = relative(root, dir) || ".";
    identity.gitRemote = readOriginUrl(join(root, ".git"));
    identity.gitCommit = readGitCommit(join(root, ".git"));
    if (!identity.gitCommit) identity.gitNote = "HEAD did not resolve to a commit (unborn branch or unreadable refs)";
  } else {
    // A worktree/submodule: .git is a file pointing elsewhere; that layout is not followed.
    identity.gitRoot = root;
    identity.subdir = relative(root, dir) || ".";
    identity.gitNote = ".git is a file (worktree or submodule) — remote and commit were not read";
  }
  const pkgRaw = readText(join(dir, "package.json"));
  if (pkgRaw) {
    try {
      identity.packageName = (JSON.parse(pkgRaw) as { name?: string }).name;
    } catch {
      // unreadable manifest: leave the name out rather than invent one
    }
  }
  const versions: Record<string, string> = {};
  for (const dep of ["next", "react", "vite"]) {
    const v = installedVersion(dir, dep);
    if (v) versions[dep] = v;
  }
  if (Object.keys(versions).length > 0) identity.dependencyVersions = versions;
  return identity;
}

export function buildLhrProvenance(input: { targetDir?: string; baseUrl: string; lhrs: SavedLhr[]; recordedAt: string; failure?: string }): LhrProvenance {
  // GitLab #1470: the raw LHRs beside this file are written through the same value-based redaction
  // as everything else lighthouse-scan prints, so the old rawLhrsMayContainCredentials warning flag
  // is gone rather than kept as a permanent caveat.
  return {
    recordedAt: input.recordedAt,
    baseUrl: redactUrl(input.baseUrl, ""),
    ...(input.failure ? { failure: redactUrlsInText(input.failure) } : {}),
    ...(input.targetDir ? { target: readTargetIdentity(input.targetDir) } : {}),
    lhrs: input.lhrs,
  };
}
