// #274: provenance for a saved Lighthouse run. A raw LHR carries only `requestedUrl`
// (http://localhost:3000/…), never WHICH project was built and served behind that port — so a
// measurement whose scratch directory is later removed no longer names its target. This reads the
// target's identity (git remote + commit, package name, resolved next version) with plain file
// reads — no git spawn, so it adds no entry to the audited secret-spawn policy — and
// lighthouse-scan writes it beside the raw LHRs as lighthouse-run.json.

import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { isDirectorySafe } from "./fs-walk.js";

export interface SavedLhr {
  route: string;
  attempt: number;
  file: string;
  runtimeError?: string;
  sha256: string;
  lighthouseVersion?: string;
  hostUserAgent?: string;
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
    return readFileSync(path, "utf8");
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
// GitLab #1571: the input is first preprocessed exactly as WHATWG does (leading and trailing C0
// controls and spaces stripped, every tab, LF and CR removed), so `http://u:\t/S#@h` is read as
// Chrome reads it. Where the WHATWG URL parser (what Chrome navigates with) accepts the URL, the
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

function whatwgPreprocess(raw: string): string {
  // eslint-disable-next-line no-control-regex
  return raw.replace(/^[\u0000-\u0020]+|[\u0000-\u0020]+$/g, "").replace(/[\t\n\r]/g, "");
}

function parseUrl(url: string): URL | undefined {
  try {
    return new URL(url);
  } catch {
    return undefined;
  }
}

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
  const v = whatwgPreprocess(raw);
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
  const bare = v.replace(/[?#].*$/s, "");
  const at = bare.lastIndexOf("@");
  return at >= 0 && bare.slice(0, at).includes(":") ? bare.slice(at + 1) : bare;
}

// A git-config `url =` value: quoted (userinfo is read BEFORE any "#"/"?" cut, so a password
// containing one leaves no prefix), or followed by an inline ` ; comment` / ` # comment`.
function redactGitRemote(raw: string): string {
  let v = raw.trim();
  const quote = /^["']/.exec(v)?.[0];
  if (quote) {
    const close = v.indexOf(quote, 1);
    v = close > 0 ? v.slice(1, close) : v.slice(1);
  } else {
    v = v.replace(/\s+[;#].*$/, "");
  }
  return redactUrl(v);
}

// URLs quoted inside free text (a failure reason can embed the base it failed on). A URL normally
// ends at whitespace, a quote, < > or ")". GitLab #1571: a password may hold any of those and WHATWG
// still reads it as userinfo, so when an "@" follows on the same line before the authority could
// end (a / or \), the URL runs through that "@". The over-reach is bounded to that line and 256
// characters, and costs prose, never a secret.
const URL_START = /[a-z][a-z0-9+.-]*:\/\//gi;
const URL_BODY = /^[^\s'"<>)]*/;

export function redactUrlsInText(text: string): string {
  let out = "";
  let from = 0;
  for (const m of text.matchAll(URL_START)) {
    if (m.index < from) continue;
    const body = m.index + m[0].length;
    let end = body + URL_BODY.exec(text.slice(body))![0].length;
    const at = /^[^/\\\n\r]{0,256}/.exec(text.slice(body))![0].lastIndexOf("@");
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
function readOriginUrl(gitDir: string): string | undefined {
  const config = readText(join(gitDir, "config"));
  if (!config) return undefined;
  let inOrigin = false;
  for (const line of config.split("\n")) {
    if (/^\s*\[/.test(line)) inOrigin = /^\s*\[remote "origin"\]/.test(line);
    else if (inOrigin) {
      const m = /^\s*url\s*=\s*(.+)$/.exec(line);
      if (m) return redactGitRemote(m[1]!);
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
