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
  rawLhrsMayContainCredentials?: boolean;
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
// git remote AND the --url base. Handles: a quoted value (userinfo is read BEFORE any "#"/"?" cut, so
// a password containing one leaves no prefix), an inline ` ; comment`, any scheme in any case,
// userinfo found only inside the authority (so a path like /o/r@v2.git keeps its host), the
// "user:secret/with/slash@host" shape (a non-numeric text after the colon is not a port), IPv6
// hosts, and a token in the query or fragment (both dropped). scp-style "git@host:org/repo" has no
// secret in a bare user and is kept; "user:secret@host:path" is not.
export function redactUrl(raw: string): string {
  let v = raw.trim();
  const quote = /^["']/.exec(v)?.[0];
  if (quote) {
    const close = v.indexOf(quote, 1);
    v = close > 0 ? v.slice(1, close) : v.slice(1);
  } else {
    v = v.replace(/\s+[;#].*$/, "");
  }
  v = v.trim();
  const scheme = /^([a-z][a-z0-9+.-]*:\/\/)(.*)$/is.exec(v);
  if (scheme) {
    let rest = scheme[2]!;
    const slash = rest.indexOf("/");
    const authority = slash >= 0 ? rest.slice(0, slash) : rest;
    if (authority.includes("@")) rest = rest.slice(authority.lastIndexOf("@") + 1);
    else if (/^[^:@[]+:(?!\d+$)/.test(authority) && rest.includes("@")) rest = rest.slice(rest.lastIndexOf("@") + 1);
    return scheme[1]! + rest.replace(/[?#].*$/s, "");
  }
  v = v.replace(/[?#].*$/s, "");
  const at = v.lastIndexOf("@");
  return at >= 0 && v.slice(0, at).includes(":") ? v.slice(at + 1) : v;
}

// URLs quoted inside free text (a failure reason can embed the base it failed on).
export function redactUrlsInText(text: string): string {
  // Sentence punctuation stuck to the URL ("…/p#frag: NO_FCP") is text, not part of it, and must
  // survive the fragment cut.
  return text.replace(/[a-z][a-z0-9+.-]*:\/\/[^\s'"<>)]+/gi, (m) => {
    const trail = /[:.,;]+$/.exec(m)?.[0] ?? "";
    return redactUrl(trail ? m.slice(0, -trail.length) : m) + trail;
  });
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
      if (m) return redactUrl(m[1]!);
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
  const baseUrl = redactUrl(input.baseUrl);
  // The raw LHRs carry requestedUrl/finalUrl and every resource URL verbatim, so a credentialed
  // base means the LHR files themselves may hold the credential even though this manifest does not.
  const credentialedBase = baseUrl !== input.baseUrl.trim();
  return {
    recordedAt: input.recordedAt,
    baseUrl,
    ...(credentialedBase ? { rawLhrsMayContainCredentials: true } : {}),
    ...(input.failure ? { failure: redactUrlsInText(input.failure) } : {}),
    ...(input.targetDir ? { target: readTargetIdentity(input.targetDir) } : {}),
    lhrs: input.lhrs,
  };
}
