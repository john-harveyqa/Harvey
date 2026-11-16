// GitLab #1920 — decides whether a merge request's diff needs the security pass
// (`.claude/agents/security-reviewer.md`) on top of the defect review. A prose trigger ("run it when
// the change touches credential handling") is a judgement a busy supervisor skips; this one is a
// command whose answer, and the reason for it, can be quoted in the review record.
//
// Input is `git diff --unified=0 <base>...<head>` text on stdin, so this module starts no child
// process of its own and needs no `src/secret-spawn-policy.json` row.

import { createHash } from "node:crypto";

type SecurityMatch = { path: string; reason: string };

// The launch, environment and redaction guards themselves, and the audited spawn policy with its guard.
const GUARD_PATHS: ReadonlyMap<string, string> = new Map([
  ["tools/harvey-tsx", "the guarded launcher: environment and NODE_OPTIONS refusal, core dumps off"],
  [".pnpmfile.mjs", "the pnpm-side launch guard (GitLab #1459, #1572)"],
  ["src/cli/sync-stdio.ts", "every exiting CLI's first import: unsafe NODE_DEBUG/NODE_OPTIONS/execArgv refusal"],
  ["src/launch-diagnostics.ts", "the unsafe Node option and diagnostic rules sync-stdio and the launchers apply"],
  ["src/secret-redact.ts", "the redaction rules every client-facing excerpt passes through"],
  ["src/secret-argv.ts", "the sanctioned ways to hand a secret to a child (never argv)"],
  ["src/secret-spawn-policy.json", "the audited child-process policy"],
  ["src/secret-spawn-guard.test.ts", "the guard that enforces the audited child-process policy"],
]);

// A changed line in ANY file that spawns, reads a credential, or touches redaction. The policy names
// only the call sites that exist on the head, so a removed spawn or a new redaction call elsewhere
// would otherwise pass unseen.
const SENSITIVE_LINE: ReadonlyArray<readonly [RegExp, string]> = [
  [/\b(?:spawn|spawnSync|execFile|execFileSync|execSync|fork)\s*\(|\bnode:child_process\b/, "a child-process call"],
  [/\bredact\w*|\bsafeNativeDiagnostic\b|\bcredentialSecretsFrom\w+/i, "a redaction call or rule"],
  [/\bNODE_OPTIONS\b|\bNODE_DEBUG\w*\b|\bexecArgv\b/, "Node launch options"],
  [/\bHARVEY_[A-Z0-9_]*(?:TOKEN|SECRET|KEY|PASSWORD|CREDENTIAL)\w*\b|\b(?:authorization|bearer)\b/i, "a credential value"],
];

// A declaration whose name says it redacts or scrubs: a function, a const/let/var, or a class or
// object method. Read from each changed file's head source, so a redactor anywhere in the tree is in
// scope without a hand-kept list; a narrowed key list or pattern beside it (a changed line that names
// no redactor) still triggers. The first review of !243 found 13 such files outside the fixed paths.
const REDACTOR_DECLARATION =
  /(?:\bfunction\s*\*?\s*|\b(?:const|let|var)\s+)((?:[A-Za-z_$][\w$]*)?(?:redact|scrub)[\w$]*)|^[ \t]+(?:(?:public|private|protected|static|async|readonly)\s+)*([A-Za-z_$]*(?:redact|scrub)[\w$]*)\s*\([^()]*\)\s*(?::[^={;]+)?\{/im;

/** The fixed guard paths and why each is in scope; `--list` prints them for the reviewer. */
export function securityGuardPaths(): ReadonlyMap<string, string> {
  return GUARD_PATHS;
}

/** One file's change: its head path (or a deletion's old path), a rename's old path, changed lines, and the head blob id. */
export type FileDiff = { path: string; oldPath?: string; lines: string[]; postImage?: string; symlink: boolean };

/** Undo git's C-style path quoting (`"x\tb"`, octal UTF-8 bytes); an unquoted path is returned as is. */
function unquote(token: string): string {
  if (!token.startsWith('"')) return token;
  const escapes: Record<string, number> = { a: 7, b: 8, t: 9, n: 10, v: 11, f: 12, r: 13, '"': 34, "\\": 92 };
  const bytes: number[] = [];
  const body = token.slice(1, -1);
  for (let i = 0; i < body.length; i++) {
    if (body[i] !== "\\") {
      bytes.push(...Buffer.from(body[i]!, "utf8"));
      continue;
    }
    const next = body[++i]!;
    if (/[0-7]/.test(next)) {
      bytes.push(parseInt(body.slice(i, i + 3), 8));
      i += 2;
    } else bytes.push(escapes[next] ?? next.charCodeAt(0));
  }
  return Buffer.from(bytes).toString("utf8");
}

/** A path token from a diff line, unquoted and without its `a/`/`b/` prefix; undefined for /dev/null. */
function pathToken(raw: string, prefix: "a/" | "b/" | ""): string | undefined {
  const path = unquote(raw);
  if (path === "/dev/null") return undefined;
  return prefix && path.startsWith(prefix) ? path.slice(prefix.length) : path;
}

/** The two `diff --git` header paths. Unquoted paths may hold spaces, so an unrenamed `a/P b/P` splits at its middle. */
function headerPaths(rest: string): [string, string] {
  const quotedA = /^"(?:[^"\\]|\\.)*"/.exec(rest)?.[0];
  if (quotedA) return [pathToken(quotedA, "a/") ?? "", pathToken(rest.slice(quotedA.length + 1), "b/") ?? ""];
  const quotedB = rest.indexOf(' "b/');
  if (quotedB >= 0) return [pathToken(rest.slice(0, quotedB), "a/") ?? "", pathToken(rest.slice(quotedB + 1), "b/") ?? ""];
  const half = (rest.length - 1) / 2;
  if (Number.isInteger(half) && rest.slice(2, half) === rest.slice(half + 3)) return [rest.slice(2, half), rest.slice(half + 3)];
  const split = rest.indexOf(" b/");
  return split < 0 ? [rest.slice(2), rest.slice(2)] : [rest.slice(2, split), rest.slice(split + 3)];
}

/** Parse `git diff` text into one entry per changed file. */
export function parseUnifiedDiff(diff: string): FileDiff[] {
  const files: FileDiff[] = [];
  let current: FileDiff | undefined;
  for (const line of diff.split("\n")) {
    if (line.startsWith("diff --git ")) {
      const [oldPath, path] = headerPaths(line.slice("diff --git ".length));
      current = { path, lines: [], symlink: false, ...(oldPath !== path ? { oldPath } : {}) };
      files.push(current);
      continue;
    }
    if (!current) continue;
    const index = /^index ([0-9a-f]+)\.\.([0-9a-f]+)(?: (\d+))?$/.exec(line);
    if (index) {
      if (!/^0+$/.test(index[2]!)) current.postImage = index[2];
      if (index[3] === "120000") current.symlink = true;
    } else if (/^(?:new file mode|deleted file mode|new mode) 120000$/.test(line)) current.symlink = true;
    else if (line.startsWith("rename from ")) current.oldPath = pathToken(line.slice("rename from ".length), "");
    else if (line.startsWith("rename to ")) current.path = pathToken(line.slice("rename to ".length), "") ?? current.path;
    else if (line.startsWith("--- ")) {
      const old = pathToken(line.slice(4), "a/");
      if (old && old !== current.path) current.oldPath = old;
    } else if (line.startsWith("+++ ")) current.path = pathToken(line.slice(4), "b/") ?? current.path;
    else if (line.startsWith("+") || line.startsWith("-")) current.lines.push(line.slice(1));
  }
  return files;
}

/** Every `path` value anywhere in the spawn policy: call sites, their inputs, guards, runtime tests. */
export function policyPaths(policy: unknown): Set<string> {
  const paths = new Set<string>();
  const walk = (value: unknown): void => {
    if (Array.isArray(value)) value.forEach(walk);
    else if (value && typeof value === "object") {
      for (const [key, child] of Object.entries(value)) {
        if (key === "path" && typeof child === "string") paths.add(child);
        else walk(child);
      }
    }
  };
  walk(policy);
  return paths;
}

/**
 * Which changed files put this diff in the security pass's scope, and why. Empty means not in scope.
 * `headSource` returns a changed file's content at the diff's head, or undefined when it has none
 * (a deletion); the CLI checks each against the diff's own post-image blob id before passing it.
 */
export function securityScope(files: readonly FileDiff[], spawnPolicyPaths: ReadonlySet<string>, headSource: (file: FileDiff) => string | undefined): SecurityMatch[] {
  const matches: SecurityMatch[] = [];
  for (const file of files) {
    const paths = file.oldPath ? [file.path, file.oldPath] : [file.path];
    const guardPath = paths.find((p) => GUARD_PATHS.has(p));
    const policyInput = paths.some((p) => spawnPolicyPaths.has(p));
    const source = headSource(file);
    const redactor = source === undefined ? undefined : REDACTOR_DECLARATION.exec(source);
    const line = SENSITIVE_LINE.find(([pattern]) => file.lines.some((l) => pattern.test(l)))?.[1];
    const reason = guardPath
      ? GUARD_PATHS.get(guardPath)
      : policyInput
        ? "an input of an audited child-process policy row"
        : redactor
          ? `declares the redactor \`${redactor[1] ?? redactor[2]}\``
          : line && `changes ${line}`;
    if (reason) matches.push({ path: guardPath ?? file.path, reason });
  }
  return matches;
}

/** Git's blob id of a file's bytes, to check a checkout against a diff's `index` line. */
export function blobId(bytes: Buffer): string {
  return createHash("sha1").update(`blob ${bytes.length}\0`).update(bytes).digest("hex");
}
