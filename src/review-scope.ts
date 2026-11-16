// GitLab #1920 — decides whether a merge request's diff needs the security pass
// (`.claude/agents/security-reviewer.md`) on top of the defect review. A prose trigger ("run it when
// the change touches credential handling") is a judgement a busy supervisor skips; this one is a
// command whose answer, and the reason for it, can be quoted in the review record.
//
// Input is `git diff --unified=0 <base>...<head>` text on stdin, so this module starts no child
// process of its own and needs no `src/secret-spawn-policy.json` row.

export type SecurityMatch = { path: string; reason: string };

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

/** The fixed guard paths and why each is in scope; `--list` prints them for the reviewer. */
export function securityGuardPaths(): ReadonlyMap<string, string> {
  return GUARD_PATHS;
}

type FileDiff = { path: string; lines: string[] };

function parseUnifiedDiff(diff: string): FileDiff[] {
  const files: FileDiff[] = [];
  let current: FileDiff | undefined;
  for (const line of diff.split("\n")) {
    const header = /^diff --git a\/(.+) b\/(.+)$/.exec(line);
    if (header) {
      current = { path: header[2]!, lines: [] };
      files.push(current);
      // A rename or deletion is a change to the OLD path too; record both so either can match.
      if (header[1] !== header[2]) files.push({ path: header[1]!, lines: current.lines });
      continue;
    }
    if (!current || line.startsWith("+++ ") || line.startsWith("--- ")) continue;
    if (line.startsWith("+") || line.startsWith("-")) current.lines.push(line.slice(1));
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

/** Which changed paths put this diff in the security pass's scope, and why. Empty means not in scope. */
export function securityScope(diff: string, spawnPolicyPaths: ReadonlySet<string>): SecurityMatch[] {
  const matches: SecurityMatch[] = [];
  const seen = new Set<string>();
  for (const { path, lines } of parseUnifiedDiff(diff)) {
    if (seen.has(path)) continue;
    const guard = GUARD_PATHS.get(path);
    const policyInput = spawnPolicyPaths.has(path) ? "an input of an audited child-process policy row" : undefined;
    const line = SENSITIVE_LINE.find(([pattern]) => lines.some((l) => pattern.test(l)))?.[1];
    const reason = guard ?? policyInput ?? (line ? `changes ${line}` : undefined);
    if (reason) {
      matches.push({ path, reason });
      seen.add(path);
    }
  }
  return matches;
}
