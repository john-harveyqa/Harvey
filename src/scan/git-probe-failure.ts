// A probe that asks git "is this a repository?" expects exactly one failure: git's own
// "fatal: not a git repository" (exit 128), or no git binary at all. Anything else (dubious
// ownership, a corrupt .git, a permissions error) is git REFUSING to answer, and reading that as
// "not a repository" silently changes what is scanned (GitLab #1663).
export function gitProbeRefusal(error: unknown): string | undefined {
  const failure = error as { status?: number | null; code?: string; stderr?: string | Buffer; message?: string };
  if (failure.code === "ENOENT") return undefined;
  const stderr = String(failure.stderr ?? "").trim();
  if (failure.status === 128 && stderr.startsWith("fatal: not a git repository")) return undefined;
  return stderr || failure.message || "git failed without a diagnostic";
}
