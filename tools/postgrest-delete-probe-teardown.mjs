// Teardown for the PostgREST DELETE-probe harness (GitLab #1750), kept apart from the harness so the
// retry and the exit-code decision can be driven with a fake `docker` and no containers.
//
// A Ctrl-C is delivered to the whole process group, so it can kill the very `docker rm` child that was
// removing a container (spawnSync reports status null and a signal) and leave the container and its
// network behind. Removal is therefore retried: a name leaves the pending list only when its removal
// returns 0 or docker says it is already gone, and the end state is read back from docker instead of
// being inferred from exit statuses.

const TEARDOWN_ATTEMPTS = 4;
const alreadyGone = (r) => /No such (container|network)/i.test(r.stderr ?? "");

/**
 * @param {{ docker: (argv: string[]) => { status: number | null, signal?: string | null, stdout?: string, stderr?: string }, run: string, created: { network: string | null, containers: string[] }, attempts?: number }} deps
 * @returns {{ removed: object[], interrupted: boolean, leftover: string[] | null }}
 */
export function teardown({ docker, run, created, attempts = TEARDOWN_ATTEMPTS }) {
  const removed = [];
  let interrupted = false;
  const pending = { containers: [...created.containers].reverse(), network: created.network };
  const attempt = (kind, name, argv, n) => {
    const r = docker(argv);
    if (r.status === null || r.signal) interrupted = true;
    removed.push({ [kind]: name, status: r.status, ...(r.signal ? { signal: r.signal } : {}), attempt: n });
    return r.status === 0 || alreadyGone(r);
  };
  for (let n = 1; n <= attempts && (pending.containers.length || pending.network); n++) {
    pending.containers = pending.containers.filter((name) => !attempt("container", name, ["rm", "-f", "-v", name], n));
    if (!pending.containers.length && pending.network && attempt("network", pending.network, ["network", "rm", pending.network], n)) pending.network = null;
  }
  created.containers.length = 0;
  created.network = null;
  // A read-back that exits non-zero tells us nothing about what is left (daemon down), so it is
  // unconfirmed (null), never an empty list. Names still pending after the retries are left over
  // whatever the read-back says.
  const names = (argv) => {
    const r = docker(argv);
    return r.status === 0 ? (r.stdout ?? "").split("\n").map((l) => l.trim()).filter(Boolean) : null;
  };
  const containers = names(["ps", "-a", "--filter", `name=${run}`, "--format", "{{.Names}}"]);
  const networks = names(["network", "ls", "--filter", `name=${run}`, "--format", "{{.Name}}"]);
  const stillPending = [...pending.containers.map((n) => `container ${n}`), ...(pending.network ? [`network ${pending.network}`] : [])];
  const leftover = containers === null || networks === null
    ? null
    : [...new Set([...containers.map((n) => `container ${n}`), ...networks.map((n) => `network ${n}`), ...stillPending])];
  return { removed, interrupted, leftover };
}

// leftover === null means docker could not be read back, so nothing is known about what is left.
export const teardownIncomplete = (t) => t.interrupted || t.leftover === null || t.leftover.length > 0;

export function teardownProblem(t) {
  if (t.leftover?.length) return `teardown left ${t.leftover.join(", ")} behind`;
  if (t.leftover === null) return "teardown could not read docker back to confirm nothing was left";
  return "a signal interrupted teardown";
}

// Exit 1 reads as "the reason holds" to validate-reasons, so a result whose teardown was interrupted,
// left something behind or could not be confirmed is NOT CHECKED (127), whatever the probe measured.
export const exitCodeAfterTeardown = (exitCode, t, notChecked) => (teardownIncomplete(t) ? notChecked : exitCode);
