import { spawn } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
// @ts-expect-error plain .mjs module with JSDoc types only
import { exitCodeAfterTeardown, teardown, teardownIncomplete, teardownProblem } from "../tools/postgrest-delete-probe-teardown.mjs";

// GitLab #1750. A Ctrl-C reaches the whole process group, so it can kill the `docker rm` child that was
// removing a container. Teardown has to keep retrying, read docker back, and report 127 rather than 1.
const tools = new URL("../tools/", import.meta.url).pathname;
const work = mkdtempSync(join(tmpdir(), "delprobe-teardown-"));
afterAll(() => rmSync(work, { recursive: true, force: true }));

interface FakeResult { status: number | null; signal?: string | null; stdout?: string; stderr?: string }

// A docker whose first `rm -f` is killed by a signal, the way a group-wide SIGINT kills the CLI child.
function fakeDocker(opts: { killFirstRm?: boolean; stubbornRm?: boolean }) {
  const state = { containers: ["run-pg", "run-rest"], networks: ["run"], rmCalls: 0 };
  const docker = (argv: string[]): FakeResult => {
    if (argv[0] === "rm") {
      state.rmCalls += 1;
      if (opts.stubbornRm) return { status: 1, stderr: "Error: removal of container is already in progress" };
      if (opts.killFirstRm && state.rmCalls === 1) return { status: null, signal: "SIGINT", stdout: "", stderr: "" };
      state.containers = state.containers.filter((c) => c !== argv[argv.length - 1]);
      return { status: 0 };
    }
    if (argv[0] === "network" && argv[1] === "rm") {
      if (state.containers.length) return { status: 1, stderr: "error while removing network: has active endpoints" };
      state.networks = state.networks.filter((n) => n !== argv[2]);
      return { status: 0 };
    }
    if (argv[0] === "ps") return { status: 0, stdout: state.containers.join("\n") };
    if (argv[0] === "network" && argv[1] === "ls") return { status: 0, stdout: state.networks.join("\n") };
    return { status: 1, stderr: `unexpected ${argv.join(" ")}` };
  };
  return { state, docker };
}

const created = () => ({ network: "run" as string | null, containers: ["run-pg", "run-rest"] });

describe("teardown retries an interrupted removal and reads docker back (#1750)", () => {
  it("removes everything after a signal killed the first docker rm, and says it was interrupted", () => {
    const fake = fakeDocker({ killFirstRm: true });
    const t = teardown({ docker: fake.docker, run: "run", created: created() });
    expect(t.leftover).toEqual([]);
    expect(fake.state.containers).toEqual([]);
    expect(fake.state.networks).toEqual([]);
    expect(t.interrupted).toBe(true);
    expect(t.removed.filter((r: { container?: string }) => r.container === "run-rest").map((r: { status: number | null }) => r.status)).toEqual([null, 0]);
  });

  it("keeps a name until its removal returns 0 and prints what is left when retries run out", () => {
    const fake = fakeDocker({ stubbornRm: true });
    const t = teardown({ docker: fake.docker, run: "run", created: created(), attempts: 3 });
    expect(t.leftover).toEqual(["container run-pg", "container run-rest", "network run"]);
    expect(fake.state.rmCalls).toBe(6);
    expect(teardownProblem(t)).toBe("teardown left container run-pg, container run-rest, network run behind");
  });

  it("treats a container docker says is already gone as removed", () => {
    const fake = fakeDocker({});
    const docker = (argv: string[]): FakeResult => (argv[0] === "rm" ? { status: 1, stderr: "Error response from daemon: No such container: x" } : fake.docker(argv));
    fake.state.containers = [];
    const t = teardown({ docker, run: "run", created: created() });
    expect(t.removed.filter((r: { container?: string }) => r.container).length).toBe(2);
    expect(t.leftover).toEqual([]);
  });

  it("is NOT CHECKED (127) whenever a signal interrupted teardown, left a name behind, or could not read docker back, whatever the probe measured", () => {
    const clean = { removed: [], interrupted: false, leftover: [] as string[] };
    for (const probeExit of [0, 1]) expect(exitCodeAfterTeardown(probeExit, clean, 127)).toBe(probeExit);
    for (const bad of [{ ...clean, interrupted: true }, { ...clean, leftover: ["container x"] }, { ...clean, leftover: null }]) {
      expect(teardownIncomplete(bad)).toBe(true);
      for (const probeExit of [0, 1]) expect(exitCodeAfterTeardown(probeExit, bad, 127)).toBe(127);
    }
  });
});

// The same shape end to end: the real harness against a `docker` shim on PATH whose first `rm -f`
// sleeps, with a process-group SIGINT delivered while it sleeps. The shim answers `ps` and `network ls`
// from the same state file the removals edit, so "empty afterwards" is read, not assumed.
describe("harness under a group-wide SIGINT during teardown (#1750)", () => {
  const shim = `#!/bin/sh
S="$SHIM_STATE"
cmd="$1"; shift
case "$cmd" in
  network)
    sub="$1"; shift
    case "$sub" in
      create) echo "$1" >> "$S/networks"; echo netid ;;
      rm) grep -vx "$1" "$S/networks" > "$S/n.tmp"; mv "$S/n.tmp" "$S/networks"; exit 0 ;;
      ls) cat "$S/networks" ;;
    esac ;;
  run) name=""; while [ $# -gt 0 ]; do [ "$1" = "--name" ] && name="$2"; shift; done; echo "$name" >> "$S/containers"; echo cid ;;
  exec) case "$*" in *pg_isready*) exit 0 ;; *"select 1"*) exit 0 ;; *) echo "boom" >&2; exit 1 ;; esac ;;
  ps) cat "$S/containers" ;;
  rm)
    name=""; for a in "$@"; do name="$a"; done
    n=$(cat "$S/rmcount" 2>/dev/null || echo 0); n=$((n+1)); echo $n > "$S/rmcount"
    if [ "$n" -eq 1 ]; then touch "$S/rm-started"; sleep 8; fi
    grep -vx "$name" "$S/containers" > "$S/c.tmp"; mv "$S/c.tmp" "$S/containers"; exit 0 ;;
esac
`;

  const runHarness = async (harness: string): Promise<{ code: number | null; stdout: string; containers: string; networks: string }> => {
    const dir = mkdtempSync(join(work, "case-"));
    const bin = join(dir, "bin");
    const state = join(dir, "state");
    mkdirSync(bin);
    mkdirSync(state);
    for (const f of ["containers", "networks"]) writeFileSync(join(state, f), "");
    writeFileSync(join(bin, "docker"), shim);
    chmodSync(join(bin, "docker"), 0o755);
    // detached => its own process group, so kill(-pid) is the Ctrl-C shape without touching the runner.
    const child = spawn(process.execPath, [harness], { detached: true, env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, SHIM_STATE: state }, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    child.stdout.on("data", (d) => { stdout += d; });
    const started = join(state, "rm-started");
    const deadline = Date.now() + 40_000;
    while (!existsSync(started) && Date.now() < deadline) await new Promise((r) => setTimeout(r, 50));
    expect(existsSync(started), "the harness never reached teardown").toBe(true);
    process.kill(-child.pid!, "SIGINT");
    const code = await new Promise<number | null>((resolve) => child.on("close", resolve));
    return { code, stdout, containers: readFileSync(join(state, "containers"), "utf8").trim(), networks: readFileSync(join(state, "networks"), "utf8").trim() };
  };

  it("exits 127 and leaves no container or network behind", async () => {
    const r = await runHarness(join(tools, "postgrest-delete-probe.mjs"));
    expect(r.code).toBe(127);
    expect(r.containers).toBe("");
    expect(r.networks).toBe("");
    const receipt = JSON.parse(r.stdout) as { teardown: { interrupted: boolean; leftover: string[]; removed: { status: number | null }[] } };
    expect(receipt.teardown.interrupted).toBe(true);
    expect(receipt.teardown.leftover).toEqual([]);
    expect(receipt.teardown.removed.some((x) => x.status === null)).toBe(true);
  }, 60_000);

  it("leaves the container behind when the harness retries nothing (the failing direction)", async () => {
    const copy = join(work, "single-attempt");
    mkdirSync(copy);
    for (const f of ["postgrest-delete-probe.mjs", "postgrest-delete-probe-harness.mjs", "postgrest-delete-probe-teardown.mjs"]) {
      writeFileSync(join(copy, f), readFileSync(join(tools, f), "utf8").replace("TEARDOWN_ATTEMPTS = 4", "TEARDOWN_ATTEMPTS = 1"));
    }
    const r = await runHarness(join(copy, "postgrest-delete-probe.mjs"));
    expect(r.containers).not.toBe("");
    expect(r.code).toBe(127);
  }, 60_000);
});
