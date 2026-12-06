// GitLab #1873: the CI VMs' Docker garbage collection (ci/gitlab/docker-gc.sh) and the disk-space
// preflight in the job wrapper (ci/gitlab/run-unprivileged.sh). Both are bash run here against a stub
// `docker` and `id` on PATH: no real docker, and no claim about what a real VM holds.

import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

const ROOT = process.cwd();
const GC = join(ROOT, "ci/gitlab/docker-gc.sh");
const WRAPPER = join(ROOT, "ci/gitlab/run-unprivileged.sh");
const NOW = Date.parse("2026-12-05T00:00:00Z") / 1000;

const temporaries: string[] = [];
afterEach(() => {
  for (const dir of temporaries.splice(0)) rmSync(dir, { recursive: true, force: true });
});
function temp(): string {
  const dir = mkdtempSync(join(tmpdir(), "harvey-docker-gc-"));
  temporaries.push(dir);
  return dir;
}
function ago(hours: number, form: "z" | "fraction" | "offset" = "z"): string {
  const iso = new Date((NOW - hours * 3600) * 1000).toISOString().replace(".000Z", "Z");
  if (form === "fraction") return iso.replace("Z", ".123456789Z");
  if (form === "offset") return iso.replace("Z", "+00:00");
  return iso;
}

const STUB_DOCKER = `#!/usr/bin/env bash
d="$STUB_DIR"
args="$*"
show() { [[ -f "$d/$1" ]] && cat "$d/$1"; return 0; }
[[ "\${STUB_FAIL:-}" == "$1" ]] && { echo "stub: $1 failed" >&2; exit 1; }
case "$args" in
  "info") exit 0 ;;
  "info --format"*) printf "%s\n" "\${STUB_DRIVER-[[driver-type io.containerd.snapshotter.v1]]}"; exit 0 ;;
  "system df") echo "STUB-DF"; exit 0 ;;
  "container ls -a --filter volume="*) n="\${args#*--filter volume=}"; n="\${n%% *}"; show "users.$n" ;;
  "container ls -a"*) show containers.list ;;
  "container inspect"*) show "finished.\${args##* }" ;;
  "image ls"*) show images.list ;;
  "image inspect"*) show "image.\${args##* }" ;;
  "volume ls"*) show volumes.list ;;
  "volume inspect"*) show "volume.\${args##* }" ;;
  "container rm "*|"image rm "*|"volume rm "*)
    echo "$args" >> "$d/calls.log"
    [[ "\${STUB_FAIL_RM:-}" == "\${args##* }" ]] && exit 1
    exit 0 ;;
  *) echo "stub: unexpected docker $args" >&2; exit 99 ;;
esac
`;

interface World {
  containers: Record<string, string>;
  images: Record<string, { created: string; tags: number }>;
  volumes: Record<string, { created: string; users?: string[] }>;
}

function plant(world: World, order: "forward" | "reverse"): { dir: string; env: NodeJS.ProcessEnv } {
  const dir = temp();
  const bin = join(dir, "bin");
  mkdirSync(bin);
  writeFileSync(join(bin, "docker"), STUB_DOCKER);
  chmodSync(join(bin, "docker"), 0o755);
  const state = join(dir, "state");
  mkdirSync(state);
  const arrange = (names: string[]) => (order === "forward" ? names : [...names].reverse());
  writeFileSync(join(state, "containers.list"), arrange(Object.keys(world.containers)).join("\n") + "\n");
  for (const [id, finished] of Object.entries(world.containers)) writeFileSync(join(state, `finished.${id}`), finished + "\n");
  writeFileSync(join(state, "images.list"), arrange(Object.keys(world.images)).join("\n") + "\n");
  for (const [id, image] of Object.entries(world.images)) writeFileSync(join(state, `image.${id}`), `${image.created} ${image.tags}\n`);
  writeFileSync(join(state, "volumes.list"), arrange(Object.keys(world.volumes)).join("\n") + "\n");
  for (const [name, volume] of Object.entries(world.volumes)) {
    writeFileSync(join(state, `volume.${name}`), volume.created + "\n");
    if (volume.users) writeFileSync(join(state, `users.${name}`), volume.users.join("\n") + "\n");
  }
  const env: NodeJS.ProcessEnv = { ...process.env, PATH: `${bin}:${process.env.PATH}`, STUB_DIR: state, GC_NOW: String(NOW), GC_DISK_PATH: dir };
  return { dir, env };
}

function removals(dir: string): string[] {
  const log = join(dir, "state/calls.log");
  return existsSync(log) ? readFileSync(log, "utf8").trim().split("\n").sort() : [];
}

const WORLD: World = {
  containers: {
    "c-old": ago(5 * 24, "fraction"),
    "c-new": ago(24),
    "c-old-two": ago(100, "offset"),
    "c-edge-inside": ago(71),
  },
  images: {
    "i-old": { created: ago(4 * 24), tags: 0 },
    "i-new": { created: ago(24), tags: 0 },
    "i-tagged": { created: ago(30 * 24), tags: 1 },
  },
  volumes: {
    "v-old": { created: ago(10 * 24, "offset") },
    "v-new": { created: ago(2 * 24) },
    "v-attached": { created: ago(30 * 24), users: ["c-keeper"] },
    "v-old-two": { created: ago(8 * 24) },
  },
};
const EXPECTED = ["container rm c-old", "container rm c-old-two", "image rm i-old", "volume rm v-old", "volume rm v-old-two"];

describe("ci/gitlab/docker-gc.sh selection", () => {
  it.each(["forward", "reverse"] as const)("removes only what is past its limit, listing order %s", (order) => {
    const { dir, env } = plant(WORLD, order);
    const run = spawnSync("bash", [GC], { env, encoding: "utf8" });
    expect(run.status, run.stderr).toBe(0);
    expect(removals(dir)).toEqual(EXPECTED);
    expect(run.stdout).toContain("BEFORE");
    expect(run.stdout).toContain("AFTER");
    expect(run.stdout).toMatch(/reclaimed -?\d+ bytes/);
    expect(run.stdout).toContain("STUB-DF");
  });

  it("--dry-run lists the same objects and removes none", () => {
    const { dir, env } = plant(WORLD, "forward");
    const run = spawnSync("bash", [GC, "--dry-run"], { env, encoding: "utf8" });
    expect(run.status, run.stderr).toBe(0);
    expect(removals(dir)).toEqual([]);
    for (const name of ["container c-old", "container c-old-two", "image i-old", "volume v-old", "volume v-old-two"]) {
      expect(run.stdout).toContain(`would remove ${name} `);
    }
    expect(run.stdout).not.toContain("would remove container c-new ");
    expect(run.stdout).not.toContain("v-attached");
  });

  it("keeps everything when every limit is raised past the oldest object", () => {
    const { dir, env } = plant(WORLD, "forward");
    const run = spawnSync("bash", [GC], {
      env: { ...env, GC_CONTAINER_MAX_AGE_HOURS: "100000", GC_IMAGE_MAX_AGE_HOURS: "100000", GC_VOLUME_MAX_AGE_DAYS: "100000" },
      encoding: "utf8",
    });
    expect(run.status, run.stderr).toBe(0);
    expect(removals(dir)).toEqual([]);
  });

  it.each(["info", "system", "volume"])("exits non-zero when docker %s fails", (failing) => {
    const { env } = plant(WORLD, "forward");
    const run = spawnSync("bash", [GC], { env: { ...env, STUB_FAIL: failing }, encoding: "utf8" });
    expect(run.status).toBe(1);
    expect(run.stderr).toContain("docker-gc: ERROR");
  });

  it("keeps going after a failed removal, then exits non-zero naming it", () => {
    const { dir, env } = plant(WORLD, "forward");
    const run = spawnSync("bash", [GC], { env: { ...env, STUB_FAIL_RM: "c-old" }, encoding: "utf8" });
    expect(run.status).toBe(1);
    expect(run.stderr).toContain("could not remove container c-old");
    expect(removals(dir)).toContain("volume rm v-old");
  });

  it("keeps an object whose time it cannot read and fails", () => {
    const { dir, env } = plant({ ...WORLD, containers: { "c-bad": "not a time", ...WORLD.containers } }, "forward");
    const run = spawnSync("bash", [GC], { env, encoding: "utf8" });
    expect(run.status).toBe(1);
    expect(removals(dir)).not.toContain("container rm c-bad");
    expect(removals(dir)).toContain("container rm c-old");
  });

  it.each([
    ["the classic image store", "[[Backing Filesystem extfs] [Supports d_type true]]"],
    ["an empty driver status", ""],
  ])("removes no image but still handles containers and volumes under %s, and fails", (_name, driver) => {
    const { dir, env } = plant(WORLD, "forward");
    const run = spawnSync("bash", [GC], { env: { ...env, STUB_DRIVER: driver }, encoding: "utf8" });
    expect(run.status).toBe(1);
    expect(run.stderr).toContain("cannot confirm the containerd image store");
    expect(removals(dir)).toEqual(EXPECTED.filter((call) => !call.startsWith("image ")));
  });

  it("rejects an unknown argument", () => {
    const run = spawnSync("bash", [GC, "--prune-everything"], { encoding: "utf8" });
    expect(run.status).toBe(2);
  });
});

// The wrapper insists on uid 1000, which a developer machine is not: an `id` stub answers for it.
function wrapperRun(wrapper: string, extra: NodeJS.ProcessEnv): ReturnType<typeof spawnSync> {
  const dir = temp();
  const bin = join(dir, "bin");
  mkdirSync(bin);
  writeFileSync(join(bin, "id"), '#!/usr/bin/env bash\nprintf "1000\\n"\n');
  chmodSync(join(bin, "id"), 0o755);
  return spawnSync("bash", [wrapper, "echo", "ran"], {
    cwd: dir,
    env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, ...extra },
    encoding: "utf8",
  });
}

describe("ci/gitlab/run-unprivileged.sh disk preflight", () => {
  it("fails loud, naming the free bytes and the floor, when space is under the floor", () => {
    const run = wrapperRun(WRAPPER, { HARVEY_DISK_FLOOR_BYTES: "999999999999999", HARVEY_DISK_CHECK_PATHS: tmpdir() });
    expect(run.status).toBe(1);
    expect(run.stderr).toMatch(/Disk full: .* has \d+ bytes free, below the floor of 999999999999999 bytes/);
    expect(run.stdout).not.toContain("ran");
  });

  it.each([["5G"], [""], ["BASH_VERSINFO[$(touch /nonexistent-planted)]"], ["-1"]])(
    "fails loud naming HARVEY_DISK_FLOOR_BYTES for the value %j, instead of skipping the check",
    (value) => {
      const run = wrapperRun(WRAPPER, { HARVEY_DISK_FLOOR_BYTES: value, HARVEY_DISK_CHECK_PATHS: tmpdir() });
      expect(run.status).toBe(1);
      expect(run.stderr).toContain("HARVEY_DISK_FLOOR_BYTES must be a whole number of bytes");
      expect(run.stdout).not.toContain("ran");
    },
  );

  it("changes nothing when space is above the floor", () => {
    const run = wrapperRun(WRAPPER, { HARVEY_DISK_FLOOR_BYTES: "1", HARVEY_DISK_CHECK_PATHS: tmpdir() });
    expect(run.status, String(run.stderr)).toBe(0);
    expect(run.stdout).toBe("ran\n");
  });

  it("checks the default 5 GiB floor when no variable is set", () => {
    const script = readFileSync(WRAPPER, "utf8");
    expect(script).toContain("${HARVEY_DISK_FLOOR_BYTES-5368709120}");
    expect(5368709120).toBe(5 * 1024 ** 3);
  });

  it("is red when the check is removed (the planted low-space case then passes)", () => {
    const original = readFileSync(WRAPPER, "utf8");
    const without = original.replace(/^disk_floor=.*?^done\n/ms, "");
    expect(without).not.toBe(original);
    const dir = temp();
    const mutated = join(dir, "run-unprivileged.sh");
    writeFileSync(mutated, without);
    const run = wrapperRun(mutated, { HARVEY_DISK_FLOOR_BYTES: "999999999999999", HARVEY_DISK_CHECK_PATHS: tmpdir() });
    expect(run.status).toBe(0);
  });
});
