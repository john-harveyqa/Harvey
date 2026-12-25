import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { discoverReadinessPlan, serializeReadinessPlanV1 } from "../src/audit-readiness.js";
import { admitReadinessStage, bindReadinessPlanV1, createReadinessAdmission } from "../src/audit-readiness-authority.js";
import { captureReadinessAuthorization } from "../src/audit-readiness-cli-boundary.js";
import { parseReadinessAuthorizations } from "../src/audit-readiness-run.js";
import { captureSourceSentinel, cleanupDisposableTarget, createDisposableTarget } from "../src/disposable-target.js";
import { READINESS_DISK_LIMIT_BYTES, readinessDiskRefusal } from "../src/readiness-disk-limit.js";
import { redactSecrets } from "../src/secret-redact.js";
import { capturePublicProblems, machinePaths, neutralRootProblems, pathRulesOf, type SampleCapture, type SampleManifest } from "../src/sample-report.js";
// @ts-expect-error -- plain .mjs maintenance tool, no type declarations
import { IMAGE_FILES, LAYOUT, SAMPLE_BUILD_ENVIRONMENT, layout, refusedRun, sampleAuthorization } from "./sample-neutral-root.mjs";

// GitLab#3118: the public sample's run is made under the neutral root its manifest declares, so every path its sealed readiness block records
// (the audited directory, each stage's working directory, the toolchain's search path) is one the public-text check allows.
const ROOT = new URL("..", import.meta.url);
const text = (path: string): string => readFileSync(new URL(path, ROOT), "utf8");
const manifest = JSON.parse(text("report-template/sample-manifest.json")) as SampleManifest;
// Read in the test bodies: a production call at collection time leaves no test to fail (src/guard-collection-shape.test.ts).
const rules = () => pathRulesOf(manifest);
// The rule a capture taken under the root meets (operator ruling 2026-12-18): every filesystem path outside the root refused.
const strict = () => pathRulesOf(manifest, { neutralRoot: manifest.neutralRoot });
const roots: string[] = [];
afterEach(() => { for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true }); });
const paths = (value: Record<string, string>): [string, string][] => Object.entries(value).filter(([key]) => key !== "root");

describe("tools/sample-neutral-root.mjs", () => {
  it("lays every path of the run under the manifest's neutral root, where the public-text check allows each one and anything under it", () => {
    expect(LAYOUT.root).toBe(manifest.neutralRoot);
    expect(neutralRootProblems(LAYOUT.root)).toEqual([]);
    for (const [name, path] of paths(LAYOUT)) {
      expect(path.startsWith(LAYOUT.root), name).toBe(true);
      // A file under the path, as a stage's working directory or a tool under the toolchain is: allowed under the root, and no path of the layout
      // holds a machine root's name, which layer 1 reads under the root too.
      expect(machinePaths(`${path}/x`, rules()), name).toEqual([]);
      expect(machinePaths(`${path}/x`, strict()), name).toEqual([]);
      expect(machinePaths(`${path}/tmp/x`, { publicPaths: [] }).length, name).toBeGreaterThan(0);
    }
    // The layout follows the root it is given: a root under a machine root lays out paths the check refuses.
    for (const [name, path] of paths(layout("/tmp/harvey-sample/"))) expect(machinePaths(path, rules()).length, name).toBeGreaterThan(0);
    // A layout under another top-level directory than the root is outside it: the stricter rule refuses every path of it.
    for (const [name, path] of paths(layout("/usr/harvey-sample/"))) expect(machinePaths(path, strict()).length, name).toBeGreaterThan(0);
  });

  it("authorizes every planned stage of the sample app, with containment, toolchain and disposable copies under the root, in the form run-audit reads", () => {
    const plan = discoverReadinessPlan(new URL("targets/sample-app", ROOT).pathname);
    const sha = createHash("sha256").update(serializeReadinessPlanV1(plan)).digest("hex");
    const image = `sha256:${"a".repeat(64)}`;
    const authorization = sampleAuthorization(plan, sha, image);
    const parsed = parseReadinessAuthorizations(JSON.parse(JSON.stringify(authorization)), sha);
    const planned = plan.stages.filter((stage) => stage.assessment === "planned");
    expect(parsed.stageAuthorizations.map((row) => row.stageId).sort()).toEqual(planned.map((stage) => stage.id).sort());
    for (const row of parsed.stageAuthorizations) expect(row.effect, row.stageId).toBe(planned.find((stage) => stage.id === row.stageId)!.kind === "install" ? "target-install" : "disposable-local");
    expect(parsed.containment).toEqual({ kind: "docker-local", socketPath: LAYOUT.socket, imageId: image, nodePath: LAYOUT.node, toolchainPath: LAYOUT.toolchain });
    for (const path of [parsed.toolchainPath!, parsed.disposableTempParent!, parsed.containment!.socketPath, parsed.containment!.nodePath!, ...parsed.containment!.toolchainPath!.split(":")]) {
      expect(path.startsWith(LAYOUT.root), path).toBe(true);
    }
    // Its text is sealed into the run's readiness block, which the sample publishes as it is: nothing in it is text the public-text check refuses.
    expect(capturePublicProblems({ readiness: authorization } as unknown as SampleCapture, [], rules())).toEqual([]);
    // Bound to the plan it was made for: another digest is refused.
    expect(() => parseReadinessAuthorizations(authorization, "0".repeat(64))).toThrow();
  });

  it("builds the image from tracked files and gives the run an environment whose every directory lies under the root", () => {
    const dockerfile = text("tools/sample-neutral-root/Dockerfile");
    expect(dockerfile).toContain(`HARVEY_TOOL_BIN=${LAYOUT.tools} `);
    expect(dockerfile).toContain(`${LAYOUT.root}toolchain`);
    for (const file of IMAGE_FILES as string[]) expect(() => text(file), file).not.toThrow();
    const entrypoint = text("tools/sample-neutral-root/entrypoint.sh");
    const [, root] = /^root=(\S+)$/m.exec(entrypoint)!;
    expect(`${root}/`).toBe(LAYOUT.root);
    const resolved = (value: string) => value.replace(/\$work/g, `${root}/work`).replace(/\$root/g, root!);
    const assigned = [...entrypoint.matchAll(/\b([A-Za-z_]+)="([^"]*\$(?:work|root)[^"]*)"/g)].map(([, name, value]) => [name!, resolved(value!)] as const);
    expect(assigned.map(([name]) => name)).toEqual(expect.arrayContaining(["HOME", "TMPDIR", "XDG_CACHE_HOME", "COREPACK_HOME", "npm_config_cache", "PATH"]));
    for (const [name, value] of assigned) {
      // The search path's system entries (/usr/bin, /bin) are the run's own and not the toolchain its readiness stages record.
      for (const entry of value.split(":").filter((part) => name !== "PATH" || !["/usr/bin", "/bin"].includes(part))) expect(entry.startsWith(LAYOUT.root), `${name}: ${entry}`).toBe(true);
    }
    expect(resolved(/PATH="([^"]+)"/.exec(entrypoint)![1]!).split(":").slice(0, 2)).toEqual([LAYOUT.toolchain, LAYOUT.tools]);
  });

  it("keeps a stage's half-closed attach stream open through the socket proxy for longer than the stage's timeout (GitLab#3133)", () => {
    // Without -t, socat ends a connection 0.5 s after one side's end, and readiness containment then reads the stage as aborted.
    const [, seconds] = /^\s*socat -t (\d+) /m.exec(text("tools/sample-neutral-root/entrypoint.sh")) ?? [];
    expect(Number(seconds) * 1000).toBeGreaterThan(sampleAuthorization({ stages: [] }, "0".repeat(64), `sha256:${"a".repeat(64)}`).timeoutMs);
  });

  // GitLab#3183: the build reads two names from next.config.js. Admission withholds a stage whose required names are not approved and present, so
  // the sample's authorization approves exactly them, with fixed placeholders, and the capture hands those to run-audit as its environment.
  const sampleBuild = async (approvedEnvNames: readonly string[], environment: Record<string, string | undefined>) => {
    const sourceDir = new URL("targets/sample-app", ROOT).pathname;
    const scratch = realpathSync(mkdtempSync(join(tmpdir(), "harvey-sample-build-env-")));
    roots.push(scratch);
    const plan = discoverReadinessPlan(sourceDir);
    const binding = bindReadinessPlanV1(plan, await captureSourceSentinel(sourceDir));
    const authorization = sampleAuthorization(plan, binding.planSha256, `sha256:${"a".repeat(64)}`);
    const created = await createDisposableTarget(sourceDir, { tempParent: scratch });
    if (created.status !== "ready") throw new Error(JSON.stringify(created));
    const build = plan.stages.find((stage) => stage.kind === "build")!;
    try {
      const context = createReadinessAdmission(plan, binding, { allowTargetInstall: true, stageAuthorizations: authorization.stageAuthorizations as never, approvedEnvNames, environment });
      return { build, authorization, admission: await admitReadinessStage(context, build.id, created.target) };
    } finally { await cleanupDisposableTarget(created.target); }
  };

  it("approves the two names the sample's build reads, and admits the build with the placeholders the capture supplies", async () => {
    const plan = discoverReadinessPlan(new URL("targets/sample-app", ROOT).pathname);
    const authorization = sampleAuthorization(plan, "0".repeat(64), `sha256:${"a".repeat(64)}`);
    const { build, admission } = await sampleBuild(authorization.approvedEnvNames, { ...SAMPLE_BUILD_ENVIRONMENT });
    expect(build.requiredEnvNames).toEqual(["APP_VERSION", "SUPABASE_SERVICE_ROLE_KEY"]);
    expect([...authorization.approvedEnvNames].sort()).toEqual([...build.requiredEnvNames].sort());
    expect(admission.status).toBe("admitted");
    // Only the approved values reach the stage, and its receipt names them without their values.
    expect(admission.status === "admitted" && admission.request.env.APP_VERSION).toBe(SAMPLE_BUILD_ENVIRONMENT.APP_VERSION);
    expect(JSON.stringify(admission.authority)).not.toContain(SAMPLE_BUILD_ENVIRONMENT.SUPABASE_SERVICE_ROLE_KEY);
    expect(JSON.stringify(admission.authority)).not.toContain(SAMPLE_BUILD_ENVIRONMENT.APP_VERSION);
  });

  it("keeps a client engagement's path as it was: names come only from the authorization file the operator supplies, and the build is withheld without them", async () => {
    // run-audit reads names from the file alone: with no file the sample's placeholders approve nothing, even when they are in the environment.
    expect(captureReadinessAuthorization(undefined, { ...SAMPLE_BUILD_ENVIRONMENT })).toMatchObject({ redactionNames: [], redactionValues: [] });
    const { admission } = await sampleBuild([], { ...SAMPLE_BUILD_ENVIRONMENT });
    expect(admission).toMatchObject({ status: "not-assessed", reasonCode: "required-environment-missing", reason: expect.stringContaining("APP_VERSION, SUPABASE_SERVICE_ROLE_KEY") });
    // Production source holds no mention of the sample's names or placeholders: the approval lives in the sample's own capture tool.
    const rules = (path: string) => text(path);
    for (const path of ["src/audit-readiness-authority.ts", "src/audit-readiness-run.ts", "src/audit-readiness-cli-boundary.ts", "src/cli/run-audit.ts"]) {
      expect(rules(path), path).not.toContain(SAMPLE_BUILD_ENVIRONMENT.SUPABASE_SERVICE_ROLE_KEY);
      expect(rules(path), path).not.toContain("SAMPLE_BUILD_ENVIRONMENT");
    }
  });

  it("holds the placeholders to fixed non-secret text that no secret rule changes, and forwards exactly those two names into the run's environment", () => {
    for (const [name, value] of Object.entries(SAMPLE_BUILD_ENVIRONMENT)) {
      const line = `${name}=${value}`;
      expect(redactSecrets(line, []), name).toBe(line);
      expect(value, name).toMatch(/^[A-Za-z0-9.-]+$/);
      expect(machinePaths(value, rules()), name).toEqual([]);
    }
    // What the receipts print for an approved value is the redaction mark, which the public-text check accepts.
    expect(capturePublicProblems({ readiness: { reason: "[REDACTED]" } } as unknown as SampleCapture, [], rules())).toEqual([]);
    const entrypoint = text("tools/sample-neutral-root/entrypoint.sh");
    expect([...entrypoint.matchAll(/\$\{([A-Z_]+)\+"\1=/g)].map(([, name]) => name).sort()).toEqual(Object.keys(SAMPLE_BUILD_ENVIRONMENT).sort());
    // They reach the container only through the build-environment form of `run`.
    expect(text("tools/sample-neutral-root.mjs")).toContain('args[0] === "--build-environment"');
  });

  it("creates the disposable temp parent the sample's authorization names, which readiness requires to exist before it copies the target", () => {
    // Without it the run's disposable copy reads filesystem-unavailable and every stage is not assessed (measured on a fresh work directory, GitLab#3183).
    const entrypoint = text("tools/sample-neutral-root/entrypoint.sh");
    expect(sampleAuthorization({ stages: [] }, "0".repeat(64), `sha256:${"a".repeat(64)}`).disposableTempParent).toBe(`${LAYOUT.root}work/scratch/readiness`);
    expect(entrypoint).toContain('mkdir -p "$HOME" "$TMPDIR" "$0"');
    expect(entrypoint).toContain('"$work/scratch/readiness" "$@"');
  });

  // GitLab#3245: readiness runs no stage unless the disposable copies sit on a filesystem within the cap, and a plain directory of the daemon
  // host's disk is not one. The real entry point runs here against a stand-in `docker` that records its arguments.
  const stubs = (names: Record<string, string>): { dir: string; calls: () => string[][] } => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-sample-disk-"));
    roots.push(dir);
    const log = join(dir, "calls");
    for (const [name, body] of Object.entries(names)) {
      writeFileSync(join(dir, name), `#!/bin/sh\nprintf '%s\\0' ${name} "$@" >> '${log}'\nprintf '\\036' >> '${log}'\n${body}\n`);
      chmodSync(join(dir, name), 0o755);
    }
    return { dir, calls: () => (existsSync(log) ? readFileSync(log, "utf8").split("\x1e").slice(0, -1).map((call) => call.split("\0").slice(0, -1)) : []) };
  };
  const runThroughStubDocker = (args: string[]): string[][] => {
    const docker = stubs({ docker: `echo sha256:${"a".repeat(64)}` });
    const script = new URL("tools/sample-neutral-root.mjs", ROOT).pathname;
    const run = spawnSync(process.execPath, [script, "run", ...args], { encoding: "utf8", env: { PATH: docker.dir, HOME: docker.dir } });
    expect(run.status, run.stderr).toBe(0);
    return docker.calls().filter((call) => call[1] === "run");
  };

  it("mounts, before the capture's readiness container starts, a filesystem within the readiness disk cap at the disposable temp parent on the daemon's host", () => {
    const [mount, capture, ...rest] = runThroughStubDocker(["--build-environment", "--", "node", "-e", "0"]);
    expect(rest).toEqual([]);
    expect(capture).toEqual(expect.arrayContaining([`${LAYOUT.work}:${LAYOUT.work}`, "harvey-sample-neutral", "node"]));
    expect(mount!.slice(0, -1)).toEqual(["docker", "run", "--rm", "--privileged", "--pid=host", "--entrypoint", "nsenter", "harvey-sample-neutral", "--target", "1", "--mount", "--", "sh", "-c"]);

    // The script itself, run with stand-in tools: first on a host where nothing is mounted, then where the mount already exists.
    const tools = ["install", "rm", "truncate", "mkfs.ext4", "mount", "chown"];
    const onHost = (mounted: boolean): string[][] => {
      const host = stubs({ mountpoint: `exit ${mounted ? 0 : 1}`, ...Object.fromEntries(tools.map((name) => [name, "exit 0"])) });
      const run = spawnSync("/bin/sh", ["-c", mount!.at(-1)!], { encoding: "utf8", env: { PATH: host.dir } });
      expect(run.status, run.stderr).toBe(0);
      return host.calls();
    };
    const made = onHost(false);
    const size = Number(made.find((call) => call[0] === "truncate")![2]);
    const image = made.find((call) => call[0] === "truncate")![3];
    expect(made.filter((call) => call[0] === "mkfs.ext4").map((call) => call.at(-1))).toEqual([image]);
    expect(made.find((call) => call[0] === "mount")!.slice(-2)).toEqual([image, sampleAuthorization({ stages: [] }, "0".repeat(64), "").disposableTempParent]);
    // The filesystem is no larger than its image, and readiness admits one of that size; the run's unprivileged user owns it.
    expect(size).toBeLessThanOrEqual(READINESS_DISK_LIMIT_BYTES);
    expect(readinessDiskRefusal({ capacityBytes: size - (size % 4096), availableBytes: 0, blockBytes: 4096 })).toBeNull();
    expect(made.at(-1)).toEqual(["chown", "1000:1000", LAYOUT.disposable]);
    // A second run leaves the mounted filesystem as it is.
    expect(onHost(true).map((call) => call[0])).toEqual(["mountpoint"]);
  });

  it("starts no privileged container for a run that makes no readiness execution", () => {
    const calls = runThroughStubDocker(["--", "node", "-e", "0"]);
    expect(calls).toHaveLength(1);
    expect(calls[0]).not.toContain("--privileged");
  });

  // GitLab#3212: without the placeholders the capture's build reads Not assessed with no warning, so `run` refuses the command before a container starts.
  const captureCommand = ["--", "tools/harvey-tsx", "src/cli/run-audit.ts", "/harvey-sample/work/tideboard", "--readiness-execute-out", "/harvey-sample/work/out/readiness.json", "--readiness-authorizations", "/harvey-sample/work/out/authorization.json"];

  it("refuses a run whose command carries --readiness-authorizations without --build-environment, naming the flag, and starts no container", () => {
    expect(refusedRun(captureCommand)).toMatch(/^REFUSED: .*--readiness-authorizations without --build-environment\..*run --build-environment -- <command>/);
    expect(refusedRun(["--", "tools/harvey-tsx", "src/cli/run-audit.ts", "--readiness-authorizations=/harvey-sample/work/out/authorization.json"])).toMatch(/^REFUSED: /);
    // The command runs through the real entry point: the refusal exits 1 with its message, and the empty PATH shows no container was reached.
    const empty = mkdtempSync(join(tmpdir(), "harvey-sample-refusal-"));
    roots.push(empty);
    const script = new URL("tools/sample-neutral-root.mjs", ROOT).pathname;
    const run = spawnSync(process.execPath, [script, "run", ...captureCommand], { encoding: "utf8", env: { PATH: empty, HOME: empty } });
    expect(run.status).toBe(1);
    expect(run.stderr).toContain("REFUSED: this run carries --readiness-authorizations without --build-environment.");
    expect(run.stderr).not.toContain("docker");
  });

  it("does not refuse a run that carries the placeholders, or one whose command does not read a readiness authorization", () => {
    expect(refusedRun(["--build-environment", ...captureCommand])).toBeUndefined();
    expect(refusedRun(["--", "tools/harvey-tsx", "src/cli/sample-report.ts", "check"])).toBeUndefined();
    expect(refusedRun(["--", "node", "-e", "0"])).toBeUndefined();
    expect(refusedRun(["--build-environment", "--", "node", "-e", "0"])).toBeUndefined();
  });
});
