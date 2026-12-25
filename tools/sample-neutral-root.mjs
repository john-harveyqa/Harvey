#!/usr/bin/env node
// The public sample's capture under its neutral root (GitLab#3118). A real run's Audit Readiness block is sealed by digests and records the
// paths the run used: the audited directory, each stage's working directory and the toolchain's search path. The public sample may not carry a
// machine's path and may not rewrite a sealed one, so the run is made inside a container where every one of those paths lies under the root
// `report-template/sample-manifest.json` declares (`neutralRoot`, /harvey-sample/). LAYOUT below is the whole of that layout; the test holds
// every entry to the root and to the public-text rule of src/sample-report.ts.
//
// The container is the image GitLab's heavy jobs use (node:24.19.0-bookworm with ci/gitlab/bootstrap-runtime.sh and the pinned mechanical
// binaries of ci/gitlab/install-mechanical-binaries.sh), with Node, npm and corepack copied under the root. Its work directory is a directory
// of the Docker daemon's own host at the same path (/harvey-sample/work), so the readiness stages' disposable copies, which the daemon binds
// into their own containers by path, are visible there; on macOS that host is the colima VM, not the Mac. The run is made as the image's
// unprivileged user, with an environment built from nothing (tools/sample-neutral-root/entrypoint.sh).
//
//   node tools/sample-neutral-root.mjs image                       build the image from this commit's files
//   node tools/sample-neutral-root.mjs sync                        this commit's tracked files -> /harvey-sample/work/harvey, then pnpm install
//   node tools/sample-neutral-root.mjs put <host path> <name>      a recorded input (a tier's findings file) -> /harvey-sample/work/in/<name>
//   node tools/sample-neutral-root.mjs run -- <command> [args]     one command in the checkout, as the unprivileged user
//   node tools/sample-neutral-root.mjs run --build-environment -- <command> [args]
//                                                                  the same, with the sample's fixed build placeholders in its environment
//                                                                  (a command carrying --readiness-authorizations is refused without this, GitLab#3212)
//                                                                  It first mounts the size-capped filesystem of the disposable copies, unless one
//                                                                  is mounted: readiness runs no stage on a larger filesystem (GitLab#3245).
//   node tools/sample-neutral-root.mjs get <path under work> <host directory>
//
// The capture, in that container (each line through `run --`; the commands are the header of src/cli/sample-report.ts with the paths of LAYOUT):
//   node tools/sample-app-history.mjs /harvey-sample/work/tideboard --end <YYYY-MM-DD>
//   each tier's pass, recorded with `--target /harvey-sample/work/tideboard --out /harvey-sample/work/artifacts`
//   tools/harvey-tsx tools/sample-neutral-root.mjs authorize /harvey-sample/work/tideboard /harvey-sample/work/out/authorization.json
//   (through `run --build-environment --`) tools/harvey-tsx src/cli/run-audit.ts /harvey-sample/work/tideboard --connected --dynamic --llm --artifacts-dir /harvey-sample/work/artifacts
//     --readiness-execute-out /harvey-sample/work/out/readiness.json --readiness-authorizations /harvey-sample/work/out/authorization.json
//     --readiness-allow-target-install --findings-out /harvey-sample/work/out/engagement.json
//   tools/harvey-tsx src/cli/sample-report.ts capture /harvey-sample/work/out/engagement.json /harvey-sample/work/tideboard
// then `get harvey/report-template/sample-capture.json <dir>`; generate, render, pdf and check need no neutral path and run anywhere.
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { isCliEntryPoint } from "../src/cli-entry-point.ts";
import { READINESS_DISK_LIMIT_BYTES } from "../src/readiness-disk-limit.ts";

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const IMAGE = "harvey-sample-neutral";
const DOCKERFILE = "tools/sample-neutral-root/Dockerfile";
/** The committed files the image is built from: nothing else of the checkout is sent to the daemon. */
export const IMAGE_FILES = [DOCKERFILE, "tools/sample-neutral-root/entrypoint.sh", "ci/gitlab/bootstrap-runtime.sh", "ci/gitlab/install-mechanical-binaries.sh", "ci/gitlab/fetch-release-asset.sh"];

/** Every path the run is given, under the manifest's neutral root. */
export function layout(root) {
  const at = (...parts) => `${root}${parts.join("/")}`;
  return {
    root,
    toolchain: at("toolchain", "bin"),
    tools: at("toolchain", "tools", "bin"),
    node: at("toolchain", "bin", "node"),
    socket: at("run", "docker.sock"),
    work: at("work"),
    checkout: at("work", "harvey"),
    audited: at("work", "tideboard"),
    artifacts: at("work", "artifacts"),
    inputs: at("work", "in"),
    out: at("work", "out"),
    home: at("work", "user-home"),
    tmp: at("work", "scratch", "temporary"),
    disposable: at("work", "scratch", "readiness"),
    disposableImage: at("work", "readiness.ext4"),
  };
}
export const LAYOUT = layout(JSON.parse(readFileSync(join(REPO, "report-template", "sample-manifest.json"), "utf8")).neutralRoot);

/**
 * Mounts an ext4 image of the readiness disk cap's size at the disposable temp parent, on the daemon's own host, so the capture container and the
 * stage containers the daemon binds by path see it at the same path (GitLab#3245). The image is sparse and remade whenever it is not mounted (after
 * a restart of that host): it holds only disposable copies. 1000 is the image's unprivileged `node` user, which the run is made as.
 */
export const disposableDiskScript = ({ work, disposable, disposableImage }) => [
  "set -e",
  `if mountpoint -q ${disposable}; then exit 0; fi`,
  `mkdir -p ${disposable}`,
  `chown 1000:1000 ${work} ${work}/scratch`,
  `rm -f ${disposableImage}`,
  `truncate -s ${READINESS_DISK_LIMIT_BYTES} ${disposableImage}`,
  `mkfs.ext4 -q -F -m 0 ${disposableImage}`,
  `mount -o loop,discard ${disposableImage} ${disposable}`,
  `chown 1000:1000 ${disposable}`,
].join("\n");

/**
 * The environment the sample's build reads (`env` in targets/sample-app/next.config.js, which inlines both into the client bundle), as fixed
 * placeholders written here: nothing is read from the machine that runs the capture. The run-audit command of the capture receives them through
 * `run --build-environment` (the entrypoint forwards exactly these two names) and the authorization approves exactly these names, so the
 * readiness receipt names them and redacts their values. They are not credentials and are shaped so that no secret rule matches them.
 */
export const SAMPLE_BUILD_ENVIRONMENT = Object.freeze({ APP_VERSION: "0.0.0-sample", SUPABASE_SERVICE_ROLE_KEY: "sample-placeholder-not-a-credential" });

/**
 * The readiness authorization of the sample's run: every planned stage, the install as the target install and the rest as disposable local
 * work, executed in the image's containment with the toolchain under the root. The stages have no network (src/readiness-process-containment.ts):
 * the run fetches the install's packages first, outside every stage, and the install runs offline from them (src/readiness-dependency-prefetch.ts,
 * GitLab#3155), so the controller in this container needs the package registry and the stages do not.
 */
export function sampleAuthorization(plan, planSha256, imageId) {
  return {
    schemaVersion: 1,
    planSha256,
    approvedEnvNames: Object.keys(SAMPLE_BUILD_ENVIRONMENT).sort(),
    stageAuthorizations: plan.stages.filter((stage) => stage.assessment === "planned").map((stage) => ({
      stageId: stage.id,
      effect: stage.kind === "install" ? "target-install" : "disposable-local",
      source: "tools/sample-neutral-root.mjs: the public sample's run under its neutral root",
      reason: "The sample app is Harvey's own synthetic target; the stage runs in a disposable copy inside the network-less readiness container.",
      falsifier: "The stage reaches a network service, or writes outside its disposable copy.",
    })),
    toolchainPath: LAYOUT.toolchain,
    containment: { kind: "docker-local", socketPath: LAYOUT.socket, imageId, nodePath: LAYOUT.node, toolchainPath: LAYOUT.toolchain },
    disposableTempParent: LAYOUT.disposable,
    timeoutMs: 600_000,
  };
}

/** The flag the capture's run-audit command reads its readiness authorization with (GitLab#3212). */
const READINESS_AUTHORIZATIONS = "--readiness-authorizations";

/**
 * The refusal of a `run` whose command reads a readiness authorization without the sample's build placeholders. Without them the build reads
 * Not assessed (required-environment-missing) and nothing says why, so the run is refused before any container starts. Undefined when it may start.
 */
export function refusedRun(args) {
  const withEnvironment = args[0] === "--build-environment";
  const invocation = withEnvironment ? args.slice(1) : args;
  if (withEnvironment || invocation[0] !== "--") return undefined;
  const readsAuthorization = invocation.slice(1).some((part) => part === READINESS_AUTHORIZATIONS || part.startsWith(`${READINESS_AUTHORIZATIONS}=`));
  return readsAuthorization
    ? `REFUSED: this run carries ${READINESS_AUTHORIZATIONS} without --build-environment. The sample's readiness build then reads Not assessed (required-environment-missing) with no warning. Start the command as \`run --build-environment -- <command>\`; nothing was started.`
    : undefined;
}

/** Runs a command with the caller's PATH and HOME only (the Docker CLI reads its context from HOME), and stops on failure. */
function sh(command, args, options = {}) {
  const result = spawnSync(command, args, { stdio: ["inherit", "inherit", "inherit"], env: { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: process.env.HOME ?? "/" }, ...options });
  if (result.status !== 0) throw new Error(`${command} ${args[0] ?? ""} exited ${result.status ?? result.signal}`);
  return result;
}
const tar = (paths) => sh("git", ["-C", REPO, "archive", "--format=tar", "HEAD", ...paths], { stdio: ["ignore", "pipe", "inherit"], maxBuffer: 1 << 30 }).stdout;
const imageId = () => sh("docker", ["image", "inspect", "--format", "{{.Id}}", IMAGE], { stdio: ["ignore", "pipe", "inherit"] }).stdout.toString().trim();
/** One container of the image: the work directory of the daemon's host at its own path, the daemon's socket, and the command. */
const container = (command, input, environment = {}) => sh("docker", ["run", "--rm", ...(input ? ["-i"] : []), ...Object.entries(environment).flatMap(([name, value]) => ["-e", `${name}=${value}`]), "-v", `${LAYOUT.work}:${LAYOUT.work}`, "-v", "/var/run/docker.sock:/var/run/docker.sock", "-e", `HARVEY_SAMPLE_IMAGE=${imageId()}`, IMAGE, ...command], input ? { input, stdio: ["pipe", "inherit", "inherit"], maxBuffer: 1 << 30 } : {});

/** Runs the script above in the mount namespace of the daemon host's first process, which takes a privileged container. */
const mountDisposable = () => sh("docker", ["run", "--rm", "--privileged", "--pid=host", "--entrypoint", "nsenter", IMAGE, "--target", "1", "--mount", "--", "sh", "-c", disposableDiskScript(LAYOUT)]);

async function main([command, ...args]) {
  const refusal = command === "run" ? refusedRun(args) : undefined;
  if (refusal) throw new Error(refusal);
  if (command === "image") return sh("docker", ["build", "--file", DOCKERFILE, "--tag", IMAGE, "-"], { input: tar(IMAGE_FILES), stdio: ["pipe", "inherit", "inherit"] });
  if (command === "sync") {
    // A repository of its own holding exactly this commit's tracked files, so the tools that read what git tracks (sample-app-history) work there.
    const head = sh("git", ["-C", REPO, "rev-parse", "HEAD"], { stdio: ["ignore", "pipe", "inherit"] }).stdout.toString().trim();
    const commit = `git init -q && git add -A && git -c user.name=harvey-sample -c user.email=sample@harvey.invalid -c commit.gpgsign=false commit -q -m 'tracked files of ${head}'`;
    return container(["bash", "-c", `rm -rf ${LAYOUT.checkout} && mkdir -p ${LAYOUT.checkout} && tar -x -C ${LAYOUT.checkout} && cd ${LAYOUT.checkout} && ${commit} && pnpm install --frozen-lockfile`], tar([]));
  }
  if (command === "put" && args.length === 2) {
    const source = resolve(args[0]);
    const packed = sh("tar", ["--no-xattrs", "-c", "-C", dirname(source), basename(source)], { stdio: ["ignore", "pipe", "inherit"], maxBuffer: 1 << 30 }).stdout;
    return container(["bash", "-c", `mkdir -p ${LAYOUT.inputs}/${args[1]} && tar -x -C ${LAYOUT.inputs}/${args[1]}`], packed);
  }
  if (command === "run" && args[0] === "--" && args.length > 1) return container(args.slice(1));
  if (command === "run" && args[0] === "--build-environment" && args[1] === "--" && args.length > 2) {
    mountDisposable();
    return container(args.slice(2), undefined, SAMPLE_BUILD_ENVIRONMENT);
  }
  if (command === "get" && args.length === 2) {
    const packed = sh("docker", ["run", "--rm", "-v", `${LAYOUT.work}:${LAYOUT.work}`, "--entrypoint", "tar", IMAGE, "-c", "-C", LAYOUT.work, args[0]], { stdio: ["ignore", "pipe", "inherit"], maxBuffer: 1 << 30 }).stdout;
    return sh("tar", ["-x", "-C", resolve(args[1])], { input: packed, stdio: ["pipe", "inherit", "inherit"] });
  }
  if (command === "authorize" && args.length === 2) {
    // Inside the container only, through tools/harvey-tsx: the plan is discovered exactly as run-audit discovers it, and bound by its digest.
    const { discoverReadinessPlan, serializeReadinessPlanV1 } = await import("../src/audit-readiness.ts");
    const plan = discoverReadinessPlan(args[0]);
    const image = process.env.HARVEY_SAMPLE_IMAGE ?? "";
    if (!/^sha256:[a-f0-9]{64}$/.test(image)) throw new Error("authorize runs inside the image, which names its own id in HARVEY_SAMPLE_IMAGE");
    writeFileSync(args[1], `${JSON.stringify(sampleAuthorization(plan, createHash("sha256").update(serializeReadinessPlanV1(plan)).digest("hex"), image), null, 2)}\n`);
    return undefined;
  }
  throw new Error("usage: node tools/sample-neutral-root.mjs image | sync | put <host path> <name> | run [--build-environment] -- <command> [args] | get <path under work> <host directory> | authorize <audited dir> <out.json>");
}

if (isCliEntryPoint(import.meta.url)) {
  main(process.argv.slice(2)).catch((error) => {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    process.exit(1);
  });
}
