import { existsSync, lstatSync, mkdirSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import type { CorpusCacheableScanner, CorpusScannerCacheMode, CorpusScannerCacheOptions } from "./corpus-scanner-cache.js";
import { statSafe } from "./fs-walk.js";
import { binaryVersion, digestFiles, digestParts, digestTree } from "./scan/mechanical-phase-cache.js";
import { discoverTransitiveImplementationFiles } from "./scan/mechanical-phase-identity.js";

const ENTRY: Record<CorpusCacheableScanner, string> = {
  "detect-static": "src/cli/static-detect.ts",
  "quality-scan": "src/cli/quality-scan.ts",
  "mutation-detect-only": "src/cli/mutation-scan.ts",
};

const PATH_ARGUMENTS = new Set(["--build", "--stats", "--config", "--report", "--hotspots"]);

function invocationArtifactIdentity(args: readonly string[], targetDir: string): string {
  const identities: string[] = [];
  for (let index = 0; index < args.length - 1; index += 1) {
    const flag = args[index]!;
    if (!PATH_ARGUMENTS.has(flag)) continue;
    const argument = args[index + 1]!;
    const path = resolve(targetDir, argument);
    if (!existsSync(path)) {
      identities.push(`${flag}:missing`);
    } else if (statSafe(path)?.isDirectory()) {
      identities.push(`${flag}:tree:${digestTree(path)}`);
    } else {
      identities.push(`${flag}:file:${digestParts([readFileSync(path)])}`);
    }
  }
  return digestParts(identities.length > 0 ? identities : ["no-external-invocation-artifacts"]);
}

// tsx's launcher listens on <TMPDIR>/tsx-<uid>/<pid>.pipe, a Unix-domain socket. sun_path holds 104
// bytes on macOS (108 on Linux), so a long TMPDIR kills the quality scanner at launch with
// `listen EINVAL` and the client row degrades from M5-98 to M5-00. GitLab #1651 blamed a
// case-sensitive volume; the failing volume's long mount path was the cause, and a short
// case-sensitive TMPDIR passes.
const UNIX_SOCKET_PATH_LIMIT = 103;

// tsx names its directory with geteuid. The replacement is a short directory of our own, mode 0700 and
// verified owned by us, never the shared /tmp itself: a deterministic name keeps the cache identity
// stable, and the checks refuse a directory another user pre-created.
function socketSafeTmpdir(tmp: string): string {
  const euid = process.geteuid?.() ?? 0;
  const longestPipe = join(tmp, `tsx-${euid}`, `${"9".repeat(7)}.pipe`);
  if (Buffer.byteLength(longestPipe) <= UNIX_SOCKET_PATH_LIMIT) return tmp;
  const own = `/tmp/hv-${euid}`;
  try {
    mkdirSync(own, { mode: 0o700 });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") return tmp;
  }
  const stat = lstatSync(own);
  return stat.isDirectory() && stat.uid === euid && (stat.mode & 0o077) === 0 ? own : tmp;
}

export function corpusQualityEnvironment(source: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  return {
    CI: "true",
    HOME: source.HOME ?? "",
    NO_COLOR: "1",
    PATH: source.PATH ?? "",
    TMPDIR: socketSafeTmpdir(source.TMPDIR ?? tmpdir()),
  };
}

function corpusQualityEnvironmentIdentity(environment: NodeJS.ProcessEnv): Record<string, string> {
  return {
    CI: environment.CI ?? "",
    HOME: environment.HOME ?? "",
    NO_COLOR: environment.NO_COLOR ?? "",
    PATH: environment.PATH ?? "",
    TMPDIR: environment.TMPDIR ?? "",
  };
}

export function buildCorpusScannerCache(options: {
  repoRoot: string;
  cacheDir: string;
  mode: CorpusScannerCacheMode;
  scanner: CorpusCacheableScanner;
  targetDir: string;
  targetRevision: string;
  targetTree: string;
  targetConfig: string;
  invocationArgs: readonly string[];
  dependencyPreparationKey?: string;
  environment?: NodeJS.ProcessEnv;
  onEvent?: (message: string) => void;
}): CorpusScannerCacheOptions {
  const environment = corpusQualityEnvironment(options.environment);
  const entry = join(options.repoRoot, ENTRY[options.scanner]);
  const closure = discoverTransitiveImplementationFiles([entry]);
  const toolchain = digestFiles(
    [join(options.repoRoot, "package.json"), join(options.repoRoot, "pnpm-lock.yaml")],
    options.repoRoot,
  );
  if (options.scanner === "quality-scan" && !options.dependencyPreparationKey) {
    throw new Error("quality-scan: a complete reproducible dependency-preparation receipt is required for caching");
  }
  const targetRoots = [...new Set([resolve(options.targetDir), options.targetDir])].sort((a, b) => b.length - a.length);
  const invocation = options.invocationArgs.map((argument) => targetRoots.reduce(
    (normalized, root) => normalized.replaceAll(root, "<CORPUS_TARGET_ROOT>"),
    argument,
  ));
  return {
    dir: resolve(options.cacheDir),
    mode: options.mode,
    scanner: options.scanner,
    targetRevision: options.targetRevision,
    targetTree: options.targetTree,
    implementation: digestParts([digestFiles(closure, options.repoRoot), readFileSync(entry)]),
    externalInputs: {
      node: process.version,
      abi: `${process.versions.modules ?? "unknown"}/${process.versions.napi ?? "unknown"}`,
      platform: `${process.platform}/${process.arch}`,
      toolchain,
      targetConfig: options.targetConfig,
      invocation: JSON.stringify(invocation),
      invocationArtifacts: invocationArtifactIdentity(options.invocationArgs, options.targetDir),
      ...(options.scanner === "quality-scan" ? {
        dependencyPreparation: options.dependencyPreparationKey!,
        environment: JSON.stringify(corpusQualityEnvironmentIdentity(environment)),
        jscpd: binaryVersion(join(options.repoRoot, "node_modules", ".bin", "jscpd")),
        knip: binaryVersion(join(options.repoRoot, "node_modules", ".bin", "knip")),
      } : {}),
    },
    pathRoot: options.targetDir,
    onEvent: options.onEvent,
  };
}
