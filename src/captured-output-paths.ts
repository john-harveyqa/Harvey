import { dirname, extname, resolve } from "node:path";

interface CapturedOutputRewrite {
  readonly captureDir: string;
  readonly outputFlags: readonly string[];
  readonly invocation: number;
  readonly record: (requested: string, actual: string) => void;
}

/**
 * Give each module invocation its own copy of an output path the orchestrator captures. Per-app
 * fan-out may reuse a logical report path, and each actual invocation owns immutable bytes.
 *
 * Only the VALUE of an output flag is rewritten: the token after an exact `--out`, or the part
 * after `=` in `--out=<path>`, whose path resolves directly inside `captureDir`. Every other operand
 * (the executable's entrypoint included) keeps its position and bytes. The effectiveness route
 * graph relies on that through the tag below to attribute `ctx.exec` command routes (GitLab #1367);
 * `captured-output-paths.test.ts` is the falsifier that fails if any other operand moves.
 *
 * @preservesCommandEntrypoint tested-by src/captured-output-paths.test.ts#changes only output-flag value operands for every seeded argv
 */
export function rewriteCapturedOutputPaths(argv: readonly string[], cwd: string, options: CapturedOutputRewrite): string[] {
  const actual = [...argv];
  for (let i = 0; i < actual.length; i += 1) {
    const [flag, inline] = actual[i]!.split(/=(.*)/s);
    if (!options.outputFlags.includes(flag!)) continue;
    const value = inline ?? actual[i + 1];
    if (!value) continue;
    const requested = resolve(cwd, value);
    if (dirname(requested) !== options.captureDir) continue;
    const extension = extname(requested);
    const path = `${requested.slice(0, requested.length - extension.length)}.invocation-${options.invocation}${extension}`;
    options.record(requested, path);
    if (inline !== undefined) actual[i] = `${flag}=${path}`;
    else actual[++i] = path;
  }
  return actual;
}
