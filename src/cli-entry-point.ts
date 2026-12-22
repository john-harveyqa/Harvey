// Whether a CLI module is the program Node was started on (GitLab #2948). Comparing `resolve(process.argv[1])` with
// `fileURLToPath(import.meta.url)` compares two spellings of one file: Node resolves the module URL through links while
// argv[1] keeps the spelling it was started with, so a start through a linked folder (macOS reaches its temporary folder
// through one) never matched and the CLI exited 0 having run nothing. Both sides are resolved to real paths here. A path
// that does not resolve throws: a CLI with no answer to "was I started?" says so instead of exiting 0 having done nothing.
// The .mjs tools and the scripts started with plain `node` import this file by its .ts name (Node strips the types), so
// there is one copy of the rule. Keep it to erasable TypeScript and node: imports.
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";

export function isCliEntryPoint(moduleUrl: string, argv1: string | undefined = process.argv[1]): boolean {
  if (!argv1) return false;
  const real = (path: string, what: string): string => {
    try {
      return realpathSync(path);
    } catch (error) {
      throw new Error(`Cannot tell whether ${moduleUrl} was started as the program: its ${what} ${path} cannot be resolved to a real path (${error instanceof Error ? error.message : String(error)}).`);
    }
  };
  return real(argv1, "start path") === real(fileURLToPath(moduleUrl), "module path");
}
