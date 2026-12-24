// Whether a CLI module is the program Node was started on (GitLab #2948). Comparing `resolve(process.argv[1])` with
// `fileURLToPath(import.meta.url)` compares two spellings of one file: Node resolves the module URL through links while
// argv[1] keeps the spelling it was started with, so a start through a linked folder (macOS reaches its temporary folder
// through one) never matched and the CLI exited 0 having run nothing. Both sides are resolved to real paths here. A path
// that does not resolve throws: a CLI with no answer to "was I started?" says so instead of exiting 0 having done nothing.
// The .mjs tools and the scripts started with plain `node` import this file by its .ts name (Node strips the types), so
// there is one copy of the rule. Keep it to erasable TypeScript and node: imports.
import { existsSync, realpathSync } from "node:fs";
import { basename } from "node:path";
import { fileURLToPath } from "node:url";

export function isCliEntryPoint(moduleUrl: string, argv1: string | undefined = process.argv[1]): boolean {
  if (!argv1) return false;
  const real = (path: string, what: string): string => {
    try {
      return realpathSync.native(path);
    } catch (error) {
      throw new Error(`Cannot tell whether ${moduleUrl} was started as the program: its ${what} ${path} cannot be resolved to a real path (${error instanceof Error ? error.message : String(error)}).`);
    }
  };
  const started = real(argv1, "start path");
  const modulePath = fileURLToPath(moduleUrl);
  // A module a loader hook serves from a path with no file (review-scope loads its base's rule code that way) is not the
  // file that was started, unless it carries that file's name: then there is no answer, and it throws below.
  if (!existsSync(modulePath) && basename(modulePath).toLowerCase() !== basename(started).toLowerCase()) return false;
  return started === real(modulePath, "module path");
}
