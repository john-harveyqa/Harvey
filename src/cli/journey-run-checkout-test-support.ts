// GitLab #2497: a journey run leaves the client's checkout as it found it. The model is #1285's tree snapshot
// (src/cli/mutation-scan.ts): every path below the checkout and each file's bytes, compared before and after. A
// node_modules folder is not walked: the journey fixtures link the repository's own in, and a framework's caches
// there are not what this check is about.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { readEntriesSafe } from "../fs-walk.js";

export function checkoutSnapshot(root: string): Map<string, string> {
  const paths = new Map<string, string>();
  const walk = (directory: string): void => {
    for (const entry of readEntriesSafe(directory).entries) {
      if (entry.name === "node_modules") continue;
      const rel = entry.path.slice(root.length + 1);
      if (entry.isDirectory) {
        paths.set(rel, "dir");
        walk(entry.path);
      } else paths.set(rel, createHash("sha256").update(readFileSync(entry.path)).digest("hex"));
    }
  };
  walk(root);
  return paths;
}

/** Each path added (`+`), removed (`-`) or changed (`~`) since `before`, sorted; empty when the checkout is unchanged. */
export function checkoutDrift(before: Map<string, string>, root: string): string[] {
  const after = checkoutSnapshot(root);
  return [
    ...[...after.keys()].filter((path) => !before.has(path)).map((path) => `+${path}`),
    ...[...before.keys()].filter((path) => !after.has(path)).map((path) => `-${path}`),
    ...[...after].filter(([path, stamp]) => before.has(path) && before.get(path) !== stamp).map(([path]) => `~${path}`),
  ].sort();
}
