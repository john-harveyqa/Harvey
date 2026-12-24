// GitLab #2395: M4 applies only the audited folder's own ignore rules (GitLab #2315, src/scan/duplication.ts). Before #2315
// jscpd 4.3.0 walked up from the scan folder to the first folder holding `.git`, or to the filesystem root when none did,
// applying every `.gitignore` on the way; now none above the folder is applied, so build output they name can be compared.
// This names the ones inside the client's checkout so the deliverable can say so. It never looks above the checkout root
// the operator named (`--checkout-root`): a folder above it is the operator's machine, not the client's code, and its names
// must not reach a client document. Without a checkout root the target is the folder the operator pointed Harvey at, so
// nothing above it is Harvey's to look at. It reads none of the files: their paths relative to the checkout root are all
// the disclosure needs.

import { existsSync, realpathSync } from "node:fs";
import { dirname, join, relative } from "node:path";

/**
 * The `.gitignore` files that exist between `checkoutRoot` (inclusive) and `dir` (exclusive), as paths relative to the
 * checkout root, root first. Empty when no checkout root is known, or when `dir` is the checkout root.
 */
export function ignoreFilesAboveTarget(dir: string, checkoutRoot: string | undefined): string[] {
  if (checkoutRoot === undefined) return [];
  const root = realpathSync.native(checkoutRoot);
  const above: string[] = [];
  for (let current = dirname(realpathSync.native(dir)); ; current = dirname(current)) {
    // The guard keeps a root the target is not inside from walking to the filesystem root.
    const outside = relative(root, current);
    if (outside === ".." || outside.startsWith("../")) return [];
    if (existsSync(join(current, ".gitignore"))) above.push(relative(root, join(current, ".gitignore")).split("\\").join("/"));
    if (current === root) return above.reverse();
    if (dirname(current) === current) return [];
  }
}
