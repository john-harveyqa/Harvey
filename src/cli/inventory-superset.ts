// GitLab #3908: compares this checkout's source inventory with another checkout's over the fixture targets and the
// generated link trees (src/source-inventory-shapes.ts). Give --base a checkout of main that can resolve `typescript`
// (its own node_modules, or a link to this one):
//
//   tools/harvey-tsx src/cli/inventory-superset.ts --base <checkout> [--head <checkout>] [--root <dir>]... [--seeds 20]
//
// --head names the version to judge, this checkout by default; the trees and the rules are this checkout's either way.
// Exit 0: every answer is the same, this version reads more (each such name is listed), or a link's rows became one
// under the rule in src/source-inventory-superset.ts (counted). Exit 1: a name is now left out, or read
// though it leads out of the tree, a reason changed, or any other disclosure differs. Exit 2: nothing was compared.

import "./sync-stdio.js";
import { mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";
import { readEntriesSafe } from "../fs-walk.js";
import * as thisVersion from "../source-inventory.js";
import { generatedShapes, writeShape } from "../source-inventory-shapes.js";
import { compareInventories, type InventoryModule } from "../source-inventory-superset.js";

const LISTED = 50;
const REPO = resolve(import.meta.dirname, "..", "..");

async function main(): Promise<number> {
  const { values } = parseArgs({ options: { base: { type: "string" }, head: { type: "string" }, root: { type: "string", multiple: true }, seeds: { type: "string", default: "20" } } });
  const seeds = Number(values.seeds);
  if (!values.base || !Number.isInteger(seeds) || seeds < 0 || seeds > 500) {
    console.error("usage: tools/harvey-tsx src/cli/inventory-superset.ts --base <checkout> [--head <checkout>] [--root <dir>]... [--seeds 0-500]");
    return 2;
  }
  const baseRoot = realpathSync.native(values.base);
  const headRoot = realpathSync.native(values.head ?? REPO);
  if (baseRoot === headRoot) {
    console.error("--base is the checkout to judge, so it would be compared with itself; nothing was compared");
    return 2;
  }
  const inventoryOf = async (checkout: string): Promise<InventoryModule> =>
    checkout === realpathSync.native(REPO) ? thisVersion : await import(pathToFileURL(join(checkout, "src", "source-inventory.ts")).href) as InventoryModule;
  const base = await inventoryOf(baseRoot);
  const head = await inventoryOf(headRoot);

  const scratch = mkdtempSync(join(tmpdir(), "harvey-inventory-superset-"));
  const unlocks: Array<() => void> = [];
  try {
    const targets = join(REPO, "targets");
    const roots: Array<[string, string]> = values.root
      ? values.root.map((root): [string, string] => [root, resolve(root)])
      : [
        ...readEntriesSafe(targets).entries.filter((entry) => entry.isDirectory).map((entry): [string, string] => [`targets/${entry.name}`, entry.path]),
        ...generatedShapes(seeds).map(([name, shape], index): [string, string] => {
          const written = writeShape(join(scratch, String(index)), shape);
          unlocks.push(written.unlock);
          return [name, written.root];
        }),
      ];

    let compared = 0;
    let failed = 0;
    let readsMore = 0;
    let linkRows = 0;
    for (const [name, root] of roots) {
      const found = compareInventories(base, head, root);
      compared += found.compared;
      readsMore += found.readsMore.length;
      linkRows += found.linkRows.length;
      const refused = [...found.readsLess, ...found.readsOutside, ...found.reasonChanged, ...found.disclosures];
      failed += refused.length;
      console.log(`${name}: ${found.names} names, ${found.compared} answers, ${found.readsLess.length} read less, ${found.readsOutside.length} read outside the tree, ${found.reasonChanged.length} reason changed, ${found.disclosures.length} disclosure differences, ${found.linkRows.length} link rows accepted, ${found.readsMore.length} read more${found.unopened ? `; ${found.unopened} names the system does not open were not asked about` : ""}${found.unscoped ? `; ${found.unscoped} packages met through links were not compared scoped` : ""}`);
      for (const lines of [found.readsLess, found.readsOutside, found.reasonChanged, found.disclosures, found.readsMore]) {
        for (const line of lines.slice(0, LISTED)) console.log(`  ${line}`);
        if (lines.length > LISTED) console.log(`  ... and ${lines.length - LISTED} more of the same kind`);
      }
    }
    if (compared === 0) {
      console.error("no answer was compared");
      return 2;
    }
    console.log(`${roots.length} trees, ${compared} answers compared with ${baseRoot}: ${failed} differences refused, ${linkRows} link rows accepted, ${readsMore} where this version reads more`);
    return failed > 0 ? 1 : 0;
  } finally {
    for (const unlock of unlocks) unlock();
    rmSync(scratch, { recursive: true, force: true });
  }
}

main().then((code) => {
  process.exitCode = code;
}, (error: unknown) => {
  console.error(`nothing was compared: ${error instanceof Error ? error.message : String(error)}`);
  process.exitCode = 2;
});
