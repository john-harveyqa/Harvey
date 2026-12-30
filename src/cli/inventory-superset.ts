// GitLab #3908: compares this checkout's source inventory with another checkout's over the fixture targets and the
// generated link trees (src/source-inventory-shapes.ts). Give --base a checkout of main that can resolve `typescript`
// (its own node_modules, or a link to this one):
//
//   tools/harvey-tsx src/cli/inventory-superset.ts --base <checkout> [--root <dir>]... [--seeds 20]
//
// Exit 0: every answer is the same, or this checkout reads more (each such name is listed). Exit 1: a name is now left
// out, a reason changed, or a disclosure differs. Exit 2: nothing was compared.

import "./sync-stdio.js";
import { mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";
import { readEntriesSafe } from "../fs-walk.js";
import * as head from "../source-inventory.js";
import { generatedShapes, writeShape } from "../source-inventory-shapes.js";
import { compareInventories, type InventoryModule } from "../source-inventory-superset.js";

const LISTED = 50;
const REPO = resolve(import.meta.dirname, "..", "..");

async function main(): Promise<number> {
  const { values } = parseArgs({ options: { base: { type: "string" }, root: { type: "string", multiple: true }, seeds: { type: "string", default: "20" } } });
  const seeds = Number(values.seeds);
  if (!values.base || !Number.isInteger(seeds) || seeds < 0 || seeds > 500) {
    console.error("usage: tools/harvey-tsx src/cli/inventory-superset.ts --base <checkout> [--root <dir>]... [--seeds 0-500]");
    return 2;
  }
  const baseRoot = realpathSync.native(values.base);
  if (baseRoot === realpathSync.native(REPO)) {
    console.error("--base is this checkout, so it would be compared with itself; nothing was compared");
    return 2;
  }
  const base = await import(pathToFileURL(join(baseRoot, "src", "source-inventory.ts")).href) as InventoryModule;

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
    for (const [name, root] of roots) {
      const found = compareInventories(base, head, root);
      compared += found.compared;
      readsMore += found.readsMore.length;
      const refused = [...found.readsLess, ...found.reasonChanged, ...found.disclosures];
      failed += refused.length;
      console.log(`${name}: ${found.names} names, ${found.compared} answers, ${found.readsLess.length} read less, ${found.reasonChanged.length} reason changed, ${found.disclosures.length} disclosure differences, ${found.readsMore.length} read more${found.unscoped ? `; ${found.unscoped} packages met through links were not compared scoped` : ""}`);
      for (const lines of [found.readsLess, found.reasonChanged, found.disclosures, found.readsMore]) {
        for (const line of lines.slice(0, LISTED)) console.log(`  ${line}`);
        if (lines.length > LISTED) console.log(`  ... and ${lines.length - LISTED} more of the same kind`);
      }
    }
    if (compared === 0) {
      console.error("no answer was compared");
      return 2;
    }
    console.log(`${roots.length} trees, ${compared} answers compared with ${baseRoot}: ${failed} differences refused, ${readsMore} where this checkout reads more`);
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
