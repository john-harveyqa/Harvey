// The external-corpus baseline files (GitLab #1119, #2078): check them, print them.
//
//   tools/harvey-tsx src/cli/corpus-baselines.ts check
//   tools/harvey-tsx src/cli/corpus-baselines.ts table [--out <path>]
//
// check  loads every file under src/scan/corpus-baselines/ through the schema validator, against
//        the registry's pins, and also refuses a measurement dated after today. Exit 1 on any
//        problem. Importing the corpus already runs the same load without the clock, so this
//        command fails at its imports on a file the loader refuses.
// table  prints the baselines as Markdown tables. Generated, so no hand-kept copy has to exist.
//
// The files are the only copy of a baseline: edit the row in its file, with the date of the run in
// `measuredOn` and in the note.

import "./sync-stdio.js";
import { writeFileSync } from "node:fs";
import { arg, assertKnownFlags } from "./args.js";
import { EXTERNAL_CORPUS } from "../scan/external-corpus.js";
import { CORPUS_MODULE_KEYS, loadCorpusBaselines, renderCorpusBaselineTable } from "../scan/corpus-baseline-schema.js";

const USAGE = "usage: tools/harvey-tsx src/cli/corpus-baselines.ts check | table [--out <path>]";

assertKnownFlags(["--out"], process.argv.slice(2), { positionals: 1 });
const command = process.argv[2];

// The latest date that has begun anywhere, so a measurement dated today in any timezone is not "the future".
const today = new Date(Date.now() + 14 * 60 * 60 * 1000).toISOString().slice(0, 10);

try {
  if (command === "check") {
    const files = [...loadCorpusBaselines(EXTERNAL_CORPUS, { today }).values()];
    const rows = files.reduce((sum, file) => sum + CORPUS_MODULE_KEYS.filter((module) => file.modules[module]).length, 0);
    console.log(`corpus baselines: ${files.length} target file(s), ${rows} module row(s) loaded and validated against the registry's pins`);
    process.exit(rows === 0 ? 1 : 0);
  } else if (command === "table") {
    const table = renderCorpusBaselineTable(loadCorpusBaselines(EXTERNAL_CORPUS, { today }).values());
    const out = arg("--out");
    if (out) writeFileSync(out, table);
    else process.stdout.write(table);
  } else {
    console.error(USAGE);
    process.exit(2);
  }
} catch (error) {
  console.error(`✗ ${(error as Error).message}`);
  process.exit(1);
}
