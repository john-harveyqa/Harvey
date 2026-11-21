// The external-corpus baseline files (GitLab #1119): check them, print them, rewrite them.
//
//   tools/harvey-tsx src/cli/corpus-baselines.ts check
//   tools/harvey-tsx src/cli/corpus-baselines.ts table [--out <path>]
//   tools/harvey-tsx src/cli/corpus-baselines.ts sync [--measured-on <YYYY-MM-DD>]
//
// check  loads every file under src/scan/corpus-baselines/ through the schema validator and
//        compares each value with the constants the scorer still reads. Exit 1 on any problem.
// table  prints the baselines as Markdown tables. Generated, so no hand-kept copy has to exist.
// sync   rewrites the files from the constants after a baseline was edited in
//        src/scan/external-corpus.ts. A row keeps its date only while its pin, numbers and note are
//        all unchanged; any other row needs --measured-on, and its note must state that date.
//
// check and sync exist only while the constants do; see src/scan/corpus-baseline-parity.ts.

import "./sync-stdio.js";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { arg, assertKnownFlags } from "./args.js";
import { EXTERNAL_CORPUS } from "../scan/external-corpus.js";
import { CORPUS_BASELINE_DIR, loadCorpusBaselines, parseCorpusBaselineFile, renderCorpusBaselineTable } from "../scan/corpus-baseline-schema.js";
import { baselineFileFromConstants, corpusBaselineParity, serializeCorpusBaselineFile } from "../scan/corpus-baseline-parity.js";

const USAGE = "usage: tools/harvey-tsx src/cli/corpus-baselines.ts check | table [--out <path>] | sync [--measured-on <YYYY-MM-DD>]";

assertKnownFlags(["--out", "--measured-on"], process.argv.slice(2), { positionals: 1 });
const command = process.argv[2];

// The latest date that has begun anywhere, so a measurement dated today in any timezone is not "the future".
const today = new Date(Date.now() + 14 * 60 * 60 * 1000).toISOString().slice(0, 10);

function check(): number {
  const report = corpusBaselineParity(loadCorpusBaselines(EXTERNAL_CORPUS, { today }));
  for (const difference of report.differences) console.error(`✗ ${difference}`);
  for (const order of report.reordered) console.log(`order only, no value differs: ${order}`);
  console.log(`corpus baselines: ${report.targets} target file(s), ${report.rows} module row(s), ${report.values} value(s) compared with the scorer's constants, ${report.differences.length} difference(s)`);
  if (report.differences.length > 0) console.error("The files and src/scan/external-corpus.ts disagree. After editing a baseline there, run `tools/harvey-tsx src/cli/corpus-baselines.ts sync --measured-on <date of the run>`.");
  return report.differences.length > 0 || report.values === 0 ? 1 : 0;
}

try {
  if (command === "check") {
    process.exit(check());
  } else if (command === "table") {
    const table = renderCorpusBaselineTable(loadCorpusBaselines(EXTERNAL_CORPUS, { today }).values());
    const out = arg("--out");
    if (out) writeFileSync(out, table);
    else process.stdout.write(table);
  } else if (command === "sync") {
    const measuredOn = arg("--measured-on");
    // Every file is built and validated before any is written: a row that needs a date, or a date its
    // note does not state, must not leave the corpus half rewritten or in a state the next sync refuses to read.
    const files = EXTERNAL_CORPUS.map((target) => {
      const name = `${target.slug}.json`;
      const path = join(CORPUS_BASELINE_DIR, name);
      const previous = existsSync(path) ? parseCorpusBaselineFile(readFileSync(path, "utf8"), name) : undefined;
      const text = serializeCorpusBaselineFile(baselineFileFromConstants(target, previous, () => measuredOn));
      parseCorpusBaselineFile(text, name, today);
      return { path, text };
    });
    for (const file of files) writeFileSync(file.path, file.text);
    process.exit(check());
  } else {
    console.error(USAGE);
    process.exit(2);
  }
} catch (error) {
  console.error(`✗ ${(error as Error).message}`);
  process.exit(1);
}
