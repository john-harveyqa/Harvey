// tools/harvey-tsx src/cli/sweep-digest.ts --ledger <path> [--out <path>]
//
// Reduces an issue-sweep ledger to the part worth committing and writes it under sweeps/.
// Rationale, and the incident that prompted it, are in src/sweep-digest.ts (#1428).
//
//   --ledger <path>   the sweep ledger to digest (full body, usually from the issue archive)
//   --out <path>      where to write; defaults to sweeps/<round>-<phase>.json derived from content
//   --print           write nothing, show the digest on stdout

import "./sync-stdio.js";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname, isAbsolute, join } from "node:path";
import { buildDigest, serialise } from "../sweep-digest.js";

const argv = process.argv.slice(2);
const base = process.cwd();

const flag = (name: string): string | undefined => {
  const i = argv.indexOf(`--${name}`);
  return i >= 0 ? argv[i + 1] : undefined;
};

const die = (msg: string): never => {
  console.error(`✗ ${msg}`);
  process.exit(2);
};

function main(): number {
  const ledger = flag("ledger") ?? die("--ledger is required — the sweep ledger to digest");
  const ledgerPath = isAbsolute(ledger) ? ledger : join(base, ledger);

  let raw: string;
  try {
    raw = readFileSync(ledgerPath, "utf8");
  } catch (err) {
    return die(`${ledgerPath} is not readable — ${(err as Error).message}`);
  }

  const digest = buildDigest(raw, ledger, new Date().toISOString().slice(0, 10));
  const body = serialise(digest);

  if (argv.includes("--print")) {
    process.stdout.write(body);
    return 0;
  }

  const out = flag("out") ?? `sweeps/round-${digest.round ?? "unknown"}-${digest.phase}.json`;
  const outPath = isAbsolute(out) ? out : join(base, out);
  mkdirSync(dirname(outPath), { recursive: true });
  writeFileSync(outPath, body);

  console.log(`✓ ${out}`);
  console.log(`    phase ${digest.phase}, round ${digest.round ?? "—"}`);
  console.log(`    ${digest.counts.closed} closed, ${digest.counts.filed} filed, ${digest.counts.batches} batches, ${digest.counts.instructionUpdates} instruction updates`);
  console.log(`    source ${digest.source.file} (sha ${digest.source.sha256.slice(0, 8)}, ${digest.source.bytes} bytes)`);
  return 0;
}

process.exit(main());
