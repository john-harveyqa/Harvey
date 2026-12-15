// GitLab #2986: regenerates the sample app's answer-key tables from a run-audit findings file and the registries.
//
//   tools/harvey-tsx src/cli/sample-app-key.ts --findings <findings.json> --measured-on <YYYY-MM-DD>   (writes the files)
//   tools/harvey-tsx src/cli/sample-app-key.ts --check                                                 (exit 1 on any unkeyed kind or stale table)
import "./sync-stdio.js";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { KEY_BEGIN, KEY_END, type KeyConfig, type KeyFinding, type ProducedKinds, classifyKinds, producedFromFindings, registryKinds, renderKeyTables, semgrepTaxonomyById } from "../sample-app-kinds.js";

const root = process.cwd();
const APP = "targets/sample-app";
const args = process.argv.slice(2);
const flag = (name: string): string | undefined => (args.includes(name) ? args[args.indexOf(name) + 1] : undefined);

const registry = registryKinds(root);
const config = JSON.parse(readFileSync(join(root, APP, "answer-key.config.json"), "utf8")) as KeyConfig;
const keyPath = join(root, APP, "ANSWER-KEY.md");
const producedPath = join(root, APP, "answer-key.produced.json");

let produced: ProducedKinds;
const findingsPath = flag("--findings");
if (findingsPath !== undefined) {
  const parsed = JSON.parse(readFileSync(findingsPath, "utf8")) as { findings?: KeyFinding[] } | KeyFinding[];
  const findings = Array.isArray(parsed) ? parsed : (parsed.findings ?? []);
  const measuredOn = flag("--measured-on");
  if (measuredOn === undefined || !/^\d{4}-\d{2}-\d{2}$/.test(measuredOn)) {
    console.error("--measured-on <YYYY-MM-DD> is required with --findings");
    process.exit(2);
  }
  produced = producedFromFindings(registry, findings, measuredOn, semgrepTaxonomyById(root));
  writeFileSync(producedPath, `${JSON.stringify(produced, null, 1)}\n`);
} else {
  produced = JSON.parse(readFileSync(producedPath, "utf8")) as ProducedKinds;
}

const rows = classifyKinds(registry, produced, config);
const unkeyed = rows.filter((r) => r.table === "unkeyed");
const generated = `${KEY_BEGIN}\n${renderKeyTables(rows, produced.measuredOn)}\n${KEY_END}`;
const current = readFileSync(keyPath, "utf8");
const begin = current.indexOf(KEY_BEGIN);
const end = current.indexOf(KEY_END);
if (begin < 0 || end < begin) {
  console.error(`ANSWER-KEY.md has no ${KEY_BEGIN} ... ${KEY_END} block`);
  process.exit(2);
}
const next = current.slice(0, begin) + generated + current.slice(end + KEY_END.length);
if (args.includes("--check")) {
  if (next !== current || unkeyed.length > 0) {
    console.error(`ANSWER-KEY.md is stale (${next !== current}) or has ${unkeyed.length} unkeyed kind(s)`);
    for (const r of unkeyed.slice(0, 20)) console.error(`  ${r.module} ${r.kind}`);
    process.exit(1);
  }
} else {
  writeFileSync(keyPath, next);
}
const counts = new Map<string, number>();
for (const r of rows) counts.set(r.table, (counts.get(r.table) ?? 0) + 1);
console.log(`${rows.length} registry kinds: ${[...counts].map(([t, n]) => `${t} ${n}`).join(", ")}`);
if (unkeyed.length > 0 && !args.includes("--check")) {
  for (const r of unkeyed) console.log(`UNKEYED ${r.module} ${r.kind}`);
  process.exitCode = 1;
}
