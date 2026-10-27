// Renders .gitlab-ci.yml's `variables` and `default.before_script` as a bash script that stamps a
// PHASE marker (epoch seconds + the command text, unexpanded) before each command, so a replay can
// time the install line. Used by ci/gitlab/empty-store-install-falsifier.sh (GitLab #1538).
import { readFileSync } from "node:fs";
import { parse } from "yaml";

const quote = (text) => `'${text.replaceAll("'", `'\\''`)}'`;
const doc = parse(readFileSync(process.argv[2] ?? ".gitlab-ci.yml", "utf8"));
const out = ["set -e"];
for (const [name, value] of Object.entries(doc.variables ?? {})) {
  out.push(`export ${name}="${String(value).replaceAll('"', '\\"')}"`);
}
const lines = doc.default?.before_script;
if (!Array.isArray(lines) || lines.length === 0) {
  throw new Error("default.before_script is missing or empty");
}
for (const line of lines) {
  out.push(`printf 'PHASE %s %s\\n' "$(date +%s)" ${quote(line)}`, line);
}
process.stdout.write(`${out.join("\n")}\n`);
