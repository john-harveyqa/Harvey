// Run by tools/sample-app-proof.mjs inside the temporary copy, after the build: loads every built route module named on
// the command line and exits 1 if any throws while loading, so a route that cannot load under the supported install
// (`npm ci --ignore-scripts`) fails the proof instead of waiting for a stand-up to find it (GitLab #2986). Loading runs
// each module's top level only; no handler is called and no server starts.
const { resolve } = require("node:path");

const failures = [];
for (const file of process.argv.slice(2)) {
  try {
    require(resolve(process.cwd(), file));
  } catch (error) {
    failures.push(`${file}: ${error instanceof Error ? error.message.split("\n")[0] : String(error)}`);
  }
}
for (const line of failures) process.stderr.write(`load failed: ${line}\n`);
process.stdout.write(`loaded ${process.argv.length - 2 - failures.length} of ${process.argv.length - 2} route modules\n`);
process.exit(failures.length === 0 ? 0 : 1);
