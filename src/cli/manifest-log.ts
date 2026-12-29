import "./sync-stdio.js";
// GitLab #3877: the `verify` step after the test step. On a GitHub run that staged the manifest for upload
// (a push or manual run of main), print the same bytes into the job log. See src/manifest-log.ts.
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { manifestLogLines } from "../manifest-log.js";
import { MANIFEST_PATH } from "../test-deps.js";

const root = resolve(fileURLToPath(new URL("../..", import.meta.url)));
const staged = join(root, dirname(MANIFEST_PATH), "test-deps-manifest.json.gz");

if (process.env.GITHUB_ACTIONS !== "true" || !existsSync(staged)) {
  console.log("manifest-log: no manifest staged for upload in this run; nothing to print");
} else {
  const lines = manifestLogLines(readFileSync(staged));
  console.log(["::group::test-dependency manifest copy (GitLab #3877)", ...lines, "::endgroup::"].join("\n"));
  console.log(`manifest-log: printed the staged manifest as ${lines.length} line(s)`);
}
