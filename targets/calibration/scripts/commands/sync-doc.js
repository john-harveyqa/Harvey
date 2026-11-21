const fs = require("node:fs");
const path = require("node:path");

// DOWNGRADE CONTROL (P-PATH-DEV-SCRIPT-YARGS-COMMAND-LOW, MR !287 fix round 2, 287-R1-2): a yargs command
// module. It exports `command` and a `handler` that takes argv; it is a CLI command run by whoever runs the
// tool, not a serverless handler, so its path read stays at Low.
exports.command = "sync-doc <file>";
exports.describe = "copy one doc into the build";
exports.handler = (argv) => {
  return fs.readFileSync(path.join("docs-src", argv.file), "utf8");
};
