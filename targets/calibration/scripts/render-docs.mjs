import fs from "node:fs";
import path from "node:path";

// DOWNGRADE CONTROL (P-PATH-DEV-SCRIPT-LOW, GitLab #1715): a build script whose exported function
// reads a path its caller chose. harvey-lib-path-traversal reports it, and because the file is dev
// tooling that starts no server and sits under no route tree, the row is kept at Low with the reason
// stated rather than High.
export function renderDoc(file) {
  return fs.readFileSync(path.join("docs-src", file), "utf8");
}
