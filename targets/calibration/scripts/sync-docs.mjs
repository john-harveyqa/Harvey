import fs from "node:fs";
import path from "node:path";
import { docBody } from "../lib/docs-service";

// DOWNGRADE CONTROL (P-PATH-DEV-SCRIPT-IMPORTS-SHIPPING-LOW, GitLab #1844): a build script that IMPORTS a
// shipping module. Nothing that ships imports this script, it starts no server and mounts no route, so its
// own path read stays at Low: an import edge runs from the importer to what it imports, never back.
export function syncDoc(file) {
  fs.writeFileSync(path.join("public-docs", file), docBody(file));
  return fs.readFileSync(path.join("docs-src", file), "utf8");
}
