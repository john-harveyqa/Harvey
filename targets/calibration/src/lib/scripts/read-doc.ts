import fs from "node:fs";
import path from "node:path";

// PLANTED BUG (P-PATH-IMPORTED-SCRIPTS-HELPER, GitLab #1844): a helper under a scripts/ folder that a
// shipping module (lib/docs-service.ts) imports, so it runs inside the deployed application with whatever
// slug that module passes. The folder name alone used to lower the row to Low.
export function readDoc(slug: string): string {
  return fs.readFileSync(path.join("content", slug), "utf8");
}
