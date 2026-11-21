import { readDoc } from "../src/lib/scripts/read-doc";

// Support module for P-PATH-IMPORTED-SCRIPTS-HELPER (GitLab #1844): a shipping module (lib/ is not a test or
// tooling folder) that imports the scripts/ helper, which is what makes the helper ship.
export function docBody(slug: string): string {
  return readDoc(slug);
}
