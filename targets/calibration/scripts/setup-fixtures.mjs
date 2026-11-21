import fs from "node:fs";
import path from "node:path";

// DOWNGRADE CONTROL (P-PATH-DEV-SCRIPT-TEST-SETUP-LOW, MR !287 fix round 2, 287-R1-2): a helper that only a
// test-runner setup file (web/vitest.setup.ts) imports. Test setup is test code, not a shipping module, so
// this helper does not ship and its path read stays at Low.
export function readFixture(name) {
  return fs.readFileSync(path.join("fixtures-src", name), "utf8");
}
