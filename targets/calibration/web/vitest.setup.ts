// Support file for P-PATH-DEV-SCRIPT-TEST-SETUP-LOW (MR !287 fix round 2, 287-R1-2): a Vitest setup file. The
// runner loads it before the tests; it is not a shipping module, so what it imports does not ship.
import { readFixture } from "../scripts/setup-fixtures.mjs";

export const seedDocs = readFixture("seed-docs.json");
