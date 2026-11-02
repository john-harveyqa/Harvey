import { mergeConfig } from "vitest/config";
import base from "../vitest.config.js";

// GitLab #1346: real-PostgreSQL controls (PGlite, PostgreSQL compiled to WASM) run here, one file at
// a time, rather than in light:verify. vitest.config.ts records the measured memory reason.
const PG_CONTROLS = "src/**/*.pg.test.ts";

const config = mergeConfig(base, { test: { fileParallelism: false } });

// Assigned after the merge, as in tools/site-forms.vitest.config.ts: mergeConfig concatenates arrays,
// so a merged include would also collect the whole light suite (#1497).
config.test!.include = [PG_CONTROLS];
config.test!.exclude = config.test!.exclude?.filter(pattern => pattern !== PG_CONTROLS);
export default config;
