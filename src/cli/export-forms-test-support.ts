// The ways a Next.js app exports a guard helper, for the rows that ask whether a call resolves to it (GitLab
// #2355, findings 324-R2-1 and 324-R2-2). Each gives the files that hold `lib/helper.ts` or what re-exports it,
// and the import a caller one folder below the root writes for it.
export const EXPORT_FORMS: Record<string, (name: string, params: string, body: string, imports: string) => { files: Record<string, string>; from: (up: string) => string }> = {
  "a named export": (n, p, b, i) => ({ files: { "lib/helper.ts": `${i}\nexport async function ${n}(${p}) {\n  ${b}\n}` }, from: (up) => `import { ${n} } from "${up}lib/helper";` }),
  "a default export": (n, p, b, i) => ({ files: { "lib/helper.ts": `${i}\nexport default async function ${n}(${p}) {\n  ${b}\n}` }, from: (up) => `import ${n} from "${up}lib/helper";` }),
  "an unnamed default export": (n, p, b, i) => ({ files: { "lib/helper.ts": `${i}\nexport default async (${p}) => {\n  ${b}\n};` }, from: (up) => `import ${n} from "${up}lib/helper";` }),
  "a function exported as the default later": (n, p, b, i) => ({ files: { "lib/helper.ts": `${i}\nasync function inner(${p}) {\n  ${b}\n}\nexport default inner;` }, from: (up) => `import ${n} from "${up}lib/helper";` }),
  "React cache()": (n, p, b, i) => ({ files: { "lib/helper.ts": `${i}\nimport { cache } from "react";\nexport const ${n} = cache(async (${p}) => {\n  ${b}\n});` }, from: (up) => `import { ${n} } from "${up}lib/helper";` }),
  "React.cache() over a named function": (n, p, b, i) => ({ files: { "lib/helper.ts": `${i}\nimport * as React from "react";\nasync function inner(${p}) {\n  ${b}\n}\nexport const ${n} = React.cache(inner);` }, from: (up) => `import { ${n} } from "${up}lib/helper";` }),
  "an export * barrel": (n, p, b, i) => ({ files: { "lib/helper.ts": `${i}\nexport async function ${n}(${p}) {\n  ${b}\n}`, "lib/index.ts": `export * from "./other";\nexport * from "./helper";`, "lib/other.ts": "export const x = 1;" }, from: (up) => `import { ${n} } from "${up}lib";` }),
  "a barrel over a barrel": (n, p, b, i) => ({ files: { "lib/helper.ts": `${i}\nexport async function ${n}(${p}) {\n  ${b}\n}`, "lib/index.ts": `export { ${n} } from "./helper";`, "all/index.ts": `export { ${n} } from "../lib";` }, from: (up) => `import { ${n} } from "${up}all";` }),
  "an import exported again": (n, p, b, i) => ({ files: { "lib/helper.ts": `${i}\nexport async function ${n}(${p}) {\n  ${b}\n}`, "lib/index.ts": `import { ${n} } from "./helper";\nexport { ${n} };` }, from: (up) => `import { ${n} } from "${up}lib";` }),
  "an export under another name": (n, p, b, i) => ({ files: { "lib/helper.ts": `${i}\nasync function inner(${p}) {\n  ${b}\n}\nexport { inner as ${n} };` }, from: (up) => `import { ${n} } from "${up}lib/helper";` }),
};
