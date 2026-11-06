import fs from "node:fs";
import path from "node:path";

// TRUE NEGATIVE (N-LIB-PATH-GUARDED-TWIN, GitLab #1090): the benign twin of lib/lib-file-reader.js
// for harvey-lib-path-traversal. The same exported function joining its parameter into a read,
// but the parameter is first checked against an anchored, positive-class allowlist regex and the
// function throws otherwise — the library throw-guard sanitizer the rule declares. A `../` name
// never matches the class, so it never reaches fs.
const FILE_NAME = /^[a-z0-9_-]+\.(txt|csv|json)$/;

export function readUserFile(name) {
  if (!FILE_NAME.test(name)) throw new Error("invalid file name");
  return fs.readFileSync(path.join("/var/data/uploads", name));
}
