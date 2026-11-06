import fs from "node:fs";
import path from "node:path";
import AdmZip from "adm-zip";

// TRUE NEGATIVE (N-ZIP-CONTAINED-TWIN, GitLab #1090): the benign twin of lib/unzip.js for
// harvey-zip-slip. The archive id is validated against an anchored allowlist regex (throwing
// otherwise — the library throw-guard sanitizer, which keeps harvey-lib-path-traversal silent on
// this exported entry point), every entry is resolved under a fixed output root, and the resolved
// path is checked to still start with that root before anything is written. The rule matches the
// unguarded `writeFileSync(path.join($D, $E.entryName))` shape; here the write target is the
// contained, checked `dest`.
const UPLOAD_DIR = "/var/data/uploads";
const EXTRACT_DIR = "/var/data/extracted";
const ARCHIVE_ID = /^[a-z0-9-]{1,64}$/;

export function extractUploadedArchive(id) {
  if (!ARCHIVE_ID.test(id)) throw new Error("invalid archive id");
  const zip = new AdmZip(path.join(UPLOAD_DIR, `${id}.zip`));
  const root = path.join(EXTRACT_DIR, id) + path.sep;
  for (const entry of zip.getEntries()) {
    if (entry.isDirectory) continue;
    const dest = path.resolve(root, entry.entryName);
    if (!dest.startsWith(root)) throw new Error(`zip-slip entry rejected: ${entry.entryName}`);
    fs.writeFileSync(dest, entry.getData());
  }
}
