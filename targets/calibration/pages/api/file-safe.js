import fs from "node:fs";
import path from "node:path";

// TRUE NEGATIVE (N-PATH-CONTAINED-TWIN, GitLab #1090): the benign twin of pages/api/file.js for
// harvey-path-traversal. The same untrusted `name` is resolved under the uploads root and the
// resolved path is checked to still start with that root before the read — the
// `path.resolve(...)` + `if (!$R.startsWith($PREFIX)) return ...;` containment sanitizer the rule
// declares. A `../` name resolves outside the root and is rejected before fs sees it.
const UPLOADS = "/var/data/uploads";

export default function handler(req, res) {
  const { name } = req.query;

  const target = path.resolve(UPLOADS, name);
  if (!target.startsWith(UPLOADS + path.sep)) return res.status(400).send("invalid path");
  const body = fs.readFileSync(target, "utf8");

  res.status(200).send(body);
}
