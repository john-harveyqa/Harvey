// TRUE NEGATIVE (N-MERGE-PICKED-FIELDS-TWIN, GitLab #1090): the benign twin of lib/merge.js for
// harvey-prototype-pollution. The same config object and the same request body, but the handler
// copies two named, validated fields into a fresh object instead of recursively merging the body.
// No deep-merge sink (merge/mergeWith/defaultsDeep) is called on request data, so a `__proto__`
// key in the body is just an ignored property.
const THEMES = ["light", "dark"];

export default function handler(req, res) {
  const config = { theme: "light", limits: { rows: 100 } };
  const theme = THEMES.includes(req.body.theme) ? req.body.theme : config.theme;
  const rows = Number.isInteger(req.body.rows) && req.body.rows > 0 && req.body.rows <= 1000 ? req.body.rows : config.limits.rows;
  const merged = { theme, limits: { rows } };
  res.status(200).json(merged);
}
