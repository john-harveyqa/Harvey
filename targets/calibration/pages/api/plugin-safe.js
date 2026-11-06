// TRUE NEGATIVE (N-STATIC-REQUIRE-MAP-TWIN, GitLab #1090): the benign twin of pages/api/plugin.js
// for harvey-dynamic-require. The request still chooses which plugin loads, but only by selecting
// a branch whose require() argument is a string literal — request input never forms a module path.
// The rule is a taint flow into `require($X)`; every $X here is a literal.
export default function handler(req, res) {
  let mod;
  switch (req.query.module) {
    case "csv":
      mod = require("./plugins/csv");
      break;
    case "json":
      mod = require("./plugins/json");
      break;
    default:
      return res.status(404).json({ error: "unknown plugin" });
  }
  res.json({ loaded: typeof mod });
}
