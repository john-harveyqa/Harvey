// PLANTED BUG: require() with a request-tainted argument loads and executes an
// attacker-chosen module path. harvey-dynamic-require (taint req -> require).
export default function handler(req, res) {
  const mod = require(req.query.module);
  res.json({ loaded: typeof mod });
}
// Node's own require, built here and not the bundler's: webpack turns a require of a runtime value into a lookup that
// finds no module, so only this one loads whatever path the request names.
import { createRequire } from "module";
const require = createRequire(`${process.cwd()}/`);
