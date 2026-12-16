// PLANTED BUG: require() with a request-tainted argument loads and executes an attacker-chosen module path (harvey-dynamic-require, taint req -> require). It is Node's own require: the bundler turns a require of a runtime value into a lookup that finds no module.
export default function handler(req, res) {
  const require = process.getBuiltinModule("module").createRequire(`${process.cwd()}/`);
  const mod = require(req.query.module);
  res.json({ loaded: typeof mod });
}
