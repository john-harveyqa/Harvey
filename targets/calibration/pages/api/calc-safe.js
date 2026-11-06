// TRUE NEGATIVE (N-EVAL-ALLOWLIST-TWIN, GitLab #1090): the benign twin of pages/api/calc.js for
// harvey-code-injection-eval. The request value still reaches eval(), but only after an exact
// allowlist membership test with an early return — the (a2) validator-guard sanitizer the rule
// declares (`if (!$ARR.includes($X)) return ...;`). A value outside the fixed list never reaches
// the sink, so this is the rule's own boundary, not a rule-free file.
const FORMULAS = ["1 + 1", "2 * 3", "10 / 4"];

export default function handler(req, res) {
  const { expr } = req.body;
  if (!FORMULAS.includes(expr)) return res.status(400).json({ error: "unknown formula" });

  const result = eval(expr);

  res.status(200).json({ result });
}
