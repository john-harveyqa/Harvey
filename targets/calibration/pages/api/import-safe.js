// TRUE NEGATIVE (N-JSON-PARSE-TWIN, GitLab #1090): the benign twin of pages/api/import.js for
// harvey-unsafe-deserialization. The same request payload is parsed, but with JSON.parse — data
// only, no function bodies can execute — instead of node-serialize's unserialize(), the sink the
// rule names. The rule's message asks for exactly this substitution.
export default function handler(req, res) {
  const obj = JSON.parse(req.body.data);
  res.status(200).json({ keys: Object.keys(obj) });
}
