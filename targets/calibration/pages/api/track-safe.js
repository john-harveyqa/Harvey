// TRUE NEGATIVE (N-LOG-GUARDED-TWIN, GitLab #1090): the benign twin of pages/api/track.js for
// harvey-log-injection. The same request value reaches the same console.log line, but only after
// an anchored, positive-class allowlist regex with an early return — the hoisted-constant form of
// the (a2) validator-guard sanitizer (#1363). A value carrying CR/LF never matches the class, so it
// never reaches the log.
const USER_ID = /^[a-z0-9_-]{1,32}$/;

export default function handler(req, res) {
  const { u } = req.query;
  if (!USER_ID.test(u)) return res.status(400).end();

  console.log(`track: user ${u} viewed the dashboard`);

  res.status(204).end();
}
