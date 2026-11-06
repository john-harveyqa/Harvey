import type { NextApiRequest, NextApiResponse } from "next";

// TRUE NEGATIVE (N-NO-STORE-TWIN, GitLab #1090): the benign twin of
// src/owasp-node/sensitive-response-cached.ts for harvey-sensitive-response-cached. The same
// per-user handler reading the same identifying header, but the response is marked
// `private, no-store`, so no shared proxy or CDN may keep it. The rule's metavariable-regex on the
// Cache-Control value requires `public` or a nonzero max-age/s-maxage.
export default function handler(req: NextApiRequest, res: NextApiResponse) {
  const userId = req.headers["x-user-id"];
  res.setHeader("Cache-Control", "private, no-store");
  res.json({ userId, plan: "pro" });
}
