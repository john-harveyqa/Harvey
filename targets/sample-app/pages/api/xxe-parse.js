import { DOMParser } from "@xmldom/xmldom";

// PLANTED BUG: the request body is parsed as XML through a server-side DOMParser, an
// XXE-capable parser fed untrusted input (the parse call, not an unsafe option). Review tier.
// The parser is pure JavaScript, so the route loads under `npm ci --ignore-scripts`.
export default function handler(req, res) {
  const doc = new DOMParser().parseFromString(req.body.xml, "text/xml");
  res.status(200).json({ root: doc.documentElement ? doc.documentElement.nodeName : null });
}
