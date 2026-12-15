import { DOMParser } from "../../lib/xml/dom-parser";

// PLANTED BUG: the request body is parsed as XML through a server-side DOMParser whose entity
// resolution is on (lib/xml/dom-parser.js), so a DOCTYPE entity in the body is expanded into the
// parsed text. XXE-capable parser fed untrusted input (the parse call, not an unsafe option).
// The parser is pure JavaScript, so the route loads under `npm ci --ignore-scripts`.
export default function handler(req, res) {
  const doc = new DOMParser().parseFromString(req.body.xml, "text/xml");
  res.status(200).json({ root: doc.documentElement ? doc.documentElement.nodeName : null, text: doc.documentElement ? doc.documentElement.textContent : null });
}
