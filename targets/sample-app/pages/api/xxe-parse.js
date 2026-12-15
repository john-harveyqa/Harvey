import { DOMParser } from "../../lib/xml/dom-parser";

// PLANTED BUG: the request body is parsed as XML through a server-side DOMParser (lib/xml/dom-parser.js)
// that resolves the entities a DOCTYPE declares, including SYSTEM ones, which it reads from the
// server's disk. The parse call below is the sink: an attacker's DOCTYPE names the file to return.
// The parser is pure JavaScript, so the route loads under `npm ci --ignore-scripts`.
export default function handler(req, res) {
  const doc = new DOMParser().parseFromString(req.body.xml, "text/xml");
  res.status(200).json({ root: doc.documentElement ? doc.documentElement.nodeName : null, text: doc.documentElement ? doc.documentElement.textContent : null });
}
