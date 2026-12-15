import { parseStringPromise } from "xml2js";
import { resolveEntities } from "../../lib/xml/dom-parser";

// PLANTED BUG: noent: true, and the body's DOCTYPE entities, SYSTEM ones included, are resolved from the server's disk before parsing: XXE (local file read).
export default async function handler(req, res) {
  const doc = await parseStringPromise(resolveEntities(req.body), { explicitArray: false, noent: true });
  res.status(200).json(doc);
}
