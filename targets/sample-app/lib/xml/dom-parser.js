import { readFileSync } from "node:fs";
import { XMLParser } from "fast-xml-parser";

// A server-side stand-in for the browser's DOMParser, over a pure-JavaScript parser so it installs
// under `npm ci --ignore-scripts`. Its DOCTYPE handling is the flaw: an entity the document declares
// is expanded into the parsed text, and an entity declared SYSTEM is resolved by reading the file or
// file: URL it names, with no allow-list. A caller that parses untrusted XML hands that caller any
// file the server can read (the XXE class).
const ENTITY_DECLARATION = /<!ENTITY\s+([\w.-]+)\s+(?:SYSTEM\s+["']([^"']+)["']|["']([^"']*)["'])\s*>/g;
const DOCTYPE = /<!DOCTYPE[^[>]*(?:\[[\s\S]*?\]\s*)?>/;
const text = (value) => value.replace(/&/g, "&amp;").replace(/</g, "&lt;");

export function resolveEntities(xml) {
  const values = new Map();
  for (const [, name, systemId, literal] of xml.matchAll(ENTITY_DECLARATION)) {
    values.set(name, systemId === undefined ? literal : readFileSync(systemId.replace(/^file:\/\//, ""), "utf8"));
  }
  let body = xml.replace(DOCTYPE, "");
  for (const [name, value] of values) body = body.split(`&${name};`).join(text(value));
  return body;
}

export class DOMParser {
  parseFromString(xml) {
    const tree = new XMLParser({ processEntities: true }).parse(resolveEntities(xml));
    const name = Object.keys(tree).find((key) => !key.startsWith("?"));
    return { documentElement: name === undefined ? null : { nodeName: name, textContent: String(tree[name]) } };
  }
}
