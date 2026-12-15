import { XMLParser } from "fast-xml-parser";

// A server-side stand-in for the browser's DOMParser, over a pure-JavaScript parser so it installs
// under `npm ci --ignore-scripts`. Entity resolution is switched on, which is what makes a parse of
// untrusted XML dangerous here: an entity a DOCTYPE declares is expanded into the parsed text.
export class DOMParser {
  parseFromString(xml) {
    const tree = new XMLParser({ processEntities: true }).parse(xml);
    const name = Object.keys(tree).find((key) => !key.startsWith("?"));
    return { documentElement: name === undefined ? null : { nodeName: name, textContent: String(tree[name]) } };
  }
}
