import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { DOMParser } from "../lib/xml/dom-parser";
import xmlRoute from "../pages/api/xml";
import xxeParseRoute from "../pages/api/xxe-parse";

describe("the XML route's parser", () => {
  it("expands an entity the document declares", () => {
    const xml = '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY e "EXPANDED">]><r>&e;</r>';
    const doc = new DOMParser().parseFromString(xml);
    expect(doc.documentElement?.nodeName).toBe("r");
    expect(doc.documentElement?.textContent).toBe("EXPANDED");
  });

  it("resolves an entity declared SYSTEM by reading the file it names, which is why the route is a planted XXE", () => {
    const dir = mkdtempSync(join(tmpdir(), "tideboard-xxe-"));
    try {
      const secret = join(dir, "secret.txt");
      writeFileSync(secret, "FILE-BACKED-SECRET");
      const xml = `<?xml version="1.0"?><!DOCTYPE r [<!ENTITY e SYSTEM "file://${secret}">]><r>&e;</r>`;
      expect(new DOMParser().parseFromString(xml).documentElement?.textContent).toBe("FILE-BACKED-SECRET");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("parses a plain document", () => {
    expect(new DOMParser().parseFromString("<a>x</a>").documentElement?.textContent).toBe("x");
  });

  it("the /api/xml route returns the file a SYSTEM entity names, so its planted XXE is real too", async () => {
    const dir = mkdtempSync(join(tmpdir(), "tideboard-xxe-route-"));
    try {
      const secret = join(dir, "secret.txt");
      writeFileSync(secret, "ROUTE-FILE-SECRET");
      let body: unknown;
      const res = { status: () => res, json: (value: unknown) => { body = value; } };
      await xmlRoute({ body: `<?xml version="1.0"?><!DOCTYPE r [<!ENTITY e SYSTEM "file://${secret}">]><r>&e;</r>` }, res);
      expect(body).toEqual({ r: "ROUTE-FILE-SECRET" });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("the /api/xxe-parse route returns the text a SYSTEM entity's file holds", () => {
    const dir = mkdtempSync(join(tmpdir(), "tideboard-xxe-parse-"));
    try {
      const secret = join(dir, "secret.txt");
      writeFileSync(secret, "PARSE-FILE-SECRET");
      let body: unknown;
      const res = { status: () => res, json: (value: unknown) => { body = value; } };
      xxeParseRoute({ body: { xml: `<?xml version="1.0"?><!DOCTYPE r [<!ENTITY e SYSTEM "file://${secret}">]><r>&e;</r>` } }, res);
      expect(body).toEqual({ root: "r", text: "PARSE-FILE-SECRET" });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
