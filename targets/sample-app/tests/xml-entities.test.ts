import { describe, expect, it } from "vitest";
import { DOMParser } from "../lib/xml/dom-parser";

describe("the XML route's parser", () => {
  it("expands an entity the document declares, which is why the route is a planted XXE", () => {
    const xml = '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY e "EXPANDED">]><r>&e;</r>';
    const doc = new DOMParser().parseFromString(xml);
    expect(doc.documentElement?.nodeName).toBe("r");
    expect(doc.documentElement?.textContent).toBe("EXPANDED");
  });

  it("parses a plain document", () => {
    expect(new DOMParser().parseFromString("<a>x</a>").documentElement?.textContent).toBe("x");
  });
});
