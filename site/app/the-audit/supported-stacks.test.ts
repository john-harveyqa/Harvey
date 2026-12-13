import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import { readRecursiveSafe } from "../../../src/fs-walk";
import { STACK_STATUS_LABELS, SUPPORTED_STACKS } from "../../../src/supported-stacks";
import Home from "../page";
import TheAudit from "./page";

// GitLab #2895: the stacks the site states come from src/supported-stacks.ts, which src/supported-stacks.test.ts holds
// to the scanner code. This file holds the rendered /the-audit section, the homepage summary and llms.txt to it.

afterEach(() => vi.unstubAllGlobals());

const LLMS = readFileSync(new URL("../../public/llms.txt", import.meta.url), "utf8");

/** Text as React escapes it inside an element, so a note with an apostrophe is found in the markup. */
const escaped = (text: string): string => renderToStaticMarkup(React.createElement("span", null, text)).slice(6, -7);

function render(page: () => React.ReactNode): string {
  // Vitest's TSX transform uses the classic runtime; Next supplies its own JSX runtime.
  vi.stubGlobal("React", React);
  return renderToStaticMarkup(React.createElement(page));
}

/** The llms.txt form of the registry: one heading per category, its summary, one line per row. */
function llmsStacks(): string {
  return SUPPORTED_STACKS.categories.map((category) => [
    `### ${category.title}`,
    "",
    category.summary,
    "",
    ...category.items.map((item) => `- ${item.name}: ${STACK_STATUS_LABELS[item.status]}. ${item.note}`),
  ].join("\n")).join("\n\n");
}

describe("supported stacks on the public site", () => {
  it("renders every category and row of the registry on /the-audit, with its status and note", () => {
    const html = render(TheAudit);
    expect(html).toContain('id="supported-stacks"');
    expect(html).toContain(`data-stacks-version="${SUPPORTED_STACKS.version}"`);
    for (const category of SUPPORTED_STACKS.categories) {
      expect(html).toContain(escaped(category.title));
      expect(html).toContain(escaped(category.summary));
      for (const item of category.items) {
        const row = `<tr><td>${escaped(item.name)}</td><td><span class="pill`;
        expect(html, item.name).toContain(row);
        const at = html.indexOf(row);
        const cells = html.slice(at, html.indexOf("</tr>", at));
        expect(cells, item.name).toContain(`>${escaped(STACK_STATUS_LABELS[item.status])}</span>`);
        expect(cells, item.name).toContain(`<td>${escaped(item.note)}</td>`);
      }
    }
  });

  it("states the same rows in llms.txt, under its Supported stacks heading", () => {
    const section = LLMS.slice(LLMS.indexOf("## Supported stacks"));
    expect(LLMS).toContain("## Supported stacks");
    const body = section.slice(0, section.indexOf("\n## ", 3) === -1 ? undefined : section.indexOf("\n## ", 3));
    expect(body).toContain(llmsStacks());
    expect([...body.matchAll(/^### (.+)$/gm)].map((match) => match[1])).toEqual(SUPPORTED_STACKS.categories.map((category) => category.title));
    for (const label of Object.values(STACK_STATUS_LABELS)) expect(body).toContain(label);
  });

  it("summarises the stacks on the homepage and links to the full table", () => {
    const html = render(Home);
    expect(html).toContain('href="/the-audit#supported-stacks"');
    for (const id of ["languages", "data-layers", "boundary-frameworks"]) {
      const category = SUPPORTED_STACKS.categories.find((entry) => entry.id === id)!;
      for (const item of category.items.filter((entry) => entry.status !== "named-not-assessed")) expect(html, item.name).toContain(escaped(item.name));
    }
  });

  it("makes no any-codebase claim and promises one turnaround, on every page and in llms.txt", () => {
    const app = fileURLToPath(new URL("..", import.meta.url));
    const sources = readRecursiveSafe(app).filter((path) => /\.tsx?$/.test(path) && !/\.test\.ts$/.test(path));
    expect(sources).toContain("page.tsx");
    const texts = [...sources.map((path) => ({ path, text: readFileSync(`${app}/${path}`, "utf8") })), { path: "llms.txt", text: LLMS }];
    expect(texts.filter(({ text }) => /any codebase|same[- ]day/i.test(text)).map(({ path }) => path)).toEqual([]);
    expect(texts.filter(({ text }) => /within one business day/i.test(text)).length).toBeGreaterThan(1);
  });
});
