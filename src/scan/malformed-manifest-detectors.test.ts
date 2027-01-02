import { describe, expect, it, vi } from "vitest";
import { detectPerfCodeFindings } from "../detectors/perf-code.js";
import { detectMiddlewareSoleAuthzFindings } from "./mw-sole-authz.js";

vi.mock("../detectors/common.js", async (original) => (await import("../cli/shared-tree-test-support.js")).onSharedTree(await original()));

// GitLab #1681: valid JSON that is not an object (`null`) used to pass the detectors' try/catch
// around JSON.parse and then be dereferenced outside it, aborting the scan.
const MIDDLEWARE = `import { NextResponse } from "next/server";
export function middleware(req: Request) { return NextResponse.next(); }
export const config = { matcher: ["/admin/:path*"] };
`;
const PAGE = "export default function Page() { return null; }\n";
const COMPONENT = `import { useState } from "react";
export function C() { const [a] = useState(0); return <div>{a}</div>; }
`;

describe.each([
  "null", "[]", '{ "name": ', '{"dependencies":"s","devDependencies":[1],"scripts":3,"main":5,"exports":7}',
  // GitLab#3281, #3282: a readable object whose entries are not strings.
  '{"scripts":{"dev":1,"seed":null},"bin":{"x":{"a":1}}}', '{"dependencies":{"next":12}}', '{"dependencies":{"react":{"toString":1}}}',
])("detectors over a manifest holding %s", (manifest) => {
  const files = [
    { path: "package.json", text: manifest },
    { path: "apps/web/package.json", text: manifest },
    { path: "middleware.ts", text: MIDDLEWARE },
    { path: "app/admin/page.tsx", text: PAGE },
    { path: "components/C.tsx", text: COMPONENT },
  ];

  it("runs the middleware sole-authorization analysis", () => {
    expect(() => detectMiddlewareSoleAuthzFindings(files)).not.toThrow();
  });

  it("runs the performance detectors", () => {
    expect(() => detectPerfCodeFindings(files)).not.toThrow();
  });
});
