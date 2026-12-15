import { afterEach, describe, expect, it, vi } from "vitest";

const hooks = vi.hoisted(() => ({ query: { q: "" } as { q: string }, node: { innerHTML: "" } }));

vi.mock("react", async (importOriginal) => ({
  ...(await importOriginal<typeof import("react")>()),
  useEffect: (effect: () => void) => effect(),
  useRef: () => ({ current: hooks.node }),
}));
vi.mock("next/router", () => ({ useRouter: () => ({ query: hooks.query }) }));

import Embed from "../components/Embed";
import Widget from "../components/Widget";
import Widgets from "../pages/widgets";

afterEach(() => {
  vi.unstubAllGlobals();
  hooks.node.innerHTML = "";
});

describe("the page that mounts the two client components", () => {
  it("renders both of them, so the browser reaches their sinks", () => {
    const children = (Widgets() as { props: { children: { type: unknown }[] } }).props.children.map((child) => child.type);
    expect(children).toEqual([Widget, Embed]);
  });

  it("writes the q query parameter to innerHTML unescaped", () => {
    hooks.query.q = '<img src=x onerror="alert(1)">';
    Widget();
    expect(hooks.node.innerHTML).toBe('<img src=x onerror="alert(1)">');
  });

  it("writes the URL fragment to document.write unescaped", () => {
    const write = vi.fn();
    vi.stubGlobal("document", { write });
    vi.stubGlobal("location", { hash: "#<script>alert(1)</script>" });
    Embed();
    expect(write).toHaveBeenCalledWith("#<script>alert(1)</script>");
  });
});
