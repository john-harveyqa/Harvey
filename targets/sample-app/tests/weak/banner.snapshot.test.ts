import { describe, expect, it } from "vitest";
import { renderBanner, renderFooter } from "../../lib/banner";

describe("banner", () => {
  it("renders the banner", () => {
    expect(renderBanner("acme")).toMatchInlineSnapshot(`"<header class="banner">acme</header>"`);
  });

  it("renders the footer", () => {
    expect(renderFooter()).toMatchInlineSnapshot(`"<footer>Tideboard</footer>"`);
  });
});
