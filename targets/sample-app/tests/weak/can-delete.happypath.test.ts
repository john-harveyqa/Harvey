import { describe, expect, it } from "vitest";
import { canDelete } from "../../lib/auth/can-delete";

describe("canDelete", () => {
  it("allows an admin to delete a document", () => {
    expect(canDelete("admin", "doc-1")).toBe(true);
  });

  it("allows an admin to delete an image", () => {
    expect(canDelete("admin", "img-1")).toBe(true);
  });
});
