import { describe, expect, it } from "vitest";
import { db } from "../lib/mongo";
import nosqlRoute from "../pages/api/nosql-find";

async function call(name: unknown) {
  let body: unknown;
  await nosqlRoute({ query: { name } }, { status: () => ({ json: (value: unknown) => { body = value; } }) });
  return body;
}

describe("the NoSQL route's document store", () => {
  it("evaluates its filter, so a name that matches no document finds none", async () => {
    expect(await db.collection("users").findOne({ name: "nobody" })).toBeNull();
    expect(await db.collection("users").findOne({ name: "alice" })).toMatchObject({ role: "member" });
  });

  it("returns the document a $regex built from the query names, which an exact name would not", async () => {
    expect(await call("^admin$")).toMatchObject({ role: "admin", apiKey: "admin-key-9" });
    expect(await call("^zz")).toBeNull();
  });

  it("evaluates an operator object an attacker supplies in place of a value", async () => {
    expect(await db.collection("users").findOne({ role: { $ne: "member" } })).toMatchObject({ name: "admin" });
    expect(await db.collection("users").findOne({ name: { $in: ["nobody", "admin"] } })).toMatchObject({ role: "admin" });
  });
});
