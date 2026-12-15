import { describe, expect, it } from "vitest";
import { db } from "../lib/mongo";
import nosqlRoute from "../pages/api/nosql-find";

async function call(req: Record<string, unknown>) {
  let body: unknown;
  await nosqlRoute(req, { status: () => ({ json: (value: unknown) => { body = value; } }) });
  return body;
}
const get = (query: Record<string, unknown>) => call({ method: "GET", query });
const post = (body: unknown) => call({ method: "POST", query: {}, body });

describe("the NoSQL route", () => {
  it("returns the document a GET's $regex names, which an exact name would not", async () => {
    expect(await get({ name: "^admin$" })).toMatchObject({ role: "admin", apiKey: "admin-key-9" });
    expect(await get({ name: "^zz" })).toBeNull();
  });

  it("lets a POST body's operator object reach the store, and return a row an exact name would not", async () => {
    expect(await post({ name: "nobody" })).toBeNull();
    expect(await post({ name: { $ne: "alice" } })).toMatchObject({ role: "admin", apiKey: "admin-key-9" });
    expect(await post({ name: { $in: ["nobody", "admin"] } })).toMatchObject({ name: "admin" });
  });

  it("does not inject an operator from a GET's bracket syntax, which a Next pages route leaves as a flat key", async () => {
    expect(await get({ "name[$ne]": "alice" })).toBeNull();
  });
});

describe("the in-memory document store", () => {
  it("evaluates the filter it is given, so a name that matches no document finds none", async () => {
    expect(await db.collection("users").findOne({ name: "nobody" })).toBeNull();
    expect(await db.collection("users").findOne({ name: "alice" })).toMatchObject({ role: "member" });
    expect(await db.collection("users").findOne({ role: { $ne: "member" } })).toMatchObject({ name: "admin" });
  });
});
