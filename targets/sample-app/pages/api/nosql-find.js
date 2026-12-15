import { db } from "../../lib/mongo";

// PLANTED BUG: the request-controlled name is placed directly under a Mongo $regex operator: NoSQL
// injection (an attacker supplies a match-anything or prefix-probing regex and reads a user document
// they should not). harvey-nosql-injection taint (req -> $regex).
export default async function handler(req, res) {
  const data = req.query.name;
  const user = await db.collection("users").findOne({ name: { $regex: data } });
  res.status(200).json(user);
}
