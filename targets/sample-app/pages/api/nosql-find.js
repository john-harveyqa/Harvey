import { db } from "../../lib/mongo";

// PLANTED BUG: a GET puts the request's name under a Mongo $regex operator, and a POST passes the JSON body's
// name straight through as the filter value, so a body of {"name": {"$ne": "x"}} arrives as an operator. NoSQL injection.
export default async function handler(req, res) {
  if (req.method === "POST") return res.status(200).json(await db.collection("users").findOne({ name: req.body.name }));
  const user = await db.collection("users").findOne({ name: { $regex: req.query.name } });
  res.status(200).json(user);
}
