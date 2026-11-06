import bcrypt from "bcrypt";
import { admin } from "../../lib/supabaseAdmin";

// TRUE NEGATIVE (N-HASHED-PASSWORD-TWIN, GitLab #1090): the benign twin of pages/api/register.js
// for harvey-plaintext-password. An invited user completing registration: the invite session is
// established first (admin.auth.getUser on the bearer token), then the request-supplied password
// is bcrypt-hashed before it is written to the `password` column. The rule matches only the bare
// `password: req.body.$K` property on an insert/update; a hash call in between is the shape its
// message asks for.
export default async function handler(req, res) {
  const token = req.headers.authorization?.replace("Bearer ", "") ?? "";
  const { data: auth } = await admin.auth.getUser(token);
  if (!auth?.user) return res.status(401).json({ error: "unauthorized" });
  const passwordHash = await bcrypt.hash(req.body.pw, 12);
  const { error } = await admin.from("users").update({ password: passwordHash }).eq("id", auth.user.id);
  res.status(error ? 500 : 200).json({ ok: !error });
}
