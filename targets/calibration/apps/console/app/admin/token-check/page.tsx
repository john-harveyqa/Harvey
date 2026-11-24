import "server-only";
import { admin } from "../../../../../lib/supabaseAdmin";
import jwt from "jsonwebtoken";
import { cookies } from "next/headers";

// TRUE NEGATIVE (N-MW-SOLE-AUTHZ-KNOWN-VERIFIER, GitLab #1968): the benign twin of
// ../sdk-user/page.tsx. jsonwebtoken's `verify` is a known verifier of a known package: it throws for a
// token that fails, so the page re-checks its caller and is cleared with no name-only disclosure.
export default async function TokenCheckPage() {
  const token = cookies().get("console_session")?.value ?? "";
  jwt.verify(token, process.env.JWT_SECRET!, { algorithms: ["HS256"] });
  const { data } = await admin.from("admin_metrics").select("metric");
  return <pre>{JSON.stringify(data)}</pre>;
}
