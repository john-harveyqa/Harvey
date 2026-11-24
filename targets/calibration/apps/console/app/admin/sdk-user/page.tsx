import { admin } from "../../../../../lib/supabaseAdmin";
import { getUser } from "react-supabase-helpers";

// PLANTED DISCLOSURE (P-MW-SOLE-AUTHZ-SDK-NAME-DISCLOSED, GitLab #1968): `getUser` here comes from a
// registry package that is not an auth library: it looks a user up by the id the caller sends, it does
// not check the caller. mw-sole-authz used to credit any session-like call on a declared registry
// package as a session read and cleared the page silently; it now clears it only on the name and names
// the page in M1-MWSOLE-SCOPE-00. Twin: ../token-check/page.tsx.
export default async function SdkUserPage({ searchParams }: { searchParams: { id: string } }) {
  const user = await getUser(searchParams.id);
  if (!user) throw new Error("not found");
  const { data } = await admin.from("admin_metrics").select("metric");
  return <pre>{JSON.stringify(data)}</pre>;
}
