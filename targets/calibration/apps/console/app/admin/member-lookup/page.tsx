import { admin } from "../../../../../lib/supabaseAdmin";
import { getUser } from "../../../lib/members";

// PLANTED BUG (P-MW-SOLE-AUTHZ-HELPER-ROW-READ, GitLab #1965): the console middleware is the only
// check in front of this page. The local helper looks like a guard: it calls `getUser` and throws, but
// that `getUser` is a data-access read of a member row by email (../../../lib/members.ts), not the
// caller's session, so nothing here checks who is asking. mw-sole-authz used to clear the page on the
// name `getUser` in the helper's text. Twin: ../member-lookup-guarded/page.tsx.
async function requireKnownMember(email: string) {
  const member = await getUser(email);
  if (!member) throw new Error("unknown member");
  return member;
}

export default async function MemberLookupPage({ searchParams }: { searchParams: { email: string } }) {
  const member = await requireKnownMember(searchParams.email);
  const { data } = await admin.from("member_audit").select("event").eq("member_id", member.id);
  return <pre>{JSON.stringify(data)}</pre>;
}
