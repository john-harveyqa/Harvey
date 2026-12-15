import { admin } from "../../../lib/supabase/admin";

// PLANTED BUG (sole authorization layer): member directory. The only thing standing between a visitor and this read is middleware.ts.
export default async function MemberLookup() {
  const { data } = await admin.from("profiles").select("id, email, role").limit(100);
  return (
    <ul>
      {(data ?? []).map((p) => (
        <li key={p.id as string}>{p.email as string}</li>
      ))}
    </ul>
  );
}
