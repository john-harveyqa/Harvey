import { admin } from "../../lib/supabase/admin";

// Reads searchParams, so the route renders dynamically on every request without anyone declaring it.
export default async function SearchPage({ searchParams }: { searchParams: { q?: string } }) {
  const { data: results } = await admin
    .from("tasks")
    .select("id, title")
    .ilike("title", `%${searchParams.q ?? ""}%`);

  return (
    <ul>
      {results?.map((r) => (
        <li key={r.id as string}>{r.title as string}</li>
      ))}
    </ul>
  );
}
