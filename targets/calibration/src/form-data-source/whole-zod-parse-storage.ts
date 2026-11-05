import { createClient } from "@supabase/supabase-js";
import { z } from "zod";

const supabase = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!);
const moveSchema = z.object({ fromPath: z.string(), toPath: z.string() });

// PLANTED BUG (P-FORMDATA-WHOLE-ZOD-PARSE, GitLab #1589): zod over the flattened request FormData,
// `schema.parse(Object.fromEntries(formData))`, and the parsed field names the storage object to move.
// The source is the Object.fromEntries call; taint follows it through the schema call.
export async function POST(req: Request) {
  const body = await req.formData();
  const { fromPath, toPath } = moveSchema.parse(Object.fromEntries(body));
  await supabase.storage.from("private").move(fromPath, toPath);
  return new Response(null, { status: 204 });
}
