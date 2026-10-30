import { createClient } from "@supabase/supabase-js";

const supabase = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!);

// PLANTED BUG (P-FORMDATA-DIRECT-PATH, GitLab #1093): the storage object key is a form field read off
// the request body's FormData, with no containment check, so a caller names any object to copy from.
// The carbon purchase-invoice shape (`formData.get("extractedStoragePath")` into `.copy(...)`).
export async function POST(request: Request) {
  const formData = await request.formData();
  const storagePath = formData.get("extractedStoragePath") as string;
  await supabase.storage.from("private").copy(storagePath, "invoices/current.pdf");
  return new Response(null, { status: 204 });
}
