import { createClient } from "@supabase/supabase-js";

const supabase = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!);

// BENIGN (N-FORMDATA-OUTBOUND, GitLab #1093): a server-built FormData for an OUTBOUND multipart upload.
// Every field is the server's own, so reading one back is not request input. This is the one benign
// shape a `formData`-name test still admits, and the reason the receiver is bound to request.formData().
export async function archiveInvoice(pdf: Blob, invoiceId: string) {
  const formData = new FormData();
  formData.append("file", pdf);
  formData.append("objectKey", `invoices/${invoiceId.replace(/[^a-z0-9-]/gi, "")}.pdf`);
  await fetch(process.env.ARCHIVE_UPLOAD_URL!, { method: "POST", body: formData });
  const objectKey = formData.get("objectKey") as string;
  await supabase.storage.from("private").remove([objectKey]);
}
