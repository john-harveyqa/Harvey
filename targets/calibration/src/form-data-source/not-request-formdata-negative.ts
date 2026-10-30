import { NextResponse } from "next/server";

declare function loadSavedForm(id: string): Promise<FormData>;

// BENIGN (N-FORMDATA-NOT-REQUEST, GitLab #1093): a handler that HAS a request, and a value named
// `formData`, but the FormData came from the server's own store rather than request.formData(). The
// arm must follow where the receiver came from, not what it is called.
export async function POST(request: Request) {
  void request.method;
  const formData = await loadSavedForm("nightly-export");
  const next = formData.get("next") as string;
  return NextResponse.redirect(next);
}
