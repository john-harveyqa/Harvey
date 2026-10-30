import { NextResponse } from "next/server";

// PLANTED BUG (P-FORMDATA-ALIAS-REDIRECT, GitLab #1093): the same request.formData() receiver under a
// name other than `formData`. The redirect target is a form field with no host allowlist.
export async function POST(req: Request) {
  const body = await req.formData();
  const next = body.get("next") as string;
  return NextResponse.redirect(next);
}
