import { redirect } from "next/navigation";

// BENIGN (N-FORMDATA-HELPER-PARAM, GitLab #1594): a plain helper that takes a FormData, in a module with
// no `"use server"` directive. Nothing makes it an endpoint; its callers decide where the FormData
// came from (here, a server-built draft). The #1594 arm is bound to the directive, so a FormData
// parameter alone must not become a source.
export function resumeDraft(formData: FormData) {
  const step = formData.get("step") as string;
  redirect(step);
}

export function openDraft() {
  const draft = new FormData();
  draft.append("step", "/onboarding/profile");
  resumeDraft(draft);
}
