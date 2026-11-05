// PLANTED BUG (P-SERVER-ACTION-FN-DIRECTIVE, GitLab #1594): an inline Server Action, marked by its own
// function-level `"use server"` directive inside a Server Component. The form's `webhookUrl` field is
// fetched server-side with no host allowlist.
export default function WebhookSettings() {
  async function testWebhook(formData: FormData) {
    "use server";
    const webhookUrl = formData.get("webhookUrl") as string;
    await fetch(webhookUrl, { method: "POST", body: "{}" });
  }
  return (
    <form action={testWebhook}>
      <input name="webhookUrl" />
    </form>
  );
}
