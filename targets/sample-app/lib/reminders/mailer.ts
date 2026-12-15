export async function sendReminder(recipient: string): Promise<void> {
  await fetch(`${process.env.MAIL_API_URL ?? "http://127.0.0.1:9"}/send`, { method: "POST", body: JSON.stringify({ to: recipient }) }).catch(() => undefined);
}
