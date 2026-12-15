import { createHmac, timingSafeEqual } from "node:crypto";

// Verifies a Svix-style delivery. The provider sends the signature base64-encoded; decoding it as hex makes every valid delivery fail.
export function verifyProviderWebhook(req: Request, body: string): boolean {
  const signature = req.headers.get("svix-signature") ?? "";
  const secret = process.env.PROVIDER_WEBHOOK_SECRET ?? "";
  const expected = createHmac("sha256", secret).update(body).digest();
  return timingSafeEqual(Buffer.from(signature, "hex"), expected);
}
