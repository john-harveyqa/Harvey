import type Stripe from "stripe";

// PLANT: a retryable step calls an external API that supports idempotency keys without passing one, so a retry after an
// accepted call charges twice.
export async function chargeBooking(stripe: Stripe, bookingId: string, amountCents: number) {
  return stripe.paymentIntents.create({ amount: amountCents, currency: "usd", metadata: { bookingId } });
}

export async function notifyPartner(payload: unknown) {
  return fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}
