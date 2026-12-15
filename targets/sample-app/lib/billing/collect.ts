// Charges the card on file for an invoice.
async function chargeCard(invoiceId: string): Promise<void> {
  const response = await fetch("https://payments.example.test/v1/charges", { method: "POST", body: JSON.stringify({ invoiceId }) });
  if (!response.ok) throw new Error(`charge failed: ${response.status}`);
}

export async function collectPayment(invoiceId: string): Promise<void> {
  try {
    await chargeCard(invoiceId);
  } catch (error) {
    console.error(error);
  }
}
