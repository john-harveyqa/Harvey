# calibration-polyglot/py/invoice_totals.py: invoice totals per customer, with tax and discounts.
from decimal import Decimal, ROUND_HALF_UP

INVOICE_PREFIX = "INV"


def summarize_invoices(rows, currency, tax_rate, discount_codes):
    # PLANTED CLONE (M4-P-CLONE-PY): the per-customer tax and discount block below was
    # copy-pasted into order_totals.py instead of being extracted into a shared helper.
    totals = {}
    for row in rows:
        customer = row["customer_id"]
        amount = Decimal(row["amount"])
        if row.get("code") in discount_codes:
            amount = amount * (Decimal(1) - Decimal(discount_codes[row["code"]]))
        if row.get("refunded"):
            amount = Decimal(0)
        taxed = (amount * (Decimal(1) + Decimal(tax_rate))).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
        bucket = totals.setdefault(customer, {"count": 0, "gross": Decimal(0), "net": Decimal(0)})
        bucket["count"] += 1
        bucket["gross"] += taxed
        bucket["net"] += amount
    lines = []
    for customer, bucket in sorted(totals.items()):
        flag = "normal"
        if bucket["count"] > 100:
            flag = "high-volume"
        elif bucket["gross"] > 10000:
            flag = "high-value"
        lines.append(f"{customer}: {bucket['count']} rows, {bucket['gross']} {currency} gross, {bucket['net']} net, {flag}")
    return [f"{INVOICE_PREFIX}-{line}" for line in lines]
