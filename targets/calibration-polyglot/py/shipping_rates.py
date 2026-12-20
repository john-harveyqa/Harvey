# calibration-polyglot/py/shipping_rates.py: an independently written aggregation of a similar size (M4-N-PY-DISTINCT).
from collections import defaultdict

ZONE_SURCHARGE = {"domestic": 0, "continental": 7, "overseas": 19}


def shipping_quote(parcels, zone, express=False):
    weight_by_carrier = defaultdict(float)
    for parcel in parcels:
        weight_by_carrier[parcel.carrier] += max(parcel.weight_kg, 0.5)
    quotes = []
    for carrier, weight in weight_by_carrier.items():
        base = 4.5 + weight * 1.2
        if express:
            base *= 1.8
        surcharge = ZONE_SURCHARGE.get(zone, 25)
        quotes.append((carrier, round(base + surcharge, 2)))
    quotes.sort(key=lambda quote: quote[1])
    if not quotes:
        raise ValueError("no parcel to quote")
    cheapest, price = quotes[0]
    return {"carrier": cheapest, "price": price, "alternatives": quotes[1:]}
