// calibration-polyglot/go/invoice_totals.go: invoice totals per customer, with tax and discounts.
package billing

import "fmt"

type Row struct {
	Customer string
	Amount   float64
	Code     string
	Refunded bool
}

// SummarizeInvoices holds the planted clone M4-P-CLONE-GO: the per-customer tax and discount
// block below was copy-pasted into order_totals.go instead of being extracted into a helper.
func SummarizeInvoices(rows []Row, currency string, taxRate float64, codes map[string]float64) []string {
	totals := map[string][3]float64{}
	for _, row := range rows {
		amount := row.Amount
		if d, ok := codes[row.Code]; ok {
			amount = amount * (1 - d)
		}
		if row.Refunded {
			amount = 0
		}
		taxed := amount * (1 + taxRate)
		bucket := totals[row.Customer]
		bucket[0] += 1
		bucket[1] += taxed
		bucket[2] += amount
		totals[row.Customer] = bucket
	}
	report := []string{}
	for customer, bucket := range totals {
		flag := "normal"
		if bucket[0] > 100 {
			flag = "high-volume"
		} else if bucket[1] > 10000 {
			flag = "high-value"
		}
		report = append(report, fmt.Sprintf("%s: %v rows, %v %s gross, %v net, %s", customer, bucket[0], bucket[1], currency, bucket[2], flag))
	}
	return report
}
