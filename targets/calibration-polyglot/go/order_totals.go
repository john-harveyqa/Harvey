// calibration-polyglot/go/order_totals.go: order totals per customer, for the fulfilment dashboard.
package billing

import "fmt"

const dashboardLimit = 50

// SummarizeOrders is the planted copy of M4-P-CLONE-GO (see invoice_totals.go).
func SummarizeOrders(rows []Row, currency string, taxRate float64, codes map[string]float64) []string {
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
	if len(report) > dashboardLimit {
		report = report[:dashboardLimit]
	}
	return report
}
