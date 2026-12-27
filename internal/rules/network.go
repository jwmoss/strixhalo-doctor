package rules

import (
	"fmt"
	"strings"

	"github.com/jwmoss/strixhalo-doctor/internal/model"
)

func evalNetworkNICLink(report *model.ScanReport) []model.Finding {
	findings := []model.Finding{}
	for _, item := range sliceOf(report.Network["interfaces"]) {
		iface := mapOf(item)
		if stringVal(iface["operstate"]) != "up" {
			continue
		}
		speed, ok := numFromMap(iface, "speed_mbps")
		if !ok || speed <= 0 || speed >= 1000 {
			continue
		}
		name := stringVal(iface["name"])
		if name == "" {
			name = "?"
		}
		driver := stringVal(iface["driver"])
		sourceNote := "A NIC in state 'up' negotiating below 1 Gb/s usually indicates a cabling or autonegotiation fault."
		if containsAny(driver, []string{"r8127", "r8125", "r8169"}) {
			sourceNote = "For Realtek drivers (r8127, r8125, r8169), verify the controller model and supported link modes before diagnosing an autonegotiation defect. The driver name alone does not establish the rated link speed."
		}
		findings = append(findings, model.Finding{
			RuleID:     "network.nic_link_below_1g",
			Title:      "NIC negotiated below 1 Gb/s",
			Severity:   "warning",
			Confidence: "medium",
			Evidence: []string{
				fmt.Sprintf("%s: link %d Mb/s (operstate=up, driver=%s)", name, int(speed), driverOrUnknown(driver)),
			},
			Explanation: "This interface is up but negotiated a link speed below 1 Gb/s. Model pulls, container image pulls, and network-bound serving traffic will be throttled.",
			RecommendedActions: []string{
				"Check the cable and switch port; reseat or replace the cable.",
				"Inspect ethtool <iface> for supported and advertised link modes; confirm the NIC and switch support the desired speed before changing settings.",
			},
			SourceNote: sourceNote,
		})
	}
	return findings
}

func driverOrUnknown(driver string) string {
	if strings.TrimSpace(driver) == "" {
		return "unknown"
	}
	return driver
}
