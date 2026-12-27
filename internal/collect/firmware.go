package collect

import (
	"path/filepath"
	"strings"
	"time"

	"github.com/jwmoss/strixhalo-doctor/internal/model"
	"github.com/jwmoss/strixhalo-doctor/internal/shell"
)

func CollectFirmware(useSudo bool) (map[string]any, model.CollectorStatus) {
	status := model.CollectorStatus{Name: "firmware", OK: true, Errors: []string{}, Optional: true}
	out := map[string]any{}

	dmiFiles := map[string]string{
		"bios_vendor": "bios_vendor", "bios_version": "bios_version", "bios_date": "bios_date",
		"board_vendor": "board_vendor", "board_name": "board_name", "board_version": "board_version",
		"product_name": "product_name", "product_version": "product_version",
		"sys_vendor": "sys_vendor", "product_family": "product_family", "product_sku": "product_sku",
		"product_serial": "product_serial", "board_serial": "board_serial", "product_uuid": "product_uuid",
	}
	dmi := map[string]string{}
	for key, file := range dmiFiles {
		if text, ok := shell.ReadText(filepath.Join("/sys/class/dmi/id", file)); ok {
			v := strings.TrimSpace(text)
			if v != "" {
				dmi[key] = v
			}
		}
	}
	if len(dmi) > 0 {
		out["dmi"] = dmi
	}

	if useSudo && shell.Which("sudo") && shell.Which("dmidecode") {
		res := shell.Run([]string{"sudo", "-n", "dmidecode", "-t", "system", "-t", "bios", "-t", "baseboard"}, 10*time.Second)
		if res.OK {
			out["dmidecode"] = res.Stdout
		} else {
			status.Errors = append(status.Errors, "dmidecode: "+res.Error)
		}
	}
	if shell.Which("fwupdmgr") {
		res := shell.Run([]string{"fwupdmgr", "get-devices"}, 15*time.Second)
		if res.OK {
			out["fwupdmgr"] = res.Stdout
		} else {
			status.Errors = append(status.Errors, "fwupdmgr: "+res.Error)
		}
	}
	if shell.Which("mokutil") {
		res := shell.Run([]string{"mokutil", "--sb-state"}, 5*time.Second)
		if res.OK {
			out["secure_boot"] = strings.TrimSpace(res.Stdout)
		} else {
			status.Errors = append(status.Errors, "mokutil --sb-state: "+res.Error)
		}
	}
	status.OK = len(out) > 0
	return out, status
}
