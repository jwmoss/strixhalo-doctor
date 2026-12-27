package privacy

import (
	"net"
	"os"
	"os/user"
	"regexp"
	"strings"

	"github.com/jwmoss/strixhalo-doctor/internal/model"
)

type Identifiers struct {
	User       string
	SudoUser   string
	Host       string
	SourceHost string
	Home       string
}

var (
	placeholderRE  = regexp.MustCompile(`<redacted:[a-z0-9_]+>`)
	secretKeyRE    = regexp.MustCompile(`(?i)^(?:[A-Za-z0-9]+[_-])*(?:api[_-]?key|(?:secret|master)[_-]?key|(?:pg)?password|passwd|passphrase|mysql[_-]pwd|(?:client)?secret|(?:access|auth|refresh)?token|aws[_-]secret[_-]access[_-]key|authorization)$`)
	hardwareKeyRE  = regexp.MustCompile(`(?i)^(?:serial(?:[ _-]*number)?|(?:gpu[ _-]*)?uuid|product_serial|board_serial|product_uuid)$`)
	secretAssignRE = regexp.MustCompile(`(?i)((?:--?)?(?:[A-Za-z0-9]+[_-])*(?:api[_-]?key|(?:secret|master)[_-]?key|(?:pg)?password|passwd|passphrase|mysql[_-]pwd|(?:client)?secret|(?:access|auth|refresh)?token|aws[_-]secret[_-]access[_-]key|authorization)(?:\\?['"]?)[ \t]*(?::|=)[ \t]*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;'"]+)`)
	authHeaderRE   = regexp.MustCompile(`(?i)(\bauthorization\b[ \t]*[:=][ \t]*["']?)(?:Basic|Bearer|Token)[ \t]+[^\s'"\r\n,;]+`)
	authBareRE     = regexp.MustCompile(`(?i)(\bauthorization\b[ \t]*[:=][ \t]*["']?)([^\s'"\r\n,;]+)`)
	secretFlagRE   = regexp.MustCompile(`(?i)((?:--?)[A-Za-z0-9_-]*(?:api[_-]?key|password|passwd|secret|token|auth)[A-Za-z0-9_-]*[ \t]+)(--[A-Za-z0-9_-]+|"(?:\\.|[^"\\])*"|'[^']*'|[^\s'"]+)`)
	bearerRE       = regexp.MustCompile(`(?i)\b(Bearer|Token)[ \t]+([A-Za-z0-9_\-\.=+/~]{12,})`)
	userCredRE     = regexp.MustCompile(`(?i)(\s(?:-u|--user)[ \t]+)("(?:\\.|[^"\\])*"|'[^']*'|[^\s'"]+)`)
	dockerLoginRE  = regexp.MustCompile(`(?i)(docker\b[^\r\n]*\blogin\b[^\r\n]*)`)
	dockerPassRE   = regexp.MustCompile(`((?:^|\s)-p[ \t]+)("(?:\\.|[^"\\])*"|'[^']*'|[^\s'"]+)`)
	urlUserRE      = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://)[^\s/@:'"<>]*:[^\s/'"<>]*@`)
	hfTokenRE      = regexp.MustCompile(`\bhf_[A-Za-z0-9]{20,}\b`)
	ghTokenRE      = regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`)
	awsKeyRE       = regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)
	jwtRE          = regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b`)
	skTokenRE      = regexp.MustCompile(`\bsk-(?:(?:proj|svcacct|admin|ant|or)-[A-Za-z0-9_-]{20,}|[A-Za-z0-9]{20,})\b`)
	privateKeyRE   = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`)
	hardwareLineRE = regexp.MustCompile(`(?im)^([ \t|+` + "`" + `?\-\x{2500}-\x{257f}]*(?:serial(?:[ _-]*number)?|uuid|product_serial|board_serial|gpu[ _-]*uuid)[ \t]*:[ \t]*)[^\r\n]+`)
	usbSerialRE    = regexp.MustCompile(`(\busb [\d.-]+: SerialNumber: )[^\r\n]+`)
	gpuUUIDRE      = regexp.MustCompile(`(?i)\b(?:MIG-|GPU-)[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b`)
	shortUUIDRE    = regexp.MustCompile(`(?i)\b(?:GPU-)?[0-9a-f]{16}\b`)
	emailRE        = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}`)
	ipv4RE         = regexp.MustCompile(`\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b`)
	ipv6RE         = regexp.MustCompile(`\[?[0-9A-Fa-f]{0,4}:[0-9A-Fa-f:]{2,}(?:%[A-Za-z0-9_.~-]+)?\]?`)
	macRE          = regexp.MustCompile(`(?i)\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b|\b(?:en|wl)x[0-9a-f]{12}\b`)
	homeGenericRE  = regexp.MustCompile(`(?:/home|/Users)/[^/\s"'<>:;,()]+`)
	productNames   = map[string]bool{"vllm": true, "sglang": true, "ollama": true, "comfyui": true, "litellm": true, "halogen": true, "maya": true, "gufo": true}
)

func CurrentIdentifiers() Identifiers {
	ids := Identifiers{}
	ids.User = os.Getenv("USER")
	if ids.User == "" {
		ids.User = os.Getenv("LOGNAME")
	}
	if ids.User == "" {
		if u, err := user.Current(); err == nil {
			ids.User = u.Username
		}
	}
	ids.SudoUser = os.Getenv("SUDO_USER")
	if home, err := os.UserHomeDir(); err == nil {
		ids.Home = strings.TrimRight(home, "/")
	}
	if host, err := os.Hostname(); err == nil {
		ids.Host = host
	}
	return ids
}

func applyOutsidePlaceholders(text string, re *regexp.Regexp, repl func(string) string) string {
	locs := placeholderRE.FindAllStringIndex(text, -1)
	if len(locs) == 0 {
		return re.ReplaceAllStringFunc(text, repl)
	}
	var b strings.Builder
	last := 0
	for _, loc := range locs {
		b.WriteString(re.ReplaceAllStringFunc(text[last:loc[0]], repl))
		b.WriteString(text[loc[0]:loc[1]])
		last = loc[1]
	}
	b.WriteString(re.ReplaceAllStringFunc(text[last:], repl))
	return b.String()
}

func isUIDGID(s string) bool {
	parts := strings.Split(s, ":")
	if len(parts) != 2 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		for _, r := range p {
			if r < '0' || r > '9' {
				return false
			}
		}
	}
	return true
}

func redactSecrets(text string) string {
	text = applyOutsidePlaceholders(text, authHeaderRE, func(m string) string {
		sm := authHeaderRE.FindStringSubmatch(m)
		if len(sm) == 2 {
			return sm[1] + "<redacted:token>"
		}
		return m
	})
	text = applyOutsidePlaceholders(text, authBareRE, func(m string) string {
		sm := authBareRE.FindStringSubmatch(m)
		if len(sm) == 2 {
			return sm[1] + "<redacted:secret>"
		}
		return m
	})
	text = applyOutsidePlaceholders(text, secretAssignRE, func(m string) string {
		sm := secretAssignRE.FindStringSubmatch(m)
		if len(sm) != 3 {
			return m
		}
		return sm[1] + "<redacted:secret>"
	})
	text = applyOutsidePlaceholders(text, secretFlagRE, func(m string) string {
		sm := secretFlagRE.FindStringSubmatch(m)
		if len(sm) != 3 {
			return m
		}
		if strings.HasPrefix(sm[2], "--") && !strings.HasPrefix(sm[2], "--\"") && !strings.HasPrefix(sm[2], "--'") {
			return m
		}
		return sm[1] + "<redacted:secret>"
	})
	text = applyOutsidePlaceholders(text, dockerLoginRE, func(m string) string {
		return dockerPassRE.ReplaceAllStringFunc(m, func(pm string) string {
			sm := dockerPassRE.FindStringSubmatch(pm)
			if len(sm) == 3 {
				return sm[1] + "<redacted:secret>"
			}
			return pm
		})
	})
	text = applyOutsidePlaceholders(text, urlUserRE, func(m string) string {
		sm := urlUserRE.FindStringSubmatch(m)
		if len(sm) == 2 {
			return sm[1] + "<redacted:credentials>@"
		}
		return m
	})
	text = applyOutsidePlaceholders(text, userCredRE, func(m string) string {
		sm := userCredRE.FindStringSubmatch(m)
		if len(sm) != 3 {
			return m
		}
		if !strings.Contains(sm[2], ":") || isUIDGID(sm[2]) {
			return m
		}
		return sm[1] + "<redacted:secret>"
	})
	text = applyOutsidePlaceholders(text, bearerRE, func(m string) string {
		sm := bearerRE.FindStringSubmatch(m)
		if len(sm) == 3 {
			return sm[1] + " <redacted:token>"
		}
		return m
	})
	for _, item := range []struct {
		re *regexp.Regexp
		to string
	}{
		{hfTokenRE, "<redacted:hf_token>"},
		{ghTokenRE, "<redacted:github_token>"},
		{awsKeyRE, "<redacted:aws_key>"},
		{jwtRE, "<redacted:jwt>"},
		{skTokenRE, "<redacted:sk_token>"},
		{privateKeyRE, "<redacted:private_key>"},
	} {
		text = applyOutsidePlaceholders(text, item.re, func(string) string { return item.to })
	}
	return text
}

func redactHardware(text string) string {
	text = applyOutsidePlaceholders(text, hardwareLineRE, func(m string) string {
		sm := hardwareLineRE.FindStringSubmatch(m)
		if len(sm) == 2 {
			return sm[1] + "<redacted:hardware_id>"
		}
		return m
	})
	text = applyOutsidePlaceholders(text, usbSerialRE, func(m string) string {
		sm := usbSerialRE.FindStringSubmatch(m)
		if len(sm) == 2 {
			return sm[1] + "<redacted:hardware_id>"
		}
		return m
	})
	text = applyOutsidePlaceholders(text, gpuUUIDRE, func(string) string { return "<redacted:hardware_id>" })
	text = applyOutsidePlaceholders(text, shortUUIDRE, func(string) string { return "<redacted:hardware_id>" })
	return text
}

func redactEmail(text string) string {
	return applyOutsidePlaceholders(text, emailRE, func(m string) string {
		low := strings.ToLower(m)
		if strings.HasPrefix(low, "git@github.com") || strings.HasPrefix(low, "git@gitlab.com") || strings.HasPrefix(low, "git@bitbucket.org") || strings.HasPrefix(low, "git@hf.co") {
			return m
		}
		if strings.HasSuffix(low, ".service") || strings.HasSuffix(low, ".slice") || strings.HasSuffix(low, ".scope") || strings.HasSuffix(low, ".socket") || strings.HasSuffix(low, ".timer") || strings.HasSuffix(low, ".mount") {
			return m
		}
		return "<redacted:email>"
	})
}

func redactIPv4(text string) string {
	return applyOutsidePlaceholders(text, ipv4RE, func(m string) string {
		ip := net.ParseIP(m)
		if ip == nil || ip.To4() == nil {
			return m
		}
		if ip.IsUnspecified() || ip.IsMulticast() {
			return m
		}
		if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			return "<redacted:private_ip>"
		}
		return "<redacted:ip>"
	})
}

func redactIPv6(text string) string {
	return applyOutsidePlaceholders(text, ipv6RE, func(m string) string {
		candidate := m
		trimmed := strings.Trim(candidate, "[]")
		host := trimmed
		if i := strings.IndexByte(host, '%'); i >= 0 {
			host = host[:i]
		}
		if !strings.Contains(host, ":") {
			return m
		}
		ip := net.ParseIP(host)
		if ip == nil || ip.To4() != nil {
			return m
		}
		if ip.IsUnspecified() {
			return m
		}
		return "<redacted:ipv6>"
	})
}

func redactMAC(text string) string {
	return applyOutsidePlaceholders(text, macRE, func(string) string { return "<redacted:mac>" })
}

func redactText(text string, includeNetwork bool, ids Identifiers) string {
	if text == "" {
		return text
	}
	text = redactSecrets(text)
	text = redactHardware(text)
	text = redactEmail(text)

	if ids.Home != "" {
		home := strings.TrimRight(ids.Home, "/")
		homeRE := regexp.MustCompile(regexp.QuoteMeta(home) + `([^A-Za-z0-9_-]|$)`)
		text = applyOutsidePlaceholders(text, homeRE, func(m string) string {
			sm := homeRE.FindStringSubmatch(m)
			if len(sm) == 2 {
				return "<redacted:home>" + sm[1]
			}
			return m
		})
	}
	text = applyOutsidePlaceholders(text, homeGenericRE, func(string) string { return "<redacted:home>" })

	for _, ident := range []struct {
		value string
		token string
	}{
		{ids.User, "<redacted:user>"},
		{ids.SudoUser, "<redacted:user>"},
	} {
		if ident.value == "" || len(ident.value) < 2 || productNames[strings.ToLower(ident.value)] {
			continue
		}
		re := regexp.MustCompile(`\b` + regexp.QuoteMeta(ident.value) + `\b`)
		text = applyOutsidePlaceholders(text, re, func(string) string { return ident.token })
	}
	for _, host := range []string{ids.Host, ids.SourceHost} {
		if host == "" || len(host) < 2 || productNames[strings.ToLower(host)] {
			continue
		}
		re := regexp.MustCompile(`\b` + regexp.QuoteMeta(host) + `\b`)
		text = applyOutsidePlaceholders(text, re, func(string) string { return "<redacted:host>" })
	}

	if !includeNetwork {
		text = redactIPv6(text)
		text = redactIPv4(text)
		text = redactMAC(text)
	}
	return text
}

func RedactText(text string) string {
	return redactText(text, false, CurrentIdentifiers())
}

func redactAny(v any, includeNetwork bool, ids Identifiers) any {
	switch x := v.(type) {
	case string:
		return redactText(x, includeNetwork, ids)
	case []string:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = redactText(item, includeNetwork, ids)
		}
		return out
	case []map[string]any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = redactAny(item, includeNetwork, ids)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = redactAny(item, includeNetwork, ids)
		}
		return out
	case map[string]string:
		out := map[string]any{}
		for k, val := range x {
			if secretKeyRE.MatchString(k) {
				out[k] = "<redacted:secret>"
				continue
			}
			if hardwareKeyRE.MatchString(k) {
				out[k] = "<redacted:hardware_id>"
				continue
			}
			out[k] = redactText(val, includeNetwork, ids)
		}
		return out
	case map[string]any:
		out := map[string]any{}
		for k, val := range x {
			if secretKeyRE.MatchString(k) && val != nil {
				out[k] = "<redacted:secret>"
				continue
			}
			if hardwareKeyRE.MatchString(k) && val != nil {
				out[k] = "<redacted:hardware_id>"
				continue
			}
			out[k] = redactAny(val, includeNetwork, ids)
		}
		return out
	default:
		return v
	}
}

func redactMap(m map[string]any, includeNetwork bool, ids Identifiers) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	if out, ok := redactAny(m, includeNetwork, ids).(map[string]any); ok {
		return out
	}
	return map[string]any{}
}

func RedactReport(report *model.ScanReport, includeNetwork bool) *model.ScanReport {
	ids := CurrentIdentifiers()
	if uname, ok := report.OS["uname"].(string); ok {
		parts := strings.Fields(uname)
		if len(parts) >= 3 && (parts[0] == "Linux" || parts[0] == "Darwin") {
			ids.SourceHost = parts[1]
		}
	}
	report.OS = redactMap(report.OS, includeNetwork, ids)
	report.Firmware = redactMap(report.Firmware, includeNetwork, ids)
	report.GPU = redactMap(report.GPU, includeNetwork, ids)
	report.ROCm = redactMap(report.ROCm, includeNetwork, ids)
	report.Container = redactMap(report.Container, includeNetwork, ids)
	report.Network = redactMap(report.Network, includeNetwork, ids)

	for i := range report.Processes {
		p := &report.Processes[i]
		p.Command = redactText(p.Command, includeNetwork, ids)
		p.Args = redactText(p.Args, includeNetwork, ids)
		p.Cgroup = redactText(p.Cgroup, includeNetwork, ids)
	}
	for k, v := range report.Logs {
		report.Logs[k] = redactText(v, includeNetwork, ids)
	}
	if report.LogEvidence != nil {
		for i := range *report.LogEvidence {
			e := &(*report.LogEvidence)[i]
			e.Line = redactText(e.Line, includeNetwork, ids)
		}
	}
	for i := range report.Findings {
		f := &report.Findings[i]
		for j := range f.Evidence {
			f.Evidence[j] = redactText(f.Evidence[j], includeNetwork, ids)
		}
	}
	for i := range report.CollectorStatuses {
		s := &report.CollectorStatuses[i]
		for j := range s.Errors {
			s.Errors[j] = redactText(s.Errors[j], includeNetwork, ids)
		}
	}
	report.Anonymized = true
	return report
}
