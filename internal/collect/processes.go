package collect

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/jwmoss/strixhalo-doctor/internal/model"
	"github.com/jwmoss/strixhalo-doctor/internal/shell"
)

var (
	pythonRE  = regexp.MustCompile(`^python(\d+(\.\d+)*)?$`)
	pyRunRE   = regexp.MustCompile(`^-[^-WX]*?([mc])(.*)$`)
	appSpecRE = regexp.MustCompile(`^[A-Za-z_][\w.]*:[A-Za-z_]\w*$`)
)

var packageBackends = map[string]string{
	"vllm":         "vllm",
	"sglang":       "sglang",
	"llama_cpp":    "llama.cpp",
	"litellm":      "litellm",
	"open_webui":   "open-webui",
	"comfyui":      "comfyui",
	"transformers": "python-serve",
}

var executableBackends = map[string]string{
	"vllm":                "vllm",
	"sglang":              "sglang",
	"llama_server":        "llama.cpp",
	"llama_cli":           "llama.cpp",
	"ollama":              "ollama",
	"ollama_llama_server": "ollama",
	"halogen":             "halogen",
	"halogen_npu":         "halogen",
	"halogen_start":       "halogen",
	"flash_serve":         "halogen",
	"maya":                "maya",
	"maya_start":          "maya",
	"gufo":                "gufo",
	"gufo_start":          "gufo",
	"comfyui":             "comfyui",
	"open_webui":          "open-webui",
	"litellm":             "litellm",
}

func normToken(token string) string {
	base := filepath.Base(token)
	base = strings.ToLower(base)
	base = strings.TrimSuffix(base, ".py")
	return strings.ReplaceAll(base, "-", "_")
}

func procTitleBackend(token string) string {
	if !strings.Contains(token, "::") {
		return ""
	}
	prefix := strings.SplitN(token, "::", 2)[0]
	return packageBackendsLookup(normToken(prefix))
}

func packageBackendsLookup(token string) string {
	if b, ok := packageBackends[token]; ok {
		return b
	}
	return ""
}

func asgiAppBackend(args []string) string {
	for _, a := range args {
		if appSpecRE.MatchString(a) {
			root := strings.SplitN(a, ":", 2)[0]
			root = strings.SplitN(root, ".", 2)[0]
			if b, ok := packageBackends[normToken(root)]; ok {
				return b
			}
		}
	}
	return ""
}

func pathBackend(script string) string {
	low := strings.ToLower(script)
	for _, pair := range [][2]string{
		{"halogen", "halogen"}, {"maya", "maya"}, {"gufo", "gufo"},
		{"vllm", "vllm"}, {"sglang", "sglang"}, {"llama_cpp", "llama.cpp"},
		{"llama.cpp", "llama.cpp"}, {"comfyui", "comfyui"},
		{"open_webui", "open-webui"}, {"open-webui", "open-webui"},
	} {
		if strings.Contains(low, pair[0]) {
			return pair[1]
		}
	}
	base := normToken(script)
	if b, ok := packageBackends[base]; ok {
		return b
	}
	parent := strings.ToLower(filepath.Base(filepath.Dir(script)))
	if base == "main" && parent == "comfyui" {
		return "comfyui"
	}
	return ""
}

func pythonBackend(args []string) string {
	i := 0
	for i < len(args) {
		a := args[i]
		if m := pyRunRE.FindStringSubmatch(a); len(m) == 3 {
			if m[1] == "c" {
				return ""
			}
			module := m[2]
			after := args[i+1:]
			if module == "" && i+1 < len(args) {
				module = args[i+1]
				after = args[i+2:]
			}
			if module == "" {
				return ""
			}
			parts := strings.Split(module, ".")
			names := make([]string, 0, len(parts))
			for _, p := range parts {
				names = append(names, normToken(p))
			}
			if b, ok := packageBackends[names[0]]; ok {
				if names[0] == "transformers" && (len(after) == 0 || after[0] != "serve") {
					return ""
				}
				return b
			}
			if names[0] == "uvicorn" || names[0] == "gunicorn" || names[0] == "hypercorn" {
				return asgiAppBackend(after)
			}
			words := map[string]bool{}
			for _, n := range names {
				for _, w := range strings.FieldsFunc(n, func(r rune) bool { return r == '_' || r == '-' }) {
					words[w] = true
				}
			}
			hasModel := false
			for _, a := range after {
				if strings.HasPrefix(a, "--model") {
					hasModel = true
					break
				}
			}
			if (words["serve"] || words["server"] || words["serving"]) && hasModel {
				return "python-serve"
			}
			return ""
		}
		if a == "-" {
			return ""
		}
		if a == "-W" || a == "-X" || a == "--check-hash-based-pycs" {
			i += 2
			continue
		}
		if strings.HasPrefix(a, "-") {
			i++
			continue
		}
		script := a
		after := args[i+1:]
		if b := pathBackend(script); b != "" {
			return b
		}
		base := normToken(script)
		if base == "uvicorn" || base == "gunicorn" || base == "hypercorn" {
			return asgiAppBackend(after)
		}
		if (base == "transformers" || base == "transformers_cli") && len(after) > 0 && after[0] == "serve" {
			return "python-serve"
		}
		hasModel := false
		for _, arg := range after {
			if strings.HasPrefix(arg, "--model") {
				hasModel = true
				break
			}
		}
		if hasModel && (strings.Contains(base, "serve") || strings.Contains(base, "server")) {
			return "python-serve"
		}
		return ""
	}
	return ""
}

func detectBackend(comm string, argv []string) string {
	exe := comm
	if len(argv) > 0 {
		exe = argv[0]
	}
	for _, token := range []string{comm, exe} {
		if b := procTitleBackend(token); b != "" {
			return b
		}
	}
	for _, token := range []string{exe, comm} {
		n := normToken(token)
		if b, ok := executableBackends[n]; ok {
			return b
		}
	}
	exeNorm := normToken(exe)
	rest := []string{}
	if len(argv) > 1 {
		rest = argv[1:]
	}
	if exeNorm == "podman" || exeNorm == "docker" {
		if len(rest) > 0 && (rest[0] == "run" || rest[0] == "create") {
			name := ""
			for i := 1; i < len(rest); i++ {
				a := rest[i]
				if a == "--name" && i+1 < len(rest) {
					name = rest[i+1]
					i++
				} else if strings.HasPrefix(a, "--name=") {
					name = strings.TrimPrefix(a, "--name=")
				}
			}
			image := ""
			if len(rest) > 0 {
				image = rest[len(rest)-1]
			}
			if b := backendFromText(name + " " + image); b != "" {
				return b
			}
		}
		return ""
	}
	if exeNorm == "uvicorn" || exeNorm == "gunicorn" || exeNorm == "hypercorn" {
		return asgiAppBackend(rest)
	}
	if exeNorm == "transformers" || exeNorm == "transformers_cli" {
		if len(rest) > 0 && rest[0] == "serve" {
			return "python-serve"
		}
		return ""
	}
	if !pythonRE.MatchString(exeNorm) {
		return ""
	}
	return pythonBackend(rest)
}

func shellJoin(args []string) string {
	parts := make([]string, 0, len(args))
	for _, a := range args {
		if a == "" {
			parts = append(parts, "''")
			continue
		}
		safe := true
		for _, r := range a {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_@%+=:,./-", r)) {
				safe = false
				break
			}
		}
		if safe {
			parts = append(parts, a)
		} else {
			parts = append(parts, "'"+strings.ReplaceAll(a, "'", `'"'"'`)+"'")
		}
	}
	return strings.Join(parts, " ")
}

type procEntry struct {
	pid        int
	ppid       int
	comm       string
	argv       []string
	rssKB      int64
	memPercent *float64
	cgroup     string
	backend    string
}

func readProc(pid int, memTotalKB int64) (*procEntry, error) {
	dir := filepath.Join("/proc", strconv.Itoa(pid))
	statusBytes, err := os.ReadFile(filepath.Join(dir, "status"))
	if err != nil {
		return nil, err
	}
	statusText := string(statusBytes)
	comm := ""
	state := ""
	ppid := 0
	rssKB := int64(0)
	for _, line := range strings.Split(statusText, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "Name":
			comm = v
		case "State":
			state = v
		case "PPid":
			if n, err := strconv.Atoi(strings.Fields(v)[0]); err == nil {
				ppid = n
			}
		case "VmRSS":
			fields := strings.Fields(v)
			if len(fields) > 0 {
				if n, err := strconv.ParseInt(fields[0], 10, 64); err == nil {
					rssKB = n
				}
			}
		}
	}
	if strings.HasPrefix(state, "Z") {
		return nil, nil
	}
	cmdline, _ := os.ReadFile(filepath.Join(dir, "cmdline"))
	rawArgs := strings.Split(string(cmdline), "\x00")
	argv := []string{}
	for _, a := range rawArgs {
		if a != "" {
			argv = append(argv, a)
		}
	}
	if len(argv) == 0 && comm != "" {
		argv = []string{comm}
	}
	cgroup, _ := shell.ReadText(filepath.Join(dir, "cgroup"))
	cgroup = strings.TrimSpace(strings.Split(strings.TrimSpace(cgroup), "\n")[0])
	backend := detectBackend(comm, argv)
	entry := &procEntry{
		pid: pid, ppid: ppid, comm: comm, argv: argv, rssKB: rssKB,
		cgroup: cgroup, backend: backend,
	}
	if memTotalKB > 0 {
		pct := float64(rssKB) / float64(memTotalKB) * 100.0
		entry.memPercent = &pct
	}
	return entry, nil
}

func CollectProcesses() ([]model.ProcessInfo, model.CollectorStatus) {
	status := model.CollectorStatus{Name: "processes", OK: true, Errors: []string{}}
	out := []model.ProcessInfo{}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		status.Errors = append(status.Errors, "process enumeration: "+err.Error())
		status.OK = false
		return out, status
	}
	memTotalKB := int64(0)
	if text, ok := shell.ReadText("/proc/meminfo"); ok {
		if v, ok := parseMeminfo(text)["MemTotal"]; ok {
			memTotalKB = v
		}
	}
	procs := map[int]*procEntry{}
	denied := 0
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		entry, err := readProc(pid, memTotalKB)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
				continue
			}
			if errors.Is(err, os.ErrPermission) {
				denied++
			}
			continue
		}
		if entry != nil {
			procs[pid] = entry
		}
	}
	if denied > 0 {
		status.Errors = append(status.Errors, "process enumeration: attributes unavailable for "+strconv.Itoa(denied)+" processes (access denied or exited)")
	}
	list := make([]*procEntry, 0, len(procs))
	for _, p := range procs {
		list = append(list, p)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].rssKB != list[j].rssKB {
			return list[i].rssKB > list[j].rssKB
		}
		return list[i].pid < list[j].pid
	})

	selected := map[int]bool{}
	for i, p := range list {
		if i < 50 || p.backend != "" {
			selected[p.pid] = true
		}
	}
	// Keep ancestors of backend processes so instance grouping can walk the process tree.
	queue := make([]int, 0, len(selected))
	for pid := range selected {
		queue = append(queue, pid)
	}
	for len(queue) > 0 {
		pid := queue[0]
		queue = queue[1:]
		p := procs[pid]
		if p == nil {
			continue
		}
		if parent := procs[p.ppid]; parent != nil && !selected[parent.pid] {
			selected[parent.pid] = true
			queue = append(queue, parent.pid)
		}
	}

	final := make([]*procEntry, 0, len(selected))
	for pid := range selected {
		if p := procs[pid]; p != nil {
			final = append(final, p)
		}
	}
	sort.Slice(final, func(i, j int) bool {
		if final[i].rssKB != final[j].rssKB {
			return final[i].rssKB > final[j].rssKB
		}
		return final[i].pid < final[j].pid
	})
	for _, p := range final {
		ppid := p.ppid
		rss := p.rssKB
		info := model.ProcessInfo{
			PID:        p.pid,
			PPID:       &ppid,
			Command:    p.comm,
			Args:       shellJoin(p.argv),
			Argv:       append([]string{}, p.argv...),
			RSSKB:      &rss,
			MemPercent: p.memPercent,
			Cgroup:     p.cgroup,
		}
		if p.backend != "" {
			b := p.backend
			info.DetectedBackend = &b
		}
		out = append(out, info)
	}
	status.OK = len(out) > 0 || len(status.Errors) == 0
	return out, status
}
