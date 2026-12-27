package recipe

import (
	"bytes"
	"fmt"
	"math"
	"os"
	"regexp"
	"sort"
	"strings"

	"go.yaml.in/yaml/v4"
)

type Hardware struct {
	Nodes       int `yaml:"nodes"`
	GPUsPerNode int `yaml:"gpus_per_node"`
}

type Runtime struct {
	ContainerImage       string   `yaml:"container_image"`
	TensorParallelSize   *int     `yaml:"tensor_parallel_size"`
	GPUMemoryUtilization *float64 `yaml:"gpu_memory_utilization"`
	MaxModelLen          *int     `yaml:"max_model_len"`
	KVCacheDtype         string   `yaml:"kv_cache_dtype"`
	Quantization         string   `yaml:"quantization"`
	Command              string   `yaml:"command"`
}

type Expectations struct {
	RequiresContainer            *bool    `yaml:"requires_container"`
	RequiresDocker               *bool    `yaml:"requires_docker"`
	RequiresConnectX             bool     `yaml:"requires_connectx"`
	MinMemAvailableGBBeforeStart *float64 `yaml:"min_mem_available_gb_before_start"`
}

type Recipe struct {
	Name         string       `yaml:"name"`
	Backend      string       `yaml:"backend"`
	Model        string       `yaml:"model"`
	IsMoE        *bool        `yaml:"is_moe"`
	Hardware     Hardware     `yaml:"hardware"`
	Runtime      Runtime      `yaml:"runtime"`
	Expectations Expectations `yaml:"expectations"`
	Notes        []string     `yaml:"notes"`
}

type Issue struct {
	ID           string
	Severity     string
	Title        string
	Detail       string
	SuggestedFix string
}

type Result struct {
	Status string
	Issues []Issue
}

var knownImages = map[string][]string{
	"vllm":       {"vllm/vllm-openai", "rocm/vllm", "rocm/vllm-dev"},
	"ollama":     {"ollama/ollama"},
	"llama.cpp":  {"ghcr.io/ggml-org/llama.cpp", "ghcr.io/ggerganov/llama.cpp"},
	"sglang":     {"lmsysorg/sglang"},
	"open-webui": {"ghcr.io/open-webui/open-webui"},
	"comfyui":    {},
	"halogen":    {"ghcr.io/peonist-ai/halogen-flash-server"},
	"maya":       {},
	"gufo":       {},
}

func yamlPositiveInt(v any) bool {
	switch n := v.(type) {
	case int:
		return n > 0
	case int64:
		return n > 0
	case uint64:
		return n > 0
	case float64:
		return n > 0 && n == math.Trunc(n)
	}
	return false
}

func LoadRecipe(path string) (*Recipe, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read recipe file")
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var raw map[string]any
	if err := dec.Decode(&raw); err != nil || raw == nil {
		return nil, fmt.Errorf("expected a valid YAML recipe mapping with known fields")
	}
	if hw, ok := raw["hardware"].(map[string]any); ok {
		for _, key := range []string{"nodes", "gpus_per_node"} {
			if value, present := hw[key]; present && !yamlPositiveInt(value) {
				return nil, fmt.Errorf("hardware.%s must be positive", key)
			}
		}
	}
	dec2 := yaml.NewDecoder(bytes.NewReader(data))
	dec2.KnownFields(true)
	var r Recipe
	if err := dec2.Decode(&r); err != nil {
		return nil, fmt.Errorf("expected a valid YAML recipe mapping with known fields")
	}
	if strings.TrimSpace(r.Name) == "" {
		return nil, fmt.Errorf("name is required")
	}
	if strings.TrimSpace(r.Backend) == "" {
		return nil, fmt.Errorf("backend is required")
	}
	if strings.TrimSpace(r.Model) == "" {
		return nil, fmt.Errorf("model is required")
	}
	if r.Hardware.Nodes == 0 {
		r.Hardware.Nodes = 1
	}
	if r.Hardware.GPUsPerNode == 0 {
		r.Hardware.GPUsPerNode = 1
	}
	if r.Hardware.Nodes < 0 || r.Hardware.GPUsPerNode < 0 {
		return nil, fmt.Errorf("hardware counts must be positive")
	}
	if r.Runtime.TensorParallelSize != nil && *r.Runtime.TensorParallelSize <= 0 {
		return nil, fmt.Errorf("runtime.tensor_parallel_size must be positive")
	}
	if r.Runtime.GPUMemoryUtilization != nil {
		v := *r.Runtime.GPUMemoryUtilization
		if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 || v > 1 {
			return nil, fmt.Errorf("runtime.gpu_memory_utilization must be greater than 0 and at most 1")
		}
	}
	if r.Runtime.MaxModelLen != nil && *r.Runtime.MaxModelLen <= 0 {
		return nil, fmt.Errorf("runtime.max_model_len must be positive")
	}
	if r.Expectations.MinMemAvailableGBBeforeStart != nil {
		v := *r.Expectations.MinMemAvailableGBBeforeStart
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
			return nil, fmt.Errorf("expectations.min_mem_available_gb_before_start must be a finite non-negative number")
		}
	}
	return &r, nil
}

func matchesKnownImage(image, known string) bool {
	image = strings.TrimPrefix(image, "docker.io/")
	return image == known || strings.HasPrefix(image, known+":") || strings.HasPrefix(image, known+"@")
}

func looksMoE(model string) bool {
	m := strings.ToLower(model)
	if strings.Contains(m, "moe") || strings.Contains(m, "mixtral") || strings.Contains(m, "gpt-oss") {
		return true
	}
	re := regexp.MustCompile(`(?:^|[-_/])a[0-9]+b(?:$|[-_/])|[0-9]+x[0-9]+b`)
	return re.MatchString(m)
}

func hasFlag(command, flag string) bool {
	for _, field := range strings.Fields(command) {
		if strings.Trim(field, `"'`) == flag || strings.HasPrefix(strings.Trim(field, `"'`), flag+"=") {
			return true
		}
	}
	return false
}

func Validate(r *Recipe, detectedGPUCount int, detectedArch string, memAvailableGB *float64) Result {
	issues := []Issue{}
	add := func(id, severity, title, detail, fix string) {
		issues = append(issues, Issue{ID: id, Severity: severity, Title: title, Detail: detail, SuggestedFix: fix})
	}
	backend := strings.ToLower(r.Backend)
	if _, ok := knownImages[backend]; !ok {
		keys := make([]string, 0, len(knownImages))
		for k := range knownImages {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		add("recipe.backend_unsupported", "warning", "Unknown backend",
			fmt.Sprintf("Backend '%s' is not in the supported list: %v.", r.Backend, keys),
			"Set backend to a supported value, or add it to the registry.")
	}

	tp := 0
	hasTP := r.Runtime.TensorParallelSize != nil
	if hasTP {
		tp = *r.Runtime.TensorParallelSize
	}
	nodes := r.Hardware.Nodes
	declared := nodes * r.Hardware.GPUsPerNode
	capacity := declared
	if nodes == 1 && detectedGPUCount < capacity {
		capacity = detectedGPUCount
	}
	if hasTP && tp > capacity {
		add("recipe.tensor_parallel_exceeds_gpu_count", "critical", "tensor_parallel_size exceeds GPU capacity",
			fmt.Sprintf("Recipe tensor_parallel_size: %d. Declared capacity: %d GPUs (%d nodes x %d GPUs per node). GPU count given with --gpus: %d. This check does not inspect local or remote hardware.",
				tp, declared, nodes, r.Hardware.GPUsPerNode, detectedGPUCount),
			fmt.Sprintf("Use tensor_parallel_size no greater than %d, or correct hardware.nodes and hardware.gpus_per_node to match your topology.", capacity))
	}
	if nodes > 1 {
		add("recipe.multi_node_on_strix_halo", "warning", "Multi-node recipe on a single Strix Halo host",
			fmt.Sprintf("Recipe declares %d nodes. Strix Halo is a single-node integrated GPU machine; multi-node recipes need a separate cluster.", nodes),
			"Use a single-node recipe, or verify the cluster topology outside this check.")
	}
	if r.Runtime.GPUMemoryUtilization != nil && *r.Runtime.GPUMemoryUtilization > 0.90 {
		add("recipe.gpu_memory_utilization_high", "warning", "gpu_memory_utilization is high",
			fmt.Sprintf("gpu_memory_utilization=%v is aggressive and can cause OOM under unified memory pressure.", *r.Runtime.GPUMemoryUtilization),
			"Start with 0.80 and raise only after stable runs.")
	}
	if r.Runtime.MaxModelLen != nil && *r.Runtime.MaxModelLen > 131072 {
		add("recipe.context_length_large", "warning", "Context length is very large",
			fmt.Sprintf("max_model_len=%d will require a large KV cache.", *r.Runtime.MaxModelLen),
			"Start smaller (e.g. 32768) and increase only after stable runs.")
	}
	if backend == "vllm" && hasFlag(r.Runtime.Command, "--enforce-eager") {
		add("recipe.vllm_enforce_eager", "info", "vLLM --enforce-eager disables graph capture",
			"runtime.command contains --enforce-eager, which disables graph capture. This can reduce throughput but also saves memory and can prevent KV-cache allocation failures.",
			"Keep --enforce-eager if needed for memory or compatibility. Otherwise benchmark without it and check memory headroom.")
	}
	quant := strings.ToLower(r.Runtime.Quantization)
	if strings.Contains(quant, "mxfp4") {
		isMoE := looksMoE(r.Model)
		if r.IsMoE != nil {
			isMoE = *r.IsMoE
		}
		if isMoE {
			add("recipe.mxfp4_moe_on_gfx1151", "warning", "Verify MXFP4 MoE support on gfx1151",
				fmt.Sprintf("quantization='%s' with a Mixture-of-Experts model ('%s'). Support on RDNA 3.5 / gfx1151 depends on the backend version and kernel path.", r.Runtime.Quantization, r.Model),
				"Verify the backend's gfx1151 support and test the model before relying on it.")
		}
	}
	if r.Expectations.MinMemAvailableGBBeforeStart != nil && memAvailableGB != nil && *memAvailableGB < *r.Expectations.MinMemAvailableGBBeforeStart {
		add("recipe.insufficient_memory_available", "critical", "Insufficient available memory for recipe",
			fmt.Sprintf("Recipe needs %v GB available; --mem-available-gb gave %.1f GB.", *r.Expectations.MinMemAvailableGBBeforeStart, *memAvailableGB),
			"Free memory, stop idle backends, or use a smaller model/context.")
	}
	requiresContainer := true
	if r.Expectations.RequiresContainer != nil {
		requiresContainer = *r.Expectations.RequiresContainer
	} else if r.Expectations.RequiresDocker != nil {
		requiresContainer = *r.Expectations.RequiresDocker
	}
	image := strings.TrimSpace(r.Runtime.ContainerImage)
	if requiresContainer && image == "" {
		add("recipe.container_missing", "warning", "No container_image declared",
			"Recipe requires a container but does not declare runtime.container_image.",
			"Add runtime.container_image pointing to a validated image.")
	} else if image != "" {
		known := knownImages[backend]
		if len(known) > 0 {
			matched := false
			for _, k := range known {
				if matchesKnownImage(image, k) {
					matched = true
					break
				}
			}
			if !matched {
				add("recipe.container_mismatch_or_unknown", "warning", "Container image not in known registry",
					fmt.Sprintf("Image '%s' is not a known validated image for backend '%s'.", image, r.Backend),
					fmt.Sprintf("Verify the image. Known repositories: %v", known))
			}
		}
		lowImage := strings.ToLower(image)
		if strings.Contains(lowImage, "nvcr.io") || strings.Contains(lowImage, "nvidia") || strings.Contains(lowImage, "cuda") {
			add("recipe.nvidia_image_on_amd", "critical", "NVIDIA/CUDA image on an AMD Strix Halo host",
				fmt.Sprintf("Image '%s' targets NVIDIA CUDA and will not use the AMD GPU.", image),
				"Use a ROCm or Vulkan image built for gfx1151.")
		} else if backend == "vllm" && (strings.HasPrefix(strings.TrimPrefix(image, "docker.io/"), "vllm/vllm-openai")) {
			add("recipe.vllm_cuda_image_on_amd", "warning", "vLLM image is the CUDA build",
				fmt.Sprintf("Image '%s' is the upstream CUDA vLLM image; it will not use ROCm on Strix Halo.", image),
				"Use a ROCm vLLM image such as rocm/vllm or a validated gfx1151 build.")
		}
	}
	if detectedArch != "" {
		arch := strings.ToLower(detectedArch)
		lowImage := strings.ToLower(image)
		if (arch == "aarch64" || arch == "arm64") && (strings.Contains(lowImage, "amd64") || strings.Contains(lowImage, "x86_64") || strings.Contains(lowImage, "x86-64")) {
			add("recipe.arch_incompatible", "critical", "Image tag suggests x86_64 on Arm64 host",
				fmt.Sprintf("--arch is '%s' but image '%s' looks x86-specific.", detectedArch, image),
				"Use an arm64/aarch64-compatible image variant.")
		}
		if arch == "x86_64" || arch == "amd64" {
			if strings.Contains(lowImage, "arm64") || strings.Contains(lowImage, "aarch64") {
				add("recipe.arch_incompatible", "critical", "Image tag suggests Arm64 on x86_64 host",
					fmt.Sprintf("--arch is '%s' but image '%s' looks arm64-specific.", detectedArch, image),
					"Use an x86_64-compatible image variant.")
			}
		}
	}
	cmdLow := strings.ToLower(r.Runtime.Command)
	if idx := strings.Index(cmdLow, "hsa_override_gfx_version="); idx >= 0 {
		rest := r.Runtime.Command[idx+len("hsa_override_gfx_version="):]
		value := strings.Fields(rest)
		if len(value) > 0 {
			v := strings.Trim(value[0], `"'`)
			if v != "11.5.1" && v != "11.5.0" {
				add("recipe.hsa_override_mismatch", "warning", "HSA_OVERRIDE_GFX_VERSION may not match gfx1151",
					fmt.Sprintf("runtime.command sets HSA_OVERRIDE_GFX_VERSION=%s.", v),
					"Use a ROCm release with native gfx1151 support, or set 11.5.1 only for older ROCm.")
			}
		}
	}

	status := "pass"
	for _, i := range issues {
		if i.Severity == "critical" {
			status = "fail"
			break
		}
		if i.Severity == "warning" {
			status = "warn"
		}
	}
	return Result{Status: status, Issues: issues}
}
