package collect

import "strings"

func backendFromText(text string) string {
	low := strings.ToLower(text)
	switch {
	case strings.Contains(low, "halogen"):
		return "halogen"
	case strings.Contains(low, "maya"):
		return "maya"
	case strings.Contains(low, "gufo"):
		return "gufo"
	case strings.Contains(low, "vllm"):
		return "vllm"
	case strings.Contains(low, "ollama"):
		return "ollama"
	case strings.Contains(low, "sglang"):
		return "sglang"
	case strings.Contains(low, "llama"):
		return "llama.cpp"
	case strings.Contains(low, "comfyui"):
		return "comfyui"
	case strings.Contains(low, "open-webui") || strings.Contains(low, "open_webui"):
		return "open-webui"
	}
	return ""
}
