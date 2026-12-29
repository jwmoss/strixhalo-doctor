# Strix Halo Doctor

Similar to [spark-doctor](https://github.com/joeynyc/spark-doctor), this is a local diagnostic CLI for AMD Strix Halo (Ryzen AI Max, gfx1151). It collects system, GPU, unified memory, ROCm, container, process, network, and kernel log signals, applies Strix Halo-specific rules, and prints a short answer: **what is wrong, why, and what to try next.**

Read-only. No dashboard. No auto-fixes. No telemetry. No network calls.

Built in Go. The binary is static and runs on NixOS without a dynamic loader.

## Why

Strix Halo is a unified-memory APU. The CPU and GPU share one RAM pool, the GPU maps system RAM through GTT/TTM, and containerized inference engines need `/dev/kfd`, `/dev/dri`, and sometimes `/dev/accel/accel0`. When inference fails, the signal is scattered across sysfs, `/proc/meminfo`, `/proc/pressure/*`, `journalctl`, Podman or Docker inspect, and the backend logs.

Strix Halo Doctor collects those signals in one command and reports the likely cause with evidence.

## Nix and NixOS

On `x86_64-linux`, enable `nix-command` and `flakes`. Run a scan without installing Go or saving a report:

```bash
nix run github:jwmoss/strixhalo-doctor -- scan --no-save
```

To build and check a local checkout:

```bash
nix build
./result/bin/strixhalo-doctor self-test
```

The package uses your shell's `PATH` for optional tools such as `rocminfo`, Podman, and Docker. It does not install drivers or runtimes. Use `--python /path/to/python` to check the Python environment that runs your model.

## Build with Go

Requires Go 1.24 or newer.

```bash
go build -o strixhalo-doctor ./cmd/strixhalo-doctor
```

For NixOS or another host without a generic dynamic loader, build a static binary:

```bash
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o strixhalo-doctor ./cmd/strixhalo-doctor
```

## Commands

```bash
strixhalo-doctor scan                              # full scan + diagnosis
strixhalo-doctor scan --json scan.json --markdown report.md
strixhalo-doctor scan --python /path/to/workload/.venv/bin/python
strixhalo-doctor doctor --from scan.json           # re-run rules on a saved scan
strixhalo-doctor report --from scan.json --format {markdown,forum,github}
strixhalo-doctor recipe check recipe.yaml
strixhalo-doctor anonymize scan.json --out redacted.json
strixhalo-doctor self-test
strixhalo-doctor version
```

Exit codes for `scan` and `doctor`: `0` clean · `1` warning · `2` critical · `3` incomplete diagnosis (collector or rule failure). Incomplete diagnosis takes precedence over finding severity; existing findings stay visible. Exporting a report succeeds with `0` even if the saved diagnosis is incomplete. Any command that cannot write an output file (`--json`, `--markdown`, `--out`, or the default `.strixhalo-doctor/reports/` save) prints a one-line error and exits `3`; `scan` still prints its findings first and writes the other outputs.

Report files are created owner-only (`0600`), and `.strixhalo-doctor/reports/` is created `0700`. Each scan saves to a new timestamped file and never overwrites an earlier one.

The Python probe inspects `python3` on PATH unless you select a workload interpreter with `--python`. It runs from an empty temporary directory with `-B`, so files in the current directory cannot shadow the modules being inspected.

## What it detects

| ID | Detects |
|---|---|
| `memory.uma_pressure` | Low `MemAvailable`, memory PSI `avg10` stalls, or heavy swap use. |
| `memory.gtt_pressure` | GPU GTT use near the TTM limit. |
| `memory.uma_carveout_large` | Large BIOS UMA frame buffer carveout that wastes system RAM. |
| `memory.ttm_limit_low` | `ttm.pages_limit` below half of installed RAM. |
| `memory.oom_killer` | Kernel OOM killer fired this boot (critical), or a container hit its own memory limit (warning). |
| `thermal.shutdown_risk` | GPU temperature at or above 85/90 C, or a thermal message in this boot's kernel log. |
| `power.gpu_clock_stuck` | Sustained high GPU utilization with the graphics clock pinned at or below 1000 MHz. |
| `gpu.amdgpu_error` | amdgpu reset, ring timeout, page fault, or other driver error this boot. |
| `gpu.ttm_oom` | TTM/amdgpu allocation failure this boot. |
| `gpu.npu_error` | amdxdna NPU driver error this boot. |
| `gpu.npu_unavailable` | NPU hardware present but driver or `/dev/accel` device is not ready. |
| `gpu.device_permissions` | `/dev/kfd` or `/dev/dri/renderD128` missing or not accessible to this user. |
| `runtime.container_runtime_missing` | Neither Podman nor Docker is installed. |
| `runtime.container_unreachable` | Container runtime installed but its local service or storage is unreachable. |
| `runtime.container_gpu_access` | A GPU model container lacks `/dev/dri`, or a ROCm container also lacks `/dev/kfd`. Vulkan-only containers may use `/dev/dri` alone. |
| `runtime.container_npu_access` | An NPU model container lacks `/dev/accel`. |
| `backend.multiple_heavy_models` | Two or more heavy model server instances running concurrently. |
| `backend.kv_cache_oom` | vLLM "No available memory for the cache blocks" in the system journal. |
| `backend.hip_oom` | A backend logged a HIP, ROCm, Vulkan, or generic out-of-memory error. |
| `rocm.torch_cpu_only` | The selected Python has a CPU-only or CUDA-only PyTorch build without ROCm support. |
| `rocm.torch_missing_gfx1151` | A ROCm PyTorch build ships no kernels for gfx1151. |
| `rocm.torch_unavailable` | A ROCm PyTorch build cannot see the GPU. |
| `rocm.hsa_override_mismatch` | `HSA_OVERRIDE_GFX_VERSION` is set to a value that does not match gfx1151. |
| `rocm.toolkit_gfx_mismatch` | `rocminfo` does not list the GPU gfx target. |
| `network.nic_link_below_1g` | An active interface negotiated a link speed below 1 Gb/s. |

OOM, amdgpu, NPU, TTM, and thermal checks search the whole current-boot kernel log (`dmesg` and `journalctl -k -b`), not just a recent tail. They accept kernel-provenance text only; general journal text never produces kernel findings. If neither kernel source is readable, the logs collector note says so and those checks do not run. By default, logs are optional and unreadable logs do not make a scan incomplete unless `--include-logs` requests raw log capture.

GPU sampling reads `/sys/class/drm/card*/device`: `gpu_busy_percent`, hwmon temperature/power/sclk, `pp_dpm_sclk`, VRAM/GTT counters, and KFD topology. If `rocm-smi` or `amd-smi` is absent, the scan still works from sysfs. NPU state comes from `/sys/class/accel` and `/dev/accel`.

Containers are inspected through local Podman or Docker only. A remote `DOCKER_HOST` is skipped and recorded as an incomplete check; it is never contacted. Device access is read from Docker `HostConfig.Devices` and Podman `Config.CreateCommand`, so rootless Podman `--device` flags are covered.

Recipe validation checks tensor-parallel capacity, memory budget, context length, known images, architecture, NVIDIA/CUDA images on an AMD host, aggressive `gpu_memory_utilization`, vLLM `--enforce-eager`, MXFP4 MoE support caveats, and `HSA_OVERRIDE_GFX_VERSION`. Unknown recipe fields and invalid numeric values are rejected.

## Privacy

Reports are anonymized by default:

- Locally detected hostname, username, and home paths are replaced; imported hostnames are inferred from `uname`.
- IPv4, IPv6, and MAC addresses are redacted unless `--include-network-identifiers`. Dotted version strings are not treated as addresses.
- Email addresses, hardware serial/UUID fields, GPU UUIDs, HF/GitHub/AWS/OpenAI-style tokens, bearer tokens, JWTs, private keys, URL userinfo, `Authorization` values, and credential flags in process arguments are redacted.
- `--include-network-identifiers` keeps IP and MAC addresses; hardware identifiers and credentials stay redacted.
- `--include-sensitive-data` bypasses redaction on scans and exports.
- Logs are read locally so log checks can run. By default, a saved scan keeps only matched log evidence lines (`log_evidence`), redacted like the rest of the report. Raw log tails are saved only with `--include-logs`. `--no-logs` skips reading logs entirely.

`doctor` and `report` reapply redaction to imported scans by default. Review any report before sharing: automatic redaction cannot recognize every possible secret.

## Safety

No package installs, driver updates, process kills, reboots, clock locking, or power changes. All fixes are instructions. Docker and Podman checks use local sockets only.

## Development

```bash
go vet ./...
go build ./...
go run ./cmd/strixhalo-doctor self-test
```

The real end-to-end test suite builds a static binary, copies it to the live `owl` Strix Halo host over SSH, runs a real scan, and verifies diagnosis, reports, redaction, recipe checks, and failure modes:

```bash
make e2e
# or target another host
STRIXHALO_E2E_TARGET=owl make e2e
```

`make e2e` requires SSH access to the target. The tests do not use unit-test mocks; they exercise the built CLI against the real host and its running LLM server.

## License

MIT.
