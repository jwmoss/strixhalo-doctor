package shell

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"time"
)

type Result struct {
	OK         bool
	Stdout     string
	Stderr     string
	Error      string
	ReturnCode *int
}

func (r Result) Failure(name string) string {
	detail := r.Error
	if r.Stderr != "" {
		detail = strings.TrimSpace(r.Stderr)
		if len(detail) > 200 {
			detail = detail[:200]
		}
	}
	if detail == "" {
		return name + ": " + r.Error
	}
	return name + ": " + detail
}

func Run(args []string, timeout time.Duration) Result {
	if len(args) == 0 {
		return Result{Error: "empty_command"}
	}
	path, err := exec.LookPath(args[0])
	if err != nil {
		return Result{Error: "command_not_found"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args[1:]...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.WaitDelay = time.Second
	err = cmd.Run()
	rc := 0
	if cmd.ProcessState != nil {
		rc = cmd.ProcessState.ExitCode()
	}
	res := Result{Stdout: stdout.String(), Stderr: stderr.String(), ReturnCode: &rc}
	if ctx.Err() == context.DeadlineExceeded {
		res.Error = "timeout"
		res.OK = false
		return res
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			res.Error = "nonzero_exit"
		} else {
			res.Error = "exception:" + err.Error()
		}
		res.OK = false
		return res
	}
	res.OK = true
	return res
}

func RunEnv(args []string, timeout time.Duration, env []string, cwd string) Result {
	if len(args) == 0 {
		return Result{Error: "empty_command"}
	}
	path, err := exec.LookPath(args[0])
	if err != nil {
		return Result{Error: "command_not_found"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args[1:]...)
	if env != nil {
		cmd.Env = env
	}
	if cwd != "" {
		cmd.Dir = cwd
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.WaitDelay = time.Second
	err = cmd.Run()
	rc := 0
	if cmd.ProcessState != nil {
		rc = cmd.ProcessState.ExitCode()
	}
	res := Result{Stdout: stdout.String(), Stderr: stderr.String(), ReturnCode: &rc}
	if ctx.Err() == context.DeadlineExceeded {
		res.Error = "timeout"
		return res
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			res.Error = "nonzero_exit"
		} else {
			res.Error = "exception:" + err.Error()
		}
		return res
	}
	res.OK = true
	return res
}

func ReadText(path string) (string, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	return string(b), true
}

func Which(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func EnvMap() map[string]string {
	out := map[string]string{}
	for _, item := range os.Environ() {
		k, v, ok := strings.Cut(item, "=")
		if ok {
			out[k] = v
		}
	}
	return out
}
