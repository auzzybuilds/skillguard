//go:build !linux || !amd64

package runner

import (
	"errors"
	"fmt"
	"os"
	"time"
)

// The full sandbox is implemented for Linux on amd64. Other platforms get a
// clear error, and auto mode falls back to a dry-run plan.

type sandboxConfig struct {
	Command          []string
	SkillDir         string
	WorkDir          string
	RootfsParent     string
	RWPaths          []string
	WorkWritableAll  bool
	Env              []string
	AllowedEndpoints []string
	Hosts            []string
	MemoryMB         int
	CPUSeconds       int
	MaxProcesses     int
	Timeout          time.Duration
	MaxOutputBytes   int
	NetworkIsolated  bool
}

type sandboxOutcome struct {
	exitCode  int
	stdout    string
	stderr    string
	truncated bool
	timedOut  bool
	duration  time.Duration
}

// IsHelperInvocation is always false on unsupported platforms.
func IsHelperInvocation() bool { return false }

// HandleHelperCLI is never called on unsupported platforms.
func HandleHelperCLI() int {
	fmt.Fprintln(os.Stderr, "skillguard sandbox helper is only available on linux/amd64")
	return 125
}

// probe always reports the sandbox as unavailable on unsupported platforms.
func probe() error {
	return errors.New("full sandbox requires linux/amd64")
}

func runSandbox(cfg sandboxConfig) (sandboxOutcome, error) {
	return sandboxOutcome{}, errors.New("full sandbox requires linux/amd64")
}
