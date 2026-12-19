package runner

import (
	"os"
	"testing"
)

// TestSandboxHelperProcess is the re-exec entry point used by sandbox tests.
// It only runs when the helper environment variable is set.
func TestSandboxHelperProcess(t *testing.T) {
	if os.Getenv(helperEnv) != "1" {
		return
	}
	os.Exit(HandleHelperCLI())
}

func TestProbeSandboxAvailable(t *testing.T) {
	if err := probe(); err != nil {
		t.Skipf("full sandbox is unavailable in this environment: %v", err)
	}
}
