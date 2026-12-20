// Command skillguard is the single binary for the SkillGuard registry,
// verifier, trust scanner and sandboxed skill runner.
package main

import (
	"os"

	"github.com/verkstaddev/skillguard/internal/cli"
	"github.com/verkstaddev/skillguard/internal/runner"
)

// version is set at build time with -ldflags "-X main.version=v1.2.3".
var version = "dev"

func main() {
	// When the sandbox re-executes this binary as its helper process, the
	// helper path must run before normal CLI handling.
	if runner.IsHelperInvocation() {
		os.Exit(runner.HandleHelperCLI())
	}
	color := false
	if fi, err := os.Stdout.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
		color = os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"
	}
	app := &cli.App{
		Out:     os.Stdout,
		Err:     os.Stderr,
		In:      os.Stdin,
		Env:     os.Environ(),
		Color:   color,
		Version: version,
	}
	os.Exit(app.Run(os.Args[1:]))
}
