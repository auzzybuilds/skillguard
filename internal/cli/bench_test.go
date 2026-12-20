package cli_test

import (
	"bytes"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/verkstaddev/skillguard/internal/cli"
	"github.com/verkstaddev/skillguard/internal/server"
	"github.com/verkstaddev/skillguard/internal/store"
)

func newBenchApp(b *testing.B, serverURL, dir string) *cli.App {
	b.Helper()
	return &cli.App{
		Out: io.Discard, Err: io.Discard,
		Env:       []string{"PATH=" + os.Getenv("PATH")},
		Dir:       dir,
		ServerURL: serverURL,
		Token:     cliTestToken,
		Version:   "bench",
	}
}

func benchRun(b *testing.B, app *cli.App, args ...string) {
	b.Helper()
	if code := app.Run(args); code != 0 {
		b.Fatalf("skillguard %v exited %d", args, code)
	}
}

// BenchmarkInstall measures a full end-to-end install from a local registry:
// resolve the latest version, check the trusted key, evaluate the default
// policy, download the bundle, verify its digest, signature and manifest,
// and extract it into a project directory.
func BenchmarkInstall(b *testing.B) {
	st, err := store.Open(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	srv, err := server.New(server.Config{Store: st, DataDir: b.TempDir(), AdminToken: cliTestToken, Version: "bench", Quiet: true})
	if err != nil {
		_ = st.Close()
		b.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	b.Cleanup(func() {
		ts.Close()
		_ = st.Close()
	})

	project := b.TempDir()
	var out, errb bytes.Buffer
	app := &cli.App{
		Out: &out, Err: &errb,
		Env:       []string{"PATH=" + os.Getenv("PATH")},
		Dir:       project,
		ServerURL: ts.URL,
		Token:     cliTestToken,
		Version:   "bench",
	}
	benchRun(b, app, "keygen", "--name", "Auzzy", "--out", "keys/auzzy.key.json")
	benchRun(b, app, "keys", "add", "keys/auzzy.key.json", "--name", "Auzzy")
	benchRun(b, app, "init", ".", "--name", "bench-install", "--description", "Install benchmark skill", "--entrypoint", "skill.sh")
	if err := os.WriteFile(filepath.Join(project, "skill.sh"), []byte("#!/bin/sh\nset -eu\ncat data/input.txt > out/result.txt\n"), 0o755); err != nil {
		b.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(project, "data"), 0o755); err != nil {
		b.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "data", "input.txt"), []byte("hello benchmark\n"), 0o644); err != nil {
		b.Fatal(err)
	}
	benchRun(b, app, "pack", "--key", "keys/auzzy.key.json")
	benchRun(b, app, "publish")

	installApp := newBenchApp(b, ts.URL, b.TempDir())
	base := b.TempDir()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		// Reusing a small set of target directories exercises --force while
		// keeping temporary-directory creation out of the measured loop.
		dir := filepath.Join(base, fmt.Sprintf("slot-%02d", i%16))
		benchRun(b, installApp, "install", "bench-install", "--dir", dir, "--force")
	}
}
