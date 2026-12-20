package runner

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/verkstaddev/skillguard/internal/manifest"
)

// writeTestSkill creates a minimal local skill directory with one file (the
// entrypoint) and a valid manifest. The manifest may be unsigned: local runs
// do not require a registry signature.
func writeTestSkill(t *testing.T, name, entrypoint, script string, perms manifest.Permissions) string {
	t.Helper()
	dir := t.TempDir()
	full := filepath.Join(dir, filepath.FromSlash(entrypoint))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	m := &manifest.Manifest{
		SchemaVersion: manifest.SchemaVersion,
		Name:          name,
		Version:       "0.1.0",
		Description:   "Runner test skill",
		Permissions:   perms,
		Entrypoint:    entrypoint,
		Files: []manifest.File{{
			Path: entrypoint, SHA256: manifest.SHA256Hex([]byte(script)), Size: int64(len(script)),
		}},
	}
	if err := m.Validate(); err != nil {
		t.Fatalf("test skill manifest is invalid: %v", err)
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, manifest.FileName), append(data, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func writeWork(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for rel, content := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func requireSandbox(t *testing.T) {
	t.Helper()
	if raceEnabled {
		t.Skip("sandbox helper cannot start under the race detector; run without -race to exercise it")
	}
	if err := probe(); err != nil {
		t.Skipf("full sandbox is unavailable in this environment: %v", err)
	}
}

func TestDryRunPlanDescribesPermissionsAndLimits(t *testing.T) {
	perms := manifest.Permissions{
		Shell: true,
		Filesystem: manifest.FilesystemPermissions{
			Read:  []string{"data/**"},
			Write: []string{"out/**"},
		},
		Env:     []string{"FOO"},
		Network: []string{"api.example.com:443"},
	}
	skill := writeTestSkill(t, "plan-skill", "skill.sh", "#!/bin/sh\n", perms)
	work := writeWork(t, map[string]string{
		"data/a.txt": "a", "data/sub/b.txt": "b", "other.txt": "nope",
	})
	outDir := t.TempDir()
	res, err := Run(Request{
		SkillDir: skill, WorkDir: work, OutputDir: outDir, Mode: ModeDryRun,
		Env:    []string{"FOO=bar", "UNRELATED=1"},
		Limits: Limits{Timeout: 2 * time.Second, MemoryMB: 128, CPUSeconds: 3, MaxOutputKB: 64, MaxProcesses: 8},
	})
	if err != nil {
		t.Fatalf("dry run: %v", err)
	}
	if !res.DryRun || res.Sandboxed || res.Mode != "dry-run" {
		t.Fatalf("unexpected dry-run flags: %+v", res)
	}
	if res.Name != "plan-skill" || res.Version != "0.1.0" || res.ExitCode != 0 {
		t.Fatalf("unexpected identity/exit: %+v", res)
	}
	if res.Plan == nil {
		t.Fatal("dry-run result has no plan")
	}
	p := res.Plan
	if got, want := strings.Join(p.Command, " "), "/bin/sh /skill/skill.sh"; got != want {
		t.Errorf("command = %q, want %q", got, want)
	}
	if got, want := strings.Join(p.ReadFiles, ","), "data/a.txt,data/sub/b.txt"; got != want {
		t.Errorf("read files = %q, want %q", got, want)
	}
	if got, want := strings.Join(p.WritePaths, ","), "out"; got != want {
		t.Errorf("write paths = %q, want %q", got, want)
	}
	if got, want := strings.Join(p.NetworkHosts, ","), "api.example.com:443"; got != want {
		t.Errorf("network hosts = %q, want %q", got, want)
	}
	foundFOO := false
	for _, name := range p.Environment {
		if name == "FOO" {
			foundFOO = true
		}
		if name == "UNRELATED" {
			t.Errorf("undeclared environment variable UNRELATED is in the plan")
		}
	}
	if !foundFOO {
		t.Errorf("declared env FOO missing from plan environment %v", p.Environment)
	}
	if p.TimeoutMS != 2000 || p.MemoryMB != 128 || p.CPUSeconds != 3 || p.MaxOutputKB != 64 || p.MaxProcesses != 8 {
		t.Errorf("limits not reflected in plan: %+v", p)
	}
	if len(res.Warnings) != 0 {
		t.Errorf("unexpected warnings: %v", res.Warnings)
	}
	if p.OutputDir == "" || p.WorkDir == "" || p.SkillDir == "" {
		t.Errorf("plan paths missing: %+v", p)
	}
}

func TestDryRunWarnsForMissingEnvironment(t *testing.T) {
	perms := manifest.Permissions{Shell: true, Env: []string{"NOT_SET_ANYWHERE"}}
	skill := writeTestSkill(t, "env-skill", "skill.sh", "#!/bin/sh\n", perms)
	res, err := Run(Request{SkillDir: skill, WorkDir: t.TempDir(), OutputDir: t.TempDir(), Mode: ModeDryRun})
	if err != nil {
		t.Fatalf("dry run: %v", err)
	}
	if len(res.Warnings) == 0 || !strings.Contains(strings.Join(res.Warnings, " "), "NOT_SET_ANYWHERE") {
		t.Errorf("expected warning for missing env var, got %v", res.Warnings)
	}
	for _, name := range res.Plan.Environment {
		if name == "NOT_SET_ANYWHERE" {
			t.Errorf("unset env var should not appear in plan environment")
		}
	}
}

func TestRunRejectsBadRequests(t *testing.T) {
	perms := manifest.Permissions{Shell: true}
	skill := writeTestSkill(t, "bad-skill", "skill.sh", "#!/bin/sh\nexit 0\n", perms)
	work := writeWork(t, map[string]string{"data/in.txt": "x"})
	outDir := t.TempDir()
	valid := Request{SkillDir: skill, WorkDir: work, OutputDir: outDir, Mode: ModeDryRun}

	t.Run("missing manifest", func(t *testing.T) {
		req := valid
		req.SkillDir = t.TempDir()
		if _, err := Run(req); err == nil || !strings.Contains(err.Error(), "skillguard.json") {
			t.Fatalf("expected manifest error, got %v", err)
		}
	})
	t.Run("unknown mode", func(t *testing.T) {
		req := valid
		req.Mode = Mode("warp")
		if _, err := Run(req); err == nil || !strings.Contains(err.Error(), "unknown run mode") {
			t.Fatalf("expected mode error, got %v", err)
		}
	})
	t.Run("empty skill dir", func(t *testing.T) {
		req := valid
		req.SkillDir = ""
		if _, err := Run(req); err == nil {
			t.Fatal("expected error for empty skill dir")
		}
	})
	t.Run("missing work dir", func(t *testing.T) {
		req := valid
		req.WorkDir = filepath.Join(t.TempDir(), "does-not-exist")
		if _, err := Run(req); err == nil || !strings.Contains(err.Error(), "work directory") {
			t.Fatalf("expected work directory error, got %v", err)
		}
	})
	t.Run("work path is a file", func(t *testing.T) {
		f := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		req := valid
		req.WorkDir = f
		if _, err := Run(req); err == nil || !strings.Contains(err.Error(), "not a directory") {
			t.Fatalf("expected not-a-directory error, got %v", err)
		}
	})
	limits := []struct {
		name string
		l    Limits
	}{
		{"timeout too small", Limits{Timeout: 50 * time.Millisecond}},
		{"timeout too large", Limits{Timeout: 11 * time.Minute}},
		{"memory too small", Limits{MemoryMB: 8}},
		{"memory too large", Limits{MemoryMB: 9000}},
		{"cpu too large", Limits{CPUSeconds: 601}},
		{"output too small", Limits{MaxOutputKB: 1}},
		{"processes too large", Limits{MaxProcesses: 5000}},
	}
	for _, tc := range limits {
		t.Run(tc.name, func(t *testing.T) {
			req := valid
			req.Limits = tc.l
			if _, err := Run(req); err == nil {
				t.Fatalf("expected limit error for %+v", tc.l)
			}
		})
	}
	t.Run("too many args", func(t *testing.T) {
		req := valid
		req.Args = make([]string, 65)
		if _, err := Run(req); err == nil || !strings.Contains(err.Error(), "too many") {
			t.Fatalf("expected argument count error, got %v", err)
		}
	})
	t.Run("NUL arg", func(t *testing.T) {
		req := valid
		req.Args = []string{"bad\x00arg"}
		if _, err := Run(req); err == nil || !strings.Contains(err.Error(), "NUL") {
			t.Fatalf("expected NUL error, got %v", err)
		}
	})
	t.Run("long arg", func(t *testing.T) {
		req := valid
		req.Args = []string{strings.Repeat("a", 4097)}
		if _, err := Run(req); err == nil {
			t.Fatal("expected long argument error")
		}
	})
}

func TestEntrypointRules(t *testing.T) {
	t.Run("shell entrypoint needs shell permission", func(t *testing.T) {
		skill := writeTestSkill(t, "no-shell", "skill.sh", "#!/bin/sh\necho hi\n", manifest.Permissions{})
		_, err := Run(Request{SkillDir: skill, WorkDir: t.TempDir(), OutputDir: t.TempDir(), Mode: ModeDryRun})
		if err == nil || !strings.Contains(err.Error(), "permissions.shell") {
			t.Fatalf("expected shell permission error, got %v", err)
		}
	})
	t.Run("unsupported entrypoint", func(t *testing.T) {
		skill := writeTestSkill(t, "ruby-skill", "main.rb", "puts 'hi'\n", manifest.Permissions{})
		_, err := Run(Request{SkillDir: skill, WorkDir: t.TempDir(), OutputDir: t.TempDir(), Mode: ModeDryRun})
		if err == nil || !strings.Contains(err.Error(), "unsupported entrypoint") {
			t.Fatalf("expected unsupported entrypoint error, got %v", err)
		}
	})
	t.Run("entrypoint not in files", func(t *testing.T) {
		skill := writeTestSkill(t, "mismatch", "skill.sh", "#!/bin/sh\n", manifest.Permissions{Shell: true})
		// Point the manifest at a file that is not listed in files.
		raw, err := os.ReadFile(filepath.Join(skill, manifest.FileName))
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		m["entrypoint"] = "other.sh"
		out, _ := json.Marshal(m)
		if err := os.WriteFile(filepath.Join(skill, manifest.FileName), out, 0o644); err != nil {
			t.Fatal(err)
		}
		_, err = Run(Request{SkillDir: skill, WorkDir: t.TempDir(), OutputDir: t.TempDir(), Mode: ModeDryRun})
		if err == nil || !strings.Contains(err.Error(), "entrypoint") {
			t.Fatalf("expected entrypoint error, got %v", err)
		}
	})
	t.Run("python entrypoint plans interpreter", func(t *testing.T) {
		skill := writeTestSkill(t, "py-skill", "main.py", "print('hi')\n", manifest.Permissions{})
		res, err := Run(Request{SkillDir: skill, WorkDir: t.TempDir(), OutputDir: t.TempDir(), Mode: ModeDryRun})
		if err != nil {
			t.Fatalf("dry run python: %v", err)
		}
		if got, want := strings.Join(res.Plan.Command, " "), "/usr/bin/python3 /skill/main.py"; got != want {
			t.Errorf("command = %q, want %q", got, want)
		}
	})
}

func TestResolveNetwork(t *testing.T) {
	t.Run("ip and port", func(t *testing.T) {
		r, err := resolveNetwork([]string{"127.0.0.1:8443"})
		if err != nil {
			t.Fatalf("resolve: %v", err)
		}
		if got, want := strings.Join(r.endpoints, ","), "127.0.0.1:8443"; got != want {
			t.Errorf("endpoints = %q, want %q", got, want)
		}
		if len(r.displayHosts) != 1 || r.displayHosts[0] != "127.0.0.1:8443" {
			t.Errorf("display hosts = %v", r.displayHosts)
		}
	})
	t.Run("default port is 443", func(t *testing.T) {
		r, err := resolveNetwork([]string{"127.0.0.1"})
		if err != nil {
			t.Fatalf("resolve: %v", err)
		}
		if got, want := strings.Join(r.endpoints, ","), "127.0.0.1:443"; got != want {
			t.Errorf("endpoints = %q, want %q", got, want)
		}
	})
	t.Run("localhost resolves to loopback", func(t *testing.T) {
		r, err := resolveNetwork([]string{"localhost:9000"})
		if err != nil {
			t.Fatalf("resolve localhost: %v", err)
		}
		if len(r.endpoints) == 0 || !strings.Contains(strings.Join(r.endpoints, ","), "127.0.0.1:9000") {
			t.Errorf("localhost endpoints = %v", r.endpoints)
		}
		lines := strings.Join(r.hostsLines(), "\n")
		if !strings.Contains(lines, "127.0.0.1 localhost") || !strings.Contains(lines, "localhost") {
			t.Errorf("hosts lines missing localhost: %q", lines)
		}
	})
	t.Run("wildcards rejected", func(t *testing.T) {
		for _, entry := range []string{"*", "*:443", "*.example.com", "*.example.com:443"} {
			if _, err := resolveNetwork([]string{entry}); err == nil {
				t.Errorf("expected wildcard %q to be rejected", entry)
			}
		}
	})
	t.Run("invalid entry rejected", func(t *testing.T) {
		if _, err := resolveNetwork([]string{"bad host"}); err == nil {
			t.Error("expected invalid entry error")
		}
	})
	t.Run("empty", func(t *testing.T) {
		r, err := resolveNetwork(nil)
		if err != nil || len(r.endpoints) != 0 {
			t.Errorf("empty network should resolve to nothing: %+v, %v", r, err)
		}
	})
}

func TestBuildEnvAllowlist(t *testing.T) {
	perms := &manifest.Permissions{Env: []string{"FOO", "PATH", "LD_PRELOAD", "MISSING", "BAD"}}
	host := []string{"FOO=bar", "PATH=/evil", "LD_PRELOAD=/tmp/x.so", "BAD=a\x00b", "EXTRA=no"}
	env, names, warnings := buildEnv(perms, host)
	joined := strings.Join(env, "\n")
	if !strings.Contains(joined, "FOO=bar") {
		t.Errorf("declared FOO not passed: %v", env)
	}
	if strings.Contains(joined, "PATH=/evil") || !strings.Contains(joined, "PATH="+fixedPath) {
		t.Errorf("host PATH must not override fixed PATH: %v", env)
	}
	if strings.Contains(joined, "LD_PRELOAD") {
		t.Errorf("blocked loader env var was passed: %v", env)
	}
	if strings.Contains(joined, "EXTRA") {
		t.Errorf("undeclared env var was passed: %v", env)
	}
	if strings.Contains(joined, "BAD=") {
		t.Errorf("NUL-containing env var was passed: %v", env)
	}
	joinedNames := "," + strings.Join(names, ",") + ","
	for _, want := range []string{"FOO", "PATH"} {
		if !strings.Contains(joinedNames, ","+want+",") {
			t.Errorf("name %s missing from plan environment: %v", want, names)
		}
	}
	for _, forbidden := range []string{"LD_PRELOAD", "MISSING", "BAD", "EXTRA"} {
		if strings.Contains(joinedNames, ","+forbidden+",") {
			t.Errorf("name %s should not be in plan environment: %v", forbidden, names)
		}
	}
	w := strings.Join(warnings, " | ")
	for _, want := range []string{"PATH", "LD_PRELOAD", "MISSING", "BAD"} {
		if !strings.Contains(w, want) {
			t.Errorf("expected warning mentioning %s, got %q", want, w)
		}
	}
}

func TestAutoModeNeverExecutesOnDryRun(t *testing.T) {
	perms := manifest.Permissions{Shell: true, Filesystem: manifest.FilesystemPermissions{Write: []string{"out/**"}}}
	script := "#!/bin/sh\nmkdir -p out\necho ran > out/marker.txt\n"
	skill := writeTestSkill(t, "touchy", "skill.sh", script, perms)
	outDir := t.TempDir()
	res, err := Run(Request{SkillDir: skill, WorkDir: writeWork(t, nil), OutputDir: outDir, Mode: ModeAuto})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	marker := filepath.Join(outDir, "out", "marker.txt")
	if res.DryRun {
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Fatalf("dry run executed the skill (marker exists)")
		}
		if len(res.OutputFiles) != 0 {
			t.Errorf("dry run produced output files: %v", res.OutputFiles)
		}
		if res.ExitCode != 0 {
			t.Errorf("dry run exit code = %d, want 0", res.ExitCode)
		}
		if !strings.Contains(strings.Join(res.Warnings, " "), "sandbox unavailable") {
			t.Errorf("dry-run fallback should explain why: %v", res.Warnings)
		}
		return
	}
	// A real sandbox run must have produced the declared output file.
	if !res.Sandboxed {
		t.Fatalf("non-dry-run result is not sandboxed: %+v", res)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("sandbox reported a real run but marker is missing: %v (stdout=%q stderr=%q)", err, res.Stdout, res.Stderr)
	}
}

func TestSandboxRunsWithEnforcedPermissions(t *testing.T) {
	requireSandbox(t)
	script := `#!/bin/sh
set -u
echo "input=$(cat data/input.txt)"
echo "foo=${FOO:-unset}"
echo "ld=${LD_PRELOAD:-unset}"
if [ -e secret.txt ]; then echo "LEAK=yes"; else echo "LEAK=no"; fi
if echo bad > escape.txt 2>/dev/null; then echo "ESCAPE=yes"; else echo "ESCAPE=no"; fi
mkdir -p out
echo "result ok" > out/result.txt
echo "stderr line" >&2
`
	perms := manifest.Permissions{
		Shell:      true,
		Filesystem: manifest.FilesystemPermissions{Read: []string{"data/**"}, Write: []string{"out/**"}},
		Env:        []string{"FOO", "LD_PRELOAD", "NOT_SET"},
	}
	skill := writeTestSkill(t, "sandbox-ok", "skill.sh", script, perms)
	work := writeWork(t, map[string]string{"data/input.txt": "hello data\n", "secret.txt": "top secret\n"})
	outDir := t.TempDir()
	res, err := Run(Request{
		SkillDir: skill, WorkDir: work, OutputDir: outDir, Mode: ModeAuto,
		Env:    []string{"FOO=bar", "LD_PRELOAD=/tmp/evil.so", "SECRET_TOKEN=should-not-leak"},
		Limits: Limits{Timeout: 10 * time.Second, MemoryMB: 256, CPUSeconds: 5, MaxOutputKB: 64, MaxProcesses: 32},
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.DryRun || !res.Sandboxed || res.Mode != "linux-namespaces" {
		t.Fatalf("expected real sandbox run, got mode=%s dryRun=%v sandboxed=%v warnings=%v", res.Mode, res.DryRun, res.Sandboxed, res.Warnings)
	}
	if res.ExitCode != 0 {
		t.Fatalf("skill exited %d, stdout=%q stderr=%q", res.ExitCode, res.Stdout, res.Stderr)
	}
	for _, want := range []string{"input=hello data", "foo=bar", "ld=unset", "LEAK=no", "ESCAPE=no"} {
		if !strings.Contains(res.Stdout, want) {
			t.Errorf("stdout missing %q:\n%s", want, res.Stdout)
		}
	}
	if strings.Contains(res.Stdout, "top secret") || strings.Contains(res.Stdout, "should-not-leak") || strings.Contains(res.Stdout, "LEAK=yes") || strings.Contains(res.Stdout, "ESCAPE=yes") {
		t.Errorf("sandbox leaked undeclared data or allowed undeclared write:\n%s", res.Stdout)
	}
	if !strings.Contains(res.Stderr, "stderr line") {
		t.Errorf("stderr not captured: %q", res.Stderr)
	}
	if got, want := strings.Join(res.OutputFiles, ","), "out/result.txt"; got != want {
		t.Errorf("output files = %q, want %q (warnings: %v)", got, want, res.Warnings)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "out", "result.txt"))
	if err != nil {
		t.Fatalf("output file not collected: %v", err)
	}
	if strings.TrimSpace(string(data)) != "result ok" {
		t.Errorf("output content = %q", data)
	}
	if _, err := os.Stat(filepath.Join(outDir, "out", "link.txt")); !os.IsNotExist(err) {
		t.Errorf("unexpected file in output directory")
	}
	w := strings.Join(res.Warnings, " | ")
	for _, want := range []string{"LD_PRELOAD", "NOT_SET"} {
		if !strings.Contains(w, want) {
			t.Errorf("expected runner warning mentioning %s, got %q", want, w)
		}
	}
	if res.DurationMS < 0 {
		t.Errorf("negative duration")
	}
}

func TestSandboxExitCodeTimeoutAndTruncation(t *testing.T) {
	requireSandbox(t)
	perms := manifest.Permissions{Shell: true}
	t.Run("nonzero exit code", func(t *testing.T) {
		skill := writeTestSkill(t, "exit7", "skill.sh", "#!/bin/sh\necho failing\nexit 7\n", perms)
		res, err := Run(Request{SkillDir: skill, WorkDir: writeWork(t, nil), Mode: ModeAuto, Limits: Limits{Timeout: 5 * time.Second}})
		if err != nil {
			t.Fatalf("run: %v", err)
		}
		if res.DryRun {
			t.Skip("sandbox unavailable")
		}
		if res.ExitCode != 7 {
			t.Errorf("exit code = %d, want 7 (stderr=%q)", res.ExitCode, res.Stderr)
		}
		if !strings.Contains(res.Stdout, "failing") {
			t.Errorf("stdout = %q", res.Stdout)
		}
	})
	t.Run("wall clock timeout kills skill", func(t *testing.T) {
		skill := writeTestSkill(t, "slow", "skill.sh", "#!/bin/sh\necho start\nsleep 5\necho never\n", perms)
		start := time.Now()
		res, err := Run(Request{SkillDir: skill, WorkDir: writeWork(t, nil), Mode: ModeAuto, Limits: Limits{Timeout: 400 * time.Millisecond}})
		if err != nil {
			t.Fatalf("run: %v", err)
		}
		if res.DryRun {
			t.Skip("sandbox unavailable")
		}
		if !res.TimedOut {
			t.Errorf("expected TimedOut=true (exit=%d stdout=%q warnings=%v)", res.ExitCode, res.Stdout, res.Warnings)
		}
		if strings.Contains(res.Stdout, "never") {
			t.Errorf("skill kept running after timeout: %q", res.Stdout)
		}
		if elapsed := time.Since(start); elapsed > 4*time.Second {
			t.Errorf("timeout took too long: %s", elapsed)
		}
		if !strings.Contains(strings.Join(res.Warnings, " "), "wall-clock") {
			t.Errorf("expected timeout warning, got %v", res.Warnings)
		}
	})
	t.Run("output truncation", func(t *testing.T) {
		skill := writeTestSkill(t, "chatty", "skill.sh", "#!/bin/sh\ni=0\nwhile [ $i -lt 400 ]; do echo '0123456789012345678901234567890123456789'; i=$((i+1)); done\n", perms)
		res, err := Run(Request{SkillDir: skill, WorkDir: writeWork(t, nil), Mode: ModeAuto, Limits: Limits{Timeout: 5 * time.Second, MaxOutputKB: 4}})
		if err != nil {
			t.Fatalf("run: %v", err)
		}
		if res.DryRun {
			t.Skip("sandbox unavailable")
		}
		if !res.Truncated {
			t.Errorf("expected Truncated=true for %d bytes of stdout", len(res.Stdout))
		}
		if len(res.Stdout) > 4*1024+1024 {
			t.Errorf("stdout not bounded: %d bytes", len(res.Stdout))
		}
	})
}

func TestSandboxSkipsSymlinksAndSpecialOutput(t *testing.T) {
	requireSandbox(t)
	script := `#!/bin/sh
mkdir -p out
echo real > out/real.txt
ln -s /etc/passwd out/link.txt
`
	perms := manifest.Permissions{Shell: true, Filesystem: manifest.FilesystemPermissions{Write: []string{"out/**"}}}
	skill := writeTestSkill(t, "linky", "skill.sh", script, perms)
	outDir := t.TempDir()
	res, err := Run(Request{SkillDir: skill, WorkDir: t.TempDir(), OutputDir: outDir, Mode: ModeAuto, Limits: Limits{Timeout: 5 * time.Second}})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.DryRun {
		t.Skip("sandbox unavailable")
	}
	if res.ExitCode != 0 {
		t.Fatalf("exit=%d stderr=%q", res.ExitCode, res.Stderr)
	}
	if got, want := strings.Join(res.OutputFiles, ","), "out/real.txt"; got != want {
		t.Errorf("output files = %q, want %q (warnings=%v)", got, want, res.Warnings)
	}
	if _, err := os.Lstat(filepath.Join(outDir, "out", "link.txt")); !os.IsNotExist(err) {
		t.Errorf("symlink was copied into the output directory")
	}
	if !strings.Contains(strings.Join(res.Warnings, " "), "symlink") {
		t.Errorf("expected symlink warning, got %v", res.Warnings)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "out", "real.txt"))
	if err != nil || strings.TrimSpace(string(data)) != "real" {
		t.Errorf("real output file: %q, %v", data, err)
	}
}

func TestSandboxPythonSkill(t *testing.T) {
	requireSandbox(t)
	script := `import json, pathlib
src = json.loads(pathlib.Path("data/in.json").read_text())
out = pathlib.Path("out"); out.mkdir(exist_ok=True)
(out / "out.json").write_text(json.dumps({"doubled": src["n"] * 2, "env": __import__("os").environ.get("MODE", "unset")}))
print("python ok")
`
	perms := manifest.Permissions{
		Filesystem: manifest.FilesystemPermissions{Read: []string{"data/**"}, Write: []string{"out/**"}},
		Env:        []string{"MODE"},
	}
	skill := writeTestSkill(t, "py-double", "main.py", script, perms)
	work := writeWork(t, map[string]string{"data/in.json": `{"n": 21}`})
	outDir := t.TempDir()
	res, err := Run(Request{SkillDir: skill, WorkDir: work, OutputDir: outDir, Mode: ModeAuto, Env: []string{"MODE=test"}, Limits: Limits{Timeout: 10 * time.Second, MemoryMB: 512}})
	if err != nil {
		t.Fatalf("run python: %v", err)
	}
	if res.DryRun {
		t.Skip("sandbox unavailable")
	}
	if res.ExitCode != 0 {
		t.Fatalf("python skill exit=%d stdout=%q stderr=%q", res.ExitCode, res.Stdout, res.Stderr)
	}
	if !strings.Contains(res.Stdout, "python ok") {
		t.Errorf("stdout = %q", res.Stdout)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "out", "out.json"))
	if err != nil {
		t.Fatalf("python output not collected (files=%v warnings=%v): %v", res.OutputFiles, res.Warnings, err)
	}
	var got struct {
		Doubled int    `json:"doubled"`
		Env     string `json:"env"`
	}
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("decode python output: %v (%q)", err, data)
	}
	if got.Doubled != 42 || got.Env != "test" {
		t.Errorf("python output = %+v, want doubled=42 env=test", got)
	}
}

func TestPlanWorkNormalizesWriteBases(t *testing.T) {
	perms := &manifest.Permissions{Filesystem: manifest.FilesystemPermissions{Write: []string{"out/**", "out/sub/**", "reports/*.md"}}}
	work := writeWork(t, map[string]string{"out/a.txt": "a", "out/sub/b.txt": "b"})
	wp, err := planWork(perms, work)
	if err != nil {
		t.Fatalf("planWork: %v", err)
	}
	sort.Strings(wp.writeBases)
	if got, want := strings.Join(wp.writeBases, ","), "out,reports"; got != want {
		t.Errorf("write bases = %q, want %q", got, want)
	}
	if len(wp.readFiles) != 0 {
		t.Errorf("unexpected read files: %v", wp.readFiles)
	}
}

func TestPlanWorkRejectsTooManyReadFiles(t *testing.T) {
	dir := t.TempDir()
	many := filepath.Join(dir, "many")
	if err := os.MkdirAll(many, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < maxWorkFiles+1; i++ {
		name := filepath.Join(many, "f"+time.Duration(i).String()+".txt")
		if err := os.WriteFile(name, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	perms := &manifest.Permissions{Filesystem: manifest.FilesystemPermissions{Read: []string{"many/**"}}}
	if _, err := planWork(perms, dir); err == nil || !strings.Contains(err.Error(), "narrow filesystem.read") {
		t.Fatalf("expected too-many-files error, got %v", err)
	}
}
