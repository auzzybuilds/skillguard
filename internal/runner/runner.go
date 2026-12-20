// Package runner executes skills with their declared permissions enforced.
// On Linux/amd64 it uses user namespaces, a chroot-like pivot root, resource
// limits and a seccomp filter; when that is unavailable it returns a dry-run
// plan instead of running code without isolation.
package runner

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/verkstaddev/skillguard/internal/glob"
	"github.com/verkstaddev/skillguard/internal/manifest"
	"github.com/verkstaddev/skillguard/internal/skillfs"
)

// Mode selects how a skill runs.
type Mode string

const (
	// ModeAuto uses the full sandbox when available and falls back to dry-run.
	ModeAuto Mode = "auto"
	// ModeSandbox requires the full sandbox and fails when it is unavailable.
	ModeSandbox Mode = "sandbox"
	// ModeDryRun only validates and prints the execution plan.
	ModeDryRun Mode = "dry-run"
)

const (
	defaultTimeout     = 10 * time.Second
	defaultMemoryMB    = 256
	defaultCPUSeconds  = 5
	defaultOutputKB    = 256
	defaultMaxProcs    = 64
	maxWorkFiles       = 2000
	maxWorkBytes       = 64 << 20
	maxOutputBytes     = 128 << 20
	maxOutputFiles     = 5000
	fixedPath          = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	outputSuccessLimit = 1 << 20
)

// Limits are the resource limits for one run. Zero values use defaults.
type Limits struct {
	Timeout      time.Duration `json:"timeout"`
	MemoryMB     int           `json:"memoryMb"`
	CPUSeconds   int           `json:"cpuSeconds"`
	MaxOutputKB  int           `json:"maxOutputKb"`
	MaxProcesses int           `json:"maxProcesses"`
}

// DefaultLimits returns the runner's default limits.
func DefaultLimits() Limits {
	return Limits{Timeout: defaultTimeout, MemoryMB: defaultMemoryMB, CPUSeconds: defaultCPUSeconds, MaxOutputKB: defaultOutputKB, MaxProcesses: defaultMaxProcs}
}

// Request is one sandboxed run of an installed or local skill directory.
type Request struct {
	SkillDir  string
	Args      []string
	WorkDir   string
	OutputDir string
	Mode      Mode
	Limits    Limits
	Env       []string
}

// Plan describes what a run would do. Dry-run results include a Plan.
type Plan struct {
	Mode         string   `json:"mode"`
	Command      []string `json:"command"`
	SkillDir     string   `json:"skillDir"`
	WorkDir      string   `json:"workDir"`
	OutputDir    string   `json:"outputDir,omitempty"`
	ReadFiles    []string `json:"readFiles"`
	WritePaths   []string `json:"writePaths"`
	NetworkHosts []string `json:"networkHosts"`
	Environment  []string `json:"environment"`
	TimeoutMS    int64    `json:"timeoutMs"`
	MemoryMB     int      `json:"memoryMb"`
	CPUSeconds   int      `json:"cpuSeconds"`
	MaxOutputKB  int      `json:"maxOutputKb"`
	MaxProcesses int      `json:"maxProcesses"`
}

// Result is the outcome of a run or dry-run.
type Result struct {
	Name           string   `json:"name"`
	Version        string   `json:"version"`
	Entrypoint     string   `json:"entrypoint"`
	Mode           string   `json:"mode"` // linux-namespaces or dry-run
	DryRun         bool     `json:"dryRun"`
	Sandboxed      bool     `json:"sandboxed"`
	ExitCode       int      `json:"exitCode"`
	Stdout         string   `json:"stdout"`
	Stderr         string   `json:"stderr"`
	Truncated      bool     `json:"truncated"`
	TimedOut       bool     `json:"timedOut"`
	DurationMS     int64    `json:"durationMs"`
	OutputFiles    []string `json:"outputFiles"`
	NetworkAllowed []string `json:"networkAllowed"`
	Warnings       []string `json:"warnings,omitempty"`
	Plan           *Plan    `json:"plan,omitempty"`
}

// Run validates the skill, prepares its declared filesystem and network
// permissions, and executes it in the selected mode.
func Run(req Request) (Result, error) {
	mode := req.Mode
	if mode == "" {
		mode = ModeAuto
	}
	switch mode {
	case ModeAuto, ModeSandbox, ModeDryRun:
	default:
		return Result{}, fmt.Errorf("unknown run mode %q (use auto, sandbox or dry-run)", mode)
	}
	limits, err := sanitizeLimits(req.Limits)
	if err != nil {
		return Result{}, err
	}
	if req.SkillDir == "" {
		return Result{}, errors.New("skill directory is empty")
	}
	skillDir, err := filepath.Abs(req.SkillDir)
	if err != nil {
		return Result{}, fmt.Errorf("resolve skill directory: %w", err)
	}
	m, manifestBytes, err := skillfs.LoadManifest(skillDir)
	if err != nil {
		return Result{}, err
	}
	if err := m.Validate(); err != nil {
		return Result{}, fmt.Errorf("manifest is not runnable: %w", err)
	}
	if len(m.Files) == 0 {
		return Result{}, errors.New("manifest has no files; run 'skillguard pack' first")
	}
	if m.File(m.Entrypoint) == nil {
		return Result{}, fmt.Errorf("entrypoint %q is not listed in manifest files", m.Entrypoint)
	}
	if err := validateArgs(req.Args); err != nil {
		return Result{}, err
	}
	command, err := buildCommand(skillDir, m)
	if err != nil {
		return Result{}, err
	}
	command = append(command, req.Args...)
	workSource := req.WorkDir
	if workSource == "" {
		workSource = "."
	}
	workSource, err = filepath.Abs(workSource)
	if err != nil {
		return Result{}, fmt.Errorf("resolve work directory: %w", err)
	}
	info, err := os.Stat(workSource)
	if err != nil {
		return Result{}, fmt.Errorf("work directory: %w", err)
	}
	if !info.IsDir() {
		return Result{}, fmt.Errorf("work path %q is not a directory", workSource)
	}
	outputDir := req.OutputDir
	if outputDir != "" {
		outputDir, err = filepath.Abs(outputDir)
		if err != nil {
			return Result{}, fmt.Errorf("resolve output directory: %w", err)
		}
	}

	wp, err := planWork(&m.Permissions, workSource)
	if err != nil {
		return Result{}, err
	}
	if len(wp.writeBases) > 0 && outputDir == "" {
		return Result{}, errors.New("skill declares write permissions; an output directory is required")
	}
	env, envNames, envWarnings := buildEnv(&m.Permissions, req.Env)
	plan := &Plan{
		Mode: string(mode), Command: command, SkillDir: skillDir, WorkDir: workSource, OutputDir: outputDir,
		ReadFiles: append([]string{}, wp.readFiles...), WritePaths: append([]string{}, wp.writeBases...),
		NetworkHosts: append([]string{}, m.Permissions.Network...), Environment: envNames,
		TimeoutMS: limits.Timeout.Milliseconds(), MemoryMB: limits.MemoryMB, CPUSeconds: limits.CPUSeconds,
		MaxOutputKB: limits.MaxOutputKB, MaxProcesses: limits.MaxProcesses,
	}
	res := Result{
		Name: m.Name, Version: m.Version, Entrypoint: m.Entrypoint, OutputFiles: []string{},
		NetworkAllowed: []string{}, Warnings: append([]string{}, envWarnings...),
	}
	markDryRun := func(reason string) Result {
		res.Mode = "dry-run"
		res.DryRun = true
		res.Sandboxed = false
		res.ExitCode = 0
		res.Plan = plan
		if reason != "" {
			res.Warnings = append(res.Warnings, reason)
		}
		res.OutputFiles = []string{}
		return res
	}
	if mode == ModeDryRun {
		return markDryRun(""), nil
	}
	if err := probe(); err != nil {
		if mode == ModeAuto {
			return markDryRun("full sandbox unavailable (" + err.Error() + "); returned dry-run plan instead of running code"), nil
		}
		return Result{}, fmt.Errorf("sandbox unavailable: %w", err)
	}

	resolved, err := resolveNetwork(m.Permissions.Network)
	if err != nil {
		return Result{}, err
	}
	plan.NetworkHosts = append([]string{}, resolved.displayHosts...)
	res.NetworkAllowed = append([]string{}, resolved.endpoints...)

	tmp, err := os.MkdirTemp("", "skillguard-run-*")
	if err != nil {
		return Result{}, fmt.Errorf("create run directory: %w", err)
	}
	defer os.RemoveAll(tmp)
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		return Result{}, err
	}
	if err := stageReadFiles(workSource, workDir, wp.readFiles); err != nil {
		return Result{}, err
	}
	// Stage the skill payload inside the run directory. Bind-mounting the
	// original directory fails when it lives on a mount the user namespace does
	// not own (for example a separate workspace volume).
	stagedSkill := filepath.Join(tmp, "skill")
	if err := stageSkill(skillDir, stagedSkill, m, manifestBytes); err != nil {
		return Result{}, err
	}
	for _, base := range wp.writeBases {
		if base == "" {
			continue
		}
		dir := filepath.Join(workDir, filepath.FromSlash(base))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return Result{}, fmt.Errorf("create writable work path %q: %w", base, err)
		}
	}
	cfg := sandboxConfig{
		Command: command, SkillDir: stagedSkill, WorkDir: workDir, RootfsParent: tmp,
		RWPaths: append([]string{}, wp.writeBases...), WorkWritableAll: len(wp.writeBases) == 1 && wp.writeBases[0] == "",
		Env: env, AllowedEndpoints: resolved.endpoints, Hosts: resolved.hostsLines(),
		MemoryMB: limits.MemoryMB, CPUSeconds: limits.CPUSeconds, MaxProcesses: limits.MaxProcesses,
		Timeout: limits.Timeout, MaxOutputBytes: limits.MaxOutputKB * 1024, NetworkIsolated: len(resolved.endpoints) == 0,
	}
	out, err := runSandbox(cfg)
	if err != nil {
		return Result{}, err
	}
	res.Mode = "linux-namespaces"
	res.Sandboxed = true
	res.ExitCode = out.exitCode
	res.Stdout = out.stdout
	res.Stderr = out.stderr
	res.Truncated = out.truncated
	res.TimedOut = out.timedOut
	res.DurationMS = out.duration.Milliseconds()
	if out.timedOut {
		res.Warnings = append(res.Warnings, fmt.Sprintf("run exceeded the %s wall-clock limit and was killed", limits.Timeout))
	}
	if len(wp.writeBases) > 0 {
		files, warns, cerr := collectOutputs(workDir, outputDir, wp.writeBases)
		res.Warnings = append(res.Warnings, warns...)
		if cerr != nil {
			return res, cerr
		}
		res.OutputFiles = files
	}
	return res, nil
}

func sanitizeLimits(l Limits) (Limits, error) {
	d := DefaultLimits()
	if l.Timeout == 0 {
		l.Timeout = d.Timeout
	}
	if l.MemoryMB == 0 {
		l.MemoryMB = d.MemoryMB
	}
	if l.CPUSeconds == 0 {
		l.CPUSeconds = d.CPUSeconds
	}
	if l.MaxOutputKB == 0 {
		l.MaxOutputKB = d.MaxOutputKB
	}
	if l.MaxProcesses == 0 {
		l.MaxProcesses = d.MaxProcesses
	}
	switch {
	case l.Timeout < 100*time.Millisecond || l.Timeout > 10*time.Minute:
		return l, errors.New("timeout must be between 100ms and 10m")
	case l.MemoryMB < 16 || l.MemoryMB > 8192:
		return l, errors.New("memory limit must be between 16 and 8192 MB")
	case l.CPUSeconds < 1 || l.CPUSeconds > 600:
		return l, errors.New("CPU limit must be between 1 and 600 seconds")
	case l.MaxOutputKB < 4 || l.MaxOutputKB > 10240:
		return l, errors.New("output limit must be between 4 and 10240 KB")
	case l.MaxProcesses < 1 || l.MaxProcesses > 4096:
		return l, errors.New("process limit must be between 1 and 4096")
	}
	return l, nil
}

func validateArgs(args []string) error {
	if len(args) > 64 {
		return errors.New("too many skill arguments (max 64)")
	}
	for i, a := range args {
		if len(a) > 4096 {
			return fmt.Errorf("skill argument %d is longer than 4096 bytes", i)
		}
		if strings.ContainsRune(a, 0) {
			return fmt.Errorf("skill argument %d contains a NUL byte", i)
		}
	}
	return nil
}

// buildCommand maps the declared entrypoint to an interpreter or executable
// inside the sandbox. Shell entrypoints require permissions.shell = true.
func buildCommand(skillDir string, m *manifest.Manifest) ([]string, error) {
	ep := m.Entrypoint
	inside := "/skill/" + ep
	ext := strings.ToLower(path.Ext(ep))
	data, err := os.ReadFile(filepath.Join(skillDir, filepath.FromSlash(ep)))
	if err != nil {
		return nil, fmt.Errorf("read entrypoint %q: %w", ep, err)
	}
	firstLine := ""
	if i := strings.IndexByte(string(data), '\n'); i >= 0 {
		firstLine = strings.TrimSpace(string(data[:i]))
	} else {
		firstLine = strings.TrimSpace(string(data))
	}
	shebang := ""
	if strings.HasPrefix(firstLine, "#!") {
		shebang = strings.TrimSpace(strings.TrimPrefix(firstLine, "#!"))
	}
	fields := strings.Fields(shebang)
	interp := ""
	if len(fields) > 0 {
		interp = path.Base(fields[0])
		if interp == "env" && len(fields) > 1 {
			interp = path.Base(fields[1])
		}
	}
	shell := ext == ".sh" || ext == ".bash" || ext == ".zsh" || ext == ".ksh" || ext == ".ash" ||
		interp == "sh" || interp == "bash" || interp == "dash" || interp == "zsh" || interp == "ksh" || interp == "ash"
	if shell {
		if !m.Permissions.Shell {
			return nil, fmt.Errorf("entrypoint %q is a shell script but permissions.shell is false; enable shell access explicitly or use a non-shell entrypoint", ep)
		}
		sh := "/bin/sh"
		if interp == "bash" || ext == ".bash" || strings.Contains(firstLine, "bash") {
			sh = "/bin/bash"
		}
		return []string{sh, inside}, nil
	}
	switch ext {
	case ".py":
		return []string{"/usr/bin/python3", inside}, nil
	case ".js", ".mjs", ".cjs":
		return []string{"/usr/bin/env", "node", inside}, nil
	}
	return nil, fmt.Errorf("unsupported entrypoint %q: use .sh/.bash (with shell permission), .py, .js/.mjs/.cjs", ep)
}

// blockedEnvNames are never passed into the sandbox, even when declared.
var blockedEnvNames = map[string]bool{
	"LD_PRELOAD": true, "LD_LIBRARY_PATH": true, "LD_AUDIT": true, "DYLD_INSERT_LIBRARIES": true,
	"DYLD_LIBRARY_PATH": true, "BASH_ENV": true, "ENV": true, "PYTHONSTARTUP": true, "NODE_OPTIONS": true,
	"PERL5OPT": true, "RUBYOPT": true, "GIT_SSH_COMMAND": true, "IFS": true, "SHELLOPTS": true, "BASHOPTS": true,
	"PROMPT_COMMAND": true, "GCONV_PATH": true, "LOCPATH": true, "HOSTALIASES": true, "RES_OPTIONS": true,
}

var reservedEnv = map[string]bool{"PATH": true, "HOME": true, "TMPDIR": true, "LANG": true, "LC_ALL": true, "TERM": true, "SKILLGUARD_SANDBOX": true}

func buildEnv(perms *manifest.Permissions, hostEnv []string) (env, names []string, warnings []string) {
	env = []string{
		"PATH=" + fixedPath,
		"HOME=/tmp",
		"TMPDIR=/tmp",
		"LANG=C.UTF-8",
		"LC_ALL=C.UTF-8",
		"TERM=dumb",
		"SKILLGUARD_SANDBOX=1",
	}
	names = []string{"HOME", "LANG", "LC_ALL", "PATH", "SKILLGUARD_SANDBOX", "TERM", "TMPDIR"}
	host := map[string]string{}
	for _, kv := range hostEnv {
		if i := strings.IndexByte(kv, '='); i > 0 {
			k := kv[:i]
			if _, exists := host[k]; !exists {
				host[k] = kv[i+1:]
			}
		}
	}
	if perms == nil {
		return env, names, warnings
	}
	for _, name := range perms.Env {
		switch {
		case reservedEnv[name]:
			warnings = append(warnings, fmt.Sprintf("environment variable %s is fixed by the runner and was not taken from the host", name))
		case blockedEnvNames[strings.ToUpper(name)]:
			warnings = append(warnings, fmt.Sprintf("environment variable %s is blocked by the runner because it can inject code", name))
		default:
			val, ok := host[name]
			if !ok {
				warnings = append(warnings, fmt.Sprintf("declared environment variable %s is not set on the host and was not passed", name))
				continue
			}
			if strings.ContainsRune(val, 0) {
				warnings = append(warnings, fmt.Sprintf("declared environment variable %s contains a NUL byte and was not passed", name))
				continue
			}
			env = append(env, name+"="+val)
			names = append(names, name)
		}
	}
	return env, names, warnings
}

type workPlan struct {
	readFiles  []string
	writeBases []string
}

func planWork(perms *manifest.Permissions, workSource string) (workPlan, error) {
	var wp workPlan
	if perms == nil {
		return wp, nil
	}
	// Writable bases.
	allWritable := false
	baseSet := map[string]bool{}
	for _, pat := range perms.Filesystem.Write {
		base := glob.Base(pat)
		if base == "" {
			allWritable = true
			continue
		}
		if err := manifest.ValidateFilePath(base); err != nil {
			return wp, fmt.Errorf("write pattern %q has an unsafe base directory: %w", pat, err)
		}
		baseSet[base] = true
	}
	if allWritable {
		wp.writeBases = []string{""}
	} else {
		bases := make([]string, 0, len(baseSet))
		for b := range baseSet {
			bases = append(bases, b)
		}
		sort.Strings(bases)
		for _, b := range bases {
			nested := false
			for _, kept := range wp.writeBases {
				if kept == "" || strings.HasPrefix(b, kept+"/") {
					nested = true
					break
				}
			}
			if !nested {
				wp.writeBases = append(wp.writeBases, b)
			}
		}
	}
	if len(perms.Filesystem.Read) == 0 {
		return wp, nil
	}
	// Read files: walk once, then match every pattern.
	seen := map[string]bool{}
	err := filepath.WalkDir(workSource, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		relFS, err := filepath.Rel(workSource, p)
		if err != nil {
			return err
		}
		if relFS == "." {
			return nil
		}
		rel := filepath.ToSlash(relFS)
		if d.IsDir() {
			if rel == ".git" || rel == ".skillguard" {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 || !d.Type().IsRegular() {
			return nil
		}
		for _, pat := range perms.Filesystem.Read {
			if glob.Match(pat, rel) {
				if !seen[rel] {
					seen[rel] = true
					wp.readFiles = append(wp.readFiles, rel)
				}
				break
			}
		}
		return nil
	})
	if err != nil {
		return wp, fmt.Errorf("scan work directory: %w", err)
	}
	sort.Strings(wp.readFiles)
	if len(wp.readFiles) > maxWorkFiles {
		return wp, fmt.Errorf("read permissions match %d files (max %d); narrow filesystem.read", len(wp.readFiles), maxWorkFiles)
	}
	return wp, nil
}

// stageSkill copies the manifest and every declared payload file into dst so
// the sandbox mounts only files that were verified against the manifest.
func stageSkill(skillDir, dst string, m *manifest.Manifest, manifestBytes []byte) error {
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return fmt.Errorf("stage skill: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dst, manifest.FileName), manifestBytes, 0o644); err != nil {
		return fmt.Errorf("stage skill manifest: %w", err)
	}
	for _, f := range m.Files {
		if err := manifest.ValidateFilePath(f.Path); err != nil {
			return fmt.Errorf("stage skill file %q: %w", f.Path, err)
		}
		src := filepath.Join(skillDir, filepath.FromSlash(f.Path))
		info, err := os.Lstat(src)
		if err != nil {
			return fmt.Errorf("stage skill file %q: %w", f.Path, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("stage skill file %q: not a regular file", f.Path)
		}
		if info.Size() > manifest.MaxFileSize {
			return fmt.Errorf("stage skill file %q: file is %d bytes (max %d)", f.Path, info.Size(), manifest.MaxFileSize)
		}
		data, err := os.ReadFile(src)
		if err != nil {
			return fmt.Errorf("stage skill file %q: %w", f.Path, err)
		}
		out := filepath.Join(dst, filepath.FromSlash(f.Path))
		if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
			return fmt.Errorf("stage skill file %q: %w", f.Path, err)
		}
		if err := os.WriteFile(out, data, 0o644); err != nil {
			return fmt.Errorf("stage skill file %q: %w", f.Path, err)
		}
	}
	return nil
}

func stageReadFiles(workSource, workDir string, files []string) error {
	var total int64
	for _, rel := range files {
		src := filepath.Join(workSource, filepath.FromSlash(rel))
		info, err := os.Lstat(src)
		if err != nil {
			return fmt.Errorf("stage %q: %w", rel, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("stage %q: not a regular file", rel)
		}
		if info.Size() > manifest.MaxFileSize {
			return fmt.Errorf("stage %q: file is %d bytes (max %d)", rel, info.Size(), manifest.MaxFileSize)
		}
		total += info.Size()
		if total > maxWorkBytes {
			return fmt.Errorf("declared read files exceed %d bytes; narrow filesystem.read", maxWorkBytes)
		}
		data, err := os.ReadFile(src)
		if err != nil {
			return fmt.Errorf("stage %q: %w", rel, err)
		}
		dst := filepath.Join(workDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return fmt.Errorf("stage %q: %w", rel, err)
		}
		if err := os.WriteFile(dst, data, 0o644); err != nil {
			return fmt.Errorf("stage %q: %w", rel, err)
		}
	}
	return nil
}

// collectOutputs copies declared writable trees from the sandbox work
// directory to the host output directory. Symlinks and special files are
// skipped so a skill can never link host paths into the output.
func collectOutputs(workDir, outputDir string, bases []string) ([]string, []string, error) {
	var out []string
	var warnings []string
	seen := map[string]bool{}
	var totalBytes int64
	for _, base := range bases {
		srcRoot := workDir
		if base != "" {
			srcRoot = filepath.Join(workDir, filepath.FromSlash(base))
		}
		if _, err := os.Lstat(srcRoot); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, warnings, fmt.Errorf("read output path %q: %w", base, err)
		}
		err := filepath.WalkDir(srcRoot, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			relFS, err := filepath.Rel(srcRoot, p)
			if err != nil {
				return err
			}
			if relFS == "." {
				return nil
			}
			relWithin := filepath.ToSlash(relFS)
			relOut := relWithin
			if base != "" {
				relOut = path.Join(base, relWithin)
			}
			if err := manifest.ValidateFilePath(relOut); err != nil {
				warnings = append(warnings, fmt.Sprintf("skipped unsafe output path %q", relOut))
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			if info.Mode()&os.ModeSymlink != 0 {
				warnings = append(warnings, fmt.Sprintf("skipped symlink in output: %s", relOut))
				return nil
			}
			if d.IsDir() {
				return nil
			}
			if !info.Mode().IsRegular() {
				warnings = append(warnings, fmt.Sprintf("skipped special file in output: %s", relOut))
				return nil
			}
			totalBytes += info.Size()
			if totalBytes > maxOutputBytes {
				return fmt.Errorf("output exceeds %d bytes; narrow filesystem.write", maxOutputBytes)
			}
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			dst := filepath.Join(outputDir, filepath.FromSlash(relOut))
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				return err
			}
			mode := os.FileMode(0o644)
			if info.Mode().Perm()&0o111 != 0 {
				mode = 0o755
			}
			if err := os.WriteFile(dst, data, mode); err != nil {
				return err
			}
			if !seen[relOut] {
				seen[relOut] = true
				out = append(out, relOut)
				if len(out) > maxOutputFiles {
					return fmt.Errorf("output has more than %d files; narrow filesystem.write", maxOutputFiles)
				}
			}
			return nil
		})
		if err != nil {
			return nil, warnings, fmt.Errorf("collect output: %w", err)
		}
	}
	sort.Strings(out)
	if out == nil {
		out = []string{}
	}
	return out, warnings, nil
}

// ---- network permission resolution ----

type resolvedNetwork struct {
	displayHosts []string
	endpoints    []string // canonical "ip|port"
	hosts        []hostMapping
}

type hostMapping struct {
	host string
	ips  []string
}

func (r resolvedNetwork) hostsLines() []string {
	lines := []string{"127.0.0.1 localhost", "::1 localhost"}
	for _, h := range r.hosts {
		for _, ip := range h.ips {
			lines = append(lines, ip+" "+h.host)
		}
	}
	return lines
}

// resolveNetwork turns declared network permissions into IP:port endpoints.
// Hostnames are resolved on the host and pinned in the sandbox's /etc/hosts.
// Wildcards cannot be enforced by the sandbox and are rejected.
func resolveNetwork(entries []string) (resolvedNetwork, error) {
	var r resolvedNetwork
	if len(entries) == 0 {
		return r, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	seenHost := map[string]bool{}
	seenEndpoint := map[string]bool{}
	seenDisplay := map[string]bool{}
	for _, entry := range entries {
		host, port, err := manifest.SplitNetworkEntry(entry)
		if err != nil {
			return r, fmt.Errorf("network permission %q: %w", entry, err)
		}
		if port == "" {
			port = "443"
		}
		if host == "*" || strings.HasPrefix(host, "*.") {
			return r, fmt.Errorf("network permission %q is a wildcard; the sandbox needs explicit hosts (for example api.example.com:443)", entry)
		}
		display := net.JoinHostPort(host, port)
		if !seenDisplay[display] {
			seenDisplay[display] = true
			r.displayHosts = append(r.displayHosts, display)
		}
		addEndpoint := func(ip net.IP) {
			canon := ip.String()
			key := canon + "|" + port
			if !seenEndpoint[key] {
				seenEndpoint[key] = true
				r.endpoints = append(r.endpoints, canon+":"+port)
			}
		}
		if ip := net.ParseIP(host); ip != nil {
			addEndpoint(ip)
			continue
		}
		if seenHost[host] {
			continue
		}
		seenHost[host] = true
		addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil || len(addrs) == 0 {
			if err == nil {
				err = errors.New("no addresses returned")
			}
			return r, fmt.Errorf("cannot resolve network permission %q: %w", entry, err)
		}
		hm := hostMapping{host: host}
		for _, a := range addrs {
			ip := a.IP
			if v4 := ip.To4(); v4 != nil {
				ip = v4
			}
			if ip.IsUnspecified() || ip.IsMulticast() {
				continue
			}
			hm.ips = append(hm.ips, ip.String())
			addEndpoint(ip)
		}
		if len(hm.ips) == 0 {
			return r, fmt.Errorf("network permission %q resolved only to unusable addresses", entry)
		}
		sort.Strings(hm.ips)
		r.hosts = append(r.hosts, hm)
	}
	sort.Strings(r.endpoints)
	return r, nil
}

func itoa(n int) string { return strconv.Itoa(n) }
