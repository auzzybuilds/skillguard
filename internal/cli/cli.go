// Package cli implements the SkillGuard command-line interface.
package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"
)

// App is one CLI invocation. Tests construct Apps with temporary directories
// and buffers instead of touching process globals.
type App struct {
	Out       io.Writer
	Err       io.Writer
	In        io.Reader
	Env       []string
	Dir       string
	Color     bool
	HTTP      *http.Client
	Version   string
	ServerURL string
	Token     string
	DataDir   string
	JSON      bool
}

type exitError struct {
	code int
	msg  string
}

func (e *exitError) Error() string { return e.msg }

func fail(code int, format string, args ...any) error {
	return &exitError{code: code, msg: fmt.Sprintf(format, args...)}
}

func silentExit(code int) error { return &exitError{code: code} }

type command struct {
	name    string
	summary string
	run     func(a *App, args []string) error
}

func commands() []command {
	return []command{
		{"init", "Create a skill manifest, ignore file and project policy", (*App).cmdInit},
		{"pack", "Hash payload files, sign the manifest and build a .sguard bundle", (*App).cmdPack},
		{"publish", "Publish a packed skill to the registry", (*App).cmdPublish},
		{"install", "Verify, policy-check and install a skill into a project", (*App).cmdInstall},
		{"verify", "Verify a manifest, its files, signature and optional policy", (*App).cmdVerify},
		{"scan", "Scan a skill or file for trust and safety risks (pretty, JSON or SARIF)", (*App).cmdScan},
		{"run", "Run a skill in the Linux sandbox, or print a dry-run plan", (*App).cmdRun},
		{"search", "Search and filter skills in the registry", (*App).cmdSearch},
		{"yank", "Yank a published version so it can no longer be installed", (*App).cmdYank},
		{"keygen", "Generate an ed25519 publisher key", (*App).cmdKeygen},
		{"keys", "Manage trusted publisher keys (add, list)", (*App).cmdKeys},
		{"trust", "Alias for: keys add", (*App).cmdKeysAdd},
		{"audit", "Show the registry audit log (admin token required)", (*App).cmdAudit},
		{"server", "Start the registry API and dashboard", (*App).cmdServer},
		{"version", "Print version and platform information", (*App).cmdVersion},
	}
}

// Run executes one CLI invocation and returns a process exit code.
func (a *App) Run(args []string) int {
	if a.Out == nil {
		a.Out = io.Discard
	}
	if a.Err == nil {
		a.Err = io.Discard
	}
	if a.In == nil {
		a.In = strings.NewReader("")
	}
	if a.Dir == "" {
		if wd, err := os.Getwd(); err == nil {
			a.Dir = wd
		} else {
			a.Dir = "."
		}
	}
	if a.Version == "" {
		a.Version = "dev"
	}
	for _, arg := range args {
		if arg == "--no-color" {
			a.Color = false
		}
	}

	// Global flags before the subcommand.
	rest := args
	for len(rest) > 0 {
		arg := rest[0]
		if arg == "--" {
			rest = rest[1:]
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			break
		}
		name, value, hasValue := strings.Cut(strings.TrimLeft(arg, "-"), "=")
		next := func() (string, error) {
			if hasValue {
				return value, nil
			}
			if len(rest) < 2 {
				return "", fmt.Errorf("flag --%s needs a value", name)
			}
			rest = rest[1:]
			return rest[0], nil
		}
		switch name {
		case "json":
			a.JSON = true
		case "no-color":
			a.Color = false
		case "help", "h":
			a.printGeneralHelp()
			return 0
		case "version", "V":
			a.printVersion()
			return 0
		case "server":
			v, err := next()
			if err != nil {
				return a.report(err)
			}
			a.ServerURL = v
		case "token":
			v, err := next()
			if err != nil {
				return a.report(err)
			}
			a.Token = v
		case "data-dir":
			v, err := next()
			if err != nil {
				return a.report(err)
			}
			a.DataDir = v
		default:
			return a.report(fmt.Errorf("unknown flag --%s (run 'skillguard --help')", name))
		}
		rest = rest[1:]
	}
	if len(rest) == 0 {
		a.printGeneralHelp()
		return 0
	}
	name := rest[0]
	sub := rest[1:]
	if name == "help" {
		a.printCommandHelp(sub)
		return 0
	}
	if name == "--help" || name == "-h" {
		a.printGeneralHelp()
		return 0
	}
	for _, c := range commands() {
		if c.name == name {
			return a.report(c.run(a, sub))
		}
	}
	return a.report(fmt.Errorf("unknown command %q (run 'skillguard --help')", name))
}

func (a *App) report(err error) int {
	if err == nil {
		return 0
	}
	var ee *exitError
	if errors.As(err, &ee) {
		if ee.msg != "" {
			a.errf("%s %s\n", a.red("error:"), ee.msg)
		}
		if ee.code == 0 {
			return 1
		}
		return ee.code
	}
	a.errf("%s %v\n", a.red("error:"), err)
	return 1
}

// ---- output helpers ----

const (
	ansiReset  = "\x1b[0m"
	ansiBold   = "\x1b[1m"
	ansiDim    = "\x1b[2m"
	ansiRed    = "\x1b[31m"
	ansiGreen  = "\x1b[32m"
	ansiYellow = "\x1b[33m"
	ansiBlue   = "\x1b[34m"
	ansiCyan   = "\x1b[36m"
	ansiGray   = "\x1b[90m"
)

func (a *App) color(code, s string) string {
	if !a.Color || a.JSON {
		return s
	}
	return code + s + ansiReset
}

func (a *App) bold(s string) string   { return a.color(ansiBold, s) }
func (a *App) dim(s string) string    { return a.color(ansiGray, s) }
func (a *App) red(s string) string    { return a.color(ansiRed, s) }
func (a *App) green(s string) string  { return a.color(ansiGreen, s) }
func (a *App) yellow(s string) string { return a.color(ansiYellow, s) }
func (a *App) cyan(s string) string   { return a.color(ansiCyan, s) }
func (a *App) blue(s string) string   { return a.color(ansiBlue, s) }

func (a *App) outf(format string, args ...any) { fmt.Fprintf(a.Out, format, args...) }
func (a *App) errf(format string, args ...any) { fmt.Fprintf(a.Err, format, args...) }

func (a *App) emitJSON(v any) error {
	enc := json.NewEncoder(a.Out)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return fmt.Errorf("encode JSON output: %w", err)
	}
	return nil
}

func (a *App) riskBadge(level string, score int) string {
	label := fmt.Sprintf("%s %d", strings.ToUpper(level), score)
	if !a.Color || a.JSON {
		return label
	}
	code := ansiGray
	switch level {
	case "low":
		code = ansiGreen
	case "medium":
		code = ansiYellow
	case "high":
		code = ansiRed
	case "critical":
		code = "\x1b[1;31m"
	}
	return code + label + ansiReset
}

func (a *App) sevLabel(sev string) string {
	label := fmt.Sprintf("%-8s", strings.ToUpper(sev))
	if !a.Color || a.JSON {
		return label
	}
	switch sev {
	case "critical":
		return "\x1b[1;31m" + label + ansiReset
	case "high":
		return ansiRed + label + ansiReset
	case "medium":
		return ansiYellow + label + ansiReset
	case "low":
		return ansiGreen + label + ansiReset
	default:
		return label
	}
}

func (a *App) okMark(ok bool) string {
	if ok {
		return a.green("  OK  ")
	}
	return a.red(" FAIL ")
}

func truncate(s string, max int) string {
	if max <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	if max == 1 {
		return "…"
	}
	return string(r[:max-1]) + "…"
}

// visibleWidth counts runes excluding ANSI SGR sequences.
func visibleWidth(s string) int {
	n := 0
	for i := 0; i < len(s); {
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '[' {
			j := i + 2
			for j < len(s) && s[j] != 'm' {
				j++
			}
			if j < len(s) {
				i = j + 1
				continue
			}
		}
		_, size := utf8.DecodeRuneInString(s[i:])
		i += size
		n++
	}
	return n
}

func padRight(s string, width int) string {
	if w := visibleWidth(s); w < width {
		return s + strings.Repeat(" ", width-w)
	}
	return s
}

// printTable renders a simple aligned table with a dim header separator.
func (a *App) printTable(headers []string, rows [][]string) {
	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = visibleWidth(h)
	}
	for _, row := range rows {
		for i := 0; i < len(row) && i < len(widths); i++ {
			if w := visibleWidth(row[i]); w > widths[i] {
				widths[i] = w
			}
		}
	}
	var b strings.Builder
	for i, h := range headers {
		b.WriteString(a.dim(strings.ToUpper(h)))
		if w := visibleWidth(h); w < widths[i] {
			b.WriteString(strings.Repeat(" ", widths[i]-w))
		}
		if i < len(headers)-1 {
			b.WriteString("  ")
		}
	}
	b.WriteByte('\n')
	for i := range headers {
		b.WriteString(strings.Repeat("─", widths[i]))
		if i < len(headers)-1 {
			b.WriteString("  ")
		}
	}
	b.WriteByte('\n')
	a.outf("%s", b.String())
	for _, row := range rows {
		for i := 0; i < len(headers); i++ {
			cell := ""
			if i < len(row) {
				cell = row[i]
			}
			a.outf("%s", padRight(cell, widths[i]))
			if i < len(headers)-1 {
				a.outf("  ")
			}
		}
		a.outf("\n")
	}
}

// ---- flags ----

func (a *App) newFlagSet(name, usage, examples string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&a.ServerURL, "server", a.ServerURL, "registry URL (env: SKILLGUARD_URL, default http://127.0.0.1:8080)")
	fs.StringVar(&a.Token, "token", a.Token, "admin bearer token (env: SKILLGUARD_TOKEN)")
	fs.StringVar(&a.DataDir, "data-dir", a.DataDir, "local data directory, used for server and local token lookup (default ./data)")
	fs.BoolVar(&a.JSON, "json", a.JSON, "print machine-readable JSON")
	fs.BoolVar(new(bool), "no-color", false, "disable colored output")
	fs.Usage = func() {
		a.outf("%s\n\nUsage:\n  skillguard %s [flags] [arguments]\n\nFlags:\n", a.bold(usage), name)
		fs.SetOutput(a.Out)
		fs.PrintDefaults()
		fs.SetOutput(io.Discard)
		if examples != "" {
			a.outf("\nExamples:\n%s\n", examples)
		}
	}
	return fs
}

type boolFlag interface{ IsBoolFlag() bool }

// intersperse moves flags in front of positional arguments so that both
// "cmd --flag value arg" and "cmd arg --flag value" work. Arguments after
// "--" are always positional.
func intersperse(fs *flag.FlagSet, args []string) []string {
	flags := make([]string, 0, len(args))
	pos := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if len(arg) < 2 || arg[0] != '-' || arg == "-" {
			pos = append(pos, arg)
			continue
		}
		flags = append(flags, arg)
		if strings.Contains(arg, "=") {
			continue
		}
		name := strings.TrimLeft(arg, "-")
		f := fs.Lookup(name)
		if f == nil {
			continue
		}
		if bf, ok := f.Value.(boolFlag); ok && bf.IsBoolFlag() {
			continue
		}
		if i+1 < len(args) {
			i++
			flags = append(flags, args[i])
		}
	}
	return append(flags, pos...)
}

func parseFlags(fs *flag.FlagSet, args []string) (bool, error) {
	if err := fs.Parse(intersperse(fs, args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return true, nil
		}
		return false, fmt.Errorf("%v", err)
	}
	return false, nil
}

func flagError(name string, err error) error {
	return fail(1, "%v (run 'skillguard %s --help' for usage)", err, name)
}

// ---- configuration resolution ----

func (a *App) env(key string) string {
	for _, kv := range a.Env {
		if k, v, ok := strings.Cut(kv, "="); ok && k == key {
			return v
		}
	}
	return ""
}

func (a *App) absDir() string {
	if a.Dir == "" {
		return "."
	}
	return a.Dir
}

func (a *App) cleanPath(p string) string {
	if p == "" {
		return a.absDir()
	}
	if filepath.IsAbs(p) {
		return filepath.Clean(p)
	}
	return filepath.Join(a.absDir(), p)
}

func (a *App) dataDirPath() string {
	dir := a.DataDir
	if dir == "" {
		dir = a.env("SKILLGUARD_DATA_DIR")
	}
	if dir == "" {
		dir = "data"
	}
	if filepath.IsAbs(dir) {
		return filepath.Clean(dir)
	}
	return filepath.Join(a.absDir(), dir)
}

func (a *App) resolveServer() string {
	if a.ServerURL != "" {
		return strings.TrimRight(a.ServerURL, "/")
	}
	if v := a.env("SKILLGUARD_URL"); v != "" {
		return strings.TrimRight(v, "/")
	}
	cfgPath := filepath.Join(a.absDir(), ".skillguard", "config.json")
	if data, err := os.ReadFile(cfgPath); err == nil {
		var cfg struct {
			Server string `json:"server"`
		}
		if json.Unmarshal(data, &cfg) == nil && cfg.Server != "" {
			return strings.TrimRight(cfg.Server, "/")
		}
	}
	return "http://127.0.0.1:8080"
}

func isLocalURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	h := strings.ToLower(u.Hostname())
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

// resolveToken finds an admin token: explicit flag, SKILLGUARD_TOKEN, then
// ./data/admin.token for local servers only. Tokens are never read from or
// sent to a non-local registry by default.
func (a *App) resolveToken(server string) string {
	if a.Token != "" {
		return a.Token
	}
	if v := a.env("SKILLGUARD_TOKEN"); v != "" {
		return v
	}
	if !isLocalURL(server) {
		return ""
	}
	candidates := []string{filepath.Join(a.dataDirPath(), "admin.token")}
	// Convenience for a repo checkout: the binary lives in <repo>/bin and the
	// server data in <repo>/data.
	if exe, err := os.Executable(); err == nil {
		if resolved, rerr := filepath.EvalSymlinks(exe); rerr == nil {
			exe = resolved
		}
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), "..", "data", "admin.token"))
	}
	for _, candidate := range candidates {
		if data, err := os.ReadFile(candidate); err == nil {
			return strings.TrimSpace(string(data))
		}
	}
	return ""
}

func (a *App) client() (*apiClient, string) {
	server := a.resolveServer()
	return newAPIClient(server, a.resolveToken(server), a.HTTP), server
}

func (a *App) auditBestEffort(ev map[string]any) {
	c, _ := a.client()
	if c.token == "" {
		return
	}
	ctx, cancel := contextWithTimeout(5 * time.Second)
	defer cancel()
	_ = c.postJSON(ctx, "/api/v1/audit", ev, nil)
}

// ---- help and version ----

func (a *App) printVersion() {
	if a.JSON {
		_ = a.emitJSON(map[string]string{"version": a.Version, "go": runtime.Version(), "os": runtime.GOOS, "arch": runtime.GOARCH})
		return
	}
	a.outf("skillguard %s (%s, %s/%s)\n", a.Version, runtime.Version(), runtime.GOOS, runtime.GOARCH)
}

func (a *App) cmdVersion(args []string) error {
	fs := a.newFlagSet("version", "Print version and platform information.", "")
	if shown, err := parseFlags(fs, args); err != nil || shown {
		if err != nil {
			return flagError("version", err)
		}
		return nil
	}
	a.printVersion()
	return nil
}

func (a *App) printGeneralHelp() {
	a.outf("%s\n", a.bold("SkillGuard — registry, verifier, trust scanner and sandboxed runner for agent skills"))
	a.outf("%s\n\n", a.dim("Sign it. Scan it. Policy-check it. Run it in a sandbox."))
	a.outf("%s\n", a.bold("Usage"))
	a.outf("  skillguard [global flags] <command> [flags] [arguments]\n\n")
	a.outf("%s\n", a.bold("Global flags"))
	a.outf("  --server URL     registry URL (env SKILLGUARD_URL, default http://127.0.0.1:8080)\n")
	a.outf("  --token TOKEN    admin bearer token (env SKILLGUARD_TOKEN; local CLI reads ./data/admin.token)\n")
	a.outf("  --data-dir DIR   local data directory for server and token lookup (default ./data)\n")
	a.outf("  --json           print machine-readable JSON where supported\n")
	a.outf("  --no-color       disable ANSI colors\n")
	a.outf("  --version        print version\n\n")
	a.outf("%s\n", a.bold("Commands"))
	for _, c := range commands() {
		a.outf("  %-10s %s\n", c.name, c.summary)
	}
	a.outf("\n%s\n", a.bold("Typical flow"))
	a.outf("  skillguard init my-skill && cd my-skill\n")
	a.outf("  skillguard keygen --name auzzy --out keys/auzzy.key.json\n")
	a.outf("  skillguard keys add keys/auzzy.key.json\n")
	a.outf("  skillguard pack --key keys/auzzy.key.json\n")
	a.outf("  skillguard publish\n")
	a.outf("  skillguard install my-skill@0.1.0\n")
	a.outf("  skillguard run my-skill@0.1.0\n")
	a.outf("  skillguard audit\n\n")
	a.outf("Run '%s' for command details.\n", a.cyan("skillguard <command> --help"))
}

func (a *App) printCommandHelp(args []string) {
	if len(args) == 0 {
		a.printGeneralHelp()
		return
	}
	name := args[0]
	for _, c := range commands() {
		if c.name == name {
			// Let the command's flag set print its own usage.
			_ = c.run(a, []string{"-h"})
			return
		}
	}
	a.outf("Unknown command %q. Run 'skillguard --help'.\n", name)
}
