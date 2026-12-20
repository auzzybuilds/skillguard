package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/verkstaddev/skillguard/internal/bundle"
	"github.com/verkstaddev/skillguard/internal/manifest"
	"github.com/verkstaddev/skillguard/internal/policy"
	"github.com/verkstaddev/skillguard/internal/scanner"
	"github.com/verkstaddev/skillguard/internal/semver"
	apisrv "github.com/verkstaddev/skillguard/internal/server"
	"github.com/verkstaddev/skillguard/internal/signing"
	"github.com/verkstaddev/skillguard/internal/skillfs"
	"github.com/verkstaddev/skillguard/internal/store"
)

func contextWithTimeout(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}

func writeFileAtomic(dst string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".skillguard-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, dst)
}

func (a *App) authHint(err error, server string) error {
	var ae *apiError
	if errors.As(err, &ae) && ae.Status == http.StatusUnauthorized {
		return fmt.Errorf("%w. An admin token is required; set SKILLGUARD_TOKEN, pass --token, or run the server locally so the CLI can read data/admin.token (server: %s)", err, server)
	}
	return err
}

// ---- keygen ----

func slugify(s string) string {
	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(s) {
		ok := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
		if ok {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 40 {
		out = strings.Trim(out[:40], "-")
	}
	if out == "" {
		return "publisher"
	}
	return out
}

func (a *App) cmdKeygen(args []string) error {
	fs := a.newFlagSet("keygen", "Generate an ed25519 publisher key. The private key is written with mode 0600 and must stay secret.", "  skillguard keygen --name auzzy --out keys/auzzy.key.json")
	name := fs.String("name", "", "publisher name (letters, digits, spaces, dots, underscores, hyphens)")
	out := fs.String("out", "", "private key output file (default keys/<publisher>.key.json)")
	force := fs.Bool("force", false, "overwrite an existing key file")
	if shown, err := parseFlags(fs, args); err != nil || shown {
		if err != nil {
			return flagError("keygen", err)
		}
		return nil
	}
	if *name == "" && fs.NArg() > 0 {
		*name = fs.Arg(0)
	}
	*name = strings.TrimSpace(*name)
	if *name == "" {
		return fail(1, "publisher name is required: use --name <publisher>")
	}
	if !signing.ValidPublisher(*name) {
		return fail(1, "publisher name must be 1-64 characters of letters, digits, spaces, dots, underscores and hyphens")
	}
	outArg := *out
	if outArg == "" {
		outArg = filepath.Join("keys", slugify(*name)+signing.KeyFileNameSuffix)
	}
	outPath := a.cleanPath(outArg)
	if _, err := os.Stat(outPath); err == nil && !*force {
		return fail(1, "key file %s already exists; choose another --out or pass --force to overwrite it", outArg)
	}
	key, err := signing.GenerateKey(*name)
	if err != nil {
		return err
	}
	if err := signing.WriteKeyFile(outPath, key); err != nil {
		return err
	}
	rec, err := key.PublicKeyRecord(*name, time.Now().UTC(), "")
	if err != nil {
		return err
	}
	if a.JSON {
		return a.emitJSON(map[string]any{
			"publisher": key.Publisher, "keyId": key.KeyID, "algorithm": key.Algorithm,
			"publicKey": key.PublicKey, "keyFile": outArg,
		})
	}
	a.outf("%s\n", a.bold("Generated ed25519 publisher key"))
	a.outf("  Publisher   %s\n", key.Publisher)
	a.outf("  Key ID      %s\n", key.KeyID)
	a.outf("  Public key  %s\n", key.PublicKey)
	a.outf("  Key file    %s %s\n", outArg, a.dim("(mode 0600)"))
	a.outf("\n%s\n", a.dim("Keep the private key secret. Trust the publisher with:"))
	a.outf("  skillguard keys add %s --name %q\n", outArg, rec.Name)
	return nil
}

// ---- keys ----

func (a *App) cmdKeys(args []string) error {
	if len(args) == 0 {
		return fail(1, "usage: skillguard keys <add|list> [flags] [arguments] (run 'skillguard keys --help')")
	}
	switch args[0] {
	case "add":
		return a.cmdKeysAdd(args[1:])
	case "list", "ls":
		return a.cmdKeysList(args[1:])
	case "-h", "--help", "help":
		a.outf("%s\n\nUsage:\n  skillguard keys add [flags] <key-file>\n  skillguard keys list [flags]\n\n", a.bold("Manage trusted publisher keys"))
		a.outf("The public half of a key file is sent to the registry. Private key material never leaves this machine.\n")
		return nil
	default:
		return fail(1, "unknown keys subcommand %q (use add or list)", args[0])
	}
}

func (a *App) cmdKeysAdd(args []string) error {
	fs := a.newFlagSet("keys add", "Trust a publisher's ed25519 public key on the registry. Reads a private or public key file and sends only the public half.", "  skillguard keys add keys/auzzy.key.json --name Auzzy")
	name := fs.String("name", "", "publisher label (default: key file publisher or file name)")
	if shown, err := parseFlags(fs, args); err != nil || shown {
		if err != nil {
			return flagError("keys add", err)
		}
		return nil
	}
	if fs.NArg() != 1 {
		return fail(1, "usage: skillguard keys add [flags] <key-file>")
	}
	keyPath := fs.Arg(0)
	key, err := signing.LoadKeyFile(a.cleanPath(keyPath))
	if err != nil {
		return err
	}
	label := strings.TrimSpace(*name)
	if label == "" {
		label = key.Publisher
	}
	if label == "" {
		base := filepath.Base(keyPath)
		base = strings.TrimSuffix(base, signing.KeyFileNameSuffix)
		base = strings.TrimSuffix(base, ".json")
		label = base
	}
	now := time.Now().UTC()
	rec, err := key.PublicKeyRecord(label, now, "")
	if err != nil {
		return err
	}
	c, server := a.client()
	if c.token == "" {
		return fail(1, "admin token required to trust a key on %s. Set SKILLGUARD_TOKEN, pass --token, or run the server locally (CLI reads ./data/admin.token).", server)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	added, err := c.addKey(ctx, rec.Name, rec.PublicKey)
	if err != nil {
		if ae := (*apiError)(nil); errors.As(err, &ae) && ae.Status == http.StatusConflict {
			return fail(1, "this public key is already trusted: key %s", rec.KeyID)
		}
		return a.authHint(err, server)
	}
	if a.JSON {
		return a.emitJSON(added)
	}
	a.outf("%s\n", a.bold("Trusted publisher key"))
	a.outf("  Name     %s\n", added.Name)
	a.outf("  Key ID   %s\n", added.KeyID)
	a.outf("  Added    %s by %s\n", added.AddedAt.Format(time.RFC3339), added.AddedBy)
	a.outf("%s\n", a.dim("Manifests signed by this key can now be published."))
	return nil
}

func (a *App) cmdKeysList(args []string) error {
	fs := a.newFlagSet("keys list", "List trusted publisher keys.", "  skillguard keys list")
	if shown, err := parseFlags(fs, args); err != nil || shown {
		if err != nil {
			return flagError("keys list", err)
		}
		return nil
	}
	c, _ := a.client()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	keys, err := c.listKeys(ctx)
	if err != nil {
		return err
	}
	if a.JSON {
		return a.emitJSON(map[string]any{"items": keys})
	}
	if len(keys) == 0 {
		a.outf("No trusted publisher keys yet. Add one with: %s\n", a.cyan("skillguard keys add <key-file>"))
		return nil
	}
	rows := make([][]string, 0, len(keys))
	for _, k := range keys {
		rows = append(rows, []string{k.Name, k.KeyID, k.Algorithm, k.AddedAt.Format("2006-01-02"), k.AddedBy})
	}
	a.printTable([]string{"Name", "Key ID", "Algorithm", "Added", "By"}, rows)
	return nil
}

// ---- init ----

const starterIgnore = `# Extra files excluded by "skillguard pack"
*.log
*.tmp
*.bak
keys/**
`

func (a *App) cmdInit(args []string) error {
	fs := a.newFlagSet("init", "Create a new skill project: draft manifest, ignore file and per-project security policy.", "  skillguard init my-skill --name my-skill --description \"Summarizes release notes\"")
	name := fs.String("name", "", "skill name (default derived from the directory)")
	description := fs.String("description", "", "one-line skill description")
	entrypoint := fs.String("entrypoint", "skill.sh", "entrypoint file relative to the skill root")
	license := fs.String("license", "MIT", "license identifier")
	force := fs.Bool("force", false, "overwrite an existing manifest and starter files")
	if shown, err := parseFlags(fs, args); err != nil || shown {
		if err != nil {
			return flagError("init", err)
		}
		return nil
	}
	dirArg := "."
	if fs.NArg() > 0 {
		dirArg = fs.Arg(0)
	}
	if fs.NArg() > 1 {
		return fail(1, "init accepts at most one directory argument")
	}
	root := a.cleanPath(dirArg)
	if err := os.MkdirAll(root, 0o755); err != nil {
		return fmt.Errorf("create skill directory: %w", err)
	}
	manifestPath := filepath.Join(root, manifest.FileName)
	if _, err := os.Stat(manifestPath); err == nil && !*force {
		return fail(1, "%s already exists in %s; use --force to overwrite it", manifest.FileName, dirArg)
	}
	if *name == "" {
		*name = slugify(filepath.Base(root))
	}
	if !manifest.ValidName(*name) {
		return fail(1, "invalid skill name %q: use lowercase letters, digits and hyphens (1-64 characters, start and end with a letter or digit)", *name)
	}
	if *description == "" {
		*description = "TODO: describe what this skill does in one line."
	}
	if err := manifest.ValidateFilePath(*entrypoint); err != nil {
		return fail(1, "invalid --entrypoint: %v", err)
	}
	if len(*license) > manifest.MaxLicenseLen {
		return fail(1, "--license must be at most %d bytes", manifest.MaxLicenseLen)
	}
	shell := strings.HasSuffix(strings.ToLower(*entrypoint), ".sh") || strings.HasSuffix(strings.ToLower(*entrypoint), ".bash")
	m := manifest.Manifest{
		SchemaVersion: manifest.SchemaVersion,
		Name:          *name,
		Version:       "0.1.0",
		Description:   *description,
		License:       *license,
		Permissions: manifest.Permissions{
			Shell: shell,
			Filesystem: manifest.FilesystemPermissions{
				Read: []string{"data/**"}, Write: []string{"out/**"},
			},
		},
		Entrypoint: *entrypoint,
		Files:      []manifest.File{},
	}
	if err := m.Validate(); err != nil {
		return fail(1, "starter manifest is invalid: %v", err)
	}
	if err := m.Permissions.Validate(); err != nil {
		return err
	}
	mdata, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	mdata = append(mdata, '\n')
	if err := writeFileAtomic(manifestPath, mdata, 0o644); err != nil {
		return fmt.Errorf("write manifest: %w", err)
	}
	ignorePath := filepath.Join(root, manifest.IgnoreFileName)
	if _, err := os.Stat(ignorePath); err != nil || *force {
		if err := writeFileAtomic(ignorePath, []byte(starterIgnore), 0o644); err != nil {
			return fmt.Errorf("write ignore file: %w", err)
		}
	}
	policyPath := filepath.Join(root, manifest.PolicyFileName)
	policyCreated := false
	if _, err := os.Stat(policyPath); errors.Is(err, os.ErrNotExist) || *force {
		pol := policy.DefaultPolicy()
		pdata, err := pol.MarshalIndent()
		if err != nil {
			return err
		}
		if err := writeFileAtomic(policyPath, pdata, 0o644); err != nil {
			return fmt.Errorf("write policy: %w", err)
		}
		policyCreated = true
	}
	if a.JSON {
		return a.emitJSON(map[string]any{"dir": dirArg, "manifest": manifest.FileName, "policy": manifest.PolicyFileName, "name": m.Name, "entrypoint": m.Entrypoint, "starterPolicyCreated": policyCreated})
	}
	a.outf("%s %s\n", a.green("Initialized skill project"), a.bold(dirArg))
	a.outf("  manifest    %s %s\n", manifest.FileName, a.dim("(draft, unsigned, v0.1.0)"))
	a.outf("  ignore      %s\n", manifest.IgnoreFileName)
	a.outf("  policy      %s %s\n", manifest.PolicyFileName, a.dim("(max risk 40, signature required)"))
	if shell {
		a.outf("  entrypoint  %s %s\n", *entrypoint, a.dim("(permissions.shell is true for shell starters)"))
	} else {
		a.outf("  entrypoint  %s\n", *entrypoint)
	}
	a.outf("\n%s\n", a.bold("Next steps"))
	a.outf("  1. Add %s and any files under data/ that the skill reads.\n", *entrypoint)
	a.outf("  2. %s\n", a.cyan("skillguard keygen --name your-name --out keys/your-name.key.json"))
	a.outf("  3. %s\n", a.cyan("skillguard keys add keys/your-name.key.json"))
	a.outf("  4. %s\n", a.cyan("skillguard pack --key keys/your-name.key.json"))
	a.outf("  5. %s\n", a.cyan("skillguard publish"))
	return nil
}

// ---- pack ----

type packOutput struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Files     int    `json:"files"`
	Size      int64  `json:"size"`
	Digest    string `json:"digest"`
	Signed    bool   `json:"signed"`
	KeyID     string `json:"keyId,omitempty"`
	RiskScore int    `json:"riskScore"`
	RiskLevel string `json:"riskLevel"`
	Bundle    string `json:"bundle"`
}

func (a *App) cmdPack(args []string) error {
	fs := a.newFlagSet("pack", "Hash payload files, write the manifest, sign it with an ed25519 key and build a deterministic .sguard bundle.",
		"  skillguard pack\n  skillguard pack --key keys/auzzy.key.json --out dist")
	keyPath := fs.String("key", "", "private publisher key file used to sign the manifest")
	unsigned := fs.Bool("unsigned", false, "build an unsigned bundle for local testing (cannot be published)")
	outDir := fs.String("out", "dist", "output directory for the .sguard bundle")
	if shown, err := parseFlags(fs, args); err != nil || shown {
		if err != nil {
			return flagError("pack", err)
		}
		return nil
	}
	if *keyPath != "" && *unsigned {
		return fail(1, "--key and --unsigned cannot be used together")
	}
	if *keyPath == "" && !*unsigned {
		return fail(1, "a signing key is required: pass --key <private key file>, or --unsigned for a local-only bundle")
	}
	dirArg := "."
	if fs.NArg() > 0 {
		dirArg = fs.Arg(0)
	}
	if fs.NArg() > 1 {
		return fail(1, "pack accepts at most one directory argument")
	}
	root := a.cleanPath(dirArg)
	m, _, err := skillfs.LoadManifest(root)
	if err != nil {
		return err
	}
	if err := m.Validate(); err != nil {
		return fail(1, "manifest is invalid: %v", err)
	}
	paths, err := skillfs.Discover(root)
	if err != nil {
		return err
	}
	if len(paths) == 0 {
		return fail(1, "no payload files found in %s (entrypoint %q is not present)", dirArg, m.Entrypoint)
	}
	files, err := skillfs.ReadFiles(root, paths)
	if err != nil {
		return err
	}
	m.Files = make([]manifest.File, 0, len(paths))
	var total int64
	for _, p := range paths {
		data := files[p]
		total += int64(len(data))
		m.Files = append(m.Files, manifest.File{Path: p, SHA256: manifest.SHA256Hex(data), Size: int64(len(data))})
	}
	if m.File(m.Entrypoint) == nil {
		return fail(1, "entrypoint %q is not among payload files (add it or update entrypoint; files: %s)", m.Entrypoint, strings.Join(paths, ", "))
	}
	m.Signature = nil
	if err := m.Validate(); err != nil {
		return fail(1, "manifest is invalid: %v", err)
	}
	signed := false
	keyID := ""
	if !*unsigned {
		key, err := signing.LoadKeyFile(a.cleanPath(*keyPath))
		if err != nil {
			return err
		}
		if err := signing.SignManifest(m, key); err != nil {
			return fail(1, "sign manifest: %v", err)
		}
		signed = true
		keyID = key.KeyID
	}
	mdata, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	mdata = append(mdata, '\n')
	if err := writeFileAtomic(filepath.Join(root, manifest.FileName), mdata, 0o644); err != nil {
		return fmt.Errorf("write manifest: %w", err)
	}
	bundleData, err := bundle.Build(m, files)
	if err != nil {
		return fail(1, "build bundle: %v", err)
	}
	outRoot := a.cleanPath(*outDir)
	if filepath.IsAbs(*outDir) {
		outRoot = *outDir
	}
	bundleFile := filepath.Join(outRoot, m.Name+"-"+m.Version+bundle.Extension)
	if err := writeFileAtomic(bundleFile, bundleData, 0o644); err != nil {
		return fmt.Errorf("write bundle: %w", err)
	}
	digest, _ := m.Digest()
	scan := scanner.ScanManifest(m, files)
	shownBundle := bundleFile
	if rel, rerr := filepath.Rel(root, bundleFile); rerr == nil && *outDir == "dist" {
		shownBundle = filepath.Join(dirArg, rel)
	}
	out := packOutput{Name: m.Name, Version: m.Version, Files: len(m.Files), Size: total, Digest: digest, Signed: signed, KeyID: keyID, RiskScore: scan.RiskScore, RiskLevel: scan.RiskLevel, Bundle: shownBundle}
	if a.JSON {
		return a.emitJSON(out)
	}
	a.outf("%s %s\n", a.green("Packed"), a.bold(m.Name+"@"+m.Version))
	a.outf("  Files     %d (%s)\n", len(m.Files), humanBytes(total))
	a.outf("  Digest    %s\n", digest)
	if signed {
		a.outf("  Signature %s %s\n", a.green("ed25519"), a.dim("key "+store.HexPrefix(keyID, 8)))
	} else {
		a.outf("  Signature %s\n", a.yellow("UNSIGNED — local testing only; publish will reject it"))
	}
	a.outf("  Scan      risk %s %s\n", a.riskBadge(scan.RiskLevel, scan.RiskScore), a.dim("("+scan.Summary+")"))
	a.outf("  Bundle    %s %s\n", shownBundle, a.dim("("+humanBytes(int64(len(bundleData)))+")"))
	return nil
}

func humanBytes(n int64) string {
	switch {
	case n < 1024:
		return fmt.Sprintf("%d B", n)
	case n < 1024*1024:
		return fmt.Sprintf("%.1f KB", float64(n)/1024)
	default:
		return fmt.Sprintf("%.2f MB", float64(n)/(1024*1024))
	}
}

// ---- publish ----

func (a *App) cmdPublish(args []string) error {
	fs := a.newFlagSet("publish", "Publish a packed, signed skill. The registry re-verifies the signature, file hashes and scanner result; published versions are immutable.", "  skillguard publish\n  skillguard publish --server https://skills.example.com --token \"$SKILLGUARD_TOKEN\"")
	if shown, err := parseFlags(fs, args); err != nil || shown {
		if err != nil {
			return flagError("publish", err)
		}
		return nil
	}
	dirArg := "."
	if fs.NArg() > 0 {
		dirArg = fs.Arg(0)
	}
	if fs.NArg() > 1 {
		return fail(1, "publish accepts at most one directory argument")
	}
	root := a.cleanPath(dirArg)
	m, _, err := skillfs.LoadManifest(root)
	if err != nil {
		return err
	}
	if err := m.Validate(); err != nil {
		return fail(1, "manifest is invalid: %v", err)
	}
	if len(m.Files) == 0 {
		return fail(1, "manifest has no files; run 'skillguard pack --key <key>' first")
	}
	if m.Signature == nil {
		return fail(1, "manifest is not signed; run 'skillguard pack --key <key>' first")
	}
	paths, err := skillfs.Discover(root)
	if err != nil {
		return err
	}
	files, err := skillfs.ReadFiles(root, paths)
	if err != nil {
		return err
	}
	if err := bundle.VerifyFiles(m, files); err != nil {
		return fail(1, "local files do not match the manifest (%v); run 'skillguard pack --key <key>' to update and re-sign", err)
	}
	bundleData, err := bundle.Build(m, files)
	if err != nil {
		return err
	}
	c, server := a.client()
	if c.token == "" {
		return fail(1, "admin token required to publish to %s. Set SKILLGUARD_TOKEN, pass --token, or run the server locally (CLI reads ./data/admin.token).", server)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	rec, err := c.publish(ctx, bundleData)
	if err != nil {
		return a.authHint(err, server)
	}
	if a.JSON {
		return a.emitJSON(rec)
	}
	scan := rec.Scan
	a.outf("%s %s\n", a.green("Published"), a.bold(m.Name+"@"+m.Version))
	a.outf("  Risk       %s %s\n", a.riskBadge(scan.RiskLevel, scan.RiskScore), a.dim("("+scan.Summary+")"))
	a.outf("  Bundle     sha256:%s (%s)\n", rec.BundleSHA256, humanBytes(rec.BundleSize))
	a.outf("  Signature  %s %s\n", a.green("verified"), a.dim("key "+store.HexPrefix(rec.KeyID, 8)))
	a.outf("  Publisher  %s at %s\n", rec.PublishedBy, rec.PublishedAt.Format(time.RFC3339))
	if len(scan.Findings) > 0 {
		a.outf("\n%s\n", a.bold("Top findings"))
		limit := len(scan.Findings)
		if limit > 3 {
			limit = 3
		}
		for _, f := range scan.Findings[:limit] {
			loc := f.File
			if f.Line > 0 {
				loc += ":" + strconv.Itoa(f.Line)
			}
			a.outf("  %s  %s  %s %s %s\n", a.sevLabel(string(f.Severity)), a.cyan(f.RuleID), f.Title, a.dim("("+loc+", +"+strconv.Itoa(f.RiskPoints)+")"), a.dim(f.Message))
		}
	}
	a.outf("\nInstall with: %s\n", a.cyan(fmt.Sprintf("skillguard install %s@%s", m.Name, m.Version)))
	return nil
}

// ---- search ----

func permissionSummary(p *skillListItem) string {
	var parts []string
	if n := len(p.Permissions.Network); n > 0 {
		parts = append(parts, fmt.Sprintf("net:%d", n))
	}
	fsRead, fsWrite := len(p.Permissions.Filesystem.Read), len(p.Permissions.Filesystem.Write)
	if fsRead+fsWrite > 0 {
		parts = append(parts, fmt.Sprintf("fs:%dR/%dW", fsRead, fsWrite))
	}
	if p.Permissions.Shell {
		parts = append(parts, "shell")
	}
	if n := len(p.Permissions.Env); n > 0 {
		parts = append(parts, fmt.Sprintf("env:%d", n))
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, " ")
}

func (a *App) cmdSearch(args []string) error {
	fs := a.newFlagSet("search", "Search and filter skills in the registry.", "  skillguard search release\n  skillguard search --permission network --max-risk 40 notes")
	permission := fs.String("permission", "", "filter by declared permission: network, filesystem, shell or env")
	maxRisk := fs.Int("max-risk", -1, "only show skills whose latest risk score is at most N (0-100)")
	sortBy := fs.String("sort", "name", "sort order: name, updated, risk or versions")
	limit := fs.Int("limit", 50, "maximum number of results (1-200)")
	if shown, err := parseFlags(fs, args); err != nil || shown {
		if err != nil {
			return flagError("search", err)
		}
		return nil
	}
	if *maxRisk < -1 || *maxRisk > 100 {
		return fail(1, "--max-risk must be between 0 and 100")
	}
	if *limit < 1 || *limit > 200 {
		return fail(1, "--limit must be between 1 and 200")
	}
	query := strings.TrimSpace(strings.Join(fs.Args(), " "))
	q := url.Values{}
	if query != "" {
		q.Set("q", query)
	}
	if *permission != "" {
		q.Set("permission", *permission)
	}
	if *maxRisk >= 0 {
		q.Set("maxRisk", strconv.Itoa(*maxRisk))
	}
	q.Set("sort", *sortBy)
	q.Set("limit", strconv.Itoa(*limit))
	c, _ := a.client()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	res, err := c.listSkills(ctx, q)
	if err != nil {
		return err
	}
	if a.JSON {
		return a.emitJSON(res)
	}
	if len(res.Items) == 0 {
		if query != "" {
			a.outf("No skills match %q.\n", query)
		} else {
			a.outf("No skills found in the registry.\n")
		}
		return nil
	}
	rows := make([][]string, 0, len(res.Items))
	for _, item := range res.Items {
		rows = append(rows, []string{
			item.Name, item.Latest, a.riskBadge(item.LatestRiskLevel, item.LatestRisk), permissionSummary(&item),
			truncate(item.Description, 62), item.UpdatedAt.Format("2006-01-02"),
		})
	}
	a.printTable([]string{"Name", "Latest", "Risk", "Permissions", "Description", "Updated"}, rows)
	a.outf("\n%s\n", a.dim(fmt.Sprintf("%d of %d skill(s) shown", len(res.Items), res.Total)))
	return nil
}

// ---- yank ----

func splitNameVersion(spec string) (string, string, error) {
	name, version, ok := strings.Cut(strings.TrimSpace(spec), "@")
	if !ok || name == "" || version == "" {
		return "", "", fmt.Errorf("expected NAME@VERSION, for example: release-notes@1.2.0")
	}
	if !manifest.ValidName(name) {
		return "", "", fmt.Errorf("invalid skill name %q", name)
	}
	if !semver.Valid(version) {
		return "", "", fmt.Errorf("invalid semantic version %q", version)
	}
	return name, version, nil
}

func (a *App) cmdYank(args []string) error {
	fs := a.newFlagSet("yank", "Yank a published version. Yanking is irreversible; the version stays reserved and can never be installed again.", "  skillguard yank release-notes@1.2.0 --reason \"Leaked internal endpoint\"")
	reason := fs.String("reason", "", "why the version is being yanked (3-500 characters, required)")
	if shown, err := parseFlags(fs, args); err != nil || shown {
		if err != nil {
			return flagError("yank", err)
		}
		return nil
	}
	if fs.NArg() != 1 {
		return fail(1, "usage: skillguard yank [flags] <name>@<version>")
	}
	if len(strings.TrimSpace(*reason)) < 3 {
		return fail(1, "--reason is required (at least 3 characters)")
	}
	name, version, err := splitNameVersion(fs.Arg(0))
	if err != nil {
		return fail(1, "%v", err)
	}
	c, server := a.client()
	if c.token == "" {
		return fail(1, "admin token required to yank a version on %s. Set SKILLGUARD_TOKEN, pass --token, or run the server locally.", server)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	rec, err := c.yank(ctx, name, version, strings.TrimSpace(*reason))
	if err != nil {
		return a.authHint(err, server)
	}
	if a.JSON {
		return a.emitJSON(rec)
	}
	a.outf("%s %s\n", a.green("Yanked"), a.bold(name+"@"+version))
	a.outf("  Reason  %s\n", rec.YankReason)
	a.outf("  By      %s at %s\n", rec.YankedBy, rec.YankedAt.Format(time.RFC3339))
	return nil
}

// ---- audit ----

func (a *App) cmdAudit(args []string) error {
	fs := a.newFlagSet("audit", "Show the registry audit log. Requires an admin token.", "  skillguard audit --limit 20\n  skillguard audit --action publish --outcome ok")
	limit := fs.Int("limit", 50, "number of events to show (1-500)")
	action := fs.String("action", "", "filter by action: publish, install, verify, run, scan, yank, key.add")
	outcome := fs.String("outcome", "", "filter by outcome: ok, denied, error")
	skill := fs.String("skill", "", "filter by skill name")
	before := fs.Uint64("before", 0, "only show events with an ID lower than this")
	if shown, err := parseFlags(fs, args); err != nil || shown {
		if err != nil {
			return flagError("audit", err)
		}
		return nil
	}
	if *limit < 1 || *limit > 500 {
		return fail(1, "--limit must be between 1 and 500")
	}
	q := url.Values{}
	q.Set("limit", strconv.Itoa(*limit))
	if *action != "" {
		q.Set("action", *action)
	}
	if *outcome != "" {
		q.Set("outcome", *outcome)
	}
	if *skill != "" {
		q.Set("skill", *skill)
	}
	if *before > 0 {
		q.Set("before", strconv.FormatUint(*before, 10))
	}
	c, server := a.client()
	if c.token == "" {
		return fail(1, "admin token required to read the audit log on %s. Set SKILLGUARD_TOKEN, pass --token, or run the server locally (CLI reads ./data/admin.token).", server)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	res, err := c.listAudit(ctx, q)
	if err != nil {
		return a.authHint(err, server)
	}
	if a.JSON {
		return a.emitJSON(res)
	}
	if len(res.Items) == 0 {
		a.outf("No audit events match these filters.\n")
		return nil
	}
	rows := make([][]string, 0, len(res.Items))
	for _, ev := range res.Items {
		target := "—"
		if ev.Skill != "" {
			target = ev.Skill
			if ev.Version != "" {
				target += "@" + ev.Version
			}
		}
		outcomeStyle := ev.Outcome
		if a.Color {
			switch ev.Outcome {
			case "ok":
				outcomeStyle = a.green("allowed")
			case "denied":
				outcomeStyle = a.red("denied")
			case "error":
				outcomeStyle = a.yellow("error")
			}
		} else if ev.Outcome == "ok" {
			outcomeStyle = "allowed"
		}
		rows = append(rows, []string{
			fmt.Sprintf("#%d", ev.ID), ev.Time.Local().Format("2006-01-02 15:04:05"), ev.Actor, ev.Action, target, outcomeStyle, truncate(ev.Detail, 58),
		})
	}
	a.printTable([]string{"ID", "Time", "Actor", "Action", "Skill", "Outcome", "Detail"}, rows)
	return nil
}

// ---- server ----

func parseExtraTokens(raw string) (map[string]string, error) {
	out := map[string]string{}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return out, nil
	}
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		actor, token, ok := strings.Cut(entry, ":")
		actor, token = strings.TrimSpace(actor), strings.TrimSpace(token)
		if !ok || actor == "" || len(token) < 16 {
			return nil, fmt.Errorf("SKILLGUARD_TOKENS entries must be actor:token with tokens of at least 16 characters")
		}
		if !signing.ValidPublisher(actor) {
			return nil, fmt.Errorf("invalid token actor name %q", actor)
		}
		if _, dup := out[actor]; dup {
			return nil, fmt.Errorf("duplicate token actor %q", actor)
		}
		out[actor] = token
	}
	return out, nil
}

func (a *App) cmdServer(args []string) error {
	fs := a.newFlagSet("server", "Start the SkillGuard registry API and embedded dashboard.", "  skillguard server --addr :8080 --data-dir ./data")
	defaultAddr := a.env("SKILLGUARD_ADDR")
	if defaultAddr == "" {
		defaultAddr = ":8080"
	}
	addr := fs.String("addr", defaultAddr, "listen address")
	maxPublishRisk := fs.Int("max-publish-risk", 0, "optional publish-time risk ceiling (0 disables; 1-100 rejects higher risk scores)")
	if shown, err := parseFlags(fs, args); err != nil || shown {
		if err != nil {
			return flagError("server", err)
		}
		return nil
	}
	if fs.NArg() > 0 {
		return fail(1, "server takes no positional arguments")
	}
	dataDir := a.dataDirPath()
	st, err := store.Open(dataDir)
	if err != nil {
		return err
	}
	defer st.Close()
	extraTokens, err := parseExtraTokens(a.env("SKILLGUARD_TOKENS"))
	if err != nil {
		return err
	}
	srv, err := apisrv.New(apisrv.Config{
		Store: st, DataDir: dataDir, Version: a.Version,
		AdminToken: a.env("SKILLGUARD_ADMIN_TOKEN"), Tokens: extraTokens, MaxPublishRisk: *maxPublishRisk,
	})
	if err != nil {
		return err
	}
	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       2 * time.Minute,
		WriteTimeout:      2 * time.Minute,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    1 << 20,
	}
	displayAddr := *addr
	if strings.HasPrefix(displayAddr, ":") {
		displayAddr = "localhost" + displayAddr
	}
	url := "http://" + displayAddr
	a.outf("%s %s\n", a.bold("SkillGuard registry"), a.Version)
	a.outf("  URL         %s\n", url)
	a.outf("  Dashboard   %s/\n", url)
	a.outf("  Data dir    %s\n", dataDir)
	if a.env("SKILLGUARD_ADMIN_TOKEN") == "" {
		a.outf("  Admin token %s %s\n", apisrv.ResolveAdminToken(dataDir), a.dim("(local CLI reads it automatically)"))
	} else {
		a.outf("  Admin token %s\n", a.dim("supplied through SKILLGUARD_ADMIN_TOKEN"))
	}
	if *maxPublishRisk > 0 {
		a.outf("  Publish cap %s\n", a.yellow(fmt.Sprintf("risk > %d is rejected at publish", *maxPublishRisk)))
	}
	a.outf("%s\n", a.dim("Press Ctrl+C to stop."))

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", *addr, err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()
	err = httpSrv.Serve(ln)
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serve: %w", err)
	}
	a.outf("\n%s\n", a.dim("SkillGuard stopped."))
	return nil
}

// ensure imports used when building with older Go versions.
var _ = io.Discard
var _ = path.Clean
