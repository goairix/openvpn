package main

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/goairix/openvpn/internal/infrastructure/pkg/buildinfo"
)

const (
	defaultReleaseRepo   = "goairix/openvpn"
	maxUpgradeBinarySize = 64 << 20 // 64 MiB safety ceiling
	maxUpgradeSkillSize  = 1 << 20  // 1 MiB safety ceiling
	maxUpgradeArchive    = 96 << 20 // 96 MiB safety ceiling
)

// githubAPIBase can be overridden in tests.
var githubAPIBase = "https://api.github.com"

type upgradeOptions struct {
	check       bool
	version     string
	repo        string
	mirror      string
	fromServer  bool
	withSkill   bool
	noSkill     bool
	skillOnly   bool
	skillDir    string
	force       bool
	asJSON      bool
	exePath     string // optional override for tests
	goos        string // optional override for tests
	goarch      string // optional override for tests
	currentVer  string // optional override for tests
	commonFlags *commonFlags
}

type upgradeResult struct {
	Source         string `json:"source"`
	CurrentVersion string `json:"current_version"`
	TargetVersion  string `json:"target_version"`
	ArchiveName    string `json:"archive_name"`
	SHA256         string `json:"sha256,omitempty"`
	UpdateNeeded   bool   `json:"update_needed"`
	BinaryUpdated  bool   `json:"binary_updated"`
	BinaryPath     string `json:"binary_path,omitempty"`
	SkillSynced    bool   `json:"skill_synced"`
	SkillPath      string `json:"skill_path,omitempty"`
	CheckOnly      bool   `json:"check_only"`
	Message        string `json:"message,omitempty"`
}

func runUpgradeCmd(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("upgrade", flag.ContinueOnError)
	fs.SetOutput(stderr)
	common := bindCommonFlags(fs)
	// Override default timeout for larger binary downloads.
	common.timeout = 60 * time.Second

	defaultRepo := strings.TrimSpace(os.Getenv("OPENVPN_SYNC_RELEASE_REPO"))
	if defaultRepo == "" {
		defaultRepo = defaultReleaseRepo
	}
	defaultMirror := strings.TrimSpace(os.Getenv("OPENVPN_SYNC_RELEASE_MIRROR"))
	defaultSkillDir := strings.TrimSpace(os.Getenv("OPENVPN_SYNC_SKILL_DIR"))
	if defaultSkillDir == "" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			defaultSkillDir = filepath.Join(home, ".agents", "skills", "vpn-ops")
		}
	}

	opts := upgradeOptions{commonFlags: common}
	fs.BoolVar(&opts.check, "check", false, "Only check for available updates without modifying files")
	fs.StringVar(&opts.version, "version", "", "Target release version tag (e.g. v1.3.0); defaults to latest")
	fs.StringVar(&opts.repo, "repo", defaultRepo, "GitHub repository owner/name (or OPENVPN_SYNC_RELEASE_REPO)")
	fs.StringVar(&opts.mirror, "mirror", defaultMirror, "Optional base URL hosting SHA256SUMS.txt and release archives (or OPENVPN_SYNC_RELEASE_MIRROR)")
	fs.BoolVar(&opts.fromServer, "from-server", false, "Download release archive and SHA256SUMS.txt from the configured -server control plane (/api/client-releases)")
	fs.BoolVar(&opts.withSkill, "with-skill", false, "Install or update skills/vpn-ops/SKILL.md even if not previously installed")
	fs.BoolVar(&opts.noSkill, "no-skill", false, "Do not sync skills/vpn-ops/SKILL.md during upgrade")
	fs.BoolVar(&opts.skillOnly, "skill-only", false, "Only sync skills/vpn-ops/SKILL.md without replacing the openvpn-sync binary")
	fs.StringVar(&opts.skillDir, "skill-dir", defaultSkillDir, "Destination directory for vpn-ops SKILL.md (or OPENVPN_SYNC_SKILL_DIR)")
	fs.BoolVar(&opts.force, "force", false, "Reinstall even when current version already matches target version")
	fs.BoolVar(&opts.asJSON, "json", false, "Print machine-readable JSON output")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	res, err := executeUpgrade(ctx, opts)
	if err != nil {
		fmt.Fprintf(stderr, "upgrade failed: %v\n", err)
		return 1
	}
	if opts.asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		return 0
	}
	printUpgradeSummary(stdout, res)
	return 0
}

func printUpgradeSummary(w io.Writer, res upgradeResult) {
	fmt.Fprintf(w, "Source:          %s\n", res.Source)
	fmt.Fprintf(w, "Current version: %s\n", res.CurrentVersion)
	fmt.Fprintf(w, "Target version:  %s\n", res.TargetVersion)
	if res.ArchiveName != "" {
		fmt.Fprintf(w, "Archive:         %s\n", res.ArchiveName)
	}
	if res.SHA256 != "" {
		fmt.Fprintf(w, "SHA-256:         %s (verified)\n", res.SHA256)
	}
	if res.CheckOnly {
		if res.UpdateNeeded {
			fmt.Fprintf(w, "Status:          update available — run 'openvpn-sync upgrade' to install %s\n", res.TargetVersion)
		} else {
			fmt.Fprintf(w, "Status:          already up to date (%s)\n", res.CurrentVersion)
		}
		if res.SkillPath != "" {
			fmt.Fprintf(w, "Skill target:    %s\n", res.SkillPath)
		}
		return
	}
	if res.BinaryUpdated {
		fmt.Fprintf(w, "Binary updated:  %s\n", res.BinaryPath)
	}
	if res.SkillSynced {
		fmt.Fprintf(w, "Skill synced:    %s\n", res.SkillPath)
	}
	if res.Message != "" {
		fmt.Fprintf(w, "Note:            %s\n", res.Message)
	}
}

func executeUpgrade(ctx context.Context, opts upgradeOptions) (upgradeResult, error) {
	if opts.withSkill && opts.noSkill {
		return upgradeResult{}, errors.New("-with-skill and -no-skill cannot be used together")
	}
	if opts.skillOnly && opts.noSkill {
		return upgradeResult{}, errors.New("-skill-only and -no-skill cannot be used together")
	}
	if opts.fromServer && strings.TrimSpace(opts.mirror) != "" {
		return upgradeResult{}, errors.New("-from-server and -mirror cannot be used together")
	}
	if strings.TrimSpace(opts.version) != "" {
		if _, ok := parseSemVer(opts.version); !ok {
			return upgradeResult{}, fmt.Errorf("invalid -version %q (expected SemVer like v1.3.0)", opts.version)
		}
	}

	targetOS := opts.goos
	if targetOS == "" {
		targetOS = runtime.GOOS
	}
	targetArch := opts.goarch
	if targetArch == "" {
		targetArch = runtime.GOARCH
	}
	currentVer := opts.currentVer
	if currentVer == "" {
		currentVer = buildinfo.Version
	}

	httpClient := newUpgradeHTTPClient(opts.commonFlags)
	plan, err := resolveUpgradePlan(ctx, httpClient, opts, targetOS, targetArch)
	if err != nil {
		return upgradeResult{}, err
	}

	skillPath := ""
	if strings.TrimSpace(opts.skillDir) != "" {
		skillPath = filepath.Join(strings.TrimSpace(opts.skillDir), "SKILL.md")
	}
	skillExists := skillPath != "" && fileExists(skillPath)
	shouldSyncSkill := !opts.noSkill && skillPath != "" && (opts.withSkill || opts.skillOnly || skillExists)

	updateNeeded := isVersionOutdated(currentVer, plan.tag)
	if _, ok := parseSemVer(currentVer); !ok && normalizeTag(currentVer) != normalizeTag(plan.tag) {
		updateNeeded = true
	}

	res := upgradeResult{
		Source:         plan.sourceLabel,
		CurrentVersion: normalizeTag(currentVer),
		TargetVersion:  normalizeTag(plan.tag),
		ArchiveName:    plan.archiveName,
		UpdateNeeded:   updateNeeded,
		CheckOnly:      opts.check,
	}
	if shouldSyncSkill {
		res.SkillPath = skillPath
	}

	if opts.check {
		return res, nil
	}
	skipBinary := opts.skillOnly
	if !updateNeeded && !opts.force && !opts.skillOnly {
		if opts.withSkill && shouldSyncSkill {
			skipBinary = true
		} else {
			res.Message = fmt.Sprintf("当前已是最新版本 %s（如需强制重装或刷新 Skill，请加 -force 或 -skill-only）", res.CurrentVersion)
			return res, nil
		}
	}

	if plan.sumsURL == "" || plan.archiveURL == "" {
		return res, errors.New(plan.unavailableReason)
	}

	// 1. Download & parse SHA256SUMS.txt.
	sumsRaw, err := fetchUpgradeBytes(ctx, httpClient, plan.sumsURL, plan.bearerToken, 2<<20)
	if err != nil {
		return res, fmt.Errorf("download SHA256SUMS.txt: %w", err)
	}
	expectedHash, ok := findSHA256Entry(sumsRaw, plan.archiveName)
	if !ok {
		return res, fmt.Errorf("SHA256SUMS.txt does not contain an entry for %s", plan.archiveName)
	}

	// 2. Download archive and verify SHA-256 BEFORE unpacking anything.
	archiveBytes, err := fetchUpgradeBytes(ctx, httpClient, plan.archiveURL, plan.bearerToken, maxUpgradeArchive)
	if err != nil {
		return res, fmt.Errorf("download %s: %w", plan.archiveName, err)
	}
	actualSum := sha256.Sum256(archiveBytes)
	actualHash := hex.EncodeToString(actualSum[:])
	if !strings.EqualFold(actualHash, expectedHash) {
		return res, fmt.Errorf("SHA-256 mismatch for %s: expected %s, got %s (aborted)", plan.archiveName, expectedHash, actualHash)
	}
	res.SHA256 = actualHash

	// 3. Extract verified binary & SKILL.md from the archive.
	binName := "openvpn-sync"
	if targetOS == "windows" {
		binName = "openvpn-sync.exe"
	}
	binBytes, skillBytes, err := extractUpgradeArchive(archiveBytes, plan.archiveName, binName)
	if err != nil {
		return res, fmt.Errorf("extract %s: %w", plan.archiveName, err)
	}

	// 4. Atomically replace binary unless -skill-only or only refreshing skill.
	if !skipBinary {
		if len(binBytes) == 0 {
			return res, fmt.Errorf("archive %s does not contain %s", plan.archiveName, binName)
		}
		exePath := opts.exePath
		if exePath == "" {
			exePath, err = os.Executable()
			if err != nil {
				return res, fmt.Errorf("locate current executable: %w", err)
			}
		}
		if resolved, symErr := filepath.EvalSymlinks(exePath); symErr == nil {
			exePath = resolved
		}
		if err := atomicReplaceFile(exePath, binBytes, 0o755, targetOS == "windows"); err != nil {
			return res, fmt.Errorf("replace binary %s: %w", exePath, err)
		}
		res.BinaryUpdated = true
		res.BinaryPath = exePath
	}

	// 5. Sync SKILL.md alongside the binary if requested or already installed.
	if shouldSyncSkill {
		if len(skillBytes) == 0 {
			return res, fmt.Errorf("archive %s does not contain skills/vpn-ops/SKILL.md", plan.archiveName)
		}
		if err := os.MkdirAll(filepath.Dir(skillPath), 0o755); err != nil {
			return res, fmt.Errorf("create skill directory: %w", err)
		}
		if err := atomicReplaceFile(skillPath, skillBytes, 0o644, false); err != nil {
			return res, fmt.Errorf("write skill %s: %w", skillPath, err)
		}
		res.SkillSynced = true
		res.SkillPath = skillPath
	}

	return res, nil
}

type resolvedUpgradePlan struct {
	sourceLabel       string
	tag               string
	archiveName       string
	archiveURL        string
	sumsURL           string
	bearerToken       string
	unavailableReason string
}

func resolveUpgradePlan(ctx context.Context, client *http.Client, opts upgradeOptions, targetOS, targetArch string) (resolvedUpgradePlan, error) {
	if opts.fromServer {
		return resolveFromServerPlan(ctx, client, opts, targetOS, targetArch)
	}
	if mirror := strings.TrimRight(strings.TrimSpace(opts.mirror), "/"); mirror != "" {
		return resolveMirrorPlan(ctx, client, mirror, opts.version, targetOS, targetArch)
	}
	return resolveGitHubPlan(ctx, client, opts.repo, opts.version, targetOS, targetArch)
}

func resolveFromServerPlan(ctx context.Context, client *http.Client, opts upgradeOptions, targetOS, targetArch string) (resolvedUpgradePlan, error) {
	if opts.commonFlags == nil {
		return resolvedUpgradePlan{}, errors.New("-from-server requires -server (or OPENVPN_SYNC_SERVER)")
	}
	apiCli, err := opts.commonFlags.loadClient()
	if err != nil {
		return resolvedUpgradePlan{}, err
	}
	token := apiCli.token
	base := apiCli.baseURL
	raw, err := fetchUpgradeBytes(ctx, client, base+"/api/client-releases", token, 2<<20)
	if err != nil {
		return resolvedUpgradePlan{}, fmt.Errorf("query control plane /api/client-releases: %w", err)
	}
	var manifest struct {
		ServerVersion    string   `json:"ServerVersion"`
		MirrorConfigured bool     `json:"MirrorConfigured"`
		Files            []string `json:"Files"`
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return resolvedUpgradePlan{}, fmt.Errorf("decode /api/client-releases: %w", err)
	}
	tag := normalizeTag(opts.version)
	if tag == "" {
		tag = normalizeTag(manifest.ServerVersion)
	}
	if tag == "" {
		return resolvedUpgradePlan{}, errors.New("control plane did not report ServerVersion; specify -version")
	}
	archiveName := expectedArchiveName(tag, targetOS, targetArch)
	plan := resolvedUpgradePlan{
		sourceLabel: "server:" + base,
		tag:         tag,
		archiveName: archiveName,
		bearerToken: token,
	}
	if !manifest.MirrorConfigured {
		plan.unavailableReason = "控制面未配置本地发布镜像目录（-client-releases-dir）；请改用默认 GitHub Releases、-mirror，或在控制面挂载发布包目录"
		return plan, nil
	}
	hasSums, hasArchive := false, false
	for _, f := range manifest.Files {
		if f == "SHA256SUMS.txt" {
			hasSums = true
		}
		if f == archiveName {
			hasArchive = true
		}
	}
	if !hasSums || !hasArchive {
		plan.unavailableReason = fmt.Sprintf("控制面发布目录缺少 %s 或 SHA256SUMS.txt", archiveName)
		return plan, nil
	}
	plan.sumsURL = base + "/api/client-releases/SHA256SUMS.txt"
	plan.archiveURL = base + "/api/client-releases/" + archiveName
	return plan, nil
}

var archiveTagPattern = regexp.MustCompile(`^openvpn-sync-(v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?)-([a-z0-9]+)-([a-z0-9]+)\.(tar\.gz|zip)$`)

func resolveMirrorPlan(ctx context.Context, client *http.Client, mirrorBase, requestedVersion, targetOS, targetArch string) (resolvedUpgradePlan, error) {
	sumsURL := mirrorBase + "/SHA256SUMS.txt"
	tag := normalizeTag(requestedVersion)
	if tag == "" {
		sumsRaw, err := fetchUpgradeBytes(ctx, client, sumsURL, "", 2<<20)
		if err != nil {
			return resolvedUpgradePlan{}, fmt.Errorf("fetch mirror SHA256SUMS.txt to detect version: %w", err)
		}
		best := ""
		scanner := bufio.NewScanner(bytes.NewReader(sumsRaw))
		for scanner.Scan() {
			fields := strings.Fields(scanner.Text())
			if len(fields) < 2 {
				continue
			}
			fname := strings.TrimPrefix(fields[1], "*")
			m := archiveTagPattern.FindStringSubmatch(fname)
			if len(m) != 5 || m[2] != targetOS || m[3] != targetArch {
				continue
			}
			if best == "" || isVersionOutdated(best, m[1]) {
				best = m[1]
			}
		}
		if best == "" {
			return resolvedUpgradePlan{}, fmt.Errorf("could not find openvpn-sync release for %s/%s in %s", targetOS, targetArch, sumsURL)
		}
		tag = best
	}
	archiveName := expectedArchiveName(tag, targetOS, targetArch)
	return resolvedUpgradePlan{
		sourceLabel: "mirror:" + mirrorBase,
		tag:         tag,
		archiveName: archiveName,
		sumsURL:     sumsURL,
		archiveURL:  mirrorBase + "/" + archiveName,
	}, nil
}

var githubRepoPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

func resolveGitHubPlan(ctx context.Context, client *http.Client, repo, requestedVersion, targetOS, targetArch string) (resolvedUpgradePlan, error) {
	repo = strings.Trim(strings.TrimSpace(repo), "/")
	if !githubRepoPattern.MatchString(repo) {
		return resolvedUpgradePlan{}, fmt.Errorf("invalid GitHub repo %q (expected owner/name)", repo)
	}
	apiURL := fmt.Sprintf("%s/repos/%s/releases/latest", strings.TrimRight(githubAPIBase, "/"), repo)
	if tag := normalizeTag(requestedVersion); tag != "" {
		apiURL = fmt.Sprintf("%s/repos/%s/releases/tags/%s", strings.TrimRight(githubAPIBase, "/"), repo, tag)
	}
	ghToken := strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))
	if ghToken == "" {
		ghToken = strings.TrimSpace(os.Getenv("GH_TOKEN"))
	}
	raw, err := fetchUpgradeBytes(ctx, client, apiURL, ghToken, 4<<20)
	if err != nil {
		return resolvedUpgradePlan{}, fmt.Errorf("query GitHub release %s: %w", apiURL, err)
	}
	var release struct {
		TagName string `json:"tag_name"`
		Assets  []struct {
			Name               string `json:"name"`
			BrowserDownloadURL string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(raw, &release); err != nil {
		return resolvedUpgradePlan{}, fmt.Errorf("decode GitHub release JSON: %w", err)
	}
	tag := normalizeTag(release.TagName)
	if tag == "" {
		return resolvedUpgradePlan{}, errors.New("GitHub release response missing tag_name")
	}
	archiveName := expectedArchiveName(tag, targetOS, targetArch)
	plan := resolvedUpgradePlan{
		sourceLabel: "github:" + repo,
		tag:         tag,
		archiveName: archiveName,
	}
	for _, a := range release.Assets {
		switch a.Name {
		case "SHA256SUMS.txt":
			plan.sumsURL = a.BrowserDownloadURL
		case archiveName:
			plan.archiveURL = a.BrowserDownloadURL
		}
	}
	if plan.sumsURL == "" || plan.archiveURL == "" {
		plan.unavailableReason = fmt.Sprintf("GitHub Release %s 缺少 %s 或 SHA256SUMS.txt 产物", tag, archiveName)
	}
	return plan, nil
}

func newUpgradeHTTPClient(common *commonFlags) *http.Client {
	timeout := 60 * time.Second
	insecure := false
	if common != nil {
		if common.timeout > 0 {
			timeout = common.timeout
		}
		insecure = common.insecure
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: insecure,
	}
	return &http.Client{Timeout: timeout, Transport: tr}
}

func fetchUpgradeBytes(ctx context.Context, client *http.Client, targetURL, bearerToken string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "openvpn-sync/"+buildinfo.Version)
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("response from %s exceeds safety cap (%d bytes)", targetURL, maxBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d from %s: %s", resp.StatusCode, targetURL, strings.TrimSpace(string(data)))
	}
	return data, nil
}

func findSHA256Entry(sumsRaw []byte, filename string) (string, bool) {
	scanner := bufio.NewScanner(bytes.NewReader(sumsRaw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		hash := strings.ToLower(fields[0])
		name := strings.TrimPrefix(fields[1], "*")
		name = path.Base(strings.ReplaceAll(name, "\\", "/"))
		if name == filename && len(hash) == 64 {
			return hash, true
		}
	}
	return "", false
}

func extractUpgradeArchive(archiveBytes []byte, archiveName, expectedBinName string) (binBytes, skillBytes []byte, err error) {
	if strings.HasSuffix(strings.ToLower(archiveName), ".zip") {
		return extractFromZip(archiveBytes, expectedBinName)
	}
	return extractFromTarGz(archiveBytes, expectedBinName)
}

func classifyArchiveEntry(entryPath, expectedBinName string) string {
	clean := path.Clean(strings.ReplaceAll(entryPath, "\\", "/"))
	if strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") {
		return ""
	}
	if clean == "skills/vpn-ops/SKILL.md" || strings.HasSuffix(clean, "/skills/vpn-ops/SKILL.md") {
		return "skill"
	}
	parts := strings.Split(clean, "/")
	if (len(parts) == 1 || len(parts) == 2) && parts[len(parts)-1] == expectedBinName {
		return "binary"
	}
	return ""
}

func extractFromTarGz(data []byte, expectedBinName string) (binBytes, skillBytes []byte, err error) {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, nil, err
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, err
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		switch classifyArchiveEntry(hdr.Name, expectedBinName) {
		case "binary":
			raw, readErr := readLimited(tr, maxUpgradeBinarySize)
			if readErr != nil {
				return nil, nil, readErr
			}
			binBytes = raw
		case "skill":
			raw, readErr := readLimited(tr, maxUpgradeSkillSize)
			if readErr != nil {
				return nil, nil, readErr
			}
			skillBytes = raw
		}
	}
	return binBytes, skillBytes, nil
}

func extractFromZip(data []byte, expectedBinName string) (binBytes, skillBytes []byte, err error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, nil, err
	}
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		kind := classifyArchiveEntry(f.Name, expectedBinName)
		if kind == "" {
			continue
		}
		rc, openErr := f.Open()
		if openErr != nil {
			return nil, nil, openErr
		}
		limit := int64(maxUpgradeSkillSize)
		if kind == "binary" {
			limit = maxUpgradeBinarySize
		}
		raw, readErr := readLimited(rc, limit)
		_ = rc.Close()
		if readErr != nil {
			return nil, nil, readErr
		}
		if kind == "binary" {
			binBytes = raw
		} else {
			skillBytes = raw
		}
	}
	return binBytes, skillBytes, nil
}

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("archive entry exceeds size limit (%d bytes)", limit)
	}
	return raw, nil
}

func atomicReplaceFile(destPath string, content []byte, mode os.FileMode, windowsSwap bool) error {
	dir := filepath.Dir(destPath)
	tmpFile, err := os.CreateTemp(dir, ".openvpn-sync-upgrade-*")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmpFile.Chmod(mode); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if _, err := tmpFile.Write(content); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if windowsSwap && fileExists(destPath) {
		oldPath := destPath + ".old"
		_ = os.Remove(oldPath)
		if err := os.Rename(destPath, oldPath); err != nil {
			return err
		}
		if err := os.Rename(tmpPath, destPath); err != nil {
			_ = os.Rename(oldPath, destPath)
			return err
		}
		cleanup = false
		return nil
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func fileExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}
