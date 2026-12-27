package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func buildTestTarGz(t *testing.T, tag, binName string, binContent, skillContent []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	prefix := "openvpn-sync-" + tag + "-linux-amd64/"
	addFile := func(name string, body []byte, mode int64) {
		hdr := &tar.Header{Name: name, Mode: mode, Size: int64(len(body))}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	addFile(prefix+binName, binContent, 0o755)
	addFile(prefix+"skills/vpn-ops/SKILL.md", skillContent, 0o644)
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func buildTestZip(t *testing.T, tag string, binContent, skillContent []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	prefix := "openvpn-sync-" + tag + "-windows-amd64/"
	addFile := func(name string, body []byte) {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	addFile(prefix+"openvpn-sync.exe", binContent)
	addFile(prefix+"skills/vpn-ops/SKILL.md", skillContent)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestCompareSemVer(t *testing.T) {
	cases := []struct {
		a, b string
		want int
		ok   bool
	}{
		{"1.2.2", "1.3.0", -1, true},
		{"v1.3.0", "1.3.0", 0, true},
		{"v1.3.1", "v1.3.0", 1, true},
		{"v1.3.0-rc.1", "v1.3.0", -1, true},
		{"v1.3.0", "v1.3.0-rc.1", 1, true},
		{"dev", "v1.3.0", 0, false},
	}
	for _, tc := range cases {
		got, ok := compareSemVer(tc.a, tc.b)
		if ok != tc.ok || got != tc.want {
			t.Errorf("compareSemVer(%q, %q) = (%d, %v), want (%d, %v)", tc.a, tc.b, got, ok, tc.want, tc.ok)
		}
	}
}

func TestExecuteUpgradeGitHubTarGzAndSkillSync(t *testing.T) {
	newBin := []byte("#!/bin/sh\necho upgraded-v1.3.0\n")
	newSkill := []byte("# vpn-ops skill v1.3.0\n")
	archiveName := "openvpn-sync-v1.3.0-linux-amd64.tar.gz"
	archiveBytes := buildTestTarGz(t, "v1.3.0", "openvpn-sync", newBin, newSkill)
	sums := sha256Hex(archiveBytes) + "  " + archiveName + "\n"

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/goairix/openvpn/releases/latest":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name": "v1.3.0",
				"assets": []map[string]string{
					{"name": "SHA256SUMS.txt", "browser_download_url": srv.URL + "/dl/SHA256SUMS.txt"},
					{"name": archiveName, "browser_download_url": srv.URL + "/dl/" + archiveName},
				},
			})
		case "/dl/SHA256SUMS.txt":
			_, _ = w.Write([]byte(sums))
		case "/dl/" + archiveName:
			_, _ = w.Write(archiveBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	prevBase := githubAPIBase
	githubAPIBase = srv.URL
	defer func() { githubAPIBase = prevBase }()

	tmp := t.TempDir()
	exePath := filepath.Join(tmp, "openvpn-sync")
	if err := os.WriteFile(exePath, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	skillDir := filepath.Join(tmp, "skills", "vpn-ops")
	if err := os.MkdirAll(skillDir, 0o755); err != nil {
		t.Fatal(err)
	}
	skillPath := filepath.Join(skillDir, "SKILL.md")
	if err := os.WriteFile(skillPath, []byte("old-skill"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Check-only mode must not mutate binary or skill.
	checkRes, err := executeUpgrade(context.Background(), upgradeOptions{
		check:      true,
		repo:       "goairix/openvpn",
		skillDir:   skillDir,
		exePath:    exePath,
		goos:       "linux",
		goarch:     "amd64",
		currentVer: "1.2.2",
	})
	if err != nil {
		t.Fatalf("check upgrade: %v", err)
	}
	if !checkRes.UpdateNeeded || checkRes.BinaryUpdated || checkRes.SkillSynced {
		t.Fatalf("unexpected check result: %+v", checkRes)
	}

	// 2. Full upgrade replaces binary AND auto-syncs existing SKILL.md.
	res, err := executeUpgrade(context.Background(), upgradeOptions{
		repo:       "goairix/openvpn",
		skillDir:   skillDir,
		exePath:    exePath,
		goos:       "linux",
		goarch:     "amd64",
		currentVer: "1.2.2",
	})
	if err != nil {
		t.Fatalf("executeUpgrade: %v", err)
	}
	if !res.BinaryUpdated || !res.SkillSynced {
		t.Fatalf("expected binary+skill update, got %+v", res)
	}
	gotBin, _ := os.ReadFile(exePath)
	if !bytes.Equal(gotBin, newBin) {
		t.Fatalf("binary content mismatch: got %q", string(gotBin))
	}
	gotSkill, _ := os.ReadFile(skillPath)
	if !bytes.Equal(gotSkill, newSkill) {
		t.Fatalf("skill content mismatch: got %q", string(gotSkill))
	}
}

func TestExecuteUpgradeRejectsTamperedSHA256(t *testing.T) {
	archiveName := "openvpn-sync-v1.3.0-windows-amd64.zip"
	archiveBytes := buildTestZip(t, "v1.3.0", []byte("good-exe"), []byte("good-skill"))
	badSums := strings.Repeat("a", 64) + "  " + archiveName + "\n"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/SHA256SUMS.txt":
			_, _ = w.Write([]byte(badSums))
		case "/" + archiveName:
			_, _ = w.Write(archiveBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	tmp := t.TempDir()
	exePath := filepath.Join(tmp, "openvpn-sync.exe")
	if err := os.WriteFile(exePath, []byte("original-exe"), 0o755); err != nil {
		t.Fatal(err)
	}

	_, err := executeUpgrade(context.Background(), upgradeOptions{
		mirror:     srv.URL,
		exePath:    exePath,
		goos:       "windows",
		goarch:     "amd64",
		currentVer: "1.2.2",
	})
	if err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("expected SHA-256 mismatch error, got %v", err)
	}
	gotBin, _ := os.ReadFile(exePath)
	if string(gotBin) != "original-exe" {
		t.Fatalf("original binary was modified on checksum failure: %q", string(gotBin))
	}
}

func TestExecuteUpgradeFromServerAndSkillOnly(t *testing.T) {
	archiveName := "openvpn-sync-v1.3.0-windows-amd64.zip"
	newBin := []byte("windows-v1.3.0-exe")
	newSkill := []byte("# vpn-ops windows skill v1.3.0\n")
	archiveBytes := buildTestZip(t, "v1.3.0", newBin, newSkill)
	sums := sha256Hex(archiveBytes) + "  " + archiveName + "\n"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer gax_cn_testtoken" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/client-releases":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ServerVersion":    "1.3.0",
				"MirrorConfigured": true,
				"Files":            []string{"SHA256SUMS.txt", archiveName},
			})
		case "/api/client-releases/SHA256SUMS.txt":
			_, _ = w.Write([]byte(sums))
		case "/api/client-releases/" + archiveName:
			_, _ = w.Write(archiveBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	tmp := t.TempDir()
	tokenFile := filepath.Join(tmp, "conn.token")
	if err := os.WriteFile(tokenFile, []byte("gax_cn_testtoken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	exePath := filepath.Join(tmp, "openvpn-sync.exe")
	if err := os.WriteFile(exePath, []byte("keep-old-exe"), 0o755); err != nil {
		t.Fatal(err)
	}
	skillDir := filepath.Join(tmp, "new-skill-dir")

	// Skill-only mode from control plane must install SKILL.md without touching binary.
	res, err := executeUpgrade(context.Background(), upgradeOptions{
		fromServer: true,
		skillOnly:  true,
		skillDir:   skillDir,
		exePath:    exePath,
		goos:       "windows",
		goarch:     "amd64",
		currentVer: "1.3.0",
		commonFlags: &commonFlags{
			server:    srv.URL,
			tokenFile: tokenFile,
			timeout:   10 * time.Second,
		},
	})
	if err != nil {
		t.Fatalf("from-server skill-only upgrade: %v", err)
	}
	if res.BinaryUpdated || !res.SkillSynced {
		t.Fatalf("expected only SkillSynced=true, got %+v", res)
	}
	gotBin, _ := os.ReadFile(exePath)
	if string(gotBin) != "keep-old-exe" {
		t.Fatalf("binary should remain untouched in -skill-only mode, got %q", string(gotBin))
	}
	gotSkill, _ := os.ReadFile(filepath.Join(skillDir, "SKILL.md"))
	if !bytes.Equal(gotSkill, newSkill) {
		t.Fatalf("skill content mismatch: %q", string(gotSkill))
	}
}

func TestAPIClientVersionDriftNoticeFiresOnce(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-GoAirix-Version", "99.0.0")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	var warnBuf bytes.Buffer
	client := newAPIClient(srv.URL, "gax_me_tok", false, 5*time.Second)
	client.warnOut = &warnBuf

	var out map[string]any
	if err := client.doJSON(context.Background(), http.MethodGet, "/api/me", nil, &out); err != nil {
		t.Fatal(err)
	}
	if err := client.doJSON(context.Background(), http.MethodGet, "/api/me", nil, &out); err != nil {
		t.Fatal(err)
	}
	if client.ServerVersion() != "99.0.0" {
		t.Fatalf("expected ServerVersion=99.0.0, got %q", client.ServerVersion())
	}
	if count := strings.Count(warnBuf.String(), "openvpn-sync upgrade"); count != 1 {
		t.Fatalf("expected exactly 1 version drift notice, got %d (%q)", count, warnBuf.String())
	}
}

func TestExecuteUpgradeRejectsInvalidVersionAndRepo(t *testing.T) {
	if _, err := executeUpgrade(context.Background(), upgradeOptions{
		version: "../../etc/passwd",
		repo:    "goairix/openvpn",
	}); err == nil || !strings.Contains(err.Error(), "invalid -version") {
		t.Fatalf("expected invalid -version error, got %v", err)
	}
	if _, err := executeUpgrade(context.Background(), upgradeOptions{
		repo: "goairix/openvpn/../../evil",
	}); err == nil || !strings.Contains(err.Error(), "invalid GitHub repo") {
		t.Fatalf("expected invalid GitHub repo error, got %v", err)
	}
}
