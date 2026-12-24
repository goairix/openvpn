package internal_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const modulePrefix = "github.com/goairix/openvpn/"

// TestDDDLayerBoundaries enforces strict DDD directory structure and import directions
// across the entire internal/ tree with zero legacy exceptions.
func TestDDDLayerBoundaries(t *testing.T) {
	allowedTopDirs := map[string]bool{
		"domain":         true,
		"application":    true,
		"infrastructure": true,
		"interfaces":     true,
		"di":             true,
	}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read internal/: %v", err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			if !allowedTopDirs[entry.Name()] {
				t.Errorf("unexpected legacy directory internal/%s; only {domain, application, infrastructure, interfaces, di} are allowed", entry.Name())
			}
		}
	}

	// Ensure no flat legacy Go files remain directly under internal/domain/ or internal/application/.
	for _, rootDir := range []string{"domain", "application"} {
		subEntries, err := os.ReadDir(rootDir)
		if err != nil {
			t.Fatalf("read internal/%s: %v", rootDir, err)
		}
		for _, entry := range subEntries {
			if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".go") {
				t.Errorf("unexpected root Go file internal/%s/%s; code must live in bounded-context subdirectories", rootDir, entry.Name())
			}
		}
	}

	fset := token.NewFileSet()
	err = filepath.WalkDir(".", func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel := filepath.ToSlash(path)
		layer := classifyDDDLayer(rel)
		if layer == "" {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			t.Errorf("parse %s: %v", rel, err)
			return nil
		}
		for _, spec := range file.Imports {
			imp := strings.Trim(spec.Path.Value, `"`)
			if reason := checkImportForbidden(layer, imp); reason != "" {
				t.Errorf("%s (%s layer) imports forbidden package %q: %s", rel, layer, imp, reason)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk internal/: %v", err)
	}
}

func classifyDDDLayer(rel string) string {
	switch {
	case strings.HasPrefix(rel, "domain/"):
		return "domain"
	case strings.HasPrefix(rel, "application/"):
		return "application"
	case strings.HasPrefix(rel, "interfaces/"):
		return "interfaces"
	default:
		return ""
	}
}

func checkImportForbidden(layer, imp string) string {
	switch layer {
	case "domain":
		forbiddenExact := map[string]string{
			"net/http":                   "domain layer must not depend on HTTP transport",
			"database/sql":               "domain layer must not depend on SQL drivers",
			"github.com/go-ldap/ldap/v3": "domain layer must not depend on LDAP SDK",
		}
		if reason, ok := forbiddenExact[imp]; ok {
			return reason
		}
		forbiddenPrefixes := []string{
			modulePrefix + "internal/application/",
			modulePrefix + "internal/interfaces/",
			modulePrefix + "internal/infrastructure/",
			modulePrefix + "internal/di",
		}
		for _, p := range forbiddenPrefixes {
			if strings.HasPrefix(imp, p) || imp == strings.TrimSuffix(p, "/") {
				return "domain layer must remain innermost with zero outer-layer dependencies"
			}
		}
	case "application":
		if imp == "net/http" || imp == "database/sql" {
			return "application layer must not depend on HTTP or SQL drivers"
		}
		forbiddenPrefixes := []string{
			modulePrefix + "internal/interfaces/",
			modulePrefix + "internal/infrastructure/",
			modulePrefix + "internal/di",
		}
		for _, p := range forbiddenPrefixes {
			if strings.HasPrefix(imp, p) || imp == strings.TrimSuffix(p, "/") {
				return "application layer may only depend on domain contracts and shared packages"
			}
		}
	case "interfaces":
		if imp == "database/sql" {
			return "interfaces layer must not access SQL directly"
		}
		forbiddenPrefixes := []string{
			modulePrefix + "internal/infrastructure/",
			modulePrefix + "internal/di",
		}
		for _, p := range forbiddenPrefixes {
			if strings.HasPrefix(imp, p) || imp == strings.TrimSuffix(p, "/") {
				return "interfaces layer must call application services, not infrastructure or DI implementations"
			}
		}
	}
	return ""
}
