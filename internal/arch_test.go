package internal_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

const modulePrefix = "github.com/goairix/openvpn/"

// TestDDDLayerBoundaries enforces strict DDD import directions across all refactored packages
// under internal/domain/*, internal/application/*, and internal/interfaces/*.
// Legacy root packages (internal/domain/*.go, internal/application/*.go, internal/admin/*) are
// excluded during the strangler-fig transition and removed in Phase 3 Stage 5.
func TestDDDLayerBoundaries(t *testing.T) {
	fset := token.NewFileSet()
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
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
	case strings.HasPrefix(rel, "domain/") && strings.Count(rel, "/") >= 2:
		// Only refactored domain/<context>/... subpackages; legacy internal/domain/*.go has depth 1.
		return "domain"
	case strings.HasPrefix(rel, "application/") && strings.Count(rel, "/") >= 2:
		// Only refactored application/<module>/... subpackages; legacy internal/application/*.go has depth 1.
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
			"github.com/goairix/openvpn/internal/gateway": "domain layer must not depend on gateway runtime",
			"github.com/goairix/openvpn/internal/store":   "domain layer must not depend on persistence store",
			"github.com/goairix/openvpn/internal/admin":   "domain layer must not depend on HTTP admin package",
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
			modulePrefix + "internal/admin",
			modulePrefix + "internal/store",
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
			modulePrefix + "internal/infrastructure/persistence/",
			modulePrefix + "internal/infrastructure/runtime/",
			modulePrefix + "internal/store",
		}
		for _, p := range forbiddenPrefixes {
			if strings.HasPrefix(imp, p) || imp == strings.TrimSuffix(p, "/") {
				return "interfaces layer must call application services, not persistence or runtime implementations"
			}
		}
	}
	return ""
}
