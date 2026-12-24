package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/goairix/openvpn/internal/infrastructure/pkg/backup"
)

func runRestore(args []string) error {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	archivePath := fs.String("archive", "", "path to encrypted .ovpnbackup archive")
	passFile := fs.String("passphrase-file", "", "path to file containing the recovery passphrase")
	dbPath := fs.String("db", "", "target SQLite database path to restore")
	pkiDir := fs.String("pki-dir", "", "optional target gateway instance directory to restore PKI files")
	verifyOnly := fs.Bool("verify-only", false, "decrypt and verify SHA-256 manifest without modifying any files")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*archivePath) == "" || strings.TrimSpace(*passFile) == "" {
		return errors.New("usage: openvpn-admin restore -archive FILE -passphrase-file FILE [-db SQLITE_PATH] [-pki-dir DIR] [-verify-only]")
	}
	passRaw, err := os.ReadFile(*passFile)
	if err != nil {
		return fmt.Errorf("read passphrase file: %w", err)
	}
	passphrase := strings.TrimSpace(string(passRaw))
	sealed, err := os.ReadFile(*archivePath)
	if err != nil {
		return fmt.Errorf("read backup archive: %w", err)
	}
	manifest, files, err := backup.OpenArchive(passphrase, sealed)
	if err != nil {
		return err
	}
	fmt.Printf("Verified .ovpnbackup archive (format v%d, driver=%s, policy_version=%d, created=%s)\n",
		manifest.FormatVersion, manifest.DBDriver, manifest.PolicyVersion, manifest.CreatedAt.UTC().Format(time.RFC3339))
	for name, digest := range manifest.Files {
		fmt.Printf("  - %s (sha256=%s...)\n", name, digest[:16])
	}
	if *verifyOnly {
		return nil
	}
	if *dbPath == "" && *pkiDir == "" {
		return errors.New("specify -db and/or -pki-dir (or use -verify-only)")
	}
	if *dbPath != "" {
		sqliteBytes, ok := files["database.sqlite"]
		if !ok || len(sqliteBytes) == 0 {
			return errors.New("archive does not contain database.sqlite (PostgreSQL logical restore requires state_snapshot.json)")
		}
		if _, statErr := os.Stat(*dbPath); statErr == nil {
			bakPath := fmt.Sprintf("%s.pre-restore-%s.bak", *dbPath, time.Now().UTC().Format("20060102T150405Z"))
			existing, readErr := os.ReadFile(*dbPath)
			if readErr != nil {
				return fmt.Errorf("backup existing db before restore: %w", readErr)
			}
			if err := os.WriteFile(bakPath, existing, 0600); err != nil {
				return fmt.Errorf("write pre-restore backup %s: %w", bakPath, err)
			}
			fmt.Printf("Saved pre-restore safety backup: %s\n", bakPath)
		}
		if err := os.MkdirAll(filepath.Dir(*dbPath), 0700); err != nil {
			return err
		}
		tmp, err := os.CreateTemp(filepath.Dir(*dbPath), ".restore-db-*")
		if err != nil {
			return err
		}
		tmpName := tmp.Name()
		if _, err := tmp.Write(sqliteBytes); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			return err
		}
		if err := tmp.Chmod(0600); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			return err
		}
		if err := tmp.Sync(); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			return err
		}
		if err := tmp.Close(); err != nil {
			_ = os.Remove(tmpName)
			return err
		}
		if err := os.Rename(tmpName, *dbPath); err != nil {
			_ = os.Remove(tmpName)
			return err
		}
		fmt.Printf("Restored SQLite database to %s\n", *dbPath)
	}
	if *pkiDir != "" {
		rawPKI, ok := files["gateway_pki.json"]
		if !ok || len(rawPKI) == 0 {
			return errors.New("archive does not contain gateway_pki.json")
		}
		var pkiFiles map[string][]byte
		if err := json.Unmarshal(rawPKI, &pkiFiles); err != nil {
			return fmt.Errorf("decode gateway_pki.json: %w", err)
		}
		for rel, content := range pkiFiles {
			clean := filepath.Clean(rel)
			if filepath.IsAbs(clean) || strings.HasPrefix(clean, "..") {
				return fmt.Errorf("refusing unsafe PKI path %q", rel)
			}
			target := filepath.Join(*pkiDir, clean)
			if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
				return err
			}
			if err := os.WriteFile(target, content, 0600); err != nil {
				return err
			}
			fmt.Printf("Restored gateway PKI file: %s\n", target)
		}
	}
	return nil
}
