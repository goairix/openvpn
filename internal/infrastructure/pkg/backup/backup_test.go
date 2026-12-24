package backup

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSealAndOpenArchiveRoundtripAndTamperChecks(t *testing.T) {
	pass := "correct-horse-battery-staple-2026"
	files := map[string][]byte{
		"state_snapshot.json": []byte(`{"Users":[{"ID":"local:admin"}]}`),
		"database.sqlite":     []byte("SQLite format 3\x00dummy-payload"),
	}
	meta := Manifest{
		CreatedAt:     time.Date(2026, 12, 25, 2, 0, 0, 0, time.UTC),
		DBDriver:      "sqlite",
		PolicyVersion: 17,
	}

	sealed, sum, err := SealArchive(pass, files, meta)
	if err != nil {
		t.Fatalf("SealArchive: %v", err)
	}
	if len(sum) != 64 || !bytes.HasPrefix(sealed, []byte(archiveMagic)) {
		t.Fatalf("unexpected sealed header/sum: len=%d sum=%q", len(sealed), sum)
	}

	gotMeta, gotFiles, err := OpenArchive(pass, sealed)
	if err != nil {
		t.Fatalf("OpenArchive: %v", err)
	}
	if gotMeta.PolicyVersion != 17 || gotMeta.DBDriver != "sqlite" || len(gotFiles) != 2 {
		t.Fatalf("unexpected manifest: %+v", gotMeta)
	}
	if !bytes.Equal(gotFiles["database.sqlite"], files["database.sqlite"]) {
		t.Fatalf("restored file content mismatch")
	}

	// Wrong passphrase fails.
	if _, _, err := OpenArchive("wrong-passphrase-1234", sealed); err == nil {
		t.Fatalf("expected wrong passphrase to fail")
	}
	// Tampering header (AAD) fails.
	tamperedHeader := bytes.Clone(sealed)
	tamperedHeader[10] ^= 0xff
	if _, _, err := OpenArchive(pass, tamperedHeader); err == nil {
		t.Fatalf("expected tampered header AAD to fail")
	}
	// Tampering ciphertext fails.
	tamperedBody := bytes.Clone(sealed)
	tamperedBody[len(tamperedBody)-1] ^= 0x01
	if _, _, err := OpenArchive(pass, tamperedBody); err == nil {
		t.Fatalf("expected tampered ciphertext to fail")
	}
	// Short passphrase rejected.
	if _, _, err := SealArchive("short", files, meta); err == nil {
		t.Fatalf("expected short passphrase to be rejected")
	}
}

func TestS3SigV4PutObject(t *testing.T) {
	var gotAuth, gotPath, gotSHA string
	var gotBody []byte
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		gotSHA = r.Header.Get("X-Amz-Content-Sha256")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	cfg := S3Config{
		Endpoint:        ts.URL,
		Region:          "ap-east-1",
		Bucket:          "vpn-dr",
		Prefix:          "backups",
		AccessKeyID:     "AKIAEXAMPLE",
		SecretAccessKey: "SECRETEXAMPLEKEY",
		PathStyle:       true,
		HTTPClient:      ts.Client(),
	}
	loc, err := cfg.PutObject(context.Background(), "snap-01.ovpnbackup", []byte("encrypted-bytes"), time.Date(2026, 12, 25, 2, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("PutObject: %v", err)
	}
	if loc != "s3://vpn-dr/backups/snap-01.ovpnbackup" || gotPath != "/vpn-dr/backups/snap-01.ovpnbackup" {
		t.Fatalf("unexpected location/path: loc=%q path=%q", loc, gotPath)
	}
	if !strings.HasPrefix(gotAuth, "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20261225/ap-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=") {
		t.Fatalf("unexpected SigV4 Authorization header: %q", gotAuth)
	}
	if gotSHA != sha256HexBytes([]byte("encrypted-bytes")) || string(gotBody) != "encrypted-bytes" {
		t.Fatalf("unexpected sha/body: sha=%q body=%q", gotSHA, gotBody)
	}
}
