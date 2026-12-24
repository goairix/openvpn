package auth

import (
	"strings"
	"testing"
	"time"
)

func TestTOTPRFC6238AndRecoveryCodes(t *testing.T) {
	// RFC 6238 SHA-1 test secret "12345678901234567890" -> Base32 GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ.
	const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	code, err := GenerateTOTPCode(secret, time.Unix(59, 0))
	if err != nil {
		t.Fatal(err)
	}
	// RFC 6238 Appendix B 8-digit value at t=59 is 94287082 -> 6-digit suffix 287082.
	if code != "287082" {
		t.Fatalf("RFC 6238 vector mismatch: got %s want 287082", code)
	}

	// Verify window ±1 and replay guard.
	now := time.Unix(60, 0) // step 2; t=59 is step 1 (delta -1)
	step, ok := VerifyTOTPCode(secret, code, now, 0)
	if !ok || step != 1 {
		t.Fatalf("expected step=1 ok=true, got step=%d ok=%v", step, ok)
	}
	if _, ok := VerifyTOTPCode(secret, code, now, 1); ok {
		t.Fatal("accepted replayed step <= lastUsedStep")
	}

	uri := BuildOTPAuthURI("GoAirix VPN", "alice", secret)
	if !strings.HasPrefix(uri, "otpauth://totp/") || !strings.Contains(uri, "secret="+secret) {
		t.Fatalf("unexpected otpauth URI: %s", uri)
	}

	plain, hashes, err := GenerateRecoveryCodes(8)
	if err != nil || len(plain) != 8 || len(hashes) != 8 {
		t.Fatalf("GenerateRecoveryCodes: len=%d/%d err=%v", len(plain), len(hashes), err)
	}
	if HashRecoveryCode(strings.ToLower(strings.ReplaceAll(plain[0], "-", " "))) != hashes[0] {
		t.Fatal("HashRecoveryCode normalization mismatch")
	}
}
