package security

import (
	"path/filepath"
	"testing"
)

func TestPasswordHashAndVerify(t *testing.T) {
	hash, err := HashPassword("super-secret-password-123")
	if err != nil {
		t.Fatalf("HashPassword error: %v", err)
	}
	if !VerifyPassword("super-secret-password-123", hash) {
		t.Fatalf("VerifyPassword rejected valid password")
	}
	if VerifyPassword("wrong-password-123", hash) {
		t.Fatalf("VerifyPassword accepted wrong password")
	}
}

func TestKeyringEncryptDecryptAndSession(t *testing.T) {
	dir := t.TempDir()
	kr := NewKeyring(filepath.Join(dir, "master.key"))

	enc, err := kr.Encrypt("LTAI5tSecretKeyValue")
	if err != nil {
		t.Fatalf("Encrypt error: %v", err)
	}
	if enc == "" || enc == "LTAI5tSecretKeyValue" {
		t.Fatalf("unexpected ciphertext: %s", enc)
	}
	dec, err := kr.Decrypt(enc)
	if err != nil || dec != "LTAI5tSecretKeyValue" {
		t.Fatalf("Decrypt mismatch: got %q, err=%v", dec, err)
	}

	// Reload from same file in new Keyring instance
	kr2 := NewKeyring(filepath.Join(dir, "master.key"))
	dec2, err := kr2.Decrypt(enc)
	if err != nil || dec2 != "LTAI5tSecretKeyValue" {
		t.Fatalf("Decrypt from persisted master.key failed: got %q, err=%v", dec2, err)
	}

	// Session issue, read, epoch bump, expiry, and SessionID
	tok, err := kr.IssueSession("admin", 7, 1000, 600)
	if err != nil {
		t.Fatalf("IssueSession error: %v", err)
	}
	if got := kr2.ReadSession(tok, 7, 1500); got != "admin" {
		t.Fatalf("expected admin, got %q", got)
	}
	if got := kr2.ReadSession(tok, 8, 1500); got != "" {
		t.Fatalf("expected epoch mismatch rejection, got %q", got)
	}
	if got := kr2.ReadSession(tok, 7, 1700); got != "" {
		t.Fatalf("expected expired token rejection, got %q", got)
	}
	if sid := SessionID(tok); len(sid) != 32 {
		t.Fatalf("expected 32-char hex SessionID, got %q", sid)
	}
	tokSameSec, err := kr.IssueSession("admin", 7, 1000, 600)
	if err != nil {
		t.Fatalf("second IssueSession error: %v", err)
	}
	if SessionID(tok) == SessionID(tokSameSec) {
		t.Fatalf("tokens issued in same second must have distinct SessionID")
	}
	if m := Mask("LTAI5tAbCdEfGh1234"); m != "LTAI******1234" {
		t.Fatalf("unexpected mask: %q", m)
	}
}
