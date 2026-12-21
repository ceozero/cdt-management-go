package security

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

func TestTOTPAndRecoveryCodes(t *testing.T) {
	sec, err := GenerateTOTPSecret()
	if err != nil || len(sec) != 32 {
		t.Fatalf("GenerateTOTPSecret = (%q, %v), want 32 chars", sec, err)
	}
	baseTime := time.Date(2026, 4, 17, 12, 0, 15, 0, time.UTC)
	cPrev, _ := TOTPCode(sec, baseTime.Add(-30*time.Second))
	cNow, _ := TOTPCode(sec, baseTime)
	cNext, _ := TOTPCode(sec, baseTime.Add(30*time.Second))
	cOld, _ := TOTPCode(sec, baseTime.Add(-90*time.Second))

	for _, valid := range []string{cPrev, cNow, cNext} {
		if !VerifyTOTP(sec, valid, 1, baseTime) {
			t.Fatalf("VerifyTOTP rejected valid ±1 window code %q", valid)
		}
	}
	if VerifyTOTP(sec, cOld, 1, baseTime) || VerifyTOTP(sec, "000000", 0, baseTime) && cNow != "000000" {
		t.Fatalf("VerifyTOTP accepted out-of-window or wrong code")
	}

	uri := TOTPURI(sec, "admin", "CDT-Management")
	if !strings.HasPrefix(uri, "otpauth://totp/") || !strings.Contains(uri, "secret="+sec) {
		t.Fatalf("unexpected TOTPURI: %s", uri)
	}

	codes, err := GenerateRecoveryCodes(8)
	if err != nil || len(codes) != 8 {
		t.Fatalf("GenerateRecoveryCodes = (%v, %v)", codes, err)
	}
	hashes := make([]string, len(codes))
	for i, c := range codes {
		if len(c) != 9 || c[4] != '-' || strings.ContainsAny(c, "0O1I") {
			t.Fatalf("malformed recovery code: %q", c)
		}
		hashes[i] = HashRecoveryCode(c)
	}
	ok, rem := ConsumeRecoveryCode(strings.ToLower(codes[2]), hashes)
	if !ok || len(rem) != 7 {
		t.Fatalf("ConsumeRecoveryCode first use = (%v, %d), want (true, 7)", ok, len(rem))
	}
	if ok2, _ := ConsumeRecoveryCode(codes[2], rem); ok2 {
		t.Fatal("ConsumeRecoveryCode allowed reuse of consumed recovery code")
	}
}

func TestLogicalBackupEncryptDecryptCompatibility(t *testing.T) {
	payload := []byte(`{"schema_version":1,"servers":[{"id":1,"label":"HK-1"}]}`)
	if _, err := EncryptLogicalBackup(payload, "short", "1.8.16", 1700000000); err == nil {
		t.Fatal("expected <8 char passphrase to be rejected")
	}
	env, err := EncryptLogicalBackup(payload, "CrossEditionPass2026!", "1.8.16", 1700000000)
	if err != nil {
		t.Fatalf("EncryptLogicalBackup: %v", err)
	}
	if env.Format != "cdt-management-backup" || env.Version != 1 || env.KDF != "pbkdf2_sha256" {
		t.Fatalf("unexpected envelope metadata: %+v", env)
	}
	envBytes, _ := json.Marshal(env)

	if _, _, err := DecryptLogicalBackup(envBytes, "WrongPassphrase999!"); err == nil {
		t.Fatal("expected wrong passphrase to fail DecryptLogicalBackup")
	}
	dec, parsedEnv, err := DecryptLogicalBackup(envBytes, "CrossEditionPass2026!")
	if err != nil || string(dec) != string(payload) || parsedEnv.AppVersion != "1.8.16" {
		t.Fatalf("DecryptLogicalBackup = (%q, %+v, %v)", string(dec), parsedEnv, err)
	}
}
