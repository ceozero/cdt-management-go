package security

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/pbkdf2"
)

const (
	totpPeriodSec      = 30
	totpDigits         = 6
	recoveryAlphabet   = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
	logicalBackupAAD   = "cdt-management-backup-v1"
	maxLogicalPlainLen = 64 << 20 // 64 MiB decompression guard
)

// GenerateTOTPSecret generates a 160-bit random secret encoded as unpadded uppercase Base32 (32 chars).
func GenerateTOTPSecret() (string, error) {
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw), nil
}

func decodeBase32Secret(secret string) ([]byte, error) {
	cleaned := strings.ToUpper(strings.Join(strings.Fields(secret), ""))
	cleaned = strings.TrimRight(cleaned, "=")
	if cleaned == "" {
		return nil, errors.New("empty totp secret")
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(cleaned)
}

// TOTPCode computes the 6-digit RFC 6238 TOTP code (HMAC-SHA1, 30s step) at the given instant.
func TOTPCode(secret string, at time.Time) (string, error) {
	key, err := decodeBase32Secret(secret)
	if err != nil {
		return "", err
	}
	unixSec := at.Unix()
	if unixSec < 0 {
		return "", errors.New("invalid timestamp")
	}
	counter := uint64(unixSec / totpPeriodSec)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)

	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(msg[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	codeInt := (binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff) % 1_000_000
	return fmt.Sprintf("%0*d", totpDigits, codeInt), nil
}

// ValidateTOTPSecret verifies that `secret` is valid Base32 with at least 160 bits (20 bytes) of entropy.
func ValidateTOTPSecret(secret string) error {
	raw, err := decodeBase32Secret(secret)
	if err != nil || len(raw) < 20 {
		return errors.New("密钥无效，请重新生成")
	}
	return nil
}

// VerifyTOTPStep validates a 6-digit TOTP code allowing ±window steps (each 30s) around `at`,
// returning the matched 30-second time-step counter for RFC 6238 §5.2 replay protection.
func VerifyTOTPStep(secret, code string, window int, at time.Time) (int64, bool) {
	var b strings.Builder
	for _, r := range code {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' || r == '-' {
			continue
		}
		if r < '0' || r > '9' {
			return 0, false
		}
		b.WriteRune(r)
	}
	cleaned := b.String()
	if len(cleaned) != totpDigits || strings.TrimSpace(secret) == "" {
		return 0, false
	}
	if window < 0 {
		window = 0
	}
	unixSec := at.Unix()
	if unixSec < 0 {
		return 0, false
	}
	baseStep := unixSec / totpPeriodSec
	for delta := -window; delta <= window; delta++ {
		step := baseStep + int64(delta)
		if step < 0 {
			continue
		}
		expected, err := TOTPCode(secret, time.Unix(step*totpPeriodSec, 0))
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(expected), []byte(cleaned)) == 1 {
			return step, true
		}
	}
	return 0, false
}

// VerifyTOTP validates a 6-digit TOTP code allowing ±window steps (each 30s) around `at`.
func VerifyTOTP(secret, code string, window int, at time.Time) bool {
	_, ok := VerifyTOTPStep(secret, code, window, at)
	return ok
}

// TOTPURI builds a standard otpauth://totp/ URI for authenticator apps.
func TOTPURI(secret, username, issuer string) string {
	iss := strings.TrimSpace(issuer)
	if iss == "" {
		iss = "CDT-Management"
	}
	user := strings.TrimSpace(username)
	label := url.PathEscape(iss) + ":" + url.PathEscape(user)
	q := url.Values{}
	q.Set("secret", strings.ToUpper(strings.Join(strings.Fields(secret), "")))
	q.Set("issuer", iss)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// GenerateRecoveryCodes generates `count` one-time recovery codes formatted as XXXX-XXXX,
// avoiding ambiguous characters (0/O/1/I).
func GenerateRecoveryCodes(count int) ([]string, error) {
	if count <= 0 {
		count = 8
	}
	codes := make([]string, 0, count)
	buf := make([]byte, 8)
	for range count {
		if _, err := rand.Read(buf); err != nil {
			return nil, err
		}
		var sb strings.Builder
		for i, v := range buf {
			if i == 4 {
				sb.WriteByte('-')
			}
			// len(recoveryAlphabet) == 32, so v&31 is strictly uniform without modulo bias
			sb.WriteByte(recoveryAlphabet[v&31])
		}
		codes = append(codes, sb.String())
	}
	return codes, nil
}

func normalizeRecoveryCode(code string) string {
	var sb strings.Builder
	for _, r := range strings.ToUpper(code) {
		if (r >= '0' && r <= '9') || (r >= 'A' && r <= 'Z') {
			sb.WriteRune(r)
		}
	}
	return sb.String()
}

// HashRecoveryCode hashes a recovery code with domain separation ("cdt-rc:<normalized>").
func HashRecoveryCode(code string) string {
	norm := normalizeRecoveryCode(code)
	sum := sha256.Sum256([]byte("cdt-rc:" + norm))
	return hex.EncodeToString(sum[:])
}

// ConsumeRecoveryCode checks if `code` matches any hash in `storedHashes`; if so, consumes that single hash.
func ConsumeRecoveryCode(code string, storedHashes []string) (bool, []string) {
	norm := normalizeRecoveryCode(code)
	if len(norm) < 8 {
		return false, storedHashes
	}
	target := []byte(HashRecoveryCode(norm))
	remaining := make([]string, 0, len(storedHashes))
	matched := false
	for _, item := range storedHashes {
		if !matched && subtle.ConstantTimeCompare([]byte(item), target) == 1 {
			matched = true
			continue
		}
		remaining = append(remaining, item)
	}
	return matched, remaining
}

// LogicalBackupEnvelope matches upstream Python's `.cdtbackup.json` envelope byte-for-byte:
// PBKDF2-HMAC-SHA256 + gzip(JSON) + AES-256-GCM (separate nonce + ciphertext+tag, AAD="cdt-management-backup-v1").
type LogicalBackupEnvelope struct {
	Format     string `json:"format"`
	Version    int    `json:"version"`
	AppVersion string `json:"app_version"`
	CreatedAt  int64  `json:"created_at"`
	KDF        string `json:"kdf"`
	Rounds     int    `json:"rounds"`
	Salt       string `json:"salt"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

// EncryptLogicalBackup compresses `payloadJSON` with gzip and seals it in the upstream-compatible `.cdtbackup.json` format.
func EncryptLogicalBackup(payloadJSON []byte, passphrase, appVersion string, createdAt int64) (*LogicalBackupEnvelope, error) {
	if len([]rune(passphrase)) < 8 {
		return nil, errors.New("备份口令至少需要 8 个字符")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}

	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	if _, err := gw.Write(payloadJSON); err != nil {
		_ = gw.Close()
		return nil, err
	}
	if err := gw.Close(); err != nil {
		return nil, err
	}

	key := pbkdf2.Key([]byte(passphrase), salt, PBKDF2Rounds, 32, sha256.New)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	// Upstream Python stores nonce in `Nonce` and ciphertext+tag (without nonce prefix) in `Ciphertext`.
	ct := gcm.Seal(nil, nonce, gzBuf.Bytes(), []byte(logicalBackupAAD))
	return &LogicalBackupEnvelope{
		Format:     "cdt-management-backup",
		Version:    1,
		AppVersion: appVersion,
		CreatedAt:  createdAt,
		KDF:        "pbkdf2_sha256",
		Rounds:     PBKDF2Rounds,
		Salt:       base64.StdEncoding.EncodeToString(salt),
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ct),
	}, nil
}

// DecryptLogicalBackup decrypts and decompresses an upstream-compatible `.cdtbackup.json` envelope.
func DecryptLogicalBackup(envelopeJSON []byte, passphrase string) ([]byte, *LogicalBackupEnvelope, error) {
	var env LogicalBackupEnvelope
	if err := json.Unmarshal(envelopeJSON, &env); err != nil {
		return nil, nil, errors.New("不是有效的 CDT-Management 备份文件")
	}
	if env.Format != "cdt-management-backup" {
		return nil, nil, errors.New("不是有效的 CDT-Management 备份文件")
	}
	if env.Version != 1 {
		return nil, nil, errors.New("不支持的备份文件版本")
	}
	if passphrase == "" {
		return nil, nil, errors.New("请输入备份口令")
	}
	rounds := env.Rounds
	if rounds == 0 {
		rounds = PBKDF2Rounds
	}
	if rounds < 10_000 || rounds > 2_000_000 {
		return nil, nil, errors.New("备份参数异常")
	}
	if env.KDF != "" && env.KDF != "pbkdf2_sha256" && env.KDF != "pbkdf2-sha256" {
		return nil, nil, errors.New("不支持的密钥派生算法")
	}
	salt, err1 := base64.StdEncoding.DecodeString(strings.TrimSpace(env.Salt))
	nonce, err2 := base64.StdEncoding.DecodeString(strings.TrimSpace(env.Nonce))
	ct, err3 := base64.StdEncoding.DecodeString(strings.TrimSpace(env.Ciphertext))
	if err1 != nil || err2 != nil || err3 != nil || len(salt) < 8 {
		return nil, nil, errors.New("备份口令不正确或文件已损坏")
	}

	key := pbkdf2.Key([]byte(passphrase), salt, rounds, 32, sha256.New)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, errors.New("备份口令不正确或文件已损坏")
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil || len(nonce) != gcm.NonceSize() {
		return nil, nil, errors.New("备份口令不正确或文件已损坏")
	}
	gzRaw, err := gcm.Open(nil, nonce, ct, []byte(logicalBackupAAD))
	if err != nil {
		return nil, nil, errors.New("备份口令不正确或文件已损坏")
	}

	gr, err := gzip.NewReader(bytes.NewReader(gzRaw))
	if err != nil {
		return nil, nil, errors.New("备份内容损坏（解压失败）")
	}
	defer gr.Close()

	plain, err := io.ReadAll(io.LimitReader(gr, maxLogicalPlainLen+1))
	if err != nil || len(plain) > maxLogicalPlainLen {
		return nil, nil, errors.New("备份内容超出大小限制或已损坏")
	}
	return plain, &env, nil
}
