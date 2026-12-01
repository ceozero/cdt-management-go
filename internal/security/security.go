package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/pbkdf2"
)

const PBKDF2Rounds = 260_000

// HashPassword produces "pbkdf2_sha256$260000$<b64(salt)>$<b64(digest)>".
func HashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	digest := pbkdf2.Key([]byte(password), salt, PBKDF2Rounds, 32, sha256.New)
	return fmt.Sprintf(
		"pbkdf2_sha256$%d$%s$%s",
		PBKDF2Rounds,
		base64.StdEncoding.EncodeToString(salt),
		base64.StdEncoding.EncodeToString(digest),
	), nil
}

// VerifyPassword validates password against stored PBKDF2-SHA256 hash.
func VerifyPassword(password, stored string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2_sha256" {
		return false
	}
	rounds, err := strconv.Atoi(parts[1])
	if err != nil || rounds < 1 {
		return false
	}
	salt, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil || len(salt) == 0 {
		return false
	}
	expected, err := base64.StdEncoding.DecodeString(parts[3])
	if err != nil || len(expected) == 0 {
		return false
	}
	actual := pbkdf2.Key([]byte(password), salt, rounds, len(expected), sha256.New)
	return subtle.ConstantTimeCompare(actual, expected) == 1
}

// Mask redacts secrets for safe display: <=8 chars -> all '*', else first4 + '******' + last4.
func Mask(secret string) string {
	if secret == "" {
		return ""
	}
	runes := []rune(secret)
	if len(runes) <= 8 {
		return strings.Repeat("*", len(runes))
	}
	return string(runes[:4]) + "******" + string(runes[len(runes)-4:])
}

// NewCSRFToken generates a 24-byte random URL-safe unpadded string.
func NewCSRFToken() (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// SessionID returns the first 32 hex chars of SHA256(signature) for revoked_sessions blacklist.
func SessionID(token string) string {
	idx := strings.LastIndexByte(token, '.')
	if idx <= 0 || idx == len(token)-1 {
		return ""
	}
	sig := token[idx+1:]
	sum := sha256.Sum256([]byte(sig))
	return hex.EncodeToString(sum[:])[:32]
}

// Keyring manages master.key loading, AES-256-GCM field encryption, and HMAC session tokens.
type Keyring struct {
	path string
	mu   sync.Mutex
	key  []byte
}

func NewKeyring(masterKeyPath string) *Keyring {
	return &Keyring{path: masterKeyPath}
}

func NewKeyringFromBytes(rawKey []byte) (*Keyring, error) {
	if len(rawKey) != 32 {
		return nil, errors.New("master key must be 32 bytes")
	}
	cp := make([]byte, 32)
	copy(cp, rawKey)
	return &Keyring{key: cp}, nil
}

func (k *Keyring) MasterKey() ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if len(k.key) == 32 {
		return k.key, nil
	}
	loaded, err := loadOrCreateKey(k.path)
	if err != nil {
		return nil, err
	}
	k.key = loaded
	return k.key, nil
}

func loadOrCreateKey(path string) ([]byte, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		// Another goroutine/process may have just created the file; wait briefly for 32 bytes.
		var raw []byte
		for range 50 {
			raw, _ = os.ReadFile(path)
			if len(raw) >= 32 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if len(raw) < 32 {
			return nil, fmt.Errorf("主密钥文件 %s 内容不完整（%d 字节，至少需要 32）。请从备份恢复或删除后重新录入凭据", path, len(raw))
		}
		return raw[:32], nil
	}

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		_ = f.Close()
		return nil, err
	}
	if _, err := f.Write(key); err != nil {
		_ = f.Close()
		return nil, err
	}
	_ = f.Close()
	_ = os.Chmod(path, 0o600)
	return key, nil
}

// Encrypt returns "v1:<base64(nonce+ciphertext+tag)>"; empty string passes through unchanged.
func (k *Keyring) Encrypt(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	key, err := k.MasterKey()
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize()) // 12 bytes
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plain), nil)
	return "v1:" + base64.StdEncoding.EncodeToString(sealed), nil
}

// Decrypt decodes "v1:<base64(nonce+ciphertext+tag)>"; empty string returns empty string.
func (k *Keyring) Decrypt(stored string) (string, error) {
	if stored == "" {
		return "", nil
	}
	if !strings.HasPrefix(stored, "v1:") {
		return "", errors.New("unsupported cipher format: missing v1: prefix")
	}
	key, err := k.MasterKey()
	if err != nil {
		return "", err
	}
	raw, err := base64.StdEncoding.DecodeString(stored[3:])
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("ciphertext too short")
	}
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

type sessionPayload struct {
	User  string `json:"u"`
	Exp   int64  `json:"exp"`
	Epoch int64  `json:"e"`
	Nonce string `json:"j,omitempty"`
}

func (k *Keyring) sign(payload []byte) (string, error) {
	key, err := k.MasterKey()
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(payload)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

// IssueSession creates a stateless HMAC-SHA256 signed session token with a unique per-session jti nonce.
func (k *Keyring) IssueSession(username string, epoch int64, nowUnix int64, ttlSec int64) (string, error) {
	jti := make([]byte, 12)
	if _, err := rand.Read(jti); err != nil {
		return "", err
	}
	payload, err := json.Marshal(sessionPayload{
		User:  username,
		Exp:   nowUnix + ttlSec,
		Epoch: epoch,
		Nonce: base64.RawURLEncoding.EncodeToString(jti),
	})
	if err != nil {
		return "", err
	}
	sig, err := k.sign(payload)
	if err != nil {
		return "", err
	}
	body := base64.RawURLEncoding.EncodeToString(payload)
	return body + "." + sig, nil
}

// ReadSession validates signature, expiry, and epoch, returning username or "".
func (k *Keyring) ReadSession(token string, expectedEpoch int64, nowUnix int64) string {
	idx := strings.LastIndexByte(token, '.')
	if idx <= 0 || idx == len(token)-1 {
		return ""
	}
	body, sig := token[:idx], token[idx+1:]
	payload, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return ""
	}
	expectedSig, err := k.sign(payload)
	if err != nil {
		return ""
	}
	if subtle.ConstantTimeCompare([]byte(expectedSig), []byte(sig)) != 1 {
		return ""
	}
	var data sessionPayload
	if err := json.Unmarshal(payload, &data); err != nil {
		return ""
	}
	if data.Exp < nowUnix || data.Epoch != expectedEpoch {
		return ""
	}
	return strings.TrimSpace(data.User)
}
