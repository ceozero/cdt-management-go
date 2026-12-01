package store

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/ceozero/cdt-management-go/internal/security"
)

type backupInnerPayload struct {
	Magic        string `json:"magic"`
	CreatedAt    int64  `json:"created_at"`
	DBBase64     string `json:"db_b64"`
	MasterKeyB64 string `json:"master_key_b64"`
	DBSHA256     string `json:"db_sha256"`
}

// ExportEncryptedBackup creates an online consistent SQLite snapshot via VACUUM INTO,
// bundles it with the 32-byte master.key, and encrypts everything with PBKDF2-SHA256 + AES-256-GCM.
func (s *Store) ExportEncryptedBackup(passphrase string) ([]byte, error) {
	if len([]rune(passphrase)) < 8 {
		return nil, Validationf("备份加密口令至少需要 8 个字符")
	}
	s.restoreMu.Lock()
	defer s.restoreMu.Unlock()

	masterKey, err := s.keyring.MasterKey()
	if err != nil {
		return nil, err
	}

	tmpDir, err := os.MkdirTemp("", "cdt-backup-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	snapPath := filepath.Join(tmpDir, "snapshot.db")
	escapedPath := strings.ReplaceAll(filepath.ToSlash(snapPath), "'", "''")
	if _, err := s.writeDB.Exec(fmt.Sprintf("VACUUM INTO '%s'", escapedPath)); err != nil {
		return nil, fmt.Errorf("生成数据库一致性快照失败: %w", err)
	}

	dbBytes, err := os.ReadFile(snapPath)
	if err != nil {
		return nil, fmt.Errorf("读取快照文件失败: %w", err)
	}
	sum := sha256.Sum256(dbBytes)

	inner, err := json.Marshal(backupInnerPayload{
		Magic:        "CDT_BACKUP_V1",
		CreatedAt:    s.clk.Unix(),
		DBBase64:     base64.StdEncoding.EncodeToString(dbBytes),
		MasterKeyB64: base64.StdEncoding.EncodeToString(masterKey),
		DBSHA256:     hex.EncodeToString(sum[:]),
	})
	if err != nil {
		return nil, err
	}
	return security.SealWithPassphrase(inner, passphrase)
}

// ImportEncryptedBackup validates and decrypts an encrypted backup archive, checks SQLite integrity
// in a staging file, and atomically replaces the live database and master.key without restarting.
func (s *Store) ImportEncryptedBackup(envelopeBytes []byte, passphrase string, defaultReconcileInterval int) (string, error) {
	if len([]rune(passphrase)) < 8 {
		return "", Validationf("备份口令至少需要 8 个字符")
	}
	plain, err := security.OpenWithPassphrase(envelopeBytes, passphrase)
	if err != nil {
		return "", Validationf("%s", err.Error())
	}

	var inner backupInnerPayload
	if err := json.Unmarshal(plain, &inner); err != nil || inner.Magic != "CDT_BACKUP_V1" {
		return "", Validationf("备份文件内容格式不合法")
	}
	masterKey, err := base64.StdEncoding.DecodeString(inner.MasterKeyB64)
	if err != nil || len(masterKey) != 32 {
		return "", Validationf("备份中的主密钥无效")
	}
	dbBytes, err := base64.StdEncoding.DecodeString(inner.DBBase64)
	if err != nil || len(dbBytes) < 100 || !bytes.HasPrefix(dbBytes, []byte("SQLite format 3\x00")) {
		return "", Validationf("备份中的数据库镜像无效")
	}
	sum := sha256.Sum256(dbBytes)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), inner.DBSHA256) {
		return "", Validationf("备份数据库摘要校验失败，文件可能损坏")
	}

	// Stage & run PRAGMA integrity_check before touching live DB
	stageDir := filepath.Dir(s.dbPath)
	if err := os.MkdirAll(stageDir, 0o755); err != nil {
		return "", err
	}
	stagePath := filepath.Join(stageDir, fmt.Sprintf(".restore-%d.db", s.clk.Unix()))
	defer func() { _ = os.Remove(stagePath) }()

	if err := os.WriteFile(stagePath, dbBytes, 0o600); err != nil {
		return "", err
	}
	if err := verifySQLiteFile(stagePath); err != nil {
		return "", Validationf("备份数据库完整性检查未通过：%v", err)
	}

	s.restoreMu.Lock()
	defer s.restoreMu.Unlock()

	if s.readDB != nil {
		_ = s.readDB.Close()
	}
	if s.writeDB != nil {
		_, _ = s.writeDB.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
		_ = s.writeDB.Close()
	}
	_ = os.Remove(s.dbPath + "-wal")
	_ = os.Remove(s.dbPath + "-shm")

	if err := os.Rename(stagePath, s.dbPath); err != nil {
		// Fallback copy if cross-device
		if wErr := os.WriteFile(s.dbPath, dbBytes, 0o600); wErr != nil {
			return "", fmt.Errorf("写入恢复数据库失败: %w", wErr)
		}
	}

	if err := s.keyring.ReplaceKey(masterKey); err != nil {
		return "", fmt.Errorf("恢复主密钥失败: %w", err)
	}

	writeDB, readDB, err := openPools(s.dbPath)
	if err != nil {
		return "", fmt.Errorf("重新打开数据库失败: %w", err)
	}
	s.writeDB = writeDB
	s.readDB = readDB

	if err := s.migrateAndSeed(defaultReconcileInterval); err != nil {
		return "", fmt.Errorf("恢复后升级数据库结构失败: %w", err)
	}

	newEpoch := strconv.FormatInt(s.clk.Unix(), 10)
	_ = s.SetSettings(map[string]string{"session_epoch": newEpoch})
	adminUser := s.GetSetting("admin_username", "admin")
	s.EmitChange("restore")
	return adminUser, nil
}

func verifySQLiteFile(path string) error {
	db, err := sql.Open("sqlite", buildSQLiteDSN(path))
	if err != nil {
		return err
	}
	defer func() {
		_, _ = db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
		_ = db.Close()
		_ = os.Remove(path + "-wal")
		_ = os.Remove(path + "-shm")
	}()

	var checkRes string
	if err := db.QueryRow(`PRAGMA integrity_check`).Scan(&checkRes); err != nil {
		return err
	}
	if strings.ToLower(strings.TrimSpace(checkRes)) != "ok" {
		return fmt.Errorf("integrity_check=%s", checkRes)
	}
	var tblCount int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('settings', 'servers')`).Scan(&tblCount); err != nil || tblCount < 2 {
		return fmt.Errorf("缺少核心数据表")
	}
	return nil
}
