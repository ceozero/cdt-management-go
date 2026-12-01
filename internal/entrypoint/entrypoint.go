package entrypoint

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	DefaultUID = 10001
	DefaultGID = 10001
)

// ParseEnvID parses PUID / PGID env vars, falling back to def on empty/invalid/negative input.
func ParseEnvID(raw string, name string, def int, warn io.Writer) int {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return def
	}
	val, err := strconv.Atoi(trimmed)
	if err != nil {
		if warn != nil {
			_, _ = fmt.Fprintf(warn, "[entrypoint] %s=%q 不是整数，忽略，用默认值 %d\n", name, trimmed, def)
		}
		return def
	}
	if val < 0 {
		if warn != nil {
			_, _ = fmt.Fprintf(warn, "[entrypoint] %s=%d 不能为负，忽略，用默认值 %d\n", name, val, def)
		}
		return def
	}
	return val
}

// VerifyWritable checks that dataDir and dataDir/logs can actually be written after privilege drop.
func VerifyWritable(dataDir string) error {
	if err := os.MkdirAll(filepath.Join(dataDir, "logs"), 0o755); err != nil {
		return fmt.Errorf("数据目录 %s 不可写: %w", dataDir, err)
	}
	probe := filepath.Join(dataDir, ".write-probe")
	f, err := os.OpenFile(probe, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("数据目录 %s 无法写入探测文件: %w", dataDir, err)
	}
	_ = f.Close()
	_ = os.Remove(probe)
	return nil
}
