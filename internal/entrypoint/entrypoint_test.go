package entrypoint

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseEnvID(t *testing.T) {
	var warn bytes.Buffer
	if got := ParseEnvID("", "PUID", DefaultUID, &warn); got != DefaultUID {
		t.Fatalf("empty PUID = %d, want %d", got, DefaultUID)
	}
	if warn.Len() != 0 {
		t.Fatalf("unexpected warning for empty PUID: %s", warn.String())
	}

	if got := ParseEnvID("1000", "PUID", DefaultUID, &warn); got != 1000 {
		t.Fatalf("PUID=1000 -> %d, want 1000", got)
	}

	warn.Reset()
	if got := ParseEnvID("abc", "PUID", DefaultUID, &warn); got != DefaultUID {
		t.Fatalf("PUID=abc -> %d, want %d", got, DefaultUID)
	}
	if !strings.Contains(warn.String(), "不是整数") {
		t.Fatalf("expected non-integer warning, got: %s", warn.String())
	}

	warn.Reset()
	if got := ParseEnvID("-5", "PGID", DefaultGID, &warn); got != DefaultGID {
		t.Fatalf("PGID=-5 -> %d, want %d", got, DefaultGID)
	}
	if !strings.Contains(warn.String(), "不能为负") {
		t.Fatalf("expected negative warning, got: %s", warn.String())
	}
}

func TestVerifyWritable(t *testing.T) {
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	if err := VerifyWritable(dataDir); err != nil {
		t.Fatalf("VerifyWritable(%s) error: %v", dataDir, err)
	}
}
