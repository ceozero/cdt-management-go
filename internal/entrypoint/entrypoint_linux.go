//go:build linux

package entrypoint

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// PrepareAndDropPrivileges repairs dataDir ownership when running as root (uid 0)
// and drops process credentials to PUID:PGID (default 10001:10001).
func PrepareAndDropPrivileges(dataDir string, getenv func(string) string, out io.Writer) error {
	if err := os.MkdirAll(filepath.Join(dataDir, "logs"), 0o755); err != nil {
		// Ignore here; VerifyWritable after privilege drop gives authoritative diagnosis.
	}

	if syscall.Geteuid() == 0 {
		uid := ParseEnvID(getenv("PUID"), "PUID", DefaultUID, out)
		gid := ParseEnvID(getenv("PGID"), "PGID", DefaultGID, out)

		if uid != 0 || gid != 0 {
			deep := true
			if st, err := os.Lstat(dataDir); err == nil {
				if sys, ok := st.Sys().(*syscall.Stat_t); ok && int(sys.Uid) == uid && int(sys.Gid) == gid {
					deep = false
				}
			}
			chownTree(dataDir, uid, gid, deep, out)

			if err := syscall.Setgroups([]int{gid}); err != nil {
				if out != nil {
					_, _ = fmt.Fprintf(out, "[entrypoint] setgroups(%d) 被内核拒绝（%v），在受限容器命名空间内继续降权\n", gid, err)
				}
			}
			if err := syscall.Setgid(gid); err != nil {
				return fmt.Errorf("setgid(%d) failed: %w", gid, err)
			}
			if err := syscall.Setuid(uid); err != nil {
				return fmt.Errorf("setuid(%d) failed: %w", uid, err)
			}
		}
	}

	return VerifyWritable(dataDir)
}

func chownTree(root string, uid, gid int, deep bool, out io.Writer) {
	failed := 0
	fixOne := func(p string) {
		st, err := os.Lstat(p)
		if err != nil {
			if !os.IsNotExist(err) {
				failed++
			}
			return
		}
		if sys, ok := st.Sys().(*syscall.Stat_t); ok && int(sys.Uid) == uid && int(sys.Gid) == gid {
			return
		}
		if err := os.Lchown(p, uid, gid); err != nil {
			failed++
		}
	}

	fixOne(root)
	if deep {
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				failed++
				return nil
			}
			if p != root {
				fixOne(p)
			}
			if d.Type()&os.ModeSymlink != 0 {
				return nil
			}
			return nil
		})
	} else {
		entries, err := os.ReadDir(root)
		if err == nil {
			for _, e := range entries {
				fixOne(filepath.Join(root, e.Name()))
			}
		}
	}

	if failed > 0 && out != nil {
		_, _ = fmt.Fprintf(out, "[entrypoint] 有 %d 个条目无法修改属主（可能是只读挂载或 NFS root_squash）\n", failed)
	}
}
