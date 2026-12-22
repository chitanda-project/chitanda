//go:build linux

package auth

import (
	"os"
	"path/filepath"
	"syscall"
)

const tmpfsMagic uint64 = 0x01021994

func isTmpfs(path string) bool {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return false
	}
	return uint64(st.Type) == tmpfsMagic
}

// preferredRuntimeReplayDir returns a Linux tmpfs directory for replay state
// when CHITANDA_STATE_DIR is not explicitly configured. Keeping replay state on
// tmpfs avoids multi-millisecond virtual-disk fsync stalls while preserving
// replay protection across process crashes, restarts, and upgrades.
func preferredRuntimeReplayDir() string {
	if os.Geteuid() == 0 && isTmpfs("/run") {
		return "/run/chitanda-replay"
	}
	if xdg := os.Getenv("XDG_RUNTIME_DIR"); filepath.IsAbs(xdg) && isTmpfs(xdg) {
		return filepath.Join(xdg, "chitanda-replay")
	}
	return ""
}
