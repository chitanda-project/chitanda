package service

import "strings"

// isLegacyChitandaReplayFile matches the old 3x-ui per-port disk path
// (/etc/x-ui/replay_<port>.db) so existing inbounds transparently inherit the
// fast tmpfs default via CHITANDA_STATE_DIR / DefaultReplayPath.
func isLegacyChitandaReplayFile(path string) bool {
	return strings.HasPrefix(path, "/etc/x-ui/replay_") && strings.HasSuffix(path, ".db")
}
