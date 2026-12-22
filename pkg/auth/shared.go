package auth

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

var sharedCaches = struct {
	sync.Mutex
	entries map[string]*ReplayCache
}{entries: make(map[string]*ReplayCache)}

// DefaultReplayPath contains no key material. Explicit CHITANDA_STATE_DIR is
// always respected. Otherwise, Linux prefers a writable tmpfs runtime directory
// (/run/chitanda-replay for root or $XDG_RUNTIME_DIR/chitanda-replay) to avoid
// virtual-disk fsync stalls, falling back to the account's persistent config
// directory (fail-closed if neither can be created).
func DefaultReplayPath(identity string) (string, error) {
	dir := os.Getenv("CHITANDA_STATE_DIR")
	if dir == "" {
		if candidate := preferredRuntimeReplayDir(); candidate != "" {
			if err := os.MkdirAll(candidate, 0700); err == nil {
				return filepath.Join(candidate, fmt.Sprintf("%x.cache", sha256.Sum256([]byte(identity)))), nil
			}
		}
		base, err := persistentConfigDir()
		if err != nil {
			return "", err
		}
		dir = filepath.Join(base, "chitanda", "replay")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	return filepath.Join(dir, fmt.Sprintf("%x.cache", sha256.Sum256([]byte(identity)))), nil
}

// Each caller owns one reference and must close it exactly once. OS locking
// prevents a second process from concurrently owning the same replay file.
func OpenSharedReplayCache(path string, now time.Time) (*ReplayCache, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	sharedCaches.Lock()
	defer sharedCaches.Unlock()
	if cache := sharedCaches.entries[path]; cache != nil {
		cache.sharedRefs++
		return cache, nil
	}
	cache, err := OpenReplayCache(path, now)
	if err != nil {
		return nil, err
	}
	cache.sharedPath, cache.sharedRefs = path, 1
	sharedCaches.entries[path] = cache
	return cache, nil
}
