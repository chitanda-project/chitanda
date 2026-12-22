//go:build !linux

package auth

func preferredRuntimeReplayDir() string {
	return ""
}
