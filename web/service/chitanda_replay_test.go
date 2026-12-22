package service

import "testing"

func TestIsLegacyChitandaReplayFile(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		{"/etc/x-ui/replay_11323.db", true},
		{"/etc/x-ui/replay_default.db", true},
		{"/var/lib/chitanda/replay_11323.db", false},
		{"/custom/path/replay.cache", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := isLegacyChitandaReplayFile(tc.path); got != tc.want {
			t.Errorf("isLegacyChitandaReplayFile(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}
