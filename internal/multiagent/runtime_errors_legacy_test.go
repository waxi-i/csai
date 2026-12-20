package multiagent

import "testing"

// Sessions persisted before the csai rename carry the legacy marker key; a
// marked call must still be refused either way.
func TestHasModelOutputRecoveryMarkerAcceptsLegacyKey(t *testing.T) {
	cases := []struct {
		name string
		args map[string]any
		want bool
	}{
		{"nil", nil, false},
		{"unmarked", map[string]any{"command": "id"}, false},
		{"current key", map[string]any{modelOutputRecoveryKey: true}, true},
		{"legacy key", map[string]any{legacyModelOutputRecoveryKey: true}, true},
		{"unrelated key", map[string]any{"_csai_other": true}, false},
	}
	for _, tc := range cases {
		if got := hasModelOutputRecoveryMarker(tc.args); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}
