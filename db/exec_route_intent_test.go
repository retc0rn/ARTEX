package db

// Pure payload-level tests for the WS3 §4.3 per-intent exec-route keys.

import "testing"

func TestIntentExecRouteParked(t *testing.T) {
	for _, tc := range []struct {
		name    string
		payload string
		want    bool
	}{
		{"empty", "", false},
		{"no key", `{"summary":"scan the thing"}`, false},
		{"active only", `{"exec_profile":3}`, false},
		{"pending", `{"exec_profile_pending":{"id":3,"name":"gpu","reason":"hashcat"}}`, true},
		{"pending null", `{"exec_profile_pending":null}`, false},
		{"not json", `garbage`, false},
	} {
		if got := IntentExecRouteParked([]byte(tc.payload)); got != tc.want {
			t.Fatalf("%s: IntentExecRouteParked(%s) = %v, want %v", tc.name, tc.payload, got, tc.want)
		}
	}
}
