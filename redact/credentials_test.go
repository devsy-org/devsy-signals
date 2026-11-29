package redact

import "testing"

func TestCredentialKey(t *testing.T) {
	t.Parallel()
	for key, want := range map[string]bool{
		"Authorization": true, "X-Authorization": true, "x-api-key": true, "apiKey": true,
		"client_secret": true, "db.password": true, "Set-Cookie": true, "auth": true,
		"author": false, "request_id": false, "user": false, "path": false,
	} {
		if got := credentialKey(key); got != want {
			t.Errorf("credentialKey(%q) = %v, want %v", key, got, want)
		}
	}
}
