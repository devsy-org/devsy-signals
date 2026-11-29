package redact

// IsCredentialKey reports whether key names a credential, so its value is
// masked whole.
func IsCredentialKey(key string) bool {
	return credentialKey(key)
}
