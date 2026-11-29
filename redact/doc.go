// Package redact masks credentials in log text.
//
// # Threat model
//
// Accidental logging. A caller logs a value it did not mean to expose, such as
// a header, a URL with userinfo, an environment value or a token pasted into a
// message. The package does not defend against a caller that encodes a secret
// on purpose, and it does not authenticate or classify the data it is given.
//
// # Credential words
//
// One table, fixtures/redact/credential_words.json, decides which names are
// credentials. Case and the separators - _ . and
// space are dropped from the name and the words. A name that contains a word
// (PASSWORD, TOKEN, SECRET, API_KEY, AUTHORIZATION, COOKIE, SESSION_TOKEN and
// the rest of the table) or equals AUTH is a credential. session_id, session
// and author are not. PSK is a short word that ordinary names contain, so the
// table lists it as a segment word: it matches only as a whole segment of the
// name or the end of one, ignoring case and digits at the end of the segment,
// split at the separators alone and then also at camelCase boundaries (psk, pSk,
// psk2, svc_psk_x, wifiPsk, WIFIPSK), and not in https_keepalive, maps_keys or
// jumpskip. PRE_SHARED_KEY is an ordinary word: preSharedKey and preshared-key
// match. The other words match anywhere in the name, so ssh_keygen and
// sshKeyPath are masked with ssh_key_data and SSH_KEY_PASSPHRASE, which must be.
package redact
