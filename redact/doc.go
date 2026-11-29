// Package redact masks credentials in log text.
//
// # Threat model
//
// Accidental logging. A caller logs a value it did not mean to expose, such as
// a header, a URL with userinfo, an environment value or a token pasted into a
// message. The package does not defend against a caller that encodes a secret
// on purpose, and it does not authenticate or classify the data it is given.
//
// Matching is ASCII only. Keywords and header names fold the 26 ASCII letters
// and nothing else, so no input takes a Unicode folding path.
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
//
// An environment variable name is also a credential when any segment of it,
// split on characters that are not letters or digits, equals AUTH: GITHUB_AUTH,
// AUTH_USER and DISABLE_AUTH. AUTHOR and OAUTHLIB are not. This applies to
// environment names only.
//
// Environment variables whose names contain a table word or equal AUTH
// register their value from 4 bytes. Values in Options.Values register from 1
// byte; a multi-line value is one value. A value that is a switch, true, false,
// yes, no, on, off, 0 or 1 in any case and whole, is not registered from an
// environment variable, so NATIVE_CREDENTIAL_TESTS=true does not mask true; a
// real secret equal to one of those words is not masked either. Options.Values
// are the caller's secrets and are not filtered. A
// name that matches only through the AUTH segment rule (DISABLE_AUTH=true,
// AUTH_MODE=none) registers from 8 bytes like any other variable, so a flag or
// a port is not masked. An earlier version registered every value from 1 byte; the
// longer minimums are deliberate.
//
// # Free text without a key
//
// Three rules mask a value that follows no credential key:
//
//   - --flag value or -flag value (one dash at the start of a word, then a
//     letter) for any credential word, and for the flag words pass and pwd,
//     which are listed under "flags" in the table. --pass=value and
//     --pwd=value are masked too. A lone -p is not a flag word. As a key or a variable name those two are
//     ordinary (PWD is the working directory).
//   - "secret set" on a line masks the value after --value, as "--value V" or
//     "--value=V", on that line. A --value anywhere else is left alone. The
//     positional form "secret set NAME V" is left alone, as it
//     also matches prose.
//   - The word token, in any case, masks the next value when it is 8 bytes or
//     more and holds both a letter and a digit. A value in single or double
//     quotes on one line is masked without its quotes, by the same test on the
//     content. A date or time stamp (four digits and a dash or slash at the
//     start, or an RFC 3339 time) is not masked. Short, digit-only or
//     letter-only text such as "token provider", "token 12345678" and "token
//     2024-11-25T10:00:00Z" stays readable.
//
// -p is deliberately not masked: it is a port in ssh and docker and a parents
// option in mkdir.
//
// # Token shapes
//
// A hand-written scanner finds GitHub tokens, JWTs, AWS access key ids and
// Bearer or Basic header values with no registry.
// # Known limits
//
// These inputs are not masked or not matched today. Each entry names the input and
// the entry points it affects; remove an entry when its follow-up lands.
//
//   - Registered values. A registered value is matched as itself, quoted,
//     JSON-escaped and as base64 once, but not as HTML-escaped text
//     (`hunter2&amp;&lt;x` for `hunter2&<x`), not as a plain-text JSON escape
//     other than Go's own `\u0026` and `\u003c` (`\u0068unter2`), not as a decimal
//     byte list (`104,117,110`) and not as base64 of base64.
//   - Registered value build cost. Building a Redactor from 2,000 values of 200 random
//     bytes allocated 3,279 MiB in 3.2 s on Go 1.27.4 and 3,562 MiB in 3.5 s on Go
//     1.23.12 (largest of five runs, measured again at the head of this text,
//     load about 4); the memory it keeps was not measured. New does not refuse a
//     large registry, so the caller must bound it. A cap on total registered bytes
//     needs a choice between failing New and dropping values, so it is not built.
//   - Percent matcher overlap. The matcher for mixed-case percent escapes enumerates
//     overlapping outputs. Measured on a 192 KiB mixed-case percent input, 64, 256 and
//     1,024 nested slash registrations took 20, 64 and 216 ms, so cost grows linearly
//     with the number of registrations.
package redact
