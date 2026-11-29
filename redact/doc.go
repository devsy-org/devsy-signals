// Package redact masks credentials in log text and JSON documents.
//
// # Threat model
//
// Accidental logging. A caller logs a value it did not mean to expose, such as
// a header, a URL with userinfo, an environment value or a token pasted into a
// message. The package does not defend against a caller that encodes a secret
// on purpose, and it does not authenticate or classify the data it is given.
//
// # Uncoverable shape
//
// A bare value has no key, scheme, prefix or registered value, so nothing
// distinguishes it from ordinary output. Three shapes are known:
//
//   - A: a quoted string alone on its line in a one-element array.
//   - B: a quoted string alone on its line after a "[" that never closes.
//   - E: a multi-line object whose key is not a credential word and whose
//     quoted value sits on the next line.
//
// Masking them would mask every string list and every JSON value. Register
// the value with Options.Values to mask it.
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
// A hand-written scanner finds GitHub tokens, JWTs, AWS access key ids,
// private key blocks and Bearer or Basic header values with no registry.
// FindTokens reports the byte ranges of the shapes the scanner finds, without
// the Bearer and Basic values, which the text rules read. The ranges are the
// ones Redact masks for the shapes, in order and without overlap. The shapes are
// stable across patch releases; a new shape is added only in a minor release,
// with entries in fixtures/redact/token_shapes.json.
//
// A private key block runs from a BEGIN line to an END line. The labels are
// matched anywhere in a line, not only at its start, as the text scanner
// matches every other shape: text before BEGIN on its line is kept, and text
// after END on its line is kept. A marker is four or more dashes, optional
// spaces or tabs, BEGIN or END in any case, spaces or tabs, a label, optional
// spaces or tabs and four or more dashes. A BEGIN label opens a block when it
// holds the words PRIVATE KEY, in any number of words of any length (RSA
// PRIVATE KEY, SSH2 ENCRYPTED PRIVATE KEY, PGP PRIVATE KEY BLOCK, FOO PRIVATE
// KEY and so on). Labels are compared with ASCII case ignored and each run of
// spaces or tabs counted as one space. A label may not cross a line break and
// is at most 64 KiB. The block ends at the first END line whose label is the same label as
// that of its BEGIN line. An END line with another label is
// body and is masked. A BEGIN line inside a block is body too; it does not
// restart the block, so an inner pair of lines is masked with the rest.
// Everything between the two lines is body, including the armor headers
// (Version:, Comment:), the blank line and the = checksum line of a PGP block.
// PGP PUBLIC KEY BLOCK, PGP SIGNATURE, PGP MESSAGE, any other armor, public
// keys and certificates are not masked. Redact masks a block, from BEGIN
// through END, as one mask; a block with no END line is masked to the end of
// the text.
//
// # Budgets
//
// SanitizeJSON reads at most 256 KiB. Input over that size, a document with
// more than 65,536 values (commas, brackets and braces outside strings), more
// than 16,384 object members (colons outside strings) or one nested deeper than
// 256 levels is not decoded. Each limit comes back as its own fixed string,
// which differs from the mask and from the others and holds nothing of the
// input, not a key, a count or an offset: over 256 KiB
// "[value withheld: over 256 KiB sanitize limit]", over 65,536 values
// "[value withheld: over 65,536 values sanitize limit]", over 16,384 members
// "[value withheld: over 16,384 members sanitize limit]" and deeper than 256
// levels "[value withheld: over 256 levels sanitize limit]". A document at a
// limit is processed. The size check comes first and costs a length check; one
// pass over the bytes then reports the first limit it crosses, reading left
// to right, with depth before values when one byte crosses both. Invalid JSON
// comes back as the mask. Core calls
// SanitizeJSON once, on the JSON of one logged value; the slog handler does not
// call it.
//
// The rendered output of one call is capped at 4 MiB, counted as json.Marshal
// writes it: a mask of < takes six bytes per character, and brackets, commas,
// colons, keys and aliases count too. A call that would pass the cap returns
// "[value withheld: output over 4 MiB sanitize limit]" before the output is
// built, and the text entry points and the streams write that marker in place
// of the document, so no input erases a record. The private key block pass,
// the masks of values, keys and numbers and the strings are charged as they are
// produced. A string is redacted with a mask of 64 bytes or less as it comes
// and its output is charged; with a longer mask it is redacted first with a
// probe mask that is not in the string, to count what the real mask would add.
// When the output holds the probe
// bytes, which a normalized document can hold without a mask, a second
// redaction with a probe one byte longer counts the masks from the difference
// of the two lengths. A mask over 64 KiB is never written: a call
// that would write it returns the marker, and no copy of the mask is made. With
// such a mask the largest shape, string values in an object of 196,609 bytes,
// allocates 29.7 MiB on Go 1.27.4 and 46.1 MiB on Go 1.23.12. The mask is
// operator configuration, not input from a log.
//
// The charge for the output budget counts 6 bytes for each invalid UTF-8
// byte, the length of the \ufffd escape. Go 1.23.12 writes that escape from
// json.Marshal, but Go 1.27.4 writes the raw U+FFFD, 3 bytes, so on Go 1.27.4
// the budget can withhold a document that would fit under the 4 MiB cap. That
// happens only near the cap, and the charge is the conservative one.
//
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
//   - age and PuTTY keys. `AGE-SECRET-KEY-1...` lines and the body lines of a
//     `PuTTY-User-Key-File-3` file (`Private-Lines: 1` and the lines after it) are
//     not masked in any entry point; only BEGIN ... PRIVATE KEY blocks are.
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
