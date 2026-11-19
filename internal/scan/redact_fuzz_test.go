package scan

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"unicode/utf8"
)

// knownBug reports whether BERITE_FUZZ_KNOWN names id: a long fuzz run sets it to keep looking past a bug it already
// found (the default, unset, checks everything).
func knownBug(id string) bool { return strings.Contains(os.Getenv("BERITE_FUZZ_KNOWN"), id) }

// badRune: s holds a control character other than newline and tab (C0, DEL, C1) or a bidi embedding, override or
// isolate (U+202A–202E, U+2066–2069).
func badRune(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool {
		return r < 0x20 && r != '\n' && r != '\t' || r >= 0x7f && r <= 0x9f || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069
	})
}

// FuzzRedact: a secret (built at runtime from the input's hash, never a literal) between delimiters inside any text
// never survives redact, and redact is idempotent.
func FuzzRedact(f *testing.F) {
	f.Add("GET /x HTTP/1.1\nHost: a", "\nok", uint8(0), uint8(0))
	f.Add(`config = {"aws": `, `}`, uint8(1), uint8(3))
	f.Add("token=", " # slack", uint8(2), uint8(5))
	f.Add("DATABASE_URL=", "\n", uint8(3), uint8(1))
	f.Add("-----BEGIN RSA PRIVATE "+"KEY-----", "-----END RSA PRIVATE "+"KEY-----", uint8(1), uint8(2))
	f.Add(strings.Repeat("é", 480), "x", uint8(0), uint8(0))
	f.Add("password: |\n", "", uint8(3), uint8(4))
	seps := []string{" ", "\n", "\t", `"`, "'", "=", ": ", ",", ";", "(", ")", "<", ">", "\r\n", "`", "&"}
	f.Fuzz(func(t *testing.T, prefix, suffix string, kind, sep uint8) {
		sum := sha256.Sum256([]byte(prefix + "\x00" + suffix + "\x00" + string(rune(kind))))
		h := strings.ToUpper(hex.EncodeToString(sum[:]))
		var secret, core string
		switch kind % 4 {
		case 0: // AWS access key id
			secret = "AKIA" + h[:16]
			core = secret
		case 1: // PEM private key
			core = base64.StdEncoding.EncodeToString(sum[:]) + base64.StdEncoding.EncodeToString([]byte(h))
			secret = "-----BEGIN RSA PRIVATE " + "KEY-----\n" + core[:64] + "\n" + core[64:] + "\n-----END RSA PRIVATE " + "KEY-----"
			core = core[:64]
		case 2: // Slack bot token
			core = strings.ToLower(h[:24])
			secret = "xo" + "xb-" + h[24:36] + "-" + core
		case 3: // URL userinfo
			core = "Pw" + strings.ToLower(h[:14])
			secret = "postgres://berite:" + core + "@db.internal:5432/berite"
		}
		s1, s2 := seps[sep%16], seps[sep/16]
		text := prefix + s1 + secret + s2 + suffix
		out := redact(text)
		if strings.Contains(out, core) && !knownBug("redact-survives") {
			t.Fatalf("secret kind %d survived redact:\nin:  %q\nout: %q", kind%4, text, out)
		}
		if again := redact(out); again != out && !knownBug("redact-idempotent") {
			t.Fatalf("redact not idempotent:\nonce:  %q\ntwice: %q", out, again)
		}
		if n := utf8.RuneCountInString(out); n > maxEvidence || !utf8.ValidString(out) || strings.Contains(out, "\x00") {
			t.Fatalf("redact output: %d runes, valid %v", n, utf8.ValidString(out))
		}
	})
}

// FuzzInert: the control/bidi strippers (scan.Inert for PR comments and MCP results; inert and clean for stored
// imports) leave no C0 (but newline, tab), DEL, C1, bidi embedding/override/isolate, and keep their caps.
func FuzzInert(f *testing.F) {
	for _, s := range []string{"src/\u202eyp.exe", "a\u2066b\u2069c", "\x1b[31mred\x1b[0m", "\u0085\u009b2J", "ok\n\tok", "\xff\xfe\u200b",
		"\U000E0041tag", strings.Repeat("ab\u202a", 100)} {
		f.Add(s, uint16(10))
	}
	f.Fuzz(func(t *testing.T, s string, n uint16) {
		m := int(n%4000) + 1
		for what, out := range map[string]string{"Inert": Inert(s, m), "inert": inert(s), "clean": clean(s, m)} {
			if badRune(out) {
				t.Fatalf("%s(%q) = %q keeps a control or bidi character", what, s, out)
			}
			if what != "inert" && utf8.RuneCountInString(out) > m+1 {
				t.Fatalf("%s: %d runes over the cap %d", what, utf8.RuneCountInString(out), m)
			}
		}
	})
}
