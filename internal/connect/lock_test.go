package connect

import (
	"bytes"
	"crypto/hpke"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

// The key of the golden locks. Berite's own is random.
var testSetting = strings.Repeat("07", 32)

const testToken = "0123456789012345678901234567890123456789"

func testCA(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("testdata/ca.pem")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// examples has one connection of each kind, number 7.
func examples(t *testing.T) map[string]Content {
	ca := testCA(t)
	return map[string]Content{
		"github": {7, "github", Values{"address": "https://github.com"}, Values{"token": testToken}},
		"gitlab": {7, "gitlab", Values{"address": "https://gitlab.example.org", "ca": ""}, Values{"token": testToken}},
		"gitea":  {7, "gitea", Values{"address": "https://gitea.example.org:3000", "ca": ca}, Values{"token": testToken}},
	}
}

func testKey(t *testing.T, setting string) Key {
	t.Helper()
	k, err := NewKey(setting)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func settingsOf(c Content) []byte {
	b, _ := json.Marshal(c.Settings)
	return b
}

// One lock per kind, made on 2027-01-01. They must open for ever: NEVER change or replace these files. If this test fails,
// the change would lose every login that people have saved. testdata/lock-v1-<kind>: the locked text, then the lock.
func TestGoldenLocks(t *testing.T) {
	key, all := testKey(t, testSetting), examples(t)
	if key.Name() != "ce5c5207942b" {
		t.Errorf("the key's name is now %s: saved logins carry the old one", key.Name())
	}
	for name := range kinds {
		want, ok := all[name]
		if !ok {
			t.Errorf("no example for the kind %s", name)
			continue
		}
		file := "testdata/lock-v1-" + name
		b, err := os.ReadFile(file)
		if err != nil { // a new kind
			text, _ := want.text()
			sealed, _ := want.Seal(key.Public())
			t.Errorf("%v. Save this, once:\n%s\n%s", err, text, base64.StdEncoding.EncodeToString(sealed))
			continue
		}
		text, lock, _ := strings.Cut(strings.TrimSpace(string(b)), "\n")
		sealed, err := base64.StdEncoding.DecodeString(lock)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := key.Open(sealed, 7, name, settingsOf(want)); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v, %+v", file, err, got)
		}
		// what is locked today is letter by letter what was locked then
		if now, err := want.text(); err != nil || string(now) != text {
			t.Errorf("%s: the text is now\n%s %v, and was\n%s", name, now, err, text)
		}
	}
}

func TestSealAndOpen(t *testing.T) {
	key := testKey(t, testSetting)
	for name, c := range examples(t) {
		for _, token := range []string{testToken, "", `a<b>&"\'/+=~`} {
			c.ID, c.Login = 1<<53+1, Values{"token": token}
			sealed, err := c.Seal(key.Public())
			if err != nil {
				t.Fatal(err)
			}
			// PostgreSQL gives jsonb back with its own spaces and order
			row, _ := json.MarshalIndent(c.Settings, " ", "\t")
			if got, err := key.Open(sealed, c.ID, name, row); err != nil || !reflect.DeepEqual(got, c) || got.HasLogin() != (token != "") {
				t.Errorf("%s with the token %q: %v, %+v", name, token, err, got)
			}
			again, _ := c.Seal(key.Public())
			if bytes.Equal(sealed, again) {
				t.Error("locked twice, the same bytes: that tells who uses the same login")
			}
			if token != "" && bytes.Contains(sealed, []byte(token)) {
				t.Error("the token is readable in the lock")
			}
		}
	}
	for _, public := range [][]byte{nil, make([]byte, 32), key.Public()[:31]} {
		if b, err := examples(t)["github"].Seal(public); err == nil {
			t.Errorf("locked with the public key %x: %x", public, b)
		}
	}
	for _, setting := range []string{"", "07", strings.Repeat("07", 31), strings.Repeat("07", 33), strings.Repeat("0g", 32), strings.Repeat("07", 32) + "\n"} {
		if _, err := NewKey(setting); err == nil || !strings.Contains(err.Error(), "BERITE_CONNECTION_KEY: want 32 bytes as hex") {
			t.Errorf("the key %q: %v", setting, err)
		}
	}
}

// lockText locks any text, as somebody could who took over the api.
func lockText(t *testing.T, info, text string) []byte {
	t.Helper()
	pub, err := kem.NewPublicKey(testKey(t, testSetting).Public())
	if err != nil {
		t.Fatal(err)
	}
	b, err := hpke.Seal(pub, kdf, aead, []byte(info), []byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestOpenRefuses(t *testing.T) {
	const (
		right    = `{"v":1,"id":7,"kind":"gitlab","settings":{"address":"https://gitlab.example.org","ca":""},"login":{"token":"` + testToken + `"}}`
		settings = `{"address":"https://gitlab.example.org","ca":""}`
	)
	key := testKey(t, testSetting)
	if _, err := key.Open(lockText(t, info, right), 7, "gitlab", []byte(settings)); err != nil {
		t.Fatal(err)
	}
	any := errors.New("any")
	check := func(what string, k Key, sealed []byte, id int64, kind, row string, want error) {
		t.Helper()
		c, err := k.Open(sealed, id, kind, []byte(row))
		if err == nil || want != any && err != want || !reflect.DeepEqual(c, Content{}) {
			t.Errorf("%s: %v, %+v", what, err, c)
		} else if strings.Contains(err.Error(), testToken[:12]) {
			t.Errorf("%s: the error repeats the login", what)
		}
	}

	// the row isn't the one that was locked
	sealed := lockText(t, info, right)
	check("another number", key, sealed, 8, "gitlab", settings, ErrChanged)
	check("another kind", key, sealed, 7, "gitea", settings, ErrChanged)
	for what, row := range map[string]string{
		"another address": `{"address":"https://evil.example","ca":""}`, "another certificate": `{"address":"https://gitlab.example.org","ca":"x"}`,
		"a field less": `{"address":"https://gitlab.example.org"}`, "a field more": `{"address":"https://gitlab.example.org","ca":"","x":""}`,
		"null for an empty field": `{"address":"https://gitlab.example.org","ca":null}`, "no settings": `null`, "no JSON": ``,
	} {
		check(what+" in the row", key, sealed, 7, "gitlab", row, ErrChanged)
	}

	// it isn't for this key, or is damaged
	check("another key", testKey(t, strings.Repeat("08", 32)), sealed, 7, "gitlab", settings, ErrKey)
	check("another purpose", key, lockText(t, "berite connection lock v2", right), 7, "gitlab", settings, ErrKey)
	check("nothing", key, nil, 7, "gitlab", settings, ErrKey)
	check("cut off", key, sealed[:len(sealed)-1], 7, "gitlab", settings, ErrKey)
	for _, at := range []int{0, 40, len(sealed) - 1} {
		b := bytes.Clone(sealed)
		b[at] ^= 1
		check("a changed byte", key, b, 7, "gitlab", settings, ErrKey)
	}

	// it was locked with the right key, but not by this api
	for what, edit := range map[string][2]string{
		"another version": {`"v":1`, `"v":2`}, "no version": {`"v":1,`, ``}, "version null": {`"v":1`, `"v":null`}, "version as a text": {`"v":1`, `"v":"1"`},
		"no number": {`"id":7,`, ``}, "no kind": {`"kind":"gitlab",`, ``}, "V for v": {`"v":1`, `"V":1`}, "Login for login": {`"login"`, `"Login"`},
		"no settings": {`"settings":` + settings + `,`, ``}, "no login": {`,"login":{"token":"` + testToken + `"}`, ``}, "login null": {`{"token":"` + testToken + `"}`, `null`},
		"an unknown field": {`"v":1`, `"v":1,"x":1`}, "an unknown login field": {`"token":`, `"x":"","token":`}, "no token": {`"token":"` + testToken + `"`, ``},
		"another token field": {`"token"`, `"Token"`}, "a token as a number": {`"` + testToken + `"`, `1`}, "text after the end": {`"}}`, `"}} {}`},
		"a line break in the token": {testToken[:12], testToken[:12] + `\n`},
	} {
		text := strings.Replace(right, edit[0], edit[1], 1)
		if text == right {
			t.Fatalf("%s: nothing was replaced", what)
		}
		check(what, key, lockText(t, info, text), 7, "gitlab", settings, any)
	}
	// both the row and the lock say so
	for what, row := range map[string]string{
		"a field less": `{"address":"https://gitlab.example.org"}`, "a field more": `{"address":"https://gitlab.example.org","ca":"","x":""}`, "no field": `{}`,
		"this machine": `{"address":"https://127.1","ca":""}`, "a refused port": `{"address":"https://gitlab.example.org:3128","ca":""}`, "a line break in the address": `{"address":"https://gitlab.example.org\n","ca":""}`,
		"an address in other letters": `{"address":"https://GitLab.example.org","ca":""}`, "a port too many": `{"address":"https://gitlab.example.org:443","ca":""}`,
		"no certificate": `{"address":"https://gitlab.example.org","ca":"x"}`, "a line break as certificate": `{"address":"https://gitlab.example.org","ca":"\n"}`, "a list": `{"address":["https://gitlab.example.org"],"ca":""}`,
	} {
		check(what+" in both", key, lockText(t, info, strings.Replace(right, settings, row, 1)), 7, "gitlab", row, any)
	}
	check("an unknown kind in both", key, lockText(t, info, strings.Replace(right, `"gitlab"`, `"other"`, 1)), 7, "other", settings, any)
}
