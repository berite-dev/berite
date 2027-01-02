// Package connect holds the saved connections: what each kind consists of, the lock around a login, and /v1/connections.
//
// The api locks a login with the public half of a key. Only the worker has BERITE_CONNECTION_KEY, which opens it.
package connect

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
)

// Everything from here to object is fixed for ever: with another value, no login that was saved before opens again.
// TestGoldenLocks holds one lock per kind.
const (
	version = 1
	info    = "berite connection lock v1" // HPKE's info
	seed    = "berite connections v1"     // HKDF's info, from the setting to the key pair
	hashes  = "berite env lines v1"       // HKDF's info, from the key pair to the key of hash
)

var kem, kdf, aead = hpke.DHKEM(ecdh.X25519()), hpke.HKDFSHA256(), hpke.AES256GCM()

// Content is what a lock holds. Check makes one; its ID is the connection's.
type Content struct {
	ID              int64
	Kind            string
	Settings, Login Values
}

// text is the JSON text that gets locked. Every field is there, also an empty one, in the order of the table of kinds.
func (c Content) text() ([]byte, error) {
	return json.Marshal(struct {
		V        int             `json:"v"`
		ID       int64           `json:"id"`
		Kind     string          `json:"kind"`
		Settings json.RawMessage `json:"settings"`
		Login    json.RawMessage `json:"login"`
	}{version, c.ID, c.Kind, object(kinds[c.Kind].settings, c.Settings), object(kinds[c.Kind].login, c.Login)})
}

func object(fields []field, v Values) json.RawMessage {
	var parts [][]byte
	for _, f := range fields {
		name, _ := json.Marshal(f.name)
		value, _ := json.Marshal(v[f.name])
		parts = append(parts, append(append(name, ':'), value...))
	}
	return slices.Concat([]byte("{"), bytes.Join(parts, []byte(",")), []byte("}"))
}

// Seal locks c with the public half of the worker's key.
func (c Content) Seal(public []byte) ([]byte, error) {
	k, err := kem.NewPublicKey(public)
	if err != nil {
		return nil, err
	}
	text, err := c.text()
	if err != nil {
		return nil, err
	}
	return hpke.Seal(k, kdf, aead, []byte(info), text)
}

// Key is the worker's key pair.
type Key struct{ private hpke.PrivateKey }

// NewKey makes the key pair from BERITE_CONNECTION_KEY.
func NewKey(setting string) (Key, error) {
	b, err := hex.DecodeString(setting)
	if err != nil || len(b) != 32 { // not err: it repeats a part of the key
		return Key{}, errors.New("BERITE_CONNECTION_KEY: want 32 bytes as hex (openssl rand -hex 32)")
	}
	s, err := hkdf.Key(sha256.New, b, nil, seed, 32)
	if err != nil {
		return Key{}, err
	}
	k, err := kem.DeriveKeyPair(s)
	return Key{k}, err
}

// Public is the half that the api gets.
func (k Key) Public() []byte { return k.private.PublicKey().Bytes() }

// Name tells keys apart without giving anything away. Each saved login has the name of the key that opens it.
func (k Key) Name() string {
	h := sha256.Sum256(k.Public())
	return hex.EncodeToString(h[:6])
}

// hash is the keyed hash of a line in .env: it shows a later change, and nobody without the key can guess the value.
func (k Key) hash(setting, value string) string {
	b, err := k.private.Bytes()
	if err == nil {
		b, err = hkdf.Key(sha256.New, b, nil, hashes, 32)
	}
	if err != nil {
		panic(err) // only for a length SHA-256 can't give
	}
	m := hmac.New(sha256.New, b)
	m.Write([]byte(setting + "=" + value))
	return hex.EncodeToString(m.Sum(nil))
}

func (k Key) unseal(sealed []byte) ([]byte, error) {
	return hpke.Open(k.private, kdf, aead, []byte(info), sealed)
}

// relock puts what k locked, whatever it is, into a lock for another key.
func (k Key) relock(sealed, public []byte) ([]byte, error) {
	text, err := k.unseal(sealed)
	if err != nil {
		return nil, ErrKey
	}
	to, err := kem.NewPublicKey(public)
	if err != nil {
		return nil, err
	}
	return hpke.Seal(to, kdf, aead, []byte(info), text)
}

// None of Open's errors holds anything of the login.
var (
	ErrKey     = errors.New("this key doesn't open the saved login")
	ErrChanged = errors.New("the connection was changed outside Berite")
	errContent = errors.New("the saved login has a content this version of Berite doesn't know")
)

// Open opens the lock of the connection with this number, kind and settings (the row's JSON). Use only what it returns,
// never the row: whoever can write the database can change that, but not what is locked.
func (k Key) Open(sealed []byte, id int64, kind string, settings []byte) (Content, error) {
	text, err := k.unseal(sealed)
	if err != nil {
		return Content{}, ErrKey
	}
	var v int
	var c Content
	// a map, not a struct: Go would take V for v there, and say nothing about a field that is missing or unknown
	var outer map[string]json.RawMessage
	if json.Unmarshal(text, &outer) != nil || len(outer) != 5 || json.Unmarshal(outer["v"], &v) != nil || v != version || json.Unmarshal(outer["id"], &c.ID) != nil ||
		json.Unmarshal(outer["kind"], &c.Kind) != nil || json.Unmarshal(outer["settings"], &c.Settings) != nil || json.Unmarshal(outer["login"], &c.Login) != nil {
		return Content{}, errContent
	}
	var row Values
	if c.ID != id || c.Kind != kind || json.Unmarshal(settings, &row) != nil || !reflect.DeepEqual(c.Settings, row) {
		return Content{}, ErrChanged
	}
	// The api checked all this before it locked it. But whoever took over the api can lock anything.
	checked, err := Check(c.Kind, c.Settings, c.Login)
	if err != nil {
		return Content{}, err
	}
	if checked.ID = id; !reflect.DeepEqual(checked, c) {
		return Content{}, errContent
	}
	return c, nil
}
