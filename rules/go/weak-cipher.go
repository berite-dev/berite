//go:build ignore

package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/rc4"
)

func ciphers(key []byte) {
	// ruleid: berite.go.weak-cipher
	d, _ := des.NewCipher(key)
	// ruleid: berite.go.weak-cipher
	t, _ := des.NewTripleDESCipher(key)
	// ruleid: berite.go.weak-cipher
	r, _ := rc4.NewCipher(key)
	// ok: berite.go.weak-cipher
	a, _ := aes.NewCipher(key)
	// ok: berite.go.weak-cipher
	g, _ := cipher.NewGCM(a)
	_, _, _, _ = d, t, r, g
}
